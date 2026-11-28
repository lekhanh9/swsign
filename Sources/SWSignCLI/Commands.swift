import Foundation
import SWSign
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#elseif canImport(Musl)
import Musl
#endif

enum CLIError: Error, LocalizedError {
    case missingArgument(String)
    case invalidArgument(String)
    case verificationFailed(String)

    var errorDescription: String? {
        switch self {
        case .missingArgument(let msg): return msg
        case .invalidArgument(let msg): return msg
        case .verificationFailed(let msg): return msg
        }
    }
}

enum Commands {
    static func readPassword(prompt: String) -> String {
        print(prompt, terminator: "")
        fflush(stdout)
        return readLine() ?? ""
    }

    static func handleSign(args: [String]) async throws {
        var targetPath: String?
        var p12Path: String?
        var password = ""
        var profilePath: String?
        var bundleID: String?
        var entitlementsPath: String?
        var outputPath: String?
        var adHoc = false

        var i = 0
        func nextVal() -> String? {
            guard i + 1 < args.count else { return nil }
            i += 1
            return args[i]
        }

        while i < args.count {
            switch args[i] {
            case "--p12", "-p": p12Path = nextVal()
            case "--password", "-pwd": password = nextVal() ?? ""
            case "--profile", "-m": profilePath = nextVal()
            case "--bundle-id", "-b": bundleID = nextVal()
            case "--entitlements", "-e": entitlementsPath = nextVal()
            case "--output", "-o": outputPath = nextVal()
            case "--adhoc": adHoc = true
            default:
                if !args[i].hasPrefix("-") && targetPath == nil {
                    targetPath = args[i]
                }
            }
            i += 1
        }

        guard let target = targetPath else {
            throw CLIError.missingArgument("Usage: swsign sign <target> (--p12 <cert.p12> | --adhoc) [options]")
        }
        let targetURL = URL(fileURLWithPath: target)
        let fm = FileManager.default

        let identity: SigningIdentity?
        if adHoc {
            identity = nil
        } else {
            guard let p12Path else {
                throw CLIError.missingArgument("Either --p12 <path> or --adhoc is required.")
            }
            let p12Data = try Data(contentsOf: URL(fileURLWithPath: p12Path))
            identity = try SigningIdentity(p12Data: p12Data, password: password.isEmpty ? nil : password)
        }

        let profiles: [ProvisioningProfile]
        if let profilePath {
            profiles = [try ProvisioningProfile(fileURL: URL(fileURLWithPath: profilePath))]
        } else {
            profiles = []
        }

        let entXML: String?
        if let entitlementsPath {
            entXML = try String(contentsOfFile: entitlementsPath, encoding: .utf8)
        } else {
            entXML = nil
        }

        var isDir: ObjCBool = false
        guard fm.fileExists(atPath: targetURL.path, isDirectory: &isDir) else {
            throw CLIError.invalidArgument("Target not found: \(targetURL.path)")
        }

        let ext = targetURL.pathExtension.lowercased()
        if ext == "ipa" {
            let workDir = fm.temporaryDirectory.appendingPathComponent("swsign-\(UUID().uuidString)", isDirectory: true)
            try fm.createDirectory(at: workDir, withIntermediateDirectories: true)
            defer { try? fm.removeItem(at: workDir) }

            let appURL = try fm.unzipAppBundle(at: targetURL, to: workDir)
            try AppBundleSigner.signBundleHierarchy(
                at: appURL,
                provisioningProfiles: profiles,
                identity: identity,
                teamIdentifier: profiles.first?.teamIdentifier ?? identity?.certificate.teamIdentifier,
                overrideBundleID: bundleID,
                overrideEntitlementsXML: entXML
            )
            let destURL = outputPath.map(URL.init(fileURLWithPath:))
                ?? targetURL.deletingLastPathComponent().appendingPathComponent(targetURL.deletingPathExtension().lastPathComponent + "-signed.ipa")
            _ = try fm.zipAppBundle(at: appURL, to: destURL)
            print("Signed IPA -> \(destURL.path)")
        } else if isDir.boolValue {
            try AppBundleSigner.signBundleHierarchy(
                at: targetURL,
                provisioningProfiles: profiles,
                identity: identity,
                teamIdentifier: profiles.first?.teamIdentifier ?? identity?.certificate.teamIdentifier,
                overrideBundleID: bundleID,
                overrideEntitlementsXML: entXML
            )
            print("Signed bundle -> \(targetURL.path)")
        } else {
            let binaryData = try Data(contentsOf: targetURL)
            let signed = try MachOSigner(
                binaryData: binaryData,
                bundleIdentifier: bundleID ?? targetURL.deletingPathExtension().lastPathComponent,
                teamIdentifier: identity?.certificate.teamIdentifier,
                entitlementsXML: entXML,
                identity: identity
            ).sign()
            let destURL = outputPath.map(URL.init(fileURLWithPath:)) ?? targetURL
            try signed.write(to: destURL, options: .atomic)
            print("Signed Mach-O -> \(destURL.path)")
        }
    }

    static func handleVerify(args: [String]) throws {
        guard let target = args.first(where: { !$0.hasPrefix("-") }) else {
            throw CLIError.missingArgument("Usage: swsign verify <path>")
        }
        let targetURL = URL(fileURLWithPath: target)
        var isDir: ObjCBool = false
        guard FileManager.default.fileExists(atPath: targetURL.path, isDirectory: &isDir) else {
            throw CLIError.invalidArgument("File not found: \(targetURL.path)")
        }

        let execURL: URL
        var infoData: Data?
        var codeResData: Data?

        if isDir.boolValue {
            guard let bundle = AppBundle(fileURL: targetURL), let binURL = bundle.executableURL else {
                throw CLIError.invalidArgument("Invalid app bundle: \(targetURL.path)")
            }
            execURL = binURL
            infoData = try? Data(contentsOf: bundle.infoPlistURL)
            codeResData = try? Data(contentsOf: targetURL.appendingPathComponent("_CodeSignature/CodeResources"))
        } else {
            execURL = targetURL
        }

        let data = try Data(contentsOf: execURL)
        let result = try MachOSigner.verify(data: data, infoPlistData: infoData, codeResourcesData: codeResData)
        if !result.isValid {
            throw CLIError.verificationFailed("Verification failed: \(result.failureReason ?? "Unknown reason")")
        }
        print("Signature valid (identifier: \(result.identifier ?? "none"), team: \(result.teamIdentifier ?? "none"), adhoc: \(result.isAdHoc))")
    }

    static func handleInspect(args: [String]) throws {
        guard let target = args.first(where: { !$0.hasPrefix("-") }) else {
            throw CLIError.missingArgument("Usage: swsign inspect <binary_or_app> [--entitlements]")
        }
        let targetURL = URL(fileURLWithPath: target)
        var isDir: ObjCBool = false
        guard FileManager.default.fileExists(atPath: targetURL.path, isDirectory: &isDir) else {
            throw CLIError.invalidArgument("File not found: \(targetURL.path)")
        }

        let execURL: URL
        if isDir.boolValue {
            guard let bundle = AppBundle(fileURL: targetURL), let binURL = bundle.executableURL else {
                throw CLIError.invalidArgument("Invalid app bundle: \(targetURL.path)")
            }
            execURL = binURL
            print("Bundle: \(bundle.name) (\(bundle.bundleIdentifier)) v\(bundle.version) (\(bundle.buildVersion))")
        } else {
            execURL = targetURL
        }

        let parser = try MachOParser(url: execURL)
        print("Architectures: \(parser.architectures().joined(separator: ", "))")
        print("Platform: \(parser.platformType() ?? "Unknown")")
        print("Min OS: \(parser.minimumOSVersion() ?? "Unknown")")
        print("Encrypted: \(parser.isEncrypted())")
        print("Identifier: \(parser.signingIdentifier() ?? "none")")
        print("Team ID: \(parser.teamID() ?? "none")")
        if args.contains("--entitlements") || args.contains("-e") {
            print("Entitlements:\n\(parser.entitlementsXML() ?? "<none>")")
        }
    }

    static func handleRemoveSignature(args: [String]) throws {
        guard let target = args.first(where: { !$0.hasPrefix("-") }) else {
            throw CLIError.missingArgument("Usage: swsign remove-signature <binary>")
        }
        let url = URL(fileURLWithPath: target)
        let stripped = try MachOSigner.removeSignature(data: try Data(contentsOf: url))
        try stripped.write(to: url, options: .atomic)
        print("Removed code signature from \(url.path)")
    }

    static func handleProfile(args: [String]) throws {
        guard args.count >= 2 else {
            throw CLIError.missingArgument("Usage: swsign profile <dump|validate> <path>")
        }
        let action = args[0]
        let url = URL(fileURLWithPath: args[1])
        let profile = try ProvisioningProfile(fileURL: url)
        switch action {
        case "dump":
            print("Name: \(profile.name)")
            print("UUID: \(profile.uuid.uuidString)")
            print("Bundle ID: \(profile.bundleIdentifier)")
            print("Team: \(profile.teamName) (\(profile.teamIdentifier))")
            print("Expires: \(profile.expirationDate)")
            print("Devices: \(profile.deviceIDs.count)")
        case "validate":
            let expired = profile.expirationDate < Date()
            print(expired ? "Expired on \(profile.expirationDate)" : "Valid until \(profile.expirationDate)")
            if expired { throw CLIError.verificationFailed("Provisioning profile has expired") }
        default:
            throw CLIError.invalidArgument("Unknown profile action '\(action)'")
        }
    }

    static func handleArchive(args: [String]) throws {
        guard args.count >= 2 else {
            throw CLIError.missingArgument("Usage: swsign archive <unzip|zip> <input> [-o <output>]")
        }
        let action = args[0]
        let inputURL = URL(fileURLWithPath: args[1])
        var outputPath: String?
        if let idx = args.firstIndex(where: { $0 == "-o" || $0 == "--output" }), idx + 1 < args.count {
            outputPath = args[idx + 1]
        }

        switch action {
        case "unzip":
            let outURL = outputPath.map(URL.init(fileURLWithPath:))
                ?? inputURL.deletingLastPathComponent().appendingPathComponent(inputURL.deletingPathExtension().lastPathComponent)
            try FileManager.default.unzipArchive(at: inputURL, to: outURL)
            print("Extracted -> \(outURL.path)")
        case "zip":
            let outURL = outputPath.map(URL.init(fileURLWithPath:))
                ?? inputURL.deletingLastPathComponent().appendingPathComponent(inputURL.deletingPathExtension().lastPathComponent + ".ipa")
            if inputURL.pathExtension.lowercased() == "app" {
                _ = try FileManager.default.zipAppBundle(at: inputURL, to: outURL)
            } else {
                try FileManager.default.zipDirectory(at: inputURL, to: outURL)
            }
            print("Archived -> \(outURL.path)")
        default:
            throw CLIError.invalidArgument("Unknown archive action '\(action)'")
        }
    }

    static func handleCSR(args: [String]) throws {
        var name = "SWSign"
        var org = "SWSign"
        var outCSR: String?
        var outKey: String?
        var i = 0
        func nextVal() -> String? {
            guard i + 1 < args.count else { return nil }
            i += 1
            return args[i]
        }
        while i < args.count {
            switch args[i] {
            case "--name", "-n": name = nextVal() ?? name
            case "--org", "-o": org = nextVal() ?? org
            case "--output-csr", "-oc": outCSR = nextVal()
            case "--output-key", "-ok": outKey = nextVal()
            default: break
            }
            i += 1
        }
        guard let csrPath = outCSR, let keyPath = outKey else {
            throw CLIError.missingArgument("Usage: swsign csr create [--name <cn>] [--org <org>] --output-csr <req.csr> --output-key <private.key>")
        }
        let result = try CSRBuilder.generate(subject: CSRSubject(organization: org, commonName: name))
        try Data(result.csrPEM.utf8).write(to: URL(fileURLWithPath: csrPath), options: .atomic)
        try Data(result.privateKeyPEM.utf8).write(to: URL(fileURLWithPath: keyPath), options: .atomic)
        print("Generated CSR -> \(csrPath) and key -> \(keyPath)")
    }

    static func handleP12(args: [String]) throws {
        guard let action = args.first else {
            throw CLIError.missingArgument("Usage: swsign p12 <create|extract> ...")
        }
        var certPath: String?
        var keyPath: String?
        var inputPath: String?
        var password: String?
        var outputPath: String?
        var outCert: String?
        var outKey: String?

        var i = 1
        func nextVal() -> String? {
            guard i + 1 < args.count else { return nil }
            i += 1
            return args[i]
        }
        while i < args.count {
            switch args[i] {
            case "--cert", "-c": certPath = nextVal()
            case "--key", "-k": keyPath = nextVal()
            case "--input", "-i": inputPath = nextVal()
            case "--password", "-p": password = nextVal()
            case "--output", "-o": outputPath = nextVal()
            case "--output-cert", "-oc": outCert = nextVal()
            case "--output-key", "-ok": outKey = nextVal()
            default: break
            }
            i += 1
        }

        switch action {
        case "create":
            guard let certPath, let keyPath, let outputPath else {
                throw CLIError.missingArgument("Usage: swsign p12 create --cert <cert> --key <key> [--password <pwd>] --output <out.p12>")
            }
            let p12 = try PKCS12Parser.create(
                cert: try Data(contentsOf: URL(fileURLWithPath: certPath)),
                key: try Data(contentsOf: URL(fileURLWithPath: keyPath)),
                password: password
            )
            try p12.write(to: URL(fileURLWithPath: outputPath), options: .atomic)
            print("Created PKCS#12 -> \(outputPath)")
        case "extract":
            guard let inputPath, let outCert, let outKey else {
                throw CLIError.missingArgument("Usage: swsign p12 extract --input <in.p12> [--password <pwd>] --output-cert <cert.der> --output-key <key.der>")
            }
            let (cert, key) = try PKCS12Parser.extract(try Data(contentsOf: URL(fileURLWithPath: inputPath)), password: password)
            try cert.write(to: URL(fileURLWithPath: outCert), options: .atomic)
            try key.write(to: URL(fileURLWithPath: outKey), options: .atomic)
            print("Extracted cert -> \(outCert) and key -> \(outKey)")
        default:
            throw CLIError.invalidArgument("Unknown p12 action '\(action)'")
        }
    }

    static func handleAnisette(args: [String]) async throws {
        var serverURLStr: String?
        if let idx = args.firstIndex(where: { $0 == "--server" || $0 == "-u" }), idx + 1 < args.count {
            serverURLStr = args[idx + 1]
        } else {
            serverURLStr = args.first(where: { $0.hasPrefix("http://") || $0.hasPrefix("https://") })
        }
        guard let urlStr = serverURLStr, let serverURL = URL(string: urlStr) else {
            throw CLIError.missingArgument("Usage: swsign anisette --server <url>")
        }
        let manager = AnisetteDataManager(mode: .remote(server: serverURL))
        let (data, _) = try await manager.fetchAnisetteData(identifier: UUID())
        let headers = AnisetteHeadersDTO.toDictionary(from: data.toRequestHeaders())
        if args.contains("--json") || args.contains("-j") {
            let jsonData = try JSONSerialization.data(withJSONObject: headers, options: [.prettyPrinted, .sortedKeys])
            print(String(decoding: jsonData, as: UTF8.self))
        } else {
            for (k, v) in headers.sorted(by: { $0.key < $1.key }) {
                print("\(k): \(v)")
            }
        }
    }

    static func handleDev(args: [String]) async throws {
        guard let action = args.first else {
            throw CLIError.missingArgument("Usage: swsign dev <login|teams|devices|certs|appids|profiles>")
        }
        let portal = DeveloperPortal.shared

        switch action {
        case "login":
            var appleID: String?
            var password: String?
            var serverStr: String?
            var i = 1
            while i < args.count {
                switch args[i] {
                case "--apple-id", "-u": if i + 1 < args.count { i += 1; appleID = args[i] }
                case "--password", "-p": if i + 1 < args.count { i += 1; password = args[i] }
                case "--server", "-srv": if i + 1 < args.count { i += 1; serverStr = args[i] }
                default: break
                }
                i += 1
            }
            guard let id = appleID, !id.isEmpty else {
                throw CLIError.missingArgument("Usage: swsign dev login -u <apple_id> --server <anisette_url>")
            }
            guard let srv = serverStr, let srvURL = URL(string: srv) else {
                throw CLIError.missingArgument("Anisette server URL required (--server <url>)")
            }
            let pwd = password ?? readPassword(prompt: "Password for \(id): ")
            let (anisette, _) = try await AnisetteDataManager(mode: .remote(server: srvURL)).fetchAnisetteData(identifier: UUID())

            let auth = try await portal.authenticate(
                appleID: id,
                password: pwd,
                anisetteData: anisette,
                verificationHandler: { request in
                    switch request {
                    case .selectDeliveryMethod(_, _):
                        return .requestTrustedDevice
                    case .trustedDevice(let err):
                        if let err { print("Error: \(err)") }
                        let code = readPassword(prompt: "Enter 2FA code: ")
                        return code.isEmpty ? .cancel : .verificationCode(code)
                    case .sms(_, _, let err), .voice(_, _, let err):
                        if let err { print("Error: \(err)") }
                        let code = readPassword(prompt: "Enter verification code: ")
                        return code.isEmpty ? .cancel : .verificationCode(code)
                    }
                }
            )
            let teams = try await portal.fetchTeams(for: auth.account, session: auth.session)
            try SessionStore.save(StoredAccountSession(session: auth.session, selectedTeamID: teams.first?.identifier))
            print("Signed in as \(auth.account.appleID) (\(teams.count) team(s))")

        case "teams":
            let stored = try SessionStore.load()
            let account = try await portal.fetchAccount(session: stored.session)
            let teams = try await portal.fetchTeams(for: account, session: stored.session)
            for (idx, t) in teams.enumerated() {
                print("\(idx + 1). \(t.name) [\(t.identifier)] (\(t.type.displayName))")
            }

        case "certs", "devices", "appids", "profiles":
            let stored = try SessionStore.load()
            let account = try await portal.fetchAccount(session: stored.session)
            let teams = try await portal.fetchTeams(for: account, session: stored.session)
            guard let team = teams.first(where: { $0.identifier == stored.selectedTeamID }) ?? teams.first else {
                throw DeveloperPortalError.noTeams
            }
            switch action {
            case "certs":
                let certs = try await portal.fetchCertificates(for: team, session: stored.session)
                for c in certs { print("- \(c.name) (\(c.serialNumberHex))") }
            case "devices":
                let devs = try await portal.fetchDevices(for: team, session: stored.session)
                for d in devs { print("- \(d.name) [\(d.identifier)]") }
            case "appids":
                let ids = try await portal.fetchAppIDs(for: team, session: stored.session)
                for a in ids { print("- \(a.name) (\(a.bundleIdentifier)) [\(a.identifier)]") }
            default:
                let profs = try await portal.listProvisioningProfiles(for: team, session: stored.session)
                for p in profs { print("- \(p.name) (\(p.bundleIdentifier ?? "-"))") }
            }

        default:
            throw CLIError.invalidArgument("Unknown dev action '\(action)'")
        }
    }
}

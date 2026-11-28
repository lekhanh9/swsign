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
        fflush(nil)
        return readLine() ?? ""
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

import Foundation
import Crypto
import CryptoExtras
import GhostCode

/// Protocol for app bundle code signers backed by `GhostCode`.
public protocol CodeSignerAPI: Sendable {
    var team: Team { get }
    var keyStore: KeyStore { get }

    func signApp(at appURL: URL, provisioningProfiles profiles: [ProvisioningProfile], progress: Progress?) async throws
}

public extension CodeSignerAPI {
    func signApp(at appURL: URL, provisioningProfiles profiles: [ProvisioningProfile]) async throws {
        try await signApp(at: appURL, provisioningProfiles: profiles, progress: nil)
    }
}

/// Signs `.app` bundles, embedded `.appex` extensions, frameworks, and dylibs using `GhostCode`.
public struct AppBundleSigner: CodeSignerAPI, Sendable {
    public let team: Team
    public let keyStore: KeyStore

    public init(team: Team, keyStore: KeyStore) {
        self.team = team
        self.keyStore = keyStore
    }

    public func signApp(at appURL: URL, provisioningProfiles profiles: [ProvisioningProfile], progress: Progress? = nil) async throws {
        debugLog("[SWSign] AppBundleSigner.signApp called")
        verboseLog("[SWSign] URL: \(appURL.path), Profiles: \(profiles.map { "\($0.name) (\($0.bundleIdentifier))" })")

        guard let appBundle = AppBundle(fileURL: appURL) else {
            debugLog("[SWSign] AppBundleSigner.signApp error: Failed to parse AppBundle")
            throw SignerError.invalidApp(cause: "Failed to parse AppBundle at \(appURL.path)")
        }

        debugLog("[SWSign] AppBundleSigner.signApp started for \(appBundle.bundleIdentifier)")

        guard let certDER = keyStore.certificate.data, !certDER.isEmpty else {
            throw CertificateError.invalidData(cause: "Signing certificate DER data is missing")
        }

        let contentSigner = try Self.makeContentSigner(privateKeyData: keyStore.privateKey)
        let signer = GhostSigner()

        do {
            try signBundleRecursively(
                appBundle,
                profiles: profiles,
                signer: signer,
                certDER: certDER,
                subjectCommonName: keyStore.certificate.commonName,
                contentSigner: contentSigner,
                progress: progress
            )
            debugLog("[SWSign] AppBundleSigner.signApp completed successfully")
        } catch {
            debugLog("[SWSign] AppBundleSigner.signApp failed with error: \(error)")
            throw error
        }
    }

    private func signBundleRecursively(
        _ bundle: AppBundle,
        profiles: [ProvisioningProfile],
        signer: GhostSigner,
        certDER: Data,
        subjectCommonName: String?,
        contentSigner: @escaping PKCS7ContentSigner,
        progress: Progress?
    ) throws {
        guard let matchedProfile = matchProfile(for: bundle, in: profiles) else {
            debugLog("[SWSign] AppBundleSigner error: Missing provisioning profile for \(bundle.bundleIdentifier)")
            throw SignerError.missingProvisioningProfile(bundleIdentifier: bundle.bundleIdentifier)
        }

        let filteredEntitlements = try prepareEntitlements(for: bundle, profile: matchedProfile)
        let profileURL = bundle.fileURL.appendingPathComponent("embedded.mobileprovision")
        try matchedProfile.data.write(to: profileURL)

        // 1. Sign nested frameworks and dylibs inside Frameworks/
        try signFrameworksDirectory(
            bundle.fileURL.appendingPathComponent("Frameworks"),
            signer: signer,
            certDER: certDER,
            teamID: matchedProfile.teamIdentifier,
            subjectCommonName: subjectCommonName,
            contentSigner: contentSigner,
            progress: progress
        )

        // 2. Sign embedded .appex extensions bottom-up with each extension's own matched profile & entitlements
        for extBundle in bundle.appExtensions.sorted(by: { $0.bundleIdentifier < $1.bundleIdentifier }) {
            try signBundleRecursively(
                extBundle,
                profiles: profiles,
                signer: signer,
                certDER: certDER,
                subjectCommonName: subjectCommonName,
                contentSigner: contentSigner,
                progress: progress
            )
        }

        // 3. Seal _CodeSignature/CodeResources and sign main bundle executable
        guard let executableURL = bundle.executableURL,
              FileManager.default.fileExists(atPath: executableURL.path) else {
            throw SignerError.invalidApp(cause: "Missing executable binary for \(bundle.bundleIdentifier)")
        }

        let execName = executableURL.lastPathComponent
        let codeResourcesData = try BundleSealer.generateCodeResources(
            for: bundle.fileURL,
            executableName: execName,
            writeToBundle: true,
            sealNestedBundles: true
        )
        let infoPlistData = try? Data(contentsOf: bundle.infoPlistURL)

        verboseLog("[SWSign] Signing bundle executable: \(executableURL.path) [\(bundle.bundleIdentifier)]")
        var exeData = try Data(contentsOf: executableURL)
        try signer.sign(
            binaryData: &exeData,
            identifier: bundle.bundleIdentifier,
            entitlements: filteredEntitlements,
            rawCertificate: certDER,
            infoPlistData: infoPlistData,
            resourceDirData: codeResourcesData,
            teamID: matchedProfile.teamIdentifier,
            subjectCommonName: subjectCommonName,
            contentSigner: contentSigner
        )
        try exeData.write(to: executableURL)
        progress?.completedUnitCount += 1
    }

    /// Recursively signs `.framework` bundles and standalone `.dylib` libraries inside `Frameworks/`.
    private func signFrameworksDirectory(
        _ frameworksURL: URL,
        signer: GhostSigner,
        certDER: Data,
        teamID: String,
        subjectCommonName: String?,
        contentSigner: @escaping PKCS7ContentSigner,
        progress: Progress?
    ) throws {
        let fm = FileManager.default
        guard fm.fileExists(atPath: frameworksURL.path),
              let items = try? fm.contentsOfDirectory(
                  at: frameworksURL,
                  includingPropertiesForKeys: nil,
                  options: [.skipsHiddenFiles]
              ) else {
            return
        }

        for item in items.sorted(by: { $0.lastPathComponent < $1.lastPathComponent }) {
            let ext = item.pathExtension.lowercased()
            if ext == "framework" {
                let defaultName = item.deletingPathExtension().lastPathComponent
                let currentVersionURL = item.appendingPathComponent("Versions/Current")
                let bundleRoot = fm.fileExists(atPath: currentVersionURL.path)
                    ? currentVersionURL.resolvingSymlinksInPath()
                    : item

                try signFrameworksDirectory(
                    bundleRoot.appendingPathComponent("Frameworks"),
                    signer: signer,
                    certDER: certDER,
                    teamID: teamID,
                    subjectCommonName: subjectCommonName,
                    contentSigner: contentSigner,
                    progress: progress
                )

                var fwBundleID = defaultName
                var fwExecName = defaultName
                var fwInfoPlistData: Data? = nil

                for plistCandidate in [
                    bundleRoot.appendingPathComponent("Info.plist"),
                    bundleRoot.appendingPathComponent("Resources/Info.plist")
                ] {
                    if let data = try? Data(contentsOf: plistCandidate) {
                        fwInfoPlistData = data
                        if let plist = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil) as? [String: Any] {
                            if let id = plist["CFBundleIdentifier"] as? String, !id.isEmpty {
                                fwBundleID = id
                            }
                            if let exe = plist["CFBundleExecutable"] as? String, !exe.isEmpty {
                                fwExecName = exe
                            }
                        }
                        break
                    }
                }

                let fwExecURL = bundleRoot.appendingPathComponent(fwExecName)
                guard fm.fileExists(atPath: fwExecURL.path) else {
                    continue
                }

                let fwCodeResources = try BundleSealer.generateCodeResources(
                    for: bundleRoot,
                    executableName: fwExecName,
                    writeToBundle: true,
                    sealNestedBundles: true
                )

                verboseLog("[SWSign] Signing framework bundle: \(bundleRoot.path) [\(fwBundleID)]")
                var fwData = try Data(contentsOf: fwExecURL)
                try signer.sign(
                    binaryData: &fwData,
                    identifier: fwBundleID,
                    entitlements: nil,
                    rawCertificate: certDER,
                    infoPlistData: fwInfoPlistData,
                    resourceDirData: fwCodeResources,
                    teamID: teamID,
                    subjectCommonName: subjectCommonName,
                    contentSigner: contentSigner
                )
                try fwData.write(to: fwExecURL)
                progress?.completedUnitCount += 1
            } else if ext == "dylib" {
                let dylibName = item.deletingPathExtension().lastPathComponent
                verboseLog("[SWSign] Signing dylib: \(item.path)")
                try signer.sign(
                    binaryURL: item,
                    identifier: dylibName,
                    entitlements: nil,
                    rawCertificate: certDER,
                    teamID: teamID,
                    subjectCommonName: subjectCommonName,
                    contentSigner: contentSigner
                )
                progress?.completedUnitCount += 1
            }
        }
    }

    private func matchProfile(for app: AppBundle, in profiles: [ProvisioningProfile]) -> ProvisioningProfile? {
        if let exact = profiles.first(where: { $0.bundleIdentifier == app.bundleIdentifier }) {
            return exact
        }
        return profiles.first
    }

    private func prepareEntitlements(for app: AppBundle, profile: ProvisioningProfile) throws -> [String: Any] {
        verboseLog("[SWSign] AppBundleSigner.prepareEntitlements for: \(app.bundleIdentifier)")

        var filtered = profile.entitlements
        let applicationEntitlements = app.entitlements

        for (key, _) in filtered {
            if let applicationValue = applicationEntitlements[key] {
                if key == "keychain-access-groups" {
                    guard let groups = applicationValue as? [String] else {
                        continue
                    }
                    filtered[key] = try groups.map { group in
                        guard let separator = group.firstIndex(of: ".") else {
                            throw SignerError.invalidApp(cause: "The keychain access group '\(group)' does not contain a Team ID prefix.")
                        }
                        return profile.teamIdentifier + group[separator...]
                    }
                }
            } else if key != "application-identifier"
                && key != "com.apple.developer.team-identifier"
                && key != "get-task-allow"
            {
                filtered.removeValue(forKey: key)
            }
        }

        return filtered.reduce(into: [String: Any]()) { partialResult, entry in
            partialResult[entry.key] = entry.value
        }
    }

    private static func makeContentSigner(privateKeyData: Data) throws -> PKCS7ContentSigner {
        if let rsaKey = try? PKCS12Parser.loadRSAPrivateKey(from: privateKeyData) {
            return { attributes in
                let digest = SHA256.hash(data: attributes)
                let signature = try rsaKey.signature(for: digest, padding: .insecurePKCS1v1_5)
                return signature.rawRepresentation
            }
        }

        let ecKey = try loadECPrivateKey(from: privateKeyData)
        return { attributes in
            // P256.signature(for: Data) hashes the message with SHA-256 itself. GhostCode
            // supplies the raw CMS authenticated attributes here, so pre-hashing would
            // produce an invalid double-hashed ECDSA signature that iOS rejects at install.
            let signature = try ecKey.signature(for: attributes)
            return signature.derRepresentation
        }
    }

    private static func loadECPrivateKey(from keyData: Data) throws -> P256.Signing.PrivateKey {
        if let pem = String(data: keyData, encoding: .utf8), pem.contains("-----BEGIN ") {
            if let key = try? P256.Signing.PrivateKey(pemRepresentation: pem) {
                return key
            }
            if let der = ASN1Helper.decodePEM(pem) {
                return try loadECPrivateKey(from: der)
            }
        }
        if let key = try? P256.Signing.PrivateKey(derRepresentation: keyData) {
            return key
        }
        if let key = try? P256.Signing.PrivateKey(x963Representation: keyData) {
            return key
        }
        if let key = try? P256.Signing.PrivateKey(rawRepresentation: keyData) {
            return key
        }
        throw CertificateError.invalidData(cause: "Unsupported private key format for ECDSA code signing")
    }
}

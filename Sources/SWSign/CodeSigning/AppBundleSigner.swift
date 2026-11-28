import Foundation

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

public struct AppBundleSigner: CodeSignerAPI, Sendable {
    public let team: Team
    public let keyStore: KeyStore

    public init(team: Team, keyStore: KeyStore) {
        self.team = team
        self.keyStore = keyStore
    }

    public func signApp(
        at appURL: URL,
        provisioningProfiles profiles: [ProvisioningProfile],
        progress: Progress? = nil
    ) async throws {
        let identity = try SigningIdentity(keyStore: keyStore)
        try Self.signBundleHierarchy(
            at: appURL,
            provisioningProfiles: profiles,
            identity: identity,
            teamIdentifier: team.identifier,
            progress: progress
        )
    }

    public static func signAdHoc(at bundleOrBinaryURL: URL) throws {
        var isDir: ObjCBool = false
        guard FileManager.default.fileExists(atPath: bundleOrBinaryURL.path, isDirectory: &isDir) else {
            throw SignerError.missingAppBundle(path: bundleOrBinaryURL.path)
        }
        if isDir.boolValue {
            try signBundleHierarchy(
                at: bundleOrBinaryURL,
                provisioningProfiles: [],
                identity: nil,
                teamIdentifier: nil,
                progress: nil
            )
        } else {
            let data = try Data(contentsOf: bundleOrBinaryURL)
            let signed = try MachOSigner(
                binaryData: data,
                bundleIdentifier: bundleOrBinaryURL.deletingPathExtension().lastPathComponent,
                identity: nil
            ).sign()
            try signed.write(to: bundleOrBinaryURL, options: .atomic)
        }
    }

    public static func signBundleHierarchy(
        at bundleURL: URL,
        provisioningProfiles: [ProvisioningProfile],
        identity: SigningIdentity?,
        teamIdentifier: String?,
        overrideBundleID: String? = nil,
        overrideEntitlementsXML: String? = nil,
        progress: Progress? = nil
    ) throws {
        let fm = FileManager.default
        guard let info = try? InfoPlistParser(bundleURL: bundleURL) else {
            throw SignerError.missingInfoPlist(path: bundleURL.path)
        }

        if let overrideBundleID, !overrideBundleID.isEmpty {
            var mutable = info
            mutable.set(value: overrideBundleID, for: "CFBundleIdentifier")
            try mutable.write(to: InfoPlistParser.resolveInfoPlistURL(for: bundleURL))
        }

        let refreshedInfo = try InfoPlistParser(bundleURL: bundleURL)
        guard let bundleID = refreshedInfo.bundleIdentifier else {
            throw SignerError.invalidApp(cause: "Missing CFBundleIdentifier in \(bundleURL.lastPathComponent)")
        }

        // 1. Sign nested frameworks, plugins, and dylibs bottom-up first
        try signNestedBinaries(in: bundleURL, identity: identity, teamIdentifier: teamIdentifier, provisioningProfiles: provisioningProfiles, progress: progress)

        // 2. Resolve profile & entitlements for this bundle (.app or .appex)
        var entitlementsXML: String? = overrideEntitlementsXML
        let ext = bundleURL.pathExtension.lowercased()
        if (ext == "app" || ext == "appex"), !provisioningProfiles.isEmpty {
            let matched = provisioningProfiles.first(where: { $0.bundleIdentifier == bundleID }) ?? provisioningProfiles.first
            guard let profile = matched else {
                throw SignerError.missingProvisioningProfile(bundleIdentifier: bundleID)
            }
            let currentEntitlements = (try? MachOParser.entitlements(at: bundleURL)).flatMap {
                try? PropertyListSerialization.propertyList(from: Data($0.utf8), format: nil) as? [String: any Sendable]
            } ?? [:]

            var filtered = profile.entitlements
            for (key, _) in filtered {
                if let appVal = currentEntitlements[key] {
                    if key == "keychain-access-groups", let groups = appVal as? [String] {
                        filtered[key] = try groups.map { group in
                            guard let dot = group.firstIndex(of: ".") else {
                                throw SignerError.invalidApp(cause: "Keychain access group '\(group)' lacks Team ID prefix")
                            }
                            return profile.teamIdentifier + group[dot...]
                        }
                    }
                } else if key != "application-identifier" &&
                          key != "com.apple.developer.team-identifier" &&
                          key != "get-task-allow" {
                    filtered.removeValue(forKey: key)
                }
            }
            let plistData = try PropertyListSerialization.data(fromPropertyList: filtered, format: .xml, options: 0)
            entitlementsXML = String(data: plistData, encoding: .utf8)

            let embeddedProfileURL = bundleURL.appendingPathComponent("embedded.mobileprovision")
            try profile.data.write(to: embeddedProfileURL, options: .atomic)
        } else if entitlementsXML == nil {
            entitlementsXML = try? MachOParser.entitlements(at: bundleURL)
        }

        // 3. Generate _CodeSignature/CodeResources
        let execName = refreshedInfo.executableName
        let codeResourcesData = try CodeResourcesBuilder.write(to: bundleURL, executableName: execName)
        let infoPlistURL = InfoPlistParser.resolveInfoPlistURL(for: bundleURL)
        let infoPlistData = try Data(contentsOf: infoPlistURL)

        // 4. Sign main executable
        if let execName {
            let execURL = bundleURL.appendingPathComponent(execName)
            let fallbackMacExecURL = bundleURL.appendingPathComponent("Contents/MacOS/\(execName)")
            let targetExec = fm.fileExists(atPath: execURL.path) ? execURL : fallbackMacExecURL
            if fm.fileExists(atPath: targetExec.path) {
                let rawBinary = try Data(contentsOf: targetExec)
                let signedBinary = try MachOSigner(
                    binaryData: rawBinary,
                    bundleIdentifier: bundleID,
                    teamIdentifier: teamIdentifier,
                    entitlementsXML: entitlementsXML,
                    infoPlistData: infoPlistData,
                    codeResourcesData: codeResourcesData,
                    identity: identity
                ).sign()
                try signedBinary.write(to: targetExec, options: .atomic)
                progress?.completedUnitCount += 1
            }
        }
    }

    private static func signNestedBinaries(
        in bundleURL: URL,
        identity: SigningIdentity?,
        teamIdentifier: String?,
        provisioningProfiles: [ProvisioningProfile],
        progress: Progress?
    ) throws {
        let fm = FileManager.default
        let nestedDirs = ["PlugIns", "Extensions", "Frameworks"]
        for dirName in nestedDirs {
            let dirURL = bundleURL.appendingPathComponent(dirName)
            guard let items = try? fm.contentsOfDirectory(at: dirURL, includingPropertiesForKeys: nil, options: [.skipsHiddenFiles]) else {
                continue
            }
            for item in items {
                let ext = item.pathExtension.lowercased()
                if ext == "appex" || ext == "framework" || ext == "bundle" || ext == "xpc" {
                    try signBundleHierarchy(
                        at: item,
                        provisioningProfiles: provisioningProfiles,
                        identity: identity,
                        teamIdentifier: teamIdentifier,
                        progress: progress
                    )
                } else if ext == "dylib" || ext == "so" {
                    let raw = try Data(contentsOf: item)
                    let signed = try MachOSigner(
                        binaryData: raw,
                        bundleIdentifier: item.deletingPathExtension().lastPathComponent,
                        teamIdentifier: teamIdentifier,
                        identity: identity
                    ).sign()
                    try signed.write(to: item, options: .atomic)
                    progress?.completedUnitCount += 1
                }
            }
        }
    }
}

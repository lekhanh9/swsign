import Foundation
import CodeSignKit

/// Protocol for app bundle code signers backed by `CodeSignKit`.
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

/// Signs `.app` bundles, embedded `.appex` extensions, frameworks, and dylibs using `CodeSignKit`.
public struct AppBundleSigner: CodeSignerAPI, Sendable {
    public let team: Team
    public let keyStore: KeyStore

    private enum SigningTargetType: CustomStringConvertible {
        case mainAppBundleDirectory
        case mainAppExecutable
        case appExtensionBundle(identifier: String)
        case appExtensionExecutable(identifier: String)
        case framework
        case dylib
        case unmatched

        var description: String {
            switch self {
            case .mainAppBundleDirectory: return ".mainAppBundleDirectory"
            case .mainAppExecutable: return ".mainAppExecutable"
            case .appExtensionBundle(let id): return ".appExtensionBundle('\(id)')"
            case .appExtensionExecutable(let id): return ".appExtensionExecutable('\(id)')"
            case .framework: return ".framework"
            case .dylib: return ".dylib"
            case .unmatched: return ".unmatched"
            }
        }
    }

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

        func profile(for app: AppBundle) -> ProvisioningProfile? {
            if let exact = profiles.first(where: { $0.bundleIdentifier == app.bundleIdentifier }) {
                return exact
            }
            return profiles.first
        }

        var entitlementsByURL: [URL: String] = [:]

        func prepare(_ app: AppBundle) throws {
            verboseLog("[SWSign] AppBundleSigner.prepare started for: \(app.bundleIdentifier)")

            guard let matchedProfile = profile(for: app) else {
                debugLog("[SWSign] AppBundleSigner.prepare error: Missing provisioning profile for \(app.bundleIdentifier)")
                throw SignerError.missingProvisioningProfile(bundleIdentifier: app.bundleIdentifier)
            }

            var filteredEntitlements = matchedProfile.entitlements
            let applicationEntitlements = app.entitlements

            for (key, _) in filteredEntitlements {
                if let applicationValue = applicationEntitlements[key] {
                    if key == "keychain-access-groups" {
                        guard let groups = applicationValue as? [String] else {
                            continue
                        }
                        filteredEntitlements[key] = try groups.map { group in
                            guard let separator = group.firstIndex(of: ".") else {
                                throw SignerError.invalidApp(cause: "The keychain access group '\(group)' does not contain a Team ID prefix.")
                            }
                            return matchedProfile.teamIdentifier + group[separator...]
                        }
                    }
                } else if key != "application-identifier"
                    && key != "com.apple.developer.team-identifier"
                    && key != "get-task-allow"
                {
                    filteredEntitlements.removeValue(forKey: key)
                }
            }

            let plist = try PropertyListSerialization.data(
                fromPropertyList: filteredEntitlements,
                format: .xml,
                options: 0
            )
            guard let xmlString = String(data: plist, encoding: .utf8) else {
                throw SignerError.unknown(cause: "Failed to convert plist data to XML string")
            }

            entitlementsByURL[app.fileURL.resolvingSymlinksInPath()] = xmlString

            let profileURL = app.fileURL.appendingPathComponent("embedded.mobileprovision")
            try matchedProfile.data.write(to: profileURL)
        }

        do {
            try prepare(appBundle)
            for ext in appBundle.appExtensions {
                try prepare(ext)
            }

            let keyData = try keyStore.exportP12()
            let extensions = Array(appBundle.appExtensions)

            try CodeSigner.sign(
                appPath: appBundle.fileURL.path,
                keyData: keyData,
                entitlementProvider: { path in
                    let normPath = path.trimmingCharacters(in: .whitespacesAndNewlines)
                    let appResolved = appBundle.fileURL.resolvingSymlinksInPath()
                    let (targetType, xml) = Self.resolveEntitlements(
                        normPath: normPath,
                        appURL: appBundle.fileURL,
                        appResolved: appResolved,
                        extensions: extensions,
                        entitlementsByURL: entitlementsByURL
                    )
                    let xmlStatus = xml.isEmpty ? "none" : "present (\(xml.count) bytes)"
                    verboseLog("[SWSign] AppBundleSigner entitlementProvider queried path: '\(path)' [Type: \(targetType)], xml: \(xmlStatus)")
                    return xml
                },
                progress: {
                    progress?.completedUnitCount += 1
                }
            )

            debugLog("[SWSign] AppBundleSigner.signApp completed successfully")
        } catch {
            debugLog("[SWSign] AppBundleSigner.signApp failed with error: \(error)")
            throw error
        }
    }

    private static func resolveEntitlements(
        normPath: String,
        appURL: URL,
        appResolved: URL,
        extensions: [AppBundle],
        entitlementsByURL: [URL: String]
    ) -> (SigningTargetType, String) {
        if normPath.isEmpty {
            return (.mainAppBundleDirectory, entitlementsByURL[appResolved] ?? "")
        }

        let url = normPath.hasPrefix("/") ? URL(fileURLWithPath: normPath) : appURL.appendingPathComponent(normPath)
        let resolved = url.resolvingSymlinksInPath()

        if resolved == appResolved {
            return (.mainAppBundleDirectory, entitlementsByURL[appResolved] ?? "")
        }
        if let matchedExt = extensions.first(where: { ext in
            let extResolved = ext.fileURL.resolvingSymlinksInPath()
            return resolved == extResolved
                || resolved.path.hasPrefix(extResolved.path + "/")
                || resolved.lastPathComponent == extResolved.lastPathComponent
                || resolved.deletingPathExtension().lastPathComponent == extResolved.deletingPathExtension().lastPathComponent
        }) {
            let extResolved = matchedExt.fileURL.resolvingSymlinksInPath()
            let type: SigningTargetType = resolved == extResolved
                ? .appExtensionBundle(identifier: matchedExt.bundleIdentifier)
                : .appExtensionExecutable(identifier: matchedExt.bundleIdentifier)
            return (type, entitlementsByURL[extResolved] ?? "")
        }
        if resolved.pathExtension.lowercased() == "framework" || resolved.path.contains(".framework") {
            return (.framework, "")
        }
        if resolved.pathExtension.lowercased() == "dylib" || resolved.lastPathComponent.hasSuffix(".dylib") {
            return (.dylib, "")
        }
        if resolved.deletingLastPathComponent() == appResolved || resolved.path.hasPrefix(appResolved.path + "/") {
            return (.mainAppExecutable, entitlementsByURL[appResolved] ?? "")
        }
        return (.unmatched, "")
    }
}

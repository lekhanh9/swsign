import Foundation
import CodeSignKit

public struct AppBundle: Sendable, Identifiable, Hashable, Equatable {
    public var id: String { bundleIdentifier }

    public let name: String
    public let bundleIdentifier: String
    public let version: String
    public let buildVersion: String
#if canImport(Darwin)
    public let minimumiOSVersion: OperatingSystemVersion
#else
    public let minimumiOSVersion: OSVersion
#endif
    public let supportedDeviceTypes: DeviceType
    public let fileURL: URL
    public let iconName: String?
    public let provisioningProfile: ProvisioningProfile?
    public let infoPlist: [String: any Sendable]

    public var hasPrivateEntitlements: Bool = false

    public var profileEntitlements: [String: any Sendable]? {
        provisioningProfile?.entitlements
    }

    public var isExtension: Bool {
        fileURL.pathExtension.lowercased() == "appex"
    }

    public var infoPlistURL: URL {
        InfoPlistParser.resolveInfoPlistURL(for: fileURL)
    }

    public var executableName: String? {
        infoPlist["CFBundleExecutable"] as? String
    }

    public var executableURL: URL? {
        guard let execName = executableName else { return nil }
        let direct = fileURL.appendingPathComponent(execName)
        if FileManager.default.fileExists(atPath: direct.path) { return direct }
        return fileURL.appendingPathComponent("Contents/MacOS/\(execName)")
    }

    public var appExtensions: Set<AppBundle> {
        let pluginsURL = fileURL.appendingPathComponent("PlugIns")
        guard let contents = try? FileManager.default.contentsOfDirectory(
            at: pluginsURL,
            includingPropertiesForKeys: nil,
            options: [.skipsHiddenFiles]
        ) else {
            return []
        }
        let exts = contents
            .filter { $0.pathExtension.lowercased() == "appex" }
            .compactMap { AppBundle(fileURL: $0) }
        return Set(exts)
    }

    public var entitlementsString: String {
        (try? MachOParser.entitlements(at: fileURL)) ?? ""
    }

    public var entitlements: [String: any Sendable] {
        let xml = entitlementsString
        if !xml.isEmpty,
           let data = xml.data(using: .utf8),
           let plist = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil) as? [String: any Sendable] {
            return plist
        }
        return provisioningProfile?.entitlements ?? [:]
    }

    public var iconURL: URL? {
        guard let iconName else { return nil }
        let candidates = [
            fileURL.appendingPathComponent("\(iconName)@3x.png"),
            fileURL.appendingPathComponent("\(iconName)@2x.png"),
            fileURL.appendingPathComponent("\(iconName).png"),
            fileURL.appendingPathComponent(iconName)
        ]
        return candidates.first { FileManager.default.fileExists(atPath: $0.path) }
    }

    public init?(fileURL: URL) {
        guard let parser = try? InfoPlistParser(bundleURL: fileURL),
              let bundleIdentifier = parser.bundleIdentifier else {
            return nil
        }

        let name = parser.displayName
            ?? parser.bundleName
            ?? fileURL.deletingPathExtension().lastPathComponent
        let profileURL = fileURL.appendingPathComponent("embedded.mobileprovision")

        self.fileURL = fileURL
        self.name = name
        self.bundleIdentifier = bundleIdentifier
        self.version = parser.shortVersionString ?? "1.0"
        self.buildVersion = parser.buildVersion ?? "1"
#if canImport(Darwin)
        let osVer = parser.operatingSystemVersion
        self.minimumiOSVersion = OperatingSystemVersion(
            majorVersion: osVer.majorVersion,
            minorVersion: osVer.minorVersion,
            patchVersion: osVer.patchVersion
        )
#else
        self.minimumiOSVersion = parser.operatingSystemVersion
#endif
        self.supportedDeviceTypes = parser.supportedDeviceTypes
        self.iconName = parser.primaryIconName
        self.provisioningProfile = try? ProvisioningProfile(fileURL: profileURL)
        self.infoPlist = parser.rawDictionary
    }

    public static func == (lhs: AppBundle, rhs: AppBundle) -> Bool {
        lhs.bundleIdentifier == rhs.bundleIdentifier && lhs.fileURL == rhs.fileURL
    }

    public func hash(into hasher: inout Hasher) {
        hasher.combine(bundleIdentifier)
        hasher.combine(fileURL)
    }
}

import Foundation

public struct AppBundle: Sendable, Identifiable, Hashable, Equatable {
    public var id: String { bundleIdentifier }

    public let name: String
    public let bundleIdentifier: String
    public let version: String
    public let buildVersion: String
    public let minimumiOSVersion: OSVersion
    public let supportedDeviceTypes: DeviceType
    public let fileURL: URL
    public let provisioningProfile: ProvisioningProfile?
    public let infoPlist: [String: any Sendable]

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
        guard !entitlementsString.isEmpty,
              let data = entitlementsString.data(using: .utf8),
              let plist = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil) as? [String: any Sendable] else {
            return [:]
        }
        return plist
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
        self.minimumiOSVersion = parser.operatingSystemVersion
        self.supportedDeviceTypes = parser.supportedDeviceTypes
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

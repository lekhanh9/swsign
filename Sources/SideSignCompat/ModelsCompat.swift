import CodeSignKit
import Foundation

public struct DeviceData: Sendable, Codable, Equatable {
    public let identifier: UUID
    public let adiBlob: Data
    public let machineID: String?
    public let localUserID: String?

    public init(identifier: UUID, adiBlob: Data, machineID: String? = nil, localUserID: String? = nil) {
        self.identifier = identifier
        self.adiBlob = adiBlob
        self.machineID = machineID
        self.localUserID = localUserID
    }
}

public extension AnisetteData {
    var deviceUniqueIdentifier: String {
        get { deviceID }
        set { deviceID = newValue }
    }

    var deviceDescription: String {
        get { clientInfo }
        set { clientInfo = newValue }
    }

    var deviceSerialNumber: String {
        get { serialNumber }
        set { serialNumber = newValue }
    }
}

public extension Feature {
    static let increasedMemoryLimit: Feature = "increasedMemoryLimit"
    static let extendedVirtualAddressing: Feature = "extendedVirtualAddressing"
    static let increasedDebuggingMemoryLimit: Feature = "increasedDebuggingMemoryLimit"

    static let freeFeatures: Set<Feature> = [.appGroups, .interAppAudio]
    static let paidFeatures: Set<Feature> = [
        .appGroups, .interAppAudio, .gameCenter, .inAppPurchase, .pushNotifications,
        .associatedDomains, .dataProtection, .siri, .applePay, .vpn,
        .networkExtensions, .multipath, .hotspot, .nfc, .classKit,
        .autoFillCredentialProvider, .accessWiFiInformation, .wirelessAccessoryConfiguration,
        .increasedMemoryLimit, .extendedVirtualAddressing, .increasedDebuggingMemoryLimit
    ]

    init?(entitlement: Entitlement) {
        switch entitlement {
        case .appGroups: self = .appGroups
        case .interAppAudio: self = .interAppAudio
        case .associatedDomains: self = .associatedDomains
        case .dataProtection: self = .dataProtection
        case .siri: self = .siri
        case .applePay: self = .applePay
        case .vpn: self = .vpn
        case .networkExtensions: self = .networkExtensions
        case .multipath: self = .multipath
        case .hotspot: self = .hotspot
        case .nfc: self = .nfc
        case .classKit: self = .classKit
        case .autoFillCredentialProvider: self = .autoFillCredentialProvider
        case .accessWiFiInformation: self = .accessWiFiInformation
        case .wirelessAccessoryConfiguration: self = .wirelessAccessoryConfiguration
        case .increasedMemoryLimit: self = .increasedMemoryLimit
        case .extendedVirtualAddressing: self = .extendedVirtualAddressing
        case .increasedDebuggingMemoryLimit: self = .increasedDebuggingMemoryLimit
        case .pushNotifications: self = .pushNotifications
        case .gameCenter: self = .gameCenter
        case .inAppPurchase: self = .inAppPurchase
        default: return nil
        }
    }
}


public extension AppBundle {
    var bundle: Bundle {
        Bundle(url: fileURL) ?? .main
    }

    func dumpMachOInfo() -> String {
        guard let executableURL = self.executableURL else {
            return "[SideSign] Executable binary not found for \(fileURL.lastPathComponent)"
        }
        guard let parser = try? MachOParser(url: executableURL) else {
            return "[SideSign] MachOParser failed to load \(executableURL.lastPathComponent)"
        }

        var info = "--- Mach-O Binary Info: \(executableURL.lastPathComponent) ---\n"
        info += "Path: \(fileURL.path)\n"
        info += "Architectures: \(parser.architectures().joined(separator: ", "))\n"
        if let platform = parser.platformType() {
            info += "Platform: \(platform)\n"
        }
        if let minOS = parser.minimumOSVersion() {
            info += "Min OS Version: \(minOS)\n"
        }
        info += "Encrypted (DRM): \(parser.isEncrypted() ? "Yes" : "No")\n"
        if let teamID = parser.teamID() {
            info += "Team ID: \(teamID)\n"
        }

        let certs = parser.certificates()
        if !certs.isEmpty {
            info += "Certificates (\(certs.count)):\n"
            for (index, cert) in certs.enumerated() {
                let subject = X509Certificate(data: cert)?.name ?? "Certificate \(index + 1) (\(cert.count) bytes)"
                info += "  [\(index)] \(subject)\n"
            }
        }

        let libs = parser.linkedLibraries()
        if !libs.isEmpty {
            info += "Linked Libraries (\(libs.count)):\n"
            for lib in libs {
                info += "  - \(lib)\n"
            }
        }

        let segs = parser.segments()
        if !segs.isEmpty {
            info += "Segments (\(segs.count)):\n"
            for seg in segs {
                info += "  - \(seg.name) (offset: \(seg.offset), size: \(seg.size))\n"
            }
        }

        info += "----------------------------------------"
        return info
    }

    func writeInfoPlist(_ plist: [String: any Sendable]) throws {
        try InfoPlistParser(dictionary: plist).write(to: infoPlistURL)
    }

    func updateInfoPlist(with plist: [String: any Sendable], deep: Bool = true) throws {
        var parser = try InfoPlistParser(plistURL: infoPlistURL)
        parser.merge(plist, deep: deep)
        try parser.write(to: infoPlistURL)
    }

    var allEntitlements: [String: [String: any Sendable]] {
        var map: [String: [String: any Sendable]] = [bundleIdentifier: entitlements]
        for ext in appExtensions {
            map[ext.bundleIdentifier] = ext.entitlements
        }
        return map
    }

    var allAppBundles: [AppBundle] {
        [self] + Array(appExtensions).sorted { $0.bundleIdentifier.localizedCaseInsensitiveCompare($1.bundleIdentifier) == .orderedAscending }
    }

    func appExtension(withBundleIdentifier id: String) -> AppBundle? {
        appExtensions.first { $0.bundleIdentifier == id }
    }

    func appBundle(withBundleIdentifier id: String) -> AppBundle? {
        if bundleIdentifier == id {
            return self
        }
        return appExtension(withBundleIdentifier: id)
    }

    func entitlements(for bundleIdentifier: String) -> [String: any Sendable]? {
        allEntitlements[bundleIdentifier]
    }
}

public extension ListedProvisioningProfile {
    var profileType: ProfileType? {
        if let type, let parsed = ProfileType(argument: type) {
            return parsed
        }
        if let platform, let parsed = ProfileType(argument: platform) {
            return parsed
        }
        guard let type else { return nil }
        return ProfileType(rawValue: type)
    }
}

public extension ProfileType {
    var displayName: String {
        switch self {
        case .iOS:          return "iOS App Development (ios)"
        case .tvOS:         return "tvOS App Development (tvos)"
        case .macOS:        return "macOS App Development (mac)"
        case .visionOS:     return "visionOS App Development (visionos)"
        case .driverKit:    return "DriverKit App Development (driverkit)"
        case .adHoc:        return "Ad Hoc (adhoc)"
        case .tvOSAdHoc:    return "tvOS Ad Hoc (tvos-adhoc)"
        case .appStore:     return "App Store Connect (appstore)"
        case .tvOSAppStore: return "tvOS App Store Connect (tvos-appstore)"
        case .macAppStore:  return "Mac App Store Connect (mac-appstore)"
        case .developerID:  return "Developer ID (developer-id)"
        default:            return rawValue
        }
    }
}

public extension TeamType {
    var allowedEntitlements: Set<Entitlement>? {
        switch self {
        case .free:
            return Entitlement.freeEntitlements
        case .individual, .organization:
            return Entitlement.paidEntitlements
        case .unknown:
            return nil
        }
    }

    var allowedFeatures: Set<Feature>? {
        switch self {
        case .free:
            return Feature.freeFeatures
        case .individual, .organization:
            return Feature.paidFeatures
        case .unknown:
            return nil
        }
    }

    var isPaid: Bool {
        self != .free && self != .unknown
    }
}

public extension Team {
    var isPaid: Bool {
        type.isPaid
    }
}

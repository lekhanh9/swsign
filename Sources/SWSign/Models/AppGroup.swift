import Foundation

public struct AppGroup: Sendable, Codable, Equatable, Hashable, Identifiable {
    public var id: String { identifier }
    public var identifier: String
    public var name: String
    public var groupID: String

    public init(name: String, identifier: String, groupID: String) {
        self.name = name
        self.identifier = identifier
        self.groupID = groupID
    }

    enum CodingKeys: String, CodingKey {
        case name
        case identifier
        case groupID = "applicationGroup"
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.name = try container.decodeIfPresent(String.self, forKey: .name) ?? ""
        self.identifier = try container.decodeIfPresent(String.self, forKey: .identifier) ?? ""
        self.groupID = try container.decodeIfPresent(String.self, forKey: .groupID) ?? ""
    }
}

public struct AuthDevice: Sendable, Codable, Equatable, Identifiable {
    public let id: String
    public let name: String
    public let model: String?
    public let modelDisplayName: String?
    public let osVersion: String?
    public let serialNumber: String?
    public let isCurrentDevice: Bool

    public init(
        id: String,
        name: String,
        model: String? = nil,
        modelDisplayName: String? = nil,
        osVersion: String? = nil,
        serialNumber: String? = nil,
        isCurrentDevice: Bool = false
    ) {
        self.id = id
        self.name = name
        self.model = model
        self.modelDisplayName = modelDisplayName
        self.osVersion = osVersion
        self.serialNumber = serialNumber
        self.isCurrentDevice = isCurrentDevice
    }
}

public struct Feature: RawRepresentable, Hashable, Codable, Sendable, ExpressibleByStringLiteral {
    public let rawValue: String
    public init(rawValue: String) { self.rawValue = rawValue }
    public init(_ rawValue: String) { self.rawValue = rawValue }
    public init(stringLiteral value: String) { self.rawValue = value }

    public static let appGroups: Feature = "APG3427HIY"
    public static let gameCenter: Feature = "gameCenter"
    public static let inAppPurchase: Feature = "inAppPurchase"
    public static let pushNotifications: Feature = "push"
    public static let interAppAudio: Feature = "IAD53UNK2F"
    public static let associatedDomains: Feature = "associatedDomains"
    public static let dataProtection: Feature = "dataProtection"
    public static let siri: Feature = "siri"
    public static let applePay: Feature = "applePay"
    public static let vpn: Feature = "vpn"
    public static let networkExtensions: Feature = "networkExtensions"
    public static let multipath: Feature = "multipath"
    public static let hotspot: Feature = "hotspot"
    public static let nfc: Feature = "nfc"
    public static let classKit: Feature = "classKit"
    public static let autoFillCredentialProvider: Feature = "autoFillCredentialProvider"
    public static let accessWiFiInformation: Feature = "accessWiFiInformation"
    public static let wirelessAccessoryConfiguration: Feature = "wirelessAccessoryConfiguration"
    public static let increasedMemoryLimit: Feature = "increasedMemoryLimit"
    public static let extendedVirtualAddressing: Feature = "extendedVirtualAddressing"
    public static let increasedDebuggingMemoryLimit: Feature = "increasedDebuggingMemoryLimit"
}

public struct Entitlement: RawRepresentable, Hashable, Codable, Sendable, ExpressibleByStringLiteral, Identifiable {
    public let rawValue: String
    public var id: String { rawValue }
    public init(rawValue: String) { self.rawValue = rawValue }
    public init(_ rawValue: String) { self.rawValue = rawValue }
    public init(stringLiteral value: String) { self.rawValue = value }

    public static let appGroups: Entitlement = "com.apple.security.application-groups"
    public static let keychainAccessGroups: Entitlement = "keychain-access-groups"
    public static let getTaskAllow: Entitlement = "get-task-allow"
    public static let applicationIdentifier: Entitlement = "application-identifier"
    public static let teamIdentifier: Entitlement = "com.apple.developer.team-identifier"
    public static let increasedMemoryLimit: Entitlement = "com.apple.developer.kernel.increased-memory-limit"
    public static let extendedVirtualAddressing: Entitlement = "com.apple.developer.kernel.extended-virtual-addressing"
}

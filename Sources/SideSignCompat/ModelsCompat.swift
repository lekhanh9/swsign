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

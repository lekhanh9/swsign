import Foundation

public struct CertificateType: RawRepresentable, Sendable, Codable, Equatable, Hashable, CustomStringConvertible, CaseIterable {
    public let rawValue: String

    public enum Category: String, Sendable, Codable {
        case development
        case distribution
    }

    public static let development = CertificateType(rawValue: "development")
    public static let distribution = CertificateType(rawValue: "distribution")
    public static let iosDevelopment = CertificateType(rawValue: "ios-development")
    public static let iosDistribution = CertificateType(rawValue: "ios-distribution")
    public static let macDevelopment = CertificateType(rawValue: "mac-development")
    public static let macAppStore = CertificateType(rawValue: "mac-appstore")
    public static let macInstaller = CertificateType(rawValue: "mac-installer")
    public static let developerIDInstaller = CertificateType(rawValue: "developer-id-installer")
    public static let developerID = CertificateType(rawValue: "developer-id")

    public static var freeAccountCases: [CertificateType] { allCases.filter { $0.isFreeAccountSupported } }
    public static var paidOnlyCases: [CertificateType] { allCases.filter { $0.isPaidOnly } }
    public var submitEndpointAction: String {
        switch self.category {
        case .development: return "ios/submitDevelopmentCSR.action"
        case .distribution: return "ios/submitDistributionCSR.action"
        }
    }

    public static let allCases: [CertificateType] = [
        .development, .distribution, .iosDevelopment, .iosDistribution,
        .macDevelopment, .macAppStore, .macInstaller, .developerIDInstaller, .developerID
    ]

    public init(rawValue: String) { self.rawValue = rawValue }

    public var isFreeAccountSupported: Bool {
        switch self {
        case .development, .iosDevelopment, .macDevelopment: return true
        default: return false
        }
    }

    public var isPaidOnly: Bool { !isFreeAccountSupported }

    public var category: Category {
        switch self {
        case .development, .iosDevelopment, .macDevelopment: return .development
        default: return .distribution
        }
    }

    public var displayName: String {
        switch self {
        case .development: return "Apple Development"
        case .distribution: return "Apple Distribution"
        case .iosDevelopment: return "iOS App Development"
        case .iosDistribution: return "iOS Distribution"
        case .macDevelopment: return "Mac Development"
        case .macAppStore: return "Mac App Distribution"
        case .macInstaller: return "Mac Installer Distribution"
        case .developerIDInstaller: return "Developer ID Installer"
        case .developerID: return "Developer ID Application"
        default: return rawValue.capitalized
        }
    }

    public var description: String { rawValue }
}

public struct ProfileType: RawRepresentable, Sendable, Codable, Equatable, Hashable, CustomStringConvertible, CaseIterable {
    public let rawValue: String

    public static let iOS = ProfileType(rawValue: "ios")
    public static let tvOS = ProfileType(rawValue: "tvos")
    public static let macOS = ProfileType(rawValue: "mac")
    public static let visionOS = ProfileType(rawValue: "visionos")
    public static let driverKit = ProfileType(rawValue: "driverkit")
    public static let adHoc = ProfileType(rawValue: "adhoc")
    public static let tvOSAdHoc = ProfileType(rawValue: "tvos-adhoc")
    public static let appStore = ProfileType(rawValue: "appstore")
    public static let tvOSAppStore = ProfileType(rawValue: "tvos-appstore")
    public static let macAppStore = ProfileType(rawValue: "mac-appstore")
    public static let developerID = ProfileType(rawValue: "developer-id")

    public static let allCases: [ProfileType] = [
        .iOS, .tvOS, .macOS, .visionOS, .driverKit,
        .adHoc, .tvOSAdHoc, .appStore, .tvOSAppStore, .macAppStore, .developerID
    ]

    public init(rawValue: String) { self.rawValue = rawValue }

    public init?(argument: String) {
        switch argument.lowercased() {
        case "ios", "ios development": self = .iOS
        case "tvos", "tvos development": self = .tvOS
        case "mac", "macos", "mac app development", "macos development": self = .macOS
        case "visionos", "visionos development": self = .visionOS
        case "driverkit": self = .driverKit
        case "adhoc": self = .adHoc
        case "tvos-adhoc": self = .tvOSAdHoc
        case "appstore", "store": self = .appStore
        case "tvos-appstore": self = .tvOSAppStore
        case "mac-appstore": self = .macAppStore
        case "developer-id", "developerid": self = .developerID
        default: return nil
        }
    }

    public var primaryDeviceType: DeviceType {
        switch self {
        case .iOS, .adHoc, .appStore: return .iPhone
        case .tvOS, .tvOSAdHoc, .tvOSAppStore: return .appleTV
        case .macOS, .macAppStore, .developerID, .driverKit: return .mac
        case .visionOS: return .visionPro
        default: return .iPhone
        }
    }

    public var subPlatformParameter: String? {
        switch self {
        case .tvOS, .tvOSAdHoc, .tvOSAppStore: return "tvOS"
        case .macOS, .macAppStore, .developerID, .driverKit: return "macOS"
        case .visionOS: return "visionOS"
        default: return nil
        }
    }

    public var distributionTypeParameter: String {
        switch self {
        case .adHoc, .tvOSAdHoc: return "adhoc"
        case .appStore, .tvOSAppStore, .macAppStore: return "store"
        case .developerID: return "developer-id"
        default: return "limited"
        }
    }

    public var description: String { rawValue }
}


public enum ProfileManagementStyle: String, Sendable, Codable, CaseIterable {
    case manual
    case xcodeManaged

    public init?(argument: String) {
        switch argument.lowercased() {
        case "manual": self = .manual
        case "xcode", "xcodemanaged", "xcode-managed": self = .xcodeManaged
        default: return nil
        }
    }
}

public extension ProfileType {
    enum Category: String, Sendable, Codable {
        case development
        case distribution
    }

    typealias ManagementStyle = ProfileManagementStyle

    static var freeAccountCases: [ProfileType] { allCases.filter { $0.isFreeAccountSupported } }
    static var paidOnlyCases: [ProfileType] { allCases.filter { $0.isPaidOnly } }

    var isFreeAccountSupported: Bool {
        switch self {
        case .iOS, .tvOS, .macOS, .visionOS: return true
        default: return false
        }
    }

    var isPaidOnly: Bool { !isFreeAccountSupported }

    var category: Category {
        switch self {
        case .iOS, .tvOS, .macOS, .visionOS, .driverKit: return .development
        default: return .distribution
        }
    }

    var acceptedDeviceTypes: DeviceType {
        switch self {
        case .iOS, .adHoc: return [.iPhone, .iPad]
        case .tvOS, .tvOSAdHoc: return [.appleTV]
        case .macOS, .driverKit: return [.mac]
        case .visionOS: return [.visionPro]
        default: return .none
        }
    }
}

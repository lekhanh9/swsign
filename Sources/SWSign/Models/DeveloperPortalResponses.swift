import Foundation

public struct EmptyResponse: Decodable, Sendable {
    init() {}
}

struct DeveloperDetails: Decodable, Sendable {
    let email: String?
    let personId: Int64?
    let developerId: String?
    let firstName: String?
    let lastName: String?
    let dsFirstName: String?
    let dsLastName: String?

    func toAccount() -> Account {
        let id = personId.map(String.init) ?? developerId ?? ""
        return Account(
            appleID: email ?? "",
            identifier: id,
            firstName: firstName ?? dsFirstName ?? "",
            lastName: lastName ?? dsLastName ?? ""
        )
    }
}

struct DeveloperPortalStatusResponse: Decodable, Sendable {
    let resultCode: Int?
    let userString: String?
    let resultString: String?
    let errorString: String?
    let errors: [PortalErrorDetail]?

    struct PortalErrorDetail: Decodable, Sendable {
        let code: String?
        let detail: String?
        let status: String?
        let title: String?
    }
}

public struct ViewDeveloperResponse: Decodable, Sendable {
    let resultCode: Int?
    let developer: DeveloperDetails?
}

struct ListTeamsResponse: Decodable, Sendable {
    let resultCode: Int?
    let teams: [Team]?
}

public struct ListDevicesResponse: Decodable, Sendable {
    let resultCode: Int?
    let devices: [Device]?
}

public struct DeviceResponse: Decodable, Sendable {
    let resultCode: Int?
    public let device: Device?
}

struct X509CertificateDetails: Decodable, Sendable {
    let certificateId: String?
    let certRequestId: String?
    let certContent: Data?
    let name: String?
    let machineName: String?
    let machineId: String?
    let requesterEmail: String?
    let serialNumber: String?

    enum CodingKeys: String, CodingKey {
        case certificateId, certRequestId, certContent, name, machineName, machineId, requesterEmail
        case serialNumber, serialNum
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        certificateId = try c.decodeIfPresent(String.self, forKey: .certificateId)
        certRequestId = try c.decodeIfPresent(String.self, forKey: .certRequestId)
        certContent = try c.decodeIfPresent(Data.self, forKey: .certContent)
        name = try c.decodeIfPresent(String.self, forKey: .name)
        machineName = try c.decodeIfPresent(String.self, forKey: .machineName)
        machineId = try c.decodeIfPresent(String.self, forKey: .machineId)
        requesterEmail = try c.decodeIfPresent(String.self, forKey: .requesterEmail)
        serialNumber = try c.decodeIfPresent(String.self, forKey: .serialNumber)
            ?? c.decodeIfPresent(String.self, forKey: .serialNum)
    }

    func toCertificate() -> X509Certificate? {
        guard let certContent else { return nil }
        return X509Certificate(
            data: certContent,
            identifier: certificateId ?? certRequestId,
            machineName: machineName,
            machineIdentifier: machineId,
            requesterEmail: requesterEmail
        )
    }
}

public struct CertificatesResponseDeveloperServices2: Decodable, Sendable {
    struct Item: Decodable, Sendable {
        let id: String
        let type: String
        let attributes: Attributes?

        struct Attributes: Decodable, Sendable {
            let certificateType: String?
            let displayName: String?
            let name: String?
            let platform: String?
            let serialNumber: String?
            let certificateContent: String?
            let machineName: String?
            let machineId: String?
            let requesterEmail: String?
            let requesterFirstName: String?
            let requesterLastName: String?
        }

        func toCertificate() -> X509Certificate? {
            guard let contentString = attributes?.certificateContent,
                  let certData = Data(base64Encoded: contentString, options: .ignoreUnknownCharacters) else {
                return nil
            }
            return X509Certificate(
                data: certData,
                identifier: id,
                machineName: attributes?.machineName,
                machineIdentifier: attributes?.machineId,
                requesterEmail: attributes?.requesterEmail,
                requesterFirstName: attributes?.requesterFirstName,
                requesterLastName: attributes?.requesterLastName,
                displayName: attributes?.displayName,
                certificateType: attributes?.certificateType,
                platform: attributes?.platform,
                sourceEndpoint: .developerServices2
            )
        }
    }

    let data: [Item]?
}

public struct CertificatesResponseDeveloperPortal: Decodable, Sendable {
    struct Item: Decodable, Sendable {
        let id: String
        let type: String
        let attributes: Attributes?

        struct Attributes: Decodable, Sendable {
            let certificateType: String?
            let displayName: String?
            let name: String?
            let platform: String?
            let status: String?
            let certificateContent: String?
            let machineName: String?
            let machineId: String?
            let requesterEmail: String?
            let requesterFirstName: String?
            let requesterLastName: String?
            let isManaged: Bool?
            let autoRotationEnabled: Bool?
            let certificateTypeId: String?
            let certificateTypeName: String?
            let platformName: String?
            let ownerId: String?
            let ownerName: String?
            let requestedDate: String?
            let serialNumDecimal: String?
        }

        func toCertificate() -> X509Certificate? {
            guard let contentString = attributes?.certificateContent,
                  let certData = Data(base64Encoded: contentString, options: .ignoreUnknownCharacters) else {
                return nil
            }
            return X509Certificate(
                data: certData,
                identifier: id,
                machineName: attributes?.machineName,
                machineIdentifier: attributes?.machineId,
                requesterEmail: attributes?.requesterEmail,
                requesterFirstName: attributes?.requesterFirstName,
                requesterLastName: attributes?.requesterLastName,
                displayName: attributes?.displayName,
                certificateType: attributes?.certificateType,
                certificateTypeName: attributes?.certificateTypeName,
                certificateTypeId: attributes?.certificateTypeId,
                platform: attributes?.platform,
                platformName: attributes?.platformName,
                isManaged: attributes?.isManaged,
                status: attributes?.status,
                ownerName: attributes?.ownerName,
                ownerId: attributes?.ownerId,
                autoRotationEnabled: attributes?.autoRotationEnabled,
                requestedDate: attributes?.requestedDate,
                serialNumDecimal: attributes?.serialNumDecimal,
                sourceEndpoint: .developerPortal
            )
        }
    }

    let data: [Item]?
}

public struct AddCertificateResponse: Decodable, Sendable {
    let resultCode: Int?
    let certRequest: X509CertificateDetails?
}

public struct ListAppIDsResponse: Decodable, Sendable {
    let resultCode: Int?
    let appIds: [AppID]?
}

public struct AppIDResponse: Decodable, Sendable {
    let resultCode: Int?
    public let appId: AppID?
}

public struct ListAppGroupsResponse: Decodable, Sendable {
    let resultCode: Int?
    let applicationGroupList: [AppGroup]?
}

public struct AppGroupResponse: Decodable, Sendable {
    let resultCode: Int?
    public let applicationGroup: AppGroup?
}

public struct AppIDPayload: Sendable, Codable, Equatable, Hashable {
    public let appIdId: String?
    public let identifier: String?
    public let prefix: String?
    public let name: String?
}

public struct ListedProvisioningProfile: Decodable, Sendable, Identifiable, Equatable, Hashable {
    public var id: String { uuid.uuidString }
    public let provisioningProfileId: String?
    public let name: String
    public let status: String?
    public let type: String?
    public let platform: String?
    public let uuid: UUID
    public let dateExpire: Date
    public let appId: AppIDPayload?
    public let deviceIds: [String]?
    public let isFreeProvisioningProfile: Bool?
    public let isTeamProfile: Bool?

    public var identifier: String? { provisioningProfileId }
    public var bundleIdentifier: String? { appId?.identifier }

    enum CodingKeys: String, CodingKey {
        case provisioningProfileId
        case name
        case status
        case type
        case platform = "proProPlatform"
        case uuid = "UUID"
        case dateExpire
        case appId
        case deviceIds
        case isFreeProvisioningProfile
        case isTeamProfile
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        provisioningProfileId = try c.decodeIfPresent(String.self, forKey: .provisioningProfileId)
        name = try c.decode(String.self, forKey: .name)
        status = try c.decodeIfPresent(String.self, forKey: .status)
        type = try c.decodeIfPresent(String.self, forKey: .type)
        platform = try c.decodeIfPresent(String.self, forKey: .platform)

        let uuidStr = try c.decode(String.self, forKey: .uuid)
        guard let parsed = UUID(uuidString: uuidStr) else {
            throw DecodingError.dataCorruptedError(forKey: .uuid, in: c, debugDescription: "Invalid UUID '\(uuidStr)'")
        }
        uuid = parsed

        if let d = try? c.decode(Date.self, forKey: .dateExpire) {
            dateExpire = d
        } else if let s = try? c.decode(String.self, forKey: .dateExpire),
                  let d = ISO8601DateFormatter().date(from: s) {
            dateExpire = d
        } else {
            dateExpire = Date()
        }

        appId = try c.decodeIfPresent(AppIDPayload.self, forKey: .appId)
        deviceIds = try c.decodeIfPresent([String].self, forKey: .deviceIds)
        isFreeProvisioningProfile = try c.decodeIfPresent(Bool.self, forKey: .isFreeProvisioningProfile)
        isTeamProfile = try c.decodeIfPresent(Bool.self, forKey: .isTeamProfile)
    }
}

public struct ListedProfileResponse: Decodable, Sendable {
    public let resultCode: Int?
    public let provisioningProfiles: [ListedProvisioningProfile]?
}

public struct DownloadedProfileDetails: Decodable, Sendable {
    public let provisioningProfileId: String?
    public let encodedProfile: Data

    public func toProvisioningProfile() throws -> ProvisioningProfile {
        var profile = try ProvisioningProfile(data: encodedProfile)
        profile.identifier = provisioningProfileId
        return profile
    }
}

public struct ProfileResponse: Decodable, Sendable {
    public let resultCode: Int?
    public let provisioningProfile: DownloadedProfileDetails?
}

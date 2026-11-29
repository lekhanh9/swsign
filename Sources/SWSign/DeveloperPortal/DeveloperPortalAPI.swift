import Foundation

public struct TrustedPhoneNumber: Sendable, Hashable, Identifiable, Codable {
    public let id: String
    public let number: String

    public init(id: String, number: String) {
        self.id = id
        self.number = number
    }
}

public enum TwoFactorDeliveryMode: String, Sendable, CaseIterable {
    case trustedDevice
    case sms
    case voice
}

public enum TwoFactorRequest: Sendable, Equatable {
    case selectDeliveryMethod(preferredMode: TwoFactorDeliveryMode, phoneNumbers: [TrustedPhoneNumber])
    case trustedDevice(error: String? = nil)
    case sms(phoneNumbers: [TrustedPhoneNumber], activeID: String, error: String? = nil)
    case voice(phoneNumbers: [TrustedPhoneNumber], activeID: String, error: String? = nil)

    public var deliveryMode: TwoFactorDeliveryMode? {
        switch self {
        case .selectDeliveryMethod: return nil
        case .trustedDevice: return .trustedDevice
        case .sms: return .sms
        case .voice: return .voice
        }
    }

    public var mode: TwoFactorDeliveryMode? {
        switch self {
        case .selectDeliveryMethod(let preferredMode, _):
            return preferredMode
        case .trustedDevice:
            return .trustedDevice
        case .sms:
            return .sms
        case .voice:
            return .voice
        }
    }

    public var error: String? {
        switch self {
        case .selectDeliveryMethod:
            return nil
        case .trustedDevice(let error):
            return error
        case .sms(_, _, let error):
            return error
        case .voice(_, _, let error):
            return error
        }
    }
}

public enum TwoFactorResponse: Sendable {
    case verificationCode(String)
    case requestTrustedDevice
    case requestSMS(phoneID: String)
    case requestVoice(phoneID: String)
    case cancel
}

public enum AccountRepairDecision: Sendable {
    case proceed
    case cancel
}

public protocol DeveloperPortalAPI: Sendable {
    func authenticate(
        appleID: String,
        password: String,
        anisetteData: AnisetteData,
        xcodeVersion: String,
        machinePassword: String?,
        accountRepairHandler: DeveloperPortal.AccountRepairHandler,
        verificationHandler: DeveloperPortal.VerificationHandler?,
        anisetteRefresher: (@Sendable () async throws -> AnisetteData)?
    ) async throws -> AuthSession

    func refreshAuthToken(
        session currentSession: Session,
        anisetteData: AnisetteData?,
        verificationHandler: DeveloperPortal.VerificationHandler?
    ) async throws -> Session

    func fetchAccount(session: Session) async throws -> Account
    func fetchTeams(for account: Account, session: Session) async throws -> [Team]
    func fetchCertificates(for team: Team, session: Session) async throws -> [X509Certificate]
    func addCertificate(machineName: String, type: CertificateType, to team: Team, session: Session) async throws -> KeyStore
    func revokeCertificate(_ certificate: X509Certificate, for team: Team, session: Session) async throws -> Bool
    func fetchDevices(for team: Team, types: DeviceType, session: Session) async throws -> [Device]
    func registerDevice(name: String, identifier: String, type: DeviceType, team: Team, session: Session) async throws -> Device
    func fetchAppIDs(for team: Team, session: Session) async throws -> [AppID]
    func addAppID(withName name: String, bundleIdentifier: String, team: Team, session: Session) async throws -> AppID
    func deleteAppID(_ appID: AppID, for team: Team, session: Session) async throws -> Bool
    func fetchAppGroups(for team: Team, session: Session) async throws -> [AppGroup]
    func addAppGroup(name: String, groupIdentifier: String, team: Team, session: Session) async throws -> AppGroup
    func assignAppGroups(_ appGroups: [AppGroup], to appID: AppID, team: Team, session: Session) async throws -> AppID
    func listProvisioningProfiles(includeTeamProfiles: Bool, for team: Team, session: Session) async throws -> [ListedProvisioningProfile]
    func downloadProvisioningProfile(for appID: AppID, isTeamProfile: Bool, subPlatform: String?, deviceType: DeviceType, team: Team, session: Session) async throws -> ProvisioningProfile
}

public extension DeveloperPortalAPI {
    func refreshAuthToken(
        session currentSession: Session,
        anisetteData: AnisetteData? = nil,
        verificationHandler: DeveloperPortal.VerificationHandler? = nil
    ) async throws -> Session {
        try await refreshAuthToken(
            session: currentSession,
            anisetteData: anisetteData,
            verificationHandler: verificationHandler
        )
    }
}

public final class DeveloperPortal: DeveloperPortalAPI, Sendable {
    public typealias VerificationHandler = @Sendable (TwoFactorRequest) async throws -> TwoFactorResponse
    public typealias AccountRepairHandler = @Sendable (URL, String) async throws -> AccountRepairDecision

    public static let defaultAccountRepairHandler: AccountRepairHandler = { _, _ in .proceed }
    public static let shared = DeveloperPortal()

    private let headersLock = NSLock()
    private nonisolated(unsafe) var cachedCustomHeaders: SWSignHeaders

    public var customHeaders: SWSignHeaders {
        get { headersLock.withLock { cachedCustomHeaders } }
        set { headersLock.withLock { cachedCustomHeaders = newValue } }
    }

    public let baseURL = Constants.URLs.developerServicesBase
    public let servicesBaseURL = Constants.URLs.developerServicesV1Base
    public let portalServicesBaseURL = Constants.URLs.developerPortalV1Base
    public let session: URLSession

    public init(session: URLSession = .shared, customHeaders: SWSignHeaders = SWSignHeaders()) {
        self.session = session
        self.cachedCustomHeaders = customHeaders
    }

    public func fetchAccount(session: Session) async throws -> Account {
        let response: ViewDeveloperResponse = try await sendRequest(url: Constants.URLs.viewDeveloper, session: session)
        guard let developer = response.developer else {
            throw ServerError.badServerResponse(reason: "Missing developer information", jsonPayload: "")
        }
        return developer.toAccount()
    }

    public func sendRequest<T: Decodable>(
        url requestURL: URL,
        additionalParameters: [String: any Sendable]? = nil,
        session apiSession: Session,
        team: Team? = nil,
        resultCodeHandler: ((Int, String) -> Error?)? = nil
    ) async throws -> T {
        let h = customHeaders
        var parameters: [String: any Sendable] = [
            "clientId": h.developerServices.clientID,
            "protocolVersion": h.developerServices.protocolVersion,
            "requestId": UUID().uuidString.uppercased()
        ]
        if let team { parameters["teamId"] = team.identifier }
        additionalParameters?.forEach { parameters[$0] = $1 }

        let bodyData = try PropertyListSerialization.data(fromPropertyList: parameters, format: .xml, options: 0)
        let url = URL(string: "\(requestURL.absoluteString)?clientId=\(h.developerServices.clientID)")!
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.httpBody = bodyData

        let a = apiSession.anisetteData
        let headers: [String: String] = [
            "Content-Type": "text/x-xml-plist",
            "User-Agent": h.developerServices.userAgent,
            "Accept": "text/x-xml-plist",
            "Accept-Language": "en-us",
            "X-Apple-App-Info": h.grandSlam.authApp,
            "X-Xcode-Version": apiSession.xcodeVersion,
            "X-Apple-I-Identity-Id": apiSession.dsid,
            "X-Apple-GS-Token": apiSession.authToken,
            "X-Apple-I-MD-M": a.machineID,
            "X-Apple-I-MD": a.oneTimePassword,
            "X-Apple-I-MD-LU": a.localUserID,
            "X-Apple-I-MD-RINFO": a.routingInfo,
            "X-Mme-Device-Id": a.deviceID,
            "X-MMe-Client-Info": Self.developerPortalClientInfo(from: a.clientInfo),
            "X-Apple-I-Client-Time": a.clientTime,
            "X-Apple-Locale": a.locale,
            "X-Apple-I-Locale": a.locale,
            "X-Apple-I-TimeZone": a.timeZone
        ]
        headers.forEach { request.setValue($1, forHTTPHeaderField: $0) }

        let (data, response) = try await session.performRequest(request)
        let statusCode = (response as? HTTPURLResponse)?.safeStatusCode ?? 0

        guard !data.isEmpty else {
            if statusCode == HTTPStatusCodes.noContent || T.self == EmptyResponse.self, let empty = EmptyResponse() as? T {
                return empty
            }
            if statusCode == HTTPStatusCodes.unauthorized {
                throw ServerError.underlyingError(code: 1100, message: HTTPStatusCodes.localizedDescription(for: statusCode))
            }
            throw ServerError.badServerResponse(reason: "Server returned 0 bytes (HTTP \(statusCode))", jsonPayload: "")
        }

        if let status = (try? PropertyListDecoder().decode(DeveloperPortalStatusResponse.self, from: data))
            ?? (try? JSONDecoder().decode(DeveloperPortalStatusResponse.self, from: data)) {
            if let detail = status.errors?.first?.detail {
                throw ServerError.underlyingError(code: -1, message: detail)
            }
            if let code = status.resultCode, code != DeveloperPortalResultCodes.success {
                let message = status.userString ?? status.resultString ?? status.errorString ?? "Apple Developer Portal Error"
                if let custom = resultCodeHandler?(code, message) { throw custom }
                throw ServerError.underlyingError(code: code, message: message)
            }
        }

        if let plistDecoded = try? PropertyListDecoder().decode(T.self, from: data) {
            return plistDecoded
        }
        return try JSONDecoder().decode(T.self, from: data)
    }

    public func sendServicesRequest<T: Decodable>(
        _ originalRequest: URLRequest,
        additionalParameters: [String: String]? = nil,
        session apiSession: Session,
        team: Team,
        resultCodeHandler: ((Int, String) -> Error?)? = nil
    ) async throws -> T {
        var request = originalRequest
        var items = [URLQueryItem(name: "teamId", value: team.identifier)]
        additionalParameters?.forEach { items.append(.init(name: $0, value: $1)) }

        var comps = URLComponents()
        comps.queryItems = items
        let bodyData = try JSONSerialization.data(withJSONObject: ["urlEncodedQueryParams": comps.query ?? ""])
        let methodOverride = request.httpMethod ?? "GET"

        request.httpMethod = "POST"
        request.httpBody = bodyData
        request.setValue(methodOverride, forHTTPHeaderField: "X-HTTP-Method-Override")

        let h = customHeaders
        let a = apiSession.anisetteData
        let headers: [String: String] = [
            "Content-Type": "application/vnd.api+json",
            "User-Agent": h.developerServices.userAgent,
            "Accept": "application/vnd.api+json",
            "Accept-Language": "en-us",
            "X-Apple-App-Info": h.grandSlam.authApp,
            "X-Xcode-Version": apiSession.xcodeVersion,
            "X-Apple-I-Identity-Id": apiSession.dsid,
            "X-Apple-GS-Token": apiSession.authToken,
            "X-Apple-I-MD-M": a.machineID,
            "X-Apple-I-MD": a.oneTimePassword,
            "X-Apple-I-MD-LU": a.localUserID,
            "X-Apple-I-MD-RINFO": a.routingInfo,
            "X-Mme-Device-Id": a.deviceID,
            "X-MMe-Client-Info": Self.developerPortalClientInfo(from: a.clientInfo),
            "X-Apple-I-Client-Time": a.clientTime,
            "X-Apple-Locale": a.locale,
            "X-Apple-I-Locale": a.locale,
            "X-Apple-I-TimeZone": a.timeZone
        ]
        headers.forEach { request.setValue($1, forHTTPHeaderField: $0) }

        let (data, response) = try await session.performRequest(request)
        let statusCode = (response as? HTTPURLResponse)?.safeStatusCode ?? 0
        if data.isEmpty, (methodOverride == "DELETE" || statusCode == HTTPStatusCodes.noContent || T.self == EmptyResponse.self),
           let empty = EmptyResponse() as? T {
            return empty
        }
        guard !data.isEmpty else {
            if statusCode == HTTPStatusCodes.unauthorized {
                throw ServerError.underlyingError(code: 1100, message: HTTPStatusCodes.localizedDescription(for: statusCode))
            }
            throw ServerError.badServerResponse(reason: "Empty response (HTTP \(statusCode))", jsonPayload: "")
        }

        if let status = try? JSONDecoder().decode(DeveloperPortalStatusResponse.self, from: data) {
            if let detail = status.errors?.first?.detail {
                throw ServerError.underlyingError(code: -1, message: detail)
            }
            if let code = status.resultCode, code != DeveloperPortalResultCodes.success {
                let message = status.userString ?? status.resultString ?? status.errorString ?? "Apple Developer Portal Error"
                if let custom = resultCodeHandler?(code, message) { throw custom }
                throw ServerError.underlyingError(code: code, message: message)
            }
        }
        return try JSONDecoder().decode(T.self, from: data)
    }
}

import Foundation

public struct AnisetteData: Sendable, Codable, Equatable, Hashable {
    public var machineID: String
    public var oneTimePassword: String
    public var localUserID: String
    public var routingInfo: String
    public var deviceID: String
    public var serialNumber: String
    public var clientInfo: String
    public var userAgent: String
    public var clientTime: String
    public var locale: String
    public var timeZone: String

    public init(
        machineID: String,
        oneTimePassword: String,
        localUserID: String,
        routingInfo: String,
        deviceID: String,
        serialNumber: String,
        clientInfo: String,
        userAgent: String,
        clientTime: String,
        locale: String,
        timeZone: String
    ) {
        self.machineID = machineID
        self.oneTimePassword = oneTimePassword
        self.localUserID = localUserID
        self.routingInfo = routingInfo
        self.deviceID = deviceID
        self.serialNumber = serialNumber
        self.clientInfo = clientInfo
        self.userAgent = userAgent
        self.clientTime = clientTime
        self.locale = locale
        self.timeZone = timeZone
    }

    public func toRequestHeaders() -> AnisetteRequestHeaders {
        AnisetteRequestHeaders(
            machineID: machineID,
            oneTimePassword: oneTimePassword,
            localUserID: localUserID,
            routingInfo: routingInfo,
            deviceID: deviceID,
            serialNumber: serialNumber,
            clientInfo: clientInfo,
            userAgent: userAgent,
            clientTime: clientTime,
            locale: locale,
            timeZone: timeZone
        )
    }
}

public struct Session: Sendable, Codable, Equatable, Hashable {
    public var dsid: String
    public var authToken: String
    public var anisetteData: AnisetteData
    public var xcodeVersion: String
    public var machinePassword: String?
    public var creationDate: Date?
    public var expirationDate: Date?
    public var timeToLive: TimeInterval?
    public var idmsToken: String?
    public var petToken: String?
    public var sessionKey: Data?
    public var tokenCookie: Data?

    public var isValid: Bool {
        guard let expirationDate else { return true }
        return Date() < expirationDate
    }

    public var isExpired: Bool { !isValid }

    public init(
        dsid: String,
        authToken: String,
        anisetteData: AnisetteData,
        xcodeVersion: String,
        machinePassword: String? = nil,
        creationDate: Date? = nil,
        expirationDate: Date? = nil,
        timeToLive: TimeInterval? = nil,
        idmsToken: String? = nil,
        petToken: String? = nil,
        sessionKey: Data? = nil,
        tokenCookie: Data? = nil
    ) {
        self.dsid = dsid
        self.authToken = authToken
        self.anisetteData = anisetteData
        self.xcodeVersion = xcodeVersion
        self.machinePassword = machinePassword
        self.creationDate = creationDate
        self.expirationDate = expirationDate
        self.timeToLive = timeToLive
        self.idmsToken = idmsToken
        self.petToken = petToken
        self.sessionKey = sessionKey
        self.tokenCookie = tokenCookie
    }
}

public struct AuthSession: Sendable, Codable, Equatable {
    public let account: Account
    public let session: Session

    public init(account: Account, session: Session) {
        self.account = account
        self.session = session
    }
}

import Foundation

public struct X509Certificate: Sendable, Codable, Equatable, Hashable, Identifiable {
    public var id: String { serialNumberHex }

    public enum MetadataKey: String, Sendable, CaseIterable {
        case identifier
        case machineName
        case machineIdentifier
        case requesterEmail
        case requesterFirstName
        case requesterLastName
        case displayName
        case certificateType
        case certificateTypeName
        case certificateTypeId
        case platform
        case platformName
        case isManaged
        case status
        case ownerName
        case ownerId
        case autoRotationEnabled
        case requestedDate
        case serialNumDecimal
        case sourceEndpoint
    }

    public enum CertificateEndpoint: String, Sendable, Codable, CaseIterable {
        case developerServices2
        case developerPortal

        public var url: URL {
            switch self {
            case .developerServices2:
                return Constants.URLs.certificatesDeveloperServices2
            case .developerPortal:
                return Constants.URLs.certificatesDeveloperPortal
            }
        }
    }

    public let rawDER: Data
    public let serialNumberBytes: Data
    public let serialNumberHex: String
    public let issuerDER: Data
    public let subjectDER: Data
    public let subjectAttributes: [String: String]
    public let issuerAttributes: [String: String]
    public let notBefore: Date?
    public let notAfter: Date?
    public let subjectPublicKeyInfoDER: Data
    public var metadata: [String: String]

    public var commonName: String? { subjectAttributes["2.5.4.3"] }
    public var organizationalUnit: String? { subjectAttributes["2.5.4.11"] }
    public var organization: String? { subjectAttributes["2.5.4.10"] }
    public var country: String? { subjectAttributes["2.5.4.6"] }
    public var teamIdentifier: String? { organizationalUnit }

    public var subjectSummary: String {
        commonName ?? organizationalUnit ?? organization ?? serialNumberHex
    }

    public var name: String { commonName ?? subjectSummary }
    public var serialNumber: String { serialNumberHex }
    public var data: Data? { rawDER }
    public var creationDate: Date { notBefore ?? .distantPast }
    public var expiryDate: Date { notAfter ?? .distantPast }
    public var x509: X509Certificate { self }

    public subscript(key: MetadataKey) -> String? {
        get { metadata[key.rawValue] }
        set { metadata[key.rawValue] = newValue }
    }

    public var identifier: String? {
        get { self[.identifier] }
        set { self[.identifier] = newValue }
    }
    public var machineName: String? {
        get { self[.machineName] }
        set { self[.machineName] = newValue }
    }
    public var machineIdentifier: String? {
        get { self[.machineIdentifier] }
        set { self[.machineIdentifier] = newValue }
    }
    public var requesterEmail: String? {
        get { self[.requesterEmail] }
        set { self[.requesterEmail] = newValue }
    }
    public var requesterFirstName: String? {
        get { self[.requesterFirstName] }
        set { self[.requesterFirstName] = newValue }
    }
    public var requesterLastName: String? {
        get { self[.requesterLastName] }
        set { self[.requesterLastName] = newValue }
    }
    public var displayName: String? {
        get { self[.displayName] }
        set { self[.displayName] = newValue }
    }
    public var certificateType: String? {
        get { self[.certificateType] }
        set { self[.certificateType] = newValue }
    }
    public var certificateTypeName: String? {
        get { self[.certificateTypeName] }
        set { self[.certificateTypeName] = newValue }
    }
    public var certificateTypeId: String? {
        get { self[.certificateTypeId] }
        set { self[.certificateTypeId] = newValue }
    }
    public var platform: String? {
        get { self[.platform] }
        set { self[.platform] = newValue }
    }
    public var platformName: String? {
        get { self[.platformName] }
        set { self[.platformName] = newValue }
    }
    public var isManaged: Bool? {
        get { self[.isManaged].flatMap { Bool($0) } }
        set { self[.isManaged] = newValue.map { String($0) } }
    }
    public var status: String? {
        get { self[.status] }
        set { self[.status] = newValue }
    }
    public var ownerName: String? {
        get { self[.ownerName] }
        set { self[.ownerName] = newValue }
    }
    public var ownerId: String? {
        get { self[.ownerId] }
        set { self[.ownerId] = newValue }
    }
    public var autoRotationEnabled: Bool? {
        get { self[.autoRotationEnabled].flatMap { Bool($0) } }
        set { self[.autoRotationEnabled] = newValue.map { String($0) } }
    }
    public var requestedDate: String? {
        get { self[.requestedDate] }
        set { self[.requestedDate] = newValue }
    }
    public var serialNumDecimal: String? {
        get { self[.serialNumDecimal] }
        set { self[.serialNumDecimal] = newValue }
    }
    public var sourceEndpoint: CertificateEndpoint? {
        get { self[.sourceEndpoint].flatMap { CertificateEndpoint(rawValue: $0) } }
        set { self[.sourceEndpoint] = newValue?.rawValue }
    }

    public init?(der: Data, metadata: [String: String] = [:]) {
        guard let root = try? ASN1Helper.parseTree(from: der),
              root.tag == 0x30,
              root.children.count >= 3 else {
            return nil
        }

        let tbs = root.children[0]
        guard tbs.tag == 0x30, tbs.children.count >= 6 else {
            return nil
        }

        var idx = 0
        // Optional version [0] EXPLICIT
        if tbs.children[idx].tag == 0xA0 {
            idx += 1
        }
        guard idx + 5 < tbs.children.count else { return nil }

        let serialNode = tbs.children[idx]
        guard serialNode.tag == 0x02 else { return nil }
        let serialBytes = serialNode.value
        let trimmedSerial = serialBytes.drop(while: { $0 == 0 })
        let serialHexBytes = trimmedSerial.isEmpty ? Data([0]) : Data(trimmedSerial)
        let serialHex = serialHexBytes.map { String(format: "%02X", $0) }.joined()

        // signature alg: idx + 1
        let issuerNode = tbs.children[idx + 2]
        let validityNode = tbs.children[idx + 3]
        let subjectNode = tbs.children[idx + 4]
        let spkiNode = tbs.children[idx + 5]

        var parsedNotBefore: Date?
        var parsedNotAfter: Date?
        if validityNode.children.count >= 2 {
            parsedNotBefore = ASN1Helper.decodeTime(validityNode.children[0])
            parsedNotAfter = ASN1Helper.decodeTime(validityNode.children[1])
        }

        self.rawDER = der
        self.serialNumberBytes = serialBytes
        self.serialNumberHex = serialHex
        self.issuerDER = issuerNode.rawData
        self.subjectDER = subjectNode.rawData
        self.issuerAttributes = Self.parseNameAttributes(issuerNode)
        self.subjectAttributes = Self.parseNameAttributes(subjectNode)
        self.notBefore = parsedNotBefore
        self.notAfter = parsedNotAfter
        self.subjectPublicKeyInfoDER = spkiNode.rawData
        self.metadata = metadata
    }

    public init?(data: Data, metadata: [String: String] = [:]) {
        if let str = String(data: data, encoding: .utf8), str.contains("-----BEGIN "),
           let pemDER = ASN1Helper.decodePEM(str) {
            self.init(der: pemDER, metadata: metadata)
        } else {
            self.init(der: data, metadata: metadata)
        }
    }

    public init?(
        data: Data,
        identifier: String? = nil,
        machineName: String? = nil,
        machineIdentifier: String? = nil,
        requesterEmail: String? = nil,
        requesterFirstName: String? = nil,
        requesterLastName: String? = nil,
        displayName: String? = nil,
        certificateType: String? = nil,
        certificateTypeName: String? = nil,
        certificateTypeId: String? = nil,
        platform: String? = nil,
        platformName: String? = nil,
        isManaged: Bool? = nil,
        status: String? = nil,
        ownerName: String? = nil,
        ownerId: String? = nil,
        autoRotationEnabled: Bool? = nil,
        requestedDate: String? = nil,
        serialNumDecimal: String? = nil,
        sourceEndpoint: CertificateEndpoint? = nil
    ) {
        self.init(data: data)
        if let identifier { self.identifier = identifier }
        if let machineName { self.machineName = machineName }
        if let machineIdentifier { self.machineIdentifier = machineIdentifier }
        if let requesterEmail { self.requesterEmail = requesterEmail }
        if let requesterFirstName { self.requesterFirstName = requesterFirstName }
        if let requesterLastName { self.requesterLastName = requesterLastName }
        if let displayName { self.displayName = displayName }
        if let certificateType { self.certificateType = certificateType }
        if let certificateTypeName { self.certificateTypeName = certificateTypeName }
        if let certificateTypeId { self.certificateTypeId = certificateTypeId }
        if let platform { self.platform = platform }
        if let platformName { self.platformName = platformName }
        if let isManaged { self.isManaged = isManaged }
        if let status { self.status = status }
        if let ownerName { self.ownerName = ownerName }
        if let ownerId { self.ownerId = ownerId }
        if let autoRotationEnabled { self.autoRotationEnabled = autoRotationEnabled }
        if let requestedDate { self.requestedDate = requestedDate }
        if let serialNumDecimal { self.serialNumDecimal = serialNumDecimal }
        if let sourceEndpoint { self.sourceEndpoint = sourceEndpoint }
    }

    private static func parseNameAttributes(_ nameNode: ASN1TLV) -> [String: String] {
        var result: [String: String] = [:]
        for rdn in nameNode.children {
            for atv in rdn.children where atv.children.count >= 2 {
                let oidNode = atv.children[0]
                let valNode = atv.children[1]
                if oidNode.tag == 0x06 {
                    let oid = ASN1Helper.decodeOID(oidNode.value)
                    if let str = ASN1Helper.decodeString(valNode) {
                        result[oid] = str
                    }
                }
            }
        }
        return result
    }

    public static func == (lhs: X509Certificate, rhs: X509Certificate) -> Bool {
        lhs.rawDER == rhs.rawDER
    }

    public func hash(into hasher: inout Hasher) {
        hasher.combine(rawDER)
    }

    enum CodingKeys: String, CodingKey {
        case rawDER
        case metadata
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let der = try container.decode(Data.self, forKey: .rawDER)
        let meta = try container.decodeIfPresent([String: String].self, forKey: .metadata) ?? [:]
        guard let parsed = X509Certificate(der: der, metadata: meta) else {
            throw DecodingError.dataCorruptedError(forKey: .rawDER, in: container, debugDescription: "Invalid X.509 DER certificate")
        }
        self = parsed
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(rawDER, forKey: .rawDER)
        try container.encode(metadata, forKey: .metadata)
    }
}

public enum CertificateParser {
    public static func extractDER(_ data: Data, boundaryKeyword: String = "CERTIFICATE") -> Data? {
        if let str = String(data: data, encoding: .utf8), str.contains("-----BEGIN ") {
            return ASN1Helper.decodePEM(str)
        }
        return data
    }

    public static func extractX509(_ data: Data) -> X509Certificate? {
        guard let der = extractDER(data) else { return nil }
        return X509Certificate(der: der)
    }

    public static func parseCertificate(_ data: Data) -> (name: String, serial: String, creationDate: Date?, expiryDate: Date?)? {
        guard let cert = extractX509(data) else { return nil }
        return (cert.commonName ?? cert.subjectSummary, cert.serialNumberHex, cert.notBefore, cert.notAfter)
    }
}

import Foundation

public struct CertificateRequest: Sendable {
    public var machineName: String
    public var privateKey: Data
    public var csrData: Data

    public init(machineName: String, organization: String = "SWSign") throws {
        self.machineName = machineName
        let subject = CSRSubject(organization: organization, commonName: machineName)
        let result = try CSRBuilder.generate(subject: subject)
        self.csrData = Data(result.csrPEM.utf8)
        self.privateKey = Data(result.privateKeyPEM.utf8)
    }
}

@dynamicMemberLookup
public struct KeyStore: Sendable, Equatable, Hashable, Identifiable {
    public var id: String { certificate.serialNumberHex }

    public var certificate: X509Certificate
    public var privateKey: Data
    public var password: String?

    public subscript<T>(dynamicMember keyPath: KeyPath<X509Certificate, T>) -> T {
        certificate[keyPath: keyPath]
    }

    public subscript<T>(dynamicMember keyPath: WritableKeyPath<X509Certificate, T>) -> T {
        get { certificate[keyPath: keyPath] }
        set { certificate[keyPath: keyPath] = newValue }
    }

    public static func == (lhs: KeyStore, rhs: KeyStore) -> Bool {
        lhs.certificate.serialNumberHex == rhs.certificate.serialNumberHex &&
        lhs.privateKey == rhs.privateKey
    }

    public func hash(into hasher: inout Hasher) {
        hasher.combine(certificate.serialNumberHex)
        hasher.combine(privateKey)
    }

    public init(certificate: X509Certificate, privateKey: Data, password: String? = nil) {
        self.certificate = certificate
        self.privateKey = privateKey
        self.password = password
    }

    public init(p12Data: Data, password: String? = nil) throws {
        let extracted: (cert: Data, key: Data)
        do {
            extracted = try PKCS12Parser.extract(p12Data, password: password)
        } catch {
            throw CertificateError.decryptionFailed(cause: error.localizedDescription)
        }
        guard let x509 = X509Certificate(data: extracted.cert) else {
            throw CertificateError.invalidData(cause: "Failed to parse X.509 certificate from PKCS#12 payload")
        }
        self.certificate = x509
        self.privateKey = extracted.key
        self.password = password
    }

    public func exportP12(password: String? = nil) throws -> Data {
        guard let certData = certificate.data else {
            throw CertificateError.invalidData(cause: "Certificate DER data is missing")
        }
        return try PKCS12Parser.create(cert: certData, key: privateKey, password: password)
    }
}

import Foundation
import Crypto
import CryptoExtras

public struct CSRSubject: Sendable, Equatable {
    public var country: String?
    public var state: String?
    public var locality: String?
    public var organization: String?
    public var organizationalUnit: String?
    public var commonName: String

    public init(
        country: String? = "US",
        state: String? = "CA",
        locality: String? = "Los Angeles",
        organization: String? = "SWSign",
        organizationalUnit: String? = nil,
        commonName: String
    ) {
        self.country = country
        self.state = state
        self.locality = locality
        self.organization = organization
        self.organizationalUnit = organizationalUnit
        self.commonName = commonName
    }
}

public struct CSRGenerationResult: Sendable, Equatable {
    public let csrDER: Data
    public let csrPEM: String
    public let privateKeyDER: Data
    public let privateKeyPEM: String
}

public enum CSRBuilder {
    public static func generate(subject: CSRSubject) throws -> CSRGenerationResult {
        let privateKey = try _RSA.Signing.PrivateKey(keySize: .bits2048)
        let spkiDER = privateKey.publicKey.derRepresentation

        var rdns: [Data] = []
        if let country = subject.country, !country.isEmpty {
            rdns.append(try makeRDN(oid: "2.5.4.6", value: ASN1Helper.printableString(country)))
        }
        if let state = subject.state, !state.isEmpty {
            rdns.append(try makeRDN(oid: "2.5.4.8", value: ASN1Helper.utf8String(state)))
        }
        if let locality = subject.locality, !locality.isEmpty {
            rdns.append(try makeRDN(oid: "2.5.4.7", value: ASN1Helper.utf8String(locality)))
        }
        if let org = subject.organization, !org.isEmpty {
            rdns.append(try makeRDN(oid: "2.5.4.10", value: ASN1Helper.utf8String(org)))
        }
        if let ou = subject.organizationalUnit, !ou.isEmpty {
            rdns.append(try makeRDN(oid: "2.5.4.11", value: ASN1Helper.utf8String(ou)))
        }
        rdns.append(try makeRDN(oid: "2.5.4.3", value: ASN1Helper.utf8String(subject.commonName)))

        let name = ASN1Helper.sequence(rdns)
        let version = ASN1Helper.integer(0)
        let attributes = ASN1Helper.contextExplicit(0, [])

        let certRequestInfo = ASN1Helper.sequence([version, name, spkiDER, attributes])
        let digest = SHA256.hash(data: certRequestInfo)
        let sig = try privateKey.signature(for: digest, padding: .insecurePKCS1v1_5)

        let sigAlg = ASN1Helper.sequence([
            try ASN1Helper.encodeOID("1.2.840.113549.1.1.11"), // sha256WithRSAEncryption
            ASN1Helper.null()
        ])
        let sigBits = ASN1Helper.bitString(sig.rawRepresentation)
        let csrDER = ASN1Helper.sequence([certRequestInfo, sigAlg, sigBits])

        return CSRGenerationResult(
            csrDER: csrDER,
            csrPEM: ASN1Helper.encodePEM(csrDER, label: "CERTIFICATE REQUEST"),
            privateKeyDER: privateKey.pkcs8DERRepresentation,
            privateKeyPEM: privateKey.pkcs8PEMRepresentation
        )
    }

    private static func makeRDN(oid: String, value: Data) throws -> Data {
        let oidTLV = try ASN1Helper.encodeOID(oid)
        let atv = ASN1Helper.sequence([oidTLV, value])
        return ASN1Helper.set([atv])
    }
}

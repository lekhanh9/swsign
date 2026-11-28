import Foundation
import Crypto
import CryptoExtras
@testable import SWSign

enum TestFixtures {
    static func generateSelfSignedCertificate(
        commonName: String = "Apple Development: Test (TEST000001)",
        teamID: String = "TEAM123456"
    ) throws -> (certDER: Data, keyDER: Data, certificate: X509Certificate, privateKey: _RSA.Signing.PrivateKey) {
        let privateKey = try _RSA.Signing.PrivateKey(keySize: .bits2048)
        let spki = privateKey.publicKey.derRepresentation

        let serialBytes = Data([0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0x01])
        let sha256RSAAlg = ASN1Helper.sequence([
            try ASN1Helper.encodeOID("1.2.840.113549.1.1.11"),
            ASN1Helper.null()
        ])

        let name = ASN1Helper.sequence([
            ASN1Helper.set([ASN1Helper.sequence([try ASN1Helper.encodeOID("2.5.4.6"), ASN1Helper.printableString("US")])]),
            ASN1Helper.set([ASN1Helper.sequence([try ASN1Helper.encodeOID("2.5.4.10"), ASN1Helper.utf8String("Test Org")])]),
            ASN1Helper.set([ASN1Helper.sequence([try ASN1Helper.encodeOID("2.5.4.11"), ASN1Helper.utf8String(teamID)])]),
            ASN1Helper.set([ASN1Helper.sequence([try ASN1Helper.encodeOID("2.5.4.3"), ASN1Helper.utf8String(commonName)])])
        ])

        let now = Date()
        let validity = ASN1Helper.sequence([
            ASN1Helper.utcTime(now.addingTimeInterval(-3600)),
            ASN1Helper.utcTime(now.addingTimeInterval(365 * 86400))
        ])

        let tbsCert = ASN1Helper.sequence([
            ASN1Helper.contextExplicit(0, [ASN1Helper.integer(2)]),
            ASN1Helper.unsignedInteger(rawBytes: serialBytes),
            sha256RSAAlg,
            name,
            validity,
            name,
            spki
        ])

        let sig = try privateKey.signature(for: SHA256.hash(data: tbsCert), padding: .insecurePKCS1v1_5)
        let certDER = ASN1Helper.sequence([
            tbsCert,
            sha256RSAAlg,
            ASN1Helper.bitString(sig.rawRepresentation)
        ])

        guard let x509 = X509Certificate(der: certDER) else {
            throw CertificateError.invalidData(cause: "Failed to parse generated self-signed X.509 cert")
        }
        return (certDER, privateKey.pkcs8DERRepresentation, x509, privateKey)
    }
}

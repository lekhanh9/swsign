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

        let extensions = ASN1Helper.contextExplicit(3, [
            ASN1Helper.sequence([
                ASN1Helper.sequence([
                    try ASN1Helper.encodeOID("2.5.29.19"), // basicConstraints
                    ASN1Helper.octetString(ASN1Helper.sequence([]))
                ])
            ])
        ])

        let tbsCert = ASN1Helper.sequence([
            ASN1Helper.contextExplicit(0, [ASN1Helper.integer(2)]),
            ASN1Helper.unsignedInteger(rawBytes: serialBytes),
            sha256RSAAlg,
            name,
            validity,
            name,
            spki,
            extensions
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

    static func makeMinimalARM64MachO(pageCount: Int = 2) -> Data {
        func writeU32LE(_ buf: inout Data, _ val: UInt32, at off: Int) {
            var v = val.littleEndian
            withUnsafeBytes(of: &v) { buf.replaceSubrange(off..<(off + 4), with: $0) }
        }
        func writeU64LE(_ buf: inout Data, _ val: UInt64, at off: Int) {
            var v = val.littleEndian
            withUnsafeBytes(of: &v) { buf.replaceSubrange(off..<(off + 8), with: $0) }
        }

        let pageSize = 0x4000
        let textSize = pageSize
        let linkeditSize = (pageCount - 1) * pageSize
        var data = Data(count: textSize + linkeditSize)

        // Mach header (32 bytes)
        writeU32LE(&data, 0xFEED_FACF, at: 0) // MH_MAGIC_64
        writeU32LE(&data, 0x0100_000C, at: 4) // CPU_TYPE_ARM64
        writeU32LE(&data, 0, at: 8)
        writeU32LE(&data, 0x0000_0002, at: 12) // MH_EXECUTE
        writeU32LE(&data, 2, at: 16)   // ncmds
        writeU32LE(&data, 144, at: 20) // sizeofcmds
        writeU32LE(&data, 0x0020_0085, at: 24)
        writeU32LE(&data, 0, at: 28)

        func writeSeg64(at off: Int, name: String, vmaddr: UInt64, vmsize: UInt64, fileoff: UInt64, filesize: UInt64, maxprot: UInt32, initprot: UInt32) {
            writeU32LE(&data, 0x0000_0019, at: off) // LC_SEGMENT_64
            writeU32LE(&data, 72, at: off + 4)
            let nameBytes = Array(name.utf8.prefix(16))
            data.replaceSubrange((off + 8)..<(off + 8 + nameBytes.count), with: nameBytes)
            writeU64LE(&data, vmaddr, at: off + 24)
            writeU64LE(&data, vmsize, at: off + 32)
            writeU64LE(&data, fileoff, at: off + 40)
            writeU64LE(&data, filesize, at: off + 48)
            writeU32LE(&data, maxprot, at: off + 56)
            writeU32LE(&data, initprot, at: off + 60)
            writeU32LE(&data, 0, at: off + 64)
            writeU32LE(&data, 0, at: off + 68)
        }

        writeSeg64(at: 32, name: "__TEXT", vmaddr: 0x1_0000_0000, vmsize: UInt64(textSize), fileoff: 0, filesize: UInt64(textSize), maxprot: 5, initprot: 5)
        writeSeg64(at: 104, name: "__LINKEDIT", vmaddr: 0x1_0000_0000 + UInt64(textSize), vmsize: UInt64(linkeditSize), fileoff: UInt64(textSize), filesize: UInt64(linkeditSize), maxprot: 1, initprot: 1)

        writeU32LE(&data, 0xD65F_03C0, at: 0x1000) // ARM64 ret
        return data
    }
}

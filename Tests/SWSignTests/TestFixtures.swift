import Foundation
import Crypto
import CryptoExtras
@testable import SWSign

enum TestFixtures {
    static func generateSelfSignedIdentity(
        commonName: String = "Apple Development: Test (TEST000001)",
        teamID: String = "TEAM123456"
    ) throws -> (certDER: Data, keyDER: Data, identity: SigningIdentity) {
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
        let identity = SigningIdentity(certificate: x509, privateKey: privateKey)
        return (certDER, privateKey.pkcs8DERRepresentation, identity)
    }

    /// Creates a minimal, valid 64-bit arm64 Mach-O executable with room to insert LC_CODE_SIGNATURE.
    static func makeMinimalARM64MachO(pageCount: Int = 2) -> Data {
        let pageSize = 0x4000 // 16KB
        let textSize = pageSize
        let linkeditSize = (pageCount - 1) * pageSize
        let totalSize = textSize + linkeditSize
        var data = Data(count: totalSize)

        let ncmds: UInt32 = 2
        // Each LC_SEGMENT_64 without sections is 72 bytes
        let sizeofcmds: UInt32 = 144

        // Mach header (32 bytes)
        data.writeUInt32LE(CodeSigningConstants.mhMagic64, at: 0)
        data.writeUInt32LE(0x0100_000C, at: 4) // CPU_TYPE_ARM64
        data.writeUInt32LE(0, at: 8)
        data.writeUInt32LE(CodeSigningConstants.mhExecute, at: 12)
        data.writeUInt32LE(ncmds, at: 16)
        data.writeUInt32LE(sizeofcmds, at: 20)
        data.writeUInt32LE(0x0020_0085, at: 24) // flags
        data.writeUInt32LE(0, at: 28) // reserved

        // Segment 0: __TEXT (cursor 32, size 72)
        func writeSeg64(at off: Int, name: String, vmaddr: UInt64, vmsize: UInt64, fileoff: UInt64, filesize: UInt64, maxprot: UInt32, initprot: UInt32) {
            data.writeUInt32LE(CodeSigningConstants.lcSegment64, at: off)
            data.writeUInt32LE(72, at: off + 4)
            let nameBytes = Array(name.utf8.prefix(16))
            data.replaceSubrange((off + 8)..<(off + 8 + nameBytes.count), with: nameBytes)
            data.writeUInt64LE(vmaddr, at: off + 24)
            data.writeUInt64LE(vmsize, at: off + 32)
            data.writeUInt64LE(fileoff, at: off + 40)
            data.writeUInt64LE(filesize, at: off + 48)
            data.writeUInt32LE(maxprot, at: off + 56)
            data.writeUInt32LE(initprot, at: off + 60)
            data.writeUInt32LE(0, at: off + 64)
            data.writeUInt32LE(0, at: off + 68)
        }

        writeSeg64(at: 32, name: "__TEXT", vmaddr: 0x1_0000_0000, vmsize: UInt64(textSize), fileoff: 0, filesize: UInt64(textSize), maxprot: 5, initprot: 5)
        writeSeg64(at: 104, name: "__LINKEDIT", vmaddr: 0x1_0000_0000 + UInt64(textSize), vmsize: UInt64(linkeditSize), fileoff: UInt64(textSize), filesize: UInt64(linkeditSize), maxprot: 1, initprot: 1)

        // Put recognizable code bytes inside __TEXT after header
        data.writeUInt32LE(0xD65F_03C0, at: 0x1000) // ARM64 ret
        return data
    }
}

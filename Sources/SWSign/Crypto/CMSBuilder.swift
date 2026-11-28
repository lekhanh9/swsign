import Foundation
import Crypto
import CryptoExtras

public enum CMSBuilder {
    private enum OID {
        static let idData = "1.2.840.113549.1.7.1"
        static let idSignedData = "1.2.840.113549.1.7.2"
        static let idSHA256 = "2.16.840.1.101.3.4.2.1"
        static let rsaEncryption = "1.2.840.113549.1.1.1"
        static let sha256WithRSA = "1.2.840.113549.1.1.11"
        static let contentType = "1.2.840.113549.1.9.3"
        static let messageDigest = "1.2.840.113549.1.9.4"
        static let signingTime = "1.2.840.113549.1.9.5"
        static let appleCDHashesPlist = "1.2.840.113635.100.9.1"
        static let appleCDHashes2 = "1.2.840.113635.100.9.2"
    }

    /// Builds a detached CMS `SignedData` blob formatted for Mach-O `CSSLOT_SIGNATURESLOT` (`0xfade0b01` wrapper payload).
    public static func buildCodeSignatureCMS(
        primaryCodeDirectoryDER: Data,
        cdHash20List: [Data],
        cdHash256List: [Data],
        leafCertificate: X509Certificate,
        chainCertificates: [X509Certificate] = [],
        privateKey: _RSA.Signing.PrivateKey,
        signingTime: Date = Date()
    ) throws -> Data {
        let messageDigestBytes = CryptoUtilities.sha256(primaryCodeDirectoryDER)

        let sha256AlgId = ASN1Helper.sequence([
            try ASN1Helper.encodeOID(OID.idSHA256),
            ASN1Helper.null()
        ])
        let digestAlgorithms = ASN1Helper.set([sha256AlgId])

        let encapContentInfo = ASN1Helper.sequence([
            try ASN1Helper.encodeOID(OID.idData)
        ])

        var certChoices: [Data] = [leafCertificate.rawDER]
        for extra in chainCertificates where extra.rawDER != leafCertificate.rawDER {
            certChoices.append(extra.rawDER)
        }
        let certificatesField = ASN1Helper.contextImplicitConstructed(0, certChoices)

        // Signed attributes (sorted lexicographically in DER SET OF encoding)
        let contentTypeAttr = ASN1Helper.sequence([
            try ASN1Helper.encodeOID(OID.contentType),
            ASN1Helper.set([try ASN1Helper.encodeOID(OID.idData)])
        ])
        let signingTimeAttr = ASN1Helper.sequence([
            try ASN1Helper.encodeOID(OID.signingTime),
            ASN1Helper.set([ASN1Helper.utcTime(signingTime)])
        ])
        let messageDigestAttr = ASN1Helper.sequence([
            try ASN1Helper.encodeOID(OID.messageDigest),
            ASN1Helper.set([ASN1Helper.octetString(messageDigestBytes)])
        ])

        var attrs: [Data] = [contentTypeAttr, signingTimeAttr, messageDigestAttr]

        if !cdHash20List.isEmpty {
            let plistDict: [String: Any] = ["cdhashes": cdHash20List]
            let plistData = try PropertyListSerialization.data(fromPropertyList: plistDict, format: .xml, options: 0)
            let cdHashesAttr = ASN1Helper.sequence([
                try ASN1Helper.encodeOID(OID.appleCDHashesPlist),
                ASN1Helper.set([ASN1Helper.octetString(plistData)])
            ])
            attrs.append(cdHashesAttr)
        }

        if !cdHash256List.isEmpty {
            let oid256 = try ASN1Helper.encodeOID(OID.appleCDHashes2)
            let values: [Data] = cdHash256List.map { digest32 in
                ASN1Helper.sequence([
                    sha256AlgId,
                    ASN1Helper.octetString(digest32)
                ])
            }
            let cdHashes2Attr = ASN1Helper.sequence([
                oid256,
                ASN1Helper.set(values)
            ])
            attrs.append(cdHashes2Attr)
        }

        let sortedAttrs = attrs.sorted { $0.lexicographicallyPrecedes($1) }

        // Sign DER SET OF SignedAttributes
        let signedAttrsForDigest = ASN1Helper.set(sortedAttrs)
        let digest = SHA256.hash(data: signedAttrsForDigest)
        let rsaSig = try privateKey.signature(for: digest, padding: .insecurePKCS1v1_5)

        let signedAttrsField = ASN1Helper.contextImplicitConstructed(0, sortedAttrs)
        let sid = ASN1Helper.sequence([
            leafCertificate.issuerDER,
            ASN1Helper.unsignedInteger(rawBytes: leafCertificate.serialNumberBytes)
        ])
        let sigAlg = ASN1Helper.sequence([
            try ASN1Helper.encodeOID(OID.rsaEncryption),
            ASN1Helper.null()
        ])

        let signerInfo = ASN1Helper.sequence([
            ASN1Helper.integer(1), // version
            sid,
            sha256AlgId,
            signedAttrsField,
            sigAlg,
            ASN1Helper.octetString(rsaSig.rawRepresentation)
        ])

        let signedData = ASN1Helper.sequence([
            ASN1Helper.integer(1), // CMSVersion = 1
            digestAlgorithms,
            encapContentInfo,
            certificatesField,
            ASN1Helper.set([signerInfo])
        ])

        return ASN1Helper.sequence([
            try ASN1Helper.encodeOID(OID.idSignedData),
            ASN1Helper.contextExplicit(0, [signedData])
        ])
    }

    /// Extracts embedded X.509 certificates from a CMS SignedData blob.
    public static func extractCertificates(from cmsData: Data) -> [X509Certificate] {
        guard let root = try? ASN1Helper.parseTree(from: cmsData),
              root.tag == 0x30,
              root.children.count >= 2,
              root.children[1].tag == 0xA0,
              let signedData = root.children[1].children.first,
              signedData.tag == 0x30 else {
            return []
        }

        for child in signedData.children where child.tag == 0xA0 {
            return child.children.compactMap { X509Certificate(der: $0.rawData) }
        }
        return []
    }

    /// Verifies the first SignerInfo RSA signature and `messageDigest` against the provided CodeDirectory DER.
    public static func verifyCodeSignatureCMS(
        _ cmsData: Data,
        primaryCodeDirectoryDER: Data
    ) -> Bool {
        guard let root = try? ASN1Helper.parseTree(from: cmsData),
              root.tag == 0x30,
              root.children.count >= 2,
              root.children[1].tag == 0xA0,
              let signedData = root.children[1].children.first,
              signedData.tag == 0x30 else {
            return false
        }

        let certs = extractCertificates(from: cmsData)
        guard let leaf = certs.first,
              let signerInfosSet = signedData.children.last(where: { $0.tag == 0x31 }),
              let signerInfo = signerInfosSet.children.first,
              signerInfo.children.count >= 6 else {
            return false
        }

        guard let signedAttrsNode = signerInfo.children.first(where: { $0.tag == 0xA0 }),
              let sigOctet = signerInfo.children.last, sigOctet.tag == 0x04 else {
            return false
        }

        // Verify messageDigest attribute matches SHA-256 of CodeDirectory
        let expectedDigest = CryptoUtilities.sha256(primaryCodeDirectoryDER)
        var foundDigestMatch = false
        for attr in signedAttrsNode.children where attr.children.count >= 2 {
            let attrOID = ASN1Helper.decodeOID(attr.children[0].value)
            if attrOID == OID.messageDigest,
               let val = attr.children[1].children.first,
               val.tag == 0x04,
               val.value == expectedDigest {
                foundDigestMatch = true
                break
            }
        }
        guard foundDigestMatch else { return false }

        // Reconstruct DER SET encoding of signedAttrs to verify RSA signature
        let signedAttrsSet = ASN1Helper.tlv(0x31, signedAttrsNode.value)
        guard let pubKey = try? _RSA.Signing.PublicKey(derRepresentation: leaf.subjectPublicKeyInfoDER) else {
            return false
        }
        let signature = _RSA.Signing.RSASignature(rawRepresentation: sigOctet.value)
        return pubKey.isValidSignature(signature, for: SHA256.hash(data: signedAttrsSet), padding: .insecurePKCS1v1_5)
    }
}

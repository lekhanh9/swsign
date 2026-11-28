import Foundation
import Crypto
import CryptoExtras

public struct PKCS12ExtractResult: Sendable {
    public let certificateDER: Data
    public let privateKeyDER: Data
    public let chainDERs: [Data]
}

public enum PKCS12Parser {
    private enum OID {
        static let data = "1.2.840.113549.1.7.1"
        static let encryptedData = "1.2.840.113549.1.7.6"
        static let keyBag = "1.2.840.113549.1.12.10.1.1"
        static let pkcs8ShroudedKeyBag = "1.2.840.113549.1.12.10.1.2"
        static let certBag = "1.2.840.113549.1.12.10.1.3"
        static let x509Certificate = "1.2.840.113549.1.9.22.1"
        static let pbes2 = "1.2.840.113549.1.5.13"
        static let pbkdf2 = "1.2.840.113549.1.5.12"
        static let pbeSHA1And3DES = "1.2.840.113549.1.12.1.3"
        static let hmacSHA1 = "1.2.840.113549.2.7"
        static let hmacSHA256 = "1.2.840.113549.2.9"
        static let aes128CBC = "2.16.840.1.101.3.4.1.2"
        static let aes192CBC = "2.16.840.1.101.3.4.1.22"
        static let aes256CBC = "2.16.840.1.101.3.4.1.42"
    }

    public static func extract(_ data: Data, password: String?) throws -> (cert: Data, key: Data) {
        let res = try extractWithChain(data, password: password)
        return (res.certificateDER, res.privateKeyDER)
    }

    public static func extractWithChain(_ data: Data, password: String?) throws -> PKCS12ExtractResult {
        let pfx: ASN1TLV
        do {
            pfx = try ASN1Helper.parseTree(from: data)
        } catch {
            throw CertificateError.pkcs12ImportFailed(cause: "Invalid ASN.1 structure: \(error.localizedDescription)")
        }

        guard pfx.tag == 0x30, pfx.children.count >= 2 else {
            throw CertificateError.pkcs12ImportFailed(cause: "Invalid PFX envelope")
        }

        let authSafeNode = pfx.children[1]
        guard let authSafeData = try unwrapOctetContent(authSafeNode) else {
            throw CertificateError.pkcs12ImportFailed(cause: "Missing authSafe content")
        }

        let contentInfos = try ASN1Helper.parseTree(from: authSafeData)
        guard contentInfos.tag == 0x30 else {
            throw CertificateError.pkcs12ImportFailed(cause: "AuthenticatedSafe is not a SEQUENCE")
        }

        let pwd = password ?? ""
        var certs: [Data] = []
        var keys: [Data] = []

        for ci in contentInfos.children {
            guard ci.tag == 0x30, ci.children.count >= 2, ci.children[0].tag == 0x06 else {
                continue
            }
            let contentType = ASN1Helper.decodeOID(ci.children[0].value)
            guard ci.children[1].tag == 0xA0, let inner = ci.children[1].children.first else {
                continue
            }

            let safeContentsBytes: Data
            if contentType == OID.data {
                safeContentsBytes = collectOctets(inner)
            } else if contentType == OID.encryptedData {
                guard inner.tag == 0x30, inner.children.count >= 2 else { continue }
                let encContentInfo = inner.children[1]
                guard encContentInfo.tag == 0x30, encContentInfo.children.count >= 3 else { continue }
                let algId = encContentInfo.children[1]
                let encryptedBytes = collectOctets(encContentInfo.children[2])
                safeContentsBytes = try decryptEncryptedData(algId: algId, ciphertext: encryptedBytes, password: pwd)
            } else {
                continue
            }

            let safeContents = try ASN1Helper.parseTree(from: safeContentsBytes)
            for bag in safeContents.children where bag.tag == 0x30 && bag.children.count >= 2 {
                guard bag.children[0].tag == 0x06 else { continue }
                let bagId = ASN1Helper.decodeOID(bag.children[0].value)
                guard bag.children[1].tag == 0xA0, let bagValue = bag.children[1].children.first else { continue }

                if bagId == OID.certBag {
                    if bagValue.tag == 0x30, bagValue.children.count >= 2,
                       bagValue.children[0].tag == 0x06,
                       ASN1Helper.decodeOID(bagValue.children[0].value) == OID.x509Certificate,
                       bagValue.children[1].tag == 0xA0,
                       let certOctet = bagValue.children[1].children.first {
                        let certDER = collectOctets(certOctet)
                        if !certDER.isEmpty { certs.append(certDER) }
                    }
                } else if bagId == OID.keyBag {
                    keys.append(ASN1Helper.reencodeDER(bagValue))
                } else if bagId == OID.pkcs8ShroudedKeyBag {
                    guard bagValue.tag == 0x30, bagValue.children.count >= 2 else { continue }
                    let algId = bagValue.children[0]
                    let encryptedKey = collectOctets(bagValue.children[1])
                    let decryptedKey = try decryptEncryptedData(algId: algId, ciphertext: encryptedKey, password: pwd)
                    keys.append(decryptedKey)
                }
            }
        }

        guard !certs.isEmpty else {
            throw CertificateError.pkcs12ImportFailed(cause: "No X.509 certificate found in PKCS#12 archive")
        }

        // Match private key to the leaf certificate SPKI if multiple certificates exist
        var matchedCertIndex = 0
        let privateKeyDER = keys.first ?? Data()
        if !privateKeyDER.isEmpty, let signingKey = try? loadRSAPrivateKey(from: privateKeyDER) {
            let expectedSPKI = signingKey.publicKey.derRepresentation
            if let idx = certs.firstIndex(where: { X509Certificate(der: $0)?.subjectPublicKeyInfoDER == expectedSPKI }) {
                matchedCertIndex = idx
            }
        }

        let leafCert = certs[matchedCertIndex]
        var chain: [Data] = []
        for (idx, cert) in certs.enumerated() where idx != matchedCertIndex {
            chain.append(cert)
        }

        return PKCS12ExtractResult(certificateDER: leafCert, privateKeyDER: privateKeyDER, chainDERs: chain)
    }

    public static func create(
        cert: Data,
        key: Data?,
        chain: [Data] = [],
        password: String?
    ) throws -> Data {
        guard let certDER = CertificateParser.extractDER(cert) else {
            throw CertificateError.invalidData(cause: "Invalid certificate data")
        }
        let keyDER = key.flatMap { CertificateParser.extractDER($0, boundaryKeyword: "PRIVATE KEY") } ?? key
        return try PKCS12Builder.build(certificateDER: certDER, privateKeyDER: keyDER, chainDER: chain, password: password)
    }

    public static func extractUnencrypted(_ data: Data) throws -> (cert: Data, key: Data) {
        try extract(data, password: nil)
    }

    public static func createUnencrypted(cert: Data, key: Data?) throws -> Data {
        try create(cert: cert, key: key, password: nil)
    }

    internal static func loadRSAPrivateKey(from keyData: Data) throws -> _RSA.Signing.PrivateKey {
        if let str = String(data: keyData, encoding: .utf8), str.contains("-----BEGIN "),
           let decoded = ASN1Helper.decodePEM(str) {
            return try loadRSAPrivateKey(from: decoded)
        }
        // PKCS#8 PrivateKeyInfo first, fallback to PKCS#1 RSAPrivateKey
        if let k = try? _RSA.Signing.PrivateKey(derRepresentation: keyData) {
            return k
        }
        if let pkcs8 = wrapPKCS1InPKCS8(pkcs1DER: keyData),
           let k = try? _RSA.Signing.PrivateKey(derRepresentation: pkcs8) {
            return k
        }
        throw CertificateError.invalidData(cause: "Unsupported RSA private key format")
    }

    private static func wrapPKCS1InPKCS8(pkcs1DER: Data) -> Data? {
        guard let tree = try? ASN1Helper.parseTree(from: pkcs1DER),
              tree.tag == 0x30,
              tree.children.count >= 9,
              let rsaOID = try? ASN1Helper.encodeOID("1.2.840.113549.1.1.1") else {
            return nil
        }
        let version = ASN1Helper.integer(0)
        let alg = ASN1Helper.sequence([rsaOID, ASN1Helper.null()])
        return ASN1Helper.sequence([version, alg, ASN1Helper.octetString(pkcs1DER)])
    }

    private static func unwrapOctetContent(_ contentInfo: ASN1TLV) throws -> Data? {
        guard contentInfo.tag == 0x30, contentInfo.children.count >= 2,
              contentInfo.children[0].tag == 0x06,
              ASN1Helper.decodeOID(contentInfo.children[0].value) == OID.data,
              contentInfo.children[1].tag == 0xA0,
              let inner = contentInfo.children[1].children.first else {
            return nil
        }
        return collectOctets(inner)
    }

    private static func collectOctets(_ node: ASN1TLV) -> Data {
        if node.tag == 0x04 && !node.isConstructed {
            return node.value
        }
        if !node.children.isEmpty {
            var out = Data()
            for child in node.children {
                out.append(collectOctets(child))
            }
            return out
        }
        return node.value
    }

    private static func decryptEncryptedData(algId: ASN1TLV, ciphertext: Data, password: String) throws -> Data {
        guard algId.tag == 0x30, algId.children.count >= 2, algId.children[0].tag == 0x06 else {
            throw CertificateError.pkcs12ImportFailed(cause: "Malformed encryption AlgorithmIdentifier")
        }
        let oid = ASN1Helper.decodeOID(algId.children[0].value)

        if oid == OID.pbes2 {
            let params = algId.children[1]
            guard params.tag == 0x30, params.children.count >= 2 else {
                throw CertificateError.pkcs12ImportFailed(cause: "Malformed PBES2 parameters")
            }
            let kdf = params.children[0]
            let enc = params.children[1]
            guard kdf.children.count >= 2,
                  kdf.children[0].tag == 0x06,
                  ASN1Helper.decodeOID(kdf.children[0].value) == OID.pbkdf2 else {
                throw CertificateError.pkcs12ImportFailed(cause: "Unsupported PBES2 KDF")
            }
            let pbkdf2Params = kdf.children[1]
            guard pbkdf2Params.children.count >= 2 else {
                throw CertificateError.pkcs12ImportFailed(cause: "Malformed PBKDF2 parameters")
            }
            let salt = pbkdf2Params.children[0].value
            let iterations = decodePositiveInt(pbkdf2Params.children[1].value)

            var prfOID = OID.hmacSHA1
            var keyLenOverride: Int?
            for child in pbkdf2Params.children.dropFirst(2) {
                if child.tag == 0x02 {
                    keyLenOverride = decodePositiveInt(child.value)
                } else if child.tag == 0x30, let o = child.children.first, o.tag == 0x06 {
                    prfOID = ASN1Helper.decodeOID(o.value)
                }
            }

            guard enc.children.count >= 2, enc.children[0].tag == 0x06 else {
                throw CertificateError.pkcs12ImportFailed(cause: "Malformed PBES2 cipher")
            }
            let cipherOID = ASN1Helper.decodeOID(enc.children[0].value)
            let iv = enc.children[1].value

            let keyLength: Int
            switch cipherOID {
            case OID.aes128CBC: keyLength = keyLenOverride ?? 16
            case OID.aes192CBC: keyLength = keyLenOverride ?? 24
            case OID.aes256CBC: keyLength = keyLenOverride ?? 32
            default:
                throw CertificateError.pkcs12ImportFailed(cause: "Unsupported PBES2 cipher OID \(cipherOID)")
            }

            let passData = Data(password.utf8)
            let derivedKey: Data?
            if prfOID == OID.hmacSHA256 {
                derivedKey = CryptoUtilities.pbkdf2SHA256(password: passData, salt: salt, rounds: iterations, outputLength: keyLength)
            } else {
                derivedKey = CryptoUtilities.pbkdf2SHA1(password: passData, salt: salt, rounds: iterations, outputLength: keyLength)
            }

            guard let key = derivedKey,
                  let plaintext = CryptoUtilities.aesCBCDecrypt(key: key, iv: iv, ciphertext: ciphertext) else {
                throw CertificateError.decryptionFailed(cause: "PBES2 AES-CBC decryption failed")
            }
            return plaintext
        }

        if oid == OID.pbeSHA1And3DES {
            let params = algId.children[1]
            guard params.tag == 0x30, params.children.count >= 2 else {
                throw CertificateError.pkcs12ImportFailed(cause: "Malformed PBE parameters")
            }
            let salt = params.children[0].value
            let iterations = decodePositiveInt(params.children[1].value)
            let key = LegacyPKCS12Crypto.deriveKey(
                password: password,
                salt: salt,
                iterations: iterations,
                id: 1,
                outputLength: 24,
                hash: .sha1
            )
            let iv = LegacyPKCS12Crypto.deriveKey(
                password: password,
                salt: salt,
                iterations: iterations,
                id: 2,
                outputLength: 8,
                hash: .sha1
            )
            guard let plaintext = LegacyPKCS12Crypto.decrypt3DESCBC(key: key, iv: iv, ciphertext: ciphertext) else {
                throw CertificateError.decryptionFailed(cause: "PKCS#12 3DES decryption failed")
            }
            return plaintext
        }

        throw CertificateError.pkcs12ImportFailed(cause: "Unsupported PKCS#12 cipher OID \(oid)")
    }

    private static func decodePositiveInt(_ data: Data) -> Int {
        var val = 0
        for b in data {
            val = (val << 8) | Int(b)
        }
        return max(1, val)
    }
}

public enum PKCS12Builder {
    public static func build(
        certificateDER: Data,
        privateKeyDER: Data?,
        chainDER: [Data] = [],
        password: String?
    ) throws -> Data {
        let localKeyId = CryptoUtilities.sha1(certificateDER)
        let friendlyName = X509Certificate(der: certificateDER)?.commonName ?? "SWSign Certificate"

        // Certificate bag attributes
        let certAttrs = ASN1Helper.set([
            try makeAttribute(oid: "1.2.840.113549.1.9.21", value: ASN1Helper.octetString(localKeyId)),
            try makeAttribute(oid: "1.2.840.113549.1.9.20", value: ASN1Helper.tlv(0x1E, encodeBMPString(friendlyName)))
        ])

        var certBags: [Data] = [
            try makeCertBag(certDER: certificateDER, attributes: certAttrs)
        ]
        for extraCert in chainDER {
            certBags.append(try makeCertBag(certDER: extraCert, attributes: nil))
        }
        let certSafeContents = ASN1Helper.sequence(certBags)
        let certContentInfo = ASN1Helper.sequence([
            try ASN1Helper.encodeOID("1.2.840.113549.1.7.1"),
            ASN1Helper.contextExplicit(0, [ASN1Helper.octetString(certSafeContents)])
        ])

        var authSafeContentInfos: [Data] = [certContentInfo]

        if let rawKey = privateKeyDER, !rawKey.isEmpty {
            let signingKey = try PKCS12Parser.loadRSAPrivateKey(from: rawKey)
            let pkcs8 = signingKey.pkcs8DERRepresentation

            let keyAttrs = ASN1Helper.set([
                try makeAttribute(oid: "1.2.840.113549.1.9.21", value: ASN1Helper.octetString(localKeyId))
            ])

            let keyBag: Data
            if let pwd = password, !pwd.isEmpty {
                let salt = CryptoUtilities.randomBytes(count: 16)
                let iv = CryptoUtilities.randomBytes(count: 16)
                let iterations = 2048
                guard let key = CryptoUtilities.pbkdf2SHA256(
                    password: Data(pwd.utf8),
                    salt: salt,
                    rounds: iterations,
                    outputLength: 32
                ), let encryptedKey = CryptoUtilities.aesCBCEncrypt(key: key, iv: iv, plaintext: pkcs8) else {
                    throw CertificateError.pkcs12ExportFailed(cause: "Failed to encrypt private key with PBES2")
                }

                let pbkdf2Alg = ASN1Helper.sequence([
                    try ASN1Helper.encodeOID("1.2.840.113549.1.5.12"),
                    ASN1Helper.sequence([
                        ASN1Helper.octetString(salt),
                        ASN1Helper.integer(iterations),
                        ASN1Helper.sequence([
                            try ASN1Helper.encodeOID("1.2.840.113549.2.9"), // hmacWithSHA256
                            ASN1Helper.null()
                        ])
                    ])
                ])
                let encScheme = ASN1Helper.sequence([
                    try ASN1Helper.encodeOID("2.16.840.1.101.3.4.1.42"), // aes256-CBC
                    ASN1Helper.octetString(iv)
                ])
                let pbes2Alg = ASN1Helper.sequence([
                    try ASN1Helper.encodeOID("1.2.840.113549.1.5.13"),
                    ASN1Helper.sequence([pbkdf2Alg, encScheme])
                ])
                let encryptedKeyInfo = ASN1Helper.sequence([
                    pbes2Alg,
                    ASN1Helper.octetString(encryptedKey)
                ])
                keyBag = ASN1Helper.sequence([
                    try ASN1Helper.encodeOID("1.2.840.113549.1.12.10.1.2"), // pkcs8ShroudedKeyBag
                    ASN1Helper.contextExplicit(0, [encryptedKeyInfo]),
                    keyAttrs
                ])
            } else {
                keyBag = ASN1Helper.sequence([
                    try ASN1Helper.encodeOID("1.2.840.113549.1.12.10.1.1"), // keyBag
                    ASN1Helper.contextExplicit(0, [pkcs8]),
                    keyAttrs
                ])
            }

            let keySafeContents = ASN1Helper.sequence([keyBag])
            let keyContentInfo = ASN1Helper.sequence([
                try ASN1Helper.encodeOID("1.2.840.113549.1.7.1"),
                ASN1Helper.contextExplicit(0, [ASN1Helper.octetString(keySafeContents)])
            ])
            authSafeContentInfos.append(keyContentInfo)
        }

        let authSafeBytes = ASN1Helper.sequence(authSafeContentInfos)
        let authSafeContentInfo = ASN1Helper.sequence([
            try ASN1Helper.encodeOID("1.2.840.113549.1.7.1"),
            ASN1Helper.contextExplicit(0, [ASN1Helper.octetString(authSafeBytes)])
        ])

        var pfxElements: [Data] = [ASN1Helper.integer(3), authSafeContentInfo]

        if let pwd = password, !pwd.isEmpty {
            let macSalt = CryptoUtilities.randomBytes(count: 16)
            let macIterations = 2048
            let macKey = LegacyPKCS12Crypto.deriveKey(
                password: pwd,
                salt: macSalt,
                iterations: macIterations,
                id: 3,
                outputLength: 32,
                hash: .sha256
            )
            let macDigest = CryptoUtilities.hmacSHA256(key: macKey, data: authSafeBytes)
            let digestInfo = ASN1Helper.sequence([
                ASN1Helper.sequence([
                    try ASN1Helper.encodeOID("2.16.840.1.101.3.4.2.1"), // sha256
                    ASN1Helper.null()
                ]),
                ASN1Helper.octetString(macDigest)
            ])
            let macData = ASN1Helper.sequence([
                digestInfo,
                ASN1Helper.octetString(macSalt),
                ASN1Helper.integer(macIterations)
            ])
            pfxElements.append(macData)
        }

        return ASN1Helper.sequence(pfxElements)
    }

    private static func makeCertBag(certDER: Data, attributes: Data?) throws -> Data {
        let certValue = ASN1Helper.sequence([
            try ASN1Helper.encodeOID("1.2.840.113549.1.9.22.1"), // x509Certificate
            ASN1Helper.contextExplicit(0, [ASN1Helper.octetString(certDER)])
        ])
        var elements: [Data] = [
            try ASN1Helper.encodeOID("1.2.840.113549.1.12.10.1.3"), // certBag
            ASN1Helper.contextExplicit(0, [certValue])
        ]
        if let attributes {
            elements.append(attributes)
        }
        return ASN1Helper.sequence(elements)
    }

    private static func makeAttribute(oid: String, value: Data) throws -> Data {
        ASN1Helper.sequence([
            try ASN1Helper.encodeOID(oid),
            ASN1Helper.set([value])
        ])
    }

    private static func encodeBMPString(_ text: String) -> Data {
        var out = Data()
        for unit in text.utf16 {
            out.append(UInt8((unit >> 8) & 0xff))
            out.append(UInt8(unit & 0xff))
        }
        return out
    }
}

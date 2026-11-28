import Foundation
import Testing
import Crypto
@testable import SWSign

@Suite("Pure Swift Crypto & PKI Tests")
struct CryptoTests {
    @Test
    func bigUIntArithmeticAndModPow() {
        let a = BigUInt(hexString: "123456789ABCDEF0123456789ABCDEF0")!
        let b = BigUInt(hexString: "FEDCBA9876543210")!
        let sum = a + b
        #expect(sum - b == a)

        let (q, r) = a.quotientAndRemainder(dividingBy: b)
        #expect(q * b + r == a)
        #expect(r < b)

        // 2^100 mod 1_000_000_007 == 976371285
        let base = BigUInt(2)
        let exp = BigUInt(100)
        let mod = BigUInt(1_000_000_007)
        let result = base.modPow(exponent: exp, modulus: mod)
        #expect(result == BigUInt(976_371_285))

        // RFC 5054 2048-bit modulus non-trivial modPow check
        let priv = BigUInt(data: Data(repeating: 0x42, count: 32))
        let pub = SRPClient.generator.modPow(exponent: priv, modulus: SRPClient.modulus)
        #expect(pub.toData(paddedTo: 256).count == 256)
        #expect(pub > .one && pub < SRPClient.modulus)
    }

    @Test
    func srpFullClientServerHandshake() throws {
        let username = "user@example.com"
        let passwordBytes = Data("super-secret-password".utf8)
        let salt = Data((0..<16).map { UInt8($0 + 1) })
        let n = SRPClient.modulus
        let g = SRPClient.generator
        let nBytes = n.toData(paddedTo: 256)
        let gBytes = g.toData(paddedTo: 256)

        // Compute verifier v = g^x mod N on simulated server
        var innerH = SHA256()
        innerH.update(data: Data(username.utf8))
        innerH.update(data: Data(":".utf8))
        innerH.update(data: passwordBytes)
        var xH = SHA256()
        xH.update(data: salt)
        xH.update(data: Data(innerH.finalize()))
        let x = BigUInt(data: Data(xH.finalize()))
        let v = g.modPow(exponent: x, modulus: n)

        let k = BigUInt(data: CryptoUtilities.sha256(nBytes + gBytes))
        let bPriv = BigUInt(data: Data(repeating: 0x77, count: 32))
        let bigB = (k * v + g.modPow(exponent: bPriv, modulus: n)) % n
        let bData = bigB.toData(paddedTo: 256)

        let client = SRPClient()
        let aData = try #require(client.startAuthentication())
        #expect(aData.count == 256)

        let m1 = try #require(client.processChallenge(
            username: username,
            password: passwordBytes,
            salt: salt,
            serverPublicKey: bData
        ))
        #expect(m1.count == 32)

        // Server computes shared secret S = (A * v^u)^b mod N
        let bigA = BigUInt(data: aData)
        let u = BigUInt(data: CryptoUtilities.sha256(aData + bData))
        let serverS = ((bigA * v.modPow(exponent: u, modulus: n)) % n).modPow(exponent: bPriv, modulus: n)
        let serverK = CryptoUtilities.sha256(serverS.toData(paddedTo: 256))
        #expect(client.sessionKey() == serverK)

        let serverM2 = CryptoUtilities.sha256(aData + m1 + serverK)
        #expect(client.verifyServerProof(serverM2))
    }

    @Test
    func aesCbcGcmAnd3DES() throws {
        let key = Data(repeating: 0x11, count: 32)
        let iv = Data(repeating: 0x22, count: 32) // also verifies slicing 32-byte spdIV -> 16 bytes
        let plain = Data("Hello Apple GrandSlam!".utf8)

        let encCBC = try #require(CryptoUtilities.aesCBCEncrypt(key: key, iv: iv, plaintext: plain))
        let decCBC = try #require(CryptoUtilities.aesCBCDecrypt(key: key, iv: iv, ciphertext: encCBC))
        #expect(decCBC == plain)

        // Apple apptokens uses 16-byte nonce + 3-byte AAD
        let gcmNonce = Data(repeating: 0x33, count: 16)
        let aad = Data("app".utf8)
        let sealed = try #require(CryptoUtilities.aesGCMEncrypt(key: key, nonce: gcmNonce, aad: aad, plaintext: plain))
        let opened = try #require(CryptoUtilities.aesGCMDecrypt(key: key, nonce: gcmNonce, aad: aad, ciphertext: sealed.ciphertext, tag: sealed.tag))
        #expect(opened == plain)

        // 3DES-EDE-CBC round-trip
        let k3des = Data(repeating: 0x44, count: 24)
        let iv8 = Data(repeating: 0x55, count: 8)
        let enc3 = try #require(LegacyPKCS12Crypto.encrypt3DESCBC(key: k3des, iv: iv8, plaintext: plain))
        let dec3 = try #require(LegacyPKCS12Crypto.decrypt3DESCBC(key: k3des, iv: iv8, ciphertext: enc3))
        #expect(dec3 == plain)
    }

    @Test
    func csrX509Pkcs12AndCmsRoundtrip() throws {
        let csrReq = try CertificateRequest(machineName: "TestMac")
        #expect(String(decoding: csrReq.csrData, as: UTF8.self).contains("BEGIN CERTIFICATE REQUEST"))
        #expect(String(decoding: csrReq.privateKey, as: UTF8.self).contains("BEGIN PRIVATE KEY"))

        let (certDER, keyDER, identity) = try TestFixtures.generateSelfSignedIdentity(
            commonName: "Apple Development: Dev (ABC123)",
            teamID: "TEAM999999"
        )
        #expect(identity.certificate.commonName == "Apple Development: Dev (ABC123)")
        #expect(identity.certificate.teamIdentifier == "TEAM999999")

        // Password-protected PKCS#12 round-trip
        let p12Encrypted = try PKCS12Builder.build(certificateDER: certDER, privateKeyDER: keyDER, password: "secret")
        let extracted = try PKCS12Parser.extract(p12Encrypted, password: "secret")
        #expect(extracted.cert == certDER)
        #expect(extracted.key == keyDER)

        // KeyStore convenience init & export
        let ks = try KeyStore(p12Data: p12Encrypted, password: "secret")
        #expect(ks.certificate.teamIdentifier == "TEAM999999")
        let p12Unencrypted = try ks.exportP12(password: nil)
        let extractedUnenc = try PKCS12Parser.extractUnencrypted(p12Unencrypted)
        #expect(extractedUnenc.cert == certDER)

        // CMS SignedData verify
        let fakeCD = Data("fake-codedirectory-blob".utf8)
        let cdHash = CryptoUtilities.sha256(fakeCD)
        let cms = try CMSBuilder.buildCodeSignatureCMS(
            primaryCodeDirectoryDER: fakeCD,
            cdHash20List: [Data(cdHash.prefix(20))],
            cdHash256List: [cdHash],
            leafCertificate: identity.certificate,
            privateKey: identity.privateKey
        )
        #expect(CMSBuilder.verifyCodeSignatureCMS(cms, primaryCodeDirectoryDER: fakeCD))
        #expect(!CMSBuilder.verifyCodeSignatureCMS(cms, primaryCodeDirectoryDER: Data("tampered".utf8)))
    }
}

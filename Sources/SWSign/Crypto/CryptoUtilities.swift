import Foundation
import Crypto
import CryptoExtras

public enum CryptoUtilities {
    public static func randomBytes(count: Int) -> Data {
        var bytes = [UInt8](repeating: 0, count: count)
        var generator = SystemRandomNumberGenerator()
        for i in 0..<count {
            bytes[i] = UInt8.random(in: 0...255, using: &generator)
        }
        return Data(bytes)
    }

    public static func sha1(_ data: Data) -> Data {
        Data(Insecure.SHA1.hash(data: data))
    }

    public static func sha256(_ data: Data) -> Data {
        Data(SHA256.hash(data: data))
    }

    public static func hmacSHA1(key: Data, data: Data) -> Data {
        let mac = HMAC<Insecure.SHA1>.authenticationCode(for: data, using: SymmetricKey(data: key))
        return Data(mac)
    }

    public static func hmacSHA256(key: Data, data: Data) -> Data {
        let mac = HMAC<SHA256>.authenticationCode(for: data, using: SymmetricKey(data: key))
        return Data(mac)
    }

    public static func hmacSHA256(key: Data, strings: [String]) -> Data? {
        var hmac = HMAC<SHA256>(key: SymmetricKey(data: key))
        for str in strings {
            hmac.update(data: Data(str.utf8))
        }
        return Data(hmac.finalize())
    }

    public static func pbkdf2SHA256(
        password: Data,
        salt: Data,
        rounds: Int,
        outputLength: Int
    ) -> Data? {
        guard rounds > 0, outputLength > 0 else { return nil }
        guard let key = try? KDF.Insecure.PBKDF2.deriveKey(
            from: password,
            salt: salt,
            using: .sha256,
            outputByteCount: outputLength,
            unsafeUncheckedRounds: rounds
        ) else {
            return nil
        }
        return key.withUnsafeBytes { Data($0) }
    }

    public static func pbkdf2SHA1(
        password: Data,
        salt: Data,
        rounds: Int,
        outputLength: Int
    ) -> Data? {
        guard rounds > 0, outputLength > 0 else { return nil }
        guard let key = try? KDF.Insecure.PBKDF2.deriveKey(
            from: password,
            salt: salt,
            using: .insecureSHA1,
            outputByteCount: outputLength,
            unsafeUncheckedRounds: rounds
        ) else {
            return nil
        }
        return key.withUnsafeBytes { Data($0) }
    }

    public static func aesCBCEncrypt(key: Data, iv: Data, plaintext: Data) -> Data? {
        guard iv.count >= 16,
              let cbcIV = try? AES._CBC.IV(ivBytes: iv.prefix(16)) else {
            return nil
        }
        return try? AES._CBC.encrypt(plaintext, using: SymmetricKey(data: key), iv: cbcIV)
    }

    public static func aesCBCDecrypt(key: Data, iv: Data, ciphertext: Data) -> Data? {
        guard iv.count >= 16,
              let cbcIV = try? AES._CBC.IV(ivBytes: iv.prefix(16)) else {
            return nil
        }
        return try? AES._CBC.decrypt(ciphertext, using: SymmetricKey(data: key), iv: cbcIV)
    }

    public static func aesGCMEncrypt(
        key: Data,
        nonce: Data,
        aad: Data = Data(),
        plaintext: Data
    ) -> (ciphertext: Data, tag: Data)? {
        guard let gcmNonce = try? AES.GCM.Nonce(data: nonce),
              let sealed = try? AES.GCM.seal(plaintext, using: SymmetricKey(data: key), nonce: gcmNonce, authenticating: aad) else {
            return nil
        }
        return (sealed.ciphertext, sealed.tag)
    }

    public static func aesGCMDecrypt(
        key: Data,
        nonce: Data,
        aad: Data = Data(),
        ciphertext: Data,
        tag: Data
    ) -> Data? {
        guard let gcmNonce = try? AES.GCM.Nonce(data: nonce),
              let sealedBox = try? AES.GCM.SealedBox(nonce: gcmNonce, ciphertext: ciphertext, tag: tag) else {
            return nil
        }
        return try? AES.GCM.open(sealedBox, using: SymmetricKey(data: key), authenticating: aad)
    }
}

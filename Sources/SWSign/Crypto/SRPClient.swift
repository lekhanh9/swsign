import Foundation
import Crypto

/// Pure-Swift SRP-6a client configured with RFC 5054 2048-bit parameters for Apple GrandSlam.
public final class SRPClient: @unchecked Sendable {
    // RFC 5054 Appendix A 2048-bit safe prime modulus (256 bytes big-endian).
    private static let modulusHex =
        "AC6BDB41324A9A9BF166DE5E1389582FAF72B6651987EE07FC3192943DB56050" +
        "A37329CBB4A099ED8193E0757767A13DD52312AB4B03310DCD7F48A9DA04FD50" +
        "E8083969EDB767B0CF6095179A163AB3661A05FBD5FAAAE82918A9962F0B93B8" +
        "55F97993EC975EEAA80D740ADBF4FF747359D041D5C33EA71D281E446B14773B" +
        "CA97B43A23FB801676BD207A436C6481F1D2B9078717461A5B9D32E688F87748" +
        "544523B524B0D57D5EA77A2775D2ECFA032CFBDBF52FB3786160279004E57AE6" +
        "AF874E7303CE53299CCC041C7BC308D82A5698F3A8D0C38271AE35F8E9DBFBB6" +
        "94B5C803D89F7AE435DE236D525F54759B65E372FCD68EF20FA7111F9E4AFF73"

    public static let modulus = BigUInt(hexString: modulusHex)!
    public static let generator = BigUInt(2)
    public static let modulusLength = 256

    private let lock = NSLock()
    private var secretA: BigUInt?
    private var publicA: Data?
    private var serverProofM2: Data?
    private var sharedKey: Data?

    public init() {}

    /// Generates client ephemeral keypair `(a, A)` and returns 256-byte big-endian `A`.
    public func startAuthentication() -> Data? {
        let randomBytes = CryptoUtilities.randomBytes(count: 32)
        return startAuthentication(privateBytes: randomBytes)
    }

    internal func startAuthentication(privateBytes: Data) -> Data? {
        let a = BigUInt(data: privateBytes)
        guard !a.isZero else { return nil }
        let bigA = Self.generator.modPow(exponent: a, modulus: Self.modulus)
        let aData = bigA.toData(paddedTo: Self.modulusLength)
        lock.withLock {
            self.secretA = a
            self.publicA = aData
            self.serverProofM2 = nil
            self.sharedKey = nil
        }
        return aData
    }

    /// Processes server challenge `(salt, B)` and returns client proof `M1`.
    public func processChallenge(
        username: String,
        password: Data,
        salt: Data,
        serverPublicKey: Data
    ) -> Data? {
        let (aOpt, aDataOpt) = lock.withLock { (secretA, publicA) }
        guard let a = aOpt, let aData = aDataOpt else { return nil }

        let n = Self.modulus
        let g = Self.generator
        let nBytes = n.toData(paddedTo: Self.modulusLength)
        let gBytes = g.toData(paddedTo: Self.modulusLength)

        let bigB = BigUInt(data: serverPublicKey)
        guard !(bigB % n).isZero else { return nil }
        let bData = bigB.toData(paddedTo: Self.modulusLength)

        // k = H(N || pad(g))
        var kHasher = SHA256()
        kHasher.update(data: nBytes)
        kHasher.update(data: gBytes)
        let k = BigUInt(data: Data(kHasher.finalize()))

        // u = H(pad(A) || pad(B))
        var uHasher = SHA256()
        uHasher.update(data: aData)
        uHasher.update(data: bData)
        let u = BigUInt(data: Data(uHasher.finalize()))
        guard !u.isZero else { return nil }

        // Inner digest H(username + ":" + passwordBytes)
        var innerHasher = SHA256()
        innerHasher.update(data: Data(username.utf8))
        innerHasher.update(data: Data(":".utf8))
        innerHasher.update(data: password)
        let innerDigest = Data(innerHasher.finalize())

        // x = H(salt || innerDigest)
        var xHasher = SHA256()
        xHasher.update(data: salt)
        xHasher.update(data: innerDigest)
        let x = BigUInt(data: Data(xHasher.finalize()))

        // v = g^x mod N
        let v = g.modPow(exponent: x, modulus: n)
        let kv = (k * v) % n
        let base = BigUInt.modSub(bigB, kv, modulus: n)
        let exp = a + (u * x)
        let bigS = base.modPow(exponent: exp, modulus: n)
        let sData = bigS.toData(paddedTo: Self.modulusLength)

        // K = H(S)
        let keyK = Data(SHA256.hash(data: sData))

        // H(N) XOR H(g)
        let hN = Data(SHA256.hash(data: nBytes))
        let hG = Data(SHA256.hash(data: gBytes))
        var hXor = Data(count: hN.count)
        for i in 0..<hN.count {
            hXor[i] = hN[i] ^ hG[i]
        }

        let hUser = Data(SHA256.hash(data: Data(username.utf8)))

        // M1 = H( (H(N) XOR H(g)) || H(username) || salt || A || B || K )
        var m1Hasher = SHA256()
        m1Hasher.update(data: hXor)
        m1Hasher.update(data: hUser)
        m1Hasher.update(data: salt)
        m1Hasher.update(data: aData)
        m1Hasher.update(data: bData)
        m1Hasher.update(data: keyK)
        let m1 = Data(m1Hasher.finalize())

        // M2 = H(A || M1 || K)
        var m2Hasher = SHA256()
        m2Hasher.update(data: aData)
        m2Hasher.update(data: m1)
        m2Hasher.update(data: keyK)
        let m2 = Data(m2Hasher.finalize())

        lock.withLock {
            self.sharedKey = keyK
            self.serverProofM2 = m2
        }

        return m1
    }

    public func verifyServerProof(_ proof: Data) -> Bool {
        let expected = lock.withLock { serverProofM2 }
        guard let expected else { return false }
        return constantTimeEqual(expected, proof)
    }

    public func sessionKey() -> Data? {
        lock.withLock { sharedKey }
    }

    private func constantTimeEqual(_ lhs: Data, _ rhs: Data) -> Bool {
        guard lhs.count == rhs.count else { return false }
        var diff: UInt8 = 0
        for (a, b) in zip(lhs, rhs) {
            diff |= a ^ b
        }
        return diff == 0
    }
}

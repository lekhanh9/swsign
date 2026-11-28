import Foundation
import Crypto

/// Pure-Swift 3DES-EDE-CBC and RFC 7292 PKCS#12 KDF helpers for legacy PKCS#12 archives.
internal enum LegacyPKCS12Crypto {
    // MARK: - RFC 7292 Appendix B Key Derivation

    enum PKCS12Hash {
        case sha1
        case sha256

        var blockSize: Int { 64 }
        var digestSize: Int {
            switch self {
            case .sha1: return 20
            case .sha256: return 32
            }
        }

        func hash(_ data: Data) -> Data {
            switch self {
            case .sha1: return Data(Insecure.SHA1.hash(data: data))
            case .sha256: return Data(SHA256.hash(data: data))
            }
        }
    }

    /// Encodes a password string into PKCS#12 BMPString (UTF-16BE + 2-byte NUL terminator).
    static func bmpPasswordBytes(_ password: String) -> Data {
        if password.isEmpty {
            return Data([0, 0])
        }
        var out = Data()
        for unit in password.utf16 {
            out.append(UInt8((unit >> 8) & 0xff))
            out.append(UInt8(unit & 0xff))
        }
        out.append(contentsOf: [0, 0])
        return out
    }

    /// Derives bytes according to RFC 7292 Appendix B.2.
    /// `id`: 1 = key material, 2 = IV material, 3 = MAC key.
    static func deriveKey(
        password: String,
        salt: Data,
        iterations: Int,
        id: UInt8,
        outputLength: Int,
        hash: PKCS12Hash
    ) -> Data {
        let v = hash.blockSize
        let u = hash.digestSize
        let passData = bmpPasswordBytes(password)

        func pad(_ input: Data) -> [UInt8] {
            if input.isEmpty { return [] }
            let count = v * ((input.count + v - 1) / v)
            var out = [UInt8](repeating: 0, count: count)
            let bytes = Array(input)
            for i in 0..<count {
                out[i] = bytes[i % bytes.count]
            }
            return out
        }

        let D = [UInt8](repeating: id, count: v)
        let S = pad(salt)
        let P = pad(passData)
        var I = S + P
        let c = (outputLength + u - 1) / u
        var derived = Data()

        for i in 1...max(1, c) {
            var A = hash.hash(Data(D + I))
            if iterations > 1 {
                for _ in 1..<iterations {
                    A = hash.hash(A)
                }
            }
            derived.append(A)
            if i < c, !I.isEmpty {
                var B = [UInt8](repeating: 0, count: v)
                let aBytes = Array(A)
                for idx in 0..<v {
                    B[idx] = aBytes[idx % aBytes.count]
                }
                let BPlus1 = addOneMod(B)
                var j = 0
                while j < I.count {
                    var carry: UInt16 = 0
                    for k in stride(from: v - 1, through: 0, by: -1) {
                        let sum = UInt16(I[j + k]) + UInt16(BPlus1[k]) + carry
                        I[j + k] = UInt8(sum & 0xff)
                        carry = sum >> 8
                    }
                    j += v
                }
            }
        }
        return Data(derived.prefix(outputLength))
    }

    private static func addOneMod(_ bytes: [UInt8]) -> [UInt8] {
        var out = bytes
        var carry: UInt16 = 1
        for i in stride(from: out.count - 1, through: 0, by: -1) {
            let sum = UInt16(out[i]) + carry
            out[i] = UInt8(sum & 0xff)
            carry = sum >> 8
        }
        return out
    }

    // MARK: - 3DES-EDE-CBC

    static func decrypt3DESCBC(key: Data, iv: Data, ciphertext: Data) -> Data? {
        guard key.count == 24, iv.count == 8, !ciphertext.isEmpty, ciphertext.count % 8 == 0 else {
            return nil
        }
        let k1 = DES.subkeys(Array(key[0..<8]))
        let k2 = DES.subkeys(Array(key[8..<16]))
        let k3 = DES.subkeys(Array(key[16..<24]))

        var prev = Array(iv)
        var out = Data(capacity: ciphertext.count)
        let bytes = Array(ciphertext)
        var offset = 0
        while offset < bytes.count {
            let block = Array(bytes[offset..<(offset + 8)])
            let b1 = DES.cryptBlock(block, subkeys: k3, decrypt: true)
            let b2 = DES.cryptBlock(b1, subkeys: k2, decrypt: false)
            var plain = DES.cryptBlock(b2, subkeys: k1, decrypt: true)
            for i in 0..<8 {
                plain[i] ^= prev[i]
            }
            out.append(contentsOf: plain)
            prev = block
            offset += 8
        }

        guard let padLen = out.last, padLen >= 1, padLen <= 8, out.count >= Int(padLen) else {
            return nil
        }
        for i in (out.count - Int(padLen))..<out.count {
            if out[i] != padLen { return nil }
        }
        return out.dropLast(Int(padLen))
    }

    static func encrypt3DESCBC(key: Data, iv: Data, plaintext: Data) -> Data? {
        guard key.count == 24, iv.count == 8 else { return nil }
        let k1 = DES.subkeys(Array(key[0..<8]))
        let k2 = DES.subkeys(Array(key[8..<16]))
        let k3 = DES.subkeys(Array(key[16..<24]))

        let padLen = 8 - (plaintext.count % 8)
        var padded = Array(plaintext)
        padded.append(contentsOf: repeatElement(UInt8(padLen), count: padLen))

        var prev = Array(iv)
        var out = Data(capacity: padded.count)
        var offset = 0
        while offset < padded.count {
            var block = Array(padded[offset..<(offset + 8)])
            for i in 0..<8 {
                block[i] ^= prev[i]
            }
            let c1 = DES.cryptBlock(block, subkeys: k1, decrypt: false)
            let c2 = DES.cryptBlock(c1, subkeys: k2, decrypt: true)
            let c3 = DES.cryptBlock(c2, subkeys: k3, decrypt: false)
            out.append(contentsOf: c3)
            prev = c3
            offset += 8
        }
        return out
    }
}

private enum DES {
    private static let ip: [Int] = [
        58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4,
        62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
        57, 49, 41, 33, 25, 17, 9,  1, 59, 51, 43, 35, 27, 19, 11, 3,
        61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7
    ]

    private static let fp: [Int] = [
        40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31,
        38, 6, 46, 14, 54, 22, 62, 30, 37, 5, 45, 13, 53, 21, 61, 29,
        36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
        34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9,  49, 17, 57, 25
    ]

    private static let pc1: [Int] = [
        57, 49, 41, 33, 25, 17, 9,  1,  58, 50, 42, 34, 26, 18,
        10, 2,  59, 51, 43, 35, 27, 19, 11, 3,  60, 52, 44, 36,
        63, 55, 47, 39, 31, 23, 15, 7,  62, 54, 46, 38, 30, 22,
        14, 6,  61, 53, 45, 37, 29, 21, 13, 5,  28, 20, 12, 4
    ]

    private static let pc2: [Int] = [
        14, 17, 11, 24, 1,  5,  3,  28, 15, 6,  21, 10,
        23, 19, 12, 4,  26, 8,  16, 7,  27, 20, 13, 2,
        41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48,
        44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32
    ]

    private static let shifts: [Int] = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]

    private static let expansion: [Int] = [
        32, 1,  2,  3,  4,  5,  4,  5,  6,  7,  8,  9,
        8,  9,  10, 11, 12, 13, 12, 13, 14, 15, 16, 17,
        16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25,
        24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1
    ]

    private static let pPerm: [Int] = [
        16, 7,  20, 21, 29, 12, 28, 17, 1,  15, 23, 26, 5,  18, 31, 10,
        2,  8,  24, 14, 32, 27, 3,  9,  19, 13, 30, 6,  22, 11, 4,  25
    ]

    private static let sBoxes: [[[UInt8]]] = [
        [
            [14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7],
            [0,15,7,4,14,2,13,1,10,6,12,11,9,5,3,8],
            [4,1,14,8,13,6,2,11,15,12,9,7,3,10,5,0],
            [15,12,8,2,4,9,1,7,5,11,3,14,10,0,6,13]
        ],
        [
            [15,1,8,14,6,11,3,4,9,7,2,13,12,0,5,10],
            [3,13,4,7,15,2,8,14,12,0,1,10,6,9,11,5],
            [0,14,7,11,10,4,13,1,5,8,12,6,9,3,2,15],
            [13,8,10,1,3,15,4,2,11,6,7,12,0,5,14,9]
        ],
        [
            [10,0,9,14,6,3,15,5,1,13,12,7,11,4,2,8],
            [13,7,0,9,3,4,6,10,2,8,5,14,12,11,15,1],
            [13,6,4,9,8,15,3,0,11,1,2,12,5,10,14,7],
            [1,10,13,0,6,9,8,7,4,15,14,3,11,5,2,12]
        ],
        [
            [7,13,14,3,0,6,9,10,1,2,8,5,11,12,4,15],
            [13,8,11,5,6,15,0,3,4,7,2,12,1,10,14,9],
            [10,6,9,0,12,11,7,13,15,1,3,14,5,2,8,4],
            [3,15,0,6,10,1,13,8,9,4,5,11,12,7,2,14]
        ],
        [
            [2,12,4,1,7,10,11,6,8,5,3,15,13,0,14,9],
            [14,11,2,12,4,7,13,1,5,0,15,10,3,9,8,6],
            [4,2,1,11,10,13,7,8,15,9,12,5,6,3,0,14],
            [11,8,12,7,1,14,2,13,6,15,0,9,10,4,5,3]
        ],
        [
            [12,1,10,15,9,2,6,8,0,13,3,4,14,7,5,11],
            [10,15,4,2,7,12,9,5,6,1,13,14,0,11,3,8],
            [9,14,15,5,2,8,12,3,7,0,4,10,1,13,11,6],
            [4,3,2,12,9,5,15,10,11,14,1,7,6,0,8,13]
        ],
        [
            [4,11,2,14,15,0,8,13,3,12,9,7,5,10,6,1],
            [13,0,11,7,4,9,1,10,14,3,5,12,2,15,8,6],
            [1,4,11,13,12,3,7,14,10,15,6,8,0,5,9,2],
            [6,11,13,8,1,4,10,7,9,5,0,15,14,2,3,12]
        ],
        [
            [13,2,8,4,6,15,11,1,10,9,3,14,5,0,12,7],
            [1,15,13,8,10,3,7,4,12,5,6,11,0,14,9,2],
            [7,11,4,1,9,12,14,2,0,6,10,13,15,3,5,8],
            [2,1,14,7,4,10,8,13,15,12,9,0,3,5,6,11]
        ]
    ]

    private static func permute(_ val: UInt64, table: [Int], inputBits: Int) -> UInt64 {
        var res: UInt64 = 0
        for pos in table {
            res <<= 1
            res |= (val >> (inputBits - pos)) & 1
        }
        return res
    }

    static func subkeys(_ keyBytes: [UInt8]) -> [UInt64] {
        var key64: UInt64 = 0
        for b in keyBytes { key64 = (key64 << 8) | UInt64(b) }
        let permuted = permute(key64, table: pc1, inputBits: 64)
        var c = (permuted >> 28) & 0x0FFF_FFFF
        var d = permuted & 0x0FFF_FFFF
        var keys = [UInt64]()
        keys.reserveCapacity(16)
        for s in shifts {
            c = ((c << s) | (c >> (28 - s))) & 0x0FFF_FFFF
            d = ((d << s) | (d >> (28 - s))) & 0x0FFF_FFFF
            let combined = (c << 28) | d
            keys.append(permute(combined, table: pc2, inputBits: 56))
        }
        return keys
    }

    static func cryptBlock(_ block: [UInt8], subkeys: [UInt64], decrypt: Bool) -> [UInt8] {
        var val: UInt64 = 0
        for b in block { val = (val << 8) | UInt64(b) }
        let ipVal = permute(val, table: ip, inputBits: 64)
        var l = UInt32(ipVal >> 32)
        var r = UInt32(ipVal & 0xFFFF_FFFF)

        for round in 0..<16 {
            let subkey = subkeys[decrypt ? (15 - round) : round]
            let fVal = feistel(r, subkey: subkey)
            let nextR = l ^ fVal
            l = r
            r = nextR
        }

        let preOutput = (UInt64(r) << 32) | UInt64(l)
        let outVal = permute(preOutput, table: fp, inputBits: 64)
        return (0..<8).map { UInt8((outVal >> (56 - $0 * 8)) & 0xff) }
    }

    private static func feistel(_ r: UInt32, subkey: UInt64) -> UInt32 {
        let expanded = permute(UInt64(r), table: expansion, inputBits: 32) ^ subkey
        var sOut: UInt64 = 0
        for box in 0..<8 {
            let chunk = Int((expanded >> (42 - box * 6)) & 0x3F)
            let row = ((chunk & 0x20) >> 4) | (chunk & 0x01)
            let col = (chunk >> 1) & 0x0F
            sOut = (sOut << 4) | UInt64(sBoxes[box][row][col])
        }
        return UInt32(permute(sOut, table: pPerm, inputBits: 32))
    }
}

import Foundation

/// Arbitrary-precision unsigned integer backed by little-endian 32-bit limbs.
public struct BigUInt: Sendable, Equatable, Hashable, Comparable {
    public private(set) var limbs: [UInt32]

    public static let zero = BigUInt(limbs: [])
    public static let one = BigUInt(limbs: [1])

    public init() {
        self.limbs = []
    }

    public init(_ value: UInt64) {
        if value == 0 {
            self.limbs = []
        } else if value <= UInt64(UInt32.max) {
            self.limbs = [UInt32(value)]
        } else {
            self.limbs = [UInt32(truncatingIfNeeded: value), UInt32(value >> 32)]
        }
    }

    public init(limbs: [UInt32]) {
        self.limbs = limbs
        normalize()
    }

    /// Initializes from big-endian byte representation.
    public init(data: Data) {
        if data.isEmpty {
            self.limbs = []
            return
        }
        let bytes = Array(data)
        var result: [UInt32] = []
        result.reserveCapacity((bytes.count + 3) / 4)
        var i = bytes.count
        while i > 0 {
            let start = max(0, i - 4)
            var word: UInt32 = 0
            for j in start..<i {
                word = (word << 8) | UInt32(bytes[j])
            }
            result.append(word)
            i = start
        }
        self.limbs = result
        normalize()
    }

    public init?(hexString: String) {
        let cleaned = hexString
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .replacingOccurrences(of: " ", with: "")
            .replacingOccurrences(of: "\n", with: "")
        guard !cleaned.isEmpty else {
            self.init(limbs: [])
            return
        }
        let padded = cleaned.count % 2 == 1 ? "0" + cleaned : cleaned
        var bytes: [UInt8] = []
        bytes.reserveCapacity(padded.count / 2)
        var idx = padded.startIndex
        while idx < padded.endIndex {
            let nextIdx = padded.index(idx, offsetBy: 2)
            guard let byte = UInt8(padded[idx..<nextIdx], radix: 16) else { return nil }
            bytes.append(byte)
            idx = nextIdx
        }
        self.init(data: Data(bytes))
    }

    /// Exports big-endian bytes, optionally left-padded with zeros to `paddedTo`.
    public func toData(paddedTo targetLength: Int? = nil) -> Data {
        if isZero {
            if let len = targetLength, len > 0 {
                return Data(count: len)
            }
            return Data([0])
        }

        var bytes: [UInt8] = []
        bytes.reserveCapacity(limbs.count * 4)
        let top = limbs[limbs.count - 1]
        var started = false
        for shift in stride(from: 24, through: 0, by: -8) {
            let b = UInt8((top >> shift) & 0xff)
            if started || b != 0 {
                bytes.append(b)
                started = true
            }
        }
        for i in stride(from: limbs.count - 2, through: 0, by: -1) {
            let w = limbs[i]
            bytes.append(UInt8((w >> 24) & 0xff))
            bytes.append(UInt8((w >> 16) & 0xff))
            bytes.append(UInt8((w >> 8) & 0xff))
            bytes.append(UInt8(w & 0xff))
        }

        if let targetLength, targetLength > bytes.count {
            return Data(repeating: 0, count: targetLength - bytes.count) + Data(bytes)
        }
        return Data(bytes)
    }

    public var isZero: Bool { limbs.isEmpty }

    public var bitWidth: Int {
        guard let top = limbs.last else { return 0 }
        return (limbs.count - 1) * 32 + (32 - top.leadingZeroBitCount)
    }

    public var byteWidth: Int {
        (bitWidth + 7) / 8
    }

    public func bit(at index: Int) -> Bool {
        let wordIndex = index / 32
        guard wordIndex < limbs.count else { return false }
        let bitOffset = index % 32
        return ((limbs[wordIndex] >> bitOffset) & 1) != 0
    }

    private mutating func normalize() {
        while let last = limbs.last, last == 0 {
            limbs.removeLast()
        }
    }

    public static func < (lhs: BigUInt, rhs: BigUInt) -> Bool {
        if lhs.limbs.count != rhs.limbs.count {
            return lhs.limbs.count < rhs.limbs.count
        }
        for i in stride(from: lhs.limbs.count - 1, through: 0, by: -1) {
            if lhs.limbs[i] != rhs.limbs[i] {
                return lhs.limbs[i] < rhs.limbs[i]
            }
        }
        return false
    }

    public static func + (lhs: BigUInt, rhs: BigUInt) -> BigUInt {
        let maxCount = max(lhs.limbs.count, rhs.limbs.count)
        var result: [UInt32] = []
        result.reserveCapacity(maxCount + 1)
        var carry: UInt64 = 0
        for i in 0..<maxCount {
            let a = i < lhs.limbs.count ? UInt64(lhs.limbs[i]) : 0
            let b = i < rhs.limbs.count ? UInt64(rhs.limbs[i]) : 0
            let sum = a + b + carry
            result.append(UInt32(truncatingIfNeeded: sum))
            carry = sum >> 32
        }
        if carry > 0 {
            result.append(UInt32(truncatingIfNeeded: carry))
        }
        return BigUInt(limbs: result)
    }

    /// Subtracts `rhs` from `lhs`, assuming `lhs >= rhs`.
    public static func - (lhs: BigUInt, rhs: BigUInt) -> BigUInt {
        precondition(lhs >= rhs, "BigUInt subtraction underflow")
        var result: [UInt32] = []
        result.reserveCapacity(lhs.limbs.count)
        var borrow: Int64 = 0
        for i in 0..<lhs.limbs.count {
            let a = Int64(lhs.limbs[i])
            let b = i < rhs.limbs.count ? Int64(rhs.limbs[i]) : 0
            var diff = a - b - borrow
            if diff < 0 {
                diff += 1 << 32
                borrow = 1
            } else {
                borrow = 0
            }
            result.append(UInt32(truncatingIfNeeded: diff))
        }
        return BigUInt(limbs: result)
    }

    public static func * (lhs: BigUInt, rhs: BigUInt) -> BigUInt {
        if lhs.isZero || rhs.isZero { return .zero }
        var result = [UInt32](repeating: 0, count: lhs.limbs.count + rhs.limbs.count)
        for i in 0..<lhs.limbs.count {
            let a = UInt64(lhs.limbs[i])
            var carry: UInt64 = 0
            for j in 0..<rhs.limbs.count {
                let prod = a * UInt64(rhs.limbs[j]) + UInt64(result[i + j]) + carry
                result[i + j] = UInt32(truncatingIfNeeded: prod)
                carry = prod >> 32
            }
            result[i + rhs.limbs.count] = UInt32(truncatingIfNeeded: UInt64(result[i + rhs.limbs.count]) + carry)
        }
        return BigUInt(limbs: result)
    }

    public func shiftedLeft(byBits bits: Int) -> BigUInt {
        if isZero || bits == 0 { return self }
        let wordShift = bits / 32
        let bitShift = bits % 32
        var result = [UInt32](repeating: 0, count: wordShift + limbs.count + (bitShift == 0 ? 0 : 1))
        if bitShift == 0 {
            for i in 0..<limbs.count {
                result[i + wordShift] = limbs[i]
            }
        } else {
            var carry: UInt32 = 0
            let rightShift = 32 - bitShift
            for i in 0..<limbs.count {
                let w = limbs[i]
                result[i + wordShift] = (w << bitShift) | carry
                carry = w >> rightShift
            }
            result[wordShift + limbs.count] = carry
        }
        return BigUInt(limbs: result)
    }

    /// Divides `self` by `divisor`, returning `(quotient, remainder)`.
    public func quotientAndRemainder(dividingBy divisor: BigUInt) -> (quotient: BigUInt, remainder: BigUInt) {
        precondition(!divisor.isZero, "Division by zero")
        if self < divisor {
            return (.zero, self)
        }
        if divisor.limbs.count == 1 {
            return divideByWord(divisor.limbs[0])
        }
        return divideKnuth(by: divisor)
    }

    private func divideByWord(_ divisor: UInt32) -> (quotient: BigUInt, remainder: BigUInt) {
        let d = UInt64(divisor)
        var q = [UInt32](repeating: 0, count: limbs.count)
        var rem: UInt64 = 0
        for i in stride(from: limbs.count - 1, through: 0, by: -1) {
            let cur = (rem << 32) | UInt64(limbs[i])
            q[i] = UInt32(cur / d)
            rem = cur % d
        }
        return (BigUInt(limbs: q), BigUInt(rem))
    }

    // Knuth Algorithm D over base 2^32 limbs.
    private func divideKnuth(by vIn: BigUInt) -> (quotient: BigUInt, remainder: BigUInt) {
        let n = vIn.limbs.count
        let m = limbs.count - n
        let normShift = vIn.limbs[n - 1].leadingZeroBitCount

        var u = self.shiftedLeft(byBits: normShift).limbs
        while u.count <= m + n {
            u.append(0)
        }
        let v = vIn.shiftedLeft(byBits: normShift).limbs
        let base: UInt64 = 1 << 32
        let vTop = UInt64(v[n - 1])
        let vSecond = UInt64(v[n - 2])

        var q = [UInt32](repeating: 0, count: m + 1)

        for j in stride(from: m, through: 0, by: -1) {
            let uHigh = UInt64(u[j + n])
            let uMid = UInt64(u[j + n - 1])
            let uLow = UInt64(u[j + n - 2])

            let dividend = (uHigh << 32) | uMid
            var qhat = dividend / vTop
            var rhat = dividend % vTop

            while qhat >= base || qhat * vSecond > ((rhat << 32) | uLow) {
                qhat -= 1
                rhat += vTop
                if rhat >= base { break }
            }

            // Multiply and subtract qhat * v from u[j ... j+n]
            var borrow: Int64 = 0
            for i in 0..<n {
                let p = qhat * UInt64(v[i])
                let sub = Int64(u[j + i]) - Int64(p & 0xffff_ffff) - borrow
                u[j + i] = UInt32(truncatingIfNeeded: sub)
                let pHigh = Int64(p >> 32)
                borrow = pHigh - (sub >> 32)
            }
            let lastSub = Int64(u[j + n]) - borrow
            if lastSub < 0 {
                // qhat was 1 too large: add back v and decrement qhat
                qhat -= 1
                var carry: UInt64 = 0
                for i in 0..<n {
                    let sum = UInt64(u[j + i]) + UInt64(v[i]) + carry
                    u[j + i] = UInt32(truncatingIfNeeded: sum)
                    carry = sum >> 32
                }
                u[j + n] = UInt32(truncatingIfNeeded: Int64(u[j + n]) + lastSub + Int64(carry))
            } else {
                u[j + n] = UInt32(truncatingIfNeeded: lastSub)
            }

            q[j] = UInt32(truncatingIfNeeded: qhat)
        }

        var rem = BigUInt(limbs: Array(u[0..<n]))
        if normShift > 0 {
            rem = rem.shiftedRight(byBits: normShift)
        }
        return (BigUInt(limbs: q), rem)
    }

    public func shiftedRight(byBits bits: Int) -> BigUInt {
        if isZero || bits == 0 { return self }
        let wordShift = bits / 32
        if wordShift >= limbs.count { return .zero }
        let bitShift = bits % 32
        var result = [UInt32](repeating: 0, count: limbs.count - wordShift)
        if bitShift == 0 {
            for i in 0..<result.count {
                result[i] = limbs[i + wordShift]
            }
        } else {
            let leftShift = 32 - bitShift
            for i in 0..<result.count {
                let low = limbs[i + wordShift] >> bitShift
                let high = (i + wordShift + 1 < limbs.count) ? (limbs[i + wordShift + 1] << leftShift) : 0
                result[i] = low | high
            }
        }
        return BigUInt(limbs: result)
    }

    public static func / (lhs: BigUInt, rhs: BigUInt) -> BigUInt {
        lhs.quotientAndRemainder(dividingBy: rhs).quotient
    }

    public static func % (lhs: BigUInt, rhs: BigUInt) -> BigUInt {
        lhs.quotientAndRemainder(dividingBy: rhs).remainder
    }

    public static func modSub(_ a: BigUInt, _ b: BigUInt, modulus m: BigUInt) -> BigUInt {
        let aMod = a % m
        let bMod = b % m
        if aMod >= bMod {
            return aMod - bMod
        }
        return (m - bMod) + aMod
    }

    public func modPow(exponent: BigUInt, modulus: BigUInt) -> BigUInt {
        precondition(!modulus.isZero, "Modulus must be non-zero")
        if modulus == .one { return .zero }
        var result = BigUInt.one
        var base = self % modulus
        let bits = exponent.bitWidth
        for i in 0..<bits {
            if exponent.bit(at: i) {
                result = (result * base) % modulus
            }
            if i + 1 < bits {
                base = (base * base) % modulus
            }
        }
        return result
    }
}

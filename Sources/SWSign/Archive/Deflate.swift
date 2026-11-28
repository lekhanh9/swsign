import Foundation

/// Pure-Swift RFC 1951 raw DEFLATE compressor and decompressor.
public enum Deflate {
    public enum Error: Swift.Error, LocalizedError {
        case unexpectedEndOfInput
        case invalidBlockType
        case storedLengthMismatch
        case invalidHuffmanCode
        case invalidBackReference
        case uncompressedSizeMismatch

        public var errorDescription: String? {
            switch self {
            case .unexpectedEndOfInput: return "Unexpected end of DEFLATE stream"
            case .invalidBlockType: return "Invalid DEFLATE block header type"
            case .storedLengthMismatch: return "DEFLATE stored block length complement mismatch"
            case .invalidHuffmanCode: return "Invalid Huffman code in DEFLATE stream"
            case .invalidBackReference: return "Invalid LZ77 back-reference distance"
            case .uncompressedSizeMismatch: return "Decompressed byte count mismatch"
            }
        }
    }

    // MARK: - Constants

    private static let codeLengthOrder: [Int] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15
    ]

    private static let lengthBase: [Int] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13,
        15, 17, 19, 23, 27, 31, 35, 43, 51, 59,
        67, 83, 99, 115, 131, 163, 195, 227, 258
    ]

    private static let lengthExtra: [Int] = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1,
        1, 1, 2, 2, 2, 2, 3, 3, 3, 3,
        4, 4, 4, 4, 5, 5, 5, 5, 0
    ]

    private static let distBase: [Int] = [
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25,
        33, 49, 65, 97, 129, 193, 257, 385, 513, 769,
        1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577
    ]

    private static let distExtra: [Int] = [
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3,
        4, 4, 5, 5, 6, 6, 7, 7, 8, 8,
        9, 9, 10, 10, 11, 11, 12, 12, 13, 13
    ]

    private static let fixedLiteralTree: HuffmanTree = {
        var lengths = [Int](repeating: 0, count: 288)
        for i in 0...143 { lengths[i] = 8 }
        for i in 144...255 { lengths[i] = 9 }
        for i in 256...279 { lengths[i] = 7 }
        for i in 280...287 { lengths[i] = 8 }
        return try! HuffmanTree(lengths: lengths)
    }()

    private static let fixedDistanceTree: HuffmanTree = {
        let lengths = [Int](repeating: 5, count: 32)
        return try! HuffmanTree(lengths: lengths)
    }()

    // MARK: - Inflate

    public static func inflate(_ data: Data, expectedSize: Int? = nil) throws -> Data {
        var reader = BitReader(bytes: Array(data))
        var out: [UInt8] = []
        if let expectedSize, expectedSize > 0 {
            out.reserveCapacity(expectedSize)
        }

        var isFinal = false
        while !isFinal {
            isFinal = (try reader.readBits(1)) == 1
            let btype = try reader.readBits(2)

            switch btype {
            case 0:
                reader.alignToByte()
                let len = try reader.readUInt16LE()
                let nlen = try reader.readUInt16LE()
                guard (len ^ 0xFFFF) == nlen else { throw Error.storedLengthMismatch }
                let raw = try reader.readBytes(Int(len))
                out.append(contentsOf: raw)

            case 1:
                try decodeHuffmanBlock(
                    reader: &reader,
                    litTree: fixedLiteralTree,
                    distTree: fixedDistanceTree,
                    output: &out
                )

            case 2:
                let hlit = try reader.readBits(5) + 257
                let hdist = try reader.readBits(5) + 1
                let hclen = try reader.readBits(4) + 4

                var clLengths = [Int](repeating: 0, count: 19)
                for i in 0..<hclen {
                    clLengths[codeLengthOrder[i]] = try reader.readBits(3)
                }
                let clTree = try HuffmanTree(lengths: clLengths)

                let totalCodes = hlit + hdist
                var allLengths: [Int] = []
                allLengths.reserveCapacity(totalCodes)

                while allLengths.count < totalCodes {
                    let sym = try clTree.decode(from: &reader)
                    if sym < 16 {
                        allLengths.append(sym)
                    } else if sym == 16 {
                        guard let prev = allLengths.last else { throw Error.invalidHuffmanCode }
                        let count = 3 + (try reader.readBits(2))
                        allLengths.append(contentsOf: repeatElement(prev, count: count))
                    } else if sym == 17 {
                        let count = 3 + (try reader.readBits(3))
                        allLengths.append(contentsOf: repeatElement(0, count: count))
                    } else if sym == 18 {
                        let count = 11 + (try reader.readBits(7))
                        allLengths.append(contentsOf: repeatElement(0, count: count))
                    } else {
                        throw Error.invalidHuffmanCode
                    }
                }

                guard allLengths.count == totalCodes else {
                    throw Error.invalidHuffmanCode
                }

                let litTree = try HuffmanTree(lengths: Array(allLengths[0..<hlit]))
                let distTree = try HuffmanTree(lengths: Array(allLengths[hlit..<totalCodes]))
                try decodeHuffmanBlock(reader: &reader, litTree: litTree, distTree: distTree, output: &out)

            default:
                throw Error.invalidBlockType
            }
        }

        if let expectedSize, out.count != expectedSize {
            throw Error.uncompressedSizeMismatch
        }
        return Data(out)
    }

    private static func decodeHuffmanBlock(
        reader: inout BitReader,
        litTree: HuffmanTree,
        distTree: HuffmanTree,
        output: inout [UInt8]
    ) throws {
        while true {
            let sym = try litTree.decode(from: &reader)
            if sym < 256 {
                output.append(UInt8(sym))
            } else if sym == 256 {
                break
            } else {
                let lenIdx = sym - 257
                guard lenIdx >= 0 && lenIdx < lengthBase.count else {
                    throw Error.invalidHuffmanCode
                }
                let length = lengthBase[lenIdx] + (try reader.readBits(lengthExtra[lenIdx]))

                let distSym = try distTree.decode(from: &reader)
                guard distSym >= 0 && distSym < distBase.count else {
                    throw Error.invalidHuffmanCode
                }
                let distance = distBase[distSym] + (try reader.readBits(distExtra[distSym]))
                guard distance > 0 && distance <= output.count else {
                    throw Error.invalidBackReference
                }

                let start = output.count - distance
                for i in 0..<length {
                    output.append(output[start + (i % distance)])
                }
            }
        }
    }

    // MARK: - Deflate

    public static func deflate(_ data: Data, level: Int = 6) -> Data {
        let input = Array(data)
        if level <= 0 || input.isEmpty {
            return encodeStoredBlocks(input)
        }

        var writer = BitWriter()
        // Emit single final Fixed-Huffman block
        writer.writeBits(1, count: 1) // BFINAL = 1
        writer.writeBits(1, count: 2) // BTYPE = 01 (Fixed Huffman)

        let windowSize = 32768
        let hashSize = 1 << 15
        let hashMask = hashSize - 1
        var head = [Int](repeating: -1, count: hashSize)
        var prev = [Int](repeating: -1, count: input.count)
        let maxChain = max(4, min(64, level * 6))

        func hash3(_ idx: Int) -> Int {
            let h = (Int(input[idx]) << 10) ^ (Int(input[idx + 1]) << 5) ^ Int(input[idx + 2])
            return h & hashMask
        }

        var pos = 0
        while pos < input.count {
            var bestLen = 0
            var bestDist = 0

            if pos + 3 <= input.count {
                let h = hash3(pos)
                var candidate = head[h]
                prev[pos] = candidate
                head[h] = pos

                var chainCount = 0
                let minPos = max(0, pos - windowSize)
                let maxMatchLen = min(258, input.count - pos)

                while candidate >= minPos && chainCount < maxChain {
                    if input[candidate + bestLen] == input[pos + bestLen] {
                        var len = 0
                        while len < maxMatchLen && input[candidate + len] == input[pos + len] {
                            len += 1
                        }
                        if len >= 3 && len > bestLen {
                            bestLen = len
                            bestDist = pos - candidate
                            if len == maxMatchLen { break }
                        }
                    }
                    candidate = prev[candidate]
                    chainCount += 1
                }
            }

            if bestLen >= 3 {
                writeFixedLengthDistance(length: bestLen, distance: bestDist, to: &writer)
                let end = min(input.count - 2, pos + bestLen)
                var insertPos = pos + 1
                while insertPos < end {
                    let h = hash3(insertPos)
                    prev[insertPos] = head[h]
                    head[h] = insertPos
                    insertPos += 1
                }
                pos += bestLen
            } else {
                writeFixedLiteral(Int(input[pos]), to: &writer)
                pos += 1
            }
        }

        // End of block (symbol 256)
        writeFixedLiteral(256, to: &writer)
        let compressed = writer.finish()

        // Fallback to stored block if deflate expanded the payload
        if compressed.count >= input.count + 5 {
            return encodeStoredBlocks(input)
        }
        return compressed
    }

    private static func encodeStoredBlocks(_ input: [UInt8]) -> Data {
        if input.isEmpty {
            return Data([0x01, 0x00, 0x00, 0xFF, 0xFF])
        }
        var out = Data()
        var offset = 0
        let maxChunk = 65535
        while offset < input.count {
            let chunkLen = min(maxChunk, input.count - offset)
            let isFinal: UInt8 = (offset + chunkLen >= input.count) ? 1 : 0
            out.append(isFinal) // BFINAL=isFinal, BTYPE=00
            let len = UInt16(chunkLen)
            let nlen = len ^ 0xFFFF
            out.append(UInt8(len & 0xFF))
            out.append(UInt8((len >> 8) & 0xFF))
            out.append(UInt8(nlen & 0xFF))
            out.append(UInt8((nlen >> 8) & 0xFF))
            out.append(contentsOf: input[offset..<(offset + chunkLen)])
            offset += chunkLen
        }
        return out
    }

    private static func writeFixedLiteral(_ symbol: Int, to writer: inout BitWriter) {
        if symbol <= 143 {
            writer.writeBitsReversed(0b0011_0000 + symbol, count: 8)
        } else if symbol <= 255 {
            writer.writeBitsReversed(0b1_1001_0000 + (symbol - 144), count: 9)
        } else if symbol <= 279 {
            writer.writeBitsReversed(symbol - 256, count: 7)
        } else {
            writer.writeBitsReversed(0b1100_0000 + (symbol - 280), count: 8)
        }
    }

    private static func writeFixedLengthDistance(length: Int, distance: Int, to writer: inout BitWriter) {
        var lenIdx = lengthBase.count - 1
        for i in 0..<lengthBase.count {
            if i + 1 == lengthBase.count || length < lengthBase[i + 1] {
                lenIdx = i
                break
            }
        }
        writeFixedLiteral(257 + lenIdx, to: &writer)
        let lExtra = lengthExtra[lenIdx]
        if lExtra > 0 {
            writer.writeBits(length - lengthBase[lenIdx], count: lExtra)
        }

        var distIdx = distBase.count - 1
        for i in 0..<distBase.count {
            if i + 1 == distBase.count || distance < distBase[i + 1] {
                distIdx = i
                break
            }
        }
        writer.writeBitsReversed(distIdx, count: 5)
        let dExtra = distExtra[distIdx]
        if dExtra > 0 {
            writer.writeBits(distance - distBase[distIdx], count: dExtra)
        }
    }

    // MARK: - Internal Helpers

    private struct HuffmanTree {
        private let maxBits: Int
        private let count: [Int]
        private let symbols: [Int]

        init(lengths: [Int]) throws {
            let maxLen = lengths.max() ?? 0
            self.maxBits = maxLen
            var blCount = [Int](repeating: 0, count: maxLen + 1)
            for l in lengths where l > 0 {
                blCount[l] += 1
            }
            var offsets = [Int](repeating: 0, count: maxLen + 1)
            var left = 0
            for bits in 1...max(1, maxLen) where bits <= maxLen {
                left += blCount[bits - 1]
                offsets[bits] = left
            }
            var syms = [Int](repeating: 0, count: lengths.count)
            for (sym, l) in lengths.enumerated() where l > 0 {
                syms[offsets[l]] = sym
                offsets[l] += 1
            }
            self.count = blCount
            self.symbols = syms
        }

        func decode(from reader: inout BitReader) throws -> Int {
            var code = 0
            var first = 0
            var index = 0
            for len in 1...max(1, maxBits) {
                code |= try reader.readBits(1)
                let c = count[len]
                if code - c < first {
                    return symbols[index + (code - first)]
                }
                index += c
                first += c
                first <<= 1
                code <<= 1
            }
            throw Error.invalidHuffmanCode
        }
    }

    private struct BitReader {
        let bytes: [UInt8]
        var byteOffset: Int = 0
        var bitBuffer: UInt32 = 0
        var bitCount: Int = 0

        mutating func readBits(_ count: Int) throws -> Int {
            if count == 0 { return 0 }
            while bitCount < count {
                guard byteOffset < bytes.count else { throw Error.unexpectedEndOfInput }
                bitBuffer |= UInt32(bytes[byteOffset]) << bitCount
                byteOffset += 1
                bitCount += 8
            }
            let mask = (1 << count) - 1
            let value = Int(bitBuffer) & mask
            bitBuffer >>= count
            bitCount -= count
            return value
        }

        mutating func alignToByte() {
            let drop = bitCount % 8
            bitBuffer >>= drop
            bitCount -= drop
            while bitCount >= 8 {
                byteOffset -= 1
                bitCount -= 8
            }
            bitBuffer = 0
            bitCount = 0
        }

        mutating func readUInt16LE() throws -> UInt16 {
            guard byteOffset + 2 <= bytes.count else { throw Error.unexpectedEndOfInput }
            let val = UInt16(bytes[byteOffset]) | (UInt16(bytes[byteOffset + 1]) << 8)
            byteOffset += 2
            return val
        }

        mutating func readBytes(_ count: Int) throws -> ArraySlice<UInt8> {
            guard byteOffset + count <= bytes.count else { throw Error.unexpectedEndOfInput }
            let slice = bytes[byteOffset..<(byteOffset + count)]
            byteOffset += count
            return slice
        }
    }

    private struct BitWriter {
        var bytes: [UInt8] = []
        var bitBuffer: UInt32 = 0
        var bitCount: Int = 0

        mutating func writeBits(_ value: Int, count: Int) {
            bitBuffer |= (UInt32(value) & ((1 << count) - 1)) << bitCount
            bitCount += count
            while bitCount >= 8 {
                bytes.append(UInt8(bitBuffer & 0xFF))
                bitBuffer >>= 8
                bitCount -= 8
            }
        }

        mutating func writeBitsReversed(_ value: Int, count: Int) {
            var rev = 0
            for i in 0..<count {
                if ((value >> (count - 1 - i)) & 1) != 0 {
                    rev |= 1 << i
                }
            }
            writeBits(rev, count: count)
        }

        mutating func finish() -> Data {
            if bitCount > 0 {
                bytes.append(UInt8(bitBuffer & 0xFF))
                bitBuffer = 0
                bitCount = 0
            }
            return Data(bytes)
        }
    }
}

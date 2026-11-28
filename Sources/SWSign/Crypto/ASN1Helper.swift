import Foundation

public struct ASN1TLV: Sendable, Equatable {
    public let tag: UInt8
    public let value: Data
    public let rawData: Data
    public let children: [ASN1TLV]

    public var isConstructed: Bool {
        (tag & 0x20) != 0
    }
}

public enum ASN1Helper {
    public enum Error: Swift.Error, LocalizedError {
        case truncated
        case invalidLength
        case invalidOID(String)
        case invalidPEM(String)

        public var errorDescription: String? {
            switch self {
            case .truncated: return "Unexpected end of ASN.1 data"
            case .invalidLength: return "Invalid ASN.1 length encoding"
            case .invalidOID(let oid): return "Invalid ASN.1 OID '\(oid)'"
            case .invalidPEM(let msg): return "Invalid PEM data: \(msg)"
            }
        }
    }

    // MARK: - PEM

    public static func encodePEM(_ der: Data, label: String) -> String {
        let base64 = der.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
        return "-----BEGIN \(label)-----\n\(base64)\n-----END \(label)-----\n"
    }

    public static func decodePEM(_ pem: String, preferredLabel: String? = nil) -> Data? {
        let normalized = pem.replacingOccurrences(of: "\r\n", with: "\n")
        let lines = normalized.components(separatedBy: "\n")

        var capturing = false
        var currentLabel: String?
        var bodyLines: [String] = []

        for rawLine in lines {
            let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            if line.hasPrefix("-----BEGIN "), line.hasSuffix("-----") {
                let label = String(line.dropFirst("-----BEGIN ".count).dropLast("-----".count))
                if preferredLabel == nil || label == preferredLabel {
                    capturing = true
                    currentLabel = label
                    bodyLines.removeAll()
                }
            } else if capturing, let label = currentLabel, line == "-----END \(label)-----" {
                let joined = bodyLines.joined()
                if let decoded = Data(base64Encoded: joined, options: .ignoreUnknownCharacters) {
                    return decoded
                }
                capturing = false
                currentLabel = nil
            } else if capturing {
                bodyLines.append(line)
            }
        }
        return nil
    }

    // MARK: - DER / BER Decoding

    /// Parses one ASN.1 TLV header and payload without recursing into children.
    public static func parseTLV(from data: Data, at start: Int = 0) -> (tag: UInt8, value: Data, totalLength: Int)? {
        guard let parsed = try? readElement(Array(data), at: start, parseChildren: false) else {
            return nil
        }
        return (parsed.node.tag, parsed.node.value, parsed.nextOffset - start)
    }

    /// Recursively parses a DER or indefinite-length BER node tree.
    public static func parseTree(from data: Data) throws -> ASN1TLV {
        let bytes = Array(data)
        let (node, _) = try readElement(bytes, at: 0, parseChildren: true)
        return node
    }

    /// Re-encodes a parsed BER/DER node strictly in definite-length DER form.
    public static func reencodeDER(_ node: ASN1TLV) -> Data {
        if node.isConstructed && !node.children.isEmpty {
            var body = Data()
            for child in node.children {
                body.append(reencodeDER(child))
            }
            return tlv(node.tag, body)
        }
        return tlv(node.tag, node.value)
    }

    private static func readElement(
        _ bytes: [UInt8],
        at offset: Int,
        parseChildren: Bool
    ) throws -> (node: ASN1TLV, nextOffset: Int) {
        guard offset < bytes.count else { throw Error.truncated }
        let tag = bytes[offset]
        var cursor = offset + 1

        // Support multi-byte tags gracefully if encountered
        if (tag & 0x1F) == 0x1F {
            while cursor < bytes.count && (bytes[cursor] & 0x80) != 0 {
                cursor += 1
            }
            guard cursor < bytes.count else { throw Error.truncated }
            cursor += 1
        }

        guard cursor < bytes.count else { throw Error.truncated }
        let lenByte = bytes[cursor]
        cursor += 1

        let isIndefinite = (lenByte == 0x80)
        var valueStart = cursor
        var valueEnd = cursor
        var nextOffset = cursor

        if isIndefinite {
            guard (tag & 0x20) != 0 else { throw Error.invalidLength }
            var children: [ASN1TLV] = []
            while true {
                guard cursor + 1 < bytes.count else { throw Error.truncated }
                if bytes[cursor] == 0x00 && bytes[cursor + 1] == 0x00 {
                    valueEnd = cursor
                    nextOffset = cursor + 2
                    break
                }
                let (child, childNext) = try readElement(bytes, at: cursor, parseChildren: parseChildren)
                children.append(child)
                cursor = childNext
            }
            let valueData = Data(bytes[valueStart..<valueEnd])
            let rawData = Data(bytes[offset..<nextOffset])
            return (ASN1TLV(tag: tag, value: valueData, rawData: rawData, children: children), nextOffset)
        }

        let length: Int
        if (lenByte & 0x80) == 0 {
            length = Int(lenByte)
        } else {
            let numOctets = Int(lenByte & 0x7F)
            guard numOctets > 0, numOctets <= 4, cursor + numOctets <= bytes.count else {
                throw Error.invalidLength
            }
            var acc = 0
            for _ in 0..<numOctets {
                acc = (acc << 8) | Int(bytes[cursor])
                cursor += 1
            }
            length = acc
        }

        valueStart = cursor
        guard valueStart + length <= bytes.count else { throw Error.truncated }
        valueEnd = valueStart + length
        nextOffset = valueEnd

        let valueData = Data(bytes[valueStart..<valueEnd])
        let rawData = Data(bytes[offset..<nextOffset])

        var children: [ASN1TLV] = []
        if parseChildren && (tag & 0x20) != 0 {
            var childCursor = valueStart
            while childCursor < valueEnd {
                let (child, nextChild) = try readElement(bytes, at: childCursor, parseChildren: true)
                children.append(child)
                childCursor = nextChild
            }
        }

        return (ASN1TLV(tag: tag, value: valueData, rawData: rawData, children: children), nextOffset)
    }

    // MARK: - OID Encode / Decode

    public static func encodeOID(_ oidString: String) throws -> Data {
        let parts = oidString.split(separator: ".").compactMap { UInt64($0) }
        guard parts.count >= 2 else { throw Error.invalidOID(oidString) }
        var bytes: [UInt8] = [UInt8(parts[0] * 40 + parts[1])]
        for component in parts.dropFirst(2) {
            if component == 0 {
                bytes.append(0)
                continue
            }
            var subBytes: [UInt8] = []
            var v = component
            while v > 0 {
                subBytes.append(UInt8(v & 0x7F))
                v >>= 7
            }
            for i in stride(from: subBytes.count - 1, through: 0, by: -1) {
                var b = subBytes[i]
                if i > 0 { b |= 0x80 }
                bytes.append(b)
            }
        }
        return tlv(0x06, Data(bytes))
    }

    public static func decodeOID(_ value: Data) -> String {
        let bytes = Array(value)
        guard !bytes.isEmpty else { return "" }
        let first = UInt64(bytes[0]) / 40
        let second = UInt64(bytes[0]) % 40
        var components: [String] = ["\(first)", "\(second)"]
        var acc: UInt64 = 0
        for b in bytes.dropFirst() {
            acc = (acc << 7) | UInt64(b & 0x7F)
            if (b & 0x80) == 0 {
                components.append("\(acc)")
                acc = 0
            }
        }
        return components.joined(separator: ".")
    }

    // MARK: - DER Builders

    public static func encodeLength(_ length: Int) -> Data {
        if length < 0x80 {
            return Data([UInt8(length)])
        }
        var lenBytes: [UInt8] = []
        var val = length
        while val > 0 {
            lenBytes.insert(UInt8(val & 0xFF), at: 0)
            val >>= 8
        }
        return Data([UInt8(0x80 | lenBytes.count)]) + Data(lenBytes)
    }

    public static func tlv(_ tag: UInt8, _ value: Data) -> Data {
        var out = Data([tag])
        out.append(encodeLength(value.count))
        out.append(value)
        return out
    }

    public static func sequence(_ elements: [Data]) -> Data {
        var body = Data()
        for el in elements { body.append(el) }
        return tlv(0x30, body)
    }

    public static func sequence(_ body: Data) -> Data {
        tlv(0x30, body)
    }

    /// Encodes a DER SET with elements sorted lexicographically by encoded bytes.
    public static func set(_ elements: [Data]) -> Data {
        let sorted = elements.sorted { $0.lexicographicallyPrecedes($1) }
        var body = Data()
        for el in sorted { body.append(el) }
        return tlv(0x31, body)
    }

    public static func contextExplicit(_ tagNumber: UInt8, _ elements: [Data]) -> Data {
        var body = Data()
        for el in elements { body.append(el) }
        return tlv(0xA0 | (tagNumber & 0x1F), body)
    }

    public static func contextExplicit(_ tagNumber: UInt8, _ body: Data) -> Data {
        tlv(0xA0 | (tagNumber & 0x1F), body)
    }

    /// Context-specific implicit constructed tag (e.g., [0] IMPLICIT CertificateChoices / SignedAttrs).
    public static func contextImplicitConstructed(_ tagNumber: UInt8, _ elements: [Data]) -> Data {
        var body = Data()
        for el in elements { body.append(el) }
        return tlv(0xA0 | (tagNumber & 0x1F), body)
    }

    public static func integer(_ value: Int) -> Data {
        var v = value
        if v == 0 { return tlv(0x02, Data([0])) }
        var bytes: [UInt8] = []
        let negative = v < 0
        while true {
            bytes.insert(UInt8(v & 0xFF), at: 0)
            v >>= 8
            if negative {
                if v == -1 && (bytes[0] & 0x80) != 0 { break }
            } else {
                if v == 0 && (bytes[0] & 0x80) == 0 { break }
            }
        }
        return tlv(0x02, Data(bytes))
    }

    /// Encodes a non-negative integer from raw big-endian magnitude bytes.
    public static func unsignedInteger(rawBytes: Data) -> Data {
        var bytes = Array(rawBytes)
        while bytes.count > 1 && bytes[0] == 0 {
            bytes.removeFirst()
        }
        if bytes.isEmpty {
            return tlv(0x02, Data([0]))
        }
        if (bytes[0] & 0x80) != 0 {
            bytes.insert(0x00, at: 0)
        }
        return tlv(0x02, Data(bytes))
    }

    public static func boolean(_ value: Bool) -> Data {
        tlv(0x01, Data([value ? 0xFF : 0x00]))
    }

    public static func null() -> Data {
        tlv(0x05, Data())
    }

    public static func octetString(_ data: Data) -> Data {
        tlv(0x04, data)
    }

    public static func bitString(_ data: Data, unusedBits: UInt8 = 0) -> Data {
        var payload = Data([unusedBits])
        payload.append(data)
        return tlv(0x03, payload)
    }

    public static func utf8String(_ string: String) -> Data {
        tlv(0x0C, Data(string.utf8))
    }

    public static func printableString(_ string: String) -> Data {
        tlv(0x13, Data(string.utf8))
    }

    public static func utcTime(_ date: Date) -> Data {
        let formatter = DateFormatter()
        formatter.calendar = Calendar(identifier: .gregorian)
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(secondsFromGMT: 0)
        formatter.dateFormat = "yyMMddHHmmss'Z'"
        return tlv(0x17, Data(formatter.string(from: date).utf8))
    }

    public static func decodeString(_ node: ASN1TLV) -> String? {
        switch node.tag {
        case 0x0C, 0x13, 0x14, 0x16, 0x1A:
            return String(data: node.value, encoding: .utf8)
        case 0x1E: // BMPString (UTF-16BE)
            return String(data: node.value, encoding: .utf16BigEndian)
        default:
            return String(data: node.value, encoding: .utf8)
        }
    }

    public static func decodeTime(_ node: ASN1TLV) -> Date? {
        guard let str = String(data: node.value, encoding: .ascii) else { return nil }
        let formatter = DateFormatter()
        formatter.calendar = Calendar(identifier: .gregorian)
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(secondsFromGMT: 0)

        if node.tag == 0x17 { // UTCTime
            formatter.dateFormat = str.count >= 13 ? "yyMMddHHmmss'Z'" : "yyMMddHHmm'Z'"
            return formatter.date(from: str)
        } else if node.tag == 0x18 { // GeneralizedTime
            formatter.dateFormat = str.contains(".") ? "yyyyMMddHHmmss.SSS'Z'" : "yyyyMMddHHmmss'Z'"
            return formatter.date(from: str)
        }
        return nil
    }
}

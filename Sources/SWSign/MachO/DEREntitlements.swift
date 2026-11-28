import Foundation

/// Encodes Apple entitlement dictionaries into DER format for `CSSLOT_DER_ENTITLEMENTS` (`0xfade7172`).
public enum DEREntitlementsEncoder {
    public static func encodePlistXML(_ xml: String) -> Data? {
        guard let xmlData = xml.data(using: .utf8),
              let plist = try? PropertyListSerialization.propertyList(from: xmlData, options: [], format: nil) as? [String: Any] else {
            return nil
        }
        return encodeValue(plist)
    }

    public static func encodeDictionary(_ dictionary: [String: Any]) -> Data? {
        encodeValue(dictionary)
    }

    private static func encodeValue(_ value: Any) -> Data? {
        if type(of: value) == Bool.self, let boolVal = value as? Bool {
            return ASN1Helper.tlv(0x01, Data([boolVal ? 0x01 : 0x00]))
        }
        if let num = value as? NSNumber {
            #if canImport(Darwin)
            if num.objCType.pointee == 0x63 {
                return ASN1Helper.tlv(0x01, Data([num.boolValue ? 0x01 : 0x00]))
            }
            #endif
            return encodeSignedInt64(num.int64Value)
        }
        if let boolVal = value as? Bool {
            return ASN1Helper.tlv(0x01, Data([boolVal ? 0x01 : 0x00]))
        }
        if let intVal = value as? Int {
            return encodeSignedInt64(Int64(intVal))
        }
        if let int64Val = value as? Int64 {
            return encodeSignedInt64(int64Val)
        }
        if let str = value as? String {
            return ASN1Helper.utf8String(str)
        }
        if let data = value as? Data {
            return ASN1Helper.octetString(data)
        }
        if let array = value as? [Any] {
            var payload = Data()
            for item in array {
                guard let encoded = encodeValue(item) else { return nil }
                payload.append(encoded)
            }
            return ASN1Helper.sequence(payload)
        }
        if let dict = value as? [String: Any] {
            var elements: [Data] = []
            for (k, v) in dict {
                let kData = ASN1Helper.utf8String(k)
                guard let vData = encodeValue(v) else { return nil }
                elements.append(ASN1Helper.sequence([kData, vData]))
            }
            elements.sort { $0.lexicographicallyPrecedes($1) }
            var body = Data()
            for el in elements { body.append(el) }
            return ASN1Helper.tlv(0x31, body)
        }
        return nil
    }

    private static func encodeSignedInt64(_ intVal: Int64) -> Data {
        var bigEndian = intVal.bigEndian
        var rawBytes = Array(Swift.withUnsafeBytes(of: &bigEndian) { $0 })
        while rawBytes.count > 1 && rawBytes[0] == 0 && (rawBytes[1] & 0x80) == 0 {
            rawBytes.removeFirst()
        }
        while rawBytes.count > 1 && rawBytes[0] == 0xFF && (rawBytes[1] & 0x80) != 0 {
            rawBytes.removeFirst()
        }
        return ASN1Helper.tlv(0x02, Data(rawBytes))
    }
}

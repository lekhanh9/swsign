import Foundation
#if canImport(AnisetteToolkit)
import AnisetteToolkit
#endif

public enum SWSignLogging {
    public private(set) nonisolated(unsafe) static var isLoggingEnabled = false

    public static func setLogging(_ enabled: Bool) {
        isLoggingEnabled = enabled
        #if canImport(AnisetteToolkit)
        AnisetteClient.setLogging(enabled)
        #endif
    }
}

public func debugLog(_ text: @autoclosure () -> String) {
    if SWSignLogging.isLoggingEnabled {
        print("[D] \(text())")
    }
}

public func verboseLog(_ text: @autoclosure () -> String) {
    if SWSignLogging.isLoggingEnabled {
        print("[V] \(text())")
    }
}

func prettyJSONString(from object: Any) -> String {
    let sanitized = sanitizeForJSON(object)
    if JSONSerialization.isValidJSONObject(sanitized),
       let data = try? JSONSerialization.data(withJSONObject: sanitized, options: [.prettyPrinted, .sortedKeys]),
       let str = String(data: data, encoding: .utf8) {
        return str
    }
    if let data = object as? Data {
        return String(data: data, encoding: .utf8) ?? data.hexEncodedString()
    }
    return "\(object)"
}

func formatPayload(_ data: Data) -> String? {
    if let plist = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil) {
        return prettyJSONString(from: plist)
    }
    if let json = try? JSONSerialization.jsonObject(with: data, options: []) {
        return prettyJSONString(from: json)
    }
    return String(data: data, encoding: .utf8)
}

public func sanitizeHeadersForLogging(_ headers: [String: String]) -> [String: String] {
    var sanitized = headers
    let sensitive: Set<String> = [
        "authorization",
        "proxy-authorization",
        "x-apple-session-token",
        "x-apple-gs-token",
        "x-apple-identity-token",
        "cookie",
        "set-cookie"
    ]
    for (key, val) in headers where sensitive.contains(key.lowercased()) {
        let suffix = val.count > 4 ? val.suffix(4) : val[...]
        sanitized[key] = "••••\(suffix)"
    }
    return sanitized
}

private func sanitizeForJSON(_ object: Any) -> Any {
    if let dict = object as? [String: Any] {
        return dict.mapValues { sanitizeForJSON($0) }
    } else if let array = object as? [Any] {
        return array.map { sanitizeForJSON($0) }
    } else if let date = object as? Date {
        return ISO8601DateFormatter().string(from: date)
    } else if let data = object as? Data {
        return data.base64EncodedString()
    } else if let number = object as? NSNumber {
        return number
    } else if let string = object as? String {
        return string
    }
    return "\(object)"
}

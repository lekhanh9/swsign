import Foundation
#if !canImport(Darwin)
@_exported import FoundationNetworking
#endif

public struct OSVersion: Sendable, Codable, Equatable, Hashable, Comparable, LosslessStringConvertible, CustomStringConvertible {
    public var majorVersion: Int
    public var minorVersion: Int
    public var patchVersion: Int

    public init(majorVersion: Int, minorVersion: Int = 0, patchVersion: Int = 0) {
        self.majorVersion = majorVersion
        self.minorVersion = minorVersion
        self.patchVersion = patchVersion
    }

    public init?(_ description: String) {
        self.init(string: description)
    }

    public init?(string: String) {
        let parts = string.split(separator: ".").compactMap { Int($0) }
        guard !parts.isEmpty else { return nil }
        self.majorVersion = parts[0]
        self.minorVersion = parts.count > 1 ? parts[1] : 0
        self.patchVersion = parts.count > 2 ? parts[2] : 0
    }

    public var description: String {
        "\(majorVersion).\(minorVersion).\(patchVersion)"
    }

    public static func < (lhs: OSVersion, rhs: OSVersion) -> Bool {
        if lhs.majorVersion != rhs.majorVersion { return lhs.majorVersion < rhs.majorVersion }
        if lhs.minorVersion != rhs.minorVersion { return lhs.minorVersion < rhs.minorVersion }
        return lhs.patchVersion < rhs.patchVersion
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        let str = try container.decode(String.self)
        let parts = str.split(separator: ".").compactMap { Int($0) }
        self.majorVersion = parts.indices.contains(0) ? parts[0] : 0
        self.minorVersion = parts.indices.contains(1) ? parts[1] : 0
        self.patchVersion = parts.indices.contains(2) ? parts[2] : 0
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(description)
    }
}

extension URLSession {
    public func performRequest(_ request: URLRequest) async throws -> (Data, URLResponse) {
        #if canImport(Darwin)
        return try await self.data(for: request)
        #else
        return try await withCheckedThrowingContinuation { continuation in
            let task = self.dataTask(with: request) { data, response, error in
                if let error {
                    continuation.resume(throwing: error)
                } else if let data, let response {
                    continuation.resume(returning: (data, response))
                } else {
                    continuation.resume(throwing: URLError(.unknown))
                }
            }
            task.resume()
        }
        #endif
    }
}

extension HTTPURLResponse {
    public var isSuccess: Bool {
        (200...299).contains(statusCode)
    }

    public var safeStatusCode: Int {
        statusCode
    }
}

internal extension Data {
    func hexEncodedString() -> String {
        map { String(format: "%02hhx", $0) }.joined()
    }
}

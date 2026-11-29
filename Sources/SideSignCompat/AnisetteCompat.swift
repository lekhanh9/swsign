import Foundation
#if canImport(AnisetteToolkit)
import AnisetteToolkit
#endif

public struct ODAInfo: Codable, Equatable, Sendable {
    public let url: String?
    public let base64Payload: String?
    public let sha256: String?

    enum CodingKeys: String, CodingKey {
        case url, sha256, sha, s, l, payload, data, libraries
    }

    public init(url: String? = nil, base64Payload: String? = nil, sha256: String? = nil) {
        self.url = url
        self.base64Payload = base64Payload
        self.sha256 = sha256
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.sha256 = (try? container.decodeIfPresent(String.self, forKey: .sha256))
            ?? (try? container.decodeIfPresent(String.self, forKey: .sha))
            ?? (try? container.decodeIfPresent(String.self, forKey: .s))
        var lVal: String? = try? container.decodeIfPresent(String.self, forKey: .l)
        if lVal == nil { lVal = try? container.decodeIfPresent(String.self, forKey: .libraries) }
        if lVal == nil { lVal = try? container.decodeIfPresent(String.self, forKey: .payload) }
        if lVal == nil { lVal = try? container.decodeIfPresent(String.self, forKey: .data) }
        let urlVal = try? container.decodeIfPresent(String.self, forKey: .url)
        if let raw = lVal ?? urlVal {
            if raw.hasPrefix("http://") || raw.hasPrefix("https://") {
                self.url = raw; self.base64Payload = nil
            } else {
                self.url = nil; self.base64Payload = raw
            }
        } else {
            self.url = nil; self.base64Payload = nil
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encodeIfPresent(url, forKey: .url)
        try container.encodeIfPresent(base64Payload, forKey: .l)
        try container.encodeIfPresent(sha256, forKey: .s)
    }
}

public enum ODAValue: Codable, Equatable, Sendable {
    case path(String)
    case direct(ODAInfo)

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        if let s = try? container.decode(String.self) { self = .path(s) }
        else { self = .direct(try container.decode(ODAInfo.self)) }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        switch self {
        case .path(let p): try container.encode(p)
        case .direct(let i): try container.encode(i)
        }
    }
}

public struct AnisetteServerItem: Codable, Identifiable, Hashable, Sendable {
    public var id: String { address }
    public var name: String
    public var address: String
    public var isHidden: Bool

    enum CodingKeys: String, CodingKey { case name, address, url, isHidden }

    public init(name: String, address: String, isHidden: Bool = false) {
        self.name = name; self.address = address; self.isHidden = isHidden
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.name = (try? c.decode(String.self, forKey: .name)) ?? ""
        self.address = (try? c.decode(String.self, forKey: .address)) ?? (try? c.decode(String.self, forKey: .url)) ?? ""
        self.isHidden = (try? c.decode(Bool.self, forKey: .isHidden)) ?? false
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(name, forKey: .name)
        try c.encode(address, forKey: .address)
        try c.encode(isHidden, forKey: .isHidden)
    }
}

public struct AnisetteServerData: Codable, Sendable {
    public let servers: [AnisetteServerItem]
    public let oda: ODAValue?

    enum CodingKeys: String, CodingKey { case servers, oda }

    public init(servers: [AnisetteServerItem], oda: ODAValue? = nil) {
        self.servers = servers; self.oda = oda
    }

    public init(from decoder: Decoder) throws {
        if let c = try? decoder.container(keyedBy: CodingKeys.self) {
            self.servers = (try? c.decode([AnisetteServerItem].self, forKey: .servers)) ?? []
            self.oda = try? c.decodeIfPresent(ODAValue.self, forKey: .oda)
        } else if let arr = try? decoder.singleValueContainer().decode([AnisetteServerItem].self) {
            self.servers = arr; self.oda = nil
        } else {
            self.servers = []; self.oda = nil
        }
    }
}

public extension AnisetteDataManager {
    static func validateServer(url: URL, strict: Bool = false) async -> Bool {
        let v3URL = url.appendingPathComponent("v3").appendingPathComponent("client_info")
        var req = URLRequest(url: v3URL)
        req.timeoutInterval = Constants.Anisette.serverValidationTimeout
        if let (data, resp) = try? await URLSession.shared.performRequest(req),
           let http = resp as? HTTPURLResponse, http.isSuccess {
            if !strict { return true }
            if let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
               json["client_info"] != nil || json["user_agent"] != nil { return true }
        }
        var rootReq = URLRequest(url: url)
        rootReq.timeoutInterval = Constants.Anisette.serverValidationTimeout
        if let (data, resp) = try? await URLSession.shared.performRequest(rootReq),
           let http = resp as? HTTPURLResponse, http.isSuccess {
            if !strict { return true }
            if let json = try? JSONSerialization.jsonObject(with: data) as? [String: String],
               (try? validateAndCreateAnisetteData(from: json)) != nil { return true }
        }
        return false
    }

    static func validateAndCreateAnisetteData(from headers: AnisetteRequestHeaders) throws -> SWSign.AnisetteData {
        try validateAndCreateAnisetteData(from: AnisetteHeadersDTO.toDictionary(from: headers))
    }

    static func parseAnisetteData(from dictionary: [String: String]) throws -> SWSign.AnisetteData {
        try validateAndCreateAnisetteData(from: dictionary)
    }

    static func safeTimeZoneAbbreviation(for timeZone: TimeZone, date: Date = Date()) -> String {
        SWSign.safeTimeZoneAbbreviation(for: timeZone, date: date)
    }

    static func toHTTPHeaders(data: SWSign.AnisetteData) -> [String: String] {
        AnisetteHeadersDTO.toDictionary(from: data.toRequestHeaders())
    }

    func fetchAnisetteData(
        mode: AnisetteMode? = nil,
        identifier: UUID,
        existingAdiBlob: Data? = nil,
        headers: AnisetteRequestHeaders? = nil,
        onError: (@Sendable (Error) async throws -> Bool)?
    ) async throws -> (data: SWSign.AnisetteData, newAdiBlob: Data?) {
        do {
            return try await fetchAnisetteData(
                mode: mode,
                identifier: identifier,
                existingAdiBlob: existingAdiBlob,
                headers: headers
            )
        } catch {
            if let onError {
                let _ = try await onError(error)
            }
            throw error
        }
    }

    func fetchAnisetteDataWithFailover(
        servers: [URL],
        startIndex: Int = 0,
        identifier: UUID,
        existingAdiBlob: Data? = nil,
        headers: AnisetteRequestHeaders? = nil,
        onError: (@Sendable (Error) async throws -> Bool)? = nil,
        onSuccess: (@Sendable (URL) -> Void)? = nil
    ) async throws -> (data: SWSign.AnisetteData, newAdiBlob: Data?) {
        guard !servers.isEmpty else { throw SWSign.AnisetteError.noServersConfigured }
        let start = (startIndex >= 0 && startIndex < servers.count) ? startIndex : 0
        var lastError: Error?
        for tried in 0..<servers.count {
            let serverURL = servers[(start + tried) % servers.count]
            do {
                let result = try await fetchAnisetteData(
                    mode: .remote(server: serverURL),
                    identifier: identifier,
                    existingAdiBlob: existingAdiBlob,
                    headers: headers
                )
                onSuccess?(serverURL)
                return result
            } catch {
                if let onError {
                    _ = try? await onError(error)
                }
                lastError = error
            }
        }
        throw lastError ?? SWSign.AnisetteError.allServersFailed
    }

    func fetchServerList(from sourceURL: URL) async throws -> AnisetteServerData {
        var req = URLRequest(url: sourceURL)
        #if canImport(Darwin)
        req.cachePolicy = .reloadIgnoringLocalCacheData
        #endif
        let (data, resp) = try await URLSession.shared.performRequest(req)
        guard let http = resp as? HTTPURLResponse, http.isSuccess else {
            throw SWSign.AnisetteError.serverListFetchFailed("HTTP \((resp as? HTTPURLResponse)?.safeStatusCode ?? -1)")
        }
        return try JSONDecoder().decode(AnisetteServerData.self, from: data)
    }

    func fetchODAInfo(from serverSourceURL: URL, fallbackODAURL: URL? = nil) async throws -> ODAInfo {
        var req = URLRequest(url: serverSourceURL)
        #if canImport(Darwin)
        req.cachePolicy = .reloadIgnoringLocalCacheData
        #endif
        let (data, resp) = try await URLSession.shared.performRequest(req)
        guard let http = resp as? HTTPURLResponse, http.isSuccess else {
            throw SWSign.AnisetteError.downloadFailed("HTTP \((resp as? HTTPURLResponse)?.safeStatusCode ?? -1)")
        }
        let decoder = JSONDecoder()
        if let direct = try? decoder.decode(ODAInfo.self, from: data), direct.url != nil || direct.base64Payload != nil {
            return direct
        }
        let serverData = try? decoder.decode(AnisetteServerData.self, from: data)
        switch serverData?.oda {
        case .direct(let info): return info
        case .path(let pathStr):
            let target = (URL(string: pathStr)?.scheme != nil ? URL(string: pathStr) : URL(string: pathStr, relativeTo: serverSourceURL)?.absoluteURL) ?? fallbackODAURL
            guard let target else { throw SWSign.AnisetteError.missingODAEntry }
            let (d, _) = try await URLSession.shared.performRequest(URLRequest(url: target))
            return try decoder.decode(ODAInfo.self, from: d)
        case .none:
            guard let fallbackODAURL else { throw SWSign.AnisetteError.missingODAEntry }
            let (d, _) = try await URLSession.shared.performRequest(URLRequest(url: fallbackODAURL))
            return try decoder.decode(ODAInfo.self, from: d)
        }
    }

    func downloadAndCacheLibs(from oda: ODAInfo, targetDirectory: URL? = nil, clientInfo: String = Constants.Anisette.defaultClientInfo) async throws {
        let libDir = targetDirectory ?? remoteLibsDir
        try FileManager.default.createDirectory(at: libDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: provisioningDir, withIntermediateDirectories: true)
        #if canImport(AnisetteToolkit)
        let source: AnisetteBinarySource
        if let urlStr = oda.url, let url = URL(string: urlStr), url.pathExtension.lowercased() == "ipsw" {
            source = .appleOfficialIPSW(url: url)
        } else {
            source = .appleOfficialIPSW()
        }
        _ = try await AnisetteBinaryManager.ensureBinaries(from: source, destinationDirectory: libDir)
        #else
        throw SWSign.AnisetteError.providerNotReady("On-device CoreADI binary extraction is only supported on Apple platforms.")
        #endif
    }

    func setupFromRemote(serverSourceURL: URL, fallbackODAURL: URL? = nil, force: Bool = false, clientInfo: String = Constants.Anisette.defaultClientInfo) async throws {
        let targetLibDir = remoteLibsDir
        if !force && Self.validateLibrariesExist(at: targetLibDir) { return }
        #if canImport(AnisetteToolkit)
        let source: AnisetteBinarySource = serverSourceURL.pathExtension.lowercased() == "ipsw"
            ? .appleOfficialIPSW(url: serverSourceURL)
            : .appleOfficialIPSW()
        _ = try await AnisetteBinaryManager.ensureBinaries(from: source, destinationDirectory: targetLibDir, forceRedownload: force)
        #else
        throw SWSign.AnisetteError.providerNotReady("On-device CoreADI binary extraction is only supported on Apple platforms.")
        #endif
    }
}

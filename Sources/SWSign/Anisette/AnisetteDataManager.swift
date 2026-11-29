import Foundation
#if canImport(AnisetteToolkit)
import AnisetteToolkit
#endif

public enum AnisetteMode: Sendable, Equatable, Codable, Hashable {
    case remote(server: URL)
    case localODA(libsDir: URL, provisioningDir: URL? = nil)
    case remoteODA(sourceURL: URL, fallbackURL: URL? = nil)
}

public enum AnisetteError: LocalizedError, Sendable {
    case modeNotConfigured
    case providerNotReady(String)
    case invalidAnisetteData
    case badServerResponse(statusCode: Int, payload: String)
    case invalidURL
    case outdatedV1Server(server: URL, reason: String? = nil)
    case noServersConfigured
    case allServersFailed
    case serverListFetchFailed(String)
    case downloadFailed(String)
    case missingODAEntry
    case missingRequiredLibs([String])

    public var errorDescription: String? {
        switch self {
        case .modeNotConfigured: return "No Anisette operating mode is configured."
        case .providerNotReady(let reason): return "Anisette provider not ready: \(reason)"
        case .invalidAnisetteData: return "Failed to construct valid AnisetteData."
        case .badServerResponse(let code, let payload): return "Anisette server returned HTTP \(code): \(payload)"
        case .invalidURL: return "Invalid Anisette endpoint URL."
        case .outdatedV1Server(let url, let reason):
            return "V1 Anisette mode on '\(url.absoluteString)'\(reason.map { " (\($0))" } ?? "")."
        case .noServersConfigured:
            return "No working anisette servers configured."
        case .allServersFailed:
            return "All configured Anisette servers failed."
        case .serverListFetchFailed(let reason):
            return "Failed to fetch Anisette server list: \(reason)"
        case .downloadFailed(let reason):
            return "Failed to download On-Device Anisette package: \(reason)"
        case .missingODAEntry:
            return "No 'oda' configuration found in Anisette servers JSON."
        case .missingRequiredLibs(let names):
            return "Required CoreADI binaries (\(names.joined(separator: ", "))) were not found."
        }
    }
}

public final class AnisetteDataManager: @unchecked Sendable {
    public static let shared = AnisetteDataManager()

    public var activeMode: AnisetteMode?
    public let baseAnisetteDirectory: URL

    #if canImport(AnisetteToolkit)
    private let odaLock = NSLock()
    private var toolkitClient: AnisetteToolkit.AnisetteClient?
    #endif

    private struct RemoteCacheEntry {
        let serverURL: URL
        let identifier: UUID
        let data: AnisetteData
        let newAdiBlob: Data?
        let timestamp: Date
    }
    private let cacheLock = NSLock()
    private var remoteCache: RemoteCacheEntry?

    public static var defaultBaseDirectory: URL {
        let env = ProcessInfo.processInfo.environment
        if let xdg = env[Constants.Session.envXDGConfig], !xdg.isEmpty {
            return URL(fileURLWithPath: xdg).appendingPathComponent(Constants.Anisette.defaultBaseDirName, isDirectory: true)
        }
        let home = env[Constants.Session.envHome] ?? NSTemporaryDirectory()
        return URL(fileURLWithPath: home, isDirectory: true).appendingPathComponent(Constants.Anisette.defaultBaseDirName, isDirectory: true)
    }

    public init(mode: AnisetteMode? = nil, baseDirectory: URL? = nil) {
        self.activeMode = mode
        self.baseAnisetteDirectory = baseDirectory ?? Self.defaultBaseDirectory
    }

    public var localLibsDir: URL {
        baseAnisetteDirectory.appendingPathComponent(Constants.Anisette.localLibsSubdirectory, isDirectory: true)
    }

    public var remoteLibsDir: URL {
        baseAnisetteDirectory.appendingPathComponent(Constants.Anisette.remoteLibsSubdirectory, isDirectory: true)
    }

    public var libsDir: URL {
        Self.validateLibrariesExist(at: localLibsDir) ? localLibsDir : remoteLibsDir
    }

    public func setMode(_ mode: AnisetteMode) {
        self.activeMode = mode
    }

    public func isReady() -> Bool {
        Self.validateLibrariesExist(at: libsDir)
    }

    public static func validateLibrariesExist(at directory: URL) -> Bool {
        AnisetteConstants.Libraries.requiredNames.allSatisfy {
            FileManager.default.fileExists(atPath: directory.appendingPathComponent($0).path)
        }
    }

    public var provisioningDir: URL {
        baseAnisetteDirectory.appendingPathComponent(Constants.Anisette.provisioningSubdirectory, isDirectory: true)
    }

    public func clearCache() {
        cacheLock.withLock { remoteCache = nil }
    }

    public static func validateAndCreateAnisetteData(from dictionary: [String: String]) throws -> AnisetteData {
        let required = [
            AnisetteConstants.Headers.machineID,
            AnisetteConstants.Headers.oneTimePassword,
            AnisetteConstants.Headers.localUserID,
            AnisetteConstants.Headers.routingInfo,
            AnisetteConstants.Headers.deviceID,
            AnisetteConstants.Headers.serialNumber,
            AnisetteConstants.Headers.clientInfo,
            AnisetteConstants.Headers.userAgent,
            AnisetteConstants.Headers.clientTime,
            AnisetteConstants.Headers.locale,
            AnisetteConstants.Headers.timeZone
        ]
        let missing = required.filter { dictionary[$0]?.isEmpty ?? true }
        guard missing.isEmpty else {
            throw DeveloperPortalError.invalidAnisetteData(cause: "Missing keys: \(missing.joined(separator: ", "))")
        }
        return AnisetteData(
            machineID: dictionary[AnisetteConstants.Headers.machineID]!,
            oneTimePassword: dictionary[AnisetteConstants.Headers.oneTimePassword]!,
            localUserID: dictionary[AnisetteConstants.Headers.localUserID]!,
            routingInfo: dictionary[AnisetteConstants.Headers.routingInfo]!,
            deviceID: dictionary[AnisetteConstants.Headers.deviceID]!,
            serialNumber: dictionary[AnisetteConstants.Headers.serialNumber]!,
            clientInfo: dictionary[AnisetteConstants.Headers.clientInfo]!,
            userAgent: dictionary[AnisetteConstants.Headers.userAgent]!,
            clientTime: dictionary[AnisetteConstants.Headers.clientTime]!,
            locale: dictionary[AnisetteConstants.Headers.locale]!,
            timeZone: dictionary[AnisetteConstants.Headers.timeZone]!
        )
    }

    public func fetchAnisetteData(
        mode: AnisetteMode? = nil,
        identifier: UUID,
        existingAdiBlob: Data? = nil,
        headers: AnisetteRequestHeaders? = nil
    ) async throws -> (data: AnisetteData, newAdiBlob: Data?) {
        guard let resolvedMode = mode ?? self.activeMode else {
            throw AnisetteError.modeNotConfigured
        }

        switch resolvedMode {
        case .remote(let serverURL):
            if let cached = cacheLock.withLock({ remoteCache }),
               cached.serverURL == serverURL,
               cached.identifier == identifier,
               Date().timeIntervalSince(cached.timestamp) < Constants.Anisette.remoteCacheDuration {
                return (cached.data, cached.newAdiBlob)
            }
            let result = try await fetchFromRemoteServer(
                serverURL: serverURL,
                identifier: identifier,
                existingAdiBlob: existingAdiBlob,
                headers: headers
            )
            cacheLock.withLock {
                remoteCache = RemoteCacheEntry(
                    serverURL: serverURL,
                    identifier: identifier,
                    data: result.data,
                    newAdiBlob: result.newAdiBlob,
                    timestamp: Date()
                )
            }
            return result

        case .localODA(let libsDir, let provDir):
            return try await fetchFromToolkit(
                binsDir: libsDir,
                storageDir: provDir ?? provisioningDir,
                ipswOverrideURL: nil,
                headers: headers
            )

        case .remoteODA(let sourceURL, _):
            let ipswOverride: URL? = sourceURL.pathExtension.lowercased() == "ipsw" ? sourceURL : nil
            return try await fetchFromToolkit(
                binsDir: localLibsDir,
                storageDir: provisioningDir,
                ipswOverrideURL: ipswOverride,
                headers: headers
            )
        }
    }

    private func fetchFromToolkit(
        binsDir: URL,
        storageDir: URL,
        ipswOverrideURL: URL?,
        headers: AnisetteRequestHeaders?
    ) async throws -> (data: AnisetteData, newAdiBlob: Data?) {
        #if canImport(AnisetteToolkit)
        let fm = FileManager.default
        try fm.createDirectory(at: binsDir, withIntermediateDirectories: true)
        try fm.createDirectory(at: storageDir, withIntermediateDirectories: true)
        try fm.createDirectory(at: storageDir.appendingPathComponent("Library", isDirectory: true), withIntermediateDirectories: true)

        let detected = AnisetteDeviceIdentity.current(storageDirectory: storageDir)
        let client: AnisetteToolkit.AnisetteClient = odaLock.withLock {
            if let existing = toolkitClient,
               existing.config.binariesDirectory.standardizedFileURL == binsDir.standardizedFileURL,
               existing.config.storageDirectory.standardizedFileURL == storageDir.standardizedFileURL {
                return existing
            }
            let resolvedDeviceID = (headers?.deviceID?.isEmpty == false ? headers?.deviceID : nil) ?? UUID().uuidString.uppercased()
            let resolvedLocalUserID = (headers?.localUserID?.isEmpty == false ? headers?.localUserID : nil)
                ?? Data(resolvedDeviceID.utf8).base64EncodedString()
            let config = AnisetteClientConfig(
                binariesDirectory: binsDir,
                storageDirectory: storageDir,
                deviceID: resolvedDeviceID,
                localUserID: resolvedLocalUserID,
                clientInfo: detected.clientInfo,
                userAgent: detected.userAgent,
                serialNumber: (headers?.serialNumber?.isEmpty == false ? headers?.serialNumber : nil) ?? "0",
                locale: (headers?.locale?.isEmpty == false ? headers?.locale : nil) ?? detected.locale,
                timeZone: (headers?.timeZone?.isEmpty == false ? headers?.timeZone : nil) ?? detected.timeZone,
                defaultRoutingInfo: AnisetteClientConfig.defaultRoutingInfo
            )
            let created = AnisetteToolkit.AnisetteClient(config: config)
            toolkitClient = created
            return created
        }

        if !client.isReady {
            let source: AnisetteBinarySource
            if AnisetteBinaryManager.areBinariesReady(in: binsDir) {
                source = .localDirectory(binsDir)
            } else if let ipswURL = ipswOverrideURL {
                source = .appleOfficialIPSW(url: ipswURL)
            } else {
                source = .appleOfficialIPSW()
            }
            try await client.prepareAndInitialize(from: source)
        }

        var customDict: [String: String] = [:]
        let gsClientInfo = (headers?.clientInfo?.isEmpty == false ? headers?.clientInfo : nil) ?? detected.clientInfo
        customDict["X-MMe-Client-Info"] = gsClientInfo
        customDict["X-Mme-Client-Info"] = gsClientInfo

        let generated = try await client.getAnisetteData(dsid: 0, autoProvision: true, customHeaders: customDict)
        let resolvedUA = (headers?.userAgent?.isEmpty == false ? headers?.userAgent : nil) ?? detected.userAgent
        let data = AnisetteData(
            machineID: generated.machineID,
            oneTimePassword: generated.oneTimePassword,
            localUserID: generated.localUserID,
            routingInfo: String(generated.routingInfo),
            deviceID: generated.deviceUniqueIdentifier,
            serialNumber: generated.deviceSerialNumber,
            clientInfo: generated.deviceDescription,
            userAgent: resolvedUA,
            clientTime: generated.clientTimeString,
            locale: generated.locale,
            timeZone: generated.timeZone
        )
        return (data, nil)
        #else
        throw AnisetteError.providerNotReady("On-device CoreADI Anisette is only supported on Apple platforms.")
        #endif
    }

    private func fetchFromRemoteServer(
        serverURL: URL,
        identifier: UUID,
        existingAdiBlob: Data?,
        headers: AnisetteRequestHeaders?
    ) async throws -> (data: AnisetteData, newAdiBlob: Data?) {
        let provider = RemoteAnisetteDataProvider(serverURL: serverURL)
        let idBytes = withUnsafeBytes(of: identifier.uuid) { Array($0) }
        var serverClientInfo = headers?.clientInfo ?? Constants.Anisette.defaultClientInfo
        var serverUserAgent = headers?.userAgent ?? Constants.Anisette.defaultUserAgent
        var isV3 = false

        let baseURL = serverURL.absoluteString.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        if let infoURL = URL(string: "\(baseURL)/v3/client_info") {
            var req = URLRequest(url: infoURL)
            req.timeoutInterval = Constants.Anisette.remoteRequestTimeout
            if let (data, resp) = try? await URLSession.shared.performRequest(req),
               let http = resp as? HTTPURLResponse, http.isSuccess,
               let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
                if let ci = json["client_info"] as? String, !ci.isEmpty {
                    serverClientInfo = ci
                    isV3 = true
                }
                if let ua = json["user_agent"] as? String, !ua.isEmpty {
                    serverUserAgent = ua
                    isV3 = true
                }
            }
        }

        if isV3 && existingAdiBlob?.isEmpty == false {
            let resp = try await provider.getAnisetteHeaders(
                libDir: "",
                provisioningDir: "",
                identifier: idBytes,
                adiPb: Array(existingAdiBlob!)
            )
            return (buildAnisetteData(from: resp, identifier: identifier, fallbackCI: serverClientInfo, fallbackUA: serverUserAgent, headers: headers), nil)
        } else if isV3 {
            let adiPb = try await provisionRemoteV3(provider: provider, identifier: identifier, idBytes: idBytes, clientInfo: serverClientInfo, userAgent: serverUserAgent)
            let resp = try await provider.getAnisetteHeaders(libDir: "", provisioningDir: "", identifier: idBytes, adiPb: Array(adiPb))
            return (buildAnisetteData(from: resp, identifier: identifier, fallbackCI: serverClientInfo, fallbackUA: serverUserAgent, headers: headers), adiPb)
        }

        let resp = try await provider.getAnisetteHeaders(libDir: "", provisioningDir: "", identifier: idBytes, adiPb: [])
        return (buildAnisetteData(from: resp, identifier: identifier, fallbackCI: serverClientInfo, fallbackUA: serverUserAgent, headers: headers), nil)
    }

    private func provisionRemoteV3(
        provider: RemoteAnisetteDataProvider,
        identifier: UUID,
        idBytes: [UInt8],
        clientInfo: String,
        userAgent: String
    ) async throws -> Data {
        var startURL = AnisetteConstants.URLs.startProvisioning
        var finishURL = AnisetteConstants.URLs.finishProvisioning

        var lookupReq = URLRequest(url: AnisetteConstants.URLs.grandSlamLookup)
        lookupReq.setValue(clientInfo, forHTTPHeaderField: "X-MMe-Client-Info")
        lookupReq.setValue(userAgent, forHTTPHeaderField: "User-Agent")
        if let (lookupData, lookupResp) = try? await URLSession.shared.performRequest(lookupReq),
           let http = lookupResp as? HTTPURLResponse, http.isSuccess,
           let plist = try? PropertyListSerialization.propertyList(from: lookupData, options: [], format: nil) as? [String: Any],
           let urls = plist["urls"] as? [String: String] {
            if let s = urls["midStartProvisioning"], let u = URL(string: s) { startURL = u }
            if let f = urls["midFinishProvisioning"], let u = URL(string: f) { finishURL = u }
        }

        var startReq = URLRequest(url: startURL)
        startReq.httpMethod = "POST"
        startReq.setValue("application/x-apple-plist", forHTTPHeaderField: "Content-Type")
        startReq.setValue(clientInfo, forHTTPHeaderField: "X-MMe-Client-Info")
        startReq.setValue(userAgent, forHTTPHeaderField: "User-Agent")
        startReq.setValue(identifier.uuidString.uppercased(), forHTTPHeaderField: "X-Mme-Device-Id")
        startReq.httpBody = try PropertyListSerialization.data(fromPropertyList: ["Header": [String: Any](), "Request": [String: Any]()], format: .xml, options: 0)

        let (startData, _) = try await URLSession.shared.performRequest(startReq)
        guard let startPlist = try PropertyListSerialization.propertyList(from: startData, options: [], format: nil) as? [String: Any],
              let startBody = startPlist["Response"] as? [String: Any],
              let spimB64 = startBody["spim"] as? String,
              let spim = Data(base64Encoded: spimB64) else {
            throw AnisetteError.invalidAnisetteData
        }

        let (cpim, session) = try await provider.startProvision(libDir: "", provisioningDir: "", identifier: idBytes, spim: Array(spim))

        var finishReq = URLRequest(url: finishURL)
        finishReq.httpMethod = "POST"
        finishReq.setValue("application/x-apple-plist", forHTTPHeaderField: "Content-Type")
        finishReq.setValue(clientInfo, forHTTPHeaderField: "X-MMe-Client-Info")
        finishReq.setValue(userAgent, forHTTPHeaderField: "User-Agent")
        finishReq.setValue(identifier.uuidString.uppercased(), forHTTPHeaderField: "X-Mme-Device-Id")
        finishReq.httpBody = try PropertyListSerialization.data(
            fromPropertyList: ["Header": [String: Any](), "Request": ["cpim": cpim.base64EncodedString()]],
            format: .xml,
            options: 0
        )
        let (finishData, _) = try await URLSession.shared.performRequest(finishReq)
        guard let finishPlist = try PropertyListSerialization.propertyList(from: finishData, options: [], format: nil) as? [String: Any],
              let finishBody = finishPlist["Response"] as? [String: Any],
              let ptmB64 = finishBody["ptm"] as? String,
              let tkB64 = finishBody["tk"] as? String,
              let ptm = Data(base64Encoded: ptmB64),
              let tk = Data(base64Encoded: tkB64) else {
            throw AnisetteError.invalidAnisetteData
        }

        return try await provider.endProvision(libDir: "", provisioningDir: "", identifier: idBytes, session: session, ptm: Array(ptm), tk: Array(tk))
    }

    private func buildAnisetteData(
        from resp: AnisetteDataResponse,
        identifier: UUID,
        fallbackCI: String,
        fallbackUA: String,
        headers: AnisetteRequestHeaders?
    ) -> AnisetteData {
        let deviceID = resp.deviceID ?? headers?.deviceID ?? identifier.uuidString.uppercased()
        let lu = resp.localUserID ?? headers?.localUserID ?? Data(identifier.uuidString.uppercased().utf8).base64EncodedString()
        let formatter = ISO8601DateFormatter()
        let clientTime = resp.clientTime ?? headers?.clientTime ?? formatter.string(from: Date())
        let locale = resp.locale ?? headers?.locale ?? Locale.current.identifier
        let tz = resp.timeZone ?? headers?.timeZone ?? safeTimeZoneAbbreviation(for: TimeZone.current)
        return AnisetteData(
            machineID: resp.machineID,
            oneTimePassword: resp.oneTimePassword,
            localUserID: lu,
            routingInfo: resp.routingInfo ?? headers?.routingInfo ?? "17106176",
            deviceID: deviceID,
            serialNumber: resp.serialNumber ?? headers?.serialNumber ?? "0",
            clientInfo: resp.clientInfo ?? headers?.clientInfo ?? fallbackCI,
            userAgent: resp.userAgent ?? headers?.userAgent ?? fallbackUA,
            clientTime: clientTime,
            locale: locale,
            timeZone: tz
        )
    }
}

import Foundation

public struct RemoteAnisetteDataProvider: AnisetteDataProvider, Sendable {
    public var requiresLocalLibraries: Bool { false }
    public let serverURL: URL

    public init(serverURL: URL) {
        self.serverURL = serverURL
    }

    public func getAnisetteHeaders(
        libDir: String,
        provisioningDir: String,
        identifier: [UInt8],
        adiPb: [UInt8]
    ) async throws -> AnisetteDataResponse {
        let cleanIdentifier = identifier.map { String(format: "%02x", $0) }.joined()
        let baseURL = serverURL.absoluteString.trimmingCharacters(in: CharacterSet(charactersIn: "/"))

        if !adiPb.isEmpty, let v3HeadersURL = URL(string: "\(baseURL)/\(Constants.URLs.v3GetHeaders)") {
            var postReq = URLRequest(url: v3HeadersURL)
            postReq.timeoutInterval = Constants.Anisette.remoteRequestTimeout
            postReq.httpMethod = "POST"
            postReq.setValue("application/json", forHTTPHeaderField: "Content-Type")
            postReq.httpBody = try JSONSerialization.data(withJSONObject: [
                "identifier": cleanIdentifier,
                "adi_pb": Data(adiPb).base64EncodedString()
            ])

            if let (data, response) = try? await URLSession.shared.performRequest(postReq),
               let httpResp = response as? HTTPURLResponse, httpResp.isSuccess,
               let json = try? JSONSerialization.jsonObject(with: data) as? [String: String] {
                if json["result"] == "GetHeadersError" {
                    throw AnisetteError.badServerResponse(statusCode: -1, payload: json["message"] ?? "GetHeadersError")
                }
                return try AnisetteDataResponse(from: json)
            }
        }

        var request = URLRequest(url: serverURL)
        request.timeoutInterval = Constants.Anisette.remoteRequestTimeout
        let (data, response) = try await URLSession.shared.performRequest(request)
        guard let httpResp = response as? HTTPURLResponse, httpResp.isSuccess else {
            let status = (response as? HTTPURLResponse)?.safeStatusCode ?? -1
            let payload = String(data: data, encoding: .utf8) ?? ""
            throw AnisetteError.badServerResponse(statusCode: status, payload: payload)
        }
        guard let json = try JSONSerialization.jsonObject(with: data) as? [String: String] else {
            throw AnisetteError.invalidAnisetteData
        }
        return try AnisetteDataResponse(from: json)
    }

    #if canImport(Darwin)
    private final class ProvisioningSessionManager: @unchecked Sendable {
        private let lock = NSLock()
        private var counter: UInt32 = 0
        private var activeSessions: [UInt32: URLSessionWebSocketTask] = [:]

        func store(_ task: URLSessionWebSocketTask) -> UInt32 {
            lock.withLock {
                counter &+= 1
                if counter == 0 { counter = 1 }
                activeSessions[counter] = task
                return counter
            }
        }

        func retrieve(for session: UInt32) -> URLSessionWebSocketTask? {
            lock.withLock { activeSessions.removeValue(forKey: session) }
        }
    }

    private static let sessionManager = ProvisioningSessionManager()
    #endif

    public func startProvision(
        libDir: String,
        provisioningDir: String,
        identifier: [UInt8],
        spim: [UInt8]
    ) async throws -> (cpim: Data, session: UInt32) {
        #if canImport(Darwin)
        let baseURL = serverURL.absoluteString.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        guard let httpURL = URL(string: "\(baseURL)/\(Constants.URLs.v3ProvisioningSession)"),
              var wsComponents = URLComponents(url: httpURL, resolvingAgainstBaseURL: true) else {
            throw AnisetteError.invalidURL
        }
        wsComponents.scheme = (wsComponents.scheme == "http") ? "ws" : "wss"
        guard let wsURL = wsComponents.url else { throw AnisetteError.invalidURL }

        let task = URLSession.shared.webSocketTask(with: wsURL)
        task.resume()
        let cleanIdentifier = identifier.map { String(format: "%02x", $0) }.joined()

        do {
            while true {
                let json = try await receiveWS(from: task)
                guard let result = json["result"] as? String else {
                    throw AnisetteError.badServerResponse(statusCode: -1, payload: "Missing WebSocket result")
                }
                switch result {
                case "GiveIdentifier":
                    try await sendWS(["identifier": cleanIdentifier], to: task)
                case "GiveStartProvisioningData":
                    try await sendWS(["spim": Data(spim).base64EncodedString()], to: task)
                case "GiveEndProvisioningData":
                    guard let cpimStr = json["cpim"] as? String,
                          let cpimData = Data(base64Encoded: cpimStr) else {
                        throw AnisetteError.badServerResponse(statusCode: -1, payload: "Invalid cpim in GiveEndProvisioningData")
                    }
                    let sessionKey = Self.sessionManager.store(task)
                    return (cpimData, sessionKey)
                default:
                    throw AnisetteError.badServerResponse(statusCode: -1, payload: (json["message"] as? String) ?? result)
                }
            }
        } catch {
            task.cancel(with: .normalClosure, reason: nil)
            throw error
        }
        #else
        throw AnisetteError.providerNotReady("Remote V3 WebSocket provisioning requires URLSessionWebSocketTask (Darwin)")
        #endif
    }

    public func endProvision(
        libDir: String,
        provisioningDir: String,
        identifier: [UInt8],
        session: UInt32,
        ptm: [UInt8],
        tk: [UInt8]
    ) async throws -> Data {
        #if canImport(Darwin)
        guard let task = Self.sessionManager.retrieve(for: session) else {
            throw AnisetteError.badServerResponse(statusCode: -1, payload: "Unknown provisioning session \(session)")
        }
        defer { task.cancel(with: .normalClosure, reason: nil) }

        try await sendWS([
            "ptm": Data(ptm).base64EncodedString(),
            "tk": Data(tk).base64EncodedString()
        ], to: task)

        while true {
            let json = try await receiveWS(from: task)
            guard let result = json["result"] as? String else {
                throw AnisetteError.badServerResponse(statusCode: -1, payload: "Missing WebSocket result")
            }
            if result == "ProvisioningSuccess",
               let adiPbStr = json["adi_pb"] as? String,
               let adiPbData = Data(base64Encoded: adiPbStr), !adiPbData.isEmpty {
                return adiPbData
            }
            throw AnisetteError.badServerResponse(statusCode: -1, payload: (json["message"] as? String) ?? result)
        }
        #else
        throw AnisetteError.providerNotReady("Remote V3 WebSocket provisioning requires URLSessionWebSocketTask (Darwin)")
        #endif
    }

    #if canImport(Darwin)
    private func sendWS(_ dict: [String: String], to task: URLSessionWebSocketTask) async throws {
        let data = try JSONSerialization.data(withJSONObject: dict)
        guard let str = String(data: data, encoding: .utf8) else { throw AnisetteError.invalidAnisetteData }
        try await task.send(.string(str))
    }

    private func receiveWS(from task: URLSessionWebSocketTask) async throws -> [String: Any] {
        let msg = try await task.receive()
        let text: String
        switch msg {
        case .string(let s): text = s
        case .data(let d): text = String(data: d, encoding: .utf8) ?? ""
        @unknown default: text = ""
        }
        guard let data = text.data(using: .utf8),
              let json = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw AnisetteError.invalidAnisetteData
        }
        return json
    }
    #endif
}

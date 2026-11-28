import Foundation
import Crypto
import SWSign

struct StoredAccountSession: Codable, Sendable {
    var session: Session
    var selectedTeamID: String?
}

enum SessionStore {
    static var defaultDirectory: URL {
        let env = ProcessInfo.processInfo.environment
        if let xdg = env[Constants.Session.envXDGConfig], !xdg.isEmpty {
            return URL(fileURLWithPath: xdg).appendingPathComponent(Constants.Session.defaultDirName, isDirectory: true)
        }
        let home = env[Constants.Session.envHome] ?? NSTemporaryDirectory()
        return URL(fileURLWithPath: home, isDirectory: true)
            .appendingPathComponent(".config", isDirectory: true)
            .appendingPathComponent(Constants.Session.defaultDirName, isDirectory: true)
    }

    static var defaultFileURL: URL {
        defaultDirectory.appendingPathComponent(Constants.Session.defaultFileName)
    }

    static func save(_ stored: StoredAccountSession, to url: URL = defaultFileURL) throws {
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        let jsonData = try JSONEncoder().encode(stored)
        let key = deriveMachineKey()
        let sealed = try AES.GCM.seal(jsonData, using: key)
        var envelope = Data("SWS1".utf8)
        envelope.append(sealed.combined!)
        try envelope.write(to: url, options: .atomic)
    }

    static func load(from url: URL = defaultFileURL) throws -> StoredAccountSession {
        let raw = try Data(contentsOf: url)
        guard raw.count > 4, String(data: raw.prefix(4), encoding: .utf8) == "SWS1" else {
            throw NSError(domain: "SWSignCLI", code: 1, userInfo: [NSLocalizedDescriptionKey: "Invalid session file header"])
        }
        let key = deriveMachineKey()
        let box = try AES.GCM.SealedBox(combined: raw.dropFirst(4))
        let plain = try AES.GCM.open(box, using: key)
        return try JSONDecoder().decode(StoredAccountSession.self, from: plain)
    }

    private static func deriveMachineKey() -> SymmetricKey {
        let env = ProcessInfo.processInfo.environment
        let seed = "\(ProcessInfo.processInfo.hostName):\(env["USER"] ?? env["HOME"] ?? "swsign"):SWSignCLI"
        let digest = SHA256.hash(data: Data(seed.utf8))
        return SymmetricKey(data: digest)
    }
}

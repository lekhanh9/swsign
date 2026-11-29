import Foundation

public struct ProvisioningProfile: Sendable, Codable, Equatable, Hashable, Identifiable {
    public var id: String { uuid.uuidString }
    public var identifier: String?
    public var name: String
    public var uuid: UUID
    public var bundleIdentifier: String
    public var teamIdentifier: String
    public var teamName: String
    public var creationDate: Date
    public var expirationDate: Date
    public var deviceIDs: [String]
    public var isFreeProvisioningProfile: Bool
    public var data: Data

    public var entitlements: [String: any Sendable] {
        guard let dict = try? Self.dictionary(fromEncodedData: data),
              let ents = dict["Entitlements"] as? [String: any Sendable] else {
            return [:]
        }
        return ents
    }

    public var certificates: [X509Certificate] {
        guard let dict = try? Self.dictionary(fromEncodedData: data),
              let certDatas = dict["DeveloperCertificates"] as? [Data] else {
            return []
        }
        return certDatas.compactMap { X509Certificate(data: $0) }
    }

    public init(
        name: String,
        uuid: UUID,
        bundleIdentifier: String,
        teamIdentifier: String,
        teamName: String,
        creationDate: Date,
        expirationDate: Date,
        deviceIDs: [String] = [],
        isFreeProvisioningProfile: Bool = false,
        data: Data,
        identifier: String? = nil
    ) {
        self.name = name
        self.uuid = uuid
        self.bundleIdentifier = bundleIdentifier
        self.teamIdentifier = teamIdentifier
        self.teamName = teamName
        self.creationDate = creationDate
        self.expirationDate = expirationDate
        self.deviceIDs = deviceIDs
        self.isFreeProvisioningProfile = isFreeProvisioningProfile
        self.data = data
        self.identifier = identifier
    }

    public init(data: Data) throws {
        let dict = try Self.dictionary(fromEncodedData: data)

        let name: String = try Self.require("Name", from: dict)
        let uuidString: String = try Self.require("UUID", from: dict)
        guard let uuid = UUID(uuidString: uuidString) else {
            throw DecodingError.dataCorrupted(
                DecodingError.Context(codingPath: [], debugDescription: "Invalid UUID '\(uuidString)'")
            )
        }

        let teamIdentifiers: [String] = try Self.require("TeamIdentifier", from: dict)
        guard let teamIdentifier = teamIdentifiers.first else {
            throw DecodingError.dataCorrupted(
                DecodingError.Context(codingPath: [], debugDescription: "'TeamIdentifier' array is empty")
            )
        }

        let teamName: String = try Self.require("TeamName", from: dict)
        let creationDate: Date = try Self.require("CreationDate", from: dict)
        let expirationDate: Date = try Self.require("ExpirationDate", from: dict)
        let entitlementsRaw: [String: any Sendable] = try Self.require("Entitlements", from: dict)

        var bundleID: String?
        if let appID = entitlementsRaw["application-identifier"] as? String,
           let dot = appID.firstIndex(of: ".") {
            bundleID = String(appID[appID.index(after: dot)...])
        }
        guard let resolvedBundleID = bundleID else {
            throw DecodingError.dataCorrupted(
                DecodingError.Context(codingPath: [], debugDescription: "Missing 'application-identifier' in Entitlements")
            )
        }

        self.data = data
        self.name = name
        self.uuid = uuid
        self.bundleIdentifier = resolvedBundleID
        self.teamIdentifier = teamIdentifier
        self.teamName = teamName
        self.creationDate = creationDate
        self.expirationDate = expirationDate
        self.deviceIDs = (dict["ProvisionedDevices"] as? [String]) ?? []
        self.isFreeProvisioningProfile = (dict["LocalProvision"] as? Bool) ?? false
        self.identifier = nil
    }

    public init(fileURL: URL) throws {
        try self.init(data: try Data(contentsOf: fileURL))
    }

    public init(url: URL) throws {
        try self.init(fileURL: url)
    }

    private static func require<T>(_ key: String, from dict: [String: any Sendable]) throws -> T {
        guard let raw = dict[key], let val = raw as? T else {
            throw DecodingError.dataCorrupted(
                DecodingError.Context(codingPath: [], debugDescription: "Missing or invalid key '\(key)'")
            )
        }
        return val
    }

    public static func dictionary(fromEncodedData data: Data) throws -> [String: any Sendable] {
        guard let xmlStart = data.range(of: Data("<?xml".utf8)),
              let plistEnd = data.range(of: Data("</plist>".utf8), in: xmlStart.lowerBound..<data.endIndex) else {
            throw DecodingError.dataCorrupted(
                DecodingError.Context(codingPath: [], debugDescription: "Missing XML plist in provisioning profile")
            )
        }
        let plistData = data.subdata(in: xmlStart.lowerBound..<plistEnd.upperBound)
        let raw = try PropertyListSerialization.propertyList(from: plistData, options: [], format: nil)
        guard let dict = raw as? [String: any Sendable] else {
            throw DecodingError.dataCorrupted(
                DecodingError.Context(codingPath: [], debugDescription: "Provisioning profile root is not a dictionary")
            )
        }
        return dict
    }
}

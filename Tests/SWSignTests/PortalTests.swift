import Foundation
import Testing
@testable import SWSign

@Suite("GrandSlam Protocol & Provisioning Profile Tests")
struct PortalTests {
    @Test
    func clientInfoAndGrandSlamHeaders() throws {
        // Strip accidental newlines in ClientInfo
        let dirty = "<iPhone10,2>\n<iPhone OS;16.7.16;20H392>\n<com.apple.AuthKit/1 (com.apple.akd/1.0)>"
        let clean = DeveloperPortal.sanitizeHTTPHeaderValue(dirty)
        #expect(!clean.contains("\n"))
        #expect(clean == "<iPhone10,2> <iPhone OS;16.7.16;20H392> <com.apple.AuthKit/1 (com.apple.akd/1.0)>")

        // Phase 2 split converts iOS or lowercase macOS; claims to Mac OS X;
        #expect(DeveloperPortal.developerPortalClientInfo(from: clean) == AnisetteConstants.defaultClientInfo)
        let legacyMac = "<MacBookPro18,3> <macOS;15.8.2;24G92> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"
        #expect(DeveloperPortal.developerPortalClientInfo(from: legacyMac).contains("<Mac OS X;"))

        // cpd must serialize X-Apple-I-MD-RINFO as an integer (<integer>)
        let sampleAnisette = AnisetteData(
            machineID: "MID==",
            oneTimePassword: "OTP==",
            localUserID: "LU==",
            routingInfo: "17106176",
            deviceID: UUID().uuidString.uppercased(),
            serialNumber: "0",
            clientInfo: clean,
            userAgent: "akd/1.0 CFNetwork/1410.1 Darwin/22.6.0",
            clientTime: "2026-11-28T00:00:00Z",
            locale: "en_US",
            timeZone: "UTC"
        )
        let cpd = DeveloperPortal.buildClientDictionary(anisetteData: sampleAnisette)
        let plistData = try PropertyListSerialization.data(fromPropertyList: cpd, format: .xml, options: 0)
        let plistXML = String(decoding: plistData, as: UTF8.self)
        #expect(plistXML.contains("<integer>17106176</integer>"))
    }

    @Test
    func provisioningProfileParsing() throws {
        let now = Date()
        let uuid = UUID()
        let dict: [String: Any] = [
            "Name": "Test Dev Profile",
            "UUID": uuid.uuidString,
            "TeamIdentifier": ["TEAM123456"],
            "TeamName": "Test Team",
            "CreationDate": now,
            "ExpirationDate": now.addingTimeInterval(7 * 86400),
            "ProvisionedDevices": ["00008030-0011223344556677"],
            "Entitlements": [
                "application-identifier": "TEAM123456.com.example.app",
                "com.apple.developer.team-identifier": "TEAM123456",
                "get-task-allow": true
            ]
        ]
        let xml = try PropertyListSerialization.data(fromPropertyList: dict, format: .xml, options: 0)
        // Simulate CMS envelope wrapping XML plist
        let wrapped = Data([0x30, 0x80, 0x06, 0x09]) + xml + Data([0x00, 0x00])

        let profile = try ProvisioningProfile(data: wrapped)
        #expect(profile.name == "Test Dev Profile")
        #expect(profile.uuid == uuid)
        #expect(profile.teamIdentifier == "TEAM123456")
        #expect(profile.bundleIdentifier == "com.example.app")
        #expect(profile.deviceIDs == ["00008030-0011223344556677"])
    }

    @Test
    func tokenExpiryAndSessionDetection() throws {
        let now = Date(timeIntervalSince1970: 1_764_320_000)

        let durationResult = DeveloperPortal.extractTokenExpiry(from: ["duration": 28800], now: now)
        #expect(durationResult.timeToLive == 28800)
        #expect(durationResult.expirationDate == now.addingTimeInterval(28800))

        let expiryDate = now.addingTimeInterval(3600)
        let expiryResult = DeveloperPortal.extractTokenExpiry(from: ["expiry": expiryDate], now: now)
        #expect(expiryResult.expirationDate == expiryDate)
        #expect(expiryResult.timeToLive == 3600)

        let pet = DeveloperPortal.extractPETToken(from: ["t": ["com.apple.gs.idms.pet": ["token": "PET-123"]]])
        #expect(pet == "PET-123")

        #expect(DeveloperPortal.isSessionExpiredError(ServerError.underlyingError(code: 1100, message: "Your session has expired. Please log in.")))
        #expect(DeveloperPortal.isSessionExpiredError(ServerError.underlyingError(code: -1, message: "Your session has expired. Please log in.")))
        #expect(!DeveloperPortal.isSessionExpiredError(ServerError.underlyingError(code: 35, message: "Maximum certificates reached")))

        let legacyJSON = """
        {
          "dsid": "123456",
          "authToken": "tok",
          "anisetteData": {
            "machineID": "mid",
            "oneTimePassword": "otp",
            "localUserID": "lu",
            "routingInfo": "17106176",
            "deviceID": "dev",
            "serialNumber": "0",
            "clientInfo": "<Mac14,15> <Mac OS X;27.0.1;26A434> <com.apple.AuthKit/1 (com.apple.akd/1.0)>",
            "userAgent": "akd/1.0 CFNetwork/3896.200.31 Darwin/27.0.0",
            "clientTime": "2026-11-28T00:00:00Z",
            "locale": "en_US",
            "timeZone": "UTC"
          },
          "xcodeVersion": "26.0 (26A242)"
        }
        """.data(using: .utf8)!
        let decoded = try JSONDecoder().decode(Session.self, from: legacyJSON)
        #expect(decoded.dsid == "123456")
        #expect(decoded.idmsToken == nil)
        #expect(decoded.sessionKey == nil)
        #expect(decoded.tokenCookie == nil)
    }
}

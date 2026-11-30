import Foundation
import Testing
import GhostCode
@testable import SWSign

@Suite("GhostCode Integration & App Bundle Signing Tests")
struct CodeSigningTests {
    @Test
    func appBundleSignerSignsAndVerifiesBundle() async throws {
        let (_, keyDER, certificate, _) = try TestFixtures.generateSelfSignedCertificate(
            commonName: "Apple Development: Test User (TEAM123456)",
            teamID: "TEAM123456"
        )
        let keyStore = KeyStore(certificate: certificate, privateKey: keyDER)
        let team = Team(identifier: "TEAM123456", name: "Test Team", type: .free)

        let tmpRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("swsign-codesign-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmpRoot, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpRoot) }

        let appURL = tmpRoot.appendingPathComponent("Sample.app", isDirectory: true)
        try FileManager.default.createDirectory(at: appURL, withIntermediateDirectories: true)

        let infoPlist: [String: Any] = [
            "CFBundleIdentifier": "com.example.swsign.sample",
            "CFBundleName": "Sample",
            "CFBundleDisplayName": "Sample",
            "CFBundleExecutable": "Sample",
            "CFBundleShortVersionString": "1.0",
            "CFBundleVersion": "1",
            "MinimumOSVersion": "15.0"
        ]
        let infoData = try PropertyListSerialization.data(fromPropertyList: infoPlist, format: .xml, options: 0)
        try infoData.write(to: appURL.appendingPathComponent("Info.plist"))

        let execURL = appURL.appendingPathComponent("Sample")
        try TestFixtures.makeMinimalARM64MachO().write(to: execURL)

        let profileEntitlements: [String: Any] = [
            "application-identifier": "TEAM123456.com.example.swsign.sample",
            "com.apple.developer.team-identifier": "TEAM123456",
            "get-task-allow": true
        ]
        let profileDict: [String: Any] = [
            "Name": "Sample Test Profile",
            "UUID": UUID().uuidString,
            "TeamIdentifier": ["TEAM123456"],
            "TeamName": "Test Team",
            "CreationDate": Date().addingTimeInterval(-60),
            "ExpirationDate": Date().addingTimeInterval(7 * 86400),
            "Entitlements": profileEntitlements,
            "DeveloperCertificates": [certificate.rawDER]
        ]
        let profileData = try PropertyListSerialization.data(fromPropertyList: profileDict, format: .xml, options: 0)
        let profile = try ProvisioningProfile(data: profileData)

        let progress = Progress(totalUnitCount: 1)
        let signer = AppBundleSigner(team: team, keyStore: keyStore)
        try await signer.signApp(at: appURL, provisioningProfiles: [profile], progress: progress)

        #expect(progress.completedUnitCount >= 1)
        #expect(FileManager.default.fileExists(atPath: appURL.appendingPathComponent("embedded.mobileprovision").path))
        #expect(FileManager.default.fileExists(atPath: appURL.appendingPathComponent("_CodeSignature/CodeResources").path))

        let reader = try MachOReader(contentsOf: execURL)
        #expect(reader.codeSignatureCommand != nil)

        let parser = try MachOParser(url: execURL)
        #expect(parser.bundleIdentifier() == "com.example.swsign.sample")
        #expect(parser.teamID() == "TEAM123456")
        #expect(!parser.getCDHashes().isEmpty)
        #expect(parser.x509Certificates().first?.serialNumberHex == certificate.serialNumberHex)

        let signedBundle = try #require(AppBundle(fileURL: appURL))
        #expect(signedBundle.entitlements["application-identifier"] as? String == "TEAM123456.com.example.swsign.sample")
        #expect(signedBundle.entitlements["com.apple.developer.team-identifier"] as? String == "TEAM123456")
        #expect(signedBundle.entitlements["get-task-allow"] as? Bool == true)
    }
}

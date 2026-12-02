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

    @Test
    func appBundleSignerSealsFrameworkAndNestedBundles() async throws {
        let (_, keyDER, certificate, _) = try TestFixtures.generateSelfSignedCertificate(
            commonName: "Apple Development: Test User (TEAM123456)",
            teamID: "TEAM123456"
        )
        let keyStore = KeyStore(certificate: certificate, privateKey: keyDER)
        let team = Team(identifier: "TEAM123456", name: "Test Team", type: .free)

        let tmpRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("swsign-fw-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmpRoot, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpRoot) }

        let appURL = tmpRoot.appendingPathComponent("Sample.app", isDirectory: true)
        let fwURL = appURL.appendingPathComponent("Frameworks/SampleFW.framework", isDirectory: true)
        let fwSigDir = fwURL.appendingPathComponent("_CodeSignature", isDirectory: true)
        let extURL = appURL.appendingPathComponent("PlugIns/SampleExt.appex", isDirectory: true)
        try FileManager.default.createDirectory(at: fwSigDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: extURL, withIntermediateDirectories: true)

        let appInfo: [String: Any] = [
            "CFBundleIdentifier": "com.example.swsign.sample",
            "CFBundleName": "Sample",
            "CFBundleExecutable": "Sample",
            "CFBundleShortVersionString": "1.0",
            "CFBundleVersion": "1"
        ]
        try PropertyListSerialization.data(fromPropertyList: appInfo, format: .xml, options: 0)
            .write(to: appURL.appendingPathComponent("Info.plist"))
        try TestFixtures.makeMinimalARM64MachO().write(to: appURL.appendingPathComponent("Sample"))

        let fwInfo: [String: Any] = [
            "CFBundleIdentifier": "com.example.SampleFW",
            "CFBundleName": "SampleFW",
            "CFBundleExecutable": "SampleFW",
            "CFBundlePackageType": "FMWK",
            "CFBundleShortVersionString": "1.0",
            "CFBundleVersion": "1"
        ]
        try PropertyListSerialization.data(fromPropertyList: fwInfo, format: .xml, options: 0)
            .write(to: fwURL.appendingPathComponent("Info.plist"))
        try Data("privacy".utf8).write(to: fwURL.appendingPathComponent("PrivacyInfo.xcprivacy"))
        try Data("stale".utf8).write(to: fwSigDir.appendingPathComponent("CodeResources"))
        try TestFixtures.makeMinimalARM64MachO().write(to: fwURL.appendingPathComponent("SampleFW"))

        let extInfo: [String: Any] = [
            "CFBundleIdentifier": "com.example.swsign.sample.ext",
            "CFBundleName": "SampleExt",
            "CFBundleExecutable": "SampleExt",
            "CFBundleShortVersionString": "1.0",
            "CFBundleVersion": "1"
        ]
        try PropertyListSerialization.data(fromPropertyList: extInfo, format: .xml, options: 0)
            .write(to: extURL.appendingPathComponent("Info.plist"))
        try TestFixtures.makeMinimalARM64MachO().write(to: extURL.appendingPathComponent("SampleExt"))

        let makeProfile: (String) throws -> ProvisioningProfile = { bundleID in
            let dict: [String: Any] = [
                "Name": "Profile \(bundleID)",
                "UUID": UUID().uuidString,
                "TeamIdentifier": ["TEAM123456"],
                "TeamName": "Test Team",
                "CreationDate": Date().addingTimeInterval(-60),
                "ExpirationDate": Date().addingTimeInterval(7 * 86400),
                "Entitlements": [
                    "application-identifier": "TEAM123456.\(bundleID)",
                    "com.apple.developer.team-identifier": "TEAM123456",
                    "get-task-allow": true
                ],
                "DeveloperCertificates": [certificate.rawDER]
            ]
            let data = try PropertyListSerialization.data(fromPropertyList: dict, format: .xml, options: 0)
            return try ProvisioningProfile(data: data)
        }

        let profiles = [
            try makeProfile("com.example.swsign.sample"),
            try makeProfile("com.example.swsign.sample.ext")
        ]

        let signer = AppBundleSigner(team: team, keyStore: keyStore)
        try await signer.signApp(at: appURL, provisioningProfiles: profiles)

        let fwParser = try MachOParser(url: fwURL.appendingPathComponent("SampleFW"))
        #expect(fwParser.bundleIdentifier() == "com.example.SampleFW")
        #expect(fwParser.teamID() == "TEAM123456")

        let fwCRData = try Data(contentsOf: fwSigDir.appendingPathComponent("CodeResources"))
        let fwCR = try #require(try PropertyListSerialization.propertyList(from: fwCRData, options: [], format: nil) as? [String: Any])
        let fwFiles = try #require(fwCR["files"] as? [String: Any])
        let fwFiles2 = try #require(fwCR["files2"] as? [String: Any])
        #expect(fwFiles["Info.plist"] != nil)
        #expect(fwFiles2["PrivacyInfo.xcprivacy"] != nil)

        let appCRData = try Data(contentsOf: appURL.appendingPathComponent("_CodeSignature/CodeResources"))
        let appCR = try #require(try PropertyListSerialization.propertyList(from: appCRData, options: [], format: nil) as? [String: Any])
        let appFiles2 = try #require(appCR["files2"] as? [String: Any])
        let fwEntry = try #require(appFiles2["Frameworks/SampleFW.framework"] as? [String: Any])
        #expect(fwEntry["cdhash"] is Data)
        #expect((fwEntry["requirement"] as? String)?.contains("com.example.SampleFW") == true)
        #expect(appFiles2["Frameworks/SampleFW.framework/PrivacyInfo.xcprivacy"] == nil)

        let extEntry = try #require(appFiles2["PlugIns/SampleExt.appex"] as? [String: Any])
        #expect(extEntry["cdhash"] is Data)
    }
}

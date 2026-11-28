import Foundation
import Testing
@testable import SWSign

@Suite("Mach-O Code Signing & Verification Tests")
struct MachOSigningTests {
    @Test
    func signVerifyAndStripMachO() throws {
        let (_, _, identity) = try TestFixtures.generateSelfSignedIdentity(
            commonName: "Apple Development: Test (TEST001)",
            teamID: "TEAMTEST99"
        )
        let entitlements = """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0">
        <dict>
            <key>application-identifier</key>
            <string>TEAMTEST99.com.example.swsign</string>
            <key>get-task-allow</key>
            <true/>
        </dict>
        </plist>
        """

        let unsigned = TestFixtures.makeMinimalARM64MachO()
        let signed = try MachOSigner(
            binaryData: unsigned,
            bundleIdentifier: "com.example.swsign",
            teamIdentifier: "TEAMTEST99",
            entitlementsXML: entitlements,
            identity: identity
        ).sign()

        let parser = try MachOParser(data: signed)
        #expect(parser.architectures() == ["arm64"])
        #expect(parser.teamID() == "TEAMTEST99")
        #expect(parser.signingIdentifier() == "com.example.swsign")
        #expect(parser.entitlementsXML()?.contains("com.example.swsign") == true)
        #expect(parser.certificates().count == 1)

        let verifyOK = try MachOSigner.verify(data: signed)
        #expect(verifyOK.isValid)
        #expect(!verifyOK.isAdHoc)
        #expect(verifyOK.teamIdentifier == "TEAMTEST99")

        // Corrupt a code byte and verify verification fails
        var tampered = signed
        tampered[0x1004] ^= 0xFF
        let verifyFail = try MachOSigner.verify(data: tampered)
        #expect(!verifyFail.isValid)

        // Strip signature and verify unsigned state
        let stripped = try MachOSigner.removeSignature(data: signed)
        let verifyStripped = try MachOSigner.verify(data: stripped)
        #expect(!verifyStripped.isValid)
        #expect(stripped.count < signed.count)

        // Ad-hoc sign
        let adhoc = try MachOSigner(binaryData: unsigned, bundleIdentifier: "com.example.adhoc", identity: nil).sign()
        let verifyAdHoc = try MachOSigner.verify(data: adhoc)
        #expect(verifyAdHoc.isValid)
        #expect(verifyAdHoc.isAdHoc)

        #if os(macOS)
        // Cross-check generated Mach-O signature with Apple's native /usr/bin/codesign
        let tmpBin = FileManager.default.temporaryDirectory.appendingPathComponent("swsign-check-\(UUID().uuidString)")
        try signed.write(to: tmpBin)
        defer { try? FileManager.default.removeItem(at: tmpBin) }

        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/codesign")
        proc.arguments = ["-dv", "--entitlements", "-", tmpBin.path]
        let errPipe = Pipe()
        let outPipe = Pipe()
        proc.standardError = errPipe
        proc.standardOutput = outPipe
        try proc.run()
        proc.waitUntilExit()
        #expect(proc.terminationStatus == 0)
        let diag = String(decoding: errPipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        #expect(diag.contains("Identifier=com.example.swsign"))
        #expect(diag.contains("TeamIdentifier=TEAMTEST99"))
        #endif
    }

    @Test
    func appBundleSignAndCodeResources() throws {
        let fm = FileManager.default
        let tmp = fm.temporaryDirectory.appendingPathComponent("swsign-app-\(UUID().uuidString)")
        let appURL = tmp.appendingPathComponent("Sample.app")
        try fm.createDirectory(at: appURL, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: tmp) }

        let infoPlist: [String: Any] = [
            "CFBundleIdentifier": "com.example.sample",
            "CFBundleExecutable": "Sample",
            "CFBundleName": "Sample",
            "CFBundleShortVersionString": "1.0",
            "CFBundleVersion": "1"
        ]
        let infoData = try PropertyListSerialization.data(fromPropertyList: infoPlist, format: .xml, options: 0)
        let infoURL = appURL.appendingPathComponent("Info.plist")
        try infoData.write(to: infoURL)
        try Data("hello-asset".utf8).write(to: appURL.appendingPathComponent("asset.txt"))

        let execURL = appURL.appendingPathComponent("Sample")
        try TestFixtures.makeMinimalARM64MachO().write(to: execURL)

        let (_, _, identity) = try TestFixtures.generateSelfSignedIdentity(teamID: "TEAMXYZ123")
        try AppBundleSigner.signBundleHierarchy(
            at: appURL,
            provisioningProfiles: [],
            identity: identity,
            teamIdentifier: "TEAMXYZ123"
        )

        let codeResData = try Data(contentsOf: appURL.appendingPathComponent("_CodeSignature/CodeResources"))
        let signedExecData = try Data(contentsOf: execURL)
        let res = try MachOSigner.verify(data: signedExecData, infoPlistData: infoData, codeResourcesData: codeResData)
        #expect(res.isValid)
        #expect(res.identifier == "com.example.sample")
    }
}

import Foundation
import Testing
@testable import SWSign

@Suite("Pure Swift Archive & Deflate Tests")
struct ArchiveTests {
    @Test
    func crc32KnownVector() {
        let data = Data("123456789".utf8)
        #expect(CRC32.checksum(data) == 0xCBF4_3926)
    }

    @Test
    func deflateInflateRoundtrip() throws {
        let samples: [Data] = [
            Data(),
            Data("a".utf8),
            Data("Hello SWSign pure Swift DEFLATE!".utf8),
            Data(String(repeating: "ABCD1234-repeated-pattern-", count: 300).utf8),
            Data((0..<12000).map { UInt8(($0 * 37) & 0xFF) })
        ]
        for sample in samples {
            let compressed = Deflate.deflate(sample, level: 6)
            let restored = try Deflate.inflate(compressed, expectedSize: sample.count)
            #expect(restored == sample)
        }
    }

    @Test
    func zipAndIpaRoundtrip() throws {
        let fm = FileManager.default
        let tempDir = fm.temporaryDirectory.appendingPathComponent("swsign-zip-test-\(UUID().uuidString)")
        try fm.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: tempDir) }

        // Direct Writer/Reader test with Deflate & POSIX permissions
        let zipURL = tempDir.appendingPathComponent("test.zip")
        let writer = try Archive.Writer.create(at: zipURL)
        writer.setCompressLevel(6)
        let payload = Data(String(repeating: "Swift ZIP Compression Test\n", count: 50).utf8)
        try writer.writeFile(path: "docs/readme.txt", data: payload, permissions: 0o644)
        try writer.writeFile(path: "bin/run", data: payload, permissions: 0o755)
        try writer.close()

        let reader = try Archive.Reader.open(at: zipURL)
        let entries = reader.entries()
        #expect(entries.count == 2)
        let binEntry = try #require(entries.first(where: { $0.filename == "bin/run" }))
        #expect(binEntry.posixPermissions == 0o755)
        #expect(binEntry.compressionMethod == 8)

        let outDir = tempDir.appendingPathComponent("extracted")
        try fm.unzipArchive(at: zipURL, to: outDir)
        let extractedData = try Data(contentsOf: outDir.appendingPathComponent("docs/readme.txt"))
        #expect(extractedData == payload)

        // IPA bundle zip/unzip test
        let appURL = tempDir.appendingPathComponent("Demo.app")
        try fm.createDirectory(at: appURL, withIntermediateDirectories: true)
        try Data("test-info".utf8).write(to: appURL.appendingPathComponent("Info.plist"))

        let ipaURL = try fm.zipAppBundle(at: appURL, compressionLevel: .standard)
        let unpackDir = tempDir.appendingPathComponent("unpack-ipa")
        let unpackedApp = try fm.unzipAppBundle(at: ipaURL, to: unpackDir)
        #expect(unpackedApp.lastPathComponent == "Demo.app")
        #expect(try Data(contentsOf: unpackedApp.appendingPathComponent("Info.plist")) == Data("test-info".utf8))
    }
}

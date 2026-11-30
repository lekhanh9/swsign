import Foundation
import Crypto
import GhostCode

/// Inspects Mach-O binaries and embedded code signatures using `GhostCode.MachOReader`.
public struct MachOParser: Sendable {
    public struct SegmentInfo: Sendable, Equatable, Hashable {
        public let name: String
        public let offset: UInt64
        public let size: UInt64

        public init(name: String, offset: UInt64, size: UInt64) {
            self.name = name
            self.offset = offset
            self.size = size
        }
    }

    private enum MachOConstant {
        static let cpuTypeARM64: UInt32 = 0x0100_000C
        static let cpuTypeX86_64: UInt32 = 0x0100_0007
        static let cpuTypeARM: UInt32 = 0x0000_000C
        static let lcSegment: UInt32 = 0x01
        static let lcLoadDylib: UInt32 = 0x0C
        static let lcLoadWeakDylib: UInt32 = 0x8000_0018
        static let lcReexportDylib: UInt32 = 0x8000_001F
        static let lcLoadUpwardDylib: UInt32 = 0x8000_0023
        static let lcEncryptionInfo: UInt32 = 0x21
        static let lcVersionMinIPhoneOS: UInt32 = 0x24
        static let lcVersionMinMacOSX: UInt32 = 0x25
        static let lcVersionMinTVOS: UInt32 = 0x2F
        static let lcVersionMinWatchOS: UInt32 = 0x30
        static let lcEncryptionInfo64: UInt32 = 0x2C
        static let lcMain: UInt32 = 0x8000_0028
        static let lcBuildVersion: UInt32 = 0x32
    }

    private let url: URL
    private let rawData: Data
    private let reader: MachOReader
    private let sliceData: Data
    private let sliceCPUTypes: [UInt32]

    public init(url: URL) throws {
        self.url = url
        let data = try Data(contentsOf: url)
        self.rawData = data

        let (selectedSlice, cpuTypes) = try Self.extractPreferredSlice(from: data)
        self.sliceData = selectedSlice
        self.sliceCPUTypes = cpuTypes
        self.reader = try MachOReader(data: selectedSlice)
    }

    public static func isMachOBinary(at url: URL) -> Bool {
        guard let handle = try? FileHandle(forReadingFrom: url) else {
            return false
        }
        defer { try? handle.close() }
        let headerData = handle.readData(ofLength: 4)
        guard headerData.count == 4 else { return false }
        let magic = readUInt32LE(headerData, at: 0)
        return magic == GhostCodeConstants.MachO.MH_MAGIC_64
            || magic == GhostCodeConstants.MachO.MH_CIGAM_64
            || magic == GhostCodeConstants.MachO.MH_MAGIC
            || magic == GhostCodeConstants.MachO.MH_CIGAM
            || magic == GhostCodeConstants.MachO.FAT_MAGIC
            || magic == GhostCodeConstants.MachO.FAT_CIGAM
            || magic == GhostCodeConstants.MachO.FAT_MAGIC_64
            || magic == GhostCodeConstants.MachO.FAT_CIGAM_64
    }

    public static func entitlements(at url: URL) throws -> String {
        let targetURL = resolveExecutableURL(for: url)
        let parser = try MachOParser(url: targetURL)
        return try parser.entitlements()
    }

    public func entitlements() throws -> String {
        guard let blob = firstSuperBlobSlot(matchingMagic: GhostCodeConstants.CodeSigning.CSMAGIC_EMBEDDED_ENTITLEMENTS),
              let xml = String(data: blob, encoding: .utf8) else {
            return ""
        }
        return xml
    }

    public func architectures() -> [String] {
        sliceCPUTypes.map(Self.architectureName(for:))
    }

    public func platformType() -> String? {
        for command in reader.commands {
            if command.cmd == MachOConstant.lcBuildVersion, command.payload.count >= 4 {
                let platform = Self.readUInt32LE(command.payload, at: 0)
                switch platform {
                case 1: return "macOS"
                case 2: return "iOS"
                case 3: return "tvOS"
                case 4: return "watchOS"
                case 5: return "bridgeOS"
                case 6: return "Mac Catalyst"
                case 7: return "iOS Simulator"
                case 8: return "tvOS Simulator"
                case 9: return "watchOS Simulator"
                case 11: return "visionOS"
                case 12: return "visionOS Simulator"
                default: return "Platform \(platform)"
                }
            }
            switch command.cmd {
            case MachOConstant.lcVersionMinIPhoneOS: return "iOS"
            case MachOConstant.lcVersionMinMacOSX: return "macOS"
            case MachOConstant.lcVersionMinTVOS: return "tvOS"
            case MachOConstant.lcVersionMinWatchOS: return "watchOS"
            default: break
            }
        }
        return nil
    }

    public func minimumOSVersion() -> String? {
        for command in reader.commands {
            if command.cmd == MachOConstant.lcBuildVersion, command.payload.count >= 8 {
                return Self.formatPackedVersion(Self.readUInt32LE(command.payload, at: 4))
            }
            if [MachOConstant.lcVersionMinIPhoneOS, MachOConstant.lcVersionMinMacOSX, MachOConstant.lcVersionMinTVOS, MachOConstant.lcVersionMinWatchOS].contains(command.cmd),
               command.payload.count >= 4 {
                return Self.formatPackedVersion(Self.readUInt32LE(command.payload, at: 0))
            }
        }
        return nil
    }

    public func isEncrypted() -> Bool {
        for command in reader.commands {
            if command.cmd == MachOConstant.lcEncryptionInfo64, command.payload.count >= 12 {
                if Self.readUInt32LE(command.payload, at: 8) != 0 {
                    return true
                }
            } else if command.cmd == MachOConstant.lcEncryptionInfo, command.payload.count >= 12 {
                if Self.readUInt32LE(command.payload, at: 8) != 0 {
                    return true
                }
            }
        }
        return false
    }

    public func bundleIdentifier() -> String? {
        guard let cd = primaryCodeDirectoryBlob(), cd.count >= 24 else { return nil }
        let identOffset = Int(Self.readUInt32BE(cd, at: 20))
        return Self.readNullTerminatedUTF8(in: cd, at: identOffset)
    }

    public func teamID() -> String? {
        guard let cd = primaryCodeDirectoryBlob(), cd.count >= 52 else { return nil }
        let version = Self.readUInt32BE(cd, at: 8)
        guard version >= GhostCodeConstants.CodeSigning.CS_SUPPORTSTEAMID else { return nil }
        let teamOffset = Int(Self.readUInt32BE(cd, at: 48))
        guard teamOffset > 0 else { return nil }
        return Self.readNullTerminatedUTF8(in: cd, at: teamOffset)
    }

    public func entryPoint() -> UInt64? {
        for command in reader.commands where command.cmd == MachOConstant.lcMain && command.payload.count >= 8 {
            return Self.readUInt64LE(command.payload, at: 0)
        }
        return nil
    }

    public func getCDHashes() -> [String] {
        codeDirectoryBlobs().compactMap { blob -> String? in
            guard blob.count >= 40 else { return nil }
            let hashType = blob[37]
            let hashBytes: Data
            if hashType == GhostCodeConstants.CodeSigning.CS_HASHTYPE_SHA1 {
                hashBytes = Data(Insecure.SHA1.hash(data: blob))
            } else {
                hashBytes = Data(SHA256.hash(data: blob).prefix(GhostCodeConstants.CodeSigning.CS_HASHSIZE_SHA1))
            }
            return hashBytes.map { String(format: "%02x", $0) }.joined()
        }
    }

    public func certificates() -> [Data] {
        x509Certificates().map(\.rawDER)
    }

    public func x509Certificates() -> [X509Certificate] {
        guard let cmsPayload = firstSuperBlobSlot(matchingMagic: GhostCodeConstants.CodeSigning.CSMAGIC_BLOBWRAPPER) else {
            return []
        }
        return CMSBuilder.extractCertificates(from: cmsPayload)
    }

    public func linkedLibraries() -> [String] {
        let dylibCommands: Set<UInt32> = [
            MachOConstant.lcLoadDylib,
            MachOConstant.lcLoadWeakDylib,
            MachOConstant.lcReexportDylib,
            MachOConstant.lcLoadUpwardDylib
        ]
        var libs: [String] = []
        for command in reader.commands where dylibCommands.contains(command.cmd) && command.payload.count >= 16 {
            let nameOffsetInLoadCmd = Int(Self.readUInt32LE(command.payload, at: 0))
            let payloadOffset = nameOffsetInLoadCmd - 8
            if payloadOffset >= 0,
               let path = Self.readNullTerminatedUTF8(in: command.payload, at: payloadOffset) {
                libs.append(path)
            }
        }
        return libs
    }

    public func segments() -> [SegmentInfo] {
        var result: [SegmentInfo] = []
        for command in reader.commands {
            if command.cmd == GhostCodeConstants.MachO.LC_SEGMENT_64, command.payload.count >= 48 {
                let nameData = command.payload.subdata(in: 0..<16)
                let name = String(decoding: nameData.prefix(while: { $0 != 0 }), as: UTF8.self)
                let fileoff = Self.readUInt64LE(command.payload, at: 32)
                let filesize = Self.readUInt64LE(command.payload, at: 40)
                result.append(SegmentInfo(name: name, offset: fileoff, size: filesize))
            } else if command.cmd == MachOConstant.lcSegment, command.payload.count >= 36 {
                let nameData = command.payload.subdata(in: 0..<16)
                let name = String(decoding: nameData.prefix(while: { $0 != 0 }), as: UTF8.self)
                let fileoff = UInt64(Self.readUInt32LE(command.payload, at: 24))
                let filesize = UInt64(Self.readUInt32LE(command.payload, at: 28))
                result.append(SegmentInfo(name: name, offset: fileoff, size: filesize))
            }
        }
        return result
    }

    // MARK: - Private SuperBlob & Slice Helpers

    private func superBlobRange() -> Range<Int>? {
        guard let sigCmd = reader.codeSignatureCommand else { return nil }
        let start = Int(sigCmd.dataoff)
        let end = start + Int(sigCmd.datasize)
        guard start >= 0, end <= sliceData.count, end - start >= 12 else { return nil }
        let magic = Self.readUInt32BE(sliceData, at: start)
        guard magic == GhostCodeConstants.CodeSigning.CSMAGIC_EMBEDDED_SIGNATURE else { return nil }
        return start..<end
    }

    private func superBlobSlots() -> [(type: UInt32, magic: UInt32, fullBlob: Data, payload: Data)] {
        guard let range = superBlobRange() else { return [] }
        let sbStart = range.lowerBound
        let sbEnd = range.upperBound
        let count = Int(Self.readUInt32BE(sliceData, at: sbStart + 8))
        guard sbStart + 12 + count * 8 <= sbEnd else { return [] }

        var slots: [(UInt32, UInt32, Data, Data)] = []
        for idx in 0..<count {
            let entryBase = sbStart + 12 + idx * 8
            let slotType = Self.readUInt32BE(sliceData, at: entryBase)
            let relOffset = Int(Self.readUInt32BE(sliceData, at: entryBase + 4))
            let blobStart = sbStart + relOffset
            guard blobStart + 8 <= sbEnd else { continue }
            let blobMagic = Self.readUInt32BE(sliceData, at: blobStart)
            let blobLen = Int(Self.readUInt32BE(sliceData, at: blobStart + 4))
            guard blobLen >= 8, blobStart + blobLen <= sbEnd else { continue }
            let fullBlob = sliceData.subdata(in: blobStart..<(blobStart + blobLen))
            let payload = sliceData.subdata(in: (blobStart + 8)..<(blobStart + blobLen))
            slots.append((slotType, blobMagic, fullBlob, payload))
        }
        return slots
    }

    private func firstSuperBlobSlot(matchingMagic magic: UInt32) -> Data? {
        superBlobSlots().first(where: { $0.magic == magic })?.payload
    }

    private func codeDirectoryBlobs() -> [Data] {
        superBlobSlots()
            .filter { $0.magic == GhostCodeConstants.CodeSigning.CSMAGIC_CODEDIRECTORY }
            .map(\.fullBlob)
    }

    private func primaryCodeDirectoryBlob() -> Data? {
        let slots = superBlobSlots().filter { $0.magic == GhostCodeConstants.CodeSigning.CSMAGIC_CODEDIRECTORY }
        return slots.first(where: { $0.type == GhostCodeConstants.CodeSigning.CSSLOT_CODEDIRECTORY })?.fullBlob
            ?? slots.first?.fullBlob
    }

    private static func resolveExecutableURL(for url: URL) -> URL {
        var isDirectory: ObjCBool = false
        if FileManager.default.fileExists(atPath: url.path, isDirectory: &isDirectory),
           isDirectory.boolValue,
           let bundle = AppBundle(fileURL: url),
           let execURL = bundle.executableURL {
            return execURL
        }
        return url
    }

    private static func extractPreferredSlice(from data: Data) throws -> (Data, [UInt32]) {
        guard data.count >= 8 else {
            throw MachOReader.Error.fileTooSmall
        }
        let magicLE = readUInt32LE(data, at: 0)
        if magicLE == GhostCodeConstants.MachO.MH_MAGIC_64 {
            let cpu = readUInt32LE(data, at: 4)
            return (data, [cpu])
        }

        // Handle FAT/Universal binaries (header fields are big-endian)
        let magicBE = readUInt32BE(data, at: 0)
        if magicBE == GhostCodeConstants.MachO.FAT_MAGIC {
            let nfat = Int(readUInt32BE(data, at: 4))
            guard data.count >= 8 + nfat * 20, nfat > 0 else {
                throw MachOReader.Error.fileTooSmall
            }
            var cpus: [UInt32] = []
            var preferredSlice: Data?
            var fallbackSlice: Data?
            for idx in 0..<nfat {
                let entryOffset = 8 + idx * 20
                let cpuType = readUInt32BE(data, at: entryOffset)
                let sliceOffset = Int(readUInt32BE(data, at: entryOffset + 8))
                let sliceSize = Int(readUInt32BE(data, at: entryOffset + 12))
                cpus.append(cpuType)
                if sliceOffset >= 0, sliceOffset + sliceSize <= data.count {
                    let sub = data.subdata(in: sliceOffset..<(sliceOffset + sliceSize))
                    if fallbackSlice == nil { fallbackSlice = sub }
                    if cpuType == MachOConstant.cpuTypeARM64 { preferredSlice = sub }
                }
            }
            if let slice = preferredSlice ?? fallbackSlice {
                return (slice, cpus)
            }
        }

        throw MachOReader.Error.invalidMagic(magicLE)
    }

    private static func architectureName(for cpuType: UInt32) -> String {
        switch cpuType {
        case MachOConstant.cpuTypeARM64: return "arm64"
        case MachOConstant.cpuTypeX86_64: return "x86_64"
        case MachOConstant.cpuTypeARM: return "armv7"
        default: return String(format: "0x%x", cpuType)
        }
    }

    private static func formatPackedVersion(_ raw: UInt32) -> String {
        let major = (raw >> 16) & 0xFFFF
        let minor = (raw >> 8) & 0xFF
        let patch = raw & 0xFF
        return patch > 0 ? "\(major).\(minor).\(patch)" : "\(major).\(minor)"
    }

    private static func readNullTerminatedUTF8(in data: Data, at offset: Int) -> String? {
        guard offset > 0 || (offset == 0 && !data.isEmpty), offset < data.count else { return nil }
        let suffix = data[offset...]
        let end = suffix.firstIndex(of: 0) ?? suffix.endIndex
        guard end > offset else { return nil }
        return String(data: data[offset..<end], encoding: .utf8)
    }

    private static func readUInt32LE(_ data: Data, at offset: Int) -> UInt32 {
        data.withUnsafeBytes { raw in
            UInt32(littleEndian: raw.loadUnaligned(fromByteOffset: offset, as: UInt32.self))
        }
    }

    private static func readUInt64LE(_ data: Data, at offset: Int) -> UInt64 {
        data.withUnsafeBytes { raw in
            UInt64(littleEndian: raw.loadUnaligned(fromByteOffset: offset, as: UInt64.self))
        }
    }

    private static func readUInt32BE(_ data: Data, at offset: Int) -> UInt32 {
        data.withUnsafeBytes { raw in
            UInt32(bigEndian: raw.loadUnaligned(fromByteOffset: offset, as: UInt32.self))
        }
    }
}

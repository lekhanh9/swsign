import Foundation
import Crypto

public enum CodeSigningConstants {
    public static let mhMagic: UInt32 = 0xFEED_FACE
    public static let mhCigam: UInt32 = 0xCEFA_EDFE
    public static let mhMagic64: UInt32 = 0xFEED_FACF
    public static let mhCigam64: UInt32 = 0xCFFA_EDFE
    public static let fatMagic: UInt32 = 0xCAFE_BABE
    public static let fatCigam: UInt32 = 0xBEBA_FECA
    public static let fatMagic64: UInt32 = 0xCAFE_BABF
    public static let fatCigam64: UInt32 = 0xBFBA_FECA

    public static let mhExecute: UInt32 = 2
    public static let lcSegment: UInt32 = 0x01
    public static let lcLoadDylib: UInt32 = 0x0C
    public static let lcLoadWeakDylib: UInt32 = 0x8000_0018
    public static let lcSegment64: UInt32 = 0x19
    public static let lcReexportDylib: UInt32 = 0x8000_001F
    public static let lcCodeSignature: UInt32 = 0x1D
    public static let lcEncryptionInfo: UInt32 = 0x21
    public static let lcLazyLoadDylib: UInt32 = 0x20
    public static let lcVersionMinMacOSX: UInt32 = 0x24
    public static let lcVersionMinIPhoneOS: UInt32 = 0x25
    public static let lcVersionMinTVOS: UInt32 = 0x2F
    public static let lcVersionMinWatchOS: UInt32 = 0x30
    public static let lcEncryptionInfo64: UInt32 = 0x2C
    public static let lcBuildVersion: UInt32 = 0x32

    public static let csmagicRequirement: UInt32 = 0xFADE_0C00
    public static let csmagicRequirements: UInt32 = 0xFADE_0C01
    public static let csmagicCodeDirectory: UInt32 = 0xFADE_0C02
    public static let csmagicEmbeddedSignature: UInt32 = 0xFADE_0CC0
    public static let csmagicEntitlements: UInt32 = 0xFADE_7171
    public static let csmagicDEREntitlements: UInt32 = 0xFADE_7172
    public static let csmagicBlobWrapper: UInt32 = 0xFADE_0B01

    public static let csslotCodeDirectory: UInt32 = 0
    public static let csslotInfoSlot: UInt32 = 1
    public static let csslotRequirements: UInt32 = 2
    public static let csslotResourceDir: UInt32 = 3
    public static let csslotEntitlements: UInt32 = 5
    public static let csslotDEREntitlements: UInt32 = 7
    public static let csslotAlternateCodeDirectories: UInt32 = 0x1000
    public static let csslotSignatureSlot: UInt32 = 0x10000

    public static let csHashTypeSHA1: UInt8 = 1
    public static let csHashTypeSHA256: UInt8 = 2
    public static let csSupportedCDVersion: UInt32 = 0x0002_0400

    public static let csAdhoc: UInt32 = 0x0000_0002
    public static let csExecSegMainBinary: UInt64 = 0x0001
    public static let csExecSegAllowUnsigned: UInt64 = 0x0010
}

public enum RequirementsBuilder {
    private static let opIdent: UInt32 = 2

    public static func buildDesignatedRequirement(bundleIdentifier: String) -> Data {
        var identBytes = Data(bundleIdentifier.utf8)
        let identLen = UInt32(identBytes.count)
        let pad = (4 - (identBytes.count % 4)) % 4
        if pad > 0 {
            identBytes.append(Data(repeating: 0, count: pad))
        }

        var exprData = Data()
        exprData.appendUInt32BE(opIdent)
        exprData.appendUInt32BE(identLen)
        exprData.append(identBytes)

        let exprBlobSize = 12 + exprData.count
        var exprBlob = Data(count: exprBlobSize)
        exprBlob.writeUInt32BE(CodeSigningConstants.csmagicRequirement, at: 0)
        exprBlob.writeUInt32BE(UInt32(exprBlobSize), at: 4)
        exprBlob.writeUInt32BE(1, at: 8)
        exprBlob.replaceSubrange(12..<exprBlobSize, with: exprData)

        let totalSize = 12 + 8 + exprBlob.count
        var reqSuperBlob = Data(count: totalSize)
        reqSuperBlob.writeUInt32BE(CodeSigningConstants.csmagicRequirements, at: 0)
        reqSuperBlob.writeUInt32BE(UInt32(totalSize), at: 4)
        reqSuperBlob.writeUInt32BE(1, at: 8)
        reqSuperBlob.writeUInt32BE(3, at: 12) // kSecDesignatedRequirementType
        reqSuperBlob.writeUInt32BE(20, at: 16)
        reqSuperBlob.replaceSubrange(20..<totalSize, with: exprBlob)
        return reqSuperBlob
    }

    public static func buildEmpty() -> Data {
        var reqBlob = Data(count: 12)
        reqBlob.writeUInt32BE(CodeSigningConstants.csmagicRequirements, at: 0)
        reqBlob.writeUInt32BE(12, at: 4)
        reqBlob.writeUInt32BE(0, at: 8)
        return reqBlob
    }
}

public final class CodeDirectoryBuilder {
    private let binaryData: Data
    private let codeLimit: Int
    private let bundleIdentifier: String
    private let teamIdentifier: String?
    private let flags: UInt32
    private let hashType: UInt8
    private let hashSize: Int
    private let pageSizeShift: UInt8
    private let execSegBase: UInt64
    private let execSegLimit: UInt64
    private let execSegFlags: UInt64
    private var specialSlots: [UInt32: Data] = [:]

    public init(
        binaryData: Data,
        codeLimit: Int,
        bundleIdentifier: String,
        teamIdentifier: String?,
        flags: UInt32 = 0,
        hashType: UInt8 = CodeSigningConstants.csHashTypeSHA256,
        pageSizeShift: UInt8 = 14,
        execSegBase: UInt64 = 0,
        execSegLimit: UInt64 = 0,
        execSegFlags: UInt64 = 0
    ) {
        self.binaryData = binaryData
        self.codeLimit = codeLimit
        self.bundleIdentifier = bundleIdentifier
        self.teamIdentifier = teamIdentifier
        self.flags = flags
        self.hashType = hashType
        self.hashSize = (hashType == CodeSigningConstants.csHashTypeSHA1) ? 20 : 32
        self.pageSizeShift = pageSizeShift
        self.execSegBase = execSegBase
        self.execSegLimit = execSegLimit
        self.execSegFlags = execSegFlags
    }

    public func setSpecialSlot(_ slot: UInt32, data: Data) {
        if hashType == CodeSigningConstants.csHashTypeSHA256 {
            specialSlots[slot] = Data(SHA256.hash(data: data))
        } else {
            specialSlots[slot] = Data(Insecure.SHA1.hash(data: data))
        }
    }

    public func build() -> Data {
        let pageSize = 1 << Int(pageSizeShift)
        let numPages = max(0, (codeLimit + pageSize - 1) / pageSize)
        let numSpecialSlots = Int(specialSlots.keys.max() ?? 0)

        let identBytes = Data(bundleIdentifier.utf8) + Data([0])
        let teamBytes: Data
        if let team = teamIdentifier, !team.isEmpty {
            teamBytes = Data(team.utf8) + Data([0])
        } else {
            teamBytes = Data()
        }

        let headerSize = 88
        let identOffset = headerSize
        let teamOffset = teamBytes.isEmpty ? 0 : (identOffset + identBytes.count)
        let stringsSize = identBytes.count + teamBytes.count

        let hashOffset = headerSize + stringsSize
        let actualHashOffset = hashOffset + (numSpecialSlots * hashSize)
        let totalSize = actualHashOffset + (numPages * hashSize)

        var cd = Data(count: totalSize)
        cd.writeUInt32BE(CodeSigningConstants.csmagicCodeDirectory, at: 0)
        cd.writeUInt32BE(UInt32(totalSize), at: 4)
        cd.writeUInt32BE(CodeSigningConstants.csSupportedCDVersion, at: 8)
        cd.writeUInt32BE(flags, at: 12)
        cd.writeUInt32BE(UInt32(actualHashOffset), at: 16)
        cd.writeUInt32BE(UInt32(identOffset), at: 20)
        cd.writeUInt32BE(UInt32(numSpecialSlots), at: 24)
        cd.writeUInt32BE(UInt32(numPages), at: 28)
        cd.writeUInt32BE(UInt32(codeLimit), at: 32)
        cd[36] = UInt8(hashSize)
        cd[37] = hashType
        cd[38] = 0
        cd[39] = pageSizeShift
        cd.writeUInt32BE(0, at: 40)
        cd.writeUInt32BE(0, at: 44)
        cd.writeUInt32BE(UInt32(teamOffset), at: 48)
        cd.writeUInt32BE(0, at: 52)
        cd.writeUInt64BE(0, at: 56)
        cd.writeUInt64BE(execSegBase, at: 64)
        cd.writeUInt64BE(execSegLimit, at: 72)
        cd.writeUInt64BE(execSegFlags, at: 80)

        cd.replaceSubrange(identOffset..<(identOffset + identBytes.count), with: identBytes)
        if teamOffset > 0 {
            cd.replaceSubrange(teamOffset..<(teamOffset + teamBytes.count), with: teamBytes)
        }

        let emptyHash = Data(repeating: 0, count: hashSize)
        if numSpecialSlots > 0 {
            for slot in 1...numSpecialSlots {
                let slotData = specialSlots[UInt32(slot)] ?? emptyHash
                let slotOffset = actualHashOffset - (slot * hashSize)
                cd.replaceSubrange(slotOffset..<(slotOffset + hashSize), with: slotData)
            }
        }

        for i in 0..<numPages {
            let pageStart = i * pageSize
            let pageEnd = min(pageStart + pageSize, codeLimit)
            let pageSlice = binaryData.subdata(in: pageStart..<pageEnd)
            let digest: Data = (hashType == CodeSigningConstants.csHashTypeSHA256)
                ? Data(SHA256.hash(data: pageSlice))
                : Data(Insecure.SHA1.hash(data: pageSlice))
            let codeOffset = actualHashOffset + (i * hashSize)
            cd.replaceSubrange(codeOffset..<(codeOffset + hashSize), with: digest)
        }

        return cd
    }
}

public final class SuperBlobBuilder {
    private var blobs: [(type: UInt32, data: Data)] = []

    public init() {}

    public func addBlob(type: UInt32, data: Data) {
        blobs.append((type: type, data: data))
    }

    public func addWrappedBlob(magic: UInt32, slotType: UInt32, payload: Data) {
        guard !payload.isEmpty else { return }
        let totalSize = 8 + payload.count
        var blob = Data(count: totalSize)
        blob.writeUInt32BE(magic, at: 0)
        blob.writeUInt32BE(UInt32(totalSize), at: 4)
        blob.replaceSubrange(8..<totalSize, with: payload)
        addBlob(type: slotType, data: blob)
    }

    public func build() -> Data {
        let count = blobs.count
        let headerSize = 12 + (count * 8)
        var totalSize = headerSize
        var offsets: [Int] = []
        offsets.reserveCapacity(count)

        for blob in blobs {
            offsets.append(totalSize)
            totalSize += blob.data.count
        }

        var superBlob = Data(count: totalSize)
        superBlob.writeUInt32BE(CodeSigningConstants.csmagicEmbeddedSignature, at: 0)
        superBlob.writeUInt32BE(UInt32(totalSize), at: 4)
        superBlob.writeUInt32BE(UInt32(count), at: 8)

        for i in 0..<count {
            let idxOff = 12 + (i * 8)
            superBlob.writeUInt32BE(blobs[i].type, at: idxOff)
            superBlob.writeUInt32BE(UInt32(offsets[i]), at: idxOff + 4)
            superBlob.replaceSubrange(offsets[i]..<(offsets[i] + blobs[i].data.count), with: blobs[i].data)
        }

        return superBlob
    }
}

internal extension Data {
    func readUInt16LE(at offset: Int) -> UInt16 {
        let idx = startIndex + offset
        return UInt16(self[idx]) | (UInt16(self[idx + 1]) << 8)
    }

    func readUInt32LE(at offset: Int) -> UInt32 {
        let idx = startIndex + offset
        return UInt32(self[idx])
            | (UInt32(self[idx + 1]) << 8)
            | (UInt32(self[idx + 2]) << 16)
            | (UInt32(self[idx + 3]) << 24)
    }

    func readUInt64LE(at offset: Int) -> UInt64 {
        let lo = UInt64(readUInt32LE(at: offset))
        let hi = UInt64(readUInt32LE(at: offset + 4))
        return lo | (hi << 32)
    }

    func readUInt32BE(at offset: Int) -> UInt32 {
        let idx = startIndex + offset
        return (UInt32(self[idx]) << 24)
            | (UInt32(self[idx + 1]) << 16)
            | (UInt32(self[idx + 2]) << 8)
            | UInt32(self[idx + 3])
    }

    func readUInt64BE(at offset: Int) -> UInt64 {
        let hi = UInt64(readUInt32BE(at: offset))
        let lo = UInt64(readUInt32BE(at: offset + 4))
        return (hi << 32) | lo
    }

    mutating func writeUInt32LE(_ value: UInt32, at offset: Int) {
        var v = value.littleEndian
        Swift.withUnsafeBytes(of: &v) { buf in
            let idx = startIndex + offset
            replaceSubrange(idx..<(idx + 4), with: buf)
        }
    }

    mutating func writeUInt64LE(_ value: UInt64, at offset: Int) {
        var v = value.littleEndian
        Swift.withUnsafeBytes(of: &v) { buf in
            let idx = startIndex + offset
            replaceSubrange(idx..<(idx + 8), with: buf)
        }
    }

    mutating func writeUInt32BE(_ value: UInt32, at offset: Int) {
        var v = value.bigEndian
        Swift.withUnsafeBytes(of: &v) { buf in
            let idx = startIndex + offset
            replaceSubrange(idx..<(idx + 4), with: buf)
        }
    }

    mutating func writeUInt64BE(_ value: UInt64, at offset: Int) {
        var v = value.bigEndian
        Swift.withUnsafeBytes(of: &v) { buf in
            let idx = startIndex + offset
            replaceSubrange(idx..<(idx + 8), with: buf)
        }
    }

    mutating func appendUInt32BE(_ value: UInt32) {
        var v = value.bigEndian
        Swift.withUnsafeBytes(of: &v) { buf in
            append(contentsOf: buf)
        }
    }
}

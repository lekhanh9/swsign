import Foundation

public struct MachOSegmentInfo: Sendable, Equatable {
    public let name: String
    public let offset: UInt64
    public let size: UInt64
    public let vmaddr: UInt64
    public let vmsize: UInt64
}

public struct MachOParser: Sendable {
    public let data: Data

    public init(data: Data) throws {
        guard data.count >= 4 else {
            throw SignerError.invalidApp(cause: "Mach-O binary is empty or too short")
        }
        self.data = data
    }

    public init(url: URL) throws {
        let data = try Data(contentsOf: url)
        try self.init(data: data)
    }

    public static func entitlements(at appOrBinaryURL: URL) throws -> String? {
        let executableURL: URL
        var isDir: ObjCBool = false
        if FileManager.default.fileExists(atPath: appOrBinaryURL.path, isDirectory: &isDir), isDir.boolValue {
            guard let info = try? InfoPlistParser(bundleURL: appOrBinaryURL),
                  let execName = info.executableName else {
                return nil
            }
            executableURL = appOrBinaryURL.appendingPathComponent(execName)
        } else {
            executableURL = appOrBinaryURL
        }
        guard FileManager.default.fileExists(atPath: executableURL.path) else { return nil }
        let parser = try MachOParser(url: executableURL)
        return parser.entitlementsXML()
    }

    // MARK: - Slice Enumeration

    public func sliceDatas() -> [Data] {
        guard data.count >= 8 else { return [] }
        let magic = data.readUInt32LE(at: 0)
        // FAT header is always big-endian: 0xCAFEBABE -> readUInt32LE == 0xBEBAFECA, readUInt32BE == 0xCAFEBABE
        let beMagic = data.readUInt32BE(at: 0)
        if beMagic == CodeSigningConstants.fatMagic || beMagic == CodeSigningConstants.fatMagic64 {
            let is64 = (beMagic == CodeSigningConstants.fatMagic64)
            let nfat = Int(data.readUInt32BE(at: 4))
            let archSize = is64 ? 32 : 20
            var slices: [Data] = []
            for i in 0..<nfat {
                let off = 8 + i * archSize
                guard off + archSize <= data.count else { break }
                let sliceOff: Int
                let sliceLen: Int
                if is64 {
                    sliceOff = Int(data.readUInt64BE(at: off + 8))
                    sliceLen = Int(data.readUInt64BE(at: off + 16))
                } else {
                    sliceOff = Int(data.readUInt32BE(at: off + 8))
                    sliceLen = Int(data.readUInt32BE(at: off + 12))
                }
                guard sliceOff >= 0, sliceLen > 0, sliceOff + sliceLen <= data.count else { continue }
                slices.append(data.subdata(in: sliceOff..<(sliceOff + sliceLen)))
            }
            return slices
        }
        if magic == CodeSigningConstants.mhMagic64 || magic == CodeSigningConstants.mhCigam64 ||
           magic == CodeSigningConstants.mhMagic || magic == CodeSigningConstants.mhCigam {
            return [data]
        }
        return []
    }

    private func firstSlice() -> Data? {
        sliceDatas().first
    }

    private func headerInfo(of slice: Data) -> (is64: Bool, swap: Bool, headerSize: Int, cputype: UInt32, cpusubtype: UInt32, filetype: UInt32, ncmds: Int, sizeofcmds: Int)? {
        guard slice.count >= 28 else { return nil }
        let rawMagic = slice.readUInt32LE(at: 0)
        let is64: Bool
        let swap: Bool
        switch rawMagic {
        case CodeSigningConstants.mhMagic64: is64 = true; swap = false
        case CodeSigningConstants.mhCigam64: is64 = true; swap = true
        case CodeSigningConstants.mhMagic:   is64 = false; swap = false
        case CodeSigningConstants.mhCigam:   is64 = false; swap = true
        default: return nil
        }
        let headerSize = is64 ? 32 : 28
        guard slice.count >= headerSize else { return nil }
        func u32(_ off: Int) -> UInt32 {
            let v = slice.readUInt32LE(at: off)
            return swap ? v.byteSwapped : v
        }
        return (is64, swap, headerSize, u32(4), u32(8), u32(12), Int(u32(16)), Int(u32(20)))
    }

    public func architectures() -> [String] {
        sliceDatas().compactMap { slice in
            guard let info = headerInfo(of: slice) else { return nil }
            switch info.cputype {
            case 0x0100_000C: // CPU_TYPE_ARM64
                return (info.cpusubtype & 0x00FF_FFFF) == 2 ? "arm64e" : "arm64"
            case 12: // CPU_TYPE_ARM
                return "armv7"
            case 0x0100_0007: // CPU_TYPE_X86_64
                return "x86_64"
            case 7: // CPU_TYPE_X86
                return "i386"
            default:
                return String(format: "0x%x", info.cputype)
            }
        }
    }

    public func platformType() -> String? {
        guard let slice = firstSlice(), let info = headerInfo(of: slice) else { return nil }
        func u32(_ off: Int) -> UInt32 {
            let v = slice.readUInt32LE(at: off)
            return info.swap ? v.byteSwapped : v
        }
        var cursor = info.headerSize
        for _ in 0..<info.ncmds {
            guard cursor + 8 <= slice.count else { break }
            let cmd = u32(cursor)
            let cmdsize = Int(u32(cursor + 4))
            guard cmdsize >= 8, cursor + cmdsize <= slice.count else { break }
            if cmd == CodeSigningConstants.lcBuildVersion, cmdsize >= 16 {
                let platform = u32(cursor + 8)
                switch platform {
                case 1: return "macOS"
                case 2: return "iOS"
                case 3: return "tvOS"
                case 4: return "watchOS"
                case 5: return "bridgeOS"
                case 6: return "Mac Catalyst"
                case 7: return "iOS Simulator"
                case 11: return "visionOS"
                case 12: return "visionOS Simulator"
                default: return "Platform \(platform)"
                }
            } else if cmd == CodeSigningConstants.lcVersionMinIPhoneOS {
                return "iOS"
            } else if cmd == CodeSigningConstants.lcVersionMinMacOSX {
                return "macOS"
            } else if cmd == CodeSigningConstants.lcVersionMinTVOS {
                return "tvOS"
            } else if cmd == CodeSigningConstants.lcVersionMinWatchOS {
                return "watchOS"
            }
            cursor += cmdsize
        }
        return nil
    }

    public func minimumOSVersion() -> String? {
        guard let slice = firstSlice(), let info = headerInfo(of: slice) else { return nil }
        func u32(_ off: Int) -> UInt32 {
            let v = slice.readUInt32LE(at: off)
            return info.swap ? v.byteSwapped : v
        }
        func formatVersion(_ packed: UInt32) -> String {
            let major = (packed >> 16) & 0xFFFF
            let minor = (packed >> 8) & 0xFF
            let patch = packed & 0xFF
            return patch == 0 ? "\(major).\(minor)" : "\(major).\(minor).\(patch)"
        }
        var cursor = info.headerSize
        for _ in 0..<info.ncmds {
            guard cursor + 8 <= slice.count else { break }
            let cmd = u32(cursor)
            let cmdsize = Int(u32(cursor + 4))
            guard cmdsize >= 8, cursor + cmdsize <= slice.count else { break }
            if cmd == CodeSigningConstants.lcBuildVersion, cmdsize >= 16 {
                return formatVersion(u32(cursor + 12))
            } else if (cmd == CodeSigningConstants.lcVersionMinIPhoneOS ||
                       cmd == CodeSigningConstants.lcVersionMinMacOSX ||
                       cmd == CodeSigningConstants.lcVersionMinTVOS ||
                       cmd == CodeSigningConstants.lcVersionMinWatchOS), cmdsize >= 16 {
                return formatVersion(u32(cursor + 8))
            }
            cursor += cmdsize
        }
        return nil
    }

    public func isEncrypted() -> Bool {
        for slice in sliceDatas() {
            guard let info = headerInfo(of: slice) else { continue }
            func u32(_ off: Int) -> UInt32 {
                let v = slice.readUInt32LE(at: off)
                return info.swap ? v.byteSwapped : v
            }
            var cursor = info.headerSize
            for _ in 0..<info.ncmds {
                guard cursor + 8 <= slice.count else { break }
                let cmd = u32(cursor)
                let cmdsize = Int(u32(cursor + 4))
                guard cmdsize >= 8, cursor + cmdsize <= slice.count else { break }
                if (cmd == CodeSigningConstants.lcEncryptionInfo || cmd == CodeSigningConstants.lcEncryptionInfo64),
                   cmdsize >= 20, u32(cursor + 16) != 0 {
                    return true
                }
                cursor += cmdsize
            }
        }
        return false
    }

    public func segments() -> [MachOSegmentInfo] {
        guard let slice = firstSlice(), let info = headerInfo(of: slice) else { return [] }
        func u32(_ off: Int) -> UInt32 {
            let v = slice.readUInt32LE(at: off)
            return info.swap ? v.byteSwapped : v
        }
        func u64(_ off: Int) -> UInt64 {
            let v = slice.readUInt64LE(at: off)
            return info.swap ? v.byteSwapped : v
        }
        var results: [MachOSegmentInfo] = []
        var cursor = info.headerSize
        for _ in 0..<info.ncmds {
            guard cursor + 8 <= slice.count else { break }
            let cmd = u32(cursor)
            let cmdsize = Int(u32(cursor + 4))
            guard cmdsize >= 8, cursor + cmdsize <= slice.count else { break }
            if cmd == CodeSigningConstants.lcSegment64, cmdsize >= 56 {
                let nameBytes = slice.subdata(in: (cursor + 8)..<(cursor + 24)).prefix(while: { $0 != 0 })
                let name = String(decoding: nameBytes, as: UTF8.self)
                results.append(MachOSegmentInfo(
                    name: name,
                    offset: u64(cursor + 40),
                    size: u64(cursor + 48),
                    vmaddr: u64(cursor + 24),
                    vmsize: u64(cursor + 32)
                ))
            } else if cmd == CodeSigningConstants.lcSegment, cmdsize >= 40 {
                let nameBytes = slice.subdata(in: (cursor + 8)..<(cursor + 24)).prefix(while: { $0 != 0 })
                let name = String(decoding: nameBytes, as: UTF8.self)
                results.append(MachOSegmentInfo(
                    name: name,
                    offset: UInt64(u32(cursor + 32)),
                    size: UInt64(u32(cursor + 36)),
                    vmaddr: UInt64(u32(cursor + 24)),
                    vmsize: UInt64(u32(cursor + 28))
                ))
            }
            cursor += cmdsize
        }
        return results
    }

    public func linkedLibraries() -> [String] {
        guard let slice = firstSlice(), let info = headerInfo(of: slice) else { return [] }
        func u32(_ off: Int) -> UInt32 {
            let v = slice.readUInt32LE(at: off)
            return info.swap ? v.byteSwapped : v
        }
        var libs: [String] = []
        var cursor = info.headerSize
        for _ in 0..<info.ncmds {
            guard cursor + 8 <= slice.count else { break }
            let cmd = u32(cursor)
            let cmdsize = Int(u32(cursor + 4))
            guard cmdsize >= 8, cursor + cmdsize <= slice.count else { break }
            if (cmd == CodeSigningConstants.lcLoadDylib ||
                cmd == CodeSigningConstants.lcLoadWeakDylib ||
                cmd == CodeSigningConstants.lcReexportDylib ||
                cmd == CodeSigningConstants.lcLazyLoadDylib), cmdsize >= 24 {
                let nameOff = Int(u32(cursor + 8))
                if nameOff < cmdsize {
                    let bytes = slice.subdata(in: (cursor + nameOff)..<(cursor + cmdsize)).prefix(while: { $0 != 0 })
                    libs.append(String(decoding: bytes, as: UTF8.self))
                }
            }
            cursor += cmdsize
        }
        return libs
    }

    public func codeSignatureBlob(in slice: Data? = nil) -> Data? {
        guard let target = slice ?? firstSlice(), let info = headerInfo(of: target) else { return nil }
        func u32(_ off: Int) -> UInt32 {
            let v = target.readUInt32LE(at: off)
            return info.swap ? v.byteSwapped : v
        }
        var cursor = info.headerSize
        for _ in 0..<info.ncmds {
            guard cursor + 8 <= target.count else { break }
            let cmd = u32(cursor)
            let cmdsize = Int(u32(cursor + 4))
            guard cmdsize >= 8, cursor + cmdsize <= target.count else { break }
            if cmd == CodeSigningConstants.lcCodeSignature, cmdsize >= 16 {
                let dataOff = Int(u32(cursor + 8))
                let dataSize = Int(u32(cursor + 12))
                guard dataOff >= 0, dataSize > 0, dataOff + dataSize <= target.count else { return nil }
                return target.subdata(in: dataOff..<(dataOff + dataSize))
            }
            cursor += cmdsize
        }
        return nil
    }

    public func superBlobSlots(in slice: Data? = nil) -> [UInt32: Data] {
        guard let sigBlob = codeSignatureBlob(in: slice),
              sigBlob.count >= 12,
              sigBlob.readUInt32BE(at: 0) == CodeSigningConstants.csmagicEmbeddedSignature else {
            return [:]
        }
        let count = Int(sigBlob.readUInt32BE(at: 8))
        var result: [UInt32: Data] = [:]
        for i in 0..<count {
            let idxOff = 12 + i * 8
            guard idxOff + 8 <= sigBlob.count else { break }
            let slotType = sigBlob.readUInt32BE(at: idxOff)
            let offset = Int(sigBlob.readUInt32BE(at: idxOff + 4))
            guard offset + 8 <= sigBlob.count else { continue }
            let blobLen = Int(sigBlob.readUInt32BE(at: offset + 4))
            guard blobLen >= 8, offset + blobLen <= sigBlob.count else { continue }
            result[slotType] = sigBlob.subdata(in: offset..<(offset + blobLen))
        }
        return result
    }

    public func entitlementsXML() -> String? {
        let slots = superBlobSlots()
        guard let blob = slots[CodeSigningConstants.csslotEntitlements], blob.count > 8,
              blob.readUInt32BE(at: 0) == CodeSigningConstants.csmagicEntitlements else {
            return nil
        }
        return String(data: blob.subdata(in: 8..<blob.count), encoding: .utf8)
    }

    public func teamID() -> String? {
        let slots = superBlobSlots()
        guard let cd = slots[CodeSigningConstants.csslotCodeDirectory], cd.count >= 52,
              cd.readUInt32BE(at: 0) == CodeSigningConstants.csmagicCodeDirectory else {
            return nil
        }
        let teamOff = Int(cd.readUInt32BE(at: 48))
        guard teamOff > 0, teamOff < cd.count else { return nil }
        let bytes = cd.subdata(in: teamOff..<cd.count).prefix(while: { $0 != 0 })
        let str = String(decoding: bytes, as: UTF8.self)
        return str.isEmpty ? nil : str
    }

    public func signingIdentifier() -> String? {
        let slots = superBlobSlots()
        guard let cd = slots[CodeSigningConstants.csslotCodeDirectory], cd.count >= 24,
              cd.readUInt32BE(at: 0) == CodeSigningConstants.csmagicCodeDirectory else {
            return nil
        }
        let identOff = Int(cd.readUInt32BE(at: 20))
        guard identOff > 0, identOff < cd.count else { return nil }
        let bytes = cd.subdata(in: identOff..<cd.count).prefix(while: { $0 != 0 })
        return String(decoding: bytes, as: UTF8.self)
    }

    public func certificates() -> [Data] {
        let slots = superBlobSlots()
        guard let cmsWrapper = slots[CodeSigningConstants.csslotSignatureSlot], cmsWrapper.count > 8 else {
            return []
        }
        let cmsDER = cmsWrapper.subdata(in: 8..<cmsWrapper.count)
        return CMSBuilder.extractCertificates(from: cmsDER).map(\.rawDER)
    }
}

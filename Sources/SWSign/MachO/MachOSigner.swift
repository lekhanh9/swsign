import Foundation
import Crypto
import CryptoExtras

public struct SigningIdentity: Sendable {
    public let certificate: X509Certificate
    public let privateKey: _RSA.Signing.PrivateKey
    public let chainCertificates: [X509Certificate]

    public init(
        certificate: X509Certificate,
        privateKey: _RSA.Signing.PrivateKey,
        chainCertificates: [X509Certificate] = []
    ) {
        self.certificate = certificate
        self.privateKey = privateKey
        self.chainCertificates = chainCertificates
    }

    public init(p12Data: Data, password: String? = nil) throws {
        let extracted = try PKCS12Parser.extractWithChain(p12Data, password: password)
        guard let cert = X509Certificate(der: extracted.certificateDER) else {
            throw CertificateError.invalidData(cause: "Invalid leaf X.509 certificate in PKCS#12")
        }
        let key = try PKCS12Parser.loadRSAPrivateKey(from: extracted.privateKeyDER)
        let chain = extracted.chainDERs.compactMap { X509Certificate(der: $0) }
        self.init(certificate: cert, privateKey: key, chainCertificates: chain)
    }

    public init(keyStore: KeyStore) throws {
        let key = try PKCS12Parser.loadRSAPrivateKey(from: keyStore.privateKey)
        self.init(certificate: keyStore.certificate, privateKey: key, chainCertificates: [])
    }
}

public struct SignatureVerificationResult: Sendable {
    public let isValid: Bool
    public let isAdHoc: Bool
    public let identifier: String?
    public let teamIdentifier: String?
    public let failureReason: String?
}

public final class MachOSigner {
    private let binaryData: Data
    private let bundleIdentifier: String
    private let teamIdentifier: String?
    private let entitlementsXML: String?
    private let infoPlistData: Data?
    private let codeResourcesData: Data?
    private let identity: SigningIdentity?
    private let flags: UInt32

    public init(
        binaryData: Data,
        bundleIdentifier: String,
        teamIdentifier: String? = nil,
        entitlementsXML: String? = nil,
        infoPlistData: Data? = nil,
        codeResourcesData: Data? = nil,
        identity: SigningIdentity? = nil,
        flags: UInt32 = 0
    ) {
        self.binaryData = binaryData
        self.bundleIdentifier = bundleIdentifier
        self.teamIdentifier = teamIdentifier ?? identity?.certificate.teamIdentifier
        self.entitlementsXML = entitlementsXML
        self.infoPlistData = infoPlistData
        self.codeResourcesData = codeResourcesData
        self.identity = identity
        self.flags = flags
    }

    public func sign() throws -> Data {
        guard binaryData.count >= 4 else {
            throw SignerError.invalidApp(cause: "Mach-O binary is too short")
        }
        let beMagic = binaryData.readUInt32BE(at: 0)
        if beMagic == CodeSigningConstants.fatMagic || beMagic == CodeSigningConstants.fatMagic64 {
            return try signFatBinary()
        }
        let leMagic = binaryData.readUInt32LE(at: 0)
        if leMagic == CodeSigningConstants.mhMagic64 || leMagic == CodeSigningConstants.mhCigam64 ||
           leMagic == CodeSigningConstants.mhMagic || leMagic == CodeSigningConstants.mhCigam {
            return try signThinBinary(sliceData: binaryData)
        }
        throw SignerError.invalidApp(cause: String(format: "Unrecognized Mach-O magic 0x%08X", leMagic))
    }

    private func signFatBinary() throws -> Data {
        let beMagic = binaryData.readUInt32BE(at: 0)
        let is64 = (beMagic == CodeSigningConstants.fatMagic64)
        let nfat = Int(binaryData.readUInt32BE(at: 4))
        let archHeaderSize = is64 ? 32 : 20

        var signedSlices: [(header: Data, data: Data, align: Int)] = []
        var runningOffset = 8 + (nfat * archHeaderSize)

        for i in 0..<nfat {
            let off = 8 + i * archHeaderSize
            guard off + archHeaderSize <= binaryData.count else {
                throw SignerError.invalidApp(cause: "FAT arch header out of bounds")
            }
            var sliceHeader = binaryData.subdata(in: off..<(off + archHeaderSize))
            let sliceOff: Int
            let sliceLen: Int
            let alignPower: Int
            if is64 {
                sliceOff = Int(binaryData.readUInt64BE(at: off + 8))
                sliceLen = Int(binaryData.readUInt64BE(at: off + 16))
                alignPower = Int(binaryData.readUInt32BE(at: off + 24))
            } else {
                sliceOff = Int(binaryData.readUInt32BE(at: off + 8))
                sliceLen = Int(binaryData.readUInt32BE(at: off + 12))
                alignPower = Int(binaryData.readUInt32BE(at: off + 16))
            }
            guard sliceOff + sliceLen <= binaryData.count else {
                throw SignerError.invalidApp(cause: "FAT slice exceeds file size")
            }

            let alignment = max(1, 1 << min(alignPower, 16))
            let rawSlice = binaryData.subdata(in: sliceOff..<(sliceOff + sliceLen))
            let signedSlice = try signThinBinary(sliceData: rawSlice)

            let rem = runningOffset % alignment
            if rem != 0 { runningOffset += (alignment - rem) }

            if is64 {
                sliceHeader.writeUInt64BE(UInt64(runningOffset), at: 8)
                sliceHeader.writeUInt64BE(UInt64(signedSlice.count), at: 16)
            } else {
                sliceHeader.writeUInt32BE(UInt32(runningOffset), at: 8)
                sliceHeader.writeUInt32BE(UInt32(signedSlice.count), at: 12)
            }

            signedSlices.append((sliceHeader, signedSlice, alignment))
            runningOffset += signedSlice.count
        }

        var output = Data(capacity: runningOffset)
        output.append(binaryData.subdata(in: 0..<8))
        for slice in signedSlices { output.append(slice.header) }
        for slice in signedSlices {
            let rem = output.count % slice.align
            if rem != 0 { output.append(Data(repeating: 0, count: slice.align - rem)) }
            output.append(slice.data)
        }
        return output
    }

    private func signThinBinary(sliceData: Data) throws -> Data {
        guard sliceData.count >= 28 else {
            throw SignerError.invalidApp(cause: "Mach-O slice too small")
        }

        let rawMagic = sliceData.readUInt32LE(at: 0)
        let is64 = (rawMagic == CodeSigningConstants.mhMagic64 || rawMagic == CodeSigningConstants.mhCigam64)
        let swap = (rawMagic == CodeSigningConstants.mhCigam || rawMagic == CodeSigningConstants.mhCigam64)
        let headerSize = is64 ? 32 : 28

        func u32(_ buf: Data, _ off: Int) -> UInt32 {
            let v = buf.readUInt32LE(at: off)
            return swap ? v.byteSwapped : v
        }
        func u64(_ buf: Data, _ off: Int) -> UInt64 {
            let v = buf.readUInt64LE(at: off)
            return swap ? v.byteSwapped : v
        }

        let cputype = u32(sliceData, 4)
        let filetype = u32(sliceData, 12)
        let ncmds = u32(sliceData, 16)
        let sizeofcmds = u32(sliceData, 20)
        let isExecutable = (filetype == CodeSigningConstants.mhExecute)
        let pageSizeShift: UInt8 = (cputype == 0x0100_000C || cputype == 12) ? 14 : 12

        var linkeditCmdOff: Int?
        var linkeditFileOff: UInt64 = 0
        var linkeditFileSize: UInt64 = 0
        var textFileOff: UInt64 = 0
        var textFileSize: UInt64 = 0
        var codeSigCmdOff: Int?
        var existingCodeSigOff: UInt32 = 0
        var firstSectionOffset: UInt32 = UInt32.max

        var cursor = headerSize
        for _ in 0..<Int(ncmds) {
            guard cursor + 8 <= sliceData.count else { break }
            let cmd = u32(sliceData, cursor)
            let cmdsize = Int(u32(sliceData, cursor + 4))
            guard cmdsize >= 8, cursor + cmdsize <= sliceData.count else { break }

            if cmd == CodeSigningConstants.lcSegment64, cmdsize >= 72 {
                let segName = String(decoding: sliceData.subdata(in: (cursor + 8)..<(cursor + 24)).prefix(while: { $0 != 0 }), as: UTF8.self)
                if segName == "__TEXT" {
                    textFileOff = u64(sliceData, cursor + 40)
                    textFileSize = u64(sliceData, cursor + 48)
                    let nsects = Int(u32(sliceData, cursor + 64))
                    var sectCursor = cursor + 72
                    for _ in 0..<nsects {
                        guard sectCursor + 80 <= cursor + cmdsize else { break }
                        let sectOff = u32(sliceData, sectCursor + 48)
                        if sectOff > 0 { firstSectionOffset = min(firstSectionOffset, sectOff) }
                        sectCursor += 80
                    }
                } else if segName == "__LINKEDIT" {
                    linkeditCmdOff = cursor
                    linkeditFileOff = u64(sliceData, cursor + 40)
                    linkeditFileSize = u64(sliceData, cursor + 48)
                }
            } else if cmd == CodeSigningConstants.lcSegment, cmdsize >= 56 {
                let segName = String(decoding: sliceData.subdata(in: (cursor + 8)..<(cursor + 24)).prefix(while: { $0 != 0 }), as: UTF8.self)
                if segName == "__TEXT" {
                    textFileOff = UInt64(u32(sliceData, cursor + 32))
                    textFileSize = UInt64(u32(sliceData, cursor + 36))
                    let nsects = Int(u32(sliceData, cursor + 48))
                    var sectCursor = cursor + 56
                    for _ in 0..<nsects {
                        guard sectCursor + 68 <= cursor + cmdsize else { break }
                        let sectOff = u32(sliceData, sectCursor + 40)
                        if sectOff > 0 { firstSectionOffset = min(firstSectionOffset, sectOff) }
                        sectCursor += 68
                    }
                } else if segName == "__LINKEDIT" {
                    linkeditCmdOff = cursor
                    linkeditFileOff = UInt64(u32(sliceData, cursor + 32))
                    linkeditFileSize = UInt64(u32(sliceData, cursor + 36))
                }
            } else if cmd == CodeSigningConstants.lcCodeSignature, cmdsize >= 16 {
                codeSigCmdOff = cursor
                existingCodeSigOff = u32(sliceData, cursor + 8)
            }

            cursor += cmdsize
        }

        // Strip existing signature at EOF if present
        let rawCodeEnd: Int
        if existingCodeSigOff > 0 && Int(existingCodeSigOff) <= sliceData.count {
            rawCodeEnd = Int(existingCodeSigOff)
        } else if linkeditCmdOff != nil {
            rawCodeEnd = min(sliceData.count, Int(linkeditFileOff + linkeditFileSize))
        } else {
            rawCodeEnd = sliceData.count
        }

        let codePad = (16 - (rawCodeEnd % 16)) % 16
        let codeLimit = rawCodeEnd + codePad

        var finalBinary = sliceData.subdata(in: 0..<min(rawCodeEnd, sliceData.count))
        if finalBinary.count < codeLimit {
            finalBinary.append(Data(repeating: 0, count: codeLimit - finalBinary.count))
        }

        if codeSigCmdOff == nil {
            let insertPos = headerSize + Int(sizeofcmds)
            guard UInt32(insertPos + 16) <= firstSectionOffset, insertPos + 16 <= finalBinary.count else {
                throw SignerError.invalidApp(cause: "Insufficient header padding to insert LC_CODE_SIGNATURE")
            }
        }

        // Prepare static auxiliary blobs
        let reqBlob: Data
        if identity == nil {
            reqBlob = RequirementsBuilder.buildEmpty()
        } else {
            reqBlob = RequirementsBuilder.buildDesignatedRequirement(bundleIdentifier: bundleIdentifier)
        }

        var xmlBlob: Data?
        var derBlob: Data?
        if let xml = entitlementsXML, !xml.isEmpty, let xmlData = xml.data(using: .utf8) {
            var b = Data(count: 8 + xmlData.count)
            b.writeUInt32BE(CodeSigningConstants.csmagicEntitlements, at: 0)
            b.writeUInt32BE(UInt32(8 + xmlData.count), at: 4)
            b.replaceSubrange(8..<(8 + xmlData.count), with: xmlData)
            xmlBlob = b

            if let der = DEREntitlementsEncoder.encodePlistXML(xml) {
                var d = Data(count: 8 + der.count)
                d.writeUInt32BE(CodeSigningConstants.csmagicDEREntitlements, at: 0)
                d.writeUInt32BE(UInt32(8 + der.count), at: 4)
                d.replaceSubrange(8..<(8 + der.count), with: der)
                derBlob = d
            }
        }

        var cdFlags = flags
        if identity == nil {
            cdFlags |= CodeSigningConstants.csAdhoc
        }
        let execSegFlags: UInt64 = isExecutable ? CodeSigningConstants.csExecSegMainBinary : 0
        let fixedSigningTime = Date()

        func assembleSuperBlob(for binary: Data) throws -> Data {
            let cd = CodeDirectoryBuilder(
                binaryData: binary,
                codeLimit: codeLimit,
                bundleIdentifier: bundleIdentifier,
                teamIdentifier: teamIdentifier,
                flags: cdFlags,
                hashType: CodeSigningConstants.csHashTypeSHA256,
                pageSizeShift: pageSizeShift,
                execSegBase: textFileOff,
                execSegLimit: textFileSize,
                execSegFlags: execSegFlags
            )
            if let infoPlistData { cd.setSpecialSlot(CodeSigningConstants.csslotInfoSlot, data: infoPlistData) }
            cd.setSpecialSlot(CodeSigningConstants.csslotRequirements, data: reqBlob)
            if let codeResourcesData { cd.setSpecialSlot(CodeSigningConstants.csslotResourceDir, data: codeResourcesData) }
            if let xmlBlob { cd.setSpecialSlot(CodeSigningConstants.csslotEntitlements, data: xmlBlob) }
            if let derBlob { cd.setSpecialSlot(CodeSigningConstants.csslotDEREntitlements, data: derBlob) }
            let cdData = cd.build()

            let sb = SuperBlobBuilder()
            sb.addBlob(type: CodeSigningConstants.csslotCodeDirectory, data: cdData)
            sb.addBlob(type: CodeSigningConstants.csslotRequirements, data: reqBlob)
            if let xmlBlob { sb.addBlob(type: CodeSigningConstants.csslotEntitlements, data: xmlBlob) }
            if let derBlob { sb.addBlob(type: CodeSigningConstants.csslotDEREntitlements, data: derBlob) }

            if let identity {
                let cdHash = CryptoUtilities.sha256(cdData)
                let cmsDER = try CMSBuilder.buildCodeSignatureCMS(
                    primaryCodeDirectoryDER: cdData,
                    cdHash20List: [Data(cdHash.prefix(20))],
                    cdHash256List: [cdHash],
                    leafCertificate: identity.certificate,
                    chainCertificates: identity.chainCertificates,
                    privateKey: identity.privateKey,
                    signingTime: fixedSigningTime
                )
                sb.addWrappedBlob(
                    magic: CodeSigningConstants.csmagicBlobWrapper,
                    slotType: CodeSigningConstants.csslotSignatureSlot,
                    payload: cmsDER
                )
            } else {
                // Empty CMS wrapper slot for ad-hoc signatures
                var wrapper = Data(count: 8)
                wrapper.writeUInt32BE(CodeSigningConstants.csmagicBlobWrapper, at: 0)
                wrapper.writeUInt32BE(8, at: 4)
                sb.addBlob(type: CodeSigningConstants.csslotSignatureSlot, data: wrapper)
            }
            return sb.build()
        }

        // Pass 1: measure SuperBlob size with zeroed image
        let preSuperBlob = try assembleSuperBlob(for: Data(count: codeLimit))
        let sbPad = (16 - (preSuperBlob.count % 16)) % 16
        let sigSize = UInt32(preSuperBlob.count + sbPad)
        let sigOff = UInt32(codeLimit)

        // Patch __LINKEDIT and LC_CODE_SIGNATURE into page 0 BEFORE hashing pages
        if let linkeditOff = linkeditCmdOff {
            let newLinkeditFileSize = (UInt64(codeLimit) - linkeditFileOff) + UInt64(sigSize)
            let newLinkeditVmSize = ((newLinkeditFileSize + 16383) / 16384) * 16384
            if is64 {
                finalBinary.writeUInt64LE(swap ? newLinkeditVmSize.byteSwapped : newLinkeditVmSize, at: linkeditOff + 32)
                finalBinary.writeUInt64LE(swap ? newLinkeditFileSize.byteSwapped : newLinkeditFileSize, at: linkeditOff + 48)
            } else {
                finalBinary.writeUInt32LE(swap ? UInt32(newLinkeditVmSize).byteSwapped : UInt32(newLinkeditVmSize), at: linkeditOff + 28)
                finalBinary.writeUInt32LE(swap ? UInt32(newLinkeditFileSize).byteSwapped : UInt32(newLinkeditFileSize), at: linkeditOff + 36)
            }
        }

        if let sigCmdOff = codeSigCmdOff {
            finalBinary.writeUInt32LE(swap ? sigOff.byteSwapped : sigOff, at: sigCmdOff + 8)
            finalBinary.writeUInt32LE(swap ? sigSize.byteSwapped : sigSize, at: sigCmdOff + 12)
        } else {
            let insertPos = headerSize + Int(sizeofcmds)
            var cmdData = Data(count: 16)
            cmdData.writeUInt32LE(swap ? CodeSigningConstants.lcCodeSignature.byteSwapped : CodeSigningConstants.lcCodeSignature, at: 0)
            cmdData.writeUInt32LE(swap ? UInt32(16).byteSwapped : UInt32(16), at: 4)
            cmdData.writeUInt32LE(swap ? sigOff.byteSwapped : sigOff, at: 8)
            cmdData.writeUInt32LE(swap ? sigSize.byteSwapped : sigSize, at: 12)
            finalBinary.replaceSubrange(insertPos..<(insertPos + 16), with: cmdData)

            let newNcmds = ncmds + 1
            let newSizeofcmds = sizeofcmds + 16
            finalBinary.writeUInt32LE(swap ? newNcmds.byteSwapped : newNcmds, at: 16)
            finalBinary.writeUInt32LE(swap ? newSizeofcmds.byteSwapped : newSizeofcmds, at: 20)
        }

        // Pass 2: compute real hashes over patched binary and emit final SuperBlob
        var realSuperBlob = try assembleSuperBlob(for: finalBinary)
        if realSuperBlob.count < Int(sigSize) {
            realSuperBlob.append(Data(repeating: 0, count: Int(sigSize) - realSuperBlob.count))
        } else if realSuperBlob.count > Int(sigSize) {
            throw SignerError.unknown(cause: "CodeSignature size grew between pass 1 (\(sigSize)) and pass 2 (\(realSuperBlob.count))")
        }

        finalBinary.append(realSuperBlob)
        return finalBinary
    }

    // MARK: - Remove & Verify

    public static func removeSignature(data: Data) throws -> Data {
        let parser = try MachOParser(data: data)
        let beMagic = data.readUInt32BE(at: 0)
        if beMagic == CodeSigningConstants.fatMagic || beMagic == CodeSigningConstants.fatMagic64 {
            let is64 = (beMagic == CodeSigningConstants.fatMagic64)
            let nfat = Int(data.readUInt32BE(at: 4))
            let archHeaderSize = is64 ? 32 : 20
            var slices: [(header: Data, data: Data, align: Int)] = []
            var runningOffset = 8 + (nfat * archHeaderSize)

            for i in 0..<nfat {
                let off = 8 + i * archHeaderSize
                var sliceHeader = data.subdata(in: off..<(off + archHeaderSize))
                let sliceOff = is64 ? Int(data.readUInt64BE(at: off + 8)) : Int(data.readUInt32BE(at: off + 8))
                let sliceLen = is64 ? Int(data.readUInt64BE(at: off + 16)) : Int(data.readUInt32BE(at: off + 12))
                let alignPower = is64 ? Int(data.readUInt32BE(at: off + 24)) : Int(data.readUInt32BE(at: off + 16))
                let alignment = max(1, 1 << min(alignPower, 16))

                let stripped = stripThinSignature(data.subdata(in: sliceOff..<(sliceOff + sliceLen)))
                let rem = runningOffset % alignment
                if rem != 0 { runningOffset += (alignment - rem) }
                if is64 {
                    sliceHeader.writeUInt64BE(UInt64(runningOffset), at: 8)
                    sliceHeader.writeUInt64BE(UInt64(stripped.count), at: 16)
                } else {
                    sliceHeader.writeUInt32BE(UInt32(runningOffset), at: 8)
                    sliceHeader.writeUInt32BE(UInt32(stripped.count), at: 12)
                }
                slices.append((sliceHeader, stripped, alignment))
                runningOffset += stripped.count
            }

            var out = Data(capacity: runningOffset)
            out.append(data.subdata(in: 0..<8))
            for s in slices { out.append(s.header) }
            for s in slices {
                let rem = out.count % s.align
                if rem != 0 { out.append(Data(repeating: 0, count: s.align - rem)) }
                out.append(s.data)
            }
            return out
        }

        _ = parser
        return stripThinSignature(data)
    }

    private static func stripThinSignature(_ sliceData: Data) -> Data {
        guard sliceData.count >= 28 else { return sliceData }
        let rawMagic = sliceData.readUInt32LE(at: 0)
        let is64 = (rawMagic == CodeSigningConstants.mhMagic64 || rawMagic == CodeSigningConstants.mhCigam64)
        let swap = (rawMagic == CodeSigningConstants.mhCigam || rawMagic == CodeSigningConstants.mhCigam64)
        let headerSize = is64 ? 32 : 28

        func u32(_ buf: Data, _ off: Int) -> UInt32 {
            let v = buf.readUInt32LE(at: off)
            return swap ? v.byteSwapped : v
        }
        func u64(_ buf: Data, _ off: Int) -> UInt64 {
            let v = buf.readUInt64LE(at: off)
            return swap ? v.byteSwapped : v
        }

        let ncmds = Int(u32(sliceData, 16))
        let sizeofcmds = Int(u32(sliceData, 20))

        var sigCmdOff: Int?
        var sigDataOff: Int?
        var linkeditCmdOff: Int?
        var linkeditFileOff: UInt64 = 0

        var cursor = headerSize
        for _ in 0..<ncmds {
            guard cursor + 8 <= sliceData.count else { break }
            let cmd = u32(sliceData, cursor)
            let cmdsize = Int(u32(sliceData, cursor + 4))
            guard cmdsize >= 8, cursor + cmdsize <= sliceData.count else { break }
            if cmd == CodeSigningConstants.lcCodeSignature, cmdsize >= 16 {
                sigCmdOff = cursor
                sigDataOff = Int(u32(sliceData, cursor + 8))
            } else if cmd == CodeSigningConstants.lcSegment64, cmdsize >= 56 {
                let name = String(decoding: sliceData.subdata(in: (cursor + 8)..<(cursor + 24)).prefix(while: { $0 != 0 }), as: UTF8.self)
                if name == "__LINKEDIT" {
                    linkeditCmdOff = cursor
                    linkeditFileOff = u64(sliceData, cursor + 40)
                }
            } else if cmd == CodeSigningConstants.lcSegment, cmdsize >= 40 {
                let name = String(decoding: sliceData.subdata(in: (cursor + 8)..<(cursor + 24)).prefix(while: { $0 != 0 }), as: UTF8.self)
                if name == "__LINKEDIT" {
                    linkeditCmdOff = cursor
                    linkeditFileOff = UInt64(u32(sliceData, cursor + 32))
                }
            }
            cursor += cmdsize
        }

        guard let sigCmdOff, let sigDataOff, sigDataOff <= sliceData.count else { return sliceData }
        var stripped = sliceData.subdata(in: 0..<sigDataOff)

        // Zero out LC_CODE_SIGNATURE if it was the last load command
        let cmdsEnd = headerSize + sizeofcmds
        if sigCmdOff + 16 == cmdsEnd {
            stripped.replaceSubrange(sigCmdOff..<(sigCmdOff + 16), with: Data(repeating: 0, count: 16))
            let newNcmds = UInt32(max(0, ncmds - 1))
            let newSizeofcmds = UInt32(max(0, sizeofcmds - 16))
            stripped.writeUInt32LE(swap ? newNcmds.byteSwapped : newNcmds, at: 16)
            stripped.writeUInt32LE(swap ? newSizeofcmds.byteSwapped : newSizeofcmds, at: 20)
        } else {
            stripped.writeUInt32LE(0, at: sigCmdOff + 8)
            stripped.writeUInt32LE(0, at: sigCmdOff + 12)
        }

        if let linkeditCmdOff {
            let newFileSize = UInt64(sigDataOff) > linkeditFileOff ? (UInt64(sigDataOff) - linkeditFileOff) : 0
            if is64 {
                stripped.writeUInt64LE(swap ? newFileSize.byteSwapped : newFileSize, at: linkeditCmdOff + 48)
            } else {
                stripped.writeUInt32LE(swap ? UInt32(newFileSize).byteSwapped : UInt32(newFileSize), at: linkeditCmdOff + 36)
            }
        }
        return stripped
    }

    public static func verify(data: Data, infoPlistData: Data? = nil, codeResourcesData: Data? = nil) throws -> SignatureVerificationResult {
        let parser = try MachOParser(data: data)
        let slices = parser.sliceDatas()
        guard !slices.isEmpty else {
            return SignatureVerificationResult(isValid: false, isAdHoc: false, identifier: nil, teamIdentifier: nil, failureReason: "No valid Mach-O slices")
        }

        var lastIdent: String?
        var lastTeam: String?
        var anyAdHoc = false

        for slice in slices {
            let slots = parser.superBlobSlots(in: slice)
            guard let cd = slots[CodeSigningConstants.csslotCodeDirectory],
                  cd.count >= 44,
                  cd.readUInt32BE(at: 0) == CodeSigningConstants.csmagicCodeDirectory else {
                return SignatureVerificationResult(isValid: false, isAdHoc: false, identifier: nil, teamIdentifier: nil, failureReason: "Missing CodeDirectory")
            }

            let cdFlags = cd.readUInt32BE(at: 12)
            let isAdHoc = (cdFlags & CodeSigningConstants.csAdhoc) != 0
            if isAdHoc { anyAdHoc = true }

            let hashOffset = Int(cd.readUInt32BE(at: 16))
            let identOffset = Int(cd.readUInt32BE(at: 20))
            let nSpecialSlots = Int(cd.readUInt32BE(at: 24))
            let nCodeSlots = Int(cd.readUInt32BE(at: 28))
            let codeLimit = Int(cd.readUInt32BE(at: 32))
            let hashSize = Int(cd[36])
            let hashType = cd[37]
            let pageSize = 1 << Int(cd[39])
            let teamOffset = cd.count >= 52 ? Int(cd.readUInt32BE(at: 48)) : 0

            if identOffset > 0 && identOffset < cd.count {
                lastIdent = String(decoding: cd.subdata(in: identOffset..<cd.count).prefix(while: { $0 != 0 }), as: UTF8.self)
            }
            if teamOffset > 0 && teamOffset < cd.count {
                lastTeam = String(decoding: cd.subdata(in: teamOffset..<cd.count).prefix(while: { $0 != 0 }), as: UTF8.self)
            }

            guard codeLimit <= slice.count, hashOffset + nCodeSlots * hashSize <= cd.count else {
                return SignatureVerificationResult(isValid: false, isAdHoc: isAdHoc, identifier: lastIdent, teamIdentifier: lastTeam, failureReason: "CodeDirectory out of bounds")
            }

            func computeHash(_ input: Data) -> Data {
                hashType == CodeSigningConstants.csHashTypeSHA1 ? CryptoUtilities.sha1(input) : CryptoUtilities.sha256(input)
            }

            // Verify code page hashes
            for i in 0..<nCodeSlots {
                let start = i * pageSize
                let end = min(start + pageSize, codeLimit)
                let expected = cd.subdata(in: (hashOffset + i * hashSize)..<(hashOffset + (i + 1) * hashSize))
                let actual = computeHash(slice.subdata(in: start..<end))
                if actual != expected {
                    return SignatureVerificationResult(isValid: false, isAdHoc: isAdHoc, identifier: lastIdent, teamIdentifier: lastTeam, failureReason: "Code page hash mismatch at page \(i)")
                }
            }

            // Verify special slots when payloads are available
            func checkSlot(_ slot: UInt32, _ payload: Data?) -> Bool {
                guard let payload, Int(slot) <= nSpecialSlots else { return true }
                let off = hashOffset - Int(slot) * hashSize
                guard off >= 0 else { return true }
                let stored = cd.subdata(in: off..<(off + hashSize))
                if stored == Data(repeating: 0, count: hashSize) { return true }
                return stored == computeHash(payload)
            }

            if !checkSlot(CodeSigningConstants.csslotInfoSlot, infoPlistData) {
                return SignatureVerificationResult(isValid: false, isAdHoc: isAdHoc, identifier: lastIdent, teamIdentifier: lastTeam, failureReason: "Info.plist hash mismatch")
            }
            if !checkSlot(CodeSigningConstants.csslotResourceDir, codeResourcesData) {
                return SignatureVerificationResult(isValid: false, isAdHoc: isAdHoc, identifier: lastIdent, teamIdentifier: lastTeam, failureReason: "CodeResources hash mismatch")
            }
            if !checkSlot(CodeSigningConstants.csslotRequirements, slots[CodeSigningConstants.csslotRequirements]) {
                return SignatureVerificationResult(isValid: false, isAdHoc: isAdHoc, identifier: lastIdent, teamIdentifier: lastTeam, failureReason: "Requirements hash mismatch")
            }
            if !checkSlot(CodeSigningConstants.csslotEntitlements, slots[CodeSigningConstants.csslotEntitlements]) {
                return SignatureVerificationResult(isValid: false, isAdHoc: isAdHoc, identifier: lastIdent, teamIdentifier: lastTeam, failureReason: "Entitlements hash mismatch")
            }
            if !checkSlot(CodeSigningConstants.csslotDEREntitlements, slots[CodeSigningConstants.csslotDEREntitlements]) {
                return SignatureVerificationResult(isValid: false, isAdHoc: isAdHoc, identifier: lastIdent, teamIdentifier: lastTeam, failureReason: "DER entitlements hash mismatch")
            }

            if !isAdHoc {
                guard let sigWrapper = slots[CodeSigningConstants.csslotSignatureSlot], sigWrapper.count > 8 else {
                    return SignatureVerificationResult(isValid: false, isAdHoc: false, identifier: lastIdent, teamIdentifier: lastTeam, failureReason: "Missing CMS signature blob")
                }
                let cmsDER = sigWrapper.subdata(in: 8..<sigWrapper.count)
                if !CMSBuilder.verifyCodeSignatureCMS(cmsDER, primaryCodeDirectoryDER: cd) {
                    return SignatureVerificationResult(isValid: false, isAdHoc: false, identifier: lastIdent, teamIdentifier: lastTeam, failureReason: "CMS RSA signature verification failed")
                }
            }
        }

        return SignatureVerificationResult(
            isValid: true,
            isAdHoc: anyAdHoc,
            identifier: lastIdent,
            teamIdentifier: lastTeam,
            failureReason: nil
        )
    }
}

import Foundation

#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#elseif canImport(Musl)
import Musl
#endif

public enum Archive {
    public struct Entry: Sendable, Hashable {
        public let filename: String
        public let uncompressedSize: Int64
        public let compressedSize: Int64
        public let crc: UInt32
        public let externalAttributes: UInt32
        public let compressionMethod: UInt16
        public let localHeaderOffset: UInt64

        public var isDirectory: Bool {
            filename.hasSuffix("/") || ((externalAttributes >> 16) & 0o170000 == 0o040000)
        }

        public var isSymlink: Bool {
            ((externalAttributes >> 16) & 0o170000) == 0o120000
        }

        public var posixPermissions: UInt32 {
            let perms = (externalAttributes >> 16) & 0o777
            if perms != 0 { return perms }
            return isDirectory ? 0o755 : 0o644
        }

        public init(
            filename: String,
            uncompressedSize: Int64,
            compressedSize: Int64,
            crc: UInt32,
            externalAttributes: UInt32,
            compressionMethod: UInt16 = 0,
            localHeaderOffset: UInt64 = 0
        ) {
            self.filename = filename
            self.uncompressedSize = uncompressedSize
            self.compressedSize = compressedSize
            self.crc = crc
            self.externalAttributes = externalAttributes
            self.compressionMethod = compressionMethod
            self.localHeaderOffset = localHeaderOffset
        }
    }

    public final class Reader {
        private let fileURL: URL
        private let fileHandle: FileHandle
        private let parsedEntries: [Entry]
        private var currentIndex: Int = 0

        private init(fileURL: URL, fileHandle: FileHandle, entries: [Entry]) {
            self.fileURL = fileURL
            self.fileHandle = fileHandle
            self.parsedEntries = entries
        }

        deinit {
            try? fileHandle.close()
        }

        public static func open(at url: URL) throws -> Reader {
            guard FileManager.default.fileExists(atPath: url.path) else {
                throw Archive.Error.fileNotFound(url)
            }
            guard let handle = try? FileHandle(forReadingFrom: url) else {
                throw Archive.Error.readFailed(url)
            }
            let entries = try parseCentralDirectory(handle: handle, fileURL: url)
            return Reader(fileURL: url, fileHandle: handle, entries: entries)
        }

        public func goToFirstFile() throws {
            guard !parsedEntries.isEmpty else {
                throw Archive.Error.readFailed(fileURL)
            }
            currentIndex = 0
        }

        public func goToNextFile() -> Bool {
            let nextIndex = currentIndex + 1
            guard nextIndex < parsedEntries.count else { return false }
            currentIndex = nextIndex
            return true
        }

        public func currentFilename() throws -> String {
            guard currentIndex < parsedEntries.count else { throw Archive.Error.readFailed(fileURL) }
            return parsedEntries[currentIndex].filename
        }

        public func currentFileExternalAttributes() -> UInt32 {
            guard currentIndex < parsedEntries.count else { return 0 }
            return parsedEntries[currentIndex].externalAttributes
        }

        public func currentEntry() throws -> Entry {
            guard currentIndex < parsedEntries.count else { throw Archive.Error.readFailed(fileURL) }
            return parsedEntries[currentIndex]
        }

        public func entries() -> [Entry] {
            parsedEntries
        }

        public func readCurrentFile() throws -> Data {
            guard currentIndex < parsedEntries.count else { throw Archive.Error.readFailed(fileURL) }
            return try extractData(for: parsedEntries[currentIndex])
        }

        public func extractCurrentFile(to destinationURL: URL) throws {
            guard currentIndex < parsedEntries.count else { throw Archive.Error.readFailed(fileURL) }
            let entry = parsedEntries[currentIndex]
            let fm = FileManager.default

            if entry.isDirectory {
                try fm.createDirectory(at: destinationURL, withIntermediateDirectories: true)
                applyPermissions(entry.posixPermissions, to: destinationURL)
                return
            }

            let parentDir = destinationURL.deletingLastPathComponent()
            try fm.createDirectory(at: parentDir, withIntermediateDirectories: true)

            let data = try extractData(for: entry)
            if entry.isSymlink, let target = String(data: data, encoding: .utf8) {
                try? fm.removeItem(at: destinationURL)
                try fm.createSymbolicLink(atPath: destinationURL.path, withDestinationPath: target)
                return
            }

            try data.write(to: destinationURL, options: .atomic)
            applyPermissions(entry.posixPermissions, to: destinationURL)
        }

        private func extractData(for entry: Entry) throws -> Data {
            if entry.isDirectory || entry.uncompressedSize == 0 {
                return Data()
            }

            try fileHandle.seek(toOffset: entry.localHeaderOffset)
            guard let localHeaderData = try fileHandle.read(upToCount: 30), localHeaderData.count == 30 else {
                throw Archive.Error.readFailed(fileURL)
            }

            guard localHeaderData.readUInt32LE(at: 0) == 0x0403_4B50 else {
                throw Archive.Error.corruptArchive(fileURL)
            }

            let nameLen = Int(localHeaderData.readUInt16LE(at: 26))
            let extraLen = Int(localHeaderData.readUInt16LE(at: 28))
            let payloadOffset = entry.localHeaderOffset + 30 + UInt64(nameLen + extraLen)

            try fileHandle.seek(toOffset: payloadOffset)
            guard let rawData = try fileHandle.read(upToCount: Int(entry.compressedSize)),
                  rawData.count == Int(entry.compressedSize) else {
                throw Archive.Error.readFailed(fileURL)
            }

            let output: Data
            if entry.compressionMethod == 0 {
                output = rawData
            } else if entry.compressionMethod == 8 {
                output = try Deflate.inflate(rawData, expectedSize: Int(entry.uncompressedSize))
            } else {
                throw Archive.Error.corruptArchive(fileURL)
            }

            if entry.crc != 0 {
                guard CRC32.checksum(output) == entry.crc else {
                    throw Archive.Error.corruptArchive(fileURL)
                }
            }
            return output
        }

        private static func parseCentralDirectory(handle: FileHandle, fileURL: URL) throws -> [Entry] {
            let fileSize = try handle.seekToEnd()
            guard fileSize >= 22 else {
                throw Archive.Error.corruptArchive(fileURL)
            }

            let searchLen = min(fileSize, 65536 + 22)
            try handle.seek(toOffset: fileSize - searchLen)
            guard let searchData = try handle.read(upToCount: Int(searchLen)), !searchData.isEmpty else {
                throw Archive.Error.readFailed(fileURL)
            }

            var eocdPos: Int?
            for i in stride(from: searchData.count - 22, through: 0, by: -1) {
                if searchData.readUInt32LE(at: i) == 0x0605_4B50 {
                    eocdPos = i
                    break
                }
            }
            guard let eocd = eocdPos else {
                throw Archive.Error.corruptArchive(fileURL)
            }

            let totalEntries = searchData.readUInt16LE(at: eocd + 10)
            let cdSize = UInt64(searchData.readUInt32LE(at: eocd + 12))
            let cdOffset = UInt64(searchData.readUInt32LE(at: eocd + 16))
            guard cdOffset + cdSize <= fileSize else {
                throw Archive.Error.corruptArchive(fileURL)
            }

            try handle.seek(toOffset: cdOffset)
            guard let cdData = try handle.read(upToCount: Int(cdSize)), cdData.count == Int(cdSize) else {
                throw Archive.Error.readFailed(fileURL)
            }

            var entries: [Entry] = []
            entries.reserveCapacity(Int(totalEntries))
            var offset = 0

            for _ in 0..<totalEntries {
                guard offset + 46 <= cdData.count else { break }
                guard cdData.readUInt32LE(at: offset) == 0x0201_4B50 else { break }

                let method = cdData.readUInt16LE(at: offset + 10)
                let crc = cdData.readUInt32LE(at: offset + 16)
                let compSize = Int64(cdData.readUInt32LE(at: offset + 20))
                let uncompSize = Int64(cdData.readUInt32LE(at: offset + 24))
                let nameLen = Int(cdData.readUInt16LE(at: offset + 28))
                let extraLen = Int(cdData.readUInt16LE(at: offset + 30))
                let commentLen = Int(cdData.readUInt16LE(at: offset + 32))
                let externalAttr = cdData.readUInt32LE(at: offset + 38)
                let localOffset = UInt64(cdData.readUInt32LE(at: offset + 42))

                let nameStart = offset + 46
                guard nameStart + nameLen <= cdData.count else { break }
                let nameBytes = cdData.subdata(in: nameStart..<(nameStart + nameLen))
                let filename = String(decoding: nameBytes, as: UTF8.self)

                entries.append(Entry(
                    filename: filename,
                    uncompressedSize: uncompSize,
                    compressedSize: compSize,
                    crc: crc,
                    externalAttributes: externalAttr,
                    compressionMethod: method,
                    localHeaderOffset: localOffset
                ))
                offset = nameStart + nameLen + extraLen + commentLen
            }

            return entries
        }

        private func applyPermissions(_ permissions: UInt32, to url: URL) {
            #if !os(Windows)
            _ = chmod(url.path, mode_t(permissions))
            try? FileManager.default.setAttributes([.posixPermissions: NSNumber(value: permissions)], ofItemAtPath: url.path)
            #endif
        }
    }

    public final class Writer {
        private let destinationURL: URL
        private let fileHandle: FileHandle
        private var compressLevel: Int16 = 0
        private var currentOffset: UInt64 = 0
        private var centralDirectoryEntries: [CentralDirectoryRecord] = []
        private var isClosed: Bool = false

        private struct CentralDirectoryRecord {
            let filename: String
            let compressionMethod: UInt16
            let modTime: UInt16
            let modDate: UInt16
            let crc32: UInt32
            let compressedSize: UInt32
            let uncompressedSize: UInt32
            let externalAttributes: UInt32
            let localHeaderOffset: UInt64
        }

        private init(destinationURL: URL, fileHandle: FileHandle) {
            self.destinationURL = destinationURL
            self.fileHandle = fileHandle
        }

        deinit {
            if !isClosed {
                try? close()
            }
        }

        public static func create(at url: URL) throws -> Writer {
            let fm = FileManager.default
            if fm.fileExists(atPath: url.path) {
                try? fm.removeItem(at: url)
            }
            guard fm.createFile(atPath: url.path, contents: nil),
                  let handle = try? FileHandle(forWritingTo: url) else {
                throw Archive.Error.writeFailed(url)
            }
            return Writer(destinationURL: url, fileHandle: handle)
        }

        public func setCompressLevel(_ level: Int16) {
            self.compressLevel = level
        }

        public func addFile(at fileURL: URL, pathInZip: String) throws {
            let attrs = (try? FileManager.default.attributesOfItem(atPath: fileURL.path)) ?? [:]
            if (attrs[.type] as? FileAttributeType) == .typeSymbolicLink {
                let target = try FileManager.default.destinationOfSymbolicLink(atPath: fileURL.path)
                try writeEntry(
                    path: pathInZip,
                    data: Data(target.utf8),
                    permissions: 0o777,
                    isDir: false,
                    isSymlink: true,
                    date: (attrs[.modificationDate] as? Date) ?? Date()
                )
                return
            }

            let data = try Data(contentsOf: fileURL)
            let perms = (attrs[.posixPermissions] as? NSNumber)?.uint32Value ?? 0o644
            let modDate = (attrs[.modificationDate] as? Date) ?? Date()
            try writeEntry(path: pathInZip, data: data, permissions: perms, isDir: false, isSymlink: false, date: modDate)
        }

        public func writeFile(path: String, data: Data?, permissions: UInt32) throws {
            let isDir = path.hasSuffix("/") || data == nil
            try writeEntry(path: path, data: data ?? Data(), permissions: permissions, isDir: isDir, isSymlink: false, date: Date())
        }

        private func writeEntry(
            path: String,
            data: Data,
            permissions: UInt32,
            isDir: Bool,
            isSymlink: Bool,
            date: Date
        ) throws {
            guard !isClosed else { throw Archive.Error.writeFailed(destinationURL) }

            let (dosDate, dosTime) = Self.dosDateTime(from: date)
            let nameData = Data(path.utf8)
            let uncompressedSize = UInt32(data.count)
            let crc = (isDir || data.isEmpty) ? 0 : CRC32.checksum(data)

            var method: UInt16 = 0
            var payload = data

            if !isDir && !isSymlink && !data.isEmpty && compressLevel > 0 {
                let deflated = Deflate.deflate(data, level: Int(compressLevel))
                if deflated.count < data.count {
                    method = 8
                    payload = deflated
                }
            }

            let compressedSize = UInt32(payload.count)
            let localHeaderOffset = currentOffset

            var localHeader = Data(count: 30)
            localHeader.writeUInt32LE(0x0403_4B50, at: 0)
            localHeader.writeUInt16LE(20, at: 4)
            localHeader.writeUInt16LE(0x0800, at: 6)
            localHeader.writeUInt16LE(method, at: 8)
            localHeader.writeUInt16LE(dosTime, at: 10)
            localHeader.writeUInt16LE(dosDate, at: 12)
            localHeader.writeUInt32LE(crc, at: 14)
            localHeader.writeUInt32LE(compressedSize, at: 18)
            localHeader.writeUInt32LE(uncompressedSize, at: 22)
            localHeader.writeUInt16LE(UInt16(nameData.count), at: 26)
            localHeader.writeUInt16LE(0, at: 28)

            try fileHandle.write(contentsOf: localHeader)
            try fileHandle.write(contentsOf: nameData)
            if !payload.isEmpty {
                try fileHandle.write(contentsOf: payload)
            }

            currentOffset += UInt64(30 + nameData.count + payload.count)

            let fileTypeBits: UInt32
            if isDir {
                fileTypeBits = 0o040000
            } else if isSymlink {
                fileTypeBits = 0o120000
            } else {
                fileTypeBits = 0o100000
            }
            let externalAttr = (fileTypeBits | (permissions & 0o777)) << 16

            centralDirectoryEntries.append(CentralDirectoryRecord(
                filename: path,
                compressionMethod: method,
                modTime: dosTime,
                modDate: dosDate,
                crc32: crc,
                compressedSize: compressedSize,
                uncompressedSize: uncompressedSize,
                externalAttributes: externalAttr,
                localHeaderOffset: localHeaderOffset
            ))
        }

        public func close() throws {
            guard !isClosed else { return }
            isClosed = true

            let cdStartOffset = currentOffset
            for record in centralDirectoryEntries {
                let nameData = Data(record.filename.utf8)

                var cdHeader = Data(count: 46)
                cdHeader.writeUInt32LE(0x0201_4B50, at: 0)
                cdHeader.writeUInt16LE(0x031E, at: 4)
                cdHeader.writeUInt16LE(20, at: 6)
                cdHeader.writeUInt16LE(0x0800, at: 8)
                cdHeader.writeUInt16LE(record.compressionMethod, at: 10)
                cdHeader.writeUInt16LE(record.modTime, at: 12)
                cdHeader.writeUInt16LE(record.modDate, at: 14)
                cdHeader.writeUInt32LE(record.crc32, at: 16)
                cdHeader.writeUInt32LE(record.compressedSize, at: 20)
                cdHeader.writeUInt32LE(record.uncompressedSize, at: 24)
                cdHeader.writeUInt16LE(UInt16(nameData.count), at: 28)
                cdHeader.writeUInt16LE(0, at: 30)
                cdHeader.writeUInt16LE(0, at: 32)
                cdHeader.writeUInt16LE(0, at: 34)
                cdHeader.writeUInt16LE(0, at: 36)
                cdHeader.writeUInt32LE(record.externalAttributes, at: 38)
                cdHeader.writeUInt32LE(UInt32(record.localHeaderOffset), at: 42)

                try fileHandle.write(contentsOf: cdHeader)
                try fileHandle.write(contentsOf: nameData)
                currentOffset += UInt64(46 + nameData.count)
            }

            let cdSize = UInt32(currentOffset - cdStartOffset)
            let totalRecords = UInt16(centralDirectoryEntries.count)

            var eocd = Data(count: 22)
            eocd.writeUInt32LE(0x0605_4B50, at: 0)
            eocd.writeUInt16LE(0, at: 4)
            eocd.writeUInt16LE(0, at: 6)
            eocd.writeUInt16LE(totalRecords, at: 8)
            eocd.writeUInt16LE(totalRecords, at: 10)
            eocd.writeUInt32LE(cdSize, at: 12)
            eocd.writeUInt32LE(UInt32(cdStartOffset), at: 16)
            eocd.writeUInt16LE(0, at: 20)

            try fileHandle.write(contentsOf: eocd)
            try fileHandle.synchronize()
            try fileHandle.close()
        }

        private static func dosDateTime(from date: Date) -> (UInt16, UInt16) {
            let calendar = Calendar(identifier: .gregorian)
            let comps = calendar.dateComponents([.year, .month, .day, .hour, .minute, .second], from: date)
            let year = max(1980, comps.year ?? 1980) - 1980
            let month = comps.month ?? 1
            let day = comps.day ?? 1
            let hour = comps.hour ?? 0
            let minute = comps.minute ?? 0
            let second = comps.second ?? 0

            let dosDate = UInt16(((year & 0x7F) << 9) | ((month & 0x0F) << 5) | (day & 0x1F))
            let dosTime = UInt16(((hour & 0x1F) << 11) | ((minute & 0x3F) << 5) | ((second / 2) & 0x1F))
            return (dosDate, dosTime)
        }
    }

    public enum Error: Swift.Error, LocalizedError {
        case fileNotFound(URL)
        case corruptArchive(URL)
        case readFailed(URL)
        case writeFailed(URL)
        case missingAppBundle(URL)

        public var errorDescription: String? {
            switch self {
            case .fileNotFound(let url): return "File not found: \(url.lastPathComponent)"
            case .corruptArchive(let url): return "Archive appears to be corrupt: \(url.lastPathComponent)"
            case .readFailed(let url): return "Failed to read archive: \(url.lastPathComponent)"
            case .writeFailed(let url): return "Failed to write archive: \(url.lastPathComponent)"
            case .missingAppBundle(let url): return "No .app bundle found inside \(url.lastPathComponent)"
            }
        }
    }
}

private extension Data {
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

    mutating func writeUInt16LE(_ value: UInt16, at offset: Int) {
        var v = value.littleEndian
        Swift.withUnsafeBytes(of: &v) { buf in
            let idx = startIndex + offset
            replaceSubrange(idx..<(idx + 2), with: buf)
        }
    }

    mutating func writeUInt32LE(_ value: UInt32, at offset: Int) {
        var v = value.littleEndian
        Swift.withUnsafeBytes(of: &v) { buf in
            let idx = startIndex + offset
            replaceSubrange(idx..<(idx + 4), with: buf)
        }
    }
}

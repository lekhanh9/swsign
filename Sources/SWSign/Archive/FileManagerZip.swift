import Foundation

public extension FileManager {
    private static let defaultFilePermissions: UInt32 = 0o644
    private static let defaultDirPermissions: UInt32 = 0o755

    struct CompressionLevel: RawRepresentable, ExpressibleByIntegerLiteral, Sendable, Equatable {
        public let rawValue: Int16

        public init(rawValue: Int16) { self.rawValue = rawValue }
        public init(integerLiteral value: Int16) { self.rawValue = value }

        public static let none: CompressionLevel = 0
        public static let fastest: CompressionLevel = 1
        public static let standard: CompressionLevel = 6
        public static let maximum: CompressionLevel = 9
    }

    func unzipArchive(at archiveURL: URL, to directoryURL: URL, progress: Progress? = nil) throws {
        let archive = try Archive.Reader.open(at: archiveURL)
        try archive.goToFirstFile()

        repeat {
            let name = try archive.currentFilename()
            if name.hasPrefix("__MACOSX") || name.contains("..") {
                continue
            }

            let outputURL = directoryURL.appendingPathComponent(name)
            let permissions = (archive.currentFileExternalAttributes() >> 16) & 0o777
            let resolvedPerms = permissions == 0 ? (name.hasSuffix("/") ? Self.defaultDirPermissions : Self.defaultFilePermissions) : permissions

            if name.hasSuffix("/") {
                try createDirectory(
                    at: outputURL,
                    withIntermediateDirectories: true,
                    attributes: [.posixPermissions: NSNumber(value: resolvedPerms)]
                )
                continue
            }

            try createDirectory(at: outputURL.deletingLastPathComponent(), withIntermediateDirectories: true)
            try archive.extractCurrentFile(to: outputURL)

            if let attrs = try? attributesOfItem(atPath: outputURL.path),
               let size = attrs[.size] as? NSNumber {
                progress?.completedUnitCount += size.int64Value
            }
        } while archive.goToNextFile()
    }

    func unzipAppBundle(at ipaURL: URL, to directoryURL: URL) throws -> URL {
        try unzipArchive(at: ipaURL, to: directoryURL)

        let payload = directoryURL.appendingPathComponent("Payload")
        let contents = try contentsOfDirectory(atPath: payload.path)

        for file in contents where file.lowercased().hasSuffix(".app") {
            let appURL = payload.appendingPathComponent(file)
            let outputURL = directoryURL.appendingPathComponent(file)
            try? removeItem(at: outputURL)
            try moveItem(at: appURL, to: outputURL)
            try? removeItem(at: payload)
            return outputURL
        }

        throw Archive.Error.missingAppBundle(ipaURL)
    }

    func zipAppBundle(at appBundleURL: URL, to destinationURL: URL? = nil, compressionLevel: CompressionLevel = .standard) throws -> URL {
        let name = appBundleURL.deletingPathExtension().lastPathComponent
        let ipaURL = destinationURL ?? appBundleURL.deletingLastPathComponent().appendingPathComponent("\(name).ipa")

        if fileExists(atPath: ipaURL.path) {
            try removeItem(at: ipaURL)
        }

        let writer = try Archive.Writer.create(at: ipaURL)
        writer.setCompressLevel(compressionLevel.rawValue)

        let canonicalBundleURL = appBundleURL.resolvingSymlinksInPath()
        let basePath = canonicalBundleURL.path.hasSuffix("/") ? canonicalBundleURL.path : canonicalBundleURL.path + "/"

        if let enumerator = enumerator(at: canonicalBundleURL, includingPropertiesForKeys: [.isDirectoryKey, .isSymbolicLinkKey]) {
            for case let fileURL as URL in enumerator {
                let resValues = try? fileURL.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])
                let isSymlink = resValues?.isSymbolicLink == true
                let isDir = !isSymlink && (resValues?.isDirectory == true)
                let fullPath = fileURL.resolvingSymlinksInPath().path
                // Preserve symlinks inside bundle paths directly
                let rawPath = fileURL.path
                let relative: String
                if rawPath.hasPrefix(basePath) {
                    relative = String(rawPath.dropFirst(basePath.count))
                } else if fullPath.hasPrefix(basePath) {
                    relative = String(fullPath.dropFirst(basePath.count))
                } else {
                    continue
                }
                guard !relative.isEmpty else { continue }

                let zipPath = "Payload/\(appBundleURL.lastPathComponent)/\(relative)" + (isDir ? "/" : "")
                if isDir {
                    let attrs = try attributesOfItem(atPath: fileURL.path)
                    let perms = (attrs[.posixPermissions] as? NSNumber)?.uint32Value ?? Self.defaultDirPermissions
                    try writer.writeFile(path: zipPath, data: nil, permissions: perms)
                } else {
                    try writer.addFile(at: fileURL, pathInZip: zipPath)
                }
            }
        }

        try writer.close()
        return ipaURL
    }

    func zipDirectory(at directoryURL: URL, to destinationZipURL: URL, compressionLevel: CompressionLevel = .standard) throws {
        if fileExists(atPath: destinationZipURL.path) {
            try removeItem(at: destinationZipURL)
        }
        let writer = try Archive.Writer.create(at: destinationZipURL)
        writer.setCompressLevel(compressionLevel.rawValue)

        let canonicalDirURL = directoryURL.resolvingSymlinksInPath()
        let basePath = canonicalDirURL.path.hasSuffix("/") ? canonicalDirURL.path : canonicalDirURL.path + "/"

        guard let enumerator = enumerator(at: canonicalDirURL, includingPropertiesForKeys: [.isDirectoryKey, .isSymbolicLinkKey]) else {
            try writer.close()
            return
        }

        for case let fileURL as URL in enumerator {
            let resValues = try? fileURL.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])
            let isSymlink = resValues?.isSymbolicLink == true
            let isDir = !isSymlink && (resValues?.isDirectory == true)
            let fullPath = fileURL.path
            guard fullPath.hasPrefix(basePath) else { continue }
            let relative = String(fullPath.dropFirst(basePath.count))
            guard !relative.isEmpty else { continue }

            let zipPath = relative + (isDir ? "/" : "")
            if isDir {
                let attrs = try attributesOfItem(atPath: fullPath)
                let perms = (attrs[.posixPermissions] as? NSNumber)?.uint32Value ?? Self.defaultDirPermissions
                try writer.writeFile(path: zipPath, data: nil, permissions: perms)
            } else {
                try writer.addFile(at: fileURL, pathInZip: zipPath)
            }
        }

        try writer.close()
    }

    public func unzipAppBundle(at ipaURL: URL, toDirectory directoryURL: URL) throws -> URL {
        try unzipAppBundle(at: ipaURL, to: directoryURL)
    }
}

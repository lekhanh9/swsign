import Foundation
import Crypto

public enum CodeResourcesBuilder {
    public static let defaultRules: [String: any Sendable] = [
        "^.*": true,
        "^.*\\.lproj/": [
            "optional": true,
            "weight": 1000.0
        ] as [String: any Sendable],
        "^.*\\.lproj/locversion.plist$": [
            "omit": true,
            "weight": 1100.0
        ] as [String: any Sendable],
        "^Base\\.lproj/": [
            "weight": 1010.0
        ] as [String: any Sendable],
        "^version.plist$": true
    ]

    public static let defaultRules2: [String: any Sendable] = [
        ".*\\.dSYM($|/)": [
            "weight": 11.0
        ] as [String: any Sendable],
        "^(.*/)?\\.DS_Store$": [
            "omit": true,
            "weight": 2000.0
        ] as [String: any Sendable],
        "^.*": true,
        "^.*\\.lproj/": [
            "optional": true,
            "weight": 1000.0
        ] as [String: any Sendable],
        "^.*\\.lproj/locversion.plist$": [
            "omit": true,
            "weight": 1100.0
        ] as [String: any Sendable],
        "^Base\\.lproj/": [
            "weight": 1010.0
        ] as [String: any Sendable],
        "^Info\\.plist$": [
            "omit": true,
            "weight": 20.0
        ] as [String: any Sendable],
        "^PkgInfo$": [
            "omit": true,
            "weight": 20.0
        ] as [String: any Sendable],
        "^embedded\\.provisionprofile$": [
            "weight": 20.0
        ] as [String: any Sendable],
        "^version\\.plist$": [
            "weight": 20.0
        ] as [String: any Sendable]
    ]

    private struct CompiledRule {
        let regex: NSRegularExpression
        let weight: Double
        let omit: Bool
        let optional: Bool
        let isNested: Bool

        init?(pattern: String, config: Any) {
            guard let regex = try? NSRegularExpression(pattern: pattern, options: []) else { return nil }
            self.regex = regex
            if let b = config as? Bool {
                self.weight = 1.0
                self.omit = !b
                self.optional = false
                self.isNested = false
            } else if let dict = config as? [String: Any] {
                self.weight = (dict["weight"] as? Double) ?? 1.0
                self.omit = (dict["omit"] as? Bool) ?? false
                self.optional = (dict["optional"] as? Bool) ?? false
                self.isNested = (dict["nested"] as? Bool) ?? false
            } else {
                return nil
            }
        }

        func matches(_ path: String) -> Bool {
            let range = NSRange(location: 0, length: path.utf16.count)
            return regex.firstMatch(in: path, options: [], range: range) != nil
        }
    }

    public static func build(bundleURL: URL, executableName: String?) throws -> Data {
        let fm = FileManager.default
        let canonicalBundle = bundleURL.resolvingSymlinksInPath()
        let prefix = canonicalBundle.path.hasSuffix("/") ? canonicalBundle.path : canonicalBundle.path + "/"

        guard let enumerator = fm.enumerator(
            at: canonicalBundle,
            includingPropertiesForKeys: [.isDirectoryKey, .isSymbolicLinkKey],
            options: []
        ) else {
            throw SignerError.invalidApp(cause: "Failed to enumerate bundle \(bundleURL.path)")
        }

        var files: [String: any Sendable] = [:]
        var files2: [String: [String: any Sendable]] = [:]

        let compiled1 = defaultRules.compactMap { CompiledRule(pattern: $0.key, config: $0.value) }
        let compiled2 = defaultRules2.compactMap { CompiledRule(pattern: $0.key, config: $0.value) }

        func bestRule(_ rules: [CompiledRule], for path: String) -> CompiledRule? {
            rules.filter { $0.matches(path) }.max(by: { $0.weight < $1.weight })
        }

        for case let fileURL as URL in enumerator {
            let rawPath = fileURL.path
            guard rawPath.hasPrefix(prefix) else { continue }
            let relative = String(rawPath.dropFirst(prefix.count))
            if relative.isEmpty { continue }

            if relative == "_CodeSignature" || relative.hasPrefix("_CodeSignature/") {
                continue
            }

            let values = try? fileURL.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])
            let isSymlink = values?.isSymbolicLink == true
            if !isSymlink && values?.isDirectory == true {
                continue
            }
            if let executableName, relative == executableName {
                continue
            }

            if isSymlink, let target = try? fm.destinationOfSymbolicLink(atPath: rawPath) {
                files2[relative] = ["symlink": target]
                continue
            }

            let fileData = (try? Data(contentsOf: fileURL)) ?? Data()
            let sha1 = Data(Insecure.SHA1.hash(data: fileData))
            let sha256 = Data(SHA256.hash(data: fileData))

            if let r1 = bestRule(compiled1, for: relative), !r1.omit {
                if r1.optional {
                    files[relative] = ["hash": sha1, "optional": true] as [String: any Sendable]
                } else {
                    files[relative] = sha1
                }
            } else if relative == "Info.plist" || relative == "PkgInfo" {
                // Keep v1 behavior when matched by ^.*
                files[relative] = sha1
            }

            if let r2 = bestRule(compiled2, for: relative), !r2.omit {
                var entry: [String: any Sendable] = ["hash": sha1, "hash2": sha256]
                if r2.optional {
                    entry["optional"] = true
                }
                files2[relative] = entry
            }
        }

        let plist: [String: any Sendable] = [
            "files": files,
            "files2": files2,
            "rules": defaultRules,
            "rules2": defaultRules2
        ]
        return try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
    }

    public static func write(to bundleURL: URL, executableName: String?) throws -> Data {
        let data = try build(bundleURL: bundleURL, executableName: executableName)
        let codeSigDir = bundleURL.appendingPathComponent("_CodeSignature", isDirectory: true)
        try FileManager.default.createDirectory(at: codeSigDir, withIntermediateDirectories: true)
        let dest = codeSigDir.appendingPathComponent("CodeResources")
        try data.write(to: dest, options: .atomic)
        return data
    }
}

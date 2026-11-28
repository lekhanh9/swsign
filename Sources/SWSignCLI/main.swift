import Foundation
import SWSign
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#elseif canImport(Musl)
import Musl
#endif

func printUsage() {
    print("""
    swsign - Pure Swift Code Signing & Developer Portal CLI

    Usage:
      swsign <command> [options]

    Commands:
      sign               Sign an IPA, .app bundle, or Mach-O binary (--p12 or --adhoc)
      verify             Verify code signatures and page/resource digests
      inspect            Inspect Mach-O headers, entitlements, and bundle metadata
      remove-signature   Strip LC_CODE_SIGNATURE from a Mach-O binary
      profile            Inspect or validate .mobileprovision files
      archive            Unzip or zip IPA/app archives
      csr                Generate a 2048-bit RSA key and PKCS#10 CSR
      p12                Create or extract PKCS#12 archives
      anisette           Fetch Anisette headers from a remote server
      dev                Authenticate and query Apple Developer Portal

    Global Options:
      --verbose, -v      Enable verbose logging
      --help, -h         Show this help message
    """)
}

func runCLI() async throws {
    let rawArgs = Array(CommandLine.arguments.dropFirst())
    if rawArgs.isEmpty || rawArgs.contains("-h") || rawArgs.contains("--help") || rawArgs.contains("help") {
        printUsage()
        return
    }

    if rawArgs.contains("--verbose") || rawArgs.contains("-v") || rawArgs.contains("--debug") || rawArgs.contains("-d") {
        SWSignLogging.setLogging(true)
    }

    let args = rawArgs.filter { !["-v", "--verbose", "-d", "--debug"].contains($0) }
    guard let cmd = args.first else {
        printUsage()
        return
    }
    let subArgs = Array(args.dropFirst())

    switch cmd {
    case "sign", "-s", "--sign":
        try await Commands.handleSign(args: subArgs)
    case "verify", "-v", "--verify":
        try Commands.handleVerify(args: subArgs)
    case "inspect", "display", "-i":
        try Commands.handleInspect(args: subArgs)
    case "remove-signature", "unsign":
        try Commands.handleRemoveSignature(args: subArgs)
    case "profile":
        try Commands.handleProfile(args: subArgs)
    case "archive":
        try Commands.handleArchive(args: subArgs)
    case "csr":
        try Commands.handleCSR(args: Array(subArgs.drop(while: { $0 == "create" })))
    case "p12":
        try Commands.handleP12(args: subArgs)
    case "anisette":
        try await Commands.handleAnisette(args: subArgs)
    case "dev", "portal":
        try await Commands.handleDev(args: subArgs)
    default:
        printUsage()
        throw CLIError.invalidArgument("Unknown command '\(cmd)'")
    }
}

do {
    try await runCLI()
} catch {
    FileHandle.standardError.write(Data("Error: \(error.localizedDescription)\n".utf8))
    exit(1)
}

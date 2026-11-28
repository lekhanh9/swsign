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
    swsign - Pure Swift Apple Auth, Developer Portal & Archive CLI

    Usage:
      swsign <command> [options]

    Commands:
      profile      Inspect or validate .mobileprovision files
      archive      Unzip or zip IPA/app archives
      csr          Generate a 2048-bit RSA key and PKCS#10 CSR
      p12          Create or extract PKCS#12 archives
      anisette     Fetch Anisette headers from a remote server
      dev          Authenticate and query Apple Developer Portal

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

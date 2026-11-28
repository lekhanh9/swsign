# swsign

Pure Swift library and CLI for Apple GrandSlam SRP authentication, Developer Portal APIs, Anisette provisioning, PKCS#12/CSR/CMS handling, and ZIP/IPA archives.

## Layout

- `Sources/SWSign/Crypto`: Arbitrary-precision `BigUInt`, GrandSlam SRP-6a client (RFC 5054 2048-bit), ASN.1 DER helpers, X.509 parser, CSR generator, PKCS#12 parser/builder (PBES2 AES-CBC & 3DES), CMS `SignedData` builder.
- `Sources/SWSign/Archive`: CRC-32, RFC 1951 DEFLATE/inflate, ZIP reader/writer, `.ipa` extract and repack.
- `Sources/SWSign/Anisette`: Remote V3/V1 Anisette client and optional on-device `AnisetteToolkit` integration on Apple platforms.
- `Sources/SWSign/DeveloperPortal`: Apple GrandSlam authentication (with 2FA) and Developer Services endpoints.
- `Sources/SWSignCLI`: `swsign` command-line tool.

## Dependencies

- `apple/swift-crypto` (`4.3.1`)
- `apple/swift-asn1` (`1.6.0`)
- `lekhanh9/AnisetteToolkit` (Apple platforms only, for local ODA)

No external C libraries (`libdeflate`, `OpenSSL`, etc.) are linked directly by `swsign`.

## Usage

### Package.swift

```swift
dependencies: [
    .package(url: "https://github.com/lekhanh9/swsign.git", branch: "main")
]
```

### Build and Test

```bash
swift build
swift test
```

### CLI

```bash
# Inspect or validate a provisioning profile
swsign profile dump embedded.mobileprovision
swsign profile validate embedded.mobileprovision

# Unzip or repack an IPA
swsign archive unzip app.ipa -o extracted
swsign archive zip Demo.app -o Demo.ipa

# CSR & PKCS#12
swsign csr create -n "My Mac" -oc req.csr -ok private.key
swsign p12 create -c dev.cer -k private.key -p secret -o dev.p12

# Anisette & Apple Developer Portal
swsign anisette --server https://ani.sidestore.io --json
swsign dev login -u user@example.com --server https://ani.sidestore.io
swsign dev teams
swsign dev certs
```

## License

MIT — see [LICENSE](LICENSE).

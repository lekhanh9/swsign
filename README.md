# swsign

Pure Swift library and CLI for Mach-O code signing, `.ipa`/`.app` bundle resigning, PKCS#12/CSR/CMS handling, ZIP archiving, Anisette provisioning, and Apple Developer Portal APIs.

## Layout

- `Sources/SWSign/Crypto`: Arbitrary-precision `BigUInt`, GrandSlam SRP-6a client, ASN.1 DER helpers, X.509 parser, CSR generator, PKCS#12 parser/builder (PBES2 AES-CBC & 3DES), CMS `SignedData` builder.
- `Sources/SWSign/Archive`: CRC-32, RFC 1951 DEFLATE/inflate, ZIP reader/writer, `.ipa` extract and repack.
- `Sources/SWSign/MachO`: Thin and FAT Mach-O parser/writer, `CodeDirectory` (SHA-1 & SHA-256), DER entitlements encoder, `SuperBlob` builder/verifier.
- `Sources/SWSign/CodeSigning`: `CodeResources` v2 generator and recursive `.app` / `.appex` / `.framework` / `.dylib` bundle signer (`AppBundleSigner`).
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
# Sign an IPA
swsign sign app.ipa --p12 cert.p12 -p secret --profile dev.mobileprovision -o signed.ipa

# Ad-hoc sign a Mach-O binary or .app bundle
swsign sign MyApp.app --adhoc

# Verify and inspect
swsign verify MyApp.app --deep
swsign inspect app.ipa --entitlements --plist
swsign profile dump embedded.mobileprovision

# CSR & PKCS#12
swsign csr create -n "My Mac" -oc req.csr -ok private.key
swsign p12 create -c dev.cer -k private.key -p secret -o dev.p12

# Apple Developer Portal
swsign dev login -u user@example.com
swsign dev teams
swsign dev certs
```

## License

MIT — see [LICENSE](LICENSE).

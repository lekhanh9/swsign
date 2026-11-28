# swsign

Pure Swift library for Apple GrandSlam SRP authentication, Developer Portal APIs, Anisette provisioning, PKCS#12/CSR/CMS handling, and ZIP/IPA archives.

## Layout

- `Sources/SWSign/Crypto`: Arbitrary-precision `BigUInt`, GrandSlam SRP-6a client (RFC 5054 2048-bit), ASN.1 DER helpers, X.509 parser, CSR generator, PKCS#12 parser/builder (PBES2 AES-CBC & 3DES), CMS `SignedData` builder.
- `Sources/SWSign/Archive`: CRC-32, RFC 1951 DEFLATE/inflate, ZIP reader/writer, `.ipa` extract and repack.
- `Sources/SWSign/Anisette`: Remote V3/V1 Anisette client and optional on-device `AnisetteToolkit` integration on Apple platforms.
- `Sources/SWSign/DeveloperPortal`: Apple GrandSlam authentication (with 2FA) and Developer Services endpoints.
- `Sources/SWSign/Models`: Account, team, device, certificate, App ID, App Group, provisioning profile, and session models.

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

### Examples

```swift
import SWSign

// Generate CSR and 2048-bit RSA keypair
let req = try CertificateRequest(machineName: "My Mac")

// Fetch Anisette headers & authenticate via GrandSlam SRP-6a
let anisette = AnisetteDataManager(mode: .remote(server: URL(string: "https://ani.sidestore.io")!))
let (data, _) = try await anisette.fetchAnisetteData(identifier: UUID())
let auth = try await DeveloperPortal.shared.authenticate(
    appleID: "user@example.com",
    password: "password",
    anisetteData: data
)
```

## License

MIT — see [LICENSE](LICENSE).

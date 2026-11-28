// swift-tools-version: 6.0

import PackageDescription

#if canImport(Darwin)
let anisettePackageDeps: [Package.Dependency] = [
    .package(url: "https://github.com/lekhanh9/AnisetteToolkit.git", branch: "master")
]
let anisetteTargetDeps: [Target.Dependency] = [
    "AnisetteToolkit"
]
#else
let anisettePackageDeps: [Package.Dependency] = []
let anisetteTargetDeps: [Target.Dependency] = []
#endif

let package = Package(
    name: "swsign",
    platforms: [
        .iOS(.v15),
        .macOS(.v12),
        .tvOS(.v15),
        .watchOS(.v8),
        .visionOS(.v1)
    ],
    products: [
        .library(
            name: "SWSign",
            targets: ["SWSign"]
        ),
        .library(
            name: "SWSign-Dynamic",
            type: .dynamic,
            targets: ["SWSign"]
        ),
        .executable(
            name: "swsign",
            targets: ["SWSignCLI"]
        )
    ],
    dependencies: [
        .package(url: "https://github.com/apple/swift-crypto.git", exact: "4.3.1"),
        .package(url: "https://github.com/apple/swift-asn1.git", exact: "1.6.0")
    ] + anisettePackageDeps,
    targets: [
        .target(
            name: "SWSign",
            dependencies: [
                .product(name: "Crypto", package: "swift-crypto"),
                .product(name: "CryptoExtras", package: "swift-crypto"),
                .product(name: "SwiftASN1", package: "swift-asn1")
            ] + anisetteTargetDeps,
            path: "Sources/SWSign"
        ),
        .executableTarget(
            name: "SWSignCLI",
            dependencies: [
                "SWSign",
                .product(name: "Crypto", package: "swift-crypto")
            ],
            path: "Sources/SWSignCLI"
        ),
        .testTarget(
            name: "SWSignTests",
            dependencies: [
                "SWSign",
                .product(name: "Crypto", package: "swift-crypto"),
                .product(name: "CryptoExtras", package: "swift-crypto"),
                .product(name: "SwiftASN1", package: "swift-asn1")
            ],
            path: "Tests/SWSignTests"
        )
    ],
    swiftLanguageModes: [.v6]
)

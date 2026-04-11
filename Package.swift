// swift-tools-version: 5.10
import PackageDescription

// Swift Package for ios-keychain-vault
let package = Package(
    name: "KeychainVault",
    platforms: [.iOS(.v16), .macOS(.v13)],
    products: [
        .library(name: "KeychainVault", targets: ["KeychainVault"]),
    ],
    targets: [
        .target(name: "KeychainVault",
                path: "Sources/KeychainVault",
                linkerSettings: [.linkedFramework("Security"), .linkedFramework("LocalAuthentication")]),
        .testTarget(name: "KeychainVaultTests",
                    dependencies: ["KeychainVault"],
                    path: "Tests/KeychainVaultTests"),
    ]
)

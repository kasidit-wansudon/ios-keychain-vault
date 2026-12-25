// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "KeychainVault",
    platforms: [.iOS(.v16), .macOS(.v13)],
    products: [
        .library(name: "KeychainVault", targets: ["KeychainVault"]),
    ],
    targets: [
        .target(name: "KeychainVault"),
        .executableTarget(name: "vault-demo", dependencies: ["KeychainVault"], path: "Demo", exclude: ["run.sh", "demo.entitlements"]),
        .testTarget(name: "KeychainVaultTests", dependencies: ["KeychainVault"]),
    ]
)

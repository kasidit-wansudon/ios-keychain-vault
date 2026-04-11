#!/bin/bash
# init.sh — Scaffold Swift iOS Keychain Vault project
set -e
echo "Scaffolding ios-keychain-vault..."
mkdir -p Sources/KeychainVault/Keychain
mkdir -p Sources/KeychainVault/Biometric
mkdir -p Sources/KeychainVault/SecureEnclave
mkdir -p Tests/KeychainVaultTests

cat > Package.swift << 'EOF'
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
EOF

cat > .gitignore << 'EOF'
.DS_Store
.build/
DerivedData/
.swiftpm/
EOF

echo "✅ ios-keychain-vault scaffold complete!"

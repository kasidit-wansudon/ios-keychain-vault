import Foundation
import KeychainVault

// Uses the real keychain. Start it with Demo/run.sh, which runs it in the iOS Simulator and gives it the
// entitlement; without one a program gets no access to the keychain.

struct Session: Codable, Equatable {
    var user: String
    var refreshToken: String
}

extension VaultKey where Value == Session {
    static let session = VaultKey("session")
    static let guarded = VaultKey("guarded", protection: .currentBiometry)
}

/// On a busy Mac a simulator that has just started cannot show the prompt for a while, and says so after 5 seconds.
func guardedSession(attempts: Int = 12) async throws -> Session? {
    do {
        return try await vault.value(for: .guarded, reason: "Show your session")
    } catch VaultError.authenticationUnavailable where attempts > 1 {
        return try await guardedSession(attempts: attempts - 1)
    }
}

let vault = Vault(service: "dev.example.vault-demo", unlockDuration: .seconds(60))
do {
    try await vault.removeAll()

    try await vault.store(Session(user: "mali", refreshToken: "one"), for: .session)
    try await vault.store(Session(user: "mali", refreshToken: "two"), for: .session)
    print("stored:", try await vault.value(for: .session) as Any)
    print("names:", try await vault.keys())

    let publicKey = try await vault.signingKey("device")
    let challenge = Data("challenge from the server".utf8)
    if let signature = try await vault.sign(challenge, with: "device") {
        print("signature valid:", publicKey.isValidSignature(signature, for: challenge))
    }
    print("same key again:", try await vault.signingKey("device").rawRepresentation == publicKey.rawRepresentation)

    if CommandLine.arguments.contains("--face-id") {
        try await vault.store(Session(user: "mali", refreshToken: "three"), for: .guarded)
        print("before Face ID, locked:", vault.isLocked)
        print("guarded:", try await guardedSession() as Any)
        print("after Face ID, locked:", vault.isLocked)
        vault.lock()
        print("after lock(), locked:", vault.isLocked)
    }

    try await vault.removeAll()
    print("after removeAll:", try await vault.keys())
} catch {
    print("failed:", error.localizedDescription)
    exit(1)
}

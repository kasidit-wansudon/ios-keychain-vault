import CryptoKit
import Foundation
import LocalAuthentication
import Security

/// Makes and uses private keys that exist outside of the hardware only as an encrypted blob.
protocol SigningKeys: Sendable {
    func make(_ control: SecAccessControl) throws -> Data
    func publicKey(of blob: Data) throws -> P256.Signing.PublicKey
    func sign(_ data: Data, with blob: Data, context: LAContext?) throws -> P256.Signing.ECDSASignature
}

/// The blob can be opened only by the Secure Enclave that made it.
struct SecureEnclaveKeys: SigningKeys {
    func make(_ control: SecAccessControl) throws -> Data {
        guard SecureEnclave.isAvailable else { throw VaultError.secureEnclaveUnavailable }
        return try SecureEnclave.P256.Signing.PrivateKey(accessControl: control).dataRepresentation
    }

    func publicKey(of blob: Data) throws -> P256.Signing.PublicKey {
        try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: blob).publicKey
    }

    func sign(_ data: Data, with blob: Data, context: LAContext?) throws -> P256.Signing.ECDSASignature {
        try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: blob, authenticationContext: context).signature(for: data)
    }
}

import Foundation
import LocalAuthentication
import Security

public enum VaultError: Error, Equatable {
    /// The vault was locked while the value was being read, for example because the app went to the background.
    case locked
    /// The person closed the Face ID, Touch ID or passcode prompt.
    case cancelled
    case authenticationFailed
    /// Nobody could be asked: no biometry or passcode set up on this device, biometry locked after too many
    /// attempts, or the system did not show the prompt.
    case authenticationUnavailable
    /// The value exists, but nobody can read it any more: faces or fingers changed after it was stored.
    /// Remove it and let the person sign in again.
    case invalidated
    /// The stored bytes are not a value of this type, for example after the type changed.
    case unreadable(key: String)
    /// This protection ties a value to one device, so it does not go together with iCloud.
    case notSyncable
    /// A signing key with this name exists, but was made with this other protection. It is not replaced, because
    /// a server may know it. Ask for it with that protection, or remove it first.
    case signingKeyHasProtection(Protection)
    /// The keychain would have to ask the person first, or the device is locked.
    case interactionNotAllowed
    /// The app lacks the keychain or the access group entitlement.
    case missingEntitlement
    case secureEnclaveUnavailable
    /// Any other status of Keychain Services.
    case keychain(OSStatus)

    init(status: OSStatus) {
        self = switch status {
        case errSecUserCanceled: .cancelled
        case errSecAuthFailed: .authenticationFailed
        case errSecInteractionNotAllowed: .interactionNotAllowed
        case errSecMissingEntitlement: .missingEntitlement
        default: .keychain(status)
        }
    }

    init(_ error: any Error) {
        if let error = error as? VaultError { self = error; return }
        self = switch (error as? LAError)?.code {
        case .userCancel, .systemCancel, .appCancel: .cancelled
        case .authenticationFailed: .authenticationFailed
        // Also codes that Apple does not document, such as -1000 when the system is too busy to show the prompt.
        default: .authenticationUnavailable
        }
    }
}

extension VaultError: LocalizedError {
    public var errorDescription: String? {
        switch self {
        case .keychain(let status): "Keychain error \(status): \(SecCopyErrorMessageString(status, nil) as String? ?? "unknown")"
        case .missingEntitlement: "Keychain error \(errSecMissingEntitlement): the app is not signed with a keychain entitlement"
        default: "Vault error: \(self)"
        }
    }
}

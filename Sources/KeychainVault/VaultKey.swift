import Foundation
import Security

/// When the system hands out a stored value.
public enum Protection: String, Sendable, CaseIterable {
    /// From the first unlock after a restart on, also while the screen is locked. For work in the background.
    case afterFirstUnlock
    /// While the device is unlocked.
    case whenUnlocked
    /// While the device is unlocked, and only on devices with a passcode. Removing the passcode deletes the value.
    case whenPasscodeSet
    /// After Face ID, Touch ID, Optic ID or the device passcode.
    case userPresence
    /// After biometry only, and only with the faces or fingers known when the value was stored.
    /// Enrolling another one makes the value unreadable for good.
    case currentBiometry

    var needsAuthentication: Bool { self == .userPresence || self == .currentBiometry }
    var canSync: Bool { self == .afterFirstUnlock || self == .whenUnlocked }

    /// The keychain attributes. Everything stays on this device unless the vault syncs.
    func attributes(synced: Bool) throws -> [CFString: Any] {
        switch self {
        case .afterFirstUnlock:
            [kSecAttrAccessible: synced ? kSecAttrAccessibleAfterFirstUnlock : kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly]
        case .whenUnlocked:
            [kSecAttrAccessible: synced ? kSecAttrAccessibleWhenUnlocked : kSecAttrAccessibleWhenUnlockedThisDeviceOnly]
        case .whenPasscodeSet:
            [kSecAttrAccessible: kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly]
        case .userPresence, .currentBiometry:
            [kSecAttrAccessControl: try accessControl()]
        }
    }

    func accessControl(forPrivateKey: Bool = false) throws -> SecAccessControl {
        var flags: SecAccessControlCreateFlags = forPrivateKey ? .privateKeyUsage : []
        if self == .userPresence { flags.insert(.userPresence) }
        if self == .currentBiometry { flags.insert(.biometryCurrentSet) }
        let accessible = switch self {
        case .afterFirstUnlock: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        case .whenUnlocked: kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        case .whenPasscodeSet, .userPresence, .currentBiometry: kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
        }
        guard let control = SecAccessControlCreateWithFlags(nil, accessible, flags, nil) else {
            throw VaultError.keychain(errSecParam)
        }
        return control
    }
}

/// Names a value and fixes its type and protection in one place:
///
///     extension VaultKey where Value == Session {
///         static let session = VaultKey("session", protection: .currentBiometry)
///     }
public struct VaultKey<Value: Codable & Sendable>: Sendable {
    public let name: String
    public let protection: Protection

    public init(_ name: String, protection: Protection = .whenUnlocked) {
        self.name = name
        self.protection = protection
    }
}

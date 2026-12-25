import CryptoKit
import Foundation
import LocalAuthentication
import Security
#if canImport(UIKit) && !os(watchOS)
import UIKit
#endif

/// Typed values and signing keys in the keychain.
///
/// Protected values are readable only after the person has authenticated. The permission lasts
/// `unlockDuration` and ends earlier with `lock()`, which also happens when the app goes to the background.
public actor Vault {
    private let service: String
    private let accessGroup: String?
    private let synced: Bool
    private let keychain: any Keychain
    private let signingKeys: any SigningKeys
    private let gatekeeper: Gatekeeper
    private let observer: LockObserver?
    /// For reads without a prompt. An item stored with a stricter protection fails with it, instead of blocking
    /// this thread with a prompt. Kept, because making a context takes a round trip to a system service.
    private lazy var silentContext = {
        let context = LAContext()
        context.interactionNotAllowed = true
        return context
    }()

    /// - Parameters:
    ///   - service: separates this vault from others of the same app, for example a reverse domain name.
    ///   - accessGroup: shares the vault with other apps of the same team that have this group in their entitlements.
    ///   - syncsWithICloud: puts the values into iCloud Keychain. Only for `.whenUnlocked` and `.afterFirstUnlock`.
    ///   - unlockDuration: how long one authentication is good for. Zero asks at every read.
    public init(service: String, accessGroup: String? = nil, syncsWithICloud: Bool = false, unlockDuration: Duration = .zero) {
        #if canImport(UIKit) && !os(watchOS)
        let lockOn: Notification.Name? = UIApplication.didEnterBackgroundNotification
        #else
        let lockOn: Notification.Name? = nil
        #endif
        self.init(service: service, accessGroup: accessGroup, synced: syncsWithICloud, keychain: SystemKeychain(),
                  signingKeys: SecureEnclaveKeys(), gatekeeper: Gatekeeper(duration: unlockDuration), lockOn: lockOn)
    }

    init(service: String, accessGroup: String? = nil, synced: Bool = false, keychain: any Keychain,
         signingKeys: any SigningKeys, gatekeeper: Gatekeeper, lockOn: Notification.Name? = nil) {
        self.service = service
        self.accessGroup = accessGroup
        self.synced = synced
        self.keychain = keychain
        self.signingKeys = signingKeys
        self.gatekeeper = gatekeeper
        observer = lockOn.map { LockObserver($0) { gatekeeper.lock() } }
    }

    // MARK: Values

    /// Adds or replaces a value. Never asks the person, also not for a protected key.
    public func store<Value>(_ value: Value, for key: VaultKey<Value>) throws {
        try write(try JSONEncoder().encode(value), name: key.name, protection: key.protection)
    }

    /// Nil when nothing is stored; in that case nobody is asked to authenticate.
    /// - Parameter reason: shown in the prompt of a protected key. Say what the app is about to do.
    public func value<Value>(for key: VaultKey<Value>, reason: String = "Unlock your saved data") async throws -> Value? {
        var pass: Gatekeeper.Pass?
        if key.protection.needsAuthentication {
            guard try exists(key.name) else { return nil }
            pass = try await gatekeeper.open(for: key.protection, reason: reason)
        }
        guard let data = try read(key.name, pass: pass) else { return nil }
        do { return try JSONDecoder().decode(Value.self, from: data) } catch { throw VaultError.unreadable(key: key.name) }
    }

    /// True when there was something to remove.
    @discardableResult
    public func remove<Value>(_ key: VaultKey<Value>) throws -> Bool { try delete(query(key.name, .value)) }

    /// The names of all stored values, sorted. Does not read the values, so it needs no authentication.
    public func keys() throws -> [String] {
        var query = query(nil, .value)
        query[kSecReturnAttributes] = true
        query[kSecMatchLimit] = kSecMatchLimitAll
        let (status, result) = keychain.find(query)
        if status == errSecItemNotFound { return [] }
        guard status == errSecSuccess else { throw VaultError(status: status) }
        return (result as? [Attributes] ?? []).compactMap { $0[kSecAttrAccount] as? String }.sorted()
    }

    /// Removes the values and the signing keys. Useful at the first start as well: keychain items survive
    /// the deletion of the app.
    public func removeAll() throws {
        gatekeeper.lock()
        for kind in Kind.allCases { _ = try delete(query(nil, kind)) }
    }

    // MARK: Locking

    /// Ends every permission at once and closes an open prompt. Reads in progress throw `VaultError.locked`.
    nonisolated public func lock() { gatekeeper.lock() }

    /// True when the next read of a protected value asks the person.
    nonisolated public var isLocked: Bool { gatekeeper.isLocked }

    // MARK: Signing keys

    /// Returns the public half of the P-256 key with this name and makes the key in the Secure Enclave when
    /// there is none. The private half can be used through `sign`, but nobody can read it, the app included.
    /// Throws `signingKeyHasProtection` when the existing key was made with another protection.
    public func signingKey(_ name: String, protection: Protection = .whenUnlocked) throws -> P256.Signing.PublicKey {
        guard !synced else { throw VaultError.notSyncable }
        if let key = try findSigningKey(name) { return try publicKey(of: key, madeWith: protection) }
        let blob = try signingKeys.make(protection.accessControl(forPrivateKey: true))
        // The blob itself needs no prompt: without the Secure Enclave, which does ask, it is useless.
        var item = query(name, .signingKey)
        item.merge(try Protection.afterFirstUnlock.attributes(synced: false)) { $1 }
        item[kSecAttrGeneric] = Data(protection.rawValue.utf8)
        item[kSecValueData] = blob
        let status = keychain.add(item)
        // Another process of the same access group was faster. Its key counts.
        if status == errSecDuplicateItem, let key = try findSigningKey(name) { return try publicKey(of: key, madeWith: protection) }
        guard status == errSecSuccess else { throw VaultError(status: status) }
        return try signingKeys.publicKey(of: blob)
    }

    private func publicKey(of key: (blob: Data, protection: Protection), madeWith expected: Protection) throws -> P256.Signing.PublicKey {
        guard key.protection == expected else { throw VaultError.signingKeyHasProtection(key.protection) }
        return try signingKeys.publicKey(of: key.blob)
    }

    private func findSigningKey(_ name: String) throws -> (blob: Data, protection: Protection)? {
        var query = query(name, .signingKey)
        query[kSecReturnAttributes] = true
        query[kSecReturnData] = true
        let (status, result) = keychain.find(query)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess else { throw VaultError(status: status) }
        guard let item = result as? Attributes, let blob = item[kSecValueData] as? Data, let note = item[kSecAttrGeneric] as? Data,
              let protection = Protection(rawValue: String(decoding: note, as: UTF8.self)) else { throw VaultError.unreadable(key: name) }
        return (blob, protection)
    }

    /// Signs with ECDSA and SHA-256. Asks the person first when the key was made with such a protection.
    /// Returns nil when there is no key with this name. Errors of the Secure Enclave are passed on as they are.
    public func sign(_ data: Data, with name: String, reason: String = "Sign with your key") async throws -> P256.Signing.ECDSASignature? {
        guard let (blob, protection) = try findSigningKey(name) else { return nil }
        var pass: Gatekeeper.Pass?
        if protection.needsAuthentication { pass = try await gatekeeper.open(for: protection, reason: reason) }
        do {
            let signature = try signingKeys.sign(data, with: blob, context: pass?.context)
            if let pass, !gatekeeper.isValid(pass) { throw VaultError.locked }
            return signature
        } catch {
            if let pass, !gatekeeper.isValid(pass) { throw VaultError.locked }
            throw error
        }
    }

    @discardableResult
    public func removeSigningKey(_ name: String) throws -> Bool { try delete(query(name, .signingKey)) }

    // MARK: Keychain

    private enum Kind: String, CaseIterable {
        case value = "", signingKey = ".signing-keys", trial = ".trial"
    }

    private func query(_ name: String?, _ kind: Kind) -> Attributes {
        var query: Attributes = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service + kind.rawValue,
            kSecAttrSynchronizable: synced,
            // Without it the Mac uses the old file keychain, which ignores protection and access groups.
            kSecUseDataProtectionKeychain: true,
        ]
        query[kSecAttrAccount] = name
        query[kSecAttrAccessGroup] = accessGroup
        return query
    }

    private func write(_ data: Data, name: String, protection: Protection) throws {
        guard !synced || protection.canSync else { throw VaultError.notSyncable }
        // The protection is noted in the item, because an update must not keep an older, weaker one.
        let note = Data(protection.rawValue.utf8)
        let access = try protection.attributes(synced: synced)

        for attempt in 0..<3 {
            if !protection.needsAuthentication {
                // In place, so that a crash or another process never sees the value missing.
                var same = query(name, .value)
                same[kSecAttrGeneric] = note
                let status = keychain.update(same, to: [kSecValueData: data])
                if status == errSecSuccess { return }
                guard status == errSecItemNotFound else { throw VaultError(status: status) }
            }
            var item = query(name, .value)
            item.merge(access) { $1 }
            item[kSecAttrGeneric] = note
            item[kSecValueData] = data
            let status = keychain.add(item)
            if status == errSecSuccess { return }
            guard status == errSecDuplicateItem else { throw VaultError(status: status) }

            // The old item has another protection, or changing it would show a prompt: replace it.
            // First make sure that the new protection works on this device, before the old value is gone.
            if attempt == 0 {
                let trial = query(UUID().uuidString, .trial)
                let status = keychain.add(trial.merging(access) { $1 }.merging([kSecValueData: Data(name.utf8)]) { $1 })
                guard status == errSecSuccess else { throw VaultError(status: status) }
                _ = keychain.delete(trial)
            }
            _ = try delete(query(name, .value))
        }
        throw VaultError.keychain(errSecDuplicateItem)
    }

    private func exists(_ name: String) throws -> Bool {
        var query = query(name, .value)
        query[kSecReturnAttributes] = true
        let (status, _) = keychain.find(query)
        if status == errSecItemNotFound { return false }
        guard status == errSecSuccess else { throw VaultError(status: status) }
        return true
    }

    private func read(_ name: String, pass: Gatekeeper.Pass?) throws -> Data? {
        var query = query(name, .value)
        query[kSecReturnData] = true
        query[kSecUseAuthenticationContext] = pass?.context ?? silentContext
        let (status, result) = keychain.find(query)
        // The lock may have come while the keychain was working; then the status means nothing.
        if let pass, !gatekeeper.isValid(pass) { throw VaultError.locked }
        switch status {
        case errSecSuccess: return result as? Data
        // It was there a moment ago and the person did authenticate: the enrolled faces or fingers changed.
        case errSecItemNotFound where pass != nil, errSecAuthFailed where pass != nil: throw VaultError.invalidated
        case errSecItemNotFound: return nil
        default: throw VaultError(status: status)
        }
    }

    private func delete(_ query: Attributes) throws -> Bool {
        let status = keychain.delete(query)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw VaultError(status: status) }
        return status == errSecSuccess
    }
}

/// Runs a closure on the posting thread, before the notification returns.
private final class LockObserver: @unchecked Sendable {
    private let token: any NSObjectProtocol

    init(_ name: Notification.Name, _ action: @escaping @Sendable () -> Void) {
        token = NotificationCenter.default.addObserver(forName: name, object: nil, queue: nil) { _ in action() }
    }

    deinit { NotificationCenter.default.removeObserver(token) }
}

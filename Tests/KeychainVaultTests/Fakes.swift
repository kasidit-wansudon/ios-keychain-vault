import CryptoKit
import Foundation
import LocalAuthentication
import os
import Security
import Testing
@testable import KeychainVault

/// Behaves like the data protection keychain as Apple documents it: items are unique by service, account,
/// group and synchronizable; an item with an access control opens only with an authenticated context.
final class FakeKeychain: Keychain, @unchecked Sendable {
    private let lock = NSRecursiveLock()
    private var items: [Attributes] = []
    private(set) var calls: [String] = []
    /// Called before each operation with its name; a status makes it fail.
    var intercept: ((String, Attributes) -> OSStatus?)?
    /// Contexts for which the person has authenticated.
    var openContexts: Set<ObjectIdentifier> = []

    var stored: [Attributes] { lock.withLock { items } }

    /// Every protected read looks once whether the value exists before it goes to the prompt. When that many
    /// have looked, a moment later all of them wait there.
    func readsArrive(_ count: Int) async throws {
        while lock.withLock({ calls.filter { $0 == "find" }.count }) < count { try await Task.sleep(for: .milliseconds(1)) }
        try await Task.sleep(for: .milliseconds(100))
    }

    private func perform<T>(_ name: String, _ query: Attributes, failed: (OSStatus) -> T, _ body: () -> T) -> T {
        lock.withLock {
            precondition(query[kSecUseDataProtectionKeychain] as? Bool == true, "would use the file keychain on the Mac")
            calls.append(name)
            if let status = intercept?(name, query) { return failed(status) }
            return body()
        }
    }

    private func matches(_ item: Attributes, _ query: Attributes, _ keys: [CFString] = [kSecAttrService, kSecAttrAccount, kSecAttrAccessGroup, kSecAttrSynchronizable, kSecAttrGeneric]) -> Bool {
        keys.allSatisfy { query[$0] == nil || (query[$0] as? NSObject) == (item[$0] as? NSObject) }
    }

    func add(_ item: Attributes) -> OSStatus {
        perform("add", item, failed: { $0 }) {
            let unique = [kSecAttrService, kSecAttrAccount, kSecAttrAccessGroup, kSecAttrSynchronizable]
            if items.contains(where: { matches($0, item, unique) }) { return errSecDuplicateItem }
            items.append(item)
            return errSecSuccess
        }
    }

    func find(_ query: Attributes) -> (OSStatus, Any?) {
        perform("find", query, failed: { ($0, nil) }) {
            let found = items.filter { matches($0, query) }
            guard let first = found.first else { return (errSecItemNotFound, nil) }
            if query[kSecMatchLimit] as? String == kSecMatchLimitAll as String { return (errSecSuccess, found) }
            guard query[kSecReturnData] as? Bool == true else { return (errSecSuccess, first) }
            if first[kSecAttrAccessControl] != nil {
                guard let context = query[kSecUseAuthenticationContext] as? LAContext else { fatalError("the keychain would show a prompt itself") }
                if !openContexts.contains(ObjectIdentifier(context)) {
                    return (context.interactionNotAllowed ? errSecInteractionNotAllowed : errSecAuthFailed, nil)
                }
            }
            return (errSecSuccess, query[kSecReturnAttributes] as? Bool == true ? first : first[kSecValueData])
        }
    }

    func update(_ query: Attributes, to changes: Attributes) -> OSStatus {
        perform("update", query, failed: { $0 }) {
            let indices = items.indices.filter { matches(items[$0], query) }
            if indices.isEmpty { return errSecItemNotFound }
            for index in indices {
                precondition(items[index][kSecAttrAccessControl] == nil, "updating a protected item shows a prompt")
                items[index].merge(changes) { $1 }
            }
            return errSecSuccess
        }
    }

    func delete(_ query: Attributes) -> OSStatus {
        perform("delete", query, failed: { $0 }) {
            let before = items.count
            items.removeAll { matches($0, query) }
            return items.count == before ? errSecItemNotFound : errSecSuccess
        }
    }
}

/// A person who answers prompts when the test says so.
final class FakePerson: @unchecked Sendable {
    private struct Prompt {
        let protection: Protection
        let answer: CheckedContinuation<Void, any Error>
        let context: LAContext
    }

    private let keychain: FakeKeychain
    private let lock = NSLock()
    private var open: [Prompt] = []
    private var asked: [Protection] = []
    private var clock = ContinuousClock.now
    /// Runs when a face was recognised, just before the vault hears of it.
    var whenRecognised: (@Sendable () -> Void)?

    init(_ keychain: FakeKeychain) { self.keychain = keychain }

    var prompts: [Protection] { lock.withLock { asked } }
    var openPrompts: Int { lock.withLock { open.count } }
    var now: ContinuousClock.Instant { lock.withLock { clock } }
    func wait(_ duration: Duration) { lock.withLock { clock += duration } }

    /// Waits until a prompt is open. When none comes, the test fails here instead of hanging.
    func promptOpens(_ location: SourceLocation = #_sourceLocation) async {
        for _ in 0..<3000 where openPrompts == 0 { try? await Task.sleep(for: .milliseconds(1)) }
        if openPrompts == 0 { Issue.record("nobody was asked", sourceLocation: location) }
    }

    func answer(_ error: LAError.Code? = nil, _ location: SourceLocation = #_sourceLocation) async {
        await promptOpens(location)
        guard let prompt = lock.withLock({ open.isEmpty ? nil : open.removeFirst() }) else { return }
        if let error { return prompt.answer.resume(throwing: LAError(error)) }
        keychain.openContexts.insert(ObjectIdentifier(prompt.context))
        prompt.answer.resume()
    }

    private final class FakePermission: Permission, @unchecked Sendable {
        let context = LAContext()
        let person: FakePerson
        init(_ person: FakePerson) { self.person = person }

        func ask(for protection: Protection, reason: String) async throws {
            try await withCheckedThrowingContinuation { answer in
                person.lock.withLock {
                    person.asked.append(protection)
                    person.open.append(Prompt(protection: protection, answer: answer, context: context))
                }
            }
            person.whenRecognised?()
        }

        func revoke() {
            person.keychain.openContexts.remove(ObjectIdentifier(context))
            let mine = person.lock.withLock {
                let mine = person.open.filter { $0.context === context }
                person.open.removeAll { $0.context === context }
                return mine
            }
            mine.forEach { $0.answer.resume(throwing: LAError(.appCancel)) }
        }
    }

    func gatekeeper(_ duration: Duration, beforePrompt: @escaping @Sendable () -> Void = {}) -> Gatekeeper {
        Gatekeeper(duration: duration, makePermission: { beforePrompt(); return FakePermission(self) }, now: { self.now })
    }
}

/// The key lives in the blob. Good enough to see which key signs and with which context.
final class SoftwareKeys: SigningKeys, @unchecked Sendable {
    private(set) var made = 0
    private(set) var contexts: [LAContext?] = []
    var whileSigning: (() throws -> Void)?

    func make(_ control: SecAccessControl) throws -> Data {
        made += 1
        return P256.Signing.PrivateKey().rawRepresentation
    }

    func publicKey(of blob: Data) throws -> P256.Signing.PublicKey { try P256.Signing.PrivateKey(rawRepresentation: blob).publicKey }

    func sign(_ data: Data, with blob: Data, context: LAContext?) throws -> P256.Signing.ECDSASignature {
        contexts.append(context)
        try whileSigning?()
        return try P256.Signing.PrivateKey(rawRepresentation: blob).signature(for: data)
    }
}

import CryptoKit
import Foundation
import LocalAuthentication
import Security
import Testing
@testable import KeychainVault

struct Card: Codable, Equatable { var holder: String; var number: Int }

private let plain = VaultKey<String>("token")
private let biometric = VaultKey<String>("token", protection: .currentBiometry)
private let presence = VaultKey<String>("note", protection: .userPresence)

@Suite("Storing") struct StoringTests {
    let keychain = FakeKeychain()

    func vault(_ service: String = "app", group: String? = nil, synced: Bool = false) -> Vault {
        Vault(service: service, accessGroup: group, synced: synced, keychain: keychain, signingKeys: SoftwareKeys(),
              gatekeeper: FakePerson(keychain).gatekeeper(.zero))
    }

    @Test("a value comes back with its type") func roundTrip() async throws {
        let vault = vault()
        let key = VaultKey<Card>("card")
        #expect(try await vault.value(for: key) == nil)
        try await vault.store(Card(holder: "Mali", number: 7), for: key)
        #expect(try await vault.value(for: key) == Card(holder: "Mali", number: 7))
        #expect(try await vault.remove(key))
        #expect(try await vault.remove(key) == false)
        #expect(try await vault.value(for: key) == nil)
    }

    @Test("a value of another type is an error, not a crash and not nil") func otherType() async throws {
        try await vault().store("text", for: plain)
        await #expect(throws: VaultError.unreadable(key: "token")) { try await vault().value(for: VaultKey<Card>("token")) }
    }

    @Test("replacing a value with the same protection never deletes it") func inPlace() async throws {
        let vault = vault()
        try await vault.store("one", for: plain)
        try await vault.store("two", for: plain)
        #expect(keychain.calls.contains("delete") == false)
        #expect(try await vault.value(for: plain) == "two")
        #expect(keychain.stored.count == 1)
    }

    @Test("a stricter protection replaces the weaker one") func stricter() async throws {
        let vault = vault()
        try await vault.store("one", for: VaultKey("token", protection: .afterFirstUnlock))
        try await vault.store("two", for: plain)
        #expect(keychain.stored.count == 1)
        #expect(keychain.stored[0][kSecAttrAccessible] as? String == kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String)
        try await vault.store("three", for: biometric)
        #expect(keychain.stored.count == 1)
        #expect(keychain.stored[0][kSecAttrAccessControl] != nil)
        #expect(keychain.stored[0][kSecAttrAccessible] == nil)
    }

    @Test("the old value survives when the device cannot do the new protection") func failedChange() async throws {
        let vault = vault()
        try await vault.store("old", for: plain)
        keychain.intercept = { name, item in name == "add" && item[kSecAttrAccessControl] != nil && item[kSecAttrService] as? String != "app" ? errSecAuthFailed : nil }
        await #expect(throws: VaultError.authenticationFailed) { try await vault.store("new", for: biometric) }
        keychain.intercept = nil
        #expect(try await vault.value(for: plain) == "old")
        #expect(try await vault.keys() == ["token"])
    }

    @Test("a value that another process adds at the same moment is replaced") func race() async throws {
        let rival = self.vault(), vault = self.vault()
        var isFirst = true
        keychain.intercept = { [keychain] name, item in
            if name == "add", isFirst { isFirst = false; keychain.intercept = nil; _ = keychain.add(item.merging([kSecValueData: Data("\"rival\"".utf8)]) { $1 }) }
            return nil
        }
        try await vault.store("mine", for: plain)
        #expect(try await rival.value(for: plain) == "mine")
    }

    @Test("a plain key never opens a prompt for an item stored with a stricter one") func silent() async throws {
        let vault = vault()
        try await vault.store("secret", for: biometric)
        await #expect(throws: VaultError.interactionNotAllowed) { try await vault.value(for: plain) }
    }

    @Test("vaults with another service, group or sync setting are separate") func separate() async throws {
        let vaults = [vault(), vault("other"), vault(group: "TEAM.shared"), vault(synced: true)]
        for (number, vault) in vaults.enumerated() { try await vault.store("\(number)", for: plain) }
        #expect(keychain.stored.count == 4)
        for (number, vault) in vaults.enumerated().dropFirst() { #expect(try await vault.value(for: plain) == "\(number)") }
        try await vaults[3].removeAll()
        #expect(try await vaults[2].value(for: plain) == "2")
    }

    @Test("only a synced vault leaves the device, and only with a protection that can") func syncing() async throws {
        let synced = vault(synced: true)
        try await synced.store("x", for: plain)
        #expect(keychain.stored[0][kSecAttrSynchronizable] as? Bool == true)
        #expect(keychain.stored[0][kSecAttrAccessible] as? String == kSecAttrAccessibleWhenUnlocked as String)
        for protection in [Protection.whenPasscodeSet, .userPresence, .currentBiometry] {
            await #expect(throws: VaultError.notSyncable) { try await synced.store("x", for: VaultKey("k", protection: protection)) }
        }
        await #expect(throws: VaultError.notSyncable) { try await synced.signingKey("k") }
        try await vault("local").store("x", for: VaultKey("k", protection: .afterFirstUnlock))
        #expect(keychain.stored.last?[kSecAttrAccessible] as? String == kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly as String)
    }

    @Test("protected items carry the access control that their documentation promises") func accessControl() throws {
        func control(_ accessible: CFString, _ flags: SecAccessControlCreateFlags) -> SecAccessControl {
            SecAccessControlCreateWithFlags(nil, accessible, flags, nil)!
        }
        let strict = kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
        #expect(CFEqual(try Protection.userPresence.accessControl(), control(strict, .userPresence)))
        #expect(CFEqual(try Protection.currentBiometry.accessControl(), control(strict, .biometryCurrentSet)))
        #expect(!CFEqual(control(strict, .biometryAny), control(strict, .biometryCurrentSet)))   // CFEqual does look inside
        #expect(CFEqual(try Protection.currentBiometry.accessControl(forPrivateKey: true), control(strict, [.privateKeyUsage, .biometryCurrentSet])))
        #expect(CFEqual(try Protection.whenUnlocked.accessControl(forPrivateKey: true),
                        control(kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .privateKeyUsage)))
    }

    @Test("a missing entitlement has its own error") func entitlement() async throws {
        keychain.intercept = { _, _ in errSecMissingEntitlement }
        await #expect(throws: VaultError.missingEntitlement) { try await vault().keys() }
        await #expect(throws: VaultError.missingEntitlement) { try await vault().store("x", for: plain) }
        await #expect(throws: VaultError.missingEntitlement) { try await vault().removeAll() }
    }
}

@Suite("Asking the person", .timeLimit(.minutes(1))) struct AuthenticationTests {
    let keychain = FakeKeychain()
    let person: FakePerson

    init() { person = FakePerson(keychain) }

    func vault(_ duration: Duration = .zero, lockOn: Notification.Name? = nil) async throws -> Vault {
        let vault = Vault(service: "app", keychain: keychain, signingKeys: SoftwareKeys(), gatekeeper: person.gatekeeper(duration), lockOn: lockOn)
        try await vault.store("secret", for: biometric)
        try await vault.store("diary", for: presence)
        return vault
    }

    @Test("storing and listing do not ask, reading does, and a missing value does not") func whenToAsk() async throws {
        let vault = try await vault()
        #expect(try await vault.keys() == ["note", "token"])
        #expect(try await vault.value(for: VaultKey<String>("nothing", protection: .userPresence)) == nil)
        #expect(person.prompts.isEmpty)
        async let value = vault.value(for: biometric)
        await person.answer()
        #expect(try await value == "secret")
    }

    @Test("twenty reads at once show one prompt") func onePrompt() async throws {
        // With a duration, a read that is late on a slow machine uses the permission and does not hang.
        let vault = try await vault(.seconds(60))
        let reads = (0..<20).map { _ in Task { try await vault.value(for: biometric) } }
        try await keychain.readsArrive(20)
        await person.answer()
        for read in reads { #expect(try await read.value == "secret") }
        #expect(person.prompts.count == 1)
    }

    @Test("without a duration every read asks again") func everyTime() async throws {
        let vault = try await vault()
        for _ in 0..<2 {
            async let value = vault.value(for: biometric)
            await person.answer()
            _ = try await value
            #expect(vault.isLocked)
        }
        #expect(person.prompts.count == 2)
    }

    @Test("a permission ends exactly after its duration") func duration() async throws {
        let vault = try await vault(.seconds(60))
        async let first = vault.value(for: biometric)
        await person.answer()
        _ = try await first
        person.wait(.seconds(59))
        #expect(!vault.isLocked)
        #expect(try await vault.value(for: biometric) == "secret")
        person.wait(.seconds(1))
        #expect(vault.isLocked)
        async let again = vault.value(for: biometric)
        await person.answer()
        #expect(try await again == "secret")
        #expect(person.prompts.count == 2)
    }

    @Test("a passcode permission does not open a biometric value") func separateGrants() async throws {
        let vault = try await vault(.seconds(60))
        async let note = vault.value(for: presence)
        await person.answer()
        _ = try await note
        async let token = vault.value(for: biometric)
        await person.answer()
        #expect(try await token == "secret")
        #expect(person.prompts == [.userPresence, .currentBiometry])
    }

    @Test("two kinds of prompts come one after the other") func queue() async throws {
        let vault = try await vault()
        async let note = vault.value(for: presence)
        await person.promptOpens()
        async let token = vault.value(for: biometric)
        try await Task.sleep(for: .milliseconds(50))
        #expect(person.prompts == [.userPresence])
        await person.answer()
        await person.answer()
        #expect(try await [note, token] == ["diary", "secret"])
    }

    @Test("closing the prompt is reported, and the next read asks again") func cancel() async throws {
        let vault = try await vault(.seconds(60))
        for (code, error) in [(LAError.Code.userCancel, VaultError.cancelled), (.authenticationFailed, .authenticationFailed),
                              (.biometryNotEnrolled, .authenticationUnavailable), (.biometryLockout, .authenticationUnavailable),
                              (LAError.Code(rawValue: -1000)!, .authenticationUnavailable)] {
            let read = Task { try await vault.value(for: biometric) }
            await person.answer(code)
            await #expect(throws: error) { try await read.value }
            #expect(vault.isLocked)
        }
    }

    @Test("a cancelled task does not take the prompt away from the others") func cancelledCaller() async throws {
        let vault = try await vault(.seconds(60))
        let first = Task { try await vault.value(for: biometric) }
        await person.promptOpens()
        let second = Task { try await vault.value(for: biometric) }
        try await keychain.readsArrive(2)
        first.cancel()
        await person.answer()
        #expect(try await second.value == "secret")
    }

    @Test("locking closes the prompt and fails the reads that wait for it") func lockDuringPrompt() async throws {
        let vault = try await vault(.seconds(60))
        let read = Task { try await vault.value(for: biometric) }
        let other = Task { try await vault.value(for: presence) }
        await person.promptOpens()
        try await keychain.readsArrive(2)
        vault.lock()
        await #expect(throws: VaultError.locked) { try await read.value }
        await #expect(throws: VaultError.locked) { try await other.value }
        #expect(person.openPrompts == 0)
        #expect(person.prompts.count == 1)
        #expect(vault.isLocked)
    }

    @Test("a lock while the keychain works keeps the value back") func lockDuringRead() async throws {
        let vault = try await vault(.seconds(60))
        keychain.intercept = { name, query in
            if name == "find", query[kSecReturnData] != nil { vault.lock() }
            return nil
        }
        let read = Task { try await vault.value(for: biometric) }
        await person.answer()
        await #expect(throws: VaultError.locked) { try await read.value }
    }

    @Test("a face that is recognised at the moment of the lock does not unlock the vault again") func lockAtTheSameMoment() async throws {
        let vault = try await vault(.seconds(60))
        person.whenRecognised = { vault.lock() }
        let read = Task { try await vault.value(for: biometric) }
        await person.answer()
        await #expect(throws: VaultError.locked) { try await read.value }
        #expect(vault.isLocked)
    }

    @Test("locking does not wait for the system to prepare a prompt") func lockWhilePreparing() async throws {
        let isPreparing = DispatchSemaphore(value: 0), mayContinue = DispatchSemaphore(value: 0)
        let gatekeeper = person.gatekeeper(.seconds(60)) {
            isPreparing.signal()
            _ = mayContinue.wait(timeout: .now() + 5)
        }
        let open = Task { _ = try await gatekeeper.open(for: .userPresence, reason: "") }
        let duration = await withCheckedContinuation { done in
            DispatchQueue.global().async {
                isPreparing.wait()
                done.resume(returning: ContinuousClock().measure { gatekeeper.lock() })
            }
        }
        mayContinue.signal()
        #expect(duration < .seconds(1))
        await #expect(throws: VaultError.locked) { try await open.value }
        #expect(person.prompts.isEmpty)
    }

    @Test("the notification locks before it returns") func background() async throws {
        let name = Notification.Name("background-\(UUID())")
        let vault = try await vault(.seconds(60), lockOn: name)
        async let value = vault.value(for: biometric)
        await person.answer()
        _ = try await value
        #expect(!vault.isLocked)
        NotificationCenter.default.post(name: name, object: nil)
        #expect(vault.isLocked)
    }

    @Test("a new face or finger makes the value unreadable, not missing", arguments: [errSecItemNotFound, errSecAuthFailed])
    func invalidated(status: OSStatus) async throws {
        let vault = try await vault()
        keychain.intercept = { name, query in name == "find" && query[kSecReturnData] != nil ? status : nil }
        let read = Task { try await vault.value(for: biometric) }
        await person.answer()
        await #expect(throws: VaultError.invalidated) { try await read.value }
    }
}

@Suite("Signing", .timeLimit(.minutes(1))) struct SigningTests {
    let keychain = FakeKeychain()
    let keys = SoftwareKeys()
    let person: FakePerson
    let vault: Vault

    init() {
        person = FakePerson(keychain)
        vault = Vault(service: "app", keychain: keychain, signingKeys: keys, gatekeeper: person.gatekeeper(.zero))
    }

    @Test("a key is made once and listed nowhere") func once() async throws {
        let first = try await vault.signingKey("device")
        #expect(try await vault.signingKey("device").rawRepresentation == first.rawRepresentation)
        #expect(keys.made == 1)
        #expect(try await vault.keys() == [])
        let data = Data("challenge".utf8)
        let signature = try #require(try await vault.sign(data, with: "device"))
        #expect(first.isValidSignature(signature, for: data))
        #expect(person.prompts.isEmpty)
        #expect(try await vault.sign(data, with: "another") == nil)
        #expect(try await vault.removeSigningKey("device"))
        #expect(try await vault.sign(data, with: "device") == nil)
    }

    @Test("when another process makes the key first, its key is used") func race() async throws {
        let rival = P256.Signing.PrivateKey()
        keychain.intercept = { [keychain] name, item in
            guard name == "add" else { return nil }
            keychain.intercept = nil
            _ = keychain.add(item.merging([kSecValueData: rival.rawRepresentation]) { $1 })
            return nil
        }
        #expect(try await vault.signingKey("device").rawRepresentation == rival.publicKey.rawRepresentation)
    }

    @Test("a key that exists with a weaker protection is not passed off as a protected one") func otherProtection() async throws {
        let first = try await vault.signingKey("payment")
        await #expect(throws: VaultError.signingKeyHasProtection(.whenUnlocked)) { try await vault.signingKey("payment", protection: .userPresence) }
        #expect(try await vault.signingKey("payment").rawRepresentation == first.rawRepresentation)
        #expect(keys.made == 1)
    }

    @Test("a protected key asks and hands the permission to the Secure Enclave") func protected() async throws {
        _ = try await vault.signingKey("payment", protection: .currentBiometry)
        #expect(person.prompts.isEmpty)
        let signature = Task { try await vault.sign(Data("pay".utf8), with: "payment") }
        await person.answer()
        #expect(try await signature.value != nil)
        #expect(person.prompts == [.currentBiometry])
        let context = try #require(keys.contexts.first ?? nil)
        #expect(keychain.openContexts.contains(ObjectIdentifier(context)))
    }

    @Test("a lock while the Secure Enclave signs keeps the signature back", arguments: [false, true]) func lockWhileSigning(fails: Bool) async throws {
        _ = try await vault.signingKey("payment", protection: .userPresence)
        keys.whileSigning = { [vault] in
            vault.lock()
            if fails { throw LAError(.invalidContext) }
        }
        let signature = Task { try await vault.sign(Data("pay".utf8), with: "payment") }
        await person.answer()
        await #expect(throws: VaultError.locked) { try await signature.value }
    }

    @Test("removeAll removes both values and keys and locks") func removeAll() async throws {
        try await vault.store("x", for: plain)
        _ = try await vault.signingKey("device")
        let vault = Vault(service: "app", keychain: keychain, signingKeys: keys, gatekeeper: person.gatekeeper(.seconds(60)))
        try await vault.store("secret", for: biometric)
        async let value = vault.value(for: biometric)
        await person.answer()
        _ = try await value
        try await vault.removeAll()
        #expect(keychain.stored.isEmpty)
        #expect(vault.isLocked)
    }

    @Test("the real Secure Enclave of this machine signs", .enabled(if: SecureEnclave.isAvailable)) func hardware() async throws {
        let vault = Vault(service: "app", keychain: keychain, signingKeys: SecureEnclaveKeys(), gatekeeper: person.gatekeeper(.zero))
        // Not .whenUnlocked: the test should also pass while the screen of the Mac is locked.
        let publicKey = try await vault.signingKey("device", protection: .afterFirstUnlock)
        let data = Data("challenge".utf8)
        let signature = try #require(try await vault.sign(data, with: "device"))
        #expect(publicKey.isValidSignature(signature, for: data))
        // What the keychain holds is not the private key.
        let blob = try #require(keychain.stored.first?[kSecValueData] as? Data)
        #expect(throws: (any Error).self) { try P256.Signing.PrivateKey(rawRepresentation: blob) }
    }
}

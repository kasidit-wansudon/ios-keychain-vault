# ios-keychain-vault

The iOS keychain behind two things: typed keys for values, and named signing keys in the Secure Enclave. Face ID,
Touch ID or the passcode guard what you mark as protected, and everything locks when the app leaves the screen.

```swift
extension VaultKey where Value == Session {
    static let session = VaultKey("session", protection: .currentBiometry)
}

let vault = Vault(service: "com.example.app", unlockDuration: .seconds(60))

try await vault.store(session, for: .session)                                     // never asks
let session = try await vault.value(for: .session, reason: "Open your account")   // asks, then not again for 60 s
vault.lock()                                                                      // forget that
```

Type and protection belong to the key, so no call can read a value as something else or store it with less
protection by accident. Anything `Codable` fits.

## Protection

| | readable | when biometry changes |
|---|---|---|
| `.afterFirstUnlock` | after the first unlock since the restart, also in the background | |
| `.whenUnlocked` (default) | while the device is unlocked | |
| `.whenPasscodeSet` | the same; gone when the passcode is removed | |
| `.userPresence` | after biometry or passcode | stays readable |
| `.currentBiometry` | after biometry only | lost, `VaultError.invalidated` |

Values stay on the device. `Vault(service:syncsWithICloud: true)` puts a whole vault into iCloud Keychain
instead and accepts only the first two rows. `accessGroup:` shares a vault with your other apps that have the
same keychain access group in their entitlements.

Storing with another protection than before replaces the item. The vault first tries out whether the device can
do the new protection, so a phone without a passcode does not lose the old value.

## Asking and locking

- Reads that come while a prompt is open share it: twenty views, one Face ID. Different protections wait for
  each other.
- With `unlockDuration` zero, the default, every read asks. The time also runs while the device sleeps.
- `lock()` ends the permission, closes an open prompt and makes reads in progress throw `VaultError.locked`.
- On iOS the vault does this itself when the app enters the background, before the notification returns.
  An asynchronous lock could run only after the app is back.
- A missing value returns nil without asking anybody.
- An item that was stored with a stricter protection than the key says throws `interactionNotAllowed`. It does
  not block the thread with a prompt nobody expected.

## Signing keys

```swift
let publicKey = try await vault.signingKey("device", protection: .userPresence)   // made on first use
let signature = try await vault.sign(challenge, with: "device", reason: "Confirm the payment")
```

Asking for an existing key with another protection throws, so a key made without a prompt is never taken for one
that has it.

P-256 with SHA-256, made with CryptoKit in the Secure Enclave. The keychain holds a blob that only this Secure
Enclave can use; the private key cannot be read by anyone, the app included.

## Run the demo

```bash
Demo/run.sh             # store, replace, list, sign, remove
Demo/run.sh --face-id   # also reads a protected value with a simulated face
```

It uses the real keychain of an iOS Simulator and needs Xcode with an iPhone simulator, but no developer account.
A simulator that was off is shut down again afterwards. Output with `--face-id`:

```
stored: Optional(vault_demo.Session(user: "mali", refreshToken: "two"))
names: ["session"]
signature valid: true
same key again: true
before Face ID, locked: true
guarded: Optional(vault_demo.Session(user: "mali", refreshToken: "three"))
after Face ID, locked: false
after lock(), locked: true
after removeAll: []
```

## Install

Add `https://github.com/kasidit-wansudon/ios-keychain-vault`, branch `main`, in Xcode and import `KeychainVault`.
iOS 16 or macOS 13, Swift 6. There are no tagged versions yet. The app needs:

- `NSFaceIDUsageDescription` in its Info.plist, otherwise iOS ends it at the first Face ID prompt.
- On the Mac: a signature with a keychain access group. An unsigned program gets `missingEntitlement`, because
  the vault does not fall back to the old file keychain, which ignores protection.

## Tests

```bash
swift test
```

The tests replace the keychain and the person in front of the phone with fakes: concurrent reads, cancelled
prompts, a lock in the middle of a prompt or of a read, another process writing at the same moment, a failing change
of protection. One test signs with the Secure Enclave of the Mac, if it has one.

The package has not run on a physical device. **Not** tested, because it needs one, a second app or an iCloud account:

- losing a `.currentBiometry` value after a new face or finger was enrolled. The Simulator hands out protected
  items without checking; it shows the prompt only because the vault asks for it.
- signing keys with `.userPresence` or `.currentBiometry`, which the Simulator cannot make.
- access groups between two apps, and iCloud sync between two devices.

## Good to know

- Keychain items survive the deletion of the app. Call `removeAll()` at the first start if that is not wanted.
- Without `accessGroup:` the system searches all groups of the app. Give a shared vault its own service name.
- When an update of your app gives a key a stricter protection, the stored item keeps the old one until the next
  `store`.
- The vault protects values at rest. Once your code holds one, it is ordinary memory.

MIT license.

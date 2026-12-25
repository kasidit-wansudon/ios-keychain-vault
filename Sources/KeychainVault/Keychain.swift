import Foundation
import Security

typealias Attributes = [CFString: Any]

/// The four functions of Keychain Services, so that tests can stand in for the system.
protocol Keychain: Sendable {
    func add(_ item: Attributes) -> OSStatus
    func find(_ query: Attributes) -> (OSStatus, Any?)
    func update(_ query: Attributes, to changes: Attributes) -> OSStatus
    func delete(_ query: Attributes) -> OSStatus
}

struct SystemKeychain: Keychain {
    func add(_ item: Attributes) -> OSStatus { SecItemAdd(item as CFDictionary, nil) }

    func find(_ query: Attributes) -> (OSStatus, Any?) {
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        return (status, result)
    }

    func update(_ query: Attributes, to changes: Attributes) -> OSStatus {
        SecItemUpdate(query as CFDictionary, changes as CFDictionary)
    }

    func delete(_ query: Attributes) -> OSStatus { SecItemDelete(query as CFDictionary) }
}

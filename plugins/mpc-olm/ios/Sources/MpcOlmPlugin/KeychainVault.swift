import Foundation
import Security

/// Keychain vault for the SQLCipher key and the vodozemac pickle key only.
/// Accessibility is `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` (not in backups).
final class KeychainVault: KeyVault {
    private let service = "com.gmonteiromenezes.myprivatechat.olm.probe"
    private let dbKeyAccount = "olm.probe.db_key"
    private let pickleKeyAccount = "olm.probe.pickle_key"
    private let keyLength = 32

    func peekDbKey() throws -> Data? {
        try get(account: dbKeyAccount)
    }

    func peekPickleKey() throws -> Data? {
        try get(account: pickleKeyAccount)
    }

    func getOrCreateDbKey() throws -> Data {
        try getOrCreate(account: dbKeyAccount)
    }

    func getOrCreatePickleKey() throws -> Data {
        try getOrCreate(account: pickleKeyAccount)
    }

    /// Drop leftover #6 SecureStore items (`olm.probe.*` pickles). Current vault
    /// keys (`olm.probe.db_key` / `olm.probe.pickle_key`) stay unless they are
    /// the wrong length (the #6 pickle_key was ciphertext, not 32 bytes).
    func discardLegacyProbeItems() throws {
        let leftoverAccounts = [
            "olm.probe.alice.account",
            "olm.probe.bob.account",
            "olm.probe.alice.session",
            "olm.probe.bob.session",
            "olm.probe.seen_sessions"
        ]
        for account in leftoverAccounts {
            try deleteAccount(account)
        }
        if let pickle = try get(account: pickleKeyAccount), pickle.count != keyLength {
            try deleteAccount(pickleKeyAccount)
        }
        if let dbKey = try get(account: dbKeyAccount), dbKey.count != keyLength {
            try deleteAccount(dbKeyAccount)
        }
    }

    func wipe() throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service
        ]
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw StoreError.DeleteFailed
        }
    }

    private func getOrCreate(account: String) throws -> Data {
        if let existing = try get(account: account) {
            return existing
        }
        var key = try randomKey()
        defer { key.resetBytes(in: 0..<key.count) }
        do {
            try put(account: account, value: key)
        } catch {
            if let raced = try get(account: account) {
                return raced
            }
            throw error
        }
        return Data(key)
    }

    private func randomKey() throws -> Data {
        var bytes = Data(count: keyLength)
        let status = bytes.withUnsafeMutableBytes { raw in
            guard let base = raw.baseAddress else {
                return errSecParam
            }
            return SecRandomCopyBytes(kSecRandomDefault, keyLength, base)
        }
        guard status == errSecSuccess else {
            throw StoreError.WriteFailed
        }
        return bytes
    }

    private func put(account: String, value: Data) throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
        let attributes: [String: Any] = [
            kSecValueData as String: value,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            kSecAttrSynchronizable as String: false
        ]
        let updateStatus = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
        if updateStatus == errSecSuccess {
            return
        }
        if updateStatus != errSecItemNotFound {
            throw StoreError.WriteFailed
        }
        var addQuery = query
        attributes.forEach { addQuery[$0.key] = $0.value }
        let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
        if addStatus == errSecSuccess {
            return
        }
        if addStatus == errSecDuplicateItem {
            let retry = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
            guard retry == errSecSuccess else {
                throw StoreError.WriteFailed
            }
            return
        }
        throw StoreError.WriteFailed
    }

    private func deleteAccount(_ account: String) throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw StoreError.DeleteFailed
        }
    }

    private func get(account: String) throws -> Data? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound {
            return nil
        }
        guard status == errSecSuccess, var data = result as? Data else {
            throw StoreError.ReadFailed
        }
        defer { data.resetBytes(in: 0..<data.count) }
        return Data(data)
    }
}

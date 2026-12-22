import Foundation
import os
import Security

/// Copy of a connection's credentials in the file-based System keychain, for On-Demand starts
/// without the app (SPEC 5.4). Only this extension is on the item's ACL; macOS offers no other way
/// to restrict an item in that keychain, hence the deprecated SecAccess APIs.
nonisolated enum OnDemandStore {
    private static let service = "dev.seunig.FactorVPN.ondemand"
    private static let logger = Logger(subsystem: Identifiers.logSubsystem, category: "ondemand")

    struct Record: Sendable {
        var request: SessionRequest
        var ownerUserID: uid_t
    }

    enum StoreError: Error, Equatable {
        case keychain(OSStatus)
        case accessCreation(OSStatus)
        case corrupt
    }

    private static func baseQuery(_ connectionID: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: connectionID,
            kSecUseDataProtectionKeychain as String: false,
        ]
    }

    private static func systemKeychain() throws(StoreError) -> SecKeychain {
        var keychain: SecKeychain?
        let status = SecKeychainOpen("/Library/Keychains/System.keychain", &keychain)
        guard status == errSecSuccess, let keychain else { throw .keychain(status) }
        return keychain
    }

    static func save(_ request: SessionRequest, payload: Data, ownerUserID: uid_t) throws(StoreError) {
        var trusted: SecTrustedApplication?
        var status = SecTrustedApplicationCreateFromPath(nil, &trusted)
        guard status == errSecSuccess, let trusted else { throw .accessCreation(status) }
        var access: SecAccess?
        status = SecAccessCreate("FactorVPN On-Demand" as CFString, [trusted] as CFArray, &access)
        guard status == errSecSuccess, let access else { throw .accessCreation(status) }
        guard let attribute = try? OnDemandRecord.attribute(ownerUserID: ownerUserID),
              let content = try? OnDemandRecord.encode(request, payload: payload) else { throw .corrupt }

        let keychain = try systemKeychain()
        try delete(request.connectionID)
        var query = baseQuery(request.connectionID)
        query[kSecUseKeychain as String] = keychain
        query[kSecAttrAccess as String] = access
        query[kSecAttrLabel as String] = "FactorVPN On-Demand"
        query[kSecAttrGeneric as String] = attribute
        defer { content.wipe() }
        status = content.withNoCopyData {
            query[kSecValueData as String] = $0
            defer { query[kSecValueData as String] = nil }
            return SecItemAdd(query as CFDictionary, nil)
        }
        guard status == errSecSuccess else { throw .keychain(status) }
        logger.notice("On-Demand-Kopie gespeichert")
    }

    /// Owner of a copy, nil if there is none; reading attributes needs no ACL decision.
    static func owner(_ connectionID: String) throws(StoreError) -> uid_t? {
        guard let attribute = try attribute(connectionID) else { return nil }
        guard let owner = OnDemandRecord.owner(inAttribute: attribute) else { throw .corrupt }
        return owner
    }

    private static func attribute(_ connectionID: String) throws(StoreError) -> Data? {
        var query = baseQuery(connectionID)
        query[kSecMatchSearchList as String] = [try systemKeychain()]
        query[kSecReturnAttributes as String] = true
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess else { throw .keychain(status) }
        guard let attributes = result as? [String: Any], let data = attributes[kSecAttrGeneric as String] as? Data else { throw .corrupt }
        return data
    }

    /// Copies of every user, without secrets. An unreadable record still counts as someone's copy.
    static func allCopies() throws(StoreError) -> [(connectionID: String, ownerUserID: uid_t?)] {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecUseDataProtectionKeychain as String: false,
            kSecMatchSearchList as String: [try systemKeychain()],
            kSecMatchLimit as String: kSecMatchLimitAll,
            kSecReturnAttributes as String: true,
        ]
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return [] }
        guard status == errSecSuccess, let items = result as? [[String: Any]] else { throw .keychain(status) }
        return items.compactMap { item in
            guard let id = item[kSecAttrAccount as String] as? String else { return nil }
            return (id, (item[kSecAttrGeneric as String] as? Data).flatMap(OnDemandRecord.owner))
        }
    }

    static func deleteAll() throws(StoreError) {
        for copy in try allCopies() { try delete(copy.connectionID) }
    }

    static func load(_ connectionID: String) throws(StoreError) -> (Record, SessionSecrets)? {
        try read(connectionID) { record, payload throws(StoreError) in
            guard let fields = try? SecretPayload.decode(payload) else { throw .corrupt }
            return (record, SessionSecrets(fields))
        }
    }

    /// `body` gets the secrets in the buffer the keychain returned, which is overwritten afterwards.
    private static func read<R>(_ connectionID: String, _ body: (Record, Data) throws(StoreError) -> R) throws(StoreError) -> R? {
        guard let attribute = try attribute(connectionID) else { return nil }
        guard let owner = OnDemandRecord.owner(inAttribute: attribute) else { throw .corrupt }
        var query = baseQuery(connectionID)
        query[kSecMatchSearchList as String] = [try systemKeychain()]
        query[kSecReturnData as String] = true
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let result, CFGetTypeID(result) == CFDataGetTypeID() else { throw .keychain(status) }
        let content = unsafeDowncast(result, to: CFData.self)
        let length = CFDataGetLength(content)
        guard length > 0, let bytes = UnsafeMutableRawPointer(mutating: CFDataGetBytePtr(content)) else { throw .corrupt }
        // The keychain hands over a copy of its own that nobody else uses.
        // Security.framework may leave decrypted buffers of its own in freed memory; there is no API to clear those.
        defer { memset_s(bytes, length, 0, length) }
        let data = Data(bytesNoCopy: bytes, count: length, deallocator: .custom { _, _ in _ = content })
        guard let (request, payload) = OnDemandRecord.decode(data, attribute: attribute) else { throw .corrupt }
        return try body(Record(request: request, ownerUserID: owner), payload)
    }

    /// Rewrites copies of version 1.0, whose attributes show user name and server to everyone.
    static func migrateLegacyCopies() {
        for copy in (try? allCopies()) ?? [] {
            do throws(StoreError) {
                guard let attribute = try attribute(copy.connectionID), OnDemandRecord.isLegacy(attribute: attribute) else { continue }
                let done: Void? = try read(copy.connectionID) { record, payload throws(StoreError) in
                    try save(record.request, payload: payload, ownerUserID: record.ownerUserID)
                }
                guard done != nil else { continue }
                logger.notice("On-Demand-Kopie in das neue Format überführt")
            } catch {
                logger.error("On-Demand-Kopie nicht überführt: \(String(describing: error), privacy: .public)")
            }
        }
    }

    static func delete(_ connectionID: String) throws(StoreError) {
        var query = baseQuery(connectionID)
        query[kSecMatchSearchList as String] = [try systemKeychain()]
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw .keychain(status) }
        if status == errSecSuccess { logger.notice("On-Demand-Kopie gelöscht") }
    }
}

import Foundation
import LocalAuthentication
import Security

/// Non-secret settings of a saved connection. They live in the attributes of its keychain item, so
/// the stage is derived from the item and not from UserDefaults (SPEC 5.3).
nonisolated struct ConnectionSettings: Codable, Sendable, Equatable {
    var username: String
    var authMode: AuthMode
    var totp = TOTPParameters()
    var policy: CredentialPolicy
    var allowCompatibilityCiphers = false

    func sessionRequest(connectionID: String) -> SessionRequest {
        SessionRequest(connectionID: connectionID, username: username, authMode: authMode, totp: totp,
                       policy: policy, allowCompatibilityCiphers: allowCompatibilityCiphers)
    }
}

/// One Data-Protection keychain item per connection with profile, password, TOTP secret and key
/// passphrase (SPEC 5.1), so one prompt is enough. The non-secret settings sit in a second,
/// unprotected item: macOS asks for authentication even to read the attributes of a protected item.
/// Calls may block for Touch ID; never call them on the main actor.
nonisolated enum CredentialStore {
    private static let service = "dev.seunig.FactorVPN.connection"
    private static let settingsService = "dev.seunig.FactorVPN.connection.settings"

    enum StoreError: Error, Equatable {
        case notFound
        case cancelled
        case keychain(OSStatus)
        case accessControl
        case corrupt
    }

    private static func baseQuery(_ connectionID: String, service: String = service) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: connectionID,
            kSecUseDataProtectionKeychain as String: true,
            kSecAttrSynchronizable as String: false,
        ]
    }

    /// `context` must already be authenticated when replacing a protected item.
    static func save(connectionID: String, name: String, settings: ConnectionSettings, secrets: Data,
                     context: LAContext? = nil) throws(StoreError) {
        guard let encoded = try? JSONEncoder().encode(settings) else { throw .corrupt }
        var item = baseQuery(connectionID)
        item[kSecAttrLabel as String] = name
        item[kSecValueData as String] = secrets
        switch settings.policy {
        case .never:
            item[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        case .onConnect, .always:
            // .userPresence, not .biometryCurrentSet: the password must always work (SPEC 5.2).
            guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                                                               .userPresence, nil) else { throw .accessControl }
            item[kSecAttrAccessControl as String] = access
        }
        if let context { item[kSecUseAuthenticationContext as String] = context }
        var meta = baseQuery(connectionID, service: settingsService)
        meta[kSecAttrLabel as String] = name
        meta[kSecValueData as String] = encoded
        meta[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        // A new protection class needs a new item; SecItemUpdate cannot change it.
        try delete(connectionID)
        var status = SecItemAdd(item as CFDictionary, nil)
        guard status == errSecSuccess else { throw .keychain(status) }
        status = SecItemAdd(meta as CFDictionary, nil)
        guard status == errSecSuccess else { throw .keychain(status) }
    }

    /// Never asks for authentication. The stage comes from the protection of the secrets item
    /// (SPEC 5.3), so editing the settings item cannot lower it to "never".
    static func settings(_ connectionID: String) throws(StoreError) -> ConnectionSettings {
        var query = baseQuery(connectionID, service: settingsService)
        query[kSecReturnData as String] = true
        var result: CFTypeRef?
        var status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { throw .notFound }
        guard status == errSecSuccess, let data = result as? Data else { throw .keychain(status) }
        guard var settings = try? JSONDecoder().decode(ConnectionSettings.self, from: data) else { throw .corrupt }

        var probe = baseQuery(connectionID)
        probe[kSecReturnAttributes as String] = true
        let context = LAContext()
        context.interactionNotAllowed = true
        probe[kSecUseAuthenticationContext as String] = context
        result = nil
        status = SecItemCopyMatching(probe as CFDictionary, &result)
        let unprotected: Bool
        switch status {
        case errSecSuccess:
            let accessible = (result as? [String: Any])?[kSecAttrAccessible as String] as? String
            unprotected = accessible == (kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly as String)
        case errSecInteractionNotAllowed:
            unprotected = false // would need authentication: protected
        case errSecItemNotFound:
            throw .notFound
        default:
            throw .keychain(status)
        }
        if unprotected { settings.policy = .never } else if settings.policy == .never { settings.policy = .onConnect }
        return settings
    }

    /// Reads the secrets; for "onConnect" and "always" this shows Touch ID or the password prompt.
    static func secrets(_ connectionID: String, reason: String, context: LAContext = LAContext()) throws(StoreError) -> Data {
        context.localizedReason = reason
        var query = baseQuery(connectionID)
        query[kSecReturnData as String] = true
        query[kSecUseAuthenticationContext as String] = context
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        switch status {
        case errSecSuccess:
            guard let data = result as? Data else { throw .corrupt }
            return data
        case errSecItemNotFound: throw .notFound
        case errSecUserCanceled, errSecAuthFailed: throw .cancelled
        default: throw .keychain(status)
        }
    }

    /// Settings and secrets in one call, for use off the main actor.
    static func load(_ connectionID: String, reason: String, requiring policy: CredentialPolicy? = nil)
        -> Result<(ConnectionSettings, Data), StoreError> {
        do throws(StoreError) {
            let settings = try settings(connectionID)
            if let policy, settings.policy != policy { return .failure(.accessControl) }
            return .success((settings, try secrets(connectionID, reason: reason)))
        } catch {
            return .failure(error)
        }
    }

    static func delete(_ connectionID: String) throws(StoreError) {
        for query in [baseQuery(connectionID), baseQuery(connectionID, service: settingsService)] {
            let status = SecItemDelete(query as CFDictionary)
            guard status == errSecSuccess || status == errSecItemNotFound else { throw .keychain(status) }
        }
    }

    /// Changing the stage needs authentication and recreates the item (SPEC 5.2). `context` must
    /// already be authenticated, so a protected item is read without a second prompt.
    static func changePolicy(_ connectionID: String, name: String, to policy: CredentialPolicy,
                             context: LAContext) throws(StoreError) {
        var settings = try settings(connectionID)
        let secrets = try secrets(connectionID, reason: String(localized: "Die Abfragestufe der Verbindung ändern"), context: context)
        settings.policy = policy
        try save(connectionID: connectionID, name: name, settings: settings, secrets: secrets, context: context)
    }
}

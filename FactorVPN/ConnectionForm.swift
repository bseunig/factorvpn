import Foundation

/// What the import and the editor collect. The secret fields live only as long as the form;
/// in the editor, empty secret fields keep what is stored (SPEC 5.1: stored secrets are never shown).
struct ConnectionForm: Equatable {
    var name = ""
    var symbol = ConnectionSymbol.defaultName
    var username = ""
    var password = ""
    var totpText = ""
    var totpParameters = TOTPParameters()
    var authMode: AuthMode = .passwordCode
    var policy: CredentialPolicy = .onConnect
    var allowCompatibilityCiphers = false
    var keyPassphrase = ""
    var needsKeyPassphrase = false
    var hasStoredSecrets = false

    init() {}

    init(settings: ConnectionSettings) {
        name = settings.name
        symbol = settings.symbol
        username = settings.username
        authMode = settings.authMode
        totpParameters = settings.totp
        policy = settings.policy
        allowCompatibilityCiphers = settings.allowCompatibilityCiphers
        hasStoredSecrets = true
    }

    var parsedTOTP: Result<TOTPInput.Parsed, TOTPInput.Problem> {
        Result { () throws(TOTPInput.Problem) in try TOTPInput.parse(totpText, parameters: totpParameters) }
    }

    var totpIsUsable: Bool {
        if case .success = parsedTOTP { return true }
        return hasStoredSecrets && totpText.isEmpty
    }

    var isComplete: Bool {
        guard !name.trimmingCharacters(in: .whitespaces).isEmpty else { return false }
        if authMode.usesPassword {
            guard !username.isEmpty, !password.isEmpty || hasStoredSecrets else { return false }
        }
        if authMode.usesTOTP, !totpIsUsable { return false }
        if needsKeyPassphrase, keyPassphrase.isEmpty, !hasStoredSecrets { return false }
        return true
    }

    var changesSecrets: Bool { !password.isEmpty || !totpText.isEmpty || !keyPassphrase.isEmpty }

    func settings(summary: ProfileSummary, base: ConnectionSettings? = nil) -> ConnectionSettings {
        var settings = base ?? ConnectionSettings(username: username, authMode: authMode, policy: policy)
        settings.name = name.trimmingCharacters(in: .whitespaces)
        settings.symbol = symbol
        settings.username = authMode.usesPassword ? username : ""
        settings.authMode = authMode
        settings.policy = policy
        settings.allowCompatibilityCiphers = allowCompatibilityCiphers
        settings.summary = summary
        if case .success(let parsed) = parsedTOTP { settings.totp = parsed.parameters } else { settings.totp = totpParameters }
        return settings
    }

    /// New values only; fields left empty are not part of the result.
    func secretFields(profile: String?) -> [SecretPayload.Field: Data] {
        var fields: [SecretPayload.Field: Data] = [:]
        if let profile { fields[.profile] = Data(profile.utf8) }
        if authMode.usesPassword, !password.isEmpty { fields[.password] = Data(password.utf8) }
        if authMode.usesTOTP, case .success(let parsed) = parsedTOTP {
            fields[.totpSecret] = Data(parsed.base32.utf8)
        }
        if !keyPassphrase.isEmpty { fields[.keyPassphrase] = Data(keyPassphrase.utf8) }
        return fields
    }

    mutating func clearSecrets() {
        password = ""
        totpText = ""
        keyPassphrase = ""
    }
}

nonisolated extension SecretPayload {
    /// Replaces fields of a stored payload; `remove` drops fields the auth mode no longer uses.
    static func merge(_ stored: Data, with changes: [Field: Data], remove: Set<Field> = []) -> Data? {
        guard let decoded = try? decode(stored) else { return nil }
        var fields: [Field: Data] = [:]
        for (field, bytes) in decoded where !remove.contains(field) {
            fields[field] = bytes.withUnsafeBytes { Data($0) }
            bytes.wipe()
        }
        for (field, data) in changes { fields[field] = data }
        return encode(fields)
    }
}

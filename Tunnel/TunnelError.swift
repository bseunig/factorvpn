import Foundation

/// Reasons the extension gives to the system and, through it, to the app.
nonisolated enum TunnelError: Error, LocalizedError, CustomNSError, Equatable {
    case noValidToken
    case sessionOfOtherUser
    case missingTOTPSecret
    case invalidTOTPSecret
    case profileRejected(String)
    case credentialsRejected(String)
    /// `retried`: the one extra attempt in the next code window was rejected as well.
    case authenticationFailed(retried: Bool)
    case connectionFailed(String)
    case networkSettingsFailed(String)
    case connectionTimeout
    /// Stage "Immer": the connection was lost and the app has to ask again (SPEC 5.2).
    case reauthenticationRequired
    /// Two rejected codes; On-Demand must not keep trying (SPEC 4.4).
    case authenticationLockedOut
    /// Lost while "Automatisch neu verbinden" is off.
    case connectionLost
    /// The owner logged out while "Beim Abmelden trennen" is on.
    case loggedOut

    static let errorDomain = TunnelErrorCode.domain

    var errorCode: Int {
        switch self {
        case .noValidToken: TunnelErrorCode.noValidToken
        case .sessionOfOtherUser: 2
        case .missingTOTPSecret: 3
        case .invalidTOTPSecret: 4
        case .profileRejected: 5
        case .credentialsRejected: 6
        case .authenticationFailed: TunnelErrorCode.authenticationFailed
        case .connectionFailed: 8
        case .networkSettingsFailed: 9
        case .connectionTimeout: 11
        case .reauthenticationRequired: TunnelErrorCode.reauthenticationRequired
        case .authenticationLockedOut: TunnelErrorCode.authenticationLockedOut
        case .connectionLost: 13
        case .loggedOut: 14
        }
    }

    var errorDescription: String? {
        switch self {
        case .noValidToken:
            String(localized: "Verbindungen werden über die App FactorVPN gestartet.")
        case .sessionOfOtherUser:
            String(localized: "Ein anderer Benutzer dieses Macs ist bereits verbunden.")
        case .missingTOTPSecret:
            String(localized: "Für diese Anmeldeart fehlt das TOTP-Secret.")
        case .invalidTOTPSecret:
            String(localized: "Das TOTP-Secret ist ungültig.")
        case .profileRejected(let reason):
            String(localized: "Das Profil wurde abgelehnt: \(reason)")
        case .credentialsRejected(let reason):
            String(localized: "Die Zugangsdaten wurden nicht angenommen: \(reason)")
        case .authenticationFailed(retried: true):
            String(localized: "Der Server hat die Anmeldung zweimal abgelehnt, auch mit einem neuen Code. Um eine Sperre des Kontos zu vermeiden, wird es nicht weiter versucht. Prüfen Sie Passwort und TOTP-Secret und ob die Uhrzeit dieses Macs stimmt.")
        case .authenticationFailed(retried: false):
            String(localized: "Der Server hat die Anmeldung abgelehnt.")
        case .connectionFailed(let reason):
            String(localized: "Verbindung fehlgeschlagen: \(reason)")
        case .networkSettingsFailed(let reason):
            String(localized: "Die Netzwerkeinstellungen ließen sich nicht setzen: \(reason)")
        case .connectionTimeout:
            String(localized: "Der Server antwortet nicht.")
        case .reauthenticationRequired:
            String(localized: "Die Verbindung wurde unterbrochen. Für diese Verbindung ist zum Neuverbinden eine Anmeldung nötig.")
        case .authenticationLockedOut:
            String(localized: "Die Anmeldung wurde zuletzt abgelehnt. Bitte in FactorVPN neu verbinden.")
        case .connectionLost:
            String(localized: "Die Verbindung wurde unterbrochen. Automatisches Neuverbinden ist ausgeschaltet.")
        case .loggedOut:
            String(localized: "Die Verbindung wurde beim Abmelden getrennt.")
        }
    }

    /// For the system log: the texts of the core may name servers, addresses or parts of the profile.
    var logText: String {
        switch self {
        case .profileRejected, .credentialsRejected, .connectionFailed, .networkSettingsFailed: "Fehler \(errorCode)"
        default: errorDescription ?? "Fehler \(errorCode)"
        }
    }

    static func logText(of error: any Error) -> String {
        if let error = error as? TunnelError { return error.logText }
        let error = error as NSError
        return "\(error.domain) \(error.code)"
    }

    var errorUserInfo: [String: Any] {
        [NSLocalizedDescriptionKey: errorDescription ?? ""]
    }
}

import Foundation

/// Reasons the extension gives to the system and, through it, to the app.
nonisolated enum TunnelError: Error, LocalizedError, CustomNSError {
    case noValidToken
    case sessionOfOtherUser
    case missingTOTPSecret
    case invalidTOTPSecret
    case profileRejected(String)
    case credentialsRejected(String)
    case authenticationFailed
    case connectionFailed(String)
    case networkSettingsFailed(String)

    static let errorDomain = "dev.seunig.FactorVPN.Tunnel"

    var errorCode: Int {
        switch self {
        case .noValidToken: 1
        case .sessionOfOtherUser: 2
        case .missingTOTPSecret: 3
        case .invalidTOTPSecret: 4
        case .profileRejected: 5
        case .credentialsRejected: 6
        case .authenticationFailed: 7
        case .connectionFailed: 8
        case .networkSettingsFailed: 9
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
        case .authenticationFailed:
            String(localized: "Der Server hat die Anmeldung abgelehnt.")
        case .connectionFailed(let reason):
            String(localized: "Verbindung fehlgeschlagen: \(reason)")
        case .networkSettingsFailed(let reason):
            String(localized: "Die Netzwerkeinstellungen ließen sich nicht setzen: \(reason)")
        }
    }

    var errorUserInfo: [String: Any] {
        [NSLocalizedDescriptionKey: errorDescription ?? ""]
    }
}

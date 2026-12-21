import NetworkExtension
import SwiftUI

extension CredentialPolicy {
    var text: String {
        switch self {
        case .never: String(localized: "Keine Abfrage")
        case .onConnect: String(localized: "Beim Verbinden")
        case .always: String(localized: "Immer")
        }
    }

    var explanation: String {
        switch self {
        case .never: String(localized: "Verbindet ohne Nachfrage. Nötig für On-Demand.")
        case .onConnect: String(localized: "Touch ID oder Passwort beim Verbinden; Neuverbinden nach Ruhezustand oder Netzwechsel ohne Nachfrage.")
        case .always: String(localized: "Touch ID oder Passwort auch nach Ruhezustand, Netzwechsel oder Abbruch.")
        }
    }
}

extension SettingsGuard.UnlockDuration {
    var text: String {
        switch self {
        case .immediately: String(localized: "Sofort wieder sperren")
        case .oneMinute: String(localized: "1 Minute")
        case .fiveMinutes: String(localized: "5 Minuten")
        case .fifteenMinutes: String(localized: "15 Minuten")
        }
    }
}

extension SystemExtensionController.State {
    var text: String {
        switch self {
        case .unknown: String(localized: "Nicht aktiv")
        case .requesting: String(localized: "Anfrage läuft …")
        case .needsApproval: String(localized: "Wartet auf Ihre Freigabe in den Systemeinstellungen")
        case .active: String(localized: "Aktiv")
        case .willCompleteAfterReboot: String(localized: "Wirksam nach einem Neustart")
        case .deactivated: String(localized: "Deaktiviert")
        case .failed(let message): String(localized: "Abgelehnt oder fehlgeschlagen: \(message)")
        }
    }
}

extension AuthMode {
    var text: String {
        switch self {
        case .passwordOnly: String(localized: "Nur Passwort")
        case .passwordCode: String(localized: "Passwort + Code")
        case .codePassword: String(localized: "Code + Passwort")
        case .staticChallenge: String(localized: "Passwort, Code als Antwort (Static Challenge)")
        case .certificateOnly: String(localized: "Nur Zertifikat")
        }
    }
}

extension RoutingMode {
    var text: String {
        switch self {
        case .serverDefault: String(localized: "Wie vom Server vorgegeben")
        case .allTraffic: String(localized: "Gesamter Verkehr durch das VPN")
        case .serverRoutesOnly: String(localized: "Nur Routen des Servers")
        }
    }
}

extension OnDemandSettings.Mode {
    var text: String {
        switch self {
        case .always: String(localized: "Immer")
        case .onlyNetworks: String(localized: "Nur in bestimmten WLANs")
        case .exceptNetworks: String(localized: "Außer in vertrauten WLANs")
        }
    }
}

extension AppSettings.SleepBehavior {
    var text: String {
        switch self {
        case .reconnect: String(localized: "Wieder verbinden")
        case .stayDisconnected: String(localized: "Getrennt lassen")
        }
    }
}

extension AppSettings.LogLevel {
    var text: String {
        switch self {
        case .standard: String(localized: "Standard")
        case .verbose: String(localized: "Ausführlich (mit Meldungen von OpenVPN)")
        }
    }
}

extension ConnectionState {
    var text: String {
        switch self {
        case .disconnected: String(localized: "Getrennt")
        case .connecting: String(localized: "Verbindet …")
        case .connected: String(localized: "Verbunden")
        case .reconnecting: String(localized: "Verbindet erneut …")
        case .disconnecting: String(localized: "Trennt …")
        case .failed: String(localized: "Fehler")
        }
    }

    var symbol: String {
        switch self {
        case .disconnected: "circle"
        case .connecting, .reconnecting, .disconnecting: "circle.dotted.circle"
        case .connected: "checkmark.circle.fill"
        case .failed: "exclamationmark.triangle.fill"
        }
    }

    /// Menu bar: one shape per state, not only a color (SPEC 8.1, 8.5).
    var menuBarSymbol: String {
        switch self {
        case .disconnected: "shield"
        case .connecting, .reconnecting, .disconnecting: "shield.lefthalf.filled"
        case .connected: "checkmark.shield.fill"
        case .failed: "exclamationmark.shield.fill"
        }
    }

    var tint: Color {
        switch self {
        case .connected: .green
        case .failed: .orange
        case .connecting, .reconnecting, .disconnecting: .accentColor
        case .disconnected: .secondary
        }
    }

    var isBusy: Bool { self == .connecting || self == .reconnecting || self == .disconnecting }
    var isUp: Bool { self == .connected || self == .connecting || self == .reconnecting }
}

extension ConnectionSymbol {
    /// What VoiceOver reads instead of the SF Symbol name.
    static func title(_ name: String) -> String {
        switch name {
        case "network.badge.shield.half.filled": String(localized: "Netzwerk mit Schild")
        case "building.2": String(localized: "Gebäude")
        case "house": String(localized: "Haus")
        case "briefcase": String(localized: "Aktentasche")
        case "server.rack": String(localized: "Server")
        case "globe.europe.africa": String(localized: "Globus")
        case "lock.shield": String(localized: "Schloss mit Schild")
        case "cloud": String(localized: "Wolke")
        case "antenna.radiowaves.left.and.right": String(localized: "Antenne")
        case "graduationcap": String(localized: "Doktorhut")
        default: String(localized: "Symbol")
        }
    }
}

/// Symbol and text together; the color only repeats what both already say.
struct ConnectionStateLabel: View {
    let state: ConnectionState
    /// Selected list rows: a green symbol on the accent color is hard to see.
    @Environment(\.backgroundProminence) private var prominence
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        Label {
            Text(state.text)
        } icon: {
            Image(systemName: state.symbol)
                .foregroundStyle(prominence == .increased ? AnyShapeStyle(.primary) : AnyShapeStyle(state.tint))
                .symbolEffect(.pulse, isActive: state.isBusy && !reduceMotion)
        }
        .accessibilityElement(children: .combine)
    }
}

enum Format {
    static func bytes(_ value: Int64) -> String {
        ByteCountFormatter.string(fromByteCount: value, countStyle: .binary)
    }

    static func duration(since date: Date, now: Date = .now) -> String {
        let formatter = DateComponentsFormatter()
        formatter.allowedUnits = [.hour, .minute, .second]
        formatter.zeroFormattingBehavior = .pad
        formatter.unitsStyle = .positional
        return formatter.string(from: max(0, now.timeIntervalSince(date))) ?? ""
    }

    static func remote(_ remote: RemoteChoice) -> String {
        "\(remote.host):\(remote.port) (\(remote.proto.uppercased()))"
    }
}

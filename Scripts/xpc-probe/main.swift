// Test client for the extension's XPC service. Built and signed in several variants by
// Scripts/xpc-probe.sh to show that only the correctly signed app is accepted (SPEC 5.5).
//   probe [ping|oversized|oversized-secrets|status|foreign-copy CONNECTION-ID|diagnostics]
// Exit codes: 0 accepted/expected, 1 rejected, 2 error, 3 unexpected answer.
import Foundation

let arguments = Array(CommandLine.arguments.dropFirst())
let mode = arguments.first ?? "ping"
guard let client = Bundle(path: "/Applications/FactorVPN.app").flatMap({ XPCClient.forEmbeddedExtension(appBundle: $0) }) else {
    print("FEHLER: Dienstname nicht gefunden")
    exit(2)
}

func finish(_ ok: Bool, _ text: String) -> Never {
    print(ok ? "ERWARTET: \(text)" : "UNERWARTET: \(text)")
    exit(ok ? 0 : 3)
}

do {
    switch mode {
    case "ping":
        guard case .pong(let info) = try await client.send(.ping) else { finish(false, "keine Pong-Antwort") }
        print("ANGENOMMEN: Extension-Build \(info.extensionBuild), Benutzer-ID \(info.peerUserID)")
        exit(0)

    case "oversized":
        // A valid ping padded beyond the limit: must be refused before decoding.
        var payload = try XPCCodec.encode(XPCRequest.ping)
        payload.append(Data(repeating: 0x20, count: XPCWire.maxMessageSize))
        do {
            _ = try await client.sendEncoded(payload, secrets: nil)
            finish(false, "übergroße Nachricht angenommen")
        } catch .remote(.messageTooLarge) {
            finish(true, "übergroße Nachricht abgelehnt")
        }

    case "oversized-secrets":
        let request = SessionRequest(connectionID: "probe", username: "u", authMode: .passwordOnly)
        do {
            _ = try await client.send(.prepareSession(request), secrets: Data(count: XPCWire.maxSecretsSize + 1))
            finish(false, "übergroße Geheimnisse angenommen")
        } catch .remote(.messageTooLarge) {
            finish(true, "übergroße Geheimnisse abgelehnt")
        }

    case "status":
        // Run as another user while a tunnel of the app's user is up.
        guard case .status(let status) = try await client.send(.status) else { finish(false, "keine Statusantwort") }
        let hidden = !status.ownedByCaller && status.vpnIPv4 == nil && status.vpnIPv6 == nil && status.server == nil
            && status.connectionID == nil && status.bytesIn == 0
        finish(hidden, "Zustand \(status.state.rawValue), eigene Sitzung \(status.ownedByCaller), Details verborgen \(hidden)")

    case "foreign-copy":
        let id = arguments.count > 1 ? arguments[1] : "debug"
        var results: [String] = []
        for request in [XPCRequest.onDemandCopyExists(connectionID: id), .deleteOnDemandCopy(connectionID: id)] {
            do {
                let response = try await client.send(request)
                results.append("\(request): \(response)")
            } catch .remote(.notPermitted) {
                results.append("abgelehnt")
            }
        }
        finish(results == ["abgelehnt", "abgelehnt"], "fremde On-Demand-Kopie: \(results.joined(separator: ", "))")

    case "diagnostics":
        guard case .diagnostics(let info) = try await client.send(.diagnostics) else { finish(false, "keine Antwort") }
        print("Übergaben \(info.pendingHandovers), Sitzungen \(info.activeSessions), mit Zugangsdaten \(info.sessionsHoldingSecrets)")
        exit(0)

    default:
        print("FEHLER: unbekannter Modus \(mode)")
        exit(2)
    }
} catch {
    print("ABGEWIESEN: \(error)")
    exit(1)
}

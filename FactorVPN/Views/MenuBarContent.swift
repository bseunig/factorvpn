import AppKit
import SwiftUI

/// SPEC 8.5: quick connect, disconnect, "Code kopieren", open window, settings, quit.
struct MenuBarContent: View {
    let model: AppModel
    @Environment(\.openWindow) private var openWindow
    @Environment(\.openSettings) private var openSettings

    var body: some View {
        Text(statusLine)
        Divider()
        if model.library.connections.isEmpty {
            Text("Keine Verbindungen")
        }
        ForEach(model.library.connections) { connection in
            let state = model.state(of: connection.id)
            Button {
                Task { await model.toggle(connection.id) }
            } label: {
                Label(state.isUp ? String(localized: "„\(connection.name)“ trennen") : String(localized: "Mit „\(connection.name)“ verbinden"),
                      systemImage: state.isUp ? "stop.circle" : connection.settings.symbol)
            }
        }
        let codeConnections = model.library.connections.filter { $0.settings.authMode.usesTOTP }
        if !codeConnections.isEmpty {
            Menu("Code kopieren") {
                ForEach(codeConnections) { connection in
                    Button(connection.name) { Task { await model.copyCode(connection.id) } }
                }
            }
        }
        if model.activeConnectionID != nil {
            Button("Trennen") { model.disconnect() }
        }
        Divider()
        Button("Fenster öffnen") {
            openWindow(id: "main")
            NSApplication.shared.activate()
        }
        Button("Einstellungen …") {
            openSettings()
            NSApplication.shared.activate()
        }
        Divider()
        Button("FactorVPN beenden") { NSApplication.shared.terminate(nil) }
    }

    private var statusLine: String {
        let state = model.overallState
        if model.otherUserSession {
            return String(localized: "\(state.text) – anderer Benutzer")
        }
        if let id = model.activeConnectionID, let name = model.library.connection(id)?.name {
            return "\(state.text) – \(name)"
        }
        return state.text
    }
}

struct MenuBarLabel: View {
    let state: ConnectionState

    var body: some View {
        Image(systemName: state.menuBarSymbol)
            .accessibilityLabel(String(localized: "FactorVPN: \(state.text)"))
    }
}

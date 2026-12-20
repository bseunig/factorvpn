import NetworkExtension
import SwiftUI

/// Stage 1: development status only. The real main window follows in stage 5.
struct ContentView: View {
    let model: AppModel

    var body: some View {
        Form {
            Section("Installation") {
                LabeledContent("Build", value: model.appBuild)
                StatusRow(
                    title: "Ort",
                    text: model.isInApplicationsFolder
                        ? String(localized: "Programme-Ordner")
                        : String(localized: "Nicht im Programme-Ordner"),
                    isOK: model.isInApplicationsFolder
                )
            }
            Section("System Extension") {
                StatusRow(title: "Zustand", text: model.systemExtension.state.text, isOK: model.systemExtension.state == .active)
                HStack {
                    Button("Aktivieren") { model.systemExtension.activate() }
                    Button("Deaktivieren") { model.systemExtension.deactivate() }
                }
            }
            Section("Testtunnel") {
                StatusRow(title: "Status", text: model.vpn.status.text, isOK: model.vpn.status == .connected)
                if let error = model.vpn.lastError {
                    Text(error).foregroundStyle(.secondary)
                }
                HStack {
                    Button("Konfiguration anlegen") { Task { await model.vpn.installTestConfiguration() } }
                    Button("Starten") { model.vpn.startTestTunnel() }
                        .disabled(!model.vpn.hasConfiguration)
                    Button("Stoppen") { model.vpn.stopTestTunnel() }
                        .disabled(!model.vpn.hasConfiguration)
                }
            }
            Section("XPC") {
                if let result = model.xpcResult {
                    Text(result)
                }
                Button("Ping senden") { Task { await model.pingExtension() } }
            }
        }
        .formStyle(.grouped)
        .frame(minWidth: 460, minHeight: 420)
        .task { await model.vpn.load() }
    }
}

/// Status is never shown by colour alone: symbol and text carry the meaning.
private struct StatusRow: View {
    let title: LocalizedStringKey
    let text: String
    let isOK: Bool

    var body: some View {
        LabeledContent(title) {
            Label(text, systemImage: isOK ? "checkmark.circle.fill" : "circle.dashed")
                .foregroundStyle(isOK ? AnyShapeStyle(.green) : AnyShapeStyle(.secondary))
        }
    }
}

extension SystemExtensionController.State {
    var text: String {
        switch self {
        case .unknown: String(localized: "Unbekannt")
        case .requesting: String(localized: "Anfrage läuft …")
        case .needsApproval: String(localized: "Freigabe in den Systemeinstellungen nötig")
        case .active: String(localized: "Aktiv")
        case .willCompleteAfterReboot: String(localized: "Wirksam nach Neustart")
        case .deactivated: String(localized: "Deaktiviert")
        case .failed(let message): String(localized: "Fehler: \(message)")
        }
    }
}

extension NEVPNStatus {
    var text: String {
        switch self {
        case .invalid: String(localized: "Keine Konfiguration")
        case .disconnected: String(localized: "Getrennt")
        case .connecting: String(localized: "Verbindet …")
        case .connected: String(localized: "Verbunden")
        case .reasserting: String(localized: "Verbindet erneut …")
        case .disconnecting: String(localized: "Trennt …")
        @unknown default: String(localized: "Unbekannt")
        }
    }
}

#Preview {
    ContentView(model: AppModel())
}

import NetworkExtension
import SwiftUI
import UniformTypeIdentifiers

/// Development window. The real main window follows in stage 5.
struct ContentView: View {
    @Bindable var model: AppModel
    @State private var isImportingProfile = false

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
            Section("Verbindung (Entwicklung)") {
                LabeledContent("Profil") {
                    HStack {
                        Text(model.form.profileName ?? String(localized: "Keines gewählt"))
                            .foregroundStyle(.secondary)
                        Button("Auswählen …") { isImportingProfile = true }
                    }
                }
                Picker("Anmeldung", selection: $model.form.authMode) {
                    ForEach(AuthMode.allCases, id: \.self) { Text($0.text).tag($0) }
                }
                if model.form.authMode != .certificateOnly {
                    TextField("Benutzername", text: $model.form.username)
                        .textContentType(.username)
                    SecureField("Passwort", text: $model.form.password)
                }
                if model.form.authMode == .passwordCode || model.form.authMode == .codePassword {
                    SecureField("TOTP-Secret", text: $model.form.totpSecret)
                }
                Toggle("Ältere Datenverschlüsselung erlauben", isOn: $model.form.allowCompatibilityCiphers)
                HStack {
                    Button("Verbinden") { Task { await model.connect() } }
                        .disabled(!model.form.isComplete || model.vpn.status == .connected || model.vpn.status == .connecting)
                    Button("Trennen") { model.vpn.disconnect() }
                        .disabled(model.vpn.status == .disconnected || model.vpn.status == .invalid)
                }
            }
            Section("Status") {
                StatusRow(title: "Tunnel", text: model.vpn.status.text, isOK: model.vpn.status == .connected)
                if let error = model.vpn.lastError {
                    Text(error).foregroundStyle(.secondary)
                }
                if let status = model.tunnelStatus, status.ownedByCaller {
                    if let ip = status.vpnIPv4 { LabeledContent("IPv4 im Tunnel", value: ip) }
                    if let ip = status.vpnIPv6 { LabeledContent("IPv6 im Tunnel", value: ip) }
                    if let server = status.server {
                        LabeledContent("Server", value: "\(server) (\(status.serverProtocol ?? "?"))")
                    }
                    if let since = status.connectedSince {
                        LabeledContent("Verbunden seit") { Text(since, style: .relative) }
                    }
                    LabeledContent("Empfangen / gesendet",
                                   value: "\(status.bytesIn.formatted(.byteCount(style: .binary))) / \(status.bytesOut.formatted(.byteCount(style: .binary)))")
                } else if model.tunnelStatus?.state != nil, model.tunnelStatus?.ownedByCaller == false, model.tunnelStatus?.state != .idle {
                    Text("Ein anderer Benutzer dieses Macs ist verbunden.")
                }
                Button("VPN-Konfiguration anlegen") { Task { await model.vpn.installTestConfiguration() } }
                    .disabled(model.vpn.hasConfiguration)
            }
            Section("XPC") {
                if let result = model.xpcResult {
                    Text(result)
                }
                Button("Ping senden") { Task { await model.pingExtension() } }
            }
        }
        .formStyle(.grouped)
        .frame(minWidth: 480, minHeight: 560)
        .fileImporter(isPresented: $isImportingProfile, allowedContentTypes: [.data, .text]) { result in
            loadProfile(result)
        }
        .task { await model.vpn.load() }
        .task { await model.pollStatus() }
        #if DEBUG
        .task { await model.runLaunchEnvironmentActions() }
        #endif
    }

    private func loadProfile(_ result: Result<URL, any Error>) {
        guard case .success(let url) = result else { return }
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        // Profiles are small text files; anything large or binary is not one.
        guard let data = try? Data(contentsOf: url), data.count <= 200 * 1024,
              let text = String(data: data, encoding: .utf8) else {
            model.form.profileName = String(localized: "Datei ist kein Profil")
            model.form.profile = ""
            return
        }
        model.form.profile = text
        model.form.profileName = url.lastPathComponent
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

extension AuthMode {
    var text: String {
        switch self {
        case .passwordOnly: String(localized: "Passwort")
        case .passwordCode: String(localized: "Passwort, dann Code")
        case .codePassword: String(localized: "Code, dann Passwort")
        case .certificateOnly: String(localized: "Nur Zertifikat")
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

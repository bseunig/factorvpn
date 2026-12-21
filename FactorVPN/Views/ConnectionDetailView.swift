import SwiftUI

/// SPEC 8.2: large connect button, status, duration, tunnel IP, server, encryption, data.
struct ConnectionDetailView: View {
    let model: AppModel
    let connection: SavedConnection

    private var state: ConnectionState { model.state(of: connection.id) }
    private var status: TunnelStatus? {
        guard let status = model.displayedTunnelStatus, status.connectionID == connection.id || status.connectionID == nil,
              model.activeConnectionID == connection.id else { return nil }
        return status
    }

    var body: some View {
        Form {
            Section {
                header
            }
            if state.isUp || state == .disconnecting {
                Section("Verbindung") { liveRows }
            }
            Section("Profil") { profileRows }
            if !connection.settings.summary.warnings.isEmpty {
                Section("Hinweise aus dem Import") {
                    ForEach(connection.settings.summary.warnings, id: \.self) { warning in
                        Label(warning, systemImage: "exclamationmark.triangle")
                            .foregroundStyle(.secondary)
                    }
                }
            }
        }
        .formStyle(.grouped)
        .navigationTitle(connection.name)
    }

    private var header: some View {
        VStack(spacing: 14) {
            Image(systemName: connection.settings.symbol)
                .font(.system(size: 40))
                .foregroundStyle(.secondary)
                .accessibilityHidden(true)
            Text(connection.name)
                .font(.title2.bold())
            ConnectionStateLabel(state: state)
                .font(.headline)
            Button {
                Task { await model.toggle(connection.id) }
            } label: {
                Label(state.isUp ? "Trennen" : "Verbinden", systemImage: state.isUp ? "stop.fill" : "power")
                    .frame(minWidth: 180)
            }
            .controlSize(.extraLarge)
            .buttonStyle(.borderedProminent)
            .tint(state.isUp ? .red : .accentColor)
            .disabled(model.vpn.isAuthenticating || state == .disconnecting || model.otherUserSession)
            .accessibilityHint(state.isUp ? "Trennt die Verbindung" : "Baut die Verbindung auf")
            if model.vpn.isAuthenticating {
                Label("Warte auf Touch ID oder Passwort …", systemImage: "touchid")
                    .foregroundStyle(.secondary)
            }
            if model.otherUserSession {
                Label("Ein anderer Benutzer dieses Macs ist verbunden.", systemImage: "person.2.fill")
                    .foregroundStyle(.secondary)
            }
            if model.vpn.waitingForUnlockToReconnect {
                Label("Neue Anmeldung nach dem Entsperren", systemImage: "lock")
                    .foregroundStyle(.secondary)
            }
            if let error = model.vpn.lastError, model.vpn.activeConnectionID == connection.id || model.selection == connection.id,
               !state.isUp {
                Label(error, systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(.orange)
                    .multilineTextAlignment(.center)
                    .textSelection(.enabled)
            }
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 8)
    }

    @ViewBuilder private var liveRows: some View {
        if let since = status?.connectedSince {
            LabeledContent("Dauer") {
                TimelineView(.periodic(from: .now, by: 1)) { context in
                    Text(Format.duration(since: since, now: context.date))
                        .monospacedDigit()
                }
            }
        }
        LabeledContent("Tunnel-IP") {
            VStack(alignment: .trailing) {
                Text(status?.vpnIPv4 ?? "–")
                if let v6 = status?.vpnIPv6 { Text(v6) }
            }
            .textSelection(.enabled)
        }
        LabeledContent("Server", value: [status?.server, status?.serverProtocol].compactMap { $0 }.joined(separator: " · ").nonEmpty ?? "–")
        LabeledContent("Verschlüsselung") {
            VStack(alignment: .trailing) {
                Text([status?.tlsVersion, status?.tlsCipher].compactMap { $0 }.joined(separator: " · ").nonEmpty ?? "–")
                if let data = status?.dataCipher { Text(String(localized: "Daten: \(data)")) }
            }
        }
        LabeledContent("Daten") {
            if let status {
                Text("↓ \(Format.bytes(status.bytesIn))   ↑ \(Format.bytes(status.bytesOut))")
                    .monospacedDigit()
                    .accessibilityLabel(String(localized: "Empfangen \(Format.bytes(status.bytesIn)), gesendet \(Format.bytes(status.bytesOut))"))
            } else {
                Text(verbatim: "–")
            }
        }
    }

    @ViewBuilder private var profileRows: some View {
        let settings = connection.settings
        LabeledContent("Server") {
            VStack(alignment: .trailing) {
                if let remote = settings.remote {
                    Text(Format.remote(remote))
                } else {
                    ForEach(settings.summary.remotes, id: \.self) { Text(Format.remote($0)) }
                }
            }
            .textSelection(.enabled)
        }
        LabeledContent("Anmeldung", value: settings.authMode.text)
        if settings.authMode.usesPassword {
            LabeledContent("Benutzer", value: settings.username)
        }
        LabeledContent("Abfrage", value: settings.policy.text)
        LabeledContent("Datenverschlüsselung",
                       value: settings.summary.dataCiphers.isEmpty ? String(localized: "Ausgehandelt (AES-GCM, ChaCha20-Poly1305)")
                                                                   : settings.summary.dataCiphers.joined(separator: ", "))
        if settings.allowCompatibilityCiphers {
            LabeledContent("Kompatibilität", value: String(localized: "AES-CBC erlaubt"))
        }
        LabeledContent("Routen", value: settings.routing.text)
        LabeledContent("On-Demand", value: model.onDemandIsOn(for: connection.id) ? settings.onDemand.mode.text : String(localized: "Aus"))
    }
}

extension String {
    var nonEmpty: String? { isEmpty ? nil : self }
}

#Preview("Verbunden – hell") {
    let model = AppModel.simulation(connections: 2, connectedIndex: 0)
    ConnectionDetailView(model: model, connection: model.library.connections[0])
        .frame(width: 560, height: 720)
        .preferredColorScheme(.light)
}

#Preview("Verbunden – dunkel") {
    let model = AppModel.simulation(connections: 2, connectedIndex: 0)
    ConnectionDetailView(model: model, connection: model.library.connections[0])
        .frame(width: 560, height: 720)
        .preferredColorScheme(.dark)
}

#Preview("Getrennt – dunkel") {
    let model = AppModel.simulation(connections: 2)
    ConnectionDetailView(model: model, connection: model.library.connections[1])
        .frame(width: 560, height: 620)
        .preferredColorScheme(.dark)
}

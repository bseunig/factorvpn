import SwiftUI

/// SPEC 8.4: Allgemein, Anmeldung, Sicherheit, Verbindung, "Verbindung testen".
struct EditorView: View {
    let model: AppModel
    let connectionID: String

    @State private var form = ConnectionForm()
    @State private var settings: ConnectionSettings?
    @State private var networksText = ""
    @State private var wantOnDemand = false
    @State private var consentGiven = false
    @State private var askingConsent = false
    @State private var authorized = false
    @State private var saving = false
    @State private var testing = false
    @State private var testResult: (ok: Bool, text: String)?
    @FocusState private var nameFocused: Bool
    @Environment(\.dismiss) private var dismiss

    private var saved: SavedConnection? { model.library.connection(connectionID) }

    var body: some View {
        VStack(spacing: 0) {
            if let settings, authorized {
                editor(settings)
            } else {
                ProgressView("Freigabe …")
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
            Divider()
            HStack {
                Button("Abbrechen", role: .cancel) {
                    form.clearSecrets()
                    dismiss()
                }
                .keyboardShortcut(.cancelAction)
                Spacer()
                Button(testing ? "Teste …" : "Verbindung testen") { Task { await test() } }
                    .disabled(!authorized || !form.isComplete || testing || model.extensionReachable != true)
                Button("Sichern") { Task { await save() } }
                    .keyboardShortcut(.defaultAction)
                    .disabled(!authorized || !form.isComplete || saving)
            }
            .padding(16)
        }
        .frame(minWidth: 580, idealWidth: 620, minHeight: 560, idealHeight: 680)
        .task {
            guard let saved else { dismiss(); return }
            // Editing is a change in the sense of "Änderungen schützen" (SPEC 5.3).
            guard await model.settingsGuard.authorize(reason: String(localized: "„\(saved.name)“ bearbeiten")) else {
                dismiss()
                return
            }
            form = ConnectionForm(settings: saved.settings)
            settings = saved.settings
            networksText = saved.settings.onDemand.networks.joined(separator: ", ")
            wantOnDemand = model.onDemandIsOn(for: connectionID)
            authorized = true
            nameFocused = true
        }
        .alert("On-Demand einschalten?", isPresented: $askingConsent) {
            Button("Einschalten") {
                consentGiven = true
                wantOnDemand = true
            }
            Button("Abbrechen", role: .cancel) { wantOnDemand = false }
        } message: {
            Text("macOS startet die Verbindung dann ohne FactorVPN, für den ganzen Mac und alle seine Benutzer. Dafür werden Passwort und TOTP-Secret zusätzlich im System-Schlüsselbund abgelegt, den nur die FactorVPN-Extension lesen darf. Administratoren dieses Macs könnten sie dennoch auslesen.")
        }
    }

    private func editor(_ current: ConnectionSettings) -> some View {
        let binding = Binding<ConnectionSettings>(get: { settings ?? current }, set: { settings = $0 })
        return Form {
            Section("Allgemein") {
                TextField("Name", text: $form.name)
                    .focused($nameFocused)
                SymbolPicker(selection: $form.symbol)
                Picker("Server", selection: binding.remote) {
                    Text("Reihenfolge des Profils").tag(RemoteChoice?.none)
                    ForEach(current.summary.remotes, id: \.self) { remote in
                        Text(Format.remote(remote)).tag(RemoteChoice?.some(remote))
                    }
                }
            }
            Section("Anmeldung") {
                CredentialFields(form: $form, summary: current.summary, revealStoredCode: {
                    guard let context = await model.settingsGuard.authenticate(reason: String(localized: "Den aktuellen Code anzeigen")) else { return nil }
                    return await model.totp(for: connectionID, context: context)
                }, lockCount: model.settingsGuard.lockCount)
            }
            Section("Sicherheit") {
                SecurityFields(form: $form, summary: current.summary)
            }
            Section("Verbindung") {
                Toggle("On-Demand", isOn: Binding(get: { wantOnDemand }, set: { on in
                    if on { askingConsent = true } else { wantOnDemand = false }
                }))
                .disabled(form.policy != .never || saved?.settings.policy != .never)
                if form.policy != .never || saved?.settings.policy != .never {
                    Text("On-Demand ist nur mit der Stufe „Keine Abfrage“ möglich, denn macOS startet die Verbindung dann ohne Touch ID. Stufe ändern und sichern, danach einschalten.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
                if wantOnDemand {
                    Picker("Wann", selection: binding.onDemand.mode) {
                        ForEach(OnDemandSettings.Mode.allCases, id: \.self) { Text($0.text).tag($0) }
                    }
                    if binding.wrappedValue.onDemand.mode != .always {
                        TextField("WLAN-Namen", text: $networksText, prompt: Text("Durch Komma getrennt"))
                        Text(binding.wrappedValue.onDemand.mode == .onlyNetworks
                             ? String(localized: "Verbindet nur in diesen WLANs und trennt in allen anderen Netzen.")
                             : String(localized: "Verbindet überall außer in diesen vertrauten WLANs."))
                            .font(.callout)
                            .foregroundStyle(.secondary)
                    }
                }
                Picker("Protokoll erzwingen", selection: binding.forcedProtocol) {
                    Text("Wie im Profil").tag(String?.none)
                    Text("UDP").tag(String?.some("udp"))
                    Text("TCP").tag(String?.some("tcp"))
                }
                Picker("Datenverkehr", selection: binding.routing) {
                    ForEach(RoutingMode.allCases, id: \.self) { Text($0.text).tag($0) }
                }
            }
            if let testResult {
                Section {
                    Label(testResult.text, systemImage: testResult.ok ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                        .foregroundStyle(testResult.ok ? .green : .orange)
                }
            }
        }
        .formStyle(.grouped)
    }

    private var editedSettings: ConnectionSettings? {
        guard var settings else { return nil }
        settings.onDemand.networks = networksText.split(whereSeparator: { $0 == "," || $0.isNewline })
            .map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        return settings
    }

    private func save() async {
        guard let edited = editedSettings else { return }
        saving = true
        defer { saving = false }
        guard await model.saveEdits(connectionID, form: form, connectionSettings: edited) else { return }
        let isOn = model.onDemandIsOn(for: connectionID)
        if wantOnDemand != isOn {
            _ = await model.setOnDemand(wantOnDemand, for: connectionID, consentGiven: consentGiven)
        }
        form.clearSecrets()
        dismiss()
    }

    private func test() async {
        guard let edited = editedSettings else { return }
        testing = true
        defer { testing = false }
        guard let context = await model.settingsGuard.authenticate(reason: String(localized: "Die Verbindung testen")),
              case .success(let stored) = await model.library.secrets(connectionID, reason: String(localized: "Die Verbindung testen"), context: context),
              let secrets = SecretPayload.merge(stored, with: form.secretFields(profile: nil)) else {
            testResult = (false, String(localized: "Die gespeicherten Zugangsdaten ließen sich nicht lesen."))
            return
        }
        let request = form.settings(summary: edited.summary, base: edited)
            .sessionRequest(connectionID: connectionID, options: model.appSettings.sessionOptions)
        if let failure = await model.testConnection(request: request, secrets: secrets) {
            testResult = (false, String(localized: "Test fehlgeschlagen: \(failure)"))
        } else {
            testResult = (true, String(localized: "Verbindung erfolgreich getestet"))
        }
    }
}

#Preview("Editor – hell") {
    let model = AppModel.simulation()
    EditorView(model: model, connectionID: "sim-0")
        .preferredColorScheme(.light)
}

#Preview("Editor – dunkel") {
    let model = AppModel.simulation()
    EditorView(model: model, connectionID: "sim-1")
        .preferredColorScheme(.dark)
}

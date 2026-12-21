import SwiftUI
import UniformTypeIdentifiers

/// SPEC 7: file dialog and drag and drop, missing files asked for one by one, check, preview,
/// only then the credentials.
struct ImportView: View {
    let model: AppModel
    @State private var importer: ImportModel
    @State private var choosingFile = false
    @State private var supplyingFor: ProfileImporter.MissingFile?
    @State private var supplyingMany = false
    @State private var pickedProfile: String?
    @State private var testResult: String?
    @State private var testing = false
    @State private var saving = false
    @State private var isTargeted = false
    @Environment(\.dismiss) private var dismiss

    /// Previews: profile data loaded at once instead of a file.
    private let preload: (data: Data, name: String)?

    init(model: AppModel, preload: (data: Data, name: String)? = nil) {
        self.model = model
        self.preload = preload
        var defaults = ConnectionForm()
        defaults.policy = model.appSettings.defaultPolicy
        _importer = State(initialValue: ImportModel(defaults: defaults))
    }

    var body: some View {
        VStack(spacing: 0) {
            content
                .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
            Divider()
            buttons
                .padding(16)
        }
        .frame(minWidth: 560, idealWidth: 600, minHeight: 460, idealHeight: 560)
        .fileImporter(isPresented: $choosingFile, allowedContentTypes: ImportModel.contentTypes) { result in
            if case .success(let url) = result { Task { await importer.load(url) } }
        }
        .fileImporter(isPresented: Binding(get: { supplyingFor != nil || supplyingMany },
                                           set: { if !$0 { supplyingFor = nil; supplyingMany = false } }),
                      allowedContentTypes: [.data], allowsMultipleSelection: true) { result in
            let reference = supplyingFor
            if case .success(let urls) = result { Task { await importer.supply(urls, for: reference) } }
        }
        .task {
            if let url = model.pendingImport {
                model.pendingImport = nil
                await importer.load(url)
            } else if let preload {
                await importer.load(data: preload.data, name: preload.name)
            }
        }
    }

    // MARK: - Steps

    @ViewBuilder private var content: some View {
        if importer.isWorking {
            ProgressView("Profil wird geprüft …")
                .padding(40)
        } else if importer.isRejected {
            rejection
        } else {
            switch importer.step {
            case .choose: chooser
            case .pickProfile: profilePicker
            case .missingFiles: missingFiles
            case .pkcs12Password: pkcs12
            case .preview: preview
            case .credentials: credentials
            }
        }
    }

    private var chooser: some View {
        VStack(spacing: 18) {
            Text("Profil importieren")
                .font(.title2.bold())
            Text("Wählen Sie ein OpenVPN-Profil (.ovpn, .conf) oder den Export einer Firewall (.zip, .tgz). FactorVPN prüft es, bevor Zugangsdaten abgefragt werden.")
                .multilineTextAlignment(.center)
                .foregroundStyle(.secondary)
                .frame(maxWidth: 440)
            DropZone(isTargeted: isTargeted)
                .frame(maxWidth: 420, minHeight: 150, maxHeight: 180)
                .dropDestination(for: URL.self) { urls, _ in
                    guard let url = urls.first else { return false }
                    Task { await importer.load(url) }
                    return true
                } isTargeted: { isTargeted = $0 }
        }
        .padding(28)
    }

    private var rejection: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                Label("Profil abgelehnt", systemImage: "xmark.octagon.fill")
                    .font(.title2.bold())
                    .foregroundStyle(.red)
                    .accessibilityAddTraits(.isHeader)
                Text(importer.sourceName)
                    .foregroundStyle(.secondary)
                Text("Grund:")
                    .font(.headline)
                if let error = importer.loadError {
                    FindingRow(finding: ImportFinding(severity: .rejected, message: error))
                }
                ForEach(importer.rejections) { FindingRow(finding: $0) }
                if !importer.hints.isEmpty {
                    Text("Weitere Hinweise:")
                        .font(.headline)
                        .padding(.top, 6)
                    ForEach(importer.hints) { FindingRow(finding: $0) }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(24)
        }
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("import.rejection")
    }

    private var profilePicker: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Mehrere Profile im Archiv")
                .font(.title2.bold())
            Text("Welches Profil soll importiert werden?")
                .foregroundStyle(.secondary)
            List(importer.candidates, id: \.self, selection: $pickedProfile) { path in
                Label(path, systemImage: "doc.text")
            }
            .frame(minHeight: 160)
            .onAppear { if pickedProfile == nil { pickedProfile = importer.candidates.first } }
        }
        .padding(24)
    }

    private var missingFiles: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Dateien fehlen")
                .font(.title2.bold())
            Text("Das Profil verweist auf Dateien, die FactorVPN nicht lesen durfte oder die nicht im Archiv sind. Wählen Sie sie bitte aus; sie werden in das Profil eingebettet.")
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            Form {
                ForEach(importer.missing) { file in
                    LabeledContent {
                        Button("Wählen …") { supplyingFor = file }
                    } label: {
                        Text(file.fileName)
                        Text(file.directive).foregroundStyle(.secondary)
                    }
                }
            }
            .formStyle(.grouped)
            Button("Mehrere Dateien auf einmal wählen …") { supplyingMany = true }
        }
        .padding(24)
    }

    private var pkcs12: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("PKCS#12-Datei entsperren")
                .font(.title2.bold())
            Text("Zertifikat und Schlüssel liegen in einer passwortgeschützten PKCS#12-Datei. FactorVPN wandelt sie um und speichert sie nur im Schlüsselbund.")
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            SecureField("Passwort der PKCS#12-Datei", text: Bindable(importer).pkcs12Password)
                .onSubmit { Task { await importer.unlockPKCS12() } }
            if let error = importer.pkcs12Error {
                Label(error, systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(.orange)
            }
        }
        .padding(24)
    }

    private var preview: some View {
        Form {
            Section {
                Label("Profil geprüft", systemImage: "checkmark.seal.fill")
                    .font(.title3.bold())
                    .foregroundStyle(.green)
                Text(importer.sourceName).foregroundStyle(.secondary)
            }
            Section("Vorschau") {
                LabeledContent("Server") {
                    VStack(alignment: .trailing) {
                        ForEach(importer.summary.remotes, id: \.self) { Text(Format.remote($0)) }
                    }
                }
                LabeledContent("Protokoll",
                               value: Set(importer.summary.remotes.map { $0.proto.uppercased() }).sorted().joined(separator: ", "))
                LabeledContent("Anmeldung", value: authText)
                LabeledContent("Verschlüsselung",
                               value: importer.summary.dataCiphers.isEmpty ? String(localized: "Ausgehandelt (AES-GCM, ChaCha20-Poly1305)")
                                                                           : importer.summary.dataCiphers.joined(separator: ", "))
                LabeledContent("Steuerkanal", value: importer.summary.controlChannel ?? String(localized: "TLS ohne Zusatzschutz"))
            }
            if !importer.hints.isEmpty {
                Section("Warnungen und Hinweise") {
                    ForEach(importer.hints) { FindingRow(finding: $0) }
                }
            }
        }
        .formStyle(.grouped)
    }

    private var authText: String {
        let summary = importer.summary
        switch (summary.needsPassword, summary.usesClientCertificate) {
        case (true, true): return summary.hasStaticChallenge ? String(localized: "Zertifikat, Passwort und Static Challenge") : String(localized: "Zertifikat und Passwort")
        case (true, false): return summary.hasStaticChallenge ? String(localized: "Passwort und Static Challenge") : String(localized: "Passwort")
        case (false, _): return String(localized: "Nur Zertifikat")
        }
    }

    private var credentials: some View {
        Form {
            Section("Allgemein") {
                TextField("Name", text: Bindable(importer).form.name)
                SymbolPicker(selection: Bindable(importer).form.symbol)
            }
            Section("Anmeldung") {
                CredentialFields(form: Bindable(importer).form, summary: importer.summary)
            }
            Section("Sicherheit") {
                SecurityFields(form: Bindable(importer).form, summary: importer.summary)
            }
            if let testResult {
                Section {
                    Label(testResult, systemImage: testResult == Self.testOK ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                        .foregroundStyle(testResult == Self.testOK ? .green : .orange)
                }
            }
        }
        .formStyle(.grouped)
    }

    private static let testOK = String(localized: "Verbindung erfolgreich getestet")

    // MARK: - Buttons

    @ViewBuilder private var buttons: some View {
        HStack {
            Button("Abbrechen", role: .cancel) {
                importer.form.clearSecrets()
                dismiss()
            }
            .keyboardShortcut(.cancelAction)
            Spacer()
            if importer.isRejected {
                Button("Andere Datei …") {
                    importer.reset()
                    choosingFile = true
                }
            } else {
                switch importer.step {
                case .choose:
                    Button("Datei wählen …") { choosingFile = true }
                        .keyboardShortcut(.defaultAction)
                case .pickProfile:
                    Button("Weiter") {
                        if let pickedProfile { Task { await importer.selectProfile(pickedProfile) } }
                    }
                    .keyboardShortcut(.defaultAction)
                    .disabled(pickedProfile == nil)
                case .missingFiles:
                    Button("Zurück") { importer.back() }
                case .pkcs12Password:
                    Button("Zurück") { importer.back() }
                    Button("Entsperren") { Task { await importer.unlockPKCS12() } }
                        .keyboardShortcut(.defaultAction)
                case .preview:
                    Button("Zurück") { importer.back() }
                    Button("Weiter") { importer.continueToCredentials() }
                        .keyboardShortcut(.defaultAction)
                case .credentials:
                    Button("Zurück") { importer.back() }
                    Button(testing ? "Teste …" : "Verbindung testen") { Task { await test() } }
                        .disabled(!importer.form.isComplete || testing || model.extensionReachable != true)
                    Button("Sichern") { Task { await save() } }
                        .keyboardShortcut(.defaultAction)
                        .disabled(!importer.form.isComplete || saving)
                }
            }
        }
    }

    private func test() async {
        guard let profile = importer.profileText else { return }
        testing = true
        defer { testing = false }
        let settings = importer.form.settings(summary: importer.summary)
        let request = settings.sessionRequest(connectionID: "import-test", options: model.appSettings.sessionOptions)
        let secrets = SecretPayload.encode(importer.form.secretFields(profile: profile))
        let failure = await model.testConnection(request: request, secrets: secrets)
        testResult = failure.map { String(localized: "Test fehlgeschlagen: \($0)") } ?? Self.testOK
    }

    private func save() async {
        guard let profile = importer.profileText else { return }
        saving = true
        defer { saving = false }
        if await model.addConnection(form: importer.form, profile: profile, summary: importer.summary) != nil {
            importer.form.clearSecrets()
            model.appSettings.setupCompleted = true
            dismiss()
        }
    }
}

struct FindingRow: View {
    let finding: ImportFinding

    var body: some View {
        Label {
            Text(finding.message)
                .fixedSize(horizontal: false, vertical: true)
                .textSelection(.enabled)
        } icon: {
            Image(systemName: icon)
                .foregroundStyle(color)
        }
        .accessibilityLabel("\(severityText): \(finding.message)")
    }

    private var icon: String {
        switch finding.severity {
        case .rejected: "xmark.octagon.fill"
        case .impossible: "nosign"
        case .warning: "exclamationmark.triangle.fill"
        case .notice: "info.circle"
        }
    }

    private var color: Color {
        switch finding.severity {
        case .rejected, .impossible: .red
        case .warning: .orange
        case .notice: .secondary
        }
    }

    private var severityText: String {
        switch finding.severity {
        case .rejected: String(localized: "Abgelehnt")
        case .impossible: String(localized: "Technisch nicht möglich")
        case .warning: String(localized: "Warnung")
        case .notice: String(localized: "Hinweis")
        }
    }
}

struct SymbolPicker: View {
    @Binding var selection: String

    var body: some View {
        Picker("Symbol", selection: $selection) {
            ForEach(ConnectionSymbol.choices, id: \.self) { name in
                Label(ConnectionSymbol.title(name), systemImage: name).labelStyle(.iconOnly).tag(name)
            }
        }
    }
}

#Preview("Import – hell") {
    ImportView(model: .simulation())
        .preferredColorScheme(.light)
}

#Preview("Import – dunkel") {
    ImportView(model: .simulation())
        .preferredColorScheme(.dark)
}

#Preview("Abgelehnt – hell") {
    ImportRejectionPreview()
        .preferredColorScheme(.light)
}

#Preview("Abgelehnt – dunkel") {
    ImportRejectionPreview()
        .preferredColorScheme(.dark)
}

/// Shows the rejection of a BF-CBC profile without touching the file system.
private struct ImportRejectionPreview: View {
    @State private var model = AppModel.simulation()

    var body: some View {
        let profile = "client\ndev tun\nremote vpn.example.net 1194\ncipher BF-CBC\ndata-ciphers BF-CBC\nauth-user-pass\n"
        ImportView(model: model, preload: (Data(profile.utf8), "bf-cbc.ovpn"))
    }
}

import SwiftUI
import UniformTypeIdentifiers

/// Login fields of the import and the editor (SPEC 8.4 "Anmeldung").
struct CredentialFields: View {
    @Binding var form: ConnectionForm
    let summary: ProfileSummary
    /// Editor: authenticates and returns the stored TOTP to compare codes with the authenticator app.
    var revealStoredCode: (() async -> TOTP?)?
    /// Changes when the settings lock (SettingsGuard.lockCount); a revealed code disappears then.
    var lockCount = 0

    private static let revealDuration = Duration.seconds(60)

    @State private var revealed: TOTP?
    @State private var qrError: String?
    @State private var choosingImage = false
    @FocusState private var focused: Field?

    enum Field: Hashable { case username, password, totp, passphrase }

    private var modes: [AuthMode] {
        guard summary.needsPassword else { return [.certificateOnly] }
        var modes: [AuthMode] = [.passwordCode, .codePassword, .passwordOnly]
        if summary.hasStaticChallenge { modes.insert(.staticChallenge, at: 0) }
        return modes
    }

    var body: some View {
        Picker("Anmeldeart", selection: $form.authMode) {
            ForEach(modes, id: \.self) { Text($0.text).tag($0) }
        }
        if form.authMode == .staticChallenge, let text = summary.staticChallengeText {
            LabeledContent("Frage des Servers", value: text)
        }
        if form.authMode.usesPassword {
            TextField("Benutzername", text: $form.username)
                .textContentType(.username)
                .focused($focused, equals: .username)
                .initialFocus { if form.username.isEmpty { focused = .username } }
            SecureField("Passwort", text: $form.password,
                        prompt: Text(form.hasStoredSecrets ? "Gespeichert – leer lassen, um es zu behalten" : "Passwort ohne Code"))
                .textContentType(.password)
                .focused($focused, equals: .password)
        }
        if form.authMode.usesTOTP {
            totpFields
        }
        if form.needsKeyPassphrase || (form.hasStoredSecrets && summary.usesClientCertificate) {
            SecureField("Passphrase des Schlüssels", text: $form.keyPassphrase,
                        prompt: Text(form.hasStoredSecrets ? "Gespeichert – leer lassen, um sie zu behalten" : "Für den privaten Schlüssel im Profil"))
                .focused($focused, equals: .passphrase)
        }
    }

    @ViewBuilder private var totpFields: some View {
        LabeledContent("TOTP-Secret") {
            VStack(alignment: .trailing, spacing: 6) {
                SecureField("TOTP-Secret", text: $form.totpText,
                            prompt: Text(form.hasStoredSecrets ? "Gespeichert – leer lassen, um es zu behalten" : "Base32-Text oder otpauth://-URI"))
                    .labelsHidden()
                    .focused($focused, equals: .totp)
                    .accessibilityLabel("TOTP-Secret")
                HStack {
                    if let qrError {
                        Text(qrError).foregroundStyle(.orange).font(.caption)
                    }
                    Button("QR-Bild wählen …") { choosingImage = true }
                }
            }
        }
        .dropDestination(for: URL.self) { urls, _ in
            guard let url = urls.first else { return false }
            Task { await readQR(url) }
            return true
        }
        .fileImporter(isPresented: $choosingImage, allowedContentTypes: [.image]) { result in
            if case .success(let url) = result { Task { await readQR(url) } }
        }
        codeRow
    }

    @ViewBuilder private var codeRow: some View {
        if !form.totpText.isEmpty {
            switch form.parsedTOTP {
            case .success(let parsed):
                if let totp = try? TOTP(base32Secret: parsed.base32, algorithm: parsed.parameters.algorithm,
                                        digits: parsed.parameters.digits, period: parsed.parameters.period) {
                    CurrentCode(totp: totp)
                }
            case .failure(let problem):
                Label(problem.text, systemImage: "exclamationmark.triangle")
                    .foregroundStyle(.orange)
            }
        } else if let revealed {
            CurrentCode(totp: revealed)
                .task {
                    try? await Task.sleep(for: Self.revealDuration)
                    if !Task.isCancelled { self.revealed = nil }
                }
                .onChange(of: lockCount) { self.revealed = nil }
        } else if form.hasStoredSecrets, let revealStoredCode {
            LabeledContent("Aktueller Code") {
                Button("Nach Authentifizierung anzeigen") {
                    Task { revealed = await revealStoredCode() }
                }
            }
        }
    }

    private func readQR(_ url: URL) async {
        qrError = nil
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        guard case .success(let data) = await Task.detached(operation: { ImportModel.readFile(url, limit: 20 << 20) }).value else {
            qrError = String(localized: "Bild nicht lesbar")
            return
        }
        do {
            form.totpText = try await TOTPInput.uri(inImage: data)
        } catch {
            qrError = String(localized: "Kein otpauth-QR-Code im Bild gefunden")
        }
    }
}

/// Current code and remaining time, to compare with the authenticator app.
struct CurrentCode: View {
    let totp: TOTP

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { context in
            LabeledContent("Aktueller Code") {
                HStack(spacing: 8) {
                    Text(grouped(totp.code(at: context.date)))
                        .font(.title3.monospacedDigit().bold())
                        .textSelection(.enabled)
                    Text(String(localized: "noch \(totp.remainingSeconds(at: context.date)) s"))
                        .foregroundStyle(.secondary)
                        .monospacedDigit()
                }
            }
        }
    }

    private func grouped(_ code: String) -> String {
        let half = code.count / 2
        return String(code.prefix(half)) + " " + String(code.suffix(code.count - half))
    }
}

/// SPEC 8.4 "Sicherheit": stage of 5.2 and the compatibility switch with explanation.
struct SecurityFields: View {
    @Binding var form: ConnectionForm
    let summary: ProfileSummary

    var body: some View {
        Picker("Abfrage", selection: $form.policy) {
            ForEach(CredentialPolicy.allCases, id: \.self) { Text($0.text).tag($0) }
        }
        Text(form.policy.explanation)
            .font(.callout)
            .foregroundStyle(.secondary)
        Toggle("Kompatibilitätsmodus (AES-CBC)", isOn: $form.allowCompatibilityCiphers)
        Text("Erlaubt AES-CBC mit HMAC für ältere Server. Sicherer sind AES-GCM und ChaCha20-Poly1305; schalten Sie das nur ein, wenn der Server nichts anderes kann.")
            .font(.callout)
            .foregroundStyle(.secondary)
    }
}

extension TOTPInput.Problem {
    var text: String {
        switch self {
        case .empty: String(localized: "Kein Secret eingegeben")
        case .invalidSecret: String(localized: "Kein gültiges Base32-Secret")
        case .invalidURI: String(localized: "Keine gültige otpauth-URI")
        case .noQRCode: String(localized: "Kein QR-Code gefunden")
        }
    }
}

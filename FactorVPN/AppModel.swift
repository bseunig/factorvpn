import Foundation
import NetworkExtension
import Observation
import os

@Observable
final class AppModel {
    let systemExtension = SystemExtensionController()
    let vpn = VPNController()
    let settingsGuard = SettingsGuard()
    /// Development: one saved connection. Stage 5 brings the list.
    private(set) var savedSettings: ConnectionSettings?
    private(set) var onDemandCopyExists = false
    private(set) var formError: String?
    private(set) var xpcResult: String?
    private(set) var tunnelStatus: TunnelStatus?
    var form = ConnectionForm()

    let appBuild = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "?"
    let isInApplicationsFolder = Bundle.main.bundleURL.deletingLastPathComponent().path(percentEncoded: false) == "/Applications/"

    private let logger = Logger(subsystem: Identifiers.logSubsystem, category: "app")

    nonisolated static let debugConnectionID = "debug"
    nonisolated static let debugConnectionName = "Entwicklung"

    func loadSavedConnection() async {
        savedSettings = await Task.detached { try? CredentialStore.settings(Self.debugConnectionID) }.value
        onDemandCopyExists = await vpn.onDemandCopyExists(connectionID: Self.debugConnectionID)
    }

    /// Saves the form into the keychain. Replacing a saved connection is a change (SPEC 5.3).
    func saveForm(requireAuthorization: Bool = true) async -> Bool {
        formError = nil
        guard form.isComplete else { return false }
        let previous = savedSettings
        let settings = form.settings
        if requireAuthorization, let previous {
            // A new stage always asks, even while the settings are unlocked (SPEC 5.2).
            let authorized = previous.policy != settings.policy
                ? await settingsGuard.authenticate(reason: String(localized: "Die Abfragestufe ändern")) != nil
                : await settingsGuard.authorize(reason: String(localized: "Die Verbindung ändern"))
            guard authorized else { return false }
        }
        let secrets = form.secretPayload()
        let id = Self.debugConnectionID, name = Self.debugConnectionName
        let result: Result<Void, CredentialStore.StoreError> = await Task.detached {
            Result { () throws(CredentialStore.StoreError) in
                try CredentialStore.save(connectionID: id, name: name, settings: settings, secrets: secrets)
            }
        }.value
        if case .failure(let error) = result {
            formError = String(localized: "Speichern fehlgeschlagen: \(String(describing: error))")
            return false
        }
        // A changed stage removes the On-Demand copy; changed credentials replace it (SPEC 5.4).
        if onDemandCopyExists || vpn.onDemandEnabled {
            if previous?.policy == .never, settings.policy == .never, vpn.onDemandEnabled {
                _ = await vpn.enableOnDemand(connectionID: id)
            } else {
                await vpn.disableOnDemand(connectionID: id)
            }
        }
        logger.notice("Verbindung gespeichert, Stufe \(settings.policy.rawValue, privacy: .public)")
        await loadSavedConnection()
        return true
    }

    func connect() async {
        await vpn.connect(savedConnectionID: Self.debugConnectionID, name: Self.debugConnectionName)
    }

    func deleteSavedConnection() async {
        guard await settingsGuard.authorize(reason: String(localized: "Die Verbindung löschen")) else { return }
        await vpn.disableOnDemand(connectionID: Self.debugConnectionID)
        _ = await Task.detached { try? CredentialStore.delete(Self.debugConnectionID) }.value
        await loadSavedConnection()
    }

    /// The copy in the System keychain must not outlive the extension (SPEC 5.4).
    func deactivateExtension() async {
        if onDemandCopyExists || vpn.onDemandEnabled {
            await vpn.disableOnDemand(connectionID: Self.debugConnectionID)
        }
        systemExtension.deactivate()
    }

    /// SPEC 5.4: only with stage "Keine Abfrage", after consent and authentication.
    func setOnDemand(_ enabled: Bool, consentGiven: Bool, authenticate: Bool = true) async {
        if enabled {
            guard consentGiven, savedSettings?.policy == .never else { return }
            if authenticate {
                guard await settingsGuard.authenticate(reason: String(localized: "On-Demand einschalten")) != nil else { return }
            }
            _ = await vpn.enableOnDemand(connectionID: Self.debugConnectionID)
        } else {
            await vpn.disableOnDemand(connectionID: Self.debugConnectionID)
        }
        await loadSavedConnection()
    }

    /// Asks the extension for details while the window is open; the extension decides what the caller may see.
    func pollStatus() async {
        guard let client = XPCClient.forEmbeddedExtension() else { return }
        while !Task.isCancelled {
            if vpn.status == .connected || vpn.status == .reasserting,
               case .status(let status)? = try? await client.send(.status) {
                if status.state != tunnelStatus?.state || (status.bytesIn > 0) != ((tunnelStatus?.bytesIn ?? 0) > 0) {
                    logger.notice("Tunnelstatus \(status.state.rawValue, privacy: .public): eigene Sitzung \(status.ownedByCaller, privacy: .public), IPv4 \(status.vpnIPv4 != nil, privacy: .public), IPv6 \(status.vpnIPv6 != nil, privacy: .public), Server \(status.server != nil, privacy: .public), Daten empfangen \(status.bytesIn > 0, privacy: .public)")
                }
                tunnelStatus = status
            } else if vpn.status == .disconnected || vpn.status == .invalid {
                tunnelStatus = nil
            }
            try? await Task.sleep(for: .seconds(2))
        }
    }

    #if DEBUG
    /// Automated tunnel tests start the app with `open --env`; see TestServer/run-tunnel-tests.sh.
    /// Only test-server data arrives this way, never real credentials.
    func runLaunchEnvironmentActions() async {
        let env = ProcessInfo.processInfo.environment
        if env["FACTORVPN_TEST_ACTIVATE"] == "1" {
            systemExtension.activate()
        }
        // A plain debug launch does nothing; only the test scripts set these variables.
        guard let action = env["FACTORVPN_TEST_ACTION"]
                ?? (env["FACTORVPN_TEST_PROFILE_BASE64"] != nil ? "connect" : nil) else { return }
        // Activation, if requested, needs a moment before the new Mach service answers.
        for _ in 0..<30 {
            if case .pong? = try? await XPCClient.forEmbeddedExtension()?.send(.ping) { break }
            try? await Task.sleep(for: .seconds(1))
        }
        await vpn.load()
        if let encoded = env["FACTORVPN_TEST_PROFILE_BASE64"],
           let data = Data(base64Encoded: encoded),
           let profile = String(data: data, encoding: .utf8) {
            logger.notice("Testverbindung aus der Startumgebung")
            form.profile = profile
            form.profileName = "Startumgebung"
            form.username = env["FACTORVPN_TEST_USERNAME"] ?? ""
            form.password = env["FACTORVPN_TEST_PASSWORD"] ?? ""
            form.totpSecret = env["FACTORVPN_TEST_TOTP_SECRET"] ?? ""
            form.authMode = env["FACTORVPN_TEST_AUTH"].flatMap(AuthMode.init(rawValue:)) ?? .passwordCode
            form.policy = env["FACTORVPN_TEST_POLICY"].flatMap(CredentialPolicy.init(rawValue:)) ?? .never
            // Saving again lets the system record the requirement of the extension now installed;
            // a configuration last saved by the Developer ID build rejects a development-signed one.
            await vpn.installTestConfiguration()
            guard await saveForm(requireAuthorization: false) else { return }
        }
        await loadSavedConnection()
        switch action {
        case "connect":
            await connect()
        case "token-expired":
            vpn.tokenTestMode = .expired
            await connect()
        case "connect-twice":
            // Variant 3 rejects a code used twice; the quick second login provokes that (SPEC 4.4).
            await connect()
            guard await waitForStatus(.connected) else { return }
            vpn.disconnect()
            guard await waitForStatus(.disconnected) else { return }
            await connect()
        case "token-reuse":
            await connect()
            guard await waitForStatus(.connected) else { return }
            vpn.disconnect()
            guard await waitForStatus(.disconnected) else { return }
            vpn.tokenTestMode = .reuse
            await connect()
        case "ondemand-on":
            // Consent is the test operator's; FACTORVPN_TEST_AUTH_UI=1 keeps the authentication.
            await setOnDemand(true, consentGiven: true, authenticate: env["FACTORVPN_TEST_AUTH_UI"] == "1")
            logger.notice("Test: On-Demand \(self.vpn.onDemandEnabled, privacy: .public), Kopie \(self.onDemandCopyExists, privacy: .public)")
        case "ondemand-copy":
            // Only the copy, without On-Demand: the test then starts without a token via scutil, as
            // macOS would. With On-Demand on, macOS holds the extension's packets to this Mac's own
            // address, where the test server lives.
            let saved = await vpn.saveOnDemandCopy(connectionID: Self.debugConnectionID)
            await loadSavedConnection()
            logger.notice("Test: Kopie gespeichert \(saved, privacy: .public)")
        case "ondemand-off":
            await setOnDemand(false, consentGiven: false)
            logger.notice("Test: On-Demand \(self.vpn.onDemandEnabled, privacy: .public), Kopie \(self.onDemandCopyExists, privacy: .public)")
        case "diagnostics":
            if case .diagnostics(let info)? = try? await XPCClient.forEmbeddedExtension()?.send(.diagnostics) {
                logger.notice("Test: Übergaben \(info.pendingHandovers, privacy: .public), Sitzungen \(info.activeSessions, privacy: .public), mit Zugangsdaten \(info.sessionsHoldingSecrets, privacy: .public)")
            }
        default:
            break
        }
    }

    private func waitForStatus(_ wanted: NEVPNStatus, seconds: Int = 40) async -> Bool {
        for _ in 0..<(seconds * 4) {
            if vpn.status == wanted { return true }
            try? await Task.sleep(for: .milliseconds(250))
        }
        logger.error("Test: Status \(wanted.rawValue, privacy: .public) nicht erreicht")
        return false
    }
    #endif

    func pingExtension() async {
        guard let client = XPCClient.forEmbeddedExtension() else {
            xpcResult = String(localized: "Dienstname der Extension nicht gefunden")
            return
        }
        do {
            let response = try await client.send(.ping)
            guard case .pong(let info) = response else { throw XPCClientError.unexpectedResponse }
            logger.notice("XPC-Antwort: Extension-Build \(info.extensionBuild, privacy: .public), Benutzer-ID \(info.peerUserID, privacy: .public)")
            let matches = info.extensionBuild == appBuild
            xpcResult = matches
                ? String(localized: "Antwort von Build \(info.extensionBuild), Benutzer-ID \(info.peerUserID)")
                : String(localized: "Antwort von Build \(info.extensionBuild), erwartet \(appBuild)")
        } catch {
            logger.error("XPC-Ping fehlgeschlagen: \(String(describing: error), privacy: .public)")
            xpcResult = String(localized: "Keine Antwort: \(String(describing: error))")
        }
    }
}

/// Development form; saving moves it into the keychain. Stage 5 replaces it with saved connections.
struct ConnectionForm {
    var profile = ""
    var profileName: String?
    var username = ""
    var password = ""
    var totpSecret = ""
    var authMode: AuthMode = .passwordCode
    var allowCompatibilityCiphers = false
    var policy: CredentialPolicy = .onConnect

    var isComplete: Bool {
        guard !profile.isEmpty else { return false }
        switch authMode {
        case .certificateOnly: return true
        case .passwordOnly: return !username.isEmpty
        case .passwordCode, .codePassword: return !username.isEmpty && !totpSecret.isEmpty
        }
    }

    var settings: ConnectionSettings {
        ConnectionSettings(username: username, authMode: authMode, policy: policy,
                           allowCompatibilityCiphers: allowCompatibilityCiphers)
    }

    func secretPayload() -> Data {
        var fields: [SecretPayload.Field: Data] = [.profile: Data(profile.utf8)]
        if authMode != .certificateOnly { fields[.password] = Data(password.utf8) }
        if authMode == .passwordCode || authMode == .codePassword {
            fields[.totpSecret] = Data(totpSecret.utf8)
        }
        return SecretPayload.encode(fields)
    }
}

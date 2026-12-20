import Foundation
import NetworkExtension
import Observation
import os

@Observable
final class AppModel {
    let systemExtension = SystemExtensionController()
    let vpn = VPNController()
    private(set) var xpcResult: String?
    private(set) var tunnelStatus: TunnelStatus?
    var form = ConnectionForm()

    let appBuild = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "?"
    let isInApplicationsFolder = Bundle.main.bundleURL.deletingLastPathComponent().path(percentEncoded: false) == "/Applications/"

    private let logger = Logger(subsystem: Identifiers.logSubsystem, category: "app")

    func connect() async {
        guard let request = form.makeRequest() else { return }
        await vpn.connect(request)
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
        guard let encoded = env["FACTORVPN_TEST_PROFILE_BASE64"],
              let data = Data(base64Encoded: encoded),
              let profile = String(data: data, encoding: .utf8) else { return }
        logger.notice("Testverbindung aus der Startumgebung")
        form.profile = profile
        form.profileName = "Startumgebung"
        form.username = env["FACTORVPN_TEST_USERNAME"] ?? ""
        form.password = env["FACTORVPN_TEST_PASSWORD"] ?? ""
        form.totpSecret = env["FACTORVPN_TEST_TOTP_SECRET"] ?? ""
        form.authMode = env["FACTORVPN_TEST_AUTH"].flatMap(AuthMode.init(rawValue:)) ?? .passwordCode
        // Activation, if requested, needs a moment before the new Mach service answers.
        for _ in 0..<30 {
            if case .pong? = try? await XPCClient.forEmbeddedExtension()?.send(.ping) { break }
            try? await Task.sleep(for: .seconds(1))
        }
        await vpn.load()
        // Saving again lets the system record the requirement of the extension now installed;
        // a configuration last saved by the Developer ID build rejects a development-signed one.
        await vpn.installTestConfiguration()
        await connect()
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

/// Development form; nothing in it is stored. Stage 5 replaces it with saved connections.
struct ConnectionForm {
    var profile = ""
    var profileName: String?
    var username = ""
    var password = ""
    var totpSecret = ""
    var authMode: AuthMode = .passwordCode
    var allowCompatibilityCiphers = false

    var isComplete: Bool {
        guard !profile.isEmpty else { return false }
        switch authMode {
        case .certificateOnly: return true
        case .passwordOnly: return !username.isEmpty
        case .passwordCode, .codePassword: return !username.isEmpty && !totpSecret.isEmpty
        }
    }

    func makeRequest() -> SessionRequest? {
        guard isComplete else { return nil }
        let needsSecret = authMode == .passwordCode || authMode == .codePassword
        return SessionRequest(connectionID: "debug", profile: profile, username: username, password: password,
                              totpSecret: needsSecret ? totpSecret : nil, authMode: authMode,
                              allowCompatibilityCiphers: allowCompatibilityCiphers)
    }
}

import Foundation
import NetworkExtension
import os

#if DEBUG
extension AppModel {
    static var isUnitTestHost: Bool { ProcessInfo.processInfo.environment["XCTestConfigurationFilePath"] != nil }

    /// Automated tunnel tests start the app with `open --env`; see TestServer/run-*-tests.sh.
    /// Only test-server data arrives this way, never real credentials.
    func runLaunchEnvironmentActions() async {
        let logger = Logger(subsystem: Identifiers.logSubsystem, category: "app")
        let env = ProcessInfo.processInfo.environment
        if env["FACTORVPN_TEST_ACTIVATE"] == "1" {
            systemExtension.activate()
        }
        // Log audit (TestServer/run-log-audit.sh): level "Ausführlich" for this run only, and the
        // export of the log window written to the container's tmp folder every two seconds.
        if env["FACTORVPN_TEST_VERBOSE"] == "1" {
            vpn.sessionOptions.verboseLog = true
        }
        if env["FACTORVPN_TEST_EXPORT_LOG"] == "1" {
            let file = FileManager.default.temporaryDirectory
                .appending(path: "factorvpn-log-export-\(ProcessInfo.processInfo.processIdentifier).txt")
            Task {
                while !Task.isCancelled {
                    try? Data(log.exportText(appBuild: appBuild).utf8).write(to: file, options: .atomic)
                    try? await Task.sleep(for: .seconds(2))
                }
            }
        }
        // A plain debug launch does nothing; only the test scripts set these variables.
        guard let action = env["FACTORVPN_TEST_ACTION"]
                ?? (env["FACTORVPN_TEST_PROFILE_BASE64"] != nil ? "connect" : nil) else { return }
        // Activation, if requested, needs a moment before the new Mach service answers.
        for _ in 0..<30 {
            if case .pong? = try? await XPCClient.forEmbeddedExtension()?.send(.ping) { break }
            try? await Task.sleep(for: .seconds(1))
        }
        await checkExtension()
        await vpn.load()
        let id = Self.debugConnectionID
        if let encoded = env["FACTORVPN_TEST_PROFILE_BASE64"],
           let data = Data(base64Encoded: encoded),
           let profile = String(data: data, encoding: .utf8) {
            logger.notice("Testverbindung aus der Startumgebung")
            let authMode = env["FACTORVPN_TEST_AUTH"].flatMap(AuthMode.init(rawValue:)) ?? .passwordCode
            let policy = env["FACTORVPN_TEST_POLICY"].flatMap(CredentialPolicy.init(rawValue:)) ?? .never
            var settings = ConnectionSettings(name: Self.debugConnectionName, username: env["FACTORVPN_TEST_USERNAME"] ?? "",
                                              authMode: authMode, policy: policy)
            settings.routing = env["FACTORVPN_TEST_ROUTING"].flatMap(RoutingMode.init(rawValue:)) ?? .serverDefault
            var fields: [SecretPayload.Field: Data] = [.profile: Data(profile.utf8)]
            if authMode.usesPassword { fields[.password] = Data((env["FACTORVPN_TEST_PASSWORD"] ?? "").utf8) }
            if authMode.usesTOTP { fields[.totpSecret] = Data((env["FACTORVPN_TEST_TOTP_SECRET"] ?? "").utf8) }
            // Saving again lets the system record the requirement of the extension now installed;
            // a configuration last saved by the Developer ID build rejects a development-signed one.
            await vpn.installTestConfiguration()
            let previous = try? await Task.detached { try CredentialStore.settings(id) }.value
            guard case .success = await library.save(id: id, settings: settings, secrets: SecretPayload.encode(fields)) else { return }
            logger.notice("Verbindung gespeichert, Stufe \(policy.rawValue, privacy: .public)")
            // A changed stage removes the On-Demand copy; changed credentials replace it (SPEC 5.4).
            let copyExists = await vpn.onDemandCopyExists(connectionID: id)
            if copyExists || vpn.onDemandEnabled {
                if previous?.policy == .never, policy == .never, vpn.onDemandEnabled {
                    _ = await vpn.enableOnDemand(connectionID: id)
                } else {
                    _ = await vpn.disableOnDemand(connectionID: id)
                }
            }
        }
        await library.reload()
        switch action {
        case "connect":
            await connect(id)
        case "token-expired":
            vpn.tokenTestMode = .expired
            await connect(id)
        case "connect-twice":
            // Variant 3 rejects a code used twice; the quick second login provokes that (SPEC 4.4).
            await connect(id)
            guard await waitForStatus(.connected) else { return }
            vpn.disconnect()
            guard await waitForStatus(.disconnected) else { return }
            await connect(id)
        case "token-reuse":
            await connect(id)
            guard await waitForStatus(.connected) else { return }
            vpn.disconnect()
            guard await waitForStatus(.disconnected) else { return }
            vpn.tokenTestMode = .reuse
            await connect(id)
        case "ondemand-on":
            // Consent is the test operator's; FACTORVPN_TEST_AUTH_UI=1 keeps the authentication.
            _ = await setOnDemand(true, for: id, consentGiven: true, authenticate: env["FACTORVPN_TEST_AUTH_UI"] == "1")
            let copy = await vpn.onDemandCopyExists(connectionID: id)
            logger.notice("Test: On-Demand \(self.vpn.onDemandEnabled, privacy: .public), Kopie \(copy, privacy: .public)")
        case "ondemand-copy":
            // Only the copy, without On-Demand: the test then starts without a token via scutil, as
            // macOS would. With On-Demand on, macOS holds the extension's packets to this Mac's own
            // address, where the test server lives.
            let saved = await vpn.saveOnDemandCopy(connectionID: id)
            logger.notice("Test: Kopie gespeichert \(saved, privacy: .public)")
        case "ondemand-off":
            _ = await setOnDemand(false, for: id, consentGiven: false, authenticate: false)
            let copy = await vpn.onDemandCopyExists(connectionID: id)
            logger.notice("Test: On-Demand \(self.vpn.onDemandEnabled, privacy: .public), Kopie \(copy, privacy: .public)")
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
        Logger(subsystem: Identifiers.logSubsystem, category: "app").error("Test: Status \(wanted.rawValue, privacy: .public) nicht erreicht")
        return false
    }
}
#endif

extension AppModel {
    /// Previews and UI tests (launch argument `-FactorVPNSimulation YES`): no keychain, no
    /// extension, no VPN configuration; everything happens in memory.
    static func simulation(connections: Int = 3, setupCompleted: Bool = true, connectedIndex: Int? = nil,
                           freshSetup: Bool = false) -> AppModel {
        UserDefaults.removeStaleSuites(prefix: "FactorVPN.Simulation.")
        let defaults = UserDefaults(suiteName: "FactorVPN.Simulation.\(UUID().uuidString)") ?? .standard
        defaults.set(setupCompleted, forKey: "setupCompleted")
        let model = AppModel(simulated: true, defaults: defaults)
        if freshSetup { model.simulateFreshSetup() }
        let samples: [(String, String, AuthMode, CredentialPolicy)] = [
            ("Büro", "building.2", .passwordCode, .onConnect),
            ("Zuhause", "house", .passwordOnly, .never),
            ("Rechenzentrum", "server.rack", .staticChallenge, .always),
            ("Kunde Nord", "briefcase", .certificateOnly, .onConnect),
            ("Labor", "graduationcap", .codePassword, .never),
            ("Filiale Süd", "globe.europe.africa", .passwordCode, .onConnect),
            ("Cloud", "cloud", .passwordCode, .never),
            ("Funkstrecke", "antenna.radiowaves.left.and.right", .passwordOnly, .onConnect),
            ("Archiv", "lock.shield", .passwordCode, .always),
        ]
        for index in 0..<min(connections, samples.count) {
            let (name, symbol, mode, policy) = samples[index]
            var summary = ProfileSummary()
            summary.remotes = [RemoteChoice(host: "vpn\(index + 1).example.net", port: "1194", proto: "udp"),
                               RemoteChoice(host: "vpn\(index + 1).example.net", port: "443", proto: "tcp")]
            summary.dataCiphers = ["AES-256-GCM", "CHACHA20-POLY1305"]
            summary.needsPassword = mode != .certificateOnly
            summary.usesClientCertificate = mode == .certificateOnly
            summary.hasStaticChallenge = mode == .staticChallenge
            let settings = ConnectionSettings(name: name, symbol: symbol, username: mode == .certificateOnly ? "" : "test",
                                              authMode: mode, policy: policy, summary: summary)
            var fields: [SecretPayload.Field: Data] = [.profile: Data("client\n".utf8)]
            if mode.usesTOTP { fields[.totpSecret] = Data("JBSWY3DPEHPK3PXP".utf8) }
            model.library.insertSimulated(id: "sim-\(index)", settings: settings, secrets: SecretPayload.encode(fields))
        }
        model.selection = connections > 0 ? "sim-0" : nil
        if let connectedIndex { model.vpn.simulateConnected(id: "sim-\(connectedIndex)") }
        return model
    }
}

extension TunnelStatus {
    static func simulatedConnected(id: String) -> TunnelStatus {
        var status = TunnelStatus(state: .connected, ownedByCaller: true, connectionID: id)
        status.connectedSince = Date.now.addingTimeInterval(-754)
        status.vpnIPv4 = "10.8.0.2"
        status.vpnIPv6 = "fd00:8::1000"
        status.server = "vpn.example.net"
        status.serverProtocol = "UDPv4"
        status.bytesIn = 48_213_004
        status.bytesOut = 3_904_118
        status.tlsVersion = "TLSv1.3"
        status.tlsCipher = "TLS_AES_256_GCM_SHA384"
        status.dataCipher = "AES-256-GCM"
        return status
    }
}

extension UserDefaults {
    /// Simulations and tests use a suite of their own per run; without this, every run leaves a
    /// plist in the container. An hour's grace keeps suites of previews that are still open.
    nonisolated static func removeStaleSuites(prefix: String, olderThan age: TimeInterval = 3600) {
        let folder = URL.libraryDirectory.appending(path: "Preferences")
        let files = (try? FileManager.default.contentsOfDirectory(at: folder, includingPropertiesForKeys: [.contentModificationDateKey])) ?? []
        for file in files where file.lastPathComponent.hasPrefix(prefix) && file.pathExtension == "plist" {
            let modified = (try? file.resourceValues(forKeys: [.contentModificationDateKey]))?.contentModificationDate ?? .distantPast
            guard modified.timeIntervalSinceNow < -age else { continue }
            UserDefaults.standard.removePersistentDomain(forName: file.deletingPathExtension().lastPathComponent)
            try? FileManager.default.removeItem(at: file)
        }
    }
}

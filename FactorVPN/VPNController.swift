import CoreGraphics
import Foundation
import LocalAuthentication
import NetworkExtension
import Observation
import os

/// Starts and watches the tunnel. `providerConfiguration` holds only the connection ID: it is
/// readable by others and must never carry secrets. Credentials reach the extension only through
/// the XPC handover; the start options carry just the one-time token (SPEC 5.1, 5.2).
@Observable
final class VPNController {
    enum ConfigurationState: Equatable {
        case unknown
        case missing
        case installed
        /// The user declined "VPN-Konfigurationen hinzufügen" or saving failed.
        case failed(String)
    }

    private(set) var status: NEVPNStatus = .invalid
    private(set) var hasConfiguration = false
    private(set) var configurationState: ConfigurationState = .unknown
    /// The connection the system configuration currently starts (providerConfiguration).
    private(set) var configuredConnectionID: String?
    /// Status of the simulated tunnel for previews and UI tests.
    private(set) var simulatedTunnel: TunnelStatus?
    private(set) var lastError: String?
    private(set) var isAuthenticating = false
    private(set) var onDemandEnabled = false
    /// Set when the extension ended the tunnel because stage "Immer" needs a new login.
    private(set) var waitingForUnlockToReconnect = false

    #if DEBUG
    /// Acceptance tests of SPEC 5.5: start with an expired or an already used token.
    enum TokenTestMode: String { case normal, expired, reuse }
    @ObservationIgnored var tokenTestMode: TokenTestMode = .normal
    @ObservationIgnored private var lastToken: String?
    #endif

    @ObservationIgnored private var manager: NETunnelProviderManager?
    @ObservationIgnored private var statusObserver: (any NSObjectProtocol)?
    @ObservationIgnored private var unlockObserver: (any NSObjectProtocol)?
    @ObservationIgnored private var reconnectAfterUnlock: (id: String, name: String)?
    @ObservationIgnored private var lastSavedConnection: (id: String, name: String)?
    /// App-wide values for every session (SPEC 8.6); set by the app model.
    @ObservationIgnored var sessionOptions = SessionOptions()
    @ObservationIgnored var protocolOptions = ProtocolOptions()
    @ObservationIgnored var onEvent: ((String, Bool) -> Void)?
    @ObservationIgnored var onStatusChange: ((_ new: NEVPNStatus, _ old: NEVPNStatus) -> Void)?
    /// Before every connection attempt: after an app update the extension is replaced first (SPEC 12.2).
    /// Also covers the repeated login of stage "Immer", which starts here and not in the app model.
    @ObservationIgnored var ensureExtension: (() async -> Bool)?
    /// The configuration belongs to all users of this Mac; false while another one uses it.
    @ObservationIgnored var mayUseConfiguration: (() -> Bool)?
    @ObservationIgnored let simulated: Bool
    @ObservationIgnored private var simulation: Task<Void, Never>?
    private let logger = Logger(subsystem: Identifiers.logSubsystem, category: "vpn")

    /// Values of NEVPNProtocol that the settings window controls.
    struct ProtocolOptions: Equatable {
        var includeAllNetworks = false
        var excludeLocalNetworks = true
        var disconnectOnSleep = false
    }

    init(simulated: Bool = false) {
        self.simulated = simulated
        if simulated {
            status = .disconnected
            hasConfiguration = true
            configurationState = .installed
        }
    }

    func load() async {
        guard !simulated else { return }
        do {
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            use(managers.first)
            configurationState = managers.isEmpty ? .missing : .installed
        } catch {
            report(error, context: "Laden")
        }
    }

    /// Another user's app may have changed the shared configuration since it was loaded.
    func reloadConfiguration() async {
        guard !simulated else { return }
        guard let manager else {
            await load()
            return
        }
        do {
            try await manager.loadFromPreferences()
            guard manager.protocolConfiguration != nil else { throw NEVPNError(.configurationInvalid) }
            use(manager)
        } catch {
            await load()
        }
    }

    /// One configuration "FactorVPN" for all connections; only one can be active anyway (SPEC 8.6).
    /// The first save shows the system's "VPN-Konfigurationen hinzufügen" dialog.
    @discardableResult
    func installConfiguration() async -> Bool {
        if simulated {
            configurationState = .installed
            hasConfiguration = true
            return true
        }
        let manager = self.manager ?? NETunnelProviderManager()
        let proto = (manager.protocolConfiguration as? NETunnelProviderProtocol) ?? NETunnelProviderProtocol()
        proto.providerBundleIdentifier = Identifiers.extensionBundleID
        // Visible to every user in System Settings; therefore no server name here.
        proto.serverAddress = "FactorVPN"
        apply(protocolOptions, to: proto)
        manager.protocolConfiguration = proto
        manager.localizedDescription = "FactorVPN"
        manager.isEnabled = true
        let saved = await save(manager, context: "Speichern")
        configurationState = saved ? .installed : .failed(lastError ?? String(localized: "Nicht gespeichert"))
        return saved
    }

    /// Kept for the test scripts of stages 3 and 4.
    func installTestConfiguration() async {
        await installConfiguration()
    }

    /// Writes changed settings into the system configuration, if there is one.
    func applyProtocolOptions(_ options: ProtocolOptions) async {
        protocolOptions = options
        guard !simulated, let manager, let proto = manager.protocolConfiguration as? NETunnelProviderProtocol,
              differs(proto, from: options) else { return }
        apply(options, to: proto)
        manager.protocolConfiguration = proto
        await save(manager, context: "Einstellungen übernehmen")
    }

    private func apply(_ options: ProtocolOptions, to proto: NETunnelProviderProtocol) {
        proto.includeAllNetworks = options.includeAllNetworks
        // Without it, more specific routes of the local network (e.g. DHCP option 121, CVE-2024-3661)
        // and sockets bound to an interface would win over the tunnel's routes.
        proto.enforceRoutes = true
        // Effective together with includeAllNetworks or enforceRoutes (NEVPNProtocol documentation).
        proto.excludeLocalNetworks = options.excludeLocalNetworks
        proto.disconnectOnSleep = options.disconnectOnSleep
    }

    private func differs(_ proto: NETunnelProviderProtocol, from options: ProtocolOptions) -> Bool {
        proto.includeAllNetworks != options.includeAllNetworks || proto.excludeLocalNetworks != options.excludeLocalNetworks
            || proto.disconnectOnSleep != options.disconnectOnSleep || !proto.enforceRoutes
    }

    /// The system keeps the signing requirement of the extension with the configuration. After a
    /// switch between Developer ID and development signing it must be saved again, otherwise
    /// macOS reports "VPN-App ist nicht installiert" (CLAUDE.md).
    func refreshConfiguration(savedByBuild: String?, currentBuild: String) async -> Bool {
        guard !simulated, let manager, savedByBuild != currentBuild else { return false }
        return await save(manager, context: "Konfiguration erneuern")
    }

    func removeAllConfigurations() async {
        guard !simulated else { return }
        do {
            for manager in try await NETunnelProviderManager.loadAllFromPreferences() {
                manager.connection.stopVPNTunnel()
                try await manager.removeFromPreferences()
            }
        } catch {
            report(error, context: "Konfiguration entfernen")
        }
        use(nil)
        configurationState = .missing
    }

    // MARK: - Connecting

    /// A saved connection: reads the keychain item (Touch ID or password unless stage "Keine Abfrage").
    func connect(savedConnectionID id: String, name: String) async {
        guard !isAuthenticating else { return } // never two prompts at once (SPEC 5.2)
        if simulated {
            simulateConnect(id: id)
            return
        }
        lastError = nil
        lastSavedConnection = (id, name)
        isAuthenticating = true
        if let ensureExtension, await !ensureExtension() {
            isAuthenticating = false
            lastError = String(localized: "Die System Extension ist nicht bereit.")
            return
        }
        let reason = String(localized: "Mit „\(name)“ verbinden")
        let loaded = await Task.detached { CredentialStore.load(id, reason: reason) }.value
        isAuthenticating = false
        switch loaded {
        case .success(let (settings, secrets)):
            await start(settings.sessionRequest(connectionID: id, options: sessionOptions), secrets: secrets)
        case .failure(.cancelled):
            logger.notice("Anmeldung abgebrochen")
            lastError = String(localized: "Anmeldung abgebrochen")
        case .failure(let error):
            report(error, context: "Schlüsselbund")
        }
    }

    /// Hands the session over and starts the tunnel with the one-time token.
    func start(_ request: SessionRequest, secrets: Data) async {
        lastError = nil
        if simulated {
            simulateConnect(id: request.connectionID)
            return
        }
        await reloadConfiguration()
        lastError = nil
        if let mayUseConfiguration, !mayUseConfiguration() {
            lastError = AppModel.otherUserText
            return
        }
        if manager == nil { await installConfiguration() }
        guard let manager else { return }
        guard let client = XPCClient.forEmbeddedExtension() else {
            lastError = String(localized: "Dienstname der Extension nicht gefunden")
            return
        }
        await stopOtherConnection(than: request.connectionID)
        activeConnectionID = request.connectionID
        // The ID lets a relaunched app ask again for stage "Immer"; it is no secret (SPEC 5.1).
        // With On-Demand on it names the connection macOS starts; a manual start of another one keeps that.
        if let proto = manager.protocolConfiguration as? NETunnelProviderProtocol {
            var changed = false
            if !manager.isOnDemandEnabled, proto.providerConfiguration?[XPCWire.connectionIDKey] as? String != request.connectionID {
                proto.providerConfiguration = [XPCWire.connectionIDKey: request.connectionID]
                changed = true
            }
            // The configuration may still carry the settings of another user.
            if differs(proto, from: protocolOptions) {
                apply(protocolOptions, to: proto)
                changed = true
            }
            if changed {
                manager.protocolConfiguration = proto
                // Never connect with other protection than the settings show.
                guard await save(manager, context: "Verbindungs-ID speichern") else { return }
            }
        }
        do {
            var token: String
            #if DEBUG
            if tokenTestMode == .reuse, let lastToken {
                token = lastToken
                logger.notice("Test: bereits benutztes Token")
            } else {
                token = try await prepare(request, secrets: secrets, client: client)
            }
            lastToken = token
            if tokenTestMode == .expired {
                logger.notice("Test: Token erst nach Ablauf verwenden")
                try await Task.sleep(for: .seconds(XPCWire.sessionTokenLifetime + 2))
            }
            #else
            token = try await prepare(request, secrets: secrets, client: client)
            #endif
            try manager.connection.startVPNTunnel(options: [XPCWire.tokenOptionKey: token as NSString])
            token = ""
            logger.notice("Tunnel angefordert, Stufe \(request.policy.rawValue, privacy: .public)")
        } catch {
            report(error, context: "Verbinden")
        }
    }

    private func prepare(_ request: SessionRequest, secrets: Data, client: XPCClient) async throws -> String {
        guard case .sessionToken(let token) = try await client.send(.prepareSession(request), secrets: secrets) else {
            throw XPCClientError.unexpectedResponse
        }
        return token
    }

    /// Always possible without authentication (SPEC 5.3).
    func disconnect() {
        reconnectAfterUnlock = nil
        waitingForUnlockToReconnect = false
        if simulated {
            simulation?.cancel()
            status = .disconnected
            simulatedTunnel = nil
            return
        }
        manager?.connection.stopVPNTunnel()
    }

    /// Waits until the tunnel is up or has failed; for "Verbindung testen". nil means connected.
    func waitForResult(seconds: Int = 45) async -> String? {
        var sawProgress = false
        for _ in 0..<(seconds * 4) {
            switch status {
            case .connected: return nil
            case .connecting, .reasserting: sawProgress = true
            case .disconnected, .invalid:
                if sawProgress || lastError != nil {
                    // fetchLastDisconnectError arrives a moment later.
                    try? await Task.sleep(for: .milliseconds(500))
                    return lastError ?? String(localized: "Verbindung fehlgeschlagen")
                }
            default: break
            }
            try? await Task.sleep(for: .milliseconds(250))
        }
        return String(localized: "Keine Verbindung innerhalb von \(seconds) s")
    }

    /// Only one connection is active; switching ends the running one cleanly first (SPEC 8.6).
    private func stopOtherConnection(than id: String) async {
        guard status != .disconnected, status != .invalid, let current = activeConnectionID ?? configuredConnectionID,
              current != id else { return }
        logger.notice("Wechsel der Verbindung: laufende wird getrennt")
        manager?.connection.stopVPNTunnel()
        for _ in 0..<40 where status != .disconnected && status != .invalid {
            try? await Task.sleep(for: .milliseconds(250))
        }
    }

    /// The connection of the running tunnel as far as this app knows.
    private(set) var activeConnectionID: String?

    /// Unit tests: On-Demand copies cannot be deleted.
    @ObservationIgnored var simulatesUnreachableExtension = false

    func simulateMissingConfiguration() {
        guard simulated else { return }
        hasConfiguration = false
        configurationState = .missing
    }

    /// Another user's tunnel: the extension withholds every detail (SPEC 5.5).
    func simulateOtherUserTunnel(configuredID: String = UUID().uuidString) {
        guard simulated else { return }
        activeConnectionID = nil
        configuredConnectionID = configuredID
        status = .connected
        simulatedTunnel = TunnelStatus(state: .connected, ownedByCaller: false)
    }

    func simulateConnected(id: String) {
        guard simulated else { return }
        activeConnectionID = id
        status = .connected
        simulatedTunnel = .simulatedConnected(id: id)
    }

    private func simulateConnect(id: String) {
        simulation?.cancel()
        activeConnectionID = id
        status = .connecting
        simulatedTunnel = TunnelStatus(state: .connecting, ownedByCaller: true, connectionID: id)
        simulation = Task { [weak self] in
            try? await Task.sleep(for: .milliseconds(600))
            guard !Task.isCancelled, let self else { return }
            self.status = .connected
            self.simulatedTunnel = .simulatedConnected(id: id)
        }
    }

    // MARK: - On-Demand (SPEC 5.4)

    /// The caller has obtained consent and authentication. Only stage "Keine Abfrage".
    func enableOnDemand(connectionID id: String, settings: OnDemandSettings = OnDemandSettings()) async -> Bool {
        if simulated {
            onDemandEnabled = true
            configuredConnectionID = id
            return true
        }
        guard await saveOnDemandCopy(connectionID: id) else { return false }
        if manager == nil { await installConfiguration() }
        guard let manager, let proto = manager.protocolConfiguration as? NETunnelProviderProtocol else { return false }
        proto.providerConfiguration = [XPCWire.connectionIDKey: id]
        apply(protocolOptions, to: proto)
        manager.protocolConfiguration = proto
        manager.onDemandRules = Self.rules(for: settings)
        manager.isOnDemandEnabled = true
        await save(manager, context: "On-Demand einschalten")
        logger.notice("On-Demand eingeschaltet")
        return onDemandEnabled
    }

    /// Has the extension write its copy into the System keychain (SPEC 5.4).
    func saveOnDemandCopy(connectionID id: String) async -> Bool {
        lastError = nil
        if simulated { return true }
        guard let client = XPCClient.forEmbeddedExtension() else { return false }
        let loaded = await Task.detached { CredentialStore.load(id, reason: "", requiring: .never) }.value
        guard case .success(let (settings, secrets)) = loaded else {
            lastError = String(localized: "On-Demand ist nur mit der Stufe „Keine Abfrage“ möglich.")
            return false
        }
        do {
            guard case .ok = try await client.send(.saveOnDemandCopy(settings.sessionRequest(connectionID: id, options: sessionOptions)), secrets: secrets) else {
                throw XPCClientError.unexpectedResponse
            }
        } catch {
            report(error, context: "On-Demand-Kopie")
            return false
        }
        return true
    }

    /// SPEC 8.4. SSIDs are matched by the system; the app needs no location access for that.
    nonisolated static func rules(for settings: OnDemandSettings) -> [NEOnDemandRule] {
        let networks = settings.networks.map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        switch settings.mode {
        case .always:
            return [NEOnDemandRuleConnect()]
        case .onlyNetworks where !networks.isEmpty:
            let connect = NEOnDemandRuleConnect()
            connect.interfaceTypeMatch = .wiFi
            connect.ssidMatch = networks
            return [connect, NEOnDemandRuleDisconnect()]
        case .exceptNetworks where !networks.isEmpty:
            let trusted = NEOnDemandRuleDisconnect()
            trusted.interfaceTypeMatch = .wiFi
            trusted.ssidMatch = networks
            return [trusted, NEOnDemandRuleConnect()]
        case .onlyNetworks, .exceptNetworks:
            return [NEOnDemandRuleConnect()]
        }
    }

    /// False if the copy could not be deleted: with it, anyone can connect without authentication, so
    /// callers must not raise the stage then. On-Demand stays on in that case unless `evenIfCopyRemains`.
    func disableOnDemand(connectionID id: String, evenIfCopyRemains: Bool = false) async -> Bool {
        let deleted = await deleteOnDemandCopy(connectionID: id)
        guard deleted || evenIfCopyRemains else { return false }
        if simulated {
            onDemandEnabled = false
            return deleted
        }
        await reloadConfiguration()
        // The configuration is shared by all users; only the connection it names is switched off.
        if let manager, manager.isOnDemandEnabled, configuredConnectionID == nil || configuredConnectionID == id {
            manager.isOnDemandEnabled = false
            manager.onDemandRules = nil
            guard await save(manager, context: "On-Demand ausschalten") else { return false }
            logger.notice("On-Demand ausgeschaltet")
        }
        return deleted
    }

    private func deleteOnDemandCopy(connectionID id: String) async -> Bool {
        if simulated { return !simulatesUnreachableExtension }
        do {
            guard case .ok? = try await XPCClient.forEmbeddedExtension()?.send(.deleteOnDemandCopy(connectionID: id)) else {
                throw XPCClientError.unexpectedResponse
            }
            logger.notice("On-Demand-Kopie gelöscht")
            return true
        } catch {
            report(error, context: "On-Demand-Kopie löschen")
            return false
        }
    }

    func pruneOnDemandCopies(keeping id: String?) async {
        guard !simulated else { return }
        do {
            _ = try await XPCClient.forEmbeddedExtension()?.send(.pruneOnDemandCopies(keeping: id))
        } catch {
            report(error, context: "Verwaiste On-Demand-Kopien löschen")
        }
    }

    /// Switches On-Demand off without touching the copy, or back on with the rules kept in the
    /// configuration; for replacing the extension after an update (SPEC 12.2).
    func setOnDemandPaused(_ paused: Bool) async -> Bool {
        guard !simulated else { return true }
        guard let manager else { return false }
        manager.isOnDemandEnabled = !paused
        return await save(manager, context: paused ? "On-Demand anhalten" : "On-Demand fortsetzen")
    }

    func waitUntilDisconnected(seconds: Int = 15) async -> Bool {
        for _ in 0..<(seconds * 4) {
            if status == .disconnected || status == .invalid { return true }
            try? await Task.sleep(for: .milliseconds(250))
        }
        return false
    }

    func onDemandCopyExists(connectionID id: String) async -> Bool {
        if simulated { return onDemandEnabled && configuredConnectionID == id }
        guard case .flag(let exists)? = try? await XPCClient.forEmbeddedExtension()?.send(.onDemandCopyExists(connectionID: id)) else {
            return false
        }
        return exists
    }

    // MARK: - Status

    @discardableResult
    private func save(_ manager: NETunnelProviderManager, context: String) async -> Bool {
        do {
            try await manager.saveToPreferences()
            try await manager.loadFromPreferences()
            logger.notice("VPN-Konfiguration gespeichert")
            use(manager)
            configurationState = .installed
            return true
        } catch {
            report(error, context: context)
            return false
        }
    }

    private func use(_ manager: NETunnelProviderManager?) {
        self.manager = manager
        hasConfiguration = manager != nil
        onDemandEnabled = manager?.isOnDemandEnabled ?? false
        configuredConnectionID = (manager?.protocolConfiguration as? NETunnelProviderProtocol)?
            .providerConfiguration?[XPCWire.connectionIDKey] as? String
        status = manager?.connection.status ?? .invalid
        if let statusObserver { NotificationCenter.default.removeObserver(statusObserver) }
        guard let connection = manager?.connection else { return }
        statusObserver = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange, object: connection, queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated {
                self?.statusChanged()
            }
        }
    }

    private func statusChanged() {
        let previous = status
        status = manager?.connection.status ?? .invalid
        logger.notice("VPN-Status \(self.status.rawValue, privacy: .public)")
        if status != previous { onStatusChange?(status, previous) }
        guard status == .disconnected, previous != .disconnected, let connection = manager?.connection else { return }
        // The extension's reason for ending, e.g. a rejected login.
        Task {
            do {
                // The async variant reports the last error by throwing it.
                try await connection.fetchLastDisconnectError()
            } catch {
                lastError = error.localizedDescription
                onEvent?(error.localizedDescription, true)
                let nsError = error as NSError
                // The text may carry messages of the core with server names or parts of the profile.
                logger.error("Tunnel beendet: \(nsError.domain, privacy: .public) \(nsError.code, privacy: .public) \(error.localizedDescription, privacy: .private)")
                if nsError.domain == TunnelErrorCode.domain, nsError.code == TunnelErrorCode.reauthenticationRequired {
                    reauthenticate()
                }
            }
        }
    }

    /// Stage "Immer" after a lost connection: ask again, but only once the screen is unlocked.
    private func reauthenticate() {
        let configured = ((manager?.protocolConfiguration as? NETunnelProviderProtocol)?
            .providerConfiguration?[XPCWire.connectionIDKey] as? String)
            .map { (id: $0, name: manager?.localizedDescription ?? $0) }
        guard let saved = lastSavedConnection ?? configured else { return }
        if Self.screenIsLocked {
            logger.notice("Neue Anmeldung nach dem Entsperren")
            reconnectAfterUnlock = saved
            waitingForUnlockToReconnect = true
            if unlockObserver == nil {
                unlockObserver = DistributedNotificationCenter.default().addObserver(
                    forName: .init("com.apple.screenIsUnlocked"), object: nil, queue: .main
                ) { [weak self] _ in
                    MainActor.assumeIsolated { self?.screenUnlocked() }
                }
            }
        } else {
            logger.notice("Neue Anmeldung angefordert (Stufe Immer)")
            Task { await connect(savedConnectionID: saved.id, name: saved.name) }
        }
    }

    private func screenUnlocked() {
        guard let saved = reconnectAfterUnlock else { return }
        reconnectAfterUnlock = nil
        waitingForUnlockToReconnect = false
        logger.notice("Entsperrt; neue Anmeldung angefordert (Stufe Immer)")
        Task { await connect(savedConnectionID: saved.id, name: saved.name) }
    }

    private static var screenIsLocked: Bool {
        guard let session = CGSessionCopyCurrentDictionary() as? [String: Any] else { return false }
        return session["CGSSessionScreenIsLocked"] as? Bool ?? false
    }

    private func report(_ error: any Error, context: String) {
        let message: String
        if case XPCClientError.remote(.invalidSession(let reason)) = error {
            message = reason
        } else if let error = error as? XPCClientError {
            message = String(describing: error)
        } else if let error = error as? CredentialStore.StoreError {
            message = String(localized: "Schlüsselbund: \(String(describing: error))")
        } else {
            message = error.localizedDescription
        }
        let nsError = error as NSError
        logger.error("VPN \(context, privacy: .public): \(nsError.domain, privacy: .public) \(nsError.code, privacy: .public) \(message, privacy: .private)")
        lastError = message
        onEvent?(message, true)
    }
}

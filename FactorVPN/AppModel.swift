import AppKit
import Foundation
import LocalAuthentication
import NetworkExtension
import Observation
import ServiceManagement
import os

@Observable
final class AppModel {
    enum Location: Equatable {
        case applications
        case translocated
        case elsewhere(String)
    }

    enum Sheet: Identifiable, Equatable {
        case importProfile
        case edit(String)

        var id: String {
            switch self {
            case .importProfile: "import"
            case .edit(let id): "edit-" + id
            }
        }
    }

    struct Message: Identifiable, Equatable {
        let id = UUID()
        var title: String
        var text: String
    }

    let simulated: Bool
    let appSettings: AppSettings
    let systemExtension: SystemExtensionController
    let vpn: VPNController
    let settingsGuard: SettingsGuard
    let library: ConnectionLibrary
    let log = AppLog()
    let clipboard = ClipboardCode()
    let updates = UpdateController()

    var selection: String?
    var sheet: Sheet?
    var message: Message?
    /// A file dropped on the window, handed to the import sheet.
    var pendingImport: URL?
    /// Set by the menu command; the main window asks for confirmation.
    var deleteRequest: String?
    var removalRequested = false
    /// Everything is gone; the app only offers to quit now.
    var removalFinished = false
    var searchRequested = false
    private(set) var tunnelStatus: TunnelStatus?
    /// nil until the first ping; false if the extension of this build does not answer.
    private(set) var extensionReachable: Bool?
    private(set) var extensionBuild: String?
    private(set) var xpcResult: String?
    private(set) var isRemoving = false
    private(set) var extensionUpdate: ExtensionUpdateState = .idle
    /// macOS wants a new approval after an update: the setup steps are shown again (SPEC 12.2).
    private(set) var setupResumed = false
    private(set) var loginItemStatus: SMAppService.Status = .notRegistered

    let appBuild = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "?"
    let location: Location

    @ObservationIgnored private var observers: [any NSObjectProtocol] = []
    @ObservationIgnored private var connectedBeforeSleep: String?
    @ObservationIgnored private var started = false
    @ObservationIgnored private var reconciliation: Task<Void, Never>?
    @ObservationIgnored private let relaunchedInBackground: Bool
    private let logger = Logger(subsystem: Identifiers.logSubsystem, category: "app")

    nonisolated static let debugConnectionID = "debug"
    nonisolated static let debugConnectionName = "Entwicklung"
    static let otherUserText = String(localized: "Ein anderer Benutzer dieses Macs ist gerade mit FactorVPN verbunden oder nutzt On-Demand. Es ist immer nur eine Verbindung möglich; sobald sie getrennt ist, können Sie sich verbinden.")

    init(simulated: Bool = false, defaults: UserDefaults = .standard, relaunchedInBackground: Bool = false) {
        self.simulated = simulated
        self.relaunchedInBackground = relaunchedInBackground
        appSettings = AppSettings(defaults: defaults)
        systemExtension = SystemExtensionController(simulated: simulated)
        vpn = VPNController(simulated: simulated)
        settingsGuard = simulated
            ? SettingsGuard(defaults: defaults, authenticator: SimulatedAuthenticator(), observeSystem: false)
            : SettingsGuard(defaults: defaults)
        library = ConnectionLibrary(appSettings: appSettings, simulated: simulated)
        location = simulated ? .applications : Self.currentLocation()
        vpn.sessionOptions = appSettings.sessionOptions
        vpn.protocolOptions = protocolOptions
        vpn.mayUseConfiguration = { [weak self] in self.map { !$0.configurationUsedByOtherUser } ?? false }
        vpn.onEvent = { [weak self] text, isError in
            guard let self else { return }
            self.log.add(text, isError: isError)
            if isError, self.appSettings.notifications { Notifier.post(title: String(localized: "FactorVPN"), body: text) }
        }
        vpn.onStatusChange = { [weak self] new, old in self?.statusChanged(new, from: old) }
        updates.mayInstallNow = { [weak self] in self?.mayInstallUpdate ?? false }
        updates.onEvent = { [weak self] in self?.log.add($0, isError: $1) }
        systemExtension.onActivated = { [weak self] in
            Task {
                await self?.checkExtension()
                await self?.reconcileExtension()
            }
        }
        if simulated {
            extensionReachable = true
        } else {
            vpn.ensureExtension = { [weak self] in await self?.ensureCurrentExtension() ?? false }
        }
    }

    static func currentLocation(bundle: Bundle = .main) -> Location {
        let path = bundle.bundleURL.resolvingSymlinksInPath().path(percentEncoded: false)
        // Gatekeeper runs quarantined apps from a random read-only path (App Translocation).
        if path.contains("/AppTranslocation/") { return .translocated }
        let folder = bundle.bundleURL.deletingLastPathComponent().path(percentEncoded: false)
        return folder == "/Applications/" ? .applications : .elsewhere(folder)
    }

    // MARK: - Derived state

    var selectedConnection: SavedConnection? { library.connection(selection) }

    /// The connection the running tunnel belongs to, as far as this app can tell.
    var activeConnectionID: String? {
        if vpn.status == .disconnected || vpn.status == .invalid || otherUserSession { return nil }
        if simulated { return vpn.simulatedTunnel?.connectionID ?? vpn.activeConnectionID }
        return tunnelStatus?.connectionID ?? vpn.activeConnectionID ?? vpn.configuredConnectionID
    }

    /// macOS keeps one VPN configuration for all users of this Mac. The extension tells whether the
    /// running tunnel is this user's; another user's tunnel is shown only as active (SPEC 5.5).
    var otherUserSession: Bool {
        guard vpn.status != .disconnected, vpn.status != .invalid else { return false }
        if let status = displayedTunnelStatus { return status.ownedByCaller == false }
        // After an update the old extension still runs the tunnel and does not answer this app. The
        // connection named in the configuration then tells whose tunnel it is.
        guard !simulated, extensionReachable == false, let id = vpn.configuredConnectionID else { return false }
        return library.connection(id) == nil
    }

    /// Another user's tunnel or On-Demand uses the shared configuration; this app must not change it.
    var configurationUsedByOtherUser: Bool {
        if otherUserSession { return true }
        guard vpn.onDemandEnabled, let id = vpn.configuredConnectionID else { return false }
        return library.connection(id) == nil
    }

    func state(of id: String) -> ConnectionState {
        guard id == activeConnectionID else {
            if vpn.lastError != nil, vpn.activeConnectionID == id { return .failed }
            return .disconnected
        }
        switch vpn.status {
        case .connected: return .connected
        case .connecting: return .connecting
        case .reasserting: return .reconnecting
        case .disconnecting: return .disconnecting
        default: return .disconnected
        }
    }

    var overallState: ConnectionState {
        if otherUserSession { return vpn.status == .connected ? .connected : .connecting }
        if let id = activeConnectionID { return state(of: id) }
        return vpn.lastError != nil && vpn.activeConnectionID != nil ? .failed : .disconnected
    }

    var extensionReady: Bool { extensionReachable == true }
    var setupStepsDone: Bool { location == .applications && extensionReady && vpn.configurationState == .installed }
    var showsSetup: Bool { !appSettings.setupCompleted || location != .applications || (setupResumed && !setupStepsDone) }

    private var tunnelIsUp: Bool { vpn.status != .disconnected && vpn.status != .invalid }

    /// SPEC 12.2: never end a running connection for an update, and never restart under the user's hands.
    private var mayInstallUpdate: Bool {
        !tunnelIsUp && !vpn.onDemandEnabled && !vpn.isAuthenticating && sheet == nil && !isRemoving
            && reconciliation == nil && !NSApplication.shared.isActive
    }
    var displayedTunnelStatus: TunnelStatus? { simulated ? vpn.simulatedTunnel : tunnelStatus }

    // MARK: - Launch

    func start() async {
        guard !started else { return }
        started = true
        applyDockIcon()
        // Hidden, not without a window: a click on the Dock icon has to bring the window back.
        if relaunchedInBackground { NSApplication.shared.hide(nil) }
        refreshLoginItem()
        observeSystem()
        guard !simulated else {
            log.add(String(localized: "Simulation gestartet"))
            return
        }
        await vpn.load()
        await library.reload()
        await checkExtension()
        await refreshTunnelStatus()
        await resumePausedOnDemand()
        if configurationUsedByOtherUser {
            log.add(String(localized: "Ein anderer Benutzer dieses Macs verwendet die VPN-Konfiguration; sie bleibt unverändert."))
        }
        await reconcileExtension()
        startUpdatesAfterSetup()
        if selection == nil {
            selection = appSettings.lastConnectionID.flatMap { library.connection($0)?.id } ?? library.connections.first?.id
        }
        if appSettings.connectAtLaunch, !relaunchedInBackground, let id = appSettings.lastConnectionID, library.connection(id) != nil,
           vpn.status == .disconnected, extensionReachable == true {
            log.add(String(localized: "Verbinden beim Start"))
            await connect(id)
        }
    }

    /// Development builds have no place in the update feed.
    func startUpdatesAfterSetup() {
        #if !DEBUG
        if !showsSetup { updates.start() }
        #endif
    }

    func checkExtension() async {
        guard !simulated else {
            extensionReachable = systemExtension.state == .active
            return
        }
        do {
            guard let client = XPCClient.forEmbeddedExtension(),
                  case .pong(let info) = try await client.send(.ping) else { throw XPCClientError.unexpectedResponse }
            extensionReachable = true
            extensionBuild = info.extensionBuild
        } catch {
            extensionReachable = false
        }
    }

    // MARK: - Extension after an app update (SPEC 12.2)

    /// Compares the app with the active extension and replaces an older one as soon as no tunnel
    /// runs. Callers share one run, so that connecting waits for a replacement already in progress.
    func reconcileExtension() async {
        guard !simulated, location == .applications, !isRemoving else { return }
        if let reconciliation {
            await reconciliation.value
            return
        }
        let task = Task { await runReconciliation() }
        reconciliation = task
        await task.value
        reconciliation = nil
    }

    private func runReconciliation() async {
        if bundleWasReplaced {
            extensionUpdate = .appReplaced
            return
        }
        let enabled = await systemExtension.enabledBuild()
        let action = ExtensionUpdateAction.decide(ownBuild: appBuild, enabledBuild: enabled, tunnelUp: tunnelIsUp,
                                                  onDemand: vpn.onDemandEnabled, usedByOtherUser: configurationUsedByOtherUser)
        logger.notice("Extension-Abgleich: App \(self.appBuild, privacy: .public), aktiv \(enabled ?? "keine", privacy: .public) -> \(String(describing: action), privacy: .public)")
        switch action {
        case .none:
            extensionUpdate = .idle
            await verifyExtension()
        case .notInstalled:
            extensionUpdate = .idle
        case .replaceNow:
            await replaceExtension()
        case .waitForDisconnect:
            if extensionUpdate != .waitingForDisconnect {
                log.add(String(localized: "Update wird nach dem Trennen abgeschlossen; die Verbindung läuft weiter"))
            }
            extensionUpdate = .waitingForDisconnect
        case .askToInterrupt:
            extensionUpdate = .needsInterruption
        case .waitForOtherUser:
            extensionUpdate = .waitingForOtherUser
        case .newerActive:
            extensionUpdate = .newerActive
        }
    }

    private func replaceExtension() async {
        extensionUpdate = .replacing
        extensionReachable = false
        log.add(String(localized: "Update: System Extension wird ersetzt"))
        await activateExtension()
        switch systemExtension.state {
        case .needsApproval:
            extensionUpdate = .idle
            setupResumed = true
        case .willCompleteAfterReboot:
            extensionUpdate = .restartMac
        case .failed(let reason):
            extensionUpdate = .idle // the banner offers "Aktivieren" again
            log.add(String(localized: "System Extension nicht ersetzt: \(reason)"), isError: true)
        default:
            await verifyExtension()
        }
    }

    /// The configuration and the On-Demand copy follow only once the extension of this build answers.
    private func verifyExtension() async {
        for attempt in 1...10 {
            await checkExtension()
            if extensionReachable == true { break }
            logger.notice("Extension antwortet noch nicht, Versuch \(attempt, privacy: .public)")
            try? await Task.sleep(for: .seconds(1))
        }
        guard extensionReachable == true else {
            extensionUpdate = .restartMac
            log.add(String(localized: "Die System Extension antwortet nach dem Update nicht; ein Neustart des Macs hilft"), isError: true)
            return
        }
        extensionUpdate = .idle
        await pruneOnDemandCopies()
        await vpn.reloadConfiguration()
        guard !configurationUsedByOtherUser else { return }
        await vpn.applyProtocolOptions(protocolOptions)
        if await vpn.refreshConfiguration(savedByBuild: appSettings.configurationSavedByBuild, currentBuild: appBuild) {
            log.add(String(localized: "VPN-Konfiguration für diesen Build neu gespeichert"))
        }
        if vpn.configurationState == .installed { appSettings.configurationSavedByBuild = appBuild }
        await refreshOnDemandCopyAfterBuildChange()
    }

    /// "Update abschließen": with On-Demand the tunnel never stays down by itself, so the user
    /// agrees to a short interruption.
    func finishUpdateInterruptingTunnel() async {
        guard extensionUpdate == .needsInterruption, !configurationUsedByOtherUser else { return }
        appSettings.onDemandPausedForUpdate = true
        guard await vpn.setOnDemandPaused(true) else {
            appSettings.onDemandPausedForUpdate = false
            return
        }
        log.add(String(localized: "On-Demand für das Update angehalten"))
        vpn.disconnect()
        if await vpn.waitUntilDisconnected() {
            try? await Task.sleep(for: Self.settleTime)
            await reconcileExtension()
        }
        await resumePausedOnDemand()
        if extensionReachable != true { await reconcileExtension() }
    }

    /// Also after a crash or a restart in between: the user's protection must not stay off.
    private func resumePausedOnDemand() async {
        guard appSettings.onDemandPausedForUpdate else { return }
        guard await vpn.setOnDemandPaused(false) else { return }
        appSettings.onDemandPausedForUpdate = false
        log.add(String(localized: "On-Demand wieder eingeschaltet"))
    }

    /// Before connecting. Ends a tunnel of the old extension, because the user asked for a new connection.
    private func ensureCurrentExtension() async -> Bool {
        if extensionReachable != true { await checkExtension() }
        if extensionReachable == true { return true }
        if case .waitingForDisconnect = extensionUpdate, tunnelIsUp {
            vpn.disconnect()
            guard await vpn.waitUntilDisconnected() else { return false }
        }
        await reconcileExtension()
        return extensionReachable == true
    }

    /// Time for the old provider to finish before its extension is replaced.
    private static let settleTime = Duration.seconds(2)

    /// The bundle on disk belongs to another build: a second user's app installed an update.
    private var bundleWasReplaced: Bool {
        let info = NSDictionary(contentsOf: Bundle.main.bundleURL.appending(path: "Contents/Info.plist"))
        guard let build = info?["CFBundleVersion"] as? String else { return false }
        return build != appBuild
    }

    func relaunch() {
        let configuration = NSWorkspace.OpenConfiguration()
        configuration.createsNewApplicationInstance = true
        NSWorkspace.shared.openApplication(at: Bundle.main.bundleURL, configuration: configuration) { _, error in
            guard error == nil else { return }
            Task { @MainActor in NSApplication.shared.terminate(nil) }
        }
    }

    /// Activation of this build; waits until the new Mach service answers.
    func activateExtension() async {
        systemExtension.activate()
        for _ in 0..<240 {
            if systemExtension.state == .active {
                await checkExtension()
                if extensionReachable == true { break }
            } else if case .failed = systemExtension.state {
                break
            } else if systemExtension.state == .willCompleteAfterReboot {
                break
            } else if systemExtension.state == .needsApproval, extensionUpdate == .replacing {
                setupResumed = true
            }
            try? await Task.sleep(for: .milliseconds(500))
        }
        if extensionReachable == true { log.add(String(localized: "System Extension aktiv")) }
    }

    /// A copy without On-Demand is a leftover, e.g. of a deletion that failed; it would still start the
    /// tunnel without authentication. Unknown state (nothing loaded) deletes nothing.
    private func pruneOnDemandCopies() async {
        guard library.loadError == nil, vpn.configurationState == .installed || vpn.configurationState == .missing else { return }
        let inUse = vpn.onDemandEnabled || appSettings.onDemandPausedForUpdate
        var keep = inUse ? vpn.configuredConnectionID : nil
        if let id = keep, let policy = library.connection(id)?.settings.policy, policy != .never { keep = nil }
        #if DEBUG
        // The test scripts start from a copy without On-Demand.
        if keep == nil, ProcessInfo.processInfo.environment["FACTORVPN_TEST_PRUNE"] != "1" { keep = Self.debugConnectionID }
        #endif
        await vpn.pruneOnDemandCopies(keeping: keep)
    }

    /// The copy in the System keychain is readable only by the extension it was written for
    /// (ACL with the signing requirement); a new build writes it again.
    private func refreshOnDemandCopyAfterBuildChange() async {
        guard vpn.onDemandEnabled || appSettings.onDemandPausedForUpdate, let id = vpn.configuredConnectionID, extensionReachable == true,
              library.connection(id)?.settings.policy == .never,
              UserDefaults.standard.string(forKey: "onDemandCopyBuild") != appBuild else { return }
        if await vpn.saveOnDemandCopy(connectionID: id) {
            UserDefaults.standard.set(appBuild, forKey: "onDemandCopyBuild")
            log.add(String(localized: "On-Demand-Kopie für diesen Build neu geschrieben"))
        }
    }

    var protocolOptions: VPNController.ProtocolOptions {
        VPNController.ProtocolOptions(includeAllNetworks: appSettings.blockOutsideTunnel,
                                      excludeLocalNetworks: appSettings.allowLocalNetwork,
                                      disconnectOnSleep: appSettings.disconnectOnSleep)
    }

    func settingsChanged() async {
        vpn.sessionOptions = appSettings.sessionOptions
        await vpn.reloadConfiguration()
        // Otherwise applied at this user's next connection (VPNController.start).
        if configurationUsedByOtherUser {
            vpn.protocolOptions = protocolOptions
        } else {
            await vpn.applyProtocolOptions(protocolOptions)
        }
        applyDockIcon()
    }

    func applyDockIcon() {
        NSApplication.shared.setActivationPolicy(appSettings.showDockIcon ? .regular : .accessory)
    }

    private func observeSystem() {
        observers.append(NotificationCenter.default.addObserver(forName: NSApplication.didResignActiveNotification, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.updates.installWhenPossible() }
        })
        observers.append(NotificationCenter.default.addObserver(forName: NSApplication.didBecomeActiveNotification, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated {
                guard let self, self.bundleWasReplaced else { return }
                self.extensionUpdate = .appReplaced
            }
        })
        observers.append(NotificationCenter.default.addObserver(forName: NSApplication.willTerminateNotification, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.clipboard.clearNow() }
        })
        let workspace = NSWorkspace.shared.notificationCenter
        // Also posted when the user logs out (SPEC 8.6 "beim Abmelden trennen").
        observers.append(workspace.addObserver(forName: NSWorkspace.willPowerOffNotification, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated {
                guard let self, self.appSettings.disconnectOnLogout, self.activeConnectionID != nil else { return }
                self.logger.notice("Abmelden: Tunnel wird getrennt")
                self.vpn.disconnect()
            }
        })
        observers.append(workspace.addObserver(forName: NSWorkspace.willSleepNotification, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated {
                guard let self else { return }
                self.connectedBeforeSleep = self.vpn.status == .connected ? self.activeConnectionID : nil
            }
        })
        observers.append(workspace.addObserver(forName: NSWorkspace.didWakeNotification, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated {
                guard let self, self.appSettings.disconnectOnSleep, self.appSettings.afterSleep == .reconnect,
                      let id = self.connectedBeforeSleep else { return }
                self.connectedBeforeSleep = nil
                // macOS ended the tunnel for sleep (disconnectOnSleep); bring it back.
                Task {
                    try? await Task.sleep(for: .seconds(3))
                    if self.vpn.status == .disconnected { await self.connect(id) }
                }
            }
        })
    }

    private func statusChanged(_ new: NEVPNStatus, from old: NEVPNStatus) {
        let name = activeConnectionID.flatMap { library.connection($0)?.name } ?? vpn.activeConnectionID.flatMap { library.connection($0)?.name }
        switch new {
        case .connected:
            log.add(String(localized: "Verbunden"))
            if appSettings.notifications { Notifier.post(title: String(localized: "Verbunden"), body: name ?? "FactorVPN") }
        case .disconnected where old != .invalid:
            log.add(String(localized: "Getrennt"))
            if appSettings.notifications, old == .connected || old == .reasserting {
                Notifier.post(title: String(localized: "Getrennt"), body: name ?? "FactorVPN")
            }
            updates.installWhenPossible()
            if extensionUpdate == .waitingForDisconnect || extensionUpdate == .waitingForOtherUser {
                Task {
                    try? await Task.sleep(for: Self.settleTime)
                    if !tunnelIsUp { await reconcileExtension() }
                }
            }
        case .reasserting:
            log.add(String(localized: "Verbindet erneut"))
        default:
            break
        }
    }

    // MARK: - Polling

    /// One status query, e.g. before connecting, without waiting for the next poll.
    func refreshTunnelStatus() async {
        guard !simulated, vpn.status != .disconnected, vpn.status != .invalid,
              case .status(let status)? = try? await XPCClient.forEmbeddedExtension()?.send(.status) else { return }
        tunnelStatus = status
    }

    /// Status and session log from the extension; the extension decides what this user may see.
    func pollStatus() async {
        while !Task.isCancelled {
            if !simulated, let client = XPCClient.forEmbeddedExtension() {
                if vpn.status == .connected || vpn.status == .reasserting || vpn.status == .connecting,
                   case .status(let status)? = try? await client.send(.status) {
                    // The tunnel tests read this line as proof of the status handover.
                    if status.state != tunnelStatus?.state || (status.bytesIn > 0) != ((tunnelStatus?.bytesIn ?? 0) > 0) {
                        logger.notice("Tunnelstatus \(status.state.rawValue, privacy: .public): eigene Sitzung \(status.ownedByCaller, privacy: .public), IPv4 \(status.vpnIPv4 != nil, privacy: .public), IPv6 \(status.vpnIPv6 != nil, privacy: .public), Server \(status.server != nil, privacy: .public), Daten empfangen \(status.bytesIn > 0, privacy: .public)")
                    }
                    tunnelStatus = status
                } else if vpn.status == .disconnected || vpn.status == .invalid {
                    tunnelStatus = nil
                }
                if case .log(let entries)? = try? await client.send(.log(after: log.tunnelSequence)) {
                    log.merge(entries)
                }
            }
            try? await Task.sleep(for: .seconds(2))
        }
    }

    // MARK: - Connecting

    func connect(_ id: String) async {
        guard let connection = library.connection(id) else { return }
        if await isBlockedByOtherUser() {
            log.add(String(localized: "Verbinden nicht möglich: Ein anderer Benutzer dieses Macs ist verbunden."), isError: true)
            message = Message(title: String(localized: "Ein anderer Benutzer ist verbunden"), text: Self.otherUserText)
            return
        }
        appSettings.lastConnectionID = id
        log.add(String(localized: "Verbinden mit „\(connection.name)“"))
        await vpn.connect(savedConnectionID: id, name: connection.name)
    }

    /// Ending another user's tunnel or changing the configuration their On-Demand uses is up to that
    /// user or an administrator, not a side effect of connecting or testing.
    private func isBlockedByOtherUser() async -> Bool {
        await vpn.reloadConfiguration()
        await refreshTunnelStatus()
        return configurationUsedByOtherUser
    }

    func disconnect() {
        log.add(String(localized: "Trennen"))
        vpn.disconnect()
    }

    func toggle(_ id: String) async {
        switch state(of: id) {
        case .connected, .connecting, .reconnecting: disconnect()
        default: await connect(id)
        }
    }

    // MARK: - Saving

    /// After the import: a new connection. Protected by "Änderungen schützen" (SPEC 5.3).
    func addConnection(form: ConnectionForm, profile: String, summary: ProfileSummary) async -> String? {
        guard await settingsGuard.authorize(reason: String(localized: "Eine Verbindung hinzufügen")) else { return nil }
        let settings = form.settings(summary: summary)
        let secrets = SecretPayload.encode(form.secretFields(profile: profile))
        switch await library.save(settings: settings, secrets: secrets) {
        case .success(let id):
            log.add(String(localized: "Verbindung „\(settings.displayName)“ gespeichert, Stufe \(settings.policy.text)"))
            selection = id
            return id
        case .failure(let error):
            message = Message(title: String(localized: "Speichern fehlgeschlagen"), text: String(describing: error))
            return nil
        }
    }

    /// The editor. A new stage always asks (SPEC 5.2); new secrets need the stored ones to merge,
    /// which asks as well unless the stage is "Keine Abfrage".
    func saveEdits(_ id: String, form: ConnectionForm, connectionSettings: ConnectionSettings) async -> Bool {
        guard let previous = library.connection(id)?.settings else { return false }
        var settings = form.settings(summary: previous.summary, base: connectionSettings)
        let policyChanged = settings.policy != previous.policy
        var removed: Set<SecretPayload.Field> = []
        if !settings.authMode.usesPassword, previous.authMode.usesPassword { removed.insert(.password) }
        if !settings.authMode.usesTOTP, previous.authMode.usesTOTP { removed.insert(.totpSecret) }
        let needsSecrets = policyChanged || form.changesSecrets || !removed.isEmpty

        if !needsSecrets {
            guard await settingsGuard.authorize(reason: String(localized: "Die Verbindung ändern")) else { return false }
            settings.policy = previous.policy
            if case .failure(let error) = await library.update(id, settings: settings) {
                message = Message(title: String(localized: "Speichern fehlgeschlagen"), text: String(describing: error))
                return false
            }
        } else {
            let reason = policyChanged ? String(localized: "Die Abfragestufe ändern") : String(localized: "Die Zugangsdaten ersetzen")
            guard let context = await settingsGuard.authenticate(reason: reason) else { return false }
            guard case .success(let stored) = await library.secrets(id, reason: reason, context: context),
                  let merged = SecretPayload.merge(stored, with: form.secretFields(profile: nil), remove: removed) else {
                message = Message(title: String(localized: "Speichern fehlgeschlagen"),
                                  text: String(localized: "Die gespeicherten Zugangsdaten ließen sich nicht lesen."))
                return false
            }
            // First the copy, then the stage: with the copy left, anyone could go on connecting without Touch ID.
            if settings.policy != .never {
                let wasOn = onDemandIsOn(for: id)
                guard await withdrawOnDemand(id) else { return false }
                if wasOn { log.add(String(localized: "On-Demand ausgeschaltet: nur mit der Stufe „Keine Abfrage“ möglich")) }
            }
            if case .failure(let error) = await library.save(id: id, settings: settings, secrets: merged, context: context) {
                message = Message(title: String(localized: "Speichern fehlgeschlagen"), text: String(describing: error))
                return false
            }
        }
        log.add(String(localized: "Verbindung „\(settings.displayName)“ geändert"))
        await reconcileOnDemand(id, previous: previous, now: settings, secretsChanged: needsSecrets)
        return true
    }

    /// SPEC 5.4: On-Demand off and the copy gone, or nothing further happens.
    private func withdrawOnDemand(_ id: String) async -> Bool {
        // Without an extension nothing can start from a copy, and the next one prunes it first.
        let noExtension = simulated ? false : await systemExtension.enabledBuild() == nil
        if await vpn.disableOnDemand(connectionID: id, evenIfCopyRemains: noExtension) || noExtension {
            // Otherwise the end of the pause would switch On-Demand on again.
            if vpn.configuredConnectionID == id { appSettings.onDemandPausedForUpdate = false }
            return true
        }
        message = Message(title: String(localized: "Änderung nicht möglich"),
                          text: String(localized: "Die Kopie der Zugangsdaten für On-Demand ließ sich nicht löschen, weil die Netzwerkerweiterung nicht antwortet. Mit ihr ließe sich weiter ohne Abfrage verbinden; deshalb wurde nichts geändert. Schließen Sie ein ausstehendes Update ab oder starten Sie den Mac neu und versuchen Sie es dann erneut."))
        return false
    }

    /// SPEC 5.4: the copy follows changed credentials and rules. A changed stage removed it before saving.
    private func reconcileOnDemand(_ id: String, previous: ConnectionSettings, now settings: ConnectionSettings, secretsChanged: Bool) async {
        guard onDemandIsOn(for: id), settings.policy == .never else { return }
        if secretsChanged || previous.onDemand != settings.onDemand || previous.remote != settings.remote
                    || previous.routing != settings.routing || previous.forcedProtocol != settings.forcedProtocol {
            _ = await vpn.enableOnDemand(connectionID: id, settings: settings.onDemand)
        }
    }

    func delete(_ id: String) async {
        guard let connection = library.connection(id),
              await settingsGuard.authorize(reason: String(localized: "Die Verbindung „\(connection.name)“ löschen")) else { return }
        // The copy may exist without On-Demand; deleting is harmless if not.
        guard await withdrawOnDemand(id) else { return }
        if activeConnectionID == id { vpn.disconnect() }
        if case .failure(let error) = await library.delete(id) {
            message = Message(title: String(localized: "Löschen fehlgeschlagen"), text: String(describing: error))
            return
        }
        log.add(String(localized: "Verbindung „\(connection.name)“ gelöscht"))
        if selection == id { selection = library.connections.first?.id }
    }

    // MARK: - On-Demand

    func onDemandIsOn(for id: String) -> Bool { vpn.onDemandEnabled && vpn.configuredConnectionID == id }

    /// Only with "Keine Abfrage", after consent and authentication (SPEC 5.4).
    func setOnDemand(_ enabled: Bool, for id: String, consentGiven: Bool, authenticate: Bool = true) async -> Bool {
        guard let connection = library.connection(id) else { return false }
        await vpn.reloadConfiguration()
        if enabled {
            guard consentGiven, connection.settings.policy == .never else { return false }
            guard !configurationUsedByOtherUser else {
                message = Message(title: String(localized: "On-Demand nicht möglich"), text: Self.otherUserText)
                return false
            }
            if authenticate {
                guard await settingsGuard.authenticate(reason: String(localized: "On-Demand einschalten")) != nil else { return false }
            }
            if let other = vpn.configuredConnectionID, other != id, vpn.onDemandEnabled {
                guard await withdrawOnDemand(other) else { return false }
            }
            let ok = await vpn.enableOnDemand(connectionID: id, settings: connection.settings.onDemand)
            if ok {
                UserDefaults.standard.set(appBuild, forKey: "onDemandCopyBuild")
                log.add(String(localized: "On-Demand für „\(connection.name)“ eingeschaltet"))
            }
            return ok
        } else {
            if authenticate {
                guard await settingsGuard.authorize(reason: String(localized: "On-Demand ausschalten")) else { return false }
            }
            // The stage stays "Keine Abfrage", so a copy left behind may wait for the next launch.
            if await !vpn.disableOnDemand(connectionID: id, evenIfCopyRemains: true) {
                log.add(String(localized: "Die Kopie der Zugangsdaten für On-Demand wird gelöscht, sobald die Netzwerkerweiterung wieder antwortet"), isError: true)
            }
            guard !onDemandIsOn(for: id) else { return false }
            if vpn.configuredConnectionID == id { appSettings.onDemandPausedForUpdate = false }
            log.add(String(localized: "On-Demand für „\(connection.name)“ ausgeschaltet"))
            return true
        }
    }

    // MARK: - Code

    /// SPEC 8.5: after authentication; the clipboard is cleared after 30 s if unchanged.
    func copyCode(_ id: String) async {
        guard let connection = library.connection(id), connection.settings.authMode.usesTOTP else { return }
        guard let context = await settingsGuard.authenticate(reason: String(localized: "Den Code für „\(connection.name)“ kopieren")) else { return }
        guard let totp = await totp(for: id, context: context) else {
            message = Message(title: String(localized: "Code kopieren"), text: String(localized: "Das TOTP-Secret ließ sich nicht lesen."))
            return
        }
        clipboard.copy(totp.code())
        log.add(String(localized: "Code für „\(connection.name)“ kopiert; die Zwischenablage wird nach 30 s geleert"))
    }

    /// The TOTP of a saved connection; reading the secret needs an authenticated context.
    func totp(for id: String, context: LAContext) async -> TOTP? {
        guard let connection = library.connection(id),
              case .success(let data) = await library.secrets(id, reason: String(localized: "Den Code anzeigen"), context: context),
              let fields = try? SecretPayload.decode(data) else { return nil }
        defer { fields.values.forEach { $0.wipe() } }
        guard let secret = fields[.totpSecret] else { return nil }
        return try? TOTP(base32: secret, parameters: connection.settings.totp)
    }

    // MARK: - Testing a connection

    /// "Verbindung testen" (SPEC 8.4): connects with the given data, then disconnects again.
    /// Returns nil on success, otherwise the reason.
    func testConnection(request: SessionRequest, secrets: Data) async -> String? {
        log.add(String(localized: "Verbindung wird getestet"))
        if await isBlockedByOtherUser() {
            log.add(String(localized: "Verbinden nicht möglich: Ein anderer Benutzer dieses Macs ist verbunden."), isError: true)
            return Self.otherUserText
        }
        if !simulated, await !ensureCurrentExtension() { return String(localized: "Die System Extension ist nicht bereit.") }
        await vpn.start(request, secrets: secrets)
        let result = await vpn.waitForResult(seconds: request.connectTimeout + 10)
        vpn.disconnect()
        if let result {
            log.add(String(localized: "Test fehlgeschlagen: \(result)"), isError: true)
        } else {
            log.add(String(localized: "Test erfolgreich"))
        }
        return result
    }

    // MARK: - Setup

    func installConfiguration() async {
        if await vpn.installConfiguration() {
            appSettings.configurationSavedByBuild = appBuild
            log.add(String(localized: "VPN-Konfiguration angelegt"))
        }
    }

    func openExtensionSettings() {
        SMAppService.openSystemSettingsLoginItems()
    }

    func refreshLoginItem() {
        loginItemStatus = simulated ? .notRegistered : SMAppService.mainApp.status
    }

    func setLaunchAtLogin(_ enabled: Bool) async {
        if !settingsGuard.allowsSettingsChange {
            guard await settingsGuard.authorize(reason: String(localized: "Start bei Anmeldung ändern")) else { return }
        }
        settingsGuard.endOneChange()
        guard !simulated else { return }
        do {
            if enabled { try SMAppService.mainApp.register() } else { try await SMAppService.mainApp.unregister() }
        } catch {
            message = Message(title: String(localized: "Start bei Anmeldung"), text: error.localizedDescription)
        }
        refreshLoginItem()
    }

    // MARK: - Removing everything (SPEC 8.3)

    func removeEverything() async {
        guard await settingsGuard.authorize(reason: String(localized: "FactorVPN vollständig entfernen")) else { return }
        await reconciliation?.value
        isRemoving = true
        defer { isRemoving = false }
        extensionUpdate = .idle
        logger.notice("Vollständiges Entfernen gestartet")
        var problems: [String] = []
        let installed = simulated ? nil : await systemExtension.enabledBuild()
        if let installed {
            // Only the extension of this build answers. After an update the old one has to go first,
            // or the On-Demand copies would stay in the System keychain.
            if installed != appBuild {
                guard !configurationUsedByOtherUser else {
                    message = Message(title: String(localized: "FactorVPN wurde nicht entfernt"), text: Self.otherUserText)
                    return
                }
                await stopForRemoval()
                await activateExtension()
            }
            do {
                guard case .ok = try await XPCClient.forEmbeddedExtension()?.send(.prepareRemoval) else { throw XPCClientError.unexpectedResponse }
            } catch XPCClientError.remote(.notPermitted) {
                message = Message(title: String(localized: "FactorVPN wurde nicht entfernt"),
                                  text: String(localized: "Ein anderer Benutzer dieses Macs verwendet FactorVPN. Nur ein Administrator kann es dann für alle entfernen."))
                return
            } catch {
                problems.append(String(localized: "Systemkopien: \(String(describing: error))"))
            }
        }
        await stopForRemoval()
        await vpn.removeAllConfigurations()
        if case .failure(let error) = await library.deleteEverything() {
            problems.append(String(localized: "Schlüsselbund: \(String(describing: error))"))
        }
        if !simulated, SMAppService.mainApp.status == .enabled { try? await SMAppService.mainApp.unregister() }
        if simulated || installed != nil {
            systemExtension.deactivate()
            // macOS asks for an administrator's password; there is no telling how long that takes.
            while systemExtension.state == .requesting || systemExtension.state == .needsApproval {
                try? await Task.sleep(for: .milliseconds(500))
            }
        }
        switch systemExtension.state {
        case .deactivated, .willCompleteAfterReboot: break
        case _ where !simulated && installed == nil: break
        case .failed(let reason): problems.append(String(localized: "System Extension: \(reason)"))
        default: problems.append(String(localized: "System Extension: keine Antwort"))
        }
        appSettings.removeAll()
        selection = nil
        extensionReachable = simulated ? true : false
        if problems.isEmpty {
            removalFinished = true
        } else {
            message = Message(title: String(localized: "Nicht alles wurde entfernt"), text: problems.joined(separator: "\n"))
        }
        log.add(String(localized: "Vollständiges Entfernen beendet"), isError: !problems.isEmpty)
    }

    /// Leaves without the usual termination, which would write settings and window positions again.
    func quitAfterRemoval() {
        guard !simulated else {
            removalFinished = false
            return
        }
        NSWorkspace.shared.activateFileViewerSelecting([Bundle.main.bundleURL])
        if let domain = Bundle.main.bundleIdentifier { UserDefaults.standard.removePersistentDomain(forName: domain) }
        let files = FileManager.default
        for folder in [URL.libraryDirectory.appending(path: "Caches"), .libraryDirectory.appending(path: "HTTPStorages"),
                       .libraryDirectory.appending(path: "Saved Application State"), .applicationSupportDirectory,
                       files.temporaryDirectory] {
            for item in (try? files.contentsOfDirectory(at: folder, includingPropertiesForKeys: nil)) ?? [] {
                try? files.removeItem(at: item)
            }
        }
        exit(0)
    }

    private func stopForRemoval() async {
        if vpn.onDemandEnabled { _ = await vpn.setOnDemandPaused(true) }
        vpn.disconnect()
        _ = await vpn.waitUntilDisconnected()
    }

    func simulateExtensionUpdate(_ state: ExtensionUpdateState) {
        guard simulated else { return }
        extensionUpdate = state
    }

    /// Simulation of a first launch: extension and VPN configuration still missing.
    func simulateFreshSetup() {
        guard simulated else { return }
        systemExtension.deactivate()
        extensionReachable = false
        vpn.simulateMissingConfiguration()
    }

    // MARK: - Development

    func pingExtension() async {
        guard let client = XPCClient.forEmbeddedExtension() else {
            xpcResult = String(localized: "Dienstname der Extension nicht gefunden")
            return
        }
        do {
            let response = try await client.send(.ping)
            guard case .pong(let info) = response else { throw XPCClientError.unexpectedResponse }
            logger.notice("XPC-Antwort: Extension-Build \(info.extensionBuild, privacy: .public), Benutzer-ID \(info.peerUserID, privacy: .public)")
            xpcResult = info.extensionBuild == appBuild
                ? String(localized: "Antwort von Build \(info.extensionBuild), Benutzer-ID \(info.peerUserID)")
                : String(localized: "Antwort von Build \(info.extensionBuild), erwartet \(appBuild)")
        } catch {
            logger.error("XPC-Ping fehlgeschlagen: \(String(describing: error), privacy: .public)")
            xpcResult = String(localized: "Keine Antwort: \(String(describing: error))")
        }
        message = Message(title: "XPC", text: xpcResult ?? "")
    }
}

/// The state shown for a connection; always with symbol and text, never color alone (SPEC 8.1).
enum ConnectionState: Equatable {
    case disconnected, connecting, connected, reconnecting, disconnecting, failed
}

/// For previews and UI tests: every authentication succeeds at once.
nonisolated struct SimulatedAuthenticator: OwnerAuthenticator {
    func authenticate(reason: String) async throws -> LAContext { LAContext() }
}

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

    var selection: String?
    var sheet: Sheet?
    var message: Message?
    /// A file dropped on the window, handed to the import sheet.
    var pendingImport: URL?
    /// Set by the menu command; the main window asks for confirmation.
    var deleteRequest: String?
    var removalRequested = false
    var searchRequested = false
    private(set) var tunnelStatus: TunnelStatus?
    /// nil until the first ping; false if the extension of this build does not answer.
    private(set) var extensionReachable: Bool?
    private(set) var extensionBuild: String?
    private(set) var xpcResult: String?
    private(set) var isRemoving = false
    private(set) var loginItemStatus: SMAppService.Status = .notRegistered

    let appBuild = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "?"
    let location: Location

    @ObservationIgnored private var observers: [any NSObjectProtocol] = []
    @ObservationIgnored private var connectedBeforeSleep: String?
    @ObservationIgnored private var started = false
    private let logger = Logger(subsystem: Identifiers.logSubsystem, category: "app")

    nonisolated static let debugConnectionID = "debug"
    nonisolated static let debugConnectionName = "Entwicklung"
    static let otherUserText = String(localized: "Ein anderer Benutzer dieses Macs ist gerade mit FactorVPN verbunden oder nutzt On-Demand. Es ist immer nur eine Verbindung möglich; sobald sie getrennt ist, können Sie sich verbinden.")

    init(simulated: Bool = false, defaults: UserDefaults = .standard) {
        self.simulated = simulated
        appSettings = AppSettings(defaults: defaults)
        systemExtension = SystemExtensionController(simulated: simulated)
        vpn = VPNController(simulated: simulated)
        settingsGuard = simulated
            ? SettingsGuard(defaults: defaults, authenticator: SimulatedAuthenticator(), observeSystem: false)
            : SettingsGuard(defaults: defaults)
        library = ConnectionLibrary(appSettings: appSettings, simulated: simulated)
        location = simulated ? .applications : Self.currentLocation()
        vpn.sessionOptions = appSettings.sessionOptions
        vpn.onEvent = { [weak self] text, isError in
            guard let self else { return }
            self.log.add(text, isError: isError)
            if isError, self.appSettings.notifications { Notifier.post(title: String(localized: "FactorVPN"), body: text) }
        }
        vpn.onStatusChange = { [weak self] new, old in self?.statusChanged(new, from: old) }
        if simulated { extensionReachable = true }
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
        return displayedTunnelStatus?.ownedByCaller == false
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
    var showsSetup: Bool { !appSettings.setupCompleted || location != .applications }
    var displayedTunnelStatus: TunnelStatus? { simulated ? vpn.simulatedTunnel : tunnelStatus }

    // MARK: - Launch

    func start() async {
        guard !started else { return }
        started = true
        applyDockIcon()
        refreshLoginItem()
        observeSystem()
        guard !simulated else {
            log.add(String(localized: "Simulation gestartet"))
            return
        }
        systemExtension.refresh()
        await vpn.load()
        await library.reload()
        await refreshTunnelStatus()
        if configurationUsedByOtherUser {
            log.add(String(localized: "Ein anderer Benutzer dieses Macs verwendet die VPN-Konfiguration; sie bleibt unverändert."))
        } else {
            await vpn.applyProtocolOptions(protocolOptions)
            if await vpn.refreshConfiguration(savedByBuild: appSettings.configurationSavedByBuild, currentBuild: appBuild) {
                log.add(String(localized: "VPN-Konfiguration für diesen Build neu gespeichert"))
            }
            if vpn.configurationState == .installed { appSettings.configurationSavedByBuild = appBuild }
        }
        await checkExtension()
        await refreshOnDemandCopyAfterBuildChange()
        if selection == nil {
            selection = appSettings.lastConnectionID.flatMap { library.connection($0)?.id } ?? library.connections.first?.id
        }
        if appSettings.connectAtLaunch, let id = appSettings.lastConnectionID, library.connection(id) != nil,
           vpn.status == .disconnected, extensionReachable == true {
            log.add(String(localized: "Verbinden beim Start"))
            await connect(id)
        }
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
            }
            try? await Task.sleep(for: .milliseconds(500))
        }
        if extensionReachable == true { log.add(String(localized: "System Extension aktiv")) }
    }

    /// The copy in the System keychain is readable only by the extension it was written for
    /// (ACL with the signing requirement); a new build writes it again.
    private func refreshOnDemandCopyAfterBuildChange() async {
        guard vpn.onDemandEnabled, let id = vpn.configuredConnectionID, extensionReachable == true,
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
        await refreshTunnelStatus()
        if otherUserSession {
            // Ending it is up to that user or an administrator, not a side effect of connecting.
            log.add(String(localized: "Verbinden nicht möglich: Ein anderer Benutzer dieses Macs ist verbunden."), isError: true)
            message = Message(title: String(localized: "Ein anderer Benutzer ist verbunden"), text: Self.otherUserText)
            return
        }
        if extensionReachable == false { await checkExtension() }
        appSettings.lastConnectionID = id
        log.add(String(localized: "Verbinden mit „\(connection.name)“"))
        await vpn.connect(savedConnectionID: id, name: connection.name)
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
            if case .failure(let error) = await library.save(id: id, settings: settings, secrets: merged, context: context) {
                message = Message(title: String(localized: "Speichern fehlgeschlagen"), text: String(describing: error))
                return false
            }
        }
        log.add(String(localized: "Verbindung „\(settings.displayName)“ geändert"))
        await reconcileOnDemand(id, previous: previous, now: settings, secretsChanged: needsSecrets)
        return true
    }

    /// SPEC 5.4: the copy goes when the stage changes and follows changed credentials and rules.
    private func reconcileOnDemand(_ id: String, previous: ConnectionSettings, now settings: ConnectionSettings, secretsChanged: Bool) async {
        guard onDemandIsOn(for: id) else { return }
        if settings.policy != .never {
            await vpn.disableOnDemand(connectionID: id)
            log.add(String(localized: "On-Demand ausgeschaltet: nur mit der Stufe „Keine Abfrage“ möglich"))
        } else if secretsChanged || previous.onDemand != settings.onDemand || previous.remote != settings.remote
                    || previous.routing != settings.routing || previous.forcedProtocol != settings.forcedProtocol {
            _ = await vpn.enableOnDemand(connectionID: id, settings: settings.onDemand)
        }
    }

    func delete(_ id: String) async {
        guard let connection = library.connection(id),
              await settingsGuard.authorize(reason: String(localized: "Die Verbindung „\(connection.name)“ löschen")) else { return }
        if activeConnectionID == id { vpn.disconnect() }
        // The copy may exist without On-Demand (test scripts); deleting is harmless if not.
        await vpn.disableOnDemand(connectionID: id)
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
                await vpn.disableOnDemand(connectionID: other)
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
            await vpn.disableOnDemand(connectionID: id)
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
        guard await settingsGuard.authorize(reason: String(localized: "Start bei Anmeldung ändern")) else { return }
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
        isRemoving = true
        defer { isRemoving = false }
        logger.notice("Vollständiges Entfernen gestartet")
        vpn.disconnect()
        for _ in 0..<40 where vpn.status != .disconnected && vpn.status != .invalid {
            try? await Task.sleep(for: .milliseconds(250))
        }
        var problems: [String] = []
        if !simulated, let client = XPCClient.forEmbeddedExtension() {
            var ids = Set(library.connections.map(\.id))
            if let configured = vpn.configuredConnectionID { ids.insert(configured) }
            for id in ids {
                do { _ = try await client.send(.deleteOnDemandCopy(connectionID: id)) } catch {
                    problems.append(String(localized: "Systemkopie: \(String(describing: error))"))
                }
            }
        }
        await vpn.removeAllConfigurations()
        if case .failure(let error) = await library.deleteEverything() {
            problems.append(String(localized: "Schlüsselbund: \(String(describing: error))"))
        }
        if !simulated, SMAppService.mainApp.status == .enabled { try? await SMAppService.mainApp.unregister() }
        systemExtension.deactivate()
        for _ in 0..<240 where systemExtension.state == .requesting || systemExtension.state == .needsApproval {
            try? await Task.sleep(for: .milliseconds(500))
        }
        switch systemExtension.state {
        case .deactivated, .willCompleteAfterReboot: break
        case .failed(let reason): problems.append(String(localized: "System Extension: \(reason)"))
        default: problems.append(String(localized: "System Extension: keine Antwort"))
        }
        let rebootNote = systemExtension.state == .willCompleteAfterReboot
            ? String(localized: "Die System Extension verschwindet nach dem nächsten Neustart. ") : ""
        appSettings.removeAll()
        selection = nil
        extensionReachable = simulated ? true : false
        if problems.isEmpty {
            message = Message(title: String(localized: "FactorVPN wurde entfernt"),
                              text: String(localized: "Verbindungen, Schlüsselbund-Einträge, Systemkopien, VPN-Konfiguration und System Extension sind entfernt. \(rebootNote)Ziehen Sie FactorVPN jetzt aus dem Ordner „Programme“ in den Papierkorb."))
        } else {
            message = Message(title: String(localized: "Nicht alles wurde entfernt"), text: problems.joined(separator: "\n"))
        }
        log.add(String(localized: "Vollständiges Entfernen beendet"), isError: !problems.isEmpty)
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

import Network
import NetworkExtension
import os
import Synchronization

/// Packet tunnel provider: redeems the app's one-time token (or, for On-Demand, the System
/// keychain copy), runs a TunnelSession and moves packets between packetFlow and the core.
/// With an external tun the core detects neither sleep nor network changes; that happens here (SPEC 3.8).
final class PacketTunnelProvider: NEPacketTunnelProvider, @unchecked Sendable {
    private let logger = Logger(subsystem: Identifiers.logSubsystem, category: "tunnel")
    private let readingStarted = Mutex(false)
    private let currentSession = Mutex<TunnelSession?>(nil)
    private let pathQueue = DispatchQueue(label: "dev.seunig.FactorVPN.path")
    private let stopRequested = Mutex(false)
    private let logoutWatcher = Mutex<LogoutWatcher?>(nil)

    private struct PathState {
        var monitor: NWPathMonitor?
        var signature: String?
        var debounce: DispatchSourceTimer?
        var pendingReason: String?
        var asleep = false
    }

    private let pathState = Mutex(PathState())
    /// Short wait so that a burst of path updates (Wi-Fi joining, DHCP) causes one reconnect.
    private static let debounceInterval: TimeInterval = 2

    override func startTunnel(options: [String: NSObject]?) async throws {
        logger.notice("startTunnel aufgerufen")
        stopRequested.withLock { $0 = false }
        let onDemand = options?[XPCWire.tokenOptionKey] == nil
        let handover = try redeemHandover(options: options)
        if onDemand {
            let failures = TunnelRegistry.shared.onDemandFailures(handover.request.connectionID)
            if failures > 0 {
                let delay = RetryPolicy.onDemandDelay(previousFailures: failures)
                logger.notice("On-Demand-Start nach \(failures, privacy: .public) Fehlschlägen; erster Versuch in \(Int(delay), privacy: .public) s")
                try? await Task.sleep(for: .seconds(delay))
                if stopRequested.withLock({ $0 }) {
                    handover.secrets.wipe()
                    throw TunnelError.connectionFailed(String(localized: "Verbindung beendet"))
                }
            }
        }

        let session = try TunnelSession(
            handover: handover,
            applySettings: { [weak self] plan in
                guard let self else { return }
                self.logger.notice("Netzwerkeinstellungen: IPv4 \(plan.ipv4Address != nil, privacy: .public), IPv6 \(plan.ipv6Address != nil, privacy: .public), Standardroute \(plan.redirectIPv4, privacy: .public)/\(plan.redirectIPv6, privacy: .public), gesperrt \(plan.blockIPv4, privacy: .public)/\(plan.blockIPv6, privacy: .public), Routen \(plan.includedIPv4Routes.count + plan.includedIPv6Routes.count, privacy: .public), ausgeschlossen \(plan.excludedIPv4Routes.count + plan.excludedIPv6Routes.count, privacy: .public), DNS \(plan.dnsServers.count, privacy: .public), Split-DNS \(plan.dnsMatchDomains.count, privacy: .public)")
                try await self.setTunnelNetworkSettings(plan.makeSettings())
                self.startReadingPackets()
            },
            writePacket: { [weak self] packet, family in
                self?.packetFlow.writePackets([packet], withProtocols: [family])
            },
            onEvent: { [weak self] event in self?.handle(event) })

        currentSession.withLock { $0 = session }
        TunnelRegistry.shared.activate(session)
        do {
            try await session.start()
            if onDemand { TunnelRegistry.shared.recordOnDemandResult(session.connectionID, succeeded: true) }
        } catch {
            logger.error("Tunnel nicht aufgebaut: \(TunnelError.logText(of: error), privacy: .public) \(error.localizedDescription, privacy: .private)")
            if onDemand { TunnelRegistry.shared.recordOnDemandResult(session.connectionID, succeeded: false) }
            if error as? TunnelError == .authenticationFailed(retried: true) {
                TunnelRegistry.shared.lockOut(session.connectionID)
            }
            TunnelRegistry.shared.clear(session)
            currentSession.withLock { $0 = nil }
            throw error
        }
        startPathMonitor()
        // On-Demand belongs to the whole Mac and would restart at once.
        if !onDemand, session.request.disconnectOnLogout { watchForLogout(of: session) }
        logger.notice("Tunnel aufgebaut")
    }

    /// The app disconnects at logout as well, but it may have been quit; without this the next user of
    /// the Mac would go on using the tunnel.
    private func watchForLogout(of session: TunnelSession) {
        guard ConsoleSessions.current().hasLogin(of: session.ownerUserID) else {
            logger.notice("Abmelden wird nicht beobachtet: Benutzer ohne Anmeldung am Bildschirm")
            return
        }
        let watcher = LogoutWatcher(userID: session.ownerUserID) { [weak self] in
            guard let self, let session = self.currentSession.withLock({ $0 }) else { return }
            self.logger.notice("Benutzer abgemeldet; Tunnel wird getrennt")
            self.stopPathMonitor()
            session.stop()
            TunnelRegistry.shared.clear(session)
            self.cancelTunnelWithError(TunnelError.loggedOut)
        }
        if watcher == nil {
            logger.error("Abmelden lässt sich nicht beobachten")
        } else {
            logger.notice("Abmelden wird beobachtet")
        }
        logoutWatcher.withLock { $0 = watcher }
    }

    private func redeemHandover(options: [String: NSObject]?) throws -> SessionStore.Handover {
        if let token = options?[XPCWire.tokenOptionKey] as? String {
            guard let handover = SessionStore.shared.redeem(token) else {
                logger.error("Start mit ungültigem oder abgelaufenem Token abgelehnt")
                throw TunnelError.noValidToken
            }
            return handover
        }
        // Without a token only a configured On-Demand copy may start the tunnel (SPEC 5.2, 5.4).
        let configuration = (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration
        guard let connectionID = configuration?[XPCWire.connectionIDKey] as? String else {
            logger.error("Start ohne Token abgelehnt")
            throw TunnelError.noValidToken
        }
        let stored: (OnDemandStore.Record, SessionSecrets)?
        do {
            stored = try OnDemandStore.load(connectionID)
        } catch {
            logger.error("On-Demand-Kopie nicht lesbar: \(String(describing: error), privacy: .public)")
            throw TunnelError.noValidToken
        }
        guard let (record, secrets) = stored, record.request.policy == .never else {
            logger.error("Start ohne Token abgelehnt: keine On-Demand-Kopie")
            throw TunnelError.noValidToken
        }
        if TunnelRegistry.shared.isLockedOut(connectionID) {
            secrets.wipe()
            logger.error("On-Demand-Start abgelehnt: Anmeldung zuletzt zweimal abgelehnt")
            throw TunnelError.authenticationLockedOut
        }
        logger.notice("Start ohne App mit der On-Demand-Kopie")
        return SessionStore.Handover(request: record.request, secrets: secrets, ownerUserID: record.ownerUserID)
    }

    override func stopTunnel(with reason: NEProviderStopReason) async {
        logger.notice("stopTunnel aufgerufen, Grund \(reason.rawValue, privacy: .public)")
        stopRequested.withLock { $0 = true }
        stopPathMonitor()
        logoutWatcher.withLock { $0 = nil }
        TunnelRegistry.shared.beginDisconnect()
        let session = currentSession.withLock { s in
            defer { s = nil }
            return s
        }
        if let session {
            await Task.detached { session.stop() }.value
            TunnelRegistry.shared.clear(session)
        }
        SessionStore.shared.discardAll()
        readingStarted.withLock { $0 = false }
        logger.notice("Tunnel beendet")
    }

    override func sleep() async {
        logger.notice("Ruhezustand")
        pathState.withLock { s in
            s.asleep = true
            s.debounce?.cancel()
            s.debounce = nil
        }
    }

    override func wake() {
        logger.notice("Aufgewacht")
        pathState.withLock { $0.asleep = false }
        scheduleReconnect(reason: "Ruhezustand")
    }

    // MARK: - Network changes

    private func startPathMonitor() {
        // utun interfaces have type .other; without them the monitor sees only the physical path.
        let monitor = NWPathMonitor(prohibitedInterfaceTypes: [.other])
        monitor.pathUpdateHandler = { [weak self] path in self?.pathChanged(path) }
        pathState.withLock { s in
            s.monitor?.cancel()
            s.monitor = monitor
            s.signature = nil
        }
        monitor.start(queue: pathQueue)
    }

    private func stopPathMonitor() {
        pathState.withLock { s in
            s.monitor?.cancel()
            s.monitor = nil
            s.debounce?.cancel()
            s.debounce = nil
        }
    }

    private func pathChanged(_ path: NWPath) {
        // Our own utun leaves and rejoins the list whenever settings are applied, i.e. on every
        // reconnect; counting it made each reconnect look like a network change.
        let physical = path.availableInterfaces.filter { interface in
            interface.type != .other && !["utun", "ipsec", "ppp"].contains { interface.name.hasPrefix($0) }
        }
        let interfaces = Set(physical.map(\.name)).sorted().joined(separator: ",")
        let gateways = path.gateways.map { "\($0)" }.sorted().joined(separator: ",")
        let signature = "\(path.status == .satisfied ? "ok" : "aus")|\(interfaces)|\(gateways)"
        let (previous, asleep) = pathState.withLock { s -> (String?, Bool) in
            defer { s.signature = signature }
            return (s.signature, s.asleep)
        }
        guard let previous, previous != signature, !asleep else { return }
        logger.notice("Netz geändert: \(path.status == .satisfied ? "nutzbar" : "nicht nutzbar", privacy: .public), Schnittstellen \(interfaces, privacy: .public)")
        if path.status == .satisfied {
            scheduleReconnect(reason: "Netzwechsel")
        }
    }

    private func scheduleReconnect(reason: String) {
        let timer = DispatchSource.makeTimerSource(queue: pathQueue)
        timer.schedule(deadline: .now() + Self.debounceInterval, leeway: .milliseconds(200))
        timer.setEventHandler { [weak self] in
            guard let self else { return }
            let (usable, pending) = self.pathState.withLock { s in
                defer { s.pendingReason = nil }
                return (s.monitor?.currentPath.status == .satisfied, s.pendingReason)
            }
            guard usable, let session = self.currentSession.withLock({ $0 }) else { return }
            session.networkChanged(reason: pending ?? reason)
        }
        pathState.withLock { s in
            s.debounce?.cancel()
            s.debounce = timer
            // Waking usually brings path updates too; they belong to the wake.
            if s.pendingReason != "Ruhezustand" { s.pendingReason = reason }
        }
        timer.resume()
    }

    private func handle(_ event: TunnelSession.Event) {
        switch event {
        case .reconnecting:
            TunnelRegistry.shared.setReasserting(true)
            reasserting = true
        case .reconnected:
            TunnelRegistry.shared.setReasserting(false)
            reasserting = false
        case .ended(let error):
            logger.error("Tunnel beendet: \(error?.logText ?? "-", privacy: .public) \(error?.localizedDescription ?? "-", privacy: .private)")
            if let session = currentSession.withLock({ $0 }) {
                if error == .authenticationFailed(retried: true) { TunnelRegistry.shared.lockOut(session.connectionID) }
                // macOS does not call stopTunnel after cancelTunnelWithError.
                TunnelRegistry.shared.clear(session)
            }
            stopPathMonitor()
            cancelTunnelWithError(error ?? TunnelError.connectionFailed(String(localized: "Verbindung beendet")))
        }
    }

    /// packetFlow delivers batches on its own queue; each batch is handed to the core's thread.
    private func startReadingPackets() {
        let first = readingStarted.withLock { started in
            defer { started = true }
            return !started
        }
        if first { readPackets() }
    }

    private func readPackets() {
        packetFlow.readPacketObjects { [weak self] packets in
            guard let self, let session = self.currentSession.withLock({ $0 }), session.isActive else { return }
            session.receive(packets.map(\.data))
            self.readPackets()
        }
    }
}

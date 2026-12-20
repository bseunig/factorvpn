import NetworkExtension
import os
import Synchronization

/// Packet tunnel provider: redeems the app's one-time token, runs a TunnelSession and moves
/// packets between packetFlow and the core.
final class PacketTunnelProvider: NEPacketTunnelProvider, @unchecked Sendable {
    private let logger = Logger(subsystem: Identifiers.logSubsystem, category: "tunnel")
    private let readingStarted = Mutex(false)
    private let currentSession = Mutex<TunnelSession?>(nil)

    override func startTunnel(options: [String: NSObject]?) async throws {
        logger.notice("startTunnel aufgerufen")
        guard let token = options?[XPCWire.tokenOptionKey] as? String,
              let handover = SessionStore.shared.redeem(token) else {
            logger.error("Start ohne gültiges Token abgelehnt")
            throw TunnelError.noValidToken
        }

        let session = try TunnelSession(
            handover: handover,
            applySettings: { [weak self] plan in
                guard let self else { return }
                self.logger.notice("Netzwerkeinstellungen: IPv4 \(plan.ipv4Address != nil, privacy: .public), IPv6 \(plan.ipv6Address != nil, privacy: .public), Standardroute \(plan.redirectIPv4, privacy: .public)/\(plan.redirectIPv6, privacy: .public), Routen \(plan.includedIPv4Routes.count + plan.includedIPv6Routes.count, privacy: .public), ausgeschlossen \(plan.excludedIPv4Routes.count + plan.excludedIPv6Routes.count, privacy: .public), DNS \(plan.dnsServers.count, privacy: .public), Split-DNS \(plan.dnsMatchDomains.count, privacy: .public)")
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
        } catch {
            logger.error("Tunnel nicht aufgebaut: \(error.localizedDescription, privacy: .public)")
            TunnelRegistry.shared.clear(session)
            currentSession.withLock { $0 = nil }
            throw error
        }
        logger.notice("Tunnel aufgebaut")
    }

    override func stopTunnel(with reason: NEProviderStopReason) async {
        logger.notice("stopTunnel aufgerufen, Grund \(reason.rawValue, privacy: .public)")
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
    }

    override func wake() {
        logger.notice("Aufgewacht")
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
            logger.error("Tunnel unerwartet beendet: \(error?.localizedDescription ?? "-", privacy: .public)")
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

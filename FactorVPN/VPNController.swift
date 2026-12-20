import Foundation
import NetworkExtension
import Observation
import os

/// Manages the development VPN configuration. `providerConfiguration` stays empty:
/// it is readable by others and must never carry secrets. Credentials reach the
/// extension only through the XPC handover; the options carry just the one-time token.
@Observable
final class VPNController {
    private(set) var status: NEVPNStatus = .invalid
    private(set) var hasConfiguration = false
    private(set) var lastError: String?

    @ObservationIgnored private var manager: NETunnelProviderManager?
    @ObservationIgnored private var statusObserver: (any NSObjectProtocol)?
    private let logger = Logger(subsystem: Identifiers.logSubsystem, category: "vpn")

    func load() async {
        do {
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            use(managers.first)
        } catch {
            report(error, context: "Laden")
        }
    }

    func installTestConfiguration() async {
        let manager = self.manager ?? NETunnelProviderManager()
        let proto = NETunnelProviderProtocol()
        proto.providerBundleIdentifier = Identifiers.extensionBundleID
        proto.serverAddress = "Testtunnel"
        manager.protocolConfiguration = proto
        manager.localizedDescription = "FactorVPN Test"
        manager.isEnabled = true
        do {
            try await manager.saveToPreferences()
            try await manager.loadFromPreferences()
            logger.notice("VPN-Konfiguration gespeichert")
            use(manager)
        } catch {
            report(error, context: "Speichern")
        }
    }

    func connect(_ request: SessionRequest) async {
        lastError = nil
        if manager == nil { await installTestConfiguration() }
        guard let manager else { return }
        guard let client = XPCClient.forEmbeddedExtension() else {
            lastError = String(localized: "Dienstname der Extension nicht gefunden")
            return
        }
        do {
            guard case .sessionToken(let token) = try await client.send(.prepareSession(request)) else {
                throw XPCClientError.unexpectedResponse
            }
            try manager.connection.startVPNTunnel(options: [XPCWire.tokenOptionKey: token as NSString])
            logger.notice("Tunnel angefordert")
        } catch {
            report(error, context: "Verbinden")
        }
    }

    func disconnect() {
        manager?.connection.stopVPNTunnel()
    }

    private func use(_ manager: NETunnelProviderManager?) {
        self.manager = manager
        hasConfiguration = manager != nil
        lastError = nil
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
        if status == .disconnected, previous != .disconnected, let connection = manager?.connection {
            // The extension's reason for ending, e.g. a rejected login.
            Task {
                do {
                    // The async variant reports the last error by throwing it.
                    try await connection.fetchLastDisconnectError()
                } catch {
                    lastError = error.localizedDescription
                    logger.error("Tunnel beendet: \(error.localizedDescription, privacy: .public)")
                }
            }
        }
    }

    private func report(_ error: any Error, context: String) {
        let message: String
        if case XPCClientError.remote(.invalidSession(let reason)) = error {
            message = reason
        } else if let error = error as? XPCClientError {
            message = String(describing: error)
        } else {
            message = error.localizedDescription
        }
        logger.error("VPN \(context, privacy: .public): \(message, privacy: .public)")
        lastError = message
    }
}

import Foundation
import NetworkExtension
import Observation
import os

/// Manages the stage-1 test configuration. `providerConfiguration` stays empty:
/// it is readable by others and must never carry secrets.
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

    func startTestTunnel() {
        guard let manager else { return }
        do {
            try manager.connection.startVPNTunnel(options: nil)
            logger.notice("Testtunnel angefordert")
        } catch {
            report(error, context: "Starten")
        }
    }

    func stopTestTunnel() {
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
                self?.status = self?.manager?.connection.status ?? .invalid
            }
        }
    }

    private func report(_ error: any Error, context: String) {
        logger.error("VPN \(context, privacy: .public): \(error.localizedDescription, privacy: .public)")
        lastError = error.localizedDescription
    }
}

import NetworkExtension
import os

/// Stage 1: an empty tunnel. It assigns an address from TEST-NET-1 without any routes,
/// so no traffic is diverted. The OpenVPN core follows in stage 2/3.
final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let logger = Logger(subsystem: Identifiers.logSubsystem, category: "tunnel")

    override func startTunnel(options: [String: NSObject]?) async throws {
        logger.notice("startTunnel aufgerufen")
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        let ipv4 = NEIPv4Settings(addresses: ["192.0.2.1"], subnetMasks: ["255.255.255.255"])
        ipv4.includedRoutes = []
        settings.ipv4Settings = ipv4
        try await setTunnelNetworkSettings(settings)
        logger.notice("Testtunnel aktiv (ohne Routen)")
    }

    override func stopTunnel(with reason: NEProviderStopReason) async {
        logger.notice("stopTunnel aufgerufen, Grund \(reason.rawValue, privacy: .public)")
    }

    override func sleep() async {
        logger.notice("Ruhezustand")
    }

    override func wake() {
        logger.notice("Aufgewacht")
    }
}

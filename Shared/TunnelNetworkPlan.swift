import Foundation
import NetworkExtension

/// Server-pushed network settings in plain Swift, translated to NEPacketTunnelNetworkSettings (SPEC 3.6).
nonisolated struct TunnelNetworkPlan: Sendable, Equatable {
    struct Route: Sendable, Equatable {
        var address: String
        var prefixLength: Int
    }

    var remoteAddress: String
    var ipv4Address: String?
    var ipv4PrefixLength = 32
    var ipv6Address: String?
    var ipv6PrefixLength = 128
    var redirectIPv4 = false
    var redirectIPv6 = false
    /// The whole address family goes into the tunnel and is dropped there (`dropsPacket`), because the
    /// VPN does not carry it. Without this it would bypass the VPN.
    var blockIPv4 = false
    var blockIPv6 = false
    var includedIPv4Routes: [Route] = []
    var excludedIPv4Routes: [Route] = []
    var includedIPv6Routes: [Route] = []
    var excludedIPv6Routes: [Route] = []
    var dnsServers: [String] = []
    /// Split DNS domains; empty means the VPN servers answer all queries.
    var dnsMatchDomains: [String] = []
    var searchDomains: [String] = []
    var mtu = 0

    /// Only sources of dropped packets: RFC 7600 dummy address and a fixed ULA. With a ULA source
    /// macOS prefers IPv4 for destinations that have both.
    static let blockedIPv4Source = "192.0.0.8"
    static let blockedIPv6Source = "fd46:6163:746f::1"

    /// First byte of an IP packet: the version is in the upper half.
    func dropsPacket(_ packet: Data) -> Bool {
        switch packet.first.map({ $0 >> 4 }) {
        case 4: blockIPv4
        case 6: blockIPv6
        default: false
        }
    }

    /// macOS does not enforce a default route (`enforceRoutes`): it even blocks what would only match that.
    /// The two halves of the address space are enforced; the default route keeps the tunnel primary (DNS).
    private static var wholeIPv4: [NEIPv4Route] {
        [.default()] + ["0.0.0.0", "128.0.0.0"].map { NEIPv4Route(destinationAddress: $0, subnetMask: mask(prefixLength: 1)) }
    }

    private static var wholeIPv6: [NEIPv6Route] {
        [.default()] + ["::", "8000::"].map { NEIPv6Route(destinationAddress: $0, networkPrefixLength: 1) }
    }

    func makeSettings() -> NEPacketTunnelNetworkSettings {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: remoteAddress)

        if blockIPv4 {
            let ipv4 = NEIPv4Settings(addresses: [ipv4Address ?? Self.blockedIPv4Source], subnetMasks: [Self.mask(prefixLength: 32)])
            ipv4.includedRoutes = Self.wholeIPv4
            settings.ipv4Settings = ipv4
        } else if let ipv4Address {
            let ipv4 = NEIPv4Settings(addresses: [ipv4Address], subnetMasks: [Self.mask(prefixLength: ipv4PrefixLength)])
            var included = includedIPv4Routes.map { NEIPv4Route(destinationAddress: $0.address, subnetMask: Self.mask(prefixLength: $0.prefixLength)) }
            // The tunnel subnet itself (topology subnet), so the server and other peers are reachable.
            if ipv4PrefixLength < 32, let network = Self.ipv4Network(ipv4Address, prefixLength: ipv4PrefixLength) {
                included.append(NEIPv4Route(destinationAddress: network, subnetMask: Self.mask(prefixLength: ipv4PrefixLength)))
            }
            if redirectIPv4 { included += Self.wholeIPv4 }
            ipv4.includedRoutes = included
            ipv4.excludedRoutes = excludedIPv4Routes.map { NEIPv4Route(destinationAddress: $0.address, subnetMask: Self.mask(prefixLength: $0.prefixLength)) }
            settings.ipv4Settings = ipv4
        }

        if blockIPv6 {
            let ipv6 = NEIPv6Settings(addresses: [ipv6Address ?? Self.blockedIPv6Source], networkPrefixLengths: [128])
            ipv6.includedRoutes = Self.wholeIPv6
            settings.ipv6Settings = ipv6
        } else if let ipv6Address {
            let ipv6 = NEIPv6Settings(addresses: [ipv6Address], networkPrefixLengths: [NSNumber(value: ipv6PrefixLength)])
            var included = includedIPv6Routes.map { NEIPv6Route(destinationAddress: $0.address, networkPrefixLength: NSNumber(value: $0.prefixLength)) }
            if ipv6PrefixLength < 128, let network = Self.ipv6Network(ipv6Address, prefixLength: ipv6PrefixLength) {
                included.append(NEIPv6Route(destinationAddress: network, networkPrefixLength: NSNumber(value: ipv6PrefixLength)))
            }
            if redirectIPv6 { included += Self.wholeIPv6 }
            ipv6.includedRoutes = included
            ipv6.excludedRoutes = excludedIPv6Routes.map { NEIPv6Route(destinationAddress: $0.address, networkPrefixLength: NSNumber(value: $0.prefixLength)) }
            settings.ipv6Settings = ipv6
        }

        if !dnsServers.isEmpty {
            let dns = NEDNSSettings(servers: dnsServers)
            // An empty string makes the VPN servers the default resolver; ignored by macOS when the
            // tunnel carries the default route, then the servers are the default anyway.
            dns.matchDomains = dnsMatchDomains.isEmpty ? [""] : dnsMatchDomains
            if !searchDomains.isEmpty { dns.searchDomains = searchDomains }
            settings.dnsSettings = dns
        }

        if mtu > 0 { settings.mtu = NSNumber(value: mtu) }
        return settings
    }

    static func mask(prefixLength: Int) -> String {
        let bits = max(0, min(32, prefixLength))
        let value: UInt32 = bits == 0 ? 0 : ~UInt32(0) << UInt32(32 - bits)
        return (0..<4).map { String((value >> UInt32(24 - $0 * 8)) & 0xff) }.joined(separator: ".")
    }

    static func ipv4Network(_ address: String, prefixLength: Int) -> String? {
        let parts = address.split(separator: ".").compactMap { UInt32($0) }
        guard parts.count == 4, parts.allSatisfy({ $0 <= 255 }) else { return nil }
        let value = parts.reduce(0) { $0 << 8 | $1 }
        let bits = max(0, min(32, prefixLength))
        let network = bits == 0 ? 0 : value & (~UInt32(0) << UInt32(32 - bits))
        return (0..<4).map { String((network >> UInt32(24 - $0 * 8)) & 0xff) }.joined(separator: ".")
    }

    static func ipv6Network(_ address: String, prefixLength: Int) -> String? {
        var raw = in6_addr()
        guard inet_pton(AF_INET6, address, &raw) == 1 else { return nil }
        let bits = max(0, min(128, prefixLength))
        withUnsafeMutableBytes(of: &raw) { bytes in
            for i in 0..<16 {
                let keep = max(0, min(8, bits - i * 8))
                bytes[i] &= keep == 0 ? 0 : ~UInt8(0) << UInt8(8 - keep)
            }
        }
        var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        guard inet_ntop(AF_INET6, &raw, &buffer, socklen_t(buffer.count)) != nil else { return nil }
        return String(decoding: buffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
    }
}

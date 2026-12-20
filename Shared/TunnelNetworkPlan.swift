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
    var includedIPv4Routes: [Route] = []
    var excludedIPv4Routes: [Route] = []
    var includedIPv6Routes: [Route] = []
    var excludedIPv6Routes: [Route] = []
    var dnsServers: [String] = []
    /// Split DNS domains; empty means the VPN servers answer all queries.
    var dnsMatchDomains: [String] = []
    var searchDomains: [String] = []
    var mtu = 0

    func makeSettings() -> NEPacketTunnelNetworkSettings {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: remoteAddress)

        if let ipv4Address {
            let ipv4 = NEIPv4Settings(addresses: [ipv4Address], subnetMasks: [Self.mask(prefixLength: ipv4PrefixLength)])
            var included = includedIPv4Routes.map { NEIPv4Route(destinationAddress: $0.address, subnetMask: Self.mask(prefixLength: $0.prefixLength)) }
            // The tunnel subnet itself (topology subnet), so the server and other peers are reachable.
            if ipv4PrefixLength < 32, let network = Self.ipv4Network(ipv4Address, prefixLength: ipv4PrefixLength) {
                included.append(NEIPv4Route(destinationAddress: network, subnetMask: Self.mask(prefixLength: ipv4PrefixLength)))
            }
            if redirectIPv4 { included.append(.default()) }
            ipv4.includedRoutes = included
            ipv4.excludedRoutes = excludedIPv4Routes.map { NEIPv4Route(destinationAddress: $0.address, subnetMask: Self.mask(prefixLength: $0.prefixLength)) }
            settings.ipv4Settings = ipv4
        }

        if let ipv6Address {
            let ipv6 = NEIPv6Settings(addresses: [ipv6Address], networkPrefixLengths: [NSNumber(value: ipv6PrefixLength)])
            var included = includedIPv6Routes.map { NEIPv6Route(destinationAddress: $0.address, networkPrefixLength: NSNumber(value: $0.prefixLength)) }
            if ipv6PrefixLength < 128, let network = Self.ipv6Network(ipv6Address, prefixLength: ipv6PrefixLength) {
                included.append(NEIPv6Route(destinationAddress: network, networkPrefixLength: NSNumber(value: ipv6PrefixLength)))
            }
            if redirectIPv6 { included.append(.default()) }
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

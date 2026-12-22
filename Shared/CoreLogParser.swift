import Foundation

/// The core has no API for the negotiated TLS version and ciphers; it only logs them (SPEC 6).
/// These two log formats are covered by tests, so a core update that changes them is noticed.
nonisolated enum CoreLogParser {
    struct TLSDetails: Equatable, Sendable {
        var version: String?
        var cipher: String?
    }

    /// "SSL Handshake: peer certificate: …, cipher: TLS_AES_256_GCM_SHA384  TLSv1.3 Kx=any …"
    static func tlsDetails(in line: String) -> TLSDetails? {
        guard line.contains("SSL Handshake:"), let range = line.range(of: "cipher: ") else { return nil }
        let tokens = line[range.upperBound...].split(whereSeparator: \.isWhitespace)
        let cipher = tokens.first.map(String.init)
        let version = tokens.first { $0.hasPrefix("TLSv") }.map(String.init)
        guard cipher != nil || version != nil else { return nil }
        return TLSDetails(version: version, cipher: cipher)
    }

    /// "PROTOCOL OPTIONS:\n  …\n  data channel: cipher AES-256-GCM, peer-id 0"
    static func dataCipher(in line: String) -> String? {
        guard let range = line.range(of: "data channel: cipher ") else { return nil }
        let rest = line[range.upperBound...]
        let name = rest.prefix { $0 != "," && !$0.isNewline && !$0.isWhitespace }
        return name.isEmpty ? nil : String(name)
    }
}

nonisolated extension TunnelNetworkPlan {
    /// The user's choice in the editor overrides the server's redirect-gateway (SPEC 8.4).
    func applying(_ routing: RoutingMode) -> TunnelNetworkPlan {
        var plan = self
        switch routing {
        case .serverDefault:
            break
        case .allTraffic:
            plan.redirectIPv4 = ipv4Address != nil
            plan.redirectIPv6 = ipv6Address != nil
            // "Gesamter Verkehr" has to hold for a family the server does not serve, too.
            plan.blockIPv4 = ipv4Address == nil
            plan.blockIPv6 = blockIPv6 || ipv6Address == nil
        case .serverRoutesOnly:
            plan.redirectIPv4 = false
            plan.redirectIPv6 = false
            plan.blockIPv6 = false
        }
        return plan
    }

    /// The server redirects all IPv4 traffic but says nothing about IPv6, which then bypasses the VPN.
    var leavesIPv6Outside: Bool { redirectIPv4 && !redirectIPv6 && !blockIPv6 }

    /// All traffic goes through the VPN, but names are still resolved by the local network's DNS.
    var leavesDNSOutside: Bool { redirectIPv4 && dnsServers.isEmpty }
}

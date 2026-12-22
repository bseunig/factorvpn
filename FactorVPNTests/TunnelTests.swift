import Foundation
import NetworkExtension
import Testing
@testable import FactorVPN

struct TunnelNetworkPlanTests {
    private func plan() -> TunnelNetworkPlan {
        var plan = TunnelNetworkPlan(remoteAddress: "192.168.215.2")
        plan.ipv4Address = "10.8.0.2"
        plan.ipv4PrefixLength = 24
        plan.dnsServers = ["10.8.0.1"]
        return plan
    }

    @Test func splitTunnelRoutesOnlyPushedNetworks() throws {
        var plan = plan()
        plan.includedIPv4Routes = [.init(address: "10.9.0.0", prefixLength: 16)]
        plan.dnsMatchDomains = ["factorvpn.test"]
        let settings = plan.makeSettings()
        let ipv4 = try #require(settings.ipv4Settings)
        #expect(ipv4.addresses == ["10.8.0.2"])
        #expect(ipv4.subnetMasks == ["255.255.255.0"])
        let routes = (ipv4.includedRoutes ?? []).map { "\($0.destinationAddress)/\($0.destinationSubnetMask)" }
        #expect(routes == ["10.9.0.0/255.255.0.0", "10.8.0.0/255.255.255.0"])
        #expect(settings.dnsSettings?.matchDomains == ["factorvpn.test"])
        #expect(settings.ipv6Settings == nil)
    }

    @Test func fullTunnelAddsDefaultRouteAndResolvesEverything() throws {
        var plan = plan()
        plan.redirectIPv4 = true
        plan.excludedIPv4Routes = [.init(address: "192.168.1.0", prefixLength: 24)]
        let settings = plan.makeSettings()
        let ipv4 = try #require(settings.ipv4Settings)
        let included = (ipv4.includedRoutes ?? []).map { "\($0.destinationAddress)/\($0.destinationSubnetMask)" }
        #expect(included.contains("0.0.0.0/0.0.0.0"))
        // The default route alone is not enforced (enforceRoutes).
        #expect(included.contains("0.0.0.0/128.0.0.0") && included.contains("128.0.0.0/128.0.0.0"))
        let excluded = (ipv4.excludedRoutes ?? []).map { "\($0.destinationAddress)/\($0.destinationSubnetMask)" }
        #expect(excluded == ["192.168.1.0/255.255.255.0"])
        #expect(settings.dnsSettings?.matchDomains == [""])
    }

    @Test func ipv6AddressAndRoutes() throws {
        var plan = plan()
        plan.ipv6Address = "fd00:8::1000"
        plan.ipv6PrefixLength = 64
        plan.includedIPv6Routes = [.init(address: "fd00:9::", prefixLength: 48)]
        plan.redirectIPv6 = true
        let ipv6 = try #require(plan.makeSettings().ipv6Settings)
        #expect(ipv6.addresses == ["fd00:8::1000"])
        #expect(ipv6.networkPrefixLengths == [64])
        let routes = (ipv6.includedRoutes ?? []).map { "\($0.destinationAddress)/\($0.destinationNetworkPrefixLength)" }
        #expect(routes == ["fd00:9::/48", "fd00:8::/64", "::/0", "::/1", "8000::/1"])
    }

    @Test func allTrafficBlocksFamilyTheServerDoesNotServe() throws {
        let applied = plan().applying(.allTraffic)
        #expect(applied.redirectIPv4 && !applied.redirectIPv6 && applied.blockIPv6 && !applied.blockIPv4)
        let settings = applied.makeSettings()
        let ipv6 = try #require(settings.ipv6Settings)
        #expect(ipv6.addresses == [TunnelNetworkPlan.blockedIPv6Source])
        #expect((ipv6.includedRoutes ?? []).map { "\($0.destinationAddress)/\($0.destinationNetworkPrefixLength)" } == ["::/0", "::/1", "8000::/1"])
        #expect((ipv6.excludedRoutes ?? []).isEmpty)
        #expect(settings.ipv4Settings?.addresses == ["10.8.0.2"])
        #expect(applied.dropsPacket(Data([0x60, 0])) && !applied.dropsPacket(Data([0x45, 0])) && !applied.dropsPacket(Data()))

        var onlyIPv6 = TunnelNetworkPlan(remoteAddress: "2001:db8::1")
        onlyIPv6.ipv6Address = "fd00:8::1000"
        let other = onlyIPv6.applying(.allTraffic)
        #expect(other.blockIPv4 && !other.blockIPv6 && other.redirectIPv6)
        #expect(other.makeSettings().ipv4Settings?.includedRoutes?.count == 3)
    }

    @Test func pushedBlockIPv6IsHonored() throws {
        var plan = plan()
        plan.ipv6Address = "fd00:8::1000"
        plan.includedIPv6Routes = [.init(address: "fd00:9::", prefixLength: 48)]
        plan.blockIPv6 = true
        for routing in [RoutingMode.serverDefault, .allTraffic] {
            let ipv6 = try #require(plan.applying(routing).makeSettings().ipv6Settings)
            #expect((ipv6.includedRoutes ?? []).map(\.destinationAddress) == ["::", "::", "8000::"])
        }
        #expect(!plan.applying(.serverRoutesOnly).blockIPv6)
    }

    @Test func reportsWhatTheServerLeavesOutside() {
        var plan = plan()
        #expect(!plan.leavesIPv6Outside && !plan.leavesDNSOutside)
        plan.redirectIPv4 = true
        #expect(plan.leavesIPv6Outside && !plan.leavesDNSOutside)
        #expect(!plan.applying(.allTraffic).leavesIPv6Outside)
        plan.dnsServers = []
        #expect(plan.leavesDNSOutside)
    }

    @Test func mtuSearchDomainsAndNoDNS() {
        var plan = plan()
        plan.mtu = 1400
        plan.searchDomains = ["factorvpn.test"]
        let settings = plan.makeSettings()
        #expect(settings.mtu == 1400)
        #expect(settings.dnsSettings?.searchDomains == ["factorvpn.test"])
        plan.dnsServers = []
        #expect(plan.makeSettings().dnsSettings == nil)
    }

    @Test func masksAndNetworks() {
        #expect(TunnelNetworkPlan.mask(prefixLength: 0) == "0.0.0.0")
        #expect(TunnelNetworkPlan.mask(prefixLength: 17) == "255.255.128.0")
        #expect(TunnelNetworkPlan.mask(prefixLength: 32) == "255.255.255.255")
        #expect(TunnelNetworkPlan.ipv4Network("10.8.3.77", prefixLength: 22) == "10.8.0.0")
        #expect(TunnelNetworkPlan.ipv4Network("not-an-ip", prefixLength: 24) == nil)
        #expect(TunnelNetworkPlan.ipv6Network("fd00:8:0:1::5", prefixLength: 56) == "fd00:8::")
    }
}

struct OnDemandRecordTests {
    private var request: SessionRequest {
        var request = SessionRequest(connectionID: "c", username: "geheimer-name", authMode: .passwordOnly, policy: .never)
        request.remote = RemoteChoice(host: "vpn.example.net", port: "1194", proto: "udp")
        return request
    }

    private struct Legacy: Encodable {
        var request: SessionRequest
        var ownerUserID: uid_t
    }

    @Test func attributeShowsOnlyTheOwner() throws {
        let attribute = try OnDemandRecord.attribute(ownerUserID: 501)
        #expect(String(decoding: attribute, as: UTF8.self) == "{\"ownerUserID\":501}")
        #expect(OnDemandRecord.owner(inAttribute: attribute) == 501 && !OnDemandRecord.isLegacy(attribute: attribute))
        let payload = SecretPayload.encode([.password: Data("p".utf8)])
        let decoded = try #require(OnDemandRecord.decode(OnDemandRecord.encode(request, payload: payload).withUnsafeBytes { Data($0) }, attribute: attribute))
        #expect(decoded.request == request && decoded.payload == payload)
    }

    @Test func copiesOfVersion10StillLoad() throws {
        let attribute = try JSONEncoder().encode(Legacy(request: request, ownerUserID: 502))
        let payload = SecretPayload.encode([.password: Data("p".utf8)])
        #expect(OnDemandRecord.isLegacy(attribute: attribute) && OnDemandRecord.owner(inAttribute: attribute) == 502)
        let decoded = try #require(OnDemandRecord.decode(payload, attribute: attribute))
        #expect(decoded.request == request && decoded.payload == payload)
    }

    @Test func rejectsBrokenContent() throws {
        let attribute = try OnDemandRecord.attribute(ownerUserID: 501)
        for content in [Data(), Data("FVD1".utf8), Data("FVD1".utf8) + Data([0, 0, 0, 9, 1]), Data("FVD1".utf8) + Data([0xff, 0xff, 0xff, 0xff])] {
            #expect(OnDemandRecord.decode(content, attribute: attribute) == nil)
        }
    }
}

struct SessionStoreTests {
    private let request = SessionRequest(connectionID: "c", username: "u", authMode: .passwordOnly)

    private func secrets() -> SessionSecrets {
        SessionSecrets([.profile: SecretBytes("client"), .password: SecretBytes("p")])
    }

    @Test func tokenWorksOnce() {
        let store = SessionStore()
        let token = store.store(request, secrets: secrets(), ownerUserID: 501)
        #expect(store.redeem(token)?.ownerUserID == 501)
        #expect(store.redeem(token) == nil)
    }

    @Test func tokenExpiresAfterThirtySecondsAndIsWiped() {
        let store = SessionStore()
        let start = Date.now
        let expired = secrets()
        let token = store.store(request, secrets: expired, ownerUserID: 501, now: start)
        #expect(store.redeem(token, now: start.addingTimeInterval(30.5)) == nil)
        #expect(expired.isWiped)
        let fresh = store.store(request, secrets: secrets(), ownerUserID: 501, now: start)
        #expect(store.redeem(fresh, now: start.addingTimeInterval(29)) != nil)
    }

    @Test func newHandoverReplacesOlderOneOfSameUser() {
        let store = SessionStore()
        let older = secrets()
        let first = store.store(request, secrets: older, ownerUserID: 501)
        let other = store.store(request, secrets: secrets(), ownerUserID: 502)
        let second = store.store(request, secrets: secrets(), ownerUserID: 501)
        #expect(older.isWiped)
        #expect(store.redeem(first) == nil)
        #expect(store.redeem(other) != nil)
        #expect(store.redeem(second) != nil)
        #expect(first != second && first.count >= 40)
    }

    @Test func discardAllWipesPendingHandovers() {
        let store = SessionStore()
        let pending = secrets()
        _ = store.store(request, secrets: pending, ownerUserID: 501)
        #expect(store.count == 1)
        store.discardAll()
        #expect(store.count == 0 && pending.isWiped)
    }

    @Test func requestCarriesNoSecrets() throws {
        let json = try JSONEncoder().encode(XPCRequest.prepareSession(request))
        let object = try #require(JSONSerialization.jsonObject(with: json) as? [String: Any])
        let keys = Self.allKeys(object)
        #expect(keys.isDisjoint(with: ["password", "profile", "totpSecret", "secret", "keyPassphrase"]))
        #expect(keys.contains("username"))
    }

    private static func allKeys(_ value: Any) -> Set<String> {
        if let dictionary = value as? [String: Any] {
            return Set(dictionary.keys).union(dictionary.values.flatMap { allKeys($0) })
        }
        if let array = value as? [Any] { return Set(array.flatMap { allKeys($0) }) }
        return []
    }

    @Test func statusRedactionKeepsOnlyState() {
        var status = TunnelStatus(state: .connected, ownedByCaller: true)
        status.vpnIPv4 = "10.8.0.2"
        status.server = "vpn.example"
        let redacted = status.redacted
        #expect(redacted.state == .connected && redacted.vpnIPv4 == nil && redacted.server == nil && !redacted.ownedByCaller)
    }
}

/// Values as macOS 27.3 delivers them for `State:/Users/ConsoleUser`.
struct ConsoleSessionsTests {
    private func session(_ user: Int, done: Bool = true, console: Bool = true, leaving: Bool? = nil) -> [String: Any] {
        var value: [String: Any] = ["kCGSSessionUserIDKey": user, "kCGSessionLoginDoneKey": done, "kCGSSessionOnConsoleKey": console]
        if let leaving { value["kCGSSessionIsLoggingOutKey"] = leaving }
        return value
    }

    @Test func loggedInUser() {
        let sessions = ConsoleSessions(["UID": 501, "SessionInfo": [session(501)]])
        #expect(sessions.hasLogin(of: 501) && !sessions.hasLogin(of: 502))
    }

    @Test func loginWindowAfterLogout() {
        let sessions = ConsoleSessions(["UID": 0, "SessionInfo": [session(0, done: false, console: false), session(501, leaving: true)]])
        #expect(!sessions.hasLogin(of: 501))
    }

    @Test func fastUserSwitchingKeepsTheLogin() {
        let switched = ConsoleSessions(["UID": 502, "SessionInfo": [session(502), session(501, console: false)]])
        #expect(switched.hasLogin(of: 501))
        let atLoginWindow = ConsoleSessions(["UID": 0, "SessionInfo": [session(0, done: false), session(501, console: false)]])
        #expect(atLoginWindow.hasLogin(of: 501))
    }

    @Test func logoutInProgressIsNotYetALogout() {
        #expect(ConsoleSessions(["UID": 501, "SessionInfo": [session(501, leaving: true)]]).hasLogin(of: 501))
    }

    @Test func missingValueMeansNoLogin() {
        #expect(!ConsoleSessions([:]).hasLogin(of: 501))
    }
}

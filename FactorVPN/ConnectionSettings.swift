import Foundation

/// Non-secret settings of a saved connection, kept in the unprotected keychain item next to the
/// secrets item. The stage shown here is derived from the secrets item (SPEC 5.3).
nonisolated struct ConnectionSettings: Codable, Sendable, Equatable {
    var name: String = ""
    /// SF Symbol shown in lists and the menu bar.
    var symbol: String = ConnectionSymbol.defaultName
    var username: String
    var authMode: AuthMode
    var totp = TOTPParameters()
    var policy: CredentialPolicy
    var allowCompatibilityCiphers = false
    /// What the import found; only for display and the server picker.
    var summary = ProfileSummary()
    var remote: RemoteChoice?
    var forcedProtocol: String?
    var routing: RoutingMode = .serverDefault
    var onDemand = OnDemandSettings()

    init(name: String = "", symbol: String = ConnectionSymbol.defaultName, username: String, authMode: AuthMode,
         totp: TOTPParameters = TOTPParameters(), policy: CredentialPolicy, allowCompatibilityCiphers: Bool = false,
         summary: ProfileSummary = ProfileSummary()) {
        self.name = name
        self.symbol = symbol
        self.username = username
        self.authMode = authMode
        self.totp = totp
        self.policy = policy
        self.allowCompatibilityCiphers = allowCompatibilityCiphers
        self.summary = summary
    }

    private enum CodingKeys: String, CodingKey {
        case name, symbol, username, authMode, totp, policy, allowCompatibilityCiphers, summary, remote,
             forcedProtocol, routing, onDemand
    }

    /// Items written by an earlier build lack the newer keys.
    init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        name = try c.decodeIfPresent(String.self, forKey: .name) ?? ""
        symbol = try c.decodeIfPresent(String.self, forKey: .symbol) ?? ConnectionSymbol.defaultName
        username = try c.decode(String.self, forKey: .username)
        authMode = try c.decode(AuthMode.self, forKey: .authMode)
        totp = try c.decodeIfPresent(TOTPParameters.self, forKey: .totp) ?? TOTPParameters()
        policy = try c.decode(CredentialPolicy.self, forKey: .policy)
        allowCompatibilityCiphers = try c.decodeIfPresent(Bool.self, forKey: .allowCompatibilityCiphers) ?? false
        summary = try c.decodeIfPresent(ProfileSummary.self, forKey: .summary) ?? ProfileSummary()
        remote = try c.decodeIfPresent(RemoteChoice.self, forKey: .remote)
        forcedProtocol = try c.decodeIfPresent(String.self, forKey: .forcedProtocol)
        routing = try c.decodeIfPresent(RoutingMode.self, forKey: .routing) ?? .serverDefault
        onDemand = try c.decodeIfPresent(OnDemandSettings.self, forKey: .onDemand) ?? OnDemandSettings()
    }

    func sessionRequest(connectionID: String, options: SessionOptions = SessionOptions()) -> SessionRequest {
        var request = SessionRequest(connectionID: connectionID, username: username, authMode: authMode, totp: totp,
                                     policy: policy, allowCompatibilityCiphers: allowCompatibilityCiphers)
        request.remote = remote
        request.forcedProtocol = forcedProtocol
        request.routing = routing
        request.connectTimeout = options.connectTimeout
        request.reconnectAutomatically = options.reconnectAutomatically
        request.verboseLog = options.verboseLog
        request.disconnectOnLogout = options.disconnectOnLogout
        return request
    }

    var displayName: String { name.isEmpty ? summary.primaryServer ?? String(localized: "Verbindung") : name }
}

/// App-wide values that travel with every session (SPEC 8.6 "Verbindung").
nonisolated struct SessionOptions: Sendable, Equatable {
    var connectTimeout = 30
    var reconnectAutomatically = true
    var verboseLog = false
    var disconnectOnLogout = true
}

/// SPEC 8.4: always, only in certain Wi-Fi networks, or except in trusted ones.
nonisolated struct OnDemandSettings: Codable, Sendable, Equatable {
    enum Mode: String, Codable, Sendable, CaseIterable {
        case always
        case onlyNetworks
        case exceptNetworks
    }

    var mode: Mode = .always
    /// Wi-Fi names (SSIDs), typed by the user.
    var networks: [String] = []
}

/// What the preview of the import showed, kept for the details view.
nonisolated struct ProfileSummary: Codable, Sendable, Equatable {
    var remotes: [RemoteChoice] = []
    /// Data ciphers the profile offers; empty means the core's defaults.
    var dataCiphers: [String] = []
    var hasStaticChallenge = false
    var staticChallengeText: String?
    var usesClientCertificate = false
    var needsPassword = true
    /// tls-crypt-v2, tls-crypt or tls-auth; nil for plain TLS.
    var controlChannel: String?
    var warnings: [String] = []

    var primaryServer: String? { remotes.first?.host }
}

nonisolated enum ConnectionSymbol {
    static let defaultName = "network.badge.shield.half.filled"
    static let choices = [
        "network.badge.shield.half.filled", "building.2", "house", "briefcase", "server.rack",
        "globe.europe.africa", "lock.shield", "cloud", "antenna.radiowaves.left.and.right", "graduationcap",
    ]
}

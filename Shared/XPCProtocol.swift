import Foundation

/// The only method on the wire. Payloads are opaque `Data` so that NSXPC never has to
/// decode foreign object graphs; the typed protocol lives in `XPCCodec`. Secrets travel in
/// `secrets` as a `SecretPayload`, never in the JSON, so the extension can overwrite them.
/// The explicit Objective-C name keeps the protocol identical across modules.
@objc(FVTunnelXPCProtocol)
nonisolated protocol TunnelXPCProtocol {
    func handle(_ request: Data, secrets: Data?, reply: @escaping @Sendable (Data) -> Void)
}

nonisolated enum XPCWire {
    /// Raised whenever request or response shapes change. App and extension must match.
    static let protocolVersion = 6
    static let maxMessageSize = 64 * 1024
    /// Profiles embed certificates and keys; 256 KiB leaves room without inviting abuse.
    static let maxSecretsSize = SecretPayload.maxSize
    /// One-time tokens from `prepareSession` expire after this many seconds (SPEC 5.2).
    static let sessionTokenLifetime: TimeInterval = 30
    static let tokenOptionKey = "token"
    /// Key in providerConfiguration; the only value stored there (SPEC 5.1).
    static let connectionIDKey = "connectionID"
}

nonisolated enum XPCRequest: Codable, Sendable, Equatable {
    case ping
    /// Hands over the session (secrets alongside); answered with a one-time token for `startVPNTunnel(options:)`.
    case prepareSession(SessionRequest)
    case status
    /// On-Demand copy in the System keychain, written by the extension (SPEC 5.4). Secrets alongside.
    case saveOnDemandCopy(SessionRequest)
    case deleteOnDemandCopy(connectionID: String)
    case onDemandCopyExists(connectionID: String)
    /// Deletes every copy of the caller except `keeping`: copies left behind when a deletion failed
    /// must not outlive the stage or the connection they were made for.
    case pruneOnDemandCopies(keeping: String?)
    /// Before the extension is removed (SPEC 5.4): deletes every On-Demand copy. While other users
    /// have a session or a copy, only an administrator may do that.
    case prepareRemoval
    /// Counts only, for the acceptance tests: what the extension still holds.
    case diagnostics
    /// Session log entries of the caller's own sessions with a sequence number above `after`.
    case log(after: Int)
}

/// When the app asks for Touch ID or the password (SPEC 5.2).
nonisolated enum CredentialPolicy: String, Codable, Sendable, CaseIterable {
    case never
    case onConnect
    case always

    /// After a lost connection the extension must not reuse the credentials.
    var requiresAuthenticationToReconnect: Bool { self == .always }
}

nonisolated enum AuthMode: String, Codable, Sendable, CaseIterable {
    case passwordOnly
    case passwordCode
    case codePassword
    /// The code goes into the protocol's own answer field (`static-challenge`, SPEC 4.3).
    case staticChallenge
    case certificateOnly

    var usesTOTP: Bool { self == .passwordCode || self == .codePassword || self == .staticChallenge }
    var usesPassword: Bool { self != .certificateOnly }
}

/// Which pushed routes the tunnel takes over (SPEC 8.4).
nonisolated enum RoutingMode: String, Codable, Sendable, CaseIterable {
    case serverDefault
    case allTraffic
    case serverRoutesOnly
}

/// One `remote` of the profile, chosen by the user.
nonisolated struct RemoteChoice: Codable, Sendable, Hashable {
    var host: String
    var port: String
    var proto: String
}

/// Everything about a session except its secrets.
nonisolated struct SessionRequest: Codable, Sendable, Equatable {
    var connectionID: String
    var username: String
    var authMode: AuthMode
    var totp = TOTPParameters()
    var policy: CredentialPolicy = .onConnect
    var allowCompatibilityCiphers = false
    var remote: RemoteChoice?
    /// "udp" or "tcp"; nil keeps the profile's (or the chosen remote's) protocol.
    var forcedProtocol: String?
    var routing: RoutingMode = .serverDefault
    /// Seconds for the first connection (SPEC 8.6 "Zeitlimit").
    var connectTimeout = 30
    var reconnectAutomatically = true
    /// Also keeps the core's own lines in the session log.
    var verboseLog = false
    /// The extension ends the tunnel at logout even if the app is not running (SPEC 8.6).
    var disconnectOnLogout = true

    var usesTOTP: Bool { authMode.usesTOTP }

    init(connectionID: String, username: String, authMode: AuthMode, totp: TOTPParameters = TOTPParameters(),
         policy: CredentialPolicy = .onConnect, allowCompatibilityCiphers: Bool = false) {
        self.connectionID = connectionID
        self.username = username
        self.authMode = authMode
        self.totp = totp
        self.policy = policy
        self.allowCompatibilityCiphers = allowCompatibilityCiphers
    }

    private enum CodingKeys: String, CodingKey {
        case connectionID, username, authMode, totp, policy, allowCompatibilityCiphers, remote, forcedProtocol,
             routing, connectTimeout, reconnectAutomatically, verboseLog, disconnectOnLogout
    }

    /// Fields added later are optional, so an On-Demand copy written by an older build still loads.
    init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        connectionID = try c.decode(String.self, forKey: .connectionID)
        username = try c.decode(String.self, forKey: .username)
        authMode = try c.decode(AuthMode.self, forKey: .authMode)
        totp = try c.decodeIfPresent(TOTPParameters.self, forKey: .totp) ?? TOTPParameters()
        policy = try c.decodeIfPresent(CredentialPolicy.self, forKey: .policy) ?? .onConnect
        allowCompatibilityCiphers = try c.decodeIfPresent(Bool.self, forKey: .allowCompatibilityCiphers) ?? false
        remote = try c.decodeIfPresent(RemoteChoice.self, forKey: .remote)
        forcedProtocol = try c.decodeIfPresent(String.self, forKey: .forcedProtocol)
        routing = try c.decodeIfPresent(RoutingMode.self, forKey: .routing) ?? .serverDefault
        connectTimeout = try c.decodeIfPresent(Int.self, forKey: .connectTimeout) ?? 30
        reconnectAutomatically = try c.decodeIfPresent(Bool.self, forKey: .reconnectAutomatically) ?? true
        verboseLog = try c.decodeIfPresent(Bool.self, forKey: .verboseLog) ?? false
        disconnectOnLogout = try c.decodeIfPresent(Bool.self, forKey: .disconnectOnLogout) ?? true
    }
}

nonisolated struct TunnelLogEntry: Codable, Sendable, Equatable, Identifiable {
    var sequence: Int
    var date: Date
    var isError: Bool
    var message: String

    var id: Int { sequence }
}

nonisolated struct DiagnosticsInfo: Codable, Sendable, Equatable {
    var pendingHandovers: Int
    var activeSessions: Int
    var sessionsHoldingSecrets: Int
}

nonisolated struct TunnelStatus: Codable, Sendable, Equatable {
    enum State: String, Codable, Sendable {
        case idle, connecting, connected, reconnecting, disconnecting
    }

    var state: State
    /// Details below are only filled in for the user who started the session (SPEC 5.5).
    var ownedByCaller: Bool
    var connectionID: String?
    var connectedSince: Date?
    var vpnIPv4: String?
    var vpnIPv6: String?
    var server: String?
    var serverProtocol: String?
    var bytesIn: Int64 = 0
    var bytesOut: Int64 = 0
    /// From the core's handshake log (SPEC 6): e.g. "TLSv1.3", "TLS_AES_256_GCM_SHA384", "AES-256-GCM".
    var tlsVersion: String?
    var tlsCipher: String?
    var dataCipher: String?
    var lastError: String?

    static let idle = TunnelStatus(state: .idle, ownedByCaller: false)

    /// What another user may see: only that a VPN is active.
    var redacted: TunnelStatus {
        TunnelStatus(state: state, ownedByCaller: false)
    }
}

nonisolated struct PongInfo: Codable, Sendable, Equatable {
    var protocolVersion: Int
    var extensionBuild: String
    var peerUserID: UInt32
}

nonisolated enum XPCFailure: Codable, Sendable, Equatable, Error {
    case versionMismatch(expected: Int, received: Int)
    case messageTooLarge
    case malformedMessage
    case internalError
    case invalidSession(String)
    case notPermitted
}

nonisolated enum XPCResponse: Codable, Sendable, Equatable {
    case pong(PongInfo)
    case ok
    case sessionToken(String)
    case status(TunnelStatus)
    case flag(Bool)
    case diagnostics(DiagnosticsInfo)
    case log([TunnelLogEntry])
    case failure(XPCFailure)
}

nonisolated struct XPCEnvelope<Body: Codable & Sendable>: Codable, Sendable {
    var version: Int
    var body: Body
}

/// Encodes and decodes envelopes, enforcing size and version before touching the body.
nonisolated enum XPCCodec {
    private struct VersionProbe: Decodable {
        var version: Int
    }

    static func encode<Body: Codable & Sendable>(_ body: Body, version: Int = XPCWire.protocolVersion) throws(XPCFailure) -> Data {
        let data: Data
        do {
            data = try JSONEncoder().encode(XPCEnvelope(version: version, body: body))
        } catch {
            throw .internalError
        }
        guard data.count <= XPCWire.maxMessageSize else { throw .messageTooLarge }
        return data
    }

    static func decode<Body: Codable & Sendable>(_ type: Body.Type, from data: Data) throws(XPCFailure) -> Body {
        guard data.count <= XPCWire.maxMessageSize else { throw .messageTooLarge }
        let decoder = JSONDecoder()
        guard let probe = try? decoder.decode(VersionProbe.self, from: data) else { throw .malformedMessage }
        guard probe.version == XPCWire.protocolVersion else {
            throw .versionMismatch(expected: XPCWire.protocolVersion, received: probe.version)
        }
        guard let envelope = try? decoder.decode(XPCEnvelope<Body>.self, from: data) else { throw .malformedMessage }
        return envelope.body
    }
}

/// Error codes of the extension that the app reacts to (fetchLastDisconnectError).
nonisolated enum TunnelErrorCode {
    static let domain = "dev.seunig.FactorVPN.Tunnel"
    static let noValidToken = 1
    static let authenticationFailed = 7
    static let reauthenticationRequired = 10
    static let authenticationLockedOut = 12
}

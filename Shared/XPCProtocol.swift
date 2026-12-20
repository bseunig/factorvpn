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
    static let protocolVersion = 3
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
    /// Counts only, for the acceptance tests: what the extension still holds.
    case diagnostics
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
    case certificateOnly
}

/// Everything about a session except its secrets.
nonisolated struct SessionRequest: Codable, Sendable, Equatable {
    var connectionID: String
    var username: String
    var authMode: AuthMode
    var totp = TOTPParameters()
    var policy: CredentialPolicy = .onConnect
    var allowCompatibilityCiphers = false

    var usesTOTP: Bool { authMode == .passwordCode || authMode == .codePassword }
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

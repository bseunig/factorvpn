import Foundation

/// The only method on the wire. Payloads are opaque `Data` so that NSXPC never has to
/// decode foreign object graphs; the typed protocol lives in `XPCCodec`.
/// The explicit Objective-C name keeps the protocol identical across modules.
@objc(FVTunnelXPCProtocol)
nonisolated protocol TunnelXPCProtocol {
    func handle(_ request: Data, reply: @escaping @Sendable (Data) -> Void)
}

nonisolated enum XPCWire {
    /// Raised whenever request or response shapes change. App and extension must match.
    static let protocolVersion = 2
    /// Profiles embed certificates and keys; 256 KiB leaves room without inviting abuse.
    static let maxMessageSize = 256 * 1024
    /// One-time tokens from `prepareSession` expire after this many seconds (SPEC 5.2).
    static let sessionTokenLifetime: TimeInterval = 30
    static let tokenOptionKey = "token"
}

nonisolated enum XPCRequest: Codable, Sendable, Equatable {
    case ping
    /// Hands over profile and credentials; answered with a one-time token for `startVPNTunnel(options:)`.
    case prepareSession(SessionRequest)
    case status
}

nonisolated enum AuthMode: String, Codable, Sendable, CaseIterable {
    case passwordOnly
    case passwordCode
    case codePassword
    case certificateOnly
}

nonisolated struct SessionRequest: Codable, Sendable, Equatable, CustomStringConvertible {
    var connectionID: String
    var profile: String
    var username: String
    var password: String
    var totpSecret: String?
    var authMode: AuthMode
    var allowCompatibilityCiphers: Bool

    var description: String {
        "SessionRequest(\(connectionID), \(authMode.rawValue), profile \(profile.utf8.count) bytes)"
    }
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
}

nonisolated enum XPCResponse: Codable, Sendable, Equatable {
    case pong(PongInfo)
    case sessionToken(String)
    case status(TunnelStatus)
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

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
    static let protocolVersion = 1
    static let maxMessageSize = 64 * 1024
}

nonisolated enum XPCRequest: Codable, Sendable, Equatable {
    case ping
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
}

nonisolated enum XPCResponse: Codable, Sendable, Equatable {
    case pong(PongInfo)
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

import Foundation

/// Content of an On-Demand copy in the System keychain (SPEC 5.4). Everyone on this Mac can read an
/// item's attributes there, so user name and server belong to the encrypted part; the attributes
/// carry only the owner's user ID. Format: "FVD1", big-endian length (4 bytes), the request as JSON,
/// then the SecretPayload.
nonisolated enum OnDemandRecord {
    private static let magic = Data("FVD1".utf8)

    private struct Owner: Codable {
        var ownerUserID: uid_t
    }

    /// Copies of version 1.0 had the whole request in the attribute and only the secrets encrypted.
    private struct LegacyAttribute: Decodable {
        var request: SessionRequest
    }

    static func attribute(ownerUserID: uid_t) throws -> Data {
        try JSONEncoder().encode(Owner(ownerUserID: ownerUserID))
    }

    /// Works for old copies as well.
    static func owner(inAttribute data: Data) -> uid_t? {
        (try? JSONDecoder().decode(Owner.self, from: data))?.ownerUserID
    }

    static func isLegacy(attribute: Data) -> Bool {
        (try? JSONDecoder().decode(LegacyAttribute.self, from: attribute)) != nil
    }

    /// In one buffer of the final size: a growing Data would leave copies of the secrets behind.
    static func encode(_ request: SessionRequest, payload: Data) throws -> SecretBytes {
        let json = try JSONEncoder().encode(request)
        let header = magic + withUnsafeBytes(of: UInt32(json.count).bigEndian) { Data($0) } + json
        return SecretBytes(count: header.count + payload.count) { buffer in
            header.copyBytes(to: buffer)
            payload.copyBytes(to: UnsafeMutableRawBufferPointer(rebasing: buffer[header.count...]))
        }
    }

    /// The payload is a slice of `data`, not a copy.
    static func decode(_ data: Data, attribute: Data) -> (request: SessionRequest, payload: Data)? {
        guard data.starts(with: magic) else {
            guard let legacy = try? JSONDecoder().decode(LegacyAttribute.self, from: attribute) else { return nil }
            return (legacy.request, data)
        }
        let rest = data.dropFirst(magic.count)
        guard rest.count >= 4 else { return nil }
        let length = rest.prefix(4).reduce(0) { $0 << 8 | Int($1) }
        let body = rest.dropFirst(4)
        guard length <= body.count, let request = try? JSONDecoder().decode(SessionRequest.self, from: Data(body.prefix(length))) else { return nil }
        return (request, body.dropFirst(length))
    }
}

import Foundation
import Synchronization

/// Bytes of one secret in memory we own, so they can be overwritten when a tunnel ends.
/// Swift strings and Data may be copied freely by the runtime; this buffer never is.
nonisolated final class SecretBytes: @unchecked Sendable {
    // The buffer is written only in init and wipe(), both under `state`.
    private let pointer: UnsafeMutableRawPointer
    let count: Int
    private let state = Mutex(false)

    init(count: Int, fill: (UnsafeMutableRawBufferPointer) -> Void) {
        self.count = count
        pointer = UnsafeMutableRawPointer.allocate(byteCount: max(count, 1), alignment: 1)
        fill(UnsafeMutableRawBufferPointer(start: pointer, count: count))
    }

    convenience init(copying bytes: UnsafeRawBufferPointer) {
        self.init(count: bytes.count) { $0.copyMemory(from: bytes) }
    }

    /// For non-secret or test values only: the string itself stays in memory.
    convenience init(_ text: String) {
        self.init(count: text.utf8.count) { buffer in
            for (index, byte) in text.utf8.enumerated() { buffer[index] = byte }
        }
    }

    deinit {
        memset_s(pointer, max(count, 1), 0, max(count, 1))
        pointer.deallocate()
    }

    var isWiped: Bool { state.withLock { $0 } }
    var isEmpty: Bool { count == 0 || isWiped }

    func wipe() {
        state.withLock { wiped in
            memset_s(pointer, max(count, 1), 0, max(count, 1))
            wiped = true
        }
    }

    /// Empty after wipe().
    func withUnsafeBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
        try state.withLock { wiped in
            try body(UnsafeRawBufferPointer(start: pointer, count: wiped ? 0 : count))
        }
    }

    /// nil after wipe(), so callers can tell a wiped secret from an empty one. Do not touch this
    /// object again inside `body`: the lock is not recursive.
    func withBytesIfPresent<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R? {
        try state.withLock { wiped in
            wiped ? nil : try body(UnsafeRawBufferPointer(start: pointer, count: count))
        }
    }

    /// A view without copying; valid only inside `body`.
    func withNoCopyData<R>(_ body: (NSData) throws -> R) rethrows -> R {
        try withUnsafeBytes { bytes in
            let data = NSData(bytesNoCopy: UnsafeMutableRawPointer(mutating: bytes.baseAddress) ?? pointer,
                              length: bytes.count, freeWhenDone: false)
            return try body(data)
        }
    }
}

/// The secret part of a connection: what the keychain item holds and what travels next to
/// (never inside) the JSON of an XPC request. Format: "FVS1", then per field tag (1 byte),
/// big-endian length (4 bytes) and the bytes.
nonisolated enum SecretPayload {
    enum Field: UInt8, CaseIterable, Sendable {
        case profile = 1
        case password = 2
        case totpSecret = 3
        case keyPassphrase = 4
    }

    enum DecodeError: Error, Equatable {
        case malformed
        case tooLarge
    }

    static let maxSize = 256 * 1024
    private static let magic = Array("FVS1".utf8)

    static func encode(_ fields: [Field: Data]) -> Data {
        var out = Data(magic)
        for field in Field.allCases {
            guard let value = fields[field] else { continue }
            out.append(field.rawValue)
            withUnsafeBytes(of: UInt32(value.count).bigEndian) { out.append(contentsOf: $0) }
            out.append(value)
        }
        return out
    }

    /// Reads straight from the input into SecretBytes, without intermediate strings.
    static func decode(_ data: Data) throws(DecodeError) -> [Field: SecretBytes] {
        guard data.count <= maxSize else { throw .tooLarge }
        let result: [Field: SecretBytes]? = data.withUnsafeBytes { raw in
            guard raw.count >= magic.count, raw.prefix(magic.count).elementsEqual(magic) else { return nil }
            var fields: [Field: SecretBytes] = [:]
            var offset = magic.count
            while offset < raw.count {
                guard raw.count - offset >= 5, let field = Field(rawValue: raw[offset]), fields[field] == nil else { return nil }
                let length = Int(raw[offset + 1]) << 24 | Int(raw[offset + 2]) << 16 | Int(raw[offset + 3]) << 8 | Int(raw[offset + 4])
                offset += 5
                guard length <= raw.count - offset else { return nil }
                fields[field] = SecretBytes(copying: UnsafeRawBufferPointer(rebasing: raw[offset..<offset + length]))
                offset += length
            }
            return fields
        }
        guard let result else { throw .malformed }
        return result
    }
}

/// The secrets of one session in the extension. Wiped when the session ends.
nonisolated final class SessionSecrets: Sendable {
    let profile: SecretBytes
    let password: SecretBytes
    let totpSecret: SecretBytes
    let keyPassphrase: SecretBytes

    init(_ fields: [SecretPayload.Field: SecretBytes]) {
        let empty = { SecretBytes("") }
        profile = fields[.profile] ?? empty()
        password = fields[.password] ?? empty()
        totpSecret = fields[.totpSecret] ?? empty()
        keyPassphrase = fields[.keyPassphrase] ?? empty()
    }

    func wipe() {
        for bytes in [profile, password, totpSecret, keyPassphrase] { bytes.wipe() }
    }

    var isWiped: Bool { profile.isWiped && password.isWiped && totpSecret.isWiped && keyPassphrase.isWiped }
}

import CryptoKit
import Foundation

nonisolated enum TOTPError: Error, Equatable {
    case invalidBase32
    case emptySecret
    case unsupportedDigits(Int)
    case invalidPeriod(Int)
}

/// RFC 6238 time-based one-time passwords.
nonisolated struct TOTP: Sendable {
    enum Algorithm: String, Sendable, Codable, CaseIterable {
        case sha1, sha256, sha512
    }

    let algorithm: Algorithm
    let digits: Int
    let period: Int
    private let key: SymmetricKey

    init(secret: Data, algorithm: Algorithm = .sha1, digits: Int = 6, period: Int = 30) throws(TOTPError) {
        try self.init(keyBytes: secret, algorithm: algorithm, digits: digits, period: period)
    }

    /// SymmetricKey keeps its own copy; callers may overwrite `keyBytes` afterwards.
    init(keyBytes: some ContiguousBytes, algorithm: Algorithm = .sha1, digits: Int = 6, period: Int = 30) throws(TOTPError) {
        guard keyBytes.withUnsafeBytes({ !$0.isEmpty }) else { throw .emptySecret }
        guard digits == 6 || digits == 8 else { throw .unsupportedDigits(digits) }
        guard (1...300).contains(period) else { throw .invalidPeriod(period) }
        self.key = SymmetricKey(data: keyBytes)
        self.algorithm = algorithm
        self.digits = digits
        self.period = period
    }

    init(base32Secret: String, algorithm: Algorithm = .sha1, digits: Int = 6, period: Int = 30) throws(TOTPError) {
        try self.init(secret: try Base32.decode(base32Secret), algorithm: algorithm, digits: digits, period: period)
    }

    func counter(at date: Date) -> UInt64 {
        UInt64(max(0, date.timeIntervalSince1970) / Double(period))
    }

    func code(at date: Date = .now) -> String {
        code(counter: counter(at: date))
    }

    func code(counter: UInt64) -> String {
        let message = withUnsafeBytes(of: counter.bigEndian) { Data($0) }
        let mac: [UInt8] = switch algorithm {
        case .sha1: Array(HMAC<Insecure.SHA1>.authenticationCode(for: message, using: key))
        case .sha256: Array(HMAC<SHA256>.authenticationCode(for: message, using: key))
        case .sha512: Array(HMAC<SHA512>.authenticationCode(for: message, using: key))
        }
        // RFC 4226 dynamic truncation
        let offset = Int(mac[mac.count - 1] & 0x0f)
        let binary = (UInt32(mac[offset] & 0x7f) << 24)
            | (UInt32(mac[offset + 1]) << 16)
            | (UInt32(mac[offset + 2]) << 8)
            | UInt32(mac[offset + 3])
        let modulus: UInt32 = digits == 8 ? 100_000_000 : 1_000_000
        let value = String(binary % modulus)
        return String(repeating: "0", count: digits - value.count) + value
    }

    /// Seconds until the code at `date` expires.
    func remainingSeconds(at date: Date = .now) -> Int {
        period - Int(date.timeIntervalSince1970) % period
    }
}

nonisolated enum Base32 {
    /// Decodes RFC 4648 Base32; tolerates lowercase, spaces, hyphens and missing padding.
    static func decode(_ text: String) throws(TOTPError) -> Data {
        var copy = text
        return try copy.withUTF8 { (utf8) throws(TOTPError) -> Data in
            var bytes = try decode(bytes: UnsafeRawBufferPointer(utf8))
            defer { memset_s(&bytes, bytes.count, 0, bytes.count) }
            return Data(bytes)
        }
    }

    /// The caller owns the result and should overwrite it after use.
    static func decode(bytes input: UnsafeRawBufferPointer) throws(TOTPError) -> [UInt8] {
        var buffer: UInt32 = 0
        var bits = 0
        var output: [UInt8] = []
        output.reserveCapacity(input.count * 5 / 8 + 1)
        var padding = false
        for raw in input {
            let char = (UInt8(ascii: "a")...UInt8(ascii: "z")).contains(raw) ? raw - 32 : raw
            switch char {
            case UInt8(ascii: " "), UInt8(ascii: "-"), UInt8(ascii: "\t"):
                continue
            case UInt8(ascii: "="):
                padding = true
                continue
            case UInt8(ascii: "A")...UInt8(ascii: "Z") where !padding:
                buffer = (buffer << 5) | UInt32(char - UInt8(ascii: "A"))
            case UInt8(ascii: "2")...UInt8(ascii: "7") where !padding:
                buffer = (buffer << 5) | UInt32(char - UInt8(ascii: "2") + 26)
            default:
                memset_s(&output, output.count, 0, output.count)
                throw .invalidBase32
            }
            bits += 5
            if bits >= 8 {
                bits -= 8
                output.append(UInt8((buffer >> UInt32(bits)) & 0xff))
            }
        }
        buffer = 0
        guard !output.isEmpty else { throw .emptySecret }
        return output
    }
}

/// Parameters besides the secret; travel without it (SPEC 4.2).
nonisolated struct TOTPParameters: Codable, Sendable, Equatable {
    var algorithm: TOTP.Algorithm = .sha1
    var digits = 6
    var period = 30
}

nonisolated extension TOTP {
    init(base32 secret: SecretBytes, parameters: TOTPParameters) throws(TOTPError) {
        let decoded = secret.withUnsafeBytes { bytes in Result { () throws(TOTPError) in try Base32.decode(bytes: bytes) } }
        var key = try decoded.get()
        defer { memset_s(&key, key.count, 0, key.count) }
        try self.init(keyBytes: key, algorithm: parameters.algorithm, digits: parameters.digits, period: parameters.period)
    }
}

/// `otpauth://totp/Label?secret=…&algorithm=SHA1&digits=6&period=30` as exported by authenticator apps.
nonisolated struct TOTPURI: Equatable {
    enum ParseError: Error, Equatable {
        case notOTPAuth
        case notTOTP
        case missingSecret
        case invalid(TOTPError)
        case unsupportedAlgorithm(String)
    }

    var secret: String
    var parameters: TOTPParameters
    var label: String

    static func parse(_ text: String) throws(ParseError) -> TOTPURI {
        guard let components = URLComponents(string: text.trimmingCharacters(in: .whitespacesAndNewlines)),
              components.scheme?.lowercased() == "otpauth" else { throw .notOTPAuth }
        guard components.host?.lowercased() == "totp" else { throw .notTOTP }
        let items = Dictionary((components.queryItems ?? []).map { ($0.name.lowercased(), $0.value ?? "") },
                               uniquingKeysWith: { first, _ in first })
        guard let secret = items["secret"], !secret.isEmpty else { throw .missingSecret }
        var parameters = TOTPParameters()
        if let value = items["algorithm"] {
            guard let algorithm = TOTP.Algorithm(rawValue: value.lowercased()) else { throw .unsupportedAlgorithm(value) }
            parameters.algorithm = algorithm
        }
        if let value = items["digits"] { parameters.digits = Int(value) ?? -1 }
        if let value = items["period"] { parameters.period = Int(value) ?? -1 }
        do {
            _ = try TOTP(base32Secret: secret, algorithm: parameters.algorithm, digits: parameters.digits, period: parameters.period)
        } catch {
            throw .invalid(error)
        }
        let label = String(components.path.drop { $0 == "/" })
        return TOTPURI(secret: secret, parameters: parameters, label: label)
    }
}

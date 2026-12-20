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
        guard !secret.isEmpty else { throw .emptySecret }
        guard digits == 6 || digits == 8 else { throw .unsupportedDigits(digits) }
        guard (1...300).contains(period) else { throw .invalidPeriod(period) }
        self.key = SymmetricKey(data: secret)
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
    private static let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".utf8)

    /// Decodes RFC 4648 Base32; tolerates lowercase, spaces, hyphens and missing padding.
    static func decode(_ text: String) throws(TOTPError) -> Data {
        var buffer: UInt32 = 0
        var bits = 0
        var output = Data()
        var padding = false
        for char in text.uppercased().utf8 {
            switch char {
            case UInt8(ascii: " "), UInt8(ascii: "-"), UInt8(ascii: "\t"):
                continue
            case UInt8(ascii: "="):
                padding = true
                continue
            default:
                guard !padding, let index = alphabet.firstIndex(of: char) else { throw .invalidBase32 }
                buffer = (buffer << 5) | UInt32(index)
                bits += 5
                if bits >= 8 {
                    bits -= 8
                    output.append(UInt8((buffer >> UInt32(bits)) & 0xff))
                }
            }
        }
        guard !output.isEmpty else { throw .emptySecret }
        return output
    }
}

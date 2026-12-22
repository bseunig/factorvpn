import Foundation

/// Limits of SPEC 4.4, shared so that unit tests reach them.
nonisolated enum RetryPolicy {
    /// Seconds a first connection may take before the start fails.
    static let initialConnectTimeout: TimeInterval = 30

    /// Wait before the next attempt after `failedAttempts` failures in a row. The core itself retries
    /// after 2–5 s; from the third failure on we stretch that up to 60 s.
    static func backoffDelay(failedAttempts: Int) -> TimeInterval {
        guard failedAttempts > 2 else { return 0 }
        return min(60, 2 * pow(2, Double(failedAttempts - 2)))
    }

    /// Wait before an On-Demand start; macOS restarts at once after each failed one.
    static func onDemandDelay(previousFailures: Int) -> TimeInterval {
        previousFailures > 0 ? backoffDelay(failedAttempts: previousFailures + 2) : 0
    }
}

/// What follows a login the server rejected.
nonisolated enum RejectedLogin: Equatable {
    /// Once more in the next code window (SPEC 4.4).
    case retry
    /// Stage "Immer": a lost connection needs a new login (SPEC 5.2).
    case reauthenticate
    case endSession

    /// Once a connection was up, a new login is a reconnect and follows the same rules as after a
    /// network change; without that, a rejected renegotiation would get around the stage.
    static func next(afterConnection: Bool, usesTOTP: Bool, alreadyRetried: Bool, policy: CredentialPolicy,
                     reconnectAutomatically: Bool) -> RejectedLogin {
        if afterConnection {
            if !reconnectAutomatically { return .endSession }
            if policy.requiresAuthenticationToReconnect { return .reauthenticate }
        }
        return usesTOTP && !alreadyRetried ? .retry : .endSession
    }
}

nonisolated enum ProfileScan {
    /// Looks for a client certificate in the profile bytes, without making a string copy.
    static func hasClientCertificate(_ profile: UnsafeRawBufferPointer) -> Bool {
        let markers: [[UInt8]] = ["<cert>", "cert ", "<pkcs12>", "pkcs12 "].map { Array($0.utf8) }
        var lineStart = true
        var index = 0
        while index < profile.count {
            let byte = profile[index]
            if byte == 0x0a || byte == 0x0d {
                lineStart = true
            } else if lineStart, byte != 0x20, byte != 0x09 {
                lineStart = false
                for marker in markers where profile.count - index >= marker.count {
                    let matches = (0..<marker.count).allSatisfy { i in
                        let b = profile[index + i]
                        return ((0x41...0x5a).contains(b) ? b + 32 : b) == marker[i]
                    }
                    if matches { return true }
                }
            }
            index += 1
        }
        return false
    }
}

nonisolated enum CredentialJoin {
    /// Password and code as the server expects them; empty once the secrets are wiped, so a late
    /// handshake cannot use them. The caller hands the buffer to the bridge, which overwrites it.
    static func combine(password: SecretBytes, code: String, codeFirst: Bool) -> NSMutableData {
        var code = Array(code.utf8)
        defer { memset_s(&code, code.count, 0, code.count) }
        let joined = password.withBytesIfPresent { bytes in
            let out = NSMutableData(capacity: bytes.count + code.count) ?? NSMutableData()
            if codeFirst { out.append(code, length: code.count) }
            if let base = bytes.baseAddress { out.append(base, length: bytes.count) }
            if !codeFirst { out.append(code, length: code.count) }
            return out
        }
        return joined ?? NSMutableData()
    }
}

import Foundation
import Security
import Synchronization

/// Credentials handed over by the app, waiting for `startTunnel` to redeem their one-time token (SPEC 5.2).
nonisolated final class SessionStore: Sendable {
    static let shared = SessionStore()

    struct Handover: Sendable {
        let request: SessionRequest
        let secrets: SessionSecrets
        let ownerUserID: uid_t
    }

    private struct Pending {
        let handover: Handover
        let expires: Date
    }

    private let pending = Mutex<[String: Pending]>([:])

    func store(_ request: SessionRequest, secrets: SessionSecrets, ownerUserID: uid_t, now: Date = .now) -> String {
        let token = Self.randomToken()
        pending.withLock { entries in
            // Expired handovers and older ones of the same user are dropped and wiped.
            for (key, entry) in entries where entry.expires <= now || entry.handover.ownerUserID == ownerUserID {
                entry.handover.secrets.wipe()
                entries.removeValue(forKey: key)
            }
            entries[token] = Pending(handover: Handover(request: request, secrets: secrets, ownerUserID: ownerUserID),
                                     expires: now.addingTimeInterval(XPCWire.sessionTokenLifetime))
        }
        return token
    }

    /// Returns the handover once; a second call with the same token, or one after expiry, gets nil.
    func redeem(_ token: String, now: Date = .now) -> Handover? {
        pending.withLock { entries in
            guard let entry = entries.removeValue(forKey: token) else { return nil }
            guard entry.expires > now else {
                entry.handover.secrets.wipe()
                return nil
            }
            return entry.handover
        }
    }

    func discardExpired(now: Date = .now) {
        pending.withLock { entries in
            for (key, entry) in entries where entry.expires <= now {
                entry.handover.secrets.wipe()
                entries.removeValue(forKey: key)
            }
        }
    }

    func discardAll() {
        pending.withLock { entries in
            for entry in entries.values { entry.handover.secrets.wipe() }
            entries.removeAll()
        }
    }

    var count: Int { pending.withLock { $0.count } }

    private static func randomToken() -> String {
        var bytes = [UInt8](repeating: 0, count: 32)
        let status = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        precondition(status == errSecSuccess, "SecRandomCopyBytes fehlgeschlagen")
        return Data(bytes).base64EncodedString()
    }
}

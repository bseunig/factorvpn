import Foundation
import Security
import Synchronization

/// Credentials handed over by the app, waiting for `startTunnel` to redeem their one-time token (SPEC 5.2).
nonisolated final class SessionStore: Sendable {
    static let shared = SessionStore()

    struct Handover: Sendable {
        let request: SessionRequest
        let ownerUserID: uid_t
    }

    private struct Pending {
        let handover: Handover
        let expires: Date
    }

    private let pending = Mutex<[String: Pending]>([:])

    func store(_ request: SessionRequest, ownerUserID: uid_t, now: Date = .now) -> String {
        let token = Self.randomToken()
        pending.withLock { entries in
            // Expired and older handovers of the same user are dropped.
            entries = entries.filter { $0.value.expires > now && $0.value.handover.ownerUserID != ownerUserID }
            entries[token] = Pending(handover: Handover(request: request, ownerUserID: ownerUserID),
                                     expires: now.addingTimeInterval(XPCWire.sessionTokenLifetime))
        }
        return token
    }

    /// Returns the handover once; a second call with the same token, or one after expiry, gets nil.
    func redeem(_ token: String, now: Date = .now) -> Handover? {
        pending.withLock { entries in
            guard let entry = entries.removeValue(forKey: token) else { return nil }
            return entry.expires > now ? entry.handover : nil
        }
    }

    func discardAll() {
        pending.withLock { $0.removeAll() }
    }

    private static func randomToken() -> String {
        var bytes = [UInt8](repeating: 0, count: 32)
        let status = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        precondition(status == errSecSuccess, "SecRandomCopyBytes fehlgeschlagen")
        return Data(bytes).base64EncodedString()
    }
}

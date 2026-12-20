import Foundation
import Synchronization

/// Links the provider instance (created by the system) with the XPC service (created in main.swift).
nonisolated final class TunnelRegistry: Sendable {
    static let shared = TunnelRegistry()

    private struct State {
        var session: TunnelSession?
        var reasserting = false
        var disconnecting = false
    }

    private let state = Mutex(State())

    func activate(_ session: TunnelSession) {
        state.withLock { $0 = State(session: session) }
    }

    func setReasserting(_ value: Bool) {
        state.withLock { $0.reasserting = value }
    }

    func beginDisconnect() {
        state.withLock { $0.disconnecting = true }
    }

    func clear(_ session: TunnelSession) {
        state.withLock { s in
            if s.session === session { s = State() }
        }
    }

    /// Another user's session blocks a new handover; the same user may replace their own.
    func isBlocked(for userID: uid_t) -> Bool {
        state.withLock { s in
            guard let session = s.session, session.isActive else { return false }
            return session.ownerUserID != userID
        }
    }

    func status(for userID: uid_t) -> TunnelStatus {
        let (session, reasserting, disconnecting) = state.withLock { ($0.session, $0.reasserting, $0.disconnecting) }
        guard let session else { return .idle }
        var status = session.status()
        if disconnecting {
            status.state = .disconnecting
        } else if reasserting {
            status.state = .reconnecting
        }
        return session.ownerUserID == userID ? status : status.redacted
    }
}

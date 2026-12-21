import Foundation
import Synchronization

/// Links the provider instance (created by the system) with the XPC service (created in main.swift).
nonisolated final class TunnelRegistry: Sendable {
    static let shared = TunnelRegistry()

    private struct State {
        var session: TunnelSession?
        var reasserting = false
        var disconnecting = false
        /// Connections whose login was rejected twice; On-Demand must not retry them (SPEC 4.4).
        var lockedOut: Set<String> = []
        /// Failed On-Demand starts in a row. macOS restarts at once after each failure, so the
        /// growing wait of SPEC 4.4 has to span sessions.
        var onDemandFailures: [String: Int] = [:]
        var log: [(owner: uid_t, entry: TunnelLogEntry)] = []
        var logSequence = 0
    }

    /// Kept small: the extension runs for days and serves every user of the Mac.
    static let logCapacity = 1000

    private let state = Mutex(State())

    func activate(_ session: TunnelSession) {
        state.withLock { s in
            s.session = session
            s.reasserting = false
            s.disconnecting = false
        }
    }

    func lockOut(_ connectionID: String) {
        state.withLock { _ = $0.lockedOut.insert(connectionID) }
    }

    /// A new handover from the app is a deliberate new attempt.
    func clearLockOut(_ connectionID: String) {
        state.withLock { s in
            s.lockedOut.remove(connectionID)
            s.onDemandFailures[connectionID] = nil
        }
    }

    func onDemandFailures(_ connectionID: String) -> Int {
        state.withLock { $0.onDemandFailures[connectionID] ?? 0 }
    }

    func recordOnDemandResult(_ connectionID: String, succeeded: Bool) {
        state.withLock { s in
            s.onDemandFailures[connectionID] = succeeded ? nil : (s.onDemandFailures[connectionID] ?? 0) + 1
        }
    }

    /// Session log for the app's log window and export. Messages must not contain secrets.
    func log(_ message: String, owner: uid_t, isError: Bool = false) {
        state.withLock { s in
            s.logSequence += 1
            s.log.append((owner, TunnelLogEntry(sequence: s.logSequence, date: .now, isError: isError, message: message)))
            if s.log.count > Self.logCapacity { s.log.removeFirst(s.log.count - Self.logCapacity) }
        }
    }

    /// Only the caller's own entries (SPEC 5.5).
    func logEntries(for userID: uid_t, after sequence: Int, limit: Int = 300) -> [TunnelLogEntry] {
        state.withLock { s in
            Array(s.log.lazy.filter { $0.owner == userID && $0.entry.sequence > sequence }.map(\.entry).prefix(limit))
        }
    }

    func isLockedOut(_ connectionID: String) -> Bool {
        state.withLock { $0.lockedOut.contains(connectionID) }
    }

    func diagnostics() -> DiagnosticsInfo {
        let session = state.withLock { $0.session }
        return DiagnosticsInfo(pendingHandovers: SessionStore.shared.count,
                               activeSessions: session == nil ? 0 : 1,
                               sessionsHoldingSecrets: session?.holdsSecrets == true ? 1 : 0)
    }

    func setReasserting(_ value: Bool) {
        state.withLock { $0.reasserting = value }
    }

    func beginDisconnect() {
        state.withLock { $0.disconnecting = true }
    }

    func clear(_ session: TunnelSession) {
        state.withLock { s in
            if s.session === session {
                s.session = nil
                s.reasserting = false
                s.disconnecting = false
            }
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

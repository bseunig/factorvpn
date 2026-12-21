import Foundation
import Observation

/// What the log window shows and exports: the app's own events and the session log the
/// extension keeps for this user (XPC `.log`). Entries are written for people and never contain
/// passwords, codes, secrets, tokens or keys (SPEC 9).
@Observable
final class AppLog {
    struct Entry: Identifiable, Equatable {
        enum Source: String { case app, tunnel }
        let id = UUID()
        var date: Date
        var source: Source
        var isError: Bool
        var message: String
    }

    private(set) var entries: [Entry] = []
    @ObservationIgnored private var lastTunnelSequence = 0
    static let capacity = 2000

    func add(_ message: String, isError: Bool = false) {
        append(Entry(date: .now, source: .app, isError: isError, message: message))
    }

    func merge(_ tunnelEntries: [TunnelLogEntry]) {
        for entry in tunnelEntries where entry.sequence > lastTunnelSequence {
            append(Entry(date: entry.date, source: .tunnel, isError: entry.isError, message: entry.message))
            lastTunnelSequence = entry.sequence
        }
    }

    /// The extension restarted and counts from zero again.
    func tunnelRestarted() { lastTunnelSequence = 0 }

    var tunnelSequence: Int { lastTunnelSequence }

    func clear() { entries.removeAll() }

    private func append(_ entry: Entry) {
        entries.append(entry)
        if entries.count > Self.capacity { entries.removeFirst(entries.count - Self.capacity) }
    }

    func exportText(appBuild: String) -> String {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        var lines = ["FactorVPN-Protokoll, Build \(appBuild), \(formatter.string(from: .now))"]
        for entry in entries.sorted(by: { $0.date < $1.date }) {
            let source = entry.source == .app ? "App" : "Tunnel"
            lines.append("\(formatter.string(from: entry.date)) [\(source)]\(entry.isError ? " FEHLER" : "") \(entry.message)")
        }
        return lines.joined(separator: "\n") + "\n"
    }
}

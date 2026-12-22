import Foundation
import SystemConfiguration

/// Logins at the screen, also in the background after fast user switching. Taken from the dynamic
/// store because the sandbox of the extension does not allow reading utmpx.
nonisolated struct ConsoleSessions {
    private let value: [String: Any]

    /// Value of `State:/Users/ConsoleUser`.
    init(_ value: [String: Any]) { self.value = value }

    static func current() -> ConsoleSessions {
        ConsoleSessions(SCDynamicStoreCopyValue(nil, SCDynamicStoreKeyCreateConsoleUser(nil)) as? [String: Any] ?? [:])
    }

    /// At the login window the session that just ended stays listed, marked as logging out. While a
    /// logout can still be cancelled the user is still the console user.
    func hasLogin(of userID: uid_t) -> Bool {
        if number(value["UID"]) == Int(userID) { return true }
        let sessions = value["SessionInfo"] as? [[String: Any]] ?? []
        return sessions.contains {
            number($0["kCGSSessionUserIDKey"]) == Int(userID) && flag($0["kCGSessionLoginDoneKey"]) && !flag($0["kCGSSessionIsLoggingOutKey"])
        }
    }

    private func number(_ value: Any?) -> Int? { (value as? NSNumber)?.intValue }
    private func flag(_ value: Any?) -> Bool { (value as? NSNumber)?.boolValue ?? false }
}

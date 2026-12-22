import Foundation
import Synchronization
import SystemConfiguration

/// Calls `onLogout` once when the user has no login at the screen any more.
nonisolated final class LogoutWatcher: @unchecked Sendable {
    private final class Context: Sendable {
        let userID: uid_t
        let queue = DispatchQueue(label: "dev.seunig.FactorVPN.logout")
        let onLogout: @Sendable () -> Void
        let done = Mutex(false)

        init(userID: uid_t, onLogout: @escaping @Sendable () -> Void) {
            self.userID = userID
            self.onLogout = onLogout
        }

        /// The session record may change a little after the notification.
        func consoleChanged() {
            for delay in [0, 2, 5, 15, 30] {
                queue.asyncAfter(deadline: .now() + .seconds(delay)) { [weak self] in self?.check() }
            }
        }

        private func check() {
            guard !ConsoleSessions.current().hasLogin(of: userID) else { return }
            let first = done.withLock { done in
                defer { done = true }
                return !done
            }
            if first { onLogout() }
        }
    }

    // Set only in init; SCDynamicStore delivers on the context's queue.
    private let store: SCDynamicStore
    private let context: Context

    init?(userID: uid_t, onLogout: @escaping @Sendable () -> Void) {
        let context = Context(userID: userID, onLogout: onLogout)
        // The store keeps the context alive for its own lifetime.
        var info = SCDynamicStoreContext(version: 0, info: Unmanaged.passUnretained(context).toOpaque(),
                                         retain: { UnsafeRawPointer(Unmanaged<Context>.fromOpaque($0).retain().toOpaque()) },
                                         release: { Unmanaged<Context>.fromOpaque($0).release() }, copyDescription: nil)
        let callback: SCDynamicStoreCallBack = { _, _, info in
            guard let info else { return }
            Unmanaged<Context>.fromOpaque(info).takeUnretainedValue().consoleChanged()
        }
        guard let store = SCDynamicStoreCreate(nil, "FactorVPN" as CFString, callback, &info),
              SCDynamicStoreSetNotificationKeys(store, [SCDynamicStoreKeyCreateConsoleUser(nil)] as CFArray, nil),
              SCDynamicStoreSetDispatchQueue(store, context.queue) else { return nil }
        self.store = store
        self.context = context
    }

    deinit {
        context.done.withLock { $0 = true }
        SCDynamicStoreSetDispatchQueue(store, nil)
    }
}

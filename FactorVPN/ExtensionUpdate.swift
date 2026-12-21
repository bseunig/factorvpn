import Foundation

/// SPEC 12.2: Sparkle replaces only the app. macOS keeps running its own copy of the old extension
/// until the new app replaces it, and doing that under a running tunnel may break XPC until the
/// next restart (FB17032197).
nonisolated enum ExtensionUpdateAction: Equatable {
    case none
    case notInstalled
    case replaceNow
    case waitForDisconnect
    /// On-Demand restarts the tunnel at once, so waiting for the disconnect would never end.
    case askToInterrupt
    case waitForOtherUser
    case newerActive

    static func decide(ownBuild: String, enabledBuild: String?, tunnelUp: Bool, onDemand: Bool,
                       usedByOtherUser: Bool) -> ExtensionUpdateAction {
        guard let enabledBuild else { return .notInstalled }
        switch enabledBuild.compare(ownBuild, options: .numeric) {
        case .orderedSame: return .none
        case .orderedDescending: return .newerActive
        case .orderedAscending: break
        }
        if usedByOtherUser { return .waitForOtherUser }
        if onDemand { return .askToInterrupt }
        return tunnelUp ? .waitForDisconnect : .replaceNow
    }
}

/// What the window shows about it.
nonisolated enum ExtensionUpdateState: Equatable {
    case idle
    case waitingForDisconnect
    case needsInterruption
    case waitingForOtherUser
    case replacing
    /// The new extension does not answer or macOS wants a restart.
    case restartMac
    case newerActive
    /// Another user's app installed an update while this one was running; a replaced bundle fails
    /// the extension's signature check, so this process must be started again.
    case appReplaced
}

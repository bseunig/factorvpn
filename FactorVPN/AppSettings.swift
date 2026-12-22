import Foundation
import Observation

/// Non-critical app settings in UserDefaults (SPEC 5.1, 8.6). Nothing here weakens the protection
/// of a connection: the stage comes from the keychain item.
@Observable
final class AppSettings {
    enum SleepBehavior: String, CaseIterable { case reconnect, stayDisconnected }
    enum LogLevel: String, CaseIterable { case standard, verbose }

    @ObservationIgnored private let defaults: UserDefaults

    var showMenuBarIcon: Bool { didSet { store("showMenuBarIcon", showMenuBarIcon); if !showMenuBarIcon { showDockIcon = true } } }
    var showDockIcon: Bool { didSet { store("showDockIcon", showDockIcon); if !showDockIcon { showMenuBarIcon = true } } }
    var notifications: Bool { didSet { store("notifications", notifications) } }
    var connectAtLaunch: Bool { didSet { store("connectAtLaunch", connectAtLaunch) } }
    var reconnectAutomatically: Bool { didSet { store("reconnectAutomatically", reconnectAutomatically) } }
    var disconnectOnSleep: Bool { didSet { store("disconnectOnSleep", disconnectOnSleep) } }
    var afterSleep: SleepBehavior { didSet { store("afterSleep", afterSleep.rawValue) } }
    var disconnectOnLogout: Bool { didSet { store("disconnectOnLogout", disconnectOnLogout) } }
    var connectTimeout: Int { didSet { store("connectTimeout", connectTimeout) } }
    var blockOutsideTunnel: Bool { didSet { store("blockOutsideTunnel", blockOutsideTunnel) } }
    var allowLocalNetwork: Bool { didSet { store("allowLocalNetwork", allowLocalNetwork) } }
    var defaultPolicy: CredentialPolicy { didSet { store("defaultPolicy", defaultPolicy.rawValue) } }
    var logLevel: LogLevel { didSet { store("logLevel", logLevel.rawValue) } }
    /// Order of the connection list; IDs only.
    var connectionOrder: [String] { didSet { store("connectionOrder", connectionOrder) } }
    var lastConnectionID: String? { didSet { store("lastConnectionID", lastConnectionID) } }
    var setupCompleted: Bool { didSet { store("setupCompleted", setupCompleted) } }
    /// Build that last saved the VPN configuration; a different build (or signature) saves it again.
    var configurationSavedByBuild: String? { didSet { store("configurationSavedByBuild", configurationSavedByBuild) } }

    /// Set while On-Demand is off only for replacing the extension; the next launch switches it back on.
    var onDemandPausedForUpdate: Bool { didSet { store("onDemandPausedForUpdate", onDemandPausedForUpdate) } }

    static let timeoutChoices = [15, 30, 60, 120]

    init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
        func bool(_ key: String, _ fallback: Bool) -> Bool { defaults.object(forKey: key) as? Bool ?? fallback }
        showMenuBarIcon = bool("showMenuBarIcon", true)
        showDockIcon = bool("showDockIcon", true)
        notifications = bool("notifications", true)
        connectAtLaunch = bool("connectAtLaunch", false)
        reconnectAutomatically = bool("reconnectAutomatically", true)
        disconnectOnSleep = bool("disconnectOnSleep", false)
        afterSleep = defaults.string(forKey: "afterSleep").flatMap(SleepBehavior.init(rawValue:)) ?? .reconnect
        disconnectOnLogout = bool("disconnectOnLogout", true)
        connectTimeout = defaults.object(forKey: "connectTimeout") as? Int ?? 30
        blockOutsideTunnel = bool("blockOutsideTunnel", false)
        allowLocalNetwork = bool("allowLocalNetwork", true)
        defaultPolicy = defaults.string(forKey: "defaultPolicy").flatMap(CredentialPolicy.init(rawValue:)) ?? .onConnect
        logLevel = defaults.string(forKey: "logLevel").flatMap(LogLevel.init(rawValue:)) ?? .standard
        connectionOrder = defaults.stringArray(forKey: "connectionOrder") ?? []
        lastConnectionID = defaults.string(forKey: "lastConnectionID")
        setupCompleted = bool("setupCompleted", false)
        onDemandPausedForUpdate = bool("onDemandPausedForUpdate", false)
        configurationSavedByBuild = defaults.string(forKey: "configurationSavedByBuild")
        if !showMenuBarIcon && !showDockIcon { showDockIcon = true }
    }

    var sessionOptions: SessionOptions {
        SessionOptions(connectTimeout: connectTimeout, reconnectAutomatically: reconnectAutomatically,
                       verboseLog: logLevel == .verbose, disconnectOnLogout: disconnectOnLogout)
    }

    private func store(_ key: String, _ value: Any?) {
        if let value { defaults.set(value, forKey: key) } else { defaults.removeObject(forKey: key) }
    }

    func removeAll() {
        for key in defaults.dictionaryRepresentation().keys { defaults.removeObject(forKey: key) }
    }
}

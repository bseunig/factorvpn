import AppKit
import Foundation
import Observation
import os
import Sparkle

/// Updates through Sparkle (SPEC 12.2). Defaults (feed, key, automatic checks) are fixed in
/// Info.plist; this class only decides when a downloaded update may be installed.
@Observable
final class UpdateController: NSObject, SPUUpdaterDelegate, SPUStandardUserDriverDelegate {
    private(set) var isAvailable = false
    private(set) var canCheck = false
    private(set) var lastCheck: Date?
    /// Downloaded and verified; installed after disconnecting or when the app quits.
    private(set) var pendingVersion: String?

    var automaticallyChecks = true {
        didSet { if controller?.updater.automaticallyChecksForUpdates != automaticallyChecks { controller?.updater.automaticallyChecksForUpdates = automaticallyChecks } }
    }
    var automaticallyInstalls = true {
        didSet { if controller?.updater.automaticallyDownloadsUpdates != automaticallyInstalls { controller?.updater.automaticallyDownloadsUpdates = automaticallyInstalls } }
    }

    /// False while a tunnel runs, a sheet is open or the user is working in the app.
    @ObservationIgnored var mayInstallNow: () -> Bool = { false }
    @ObservationIgnored var onEvent: ((String, Bool) -> Void)?

    @ObservationIgnored private var controller: SPUStandardUpdaterController?
    @ObservationIgnored private var observations: [NSKeyValueObservation] = []
    @ObservationIgnored private var installHandler: (() -> Void)?
    @ObservationIgnored private var installAttempt: Task<Void, Never>?
    private let logger = Logger(subsystem: Identifiers.logSubsystem, category: "update")

    private static let backgroundRelaunchKey = "relaunchedByUpdate"

    /// True once after an update was installed without the user asking for it: the app then stays in the background.
    static func consumeBackgroundRelaunch(defaults: UserDefaults = .standard) -> Bool {
        defer { defaults.removeObject(forKey: backgroundRelaunchKey) }
        return defaults.bool(forKey: backgroundRelaunchKey)
    }

    func start() {
        guard controller == nil else { return }
        let controller = SPUStandardUpdaterController(startingUpdater: false, updaterDelegate: self, userDriverDelegate: self)
        let updater = controller.updater
        do {
            try updater.start()
        } catch {
            logger.error("Update-Funktion nicht gestartet: \(error.localizedDescription, privacy: .public)")
            onEvent?(String(localized: "Update-Funktion nicht verfügbar: \(error.localizedDescription)"), true)
            return
        }
        self.controller = controller
        isAvailable = true
        automaticallyChecks = updater.automaticallyChecksForUpdates
        automaticallyInstalls = updater.automaticallyDownloadsUpdates
        lastCheck = updater.lastUpdateCheckDate
        // Sparkle changes these on the main thread, e.g. through the checkbox of its own dialog.
        observations = [
            updater.observe(\.canCheckForUpdates, options: .initial) { [weak self] updater, _ in
                MainActor.assumeIsolated { self?.canCheck = updater.canCheckForUpdates }
            },
            updater.observe(\.automaticallyDownloadsUpdates) { [weak self] updater, _ in
                MainActor.assumeIsolated { self?.automaticallyInstalls = updater.automaticallyDownloadsUpdates }
            },
        ]
        logger.notice("Update-Funktion gestartet")
        // Sparkle leaves out the check when it runs for the first time; a menu bar app may then stay
        // open for weeks before the next launch.
        if lastCheck == nil, updater.automaticallyChecksForUpdates { updater.checkForUpdatesInBackground() }
    }

    /// "Jetzt suchen": Sparkle shows progress and result itself.
    func checkNow() {
        if pendingVersion != nil {
            installNow()
            return
        }
        controller?.checkForUpdates(nil)
    }

    /// Installs and starts the app again. The tunnel keeps running; its extension is replaced later.
    func installNow() {
        guard let installHandler else { return }
        logger.notice("Update wird installiert")
        installHandler()
    }

    /// Called after disconnecting and when the user leaves the app.
    func installWhenPossible(after delay: Duration = .seconds(10)) {
        guard installHandler != nil else { return }
        installAttempt?.cancel()
        installAttempt = Task { [weak self] in
            try? await Task.sleep(for: delay)
            guard !Task.isCancelled, let self, self.installHandler != nil, self.mayInstallNow() else { return }
            UserDefaults.standard.set(true, forKey: Self.backgroundRelaunchKey)
            self.installNow()
        }
    }

    // MARK: - SPUUpdaterDelegate

    func updater(_ updater: SPUUpdater, willInstallUpdateOnQuit item: SUAppcastItem, immediateInstallationBlock immediateInstallHandler: @escaping () -> Void) -> Bool {
        logger.notice("Update \(item.versionString, privacy: .public) geladen, wartet auf Trennen oder Beenden")
        onEvent?(String(localized: "Update \(item.displayVersionString) geladen; Installation nach dem Trennen oder beim Beenden"), false)
        installHandler = immediateInstallHandler
        pendingVersion = item.displayVersionString
        installWhenPossible()
        return true
    }

    func updater(_ updater: SPUUpdater, didAbortWithError error: any Error) {
        let error = error as NSError
        guard !(error.domain == SUSparkleErrorDomain && error.code == Int(SUError.noUpdateError.rawValue)) else { return }
        let underlying = (error.userInfo[NSUnderlyingErrorKey] as? NSError)?.localizedDescription
        logger.error("Update abgebrochen: \(error.code, privacy: .public) \(error.localizedDescription, privacy: .public) \(underlying ?? "", privacy: .public)")
        onEvent?(String(localized: "Update abgebrochen: \(error.localizedDescription)"), true)
    }

    func updater(_ updater: SPUUpdater, didFinishUpdateCycleFor updateCheck: SPUUpdateCheck, error: (any Error)?) {
        lastCheck = updater.lastUpdateCheckDate
    }

    // MARK: - SPUStandardUserDriverDelegate

    var supportsGentleScheduledUpdateReminders: Bool { true }

    func standardUserDriverWillHandleShowingUpdate(_ handleShowingUpdate: Bool, forUpdate update: SUAppcastItem, state: SPUUserUpdateState) {
        guard !state.userInitiated else { return }
        // A menu bar app is rarely in front; Sparkle's window alone would go unnoticed.
        Notifier.post(title: String(localized: "Update verfügbar"),
                      body: String(localized: "FactorVPN \(update.displayVersionString) kann geladen werden."))
    }
}

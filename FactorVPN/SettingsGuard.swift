import AppKit
import Foundation
import LocalAuthentication
import Observation
import os

/// Asks for Touch ID or the account password.
protocol OwnerAuthenticator: Sendable {
    /// Returns an authenticated context that keychain reads can reuse without a second prompt.
    func authenticate(reason: String) async throws -> LAContext
}

nonisolated struct SystemAuthenticator: OwnerAuthenticator {
    func authenticate(reason: String) async throws -> LAContext {
        let context = LAContext()
        // .deviceOwnerAuthentication falls back to the password, e.g. with the lid closed (SPEC 5.2).
        try await context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)
        return context
    }
}

/// "Änderungen schützen" (SPEC 5.3): changes need authentication, after which the area stays
/// unlocked for a chosen time. It locks on screen lock, sleep and quit. This protects the user
/// interface only; the keychain's access control protects the secrets themselves.
@Observable
final class SettingsGuard {
    enum UnlockDuration: Int, CaseIterable, Sendable {
        case immediately = 0
        case oneMinute = 60
        case fiveMinutes = 300
        case fifteenMinutes = 900
    }

    private(set) var isProtected: Bool
    private(set) var unlockDuration: UnlockDuration
    private(set) var unlockedUntil: Date?
    /// Changes with every lock, also while nothing was unlocked; views hide revealed codes then.
    private(set) var lockCount = 0
    /// "Sofort wieder sperren": unlocking the settings allows a single change there. Nothing else may
    /// rely on it, so it is not part of `isUnlocked`.
    private(set) var allowsOneChange = false

    @ObservationIgnored private let defaults: UserDefaults
    @ObservationIgnored private let authenticator: any OwnerAuthenticator
    @ObservationIgnored private let now: () -> Date
    @ObservationIgnored private let expirySleep: @Sendable (Duration) async -> Void
    @ObservationIgnored private var observers: [any NSObjectProtocol] = []
    @ObservationIgnored private var authenticating = false
    @ObservationIgnored private var expiry: Task<Void, Never>?
    private let logger = Logger(subsystem: Identifiers.logSubsystem, category: "guard")

    private static let oneChangeLimit = Duration.seconds(60)
    private static let protectedKey = "protectChanges"
    private static let durationKey = "protectChangesDuration"

    init(defaults: UserDefaults = .standard, authenticator: any OwnerAuthenticator = SystemAuthenticator(),
         now: @escaping () -> Date = { .now }, observeSystem: Bool = true,
         expirySleep: @escaping @Sendable (Duration) async -> Void = { try? await Task.sleep(for: $0) }) {
        self.expirySleep = expirySleep
        self.defaults = defaults
        self.authenticator = authenticator
        self.now = now
        isProtected = defaults.object(forKey: Self.protectedKey) as? Bool ?? true
        unlockDuration = (defaults.object(forKey: Self.durationKey) as? Int).flatMap(UnlockDuration.init) ?? .fiveMinutes
        if observeSystem { observeLockEvents() }
    }

    var isUnlocked: Bool {
        guard isProtected else { return true }
        guard let unlockedUntil else { return false }
        return now() < unlockedUntil
    }

    /// Whether the controls in the settings window are usable.
    var allowsSettingsChange: Bool { isUnlocked || allowsOneChange }

    /// The button "Entsperren …" in the settings.
    func unlockSettings(reason: String) async {
        guard !allowsSettingsChange, await authenticate(reason: reason) != nil else { return }
        if unlockDuration == .immediately {
            allowsOneChange = true
            scheduleExpiry(after: Self.oneChangeLimit)
        }
    }

    /// After a change in the settings and when their window closes.
    func endOneChange() {
        if allowsOneChange { lock(reason: "nach einer Änderung") }
    }

    /// Runs nothing itself; returns whether the caller may make the change now.
    func authorize(reason: String) async -> Bool {
        if isUnlocked { return true }
        return await authenticate(reason: reason) != nil
    }

    /// Always asks, also when unlocked. For operations that need their own context, such as
    /// reading a protected keychain item.
    func authenticate(reason: String) async -> LAContext? {
        guard !authenticating else { return nil }
        authenticating = true
        defer { authenticating = false }
        do {
            let context = try await authenticator.authenticate(reason: reason)
            if unlockDuration != .immediately {
                unlockedUntil = now().addingTimeInterval(TimeInterval(unlockDuration.rawValue))
                scheduleExpiry(after: .seconds(unlockDuration.rawValue))
            }
            logger.notice("Änderungen freigegeben")
            return context
        } catch {
            logger.notice("Freigabe abgebrochen")
            return nil
        }
    }

    func setProtected(_ value: Bool) async {
        guard value != isProtected else { return }
        // Switching the protection off needs authentication too (SPEC 5.3).
        if !value {
            guard await authenticate(reason: String(localized: "Den Schutz der Einstellungen ausschalten")) != nil else { return }
        }
        isProtected = value
        defaults.set(value, forKey: Self.protectedKey)
        if value { lock(reason: "Schutz eingeschaltet") }
    }

    func setUnlockDuration(_ value: UnlockDuration) async {
        guard value != unlockDuration, await authorize(reason: String(localized: "Die Dauer der Freigabe ändern")) else { return }
        unlockDuration = value
        defaults.set(value.rawValue, forKey: Self.durationKey)
        if value == .immediately { lock(reason: "sofort sperren") }
    }

    /// Views only redraw when a property changes, so an open settings window would stay usable.
    private func scheduleExpiry(after duration: Duration) {
        expiry?.cancel()
        expiry = Task { [weak self, expirySleep] in
            await expirySleep(duration)
            guard !Task.isCancelled else { return }
            self?.lock(reason: "Zeit abgelaufen")
        }
    }

    func lock(reason: String) {
        lockCount += 1
        expiry?.cancel()
        expiry = nil
        guard unlockedUntil != nil || allowsOneChange else { return }
        unlockedUntil = nil
        allowsOneChange = false
        logger.notice("Einstellungen gesperrt: \(reason, privacy: .public)")
    }

    private func observeLockEvents() {
        let distributed = DistributedNotificationCenter.default()
        observers.append(distributed.addObserver(forName: .init("com.apple.screenIsLocked"), object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.lock(reason: "Bildschirmsperre") }
        })
        let workspace = NSWorkspace.shared.notificationCenter
        observers.append(workspace.addObserver(forName: NSWorkspace.willSleepNotification, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.lock(reason: "Ruhezustand") }
        })
        observers.append(workspace.addObserver(forName: NSWorkspace.sessionDidResignActiveNotification, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.lock(reason: "Benutzerwechsel") }
        })
        // Quitting needs no handler: the unlock lives only in memory.
    }
}

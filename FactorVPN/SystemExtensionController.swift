import Foundation
import Observation
import SystemExtensions
import os

/// Activates and deactivates the tunnel system extension.
@Observable
final class SystemExtensionController: NSObject, OSSystemExtensionRequestDelegate {
    enum State: Equatable {
        case unknown
        case requesting
        case needsApproval
        case active
        case willCompleteAfterReboot
        case deactivated
        case failed(String)
    }

    private enum RequestKind {
        case activation, deactivation, properties
    }

    private(set) var state: State = .unknown
    let simulated: Bool

    init(simulated: Bool = false) {
        self.simulated = simulated
        super.init()
        if simulated { state = .active }
    }
    @ObservationIgnored private var pendingRequests: [ObjectIdentifier: RequestKind] = [:]
    @ObservationIgnored private var propertyWaiters: [CheckedContinuation<String?, Never>] = []
    /// Called when an activation finishes, also long after the request (the user approves later).
    @ObservationIgnored var onActivated: (() -> Void)?
    private let logger = Logger(subsystem: Identifiers.logSubsystem, category: "sysext")

    /// Asks the system for the current state without changing anything (SPEC 8.3: resume later).
    func refresh() {
        guard !simulated else { return }
        submit(.propertiesRequest(forExtensionWithIdentifier: Identifiers.extensionBundleID, queue: .main), kind: .properties)
    }

    /// Build of the extension macOS currently runs, nil if there is none.
    func enabledBuild() async -> String? {
        guard !simulated else { return nil }
        return await withCheckedContinuation { continuation in
            propertyWaiters.append(continuation)
            refresh()
        }
    }

    private func answerPropertyWaiters(_ build: String?) {
        let waiters = propertyWaiters
        propertyWaiters = []
        waiters.forEach { $0.resume(returning: build) }
    }

    func activate() {
        if simulated {
            state = .active
            return
        }
        logger.notice("Aktivierung der System Extension angefordert")
        submit(.activationRequest(forExtensionWithIdentifier: Identifiers.extensionBundleID, queue: .main), kind: .activation)
    }

    func deactivate() {
        if simulated {
            state = .deactivated
            return
        }
        logger.notice("Deaktivierung der System Extension angefordert")
        submit(.deactivationRequest(forExtensionWithIdentifier: Identifiers.extensionBundleID, queue: .main), kind: .deactivation)
    }

    private func submit(_ request: OSSystemExtensionRequest, kind: RequestKind) {
        if kind != .properties { state = .requesting }
        pendingRequests[ObjectIdentifier(request)] = kind
        request.delegate = self
        OSSystemExtensionManager.shared.submitRequest(request)
    }

    // The delegate queue is `.main`, so these callbacks run on the main actor.

    func request(
        _ request: OSSystemExtensionRequest,
        actionForReplacingExtension existing: OSSystemExtensionProperties,
        withExtension ext: OSSystemExtensionProperties
    ) -> OSSystemExtensionRequest.ReplacementAction {
        let action = Self.replacementAction(existingBuild: existing.bundleVersion, newBuild: ext.bundleVersion)
        logger.notice("Ersetzen: aktiv \(existing.bundleVersion, privacy: .public), neu \(ext.bundleVersion, privacy: .public) -> \(action == .replace ? "ersetzen" : "abbrechen", privacy: .public)")
        return action
    }

    func request(_ request: OSSystemExtensionRequest, foundProperties properties: [OSSystemExtensionProperties]) {
        pendingRequests.removeValue(forKey: ObjectIdentifier(request))
        // The bundled build counts; older versions may still be listed until a restart.
        let build = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String
        answerPropertyWaiters(properties.first { $0.isEnabled && !$0.isUninstalling }?.bundleVersion)
        let own = properties.filter { $0.bundleVersion == build }
        let found = own.isEmpty ? properties : own
        logger.notice("Extension-Zustand: \(properties.count, privacy: .public) Fassung(en), eigene \(own.count, privacy: .public)")
        guard state != .requesting else { return }
        if found.contains(where: { $0.isEnabled && !$0.isUninstalling && $0.bundleVersion == build }) {
            state = .active
        } else if found.contains(where: \.isAwaitingUserApproval) {
            state = .needsApproval
        } else if found.contains(where: \.isEnabled) {
            // Another build is active; activating replaces it.
            state = .unknown
        } else {
            state = .unknown
        }
    }

    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        logger.notice("System Extension wartet auf Freigabe")
        state = .needsApproval
    }

    func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        let kind = pendingRequests.removeValue(forKey: ObjectIdentifier(request))
        guard kind != .properties else { return }
        switch result {
        case .completed:
            logger.notice("Anfrage an die System Extension abgeschlossen")
            state = kind == .deactivation ? .deactivated : .active
            if kind == .activation { onActivated?() }
        case .willCompleteAfterReboot:
            logger.notice("Anfrage wird nach Neustart wirksam")
            state = .willCompleteAfterReboot
        @unknown default:
            state = .failed("Unbekanntes Ergebnis")
        }
    }

    func request(_ request: OSSystemExtensionRequest, didFailWithError error: any Error) {
        let kind = pendingRequests.removeValue(forKey: ObjectIdentifier(request))
        guard kind != .properties else {
            answerPropertyWaiters(nil)
            return
        }
        logger.error("Anfrage an die System Extension fehlgeschlagen: \(error.localizedDescription, privacy: .public)")
        state = .failed(error.localizedDescription)
    }

    /// Never replaces a newer extension with an older one.
    nonisolated static func replacementAction(existingBuild: String, newBuild: String) -> OSSystemExtensionRequest.ReplacementAction {
        switch existingBuild.compare(newBuild, options: .numeric) {
        case .orderedAscending: .replace
        case .orderedSame, .orderedDescending: .cancel
        }
    }
}

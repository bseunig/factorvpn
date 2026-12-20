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
        case activation, deactivation
    }

    private(set) var state: State = .unknown
    private var pendingRequests: [ObjectIdentifier: RequestKind] = [:]
    private let logger = Logger(subsystem: Identifiers.logSubsystem, category: "sysext")

    func activate() {
        logger.notice("Aktivierung der System Extension angefordert")
        submit(.activationRequest(forExtensionWithIdentifier: Identifiers.extensionBundleID, queue: .main), kind: .activation)
    }

    func deactivate() {
        logger.notice("Deaktivierung der System Extension angefordert")
        submit(.deactivationRequest(forExtensionWithIdentifier: Identifiers.extensionBundleID, queue: .main), kind: .deactivation)
    }

    private func submit(_ request: OSSystemExtensionRequest, kind: RequestKind) {
        state = .requesting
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

    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        logger.notice("System Extension wartet auf Freigabe")
        state = .needsApproval
    }

    func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        let kind = pendingRequests.removeValue(forKey: ObjectIdentifier(request))
        switch result {
        case .completed:
            logger.notice("Anfrage an die System Extension abgeschlossen")
            state = kind == .deactivation ? .deactivated : .active
        case .willCompleteAfterReboot:
            logger.notice("Anfrage wird nach Neustart wirksam")
            state = .willCompleteAfterReboot
        @unknown default:
            state = .failed("Unbekanntes Ergebnis")
        }
    }

    func request(_ request: OSSystemExtensionRequest, didFailWithError error: any Error) {
        pendingRequests.removeValue(forKey: ObjectIdentifier(request))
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

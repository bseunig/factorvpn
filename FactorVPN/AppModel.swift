import Foundation
import Observation
import os

@Observable
final class AppModel {
    let systemExtension = SystemExtensionController()
    let vpn = VPNController()
    private(set) var xpcResult: String?

    let appBuild = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "?"
    let isInApplicationsFolder = Bundle.main.bundleURL.deletingLastPathComponent().path(percentEncoded: false) == "/Applications/"

    private let logger = Logger(subsystem: Identifiers.logSubsystem, category: "app")

    func pingExtension() async {
        guard let client = XPCClient.forEmbeddedExtension() else {
            xpcResult = String(localized: "Dienstname der Extension nicht gefunden")
            return
        }
        do {
            let response = try await client.send(.ping)
            guard case .pong(let info) = response else { throw XPCClientError.unexpectedResponse }
            logger.notice("XPC-Antwort: Extension-Build \(info.extensionBuild, privacy: .public), Benutzer-ID \(info.peerUserID, privacy: .public)")
            let matches = info.extensionBuild == appBuild
            xpcResult = matches
                ? String(localized: "Antwort von Build \(info.extensionBuild), Benutzer-ID \(info.peerUserID)")
                : String(localized: "Antwort von Build \(info.extensionBuild), erwartet \(appBuild)")
        } catch {
            logger.error("XPC-Ping fehlgeschlagen: \(String(describing: error), privacy: .public)")
            xpcResult = String(localized: "Keine Antwort: \(String(describing: error))")
        }
    }
}

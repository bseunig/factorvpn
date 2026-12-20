import CoreGraphics
import Foundation
import LocalAuthentication
import NetworkExtension
import Observation
import os

/// Starts and watches the tunnel. `providerConfiguration` holds only the connection ID: it is
/// readable by others and must never carry secrets. Credentials reach the extension only through
/// the XPC handover; the start options carry just the one-time token (SPEC 5.1, 5.2).
@Observable
final class VPNController {
    private(set) var status: NEVPNStatus = .invalid
    private(set) var hasConfiguration = false
    private(set) var lastError: String?
    private(set) var isAuthenticating = false
    private(set) var onDemandEnabled = false
    /// Set when the extension ended the tunnel because stage "Immer" needs a new login.
    private(set) var waitingForUnlockToReconnect = false

    #if DEBUG
    /// Acceptance tests of SPEC 5.5: start with an expired or an already used token.
    enum TokenTestMode: String { case normal, expired, reuse }
    @ObservationIgnored var tokenTestMode: TokenTestMode = .normal
    @ObservationIgnored private var lastToken: String?
    #endif

    @ObservationIgnored private var manager: NETunnelProviderManager?
    @ObservationIgnored private var statusObserver: (any NSObjectProtocol)?
    @ObservationIgnored private var unlockObserver: (any NSObjectProtocol)?
    @ObservationIgnored private var reconnectAfterUnlock: (id: String, name: String)?
    @ObservationIgnored private var lastSavedConnection: (id: String, name: String)?
    private let logger = Logger(subsystem: Identifiers.logSubsystem, category: "vpn")

    func load() async {
        do {
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            use(managers.first)
        } catch {
            report(error, context: "Laden")
        }
    }

    func installTestConfiguration() async {
        let manager = self.manager ?? NETunnelProviderManager()
        let proto = (manager.protocolConfiguration as? NETunnelProviderProtocol) ?? NETunnelProviderProtocol()
        proto.providerBundleIdentifier = Identifiers.extensionBundleID
        proto.serverAddress = "Testtunnel"
        manager.protocolConfiguration = proto
        manager.localizedDescription = "FactorVPN Test"
        manager.isEnabled = true
        await save(manager, context: "Speichern")
    }

    // MARK: - Connecting

    /// A saved connection: reads the keychain item (Touch ID or password unless stage "Keine Abfrage").
    func connect(savedConnectionID id: String, name: String) async {
        guard !isAuthenticating else { return } // never two prompts at once (SPEC 5.2)
        lastError = nil
        lastSavedConnection = (id, name)
        isAuthenticating = true
        let reason = String(localized: "Mit „\(name)“ verbinden")
        let loaded = await Task.detached { CredentialStore.load(id, reason: reason) }.value
        isAuthenticating = false
        switch loaded {
        case .success(let (settings, secrets)):
            await start(settings.sessionRequest(connectionID: id), secrets: secrets)
        case .failure(.cancelled):
            logger.notice("Anmeldung abgebrochen")
            lastError = String(localized: "Anmeldung abgebrochen")
        case .failure(let error):
            report(error, context: "Schlüsselbund")
        }
    }

    /// Hands the session over and starts the tunnel with the one-time token.
    func start(_ request: SessionRequest, secrets: Data) async {
        lastError = nil
        if manager == nil { await installTestConfiguration() }
        guard let manager else { return }
        guard let client = XPCClient.forEmbeddedExtension() else {
            lastError = String(localized: "Dienstname der Extension nicht gefunden")
            return
        }
        // The ID lets a relaunched app ask again for stage "Immer"; it is no secret (SPEC 5.1).
        if let proto = manager.protocolConfiguration as? NETunnelProviderProtocol,
           proto.providerConfiguration?[XPCWire.connectionIDKey] as? String != request.connectionID {
            proto.providerConfiguration = [XPCWire.connectionIDKey: request.connectionID]
            manager.protocolConfiguration = proto
            await save(manager, context: "Verbindungs-ID speichern")
        }
        do {
            var token: String
            #if DEBUG
            if tokenTestMode == .reuse, let lastToken {
                token = lastToken
                logger.notice("Test: bereits benutztes Token")
            } else {
                token = try await prepare(request, secrets: secrets, client: client)
            }
            lastToken = token
            if tokenTestMode == .expired {
                logger.notice("Test: Token erst nach Ablauf verwenden")
                try await Task.sleep(for: .seconds(XPCWire.sessionTokenLifetime + 2))
            }
            #else
            token = try await prepare(request, secrets: secrets, client: client)
            #endif
            try manager.connection.startVPNTunnel(options: [XPCWire.tokenOptionKey: token as NSString])
            token = ""
            logger.notice("Tunnel angefordert, Stufe \(request.policy.rawValue, privacy: .public)")
        } catch {
            report(error, context: "Verbinden")
        }
    }

    private func prepare(_ request: SessionRequest, secrets: Data, client: XPCClient) async throws -> String {
        guard case .sessionToken(let token) = try await client.send(.prepareSession(request), secrets: secrets) else {
            throw XPCClientError.unexpectedResponse
        }
        return token
    }

    /// Always possible without authentication (SPEC 5.3).
    func disconnect() {
        reconnectAfterUnlock = nil
        waitingForUnlockToReconnect = false
        manager?.connection.stopVPNTunnel()
    }

    // MARK: - On-Demand (SPEC 5.4)

    /// The caller has obtained consent and authentication. Only stage "Keine Abfrage".
    func enableOnDemand(connectionID id: String) async -> Bool {
        guard await saveOnDemandCopy(connectionID: id) else { return false }
        if manager == nil { await installTestConfiguration() }
        guard let manager, let proto = manager.protocolConfiguration as? NETunnelProviderProtocol else { return false }
        proto.providerConfiguration = [XPCWire.connectionIDKey: id]
        manager.protocolConfiguration = proto
        manager.onDemandRules = [NEOnDemandRuleConnect()]
        manager.isOnDemandEnabled = true
        await save(manager, context: "On-Demand einschalten")
        logger.notice("On-Demand eingeschaltet")
        return onDemandEnabled
    }

    /// Has the extension write its copy into the System keychain (SPEC 5.4).
    func saveOnDemandCopy(connectionID id: String) async -> Bool {
        lastError = nil
        guard let client = XPCClient.forEmbeddedExtension() else { return false }
        let loaded = await Task.detached { CredentialStore.load(id, reason: "", requiring: .never) }.value
        guard case .success(let (settings, secrets)) = loaded else {
            lastError = String(localized: "On-Demand ist nur mit der Stufe „Keine Abfrage“ möglich.")
            return false
        }
        do {
            guard case .ok = try await client.send(.saveOnDemandCopy(settings.sessionRequest(connectionID: id)), secrets: secrets) else {
                throw XPCClientError.unexpectedResponse
            }
        } catch {
            report(error, context: "On-Demand-Kopie")
            return false
        }
        return true
    }

    func disableOnDemand(connectionID id: String) async {
        if let manager, manager.isOnDemandEnabled {
            manager.isOnDemandEnabled = false
            manager.onDemandRules = nil
            await save(manager, context: "On-Demand ausschalten")
        }
        do {
            _ = try await XPCClient.forEmbeddedExtension()?.send(.deleteOnDemandCopy(connectionID: id))
            logger.notice("On-Demand ausgeschaltet, Kopie gelöscht")
        } catch {
            report(error, context: "On-Demand-Kopie löschen")
        }
    }

    func onDemandCopyExists(connectionID id: String) async -> Bool {
        guard case .flag(let exists)? = try? await XPCClient.forEmbeddedExtension()?.send(.onDemandCopyExists(connectionID: id)) else {
            return false
        }
        return exists
    }

    // MARK: - Status

    private func save(_ manager: NETunnelProviderManager, context: String) async {
        do {
            try await manager.saveToPreferences()
            try await manager.loadFromPreferences()
            logger.notice("VPN-Konfiguration gespeichert")
            use(manager)
        } catch {
            report(error, context: context)
        }
    }

    private func use(_ manager: NETunnelProviderManager?) {
        self.manager = manager
        hasConfiguration = manager != nil
        onDemandEnabled = manager?.isOnDemandEnabled ?? false
        status = manager?.connection.status ?? .invalid
        if let statusObserver { NotificationCenter.default.removeObserver(statusObserver) }
        guard let connection = manager?.connection else { return }
        statusObserver = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange, object: connection, queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated {
                self?.statusChanged()
            }
        }
    }

    private func statusChanged() {
        let previous = status
        status = manager?.connection.status ?? .invalid
        logger.notice("VPN-Status \(self.status.rawValue, privacy: .public)")
        guard status == .disconnected, previous != .disconnected, let connection = manager?.connection else { return }
        // The extension's reason for ending, e.g. a rejected login.
        Task {
            do {
                // The async variant reports the last error by throwing it.
                try await connection.fetchLastDisconnectError()
            } catch {
                lastError = error.localizedDescription
                logger.error("Tunnel beendet: \(error.localizedDescription, privacy: .public)")
                let nsError = error as NSError
                if nsError.domain == TunnelErrorCode.domain, nsError.code == TunnelErrorCode.reauthenticationRequired {
                    reauthenticate()
                }
            }
        }
    }

    /// Stage "Immer" after a lost connection: ask again, but only once the screen is unlocked.
    private func reauthenticate() {
        let configured = ((manager?.protocolConfiguration as? NETunnelProviderProtocol)?
            .providerConfiguration?[XPCWire.connectionIDKey] as? String)
            .map { (id: $0, name: manager?.localizedDescription ?? $0) }
        guard let saved = lastSavedConnection ?? configured else { return }
        if Self.screenIsLocked {
            logger.notice("Neue Anmeldung nach dem Entsperren")
            reconnectAfterUnlock = saved
            waitingForUnlockToReconnect = true
            if unlockObserver == nil {
                unlockObserver = DistributedNotificationCenter.default().addObserver(
                    forName: .init("com.apple.screenIsUnlocked"), object: nil, queue: .main
                ) { [weak self] _ in
                    MainActor.assumeIsolated { self?.screenUnlocked() }
                }
            }
        } else {
            logger.notice("Neue Anmeldung angefordert (Stufe Immer)")
            Task { await connect(savedConnectionID: saved.id, name: saved.name) }
        }
    }

    private func screenUnlocked() {
        guard let saved = reconnectAfterUnlock else { return }
        reconnectAfterUnlock = nil
        waitingForUnlockToReconnect = false
        logger.notice("Entsperrt; neue Anmeldung angefordert (Stufe Immer)")
        Task { await connect(savedConnectionID: saved.id, name: saved.name) }
    }

    private static var screenIsLocked: Bool {
        guard let session = CGSessionCopyCurrentDictionary() as? [String: Any] else { return false }
        return session["CGSSessionScreenIsLocked"] as? Bool ?? false
    }

    private func report(_ error: any Error, context: String) {
        let message: String
        if case XPCClientError.remote(.invalidSession(let reason)) = error {
            message = reason
        } else if let error = error as? XPCClientError {
            message = String(describing: error)
        } else if let error = error as? CredentialStore.StoreError {
            message = String(localized: "Schlüsselbund: \(String(describing: error))")
        } else {
            message = error.localizedDescription
        }
        logger.error("VPN \(context, privacy: .public): \(message, privacy: .public)")
        lastError = message
    }
}

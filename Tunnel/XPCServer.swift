import Foundation
import os

/// The extension's XPC service. It is reachable system-wide, so the system itself checks
/// every message against `Identifiers.appCodeRequirement(build:)`; we never trust the PID.
final class XPCServer: NSObject, NSXPCListenerDelegate {
    private let extensionBuild: String
    private let listener: NSXPCListener
    private let logger = Logger(subsystem: Identifiers.logSubsystem, category: "xpc")

    init(extensionBuild: String) {
        self.extensionBuild = extensionBuild
        let infoDictionary = Bundle.main.infoDictionary
        guard let serviceName = Identifiers.machServiceName(extensionInfo: infoDictionary) else {
            fatalError("NEMachServiceName fehlt in der Info.plist der Extension")
        }
        listener = NSXPCListener(machServiceName: serviceName)
        super.init()
        listener.setConnectionCodeSigningRequirement(Identifiers.appCodeRequirement(build: extensionBuild))
        listener.delegate = self
        logger.notice("XPC-Dienst \(serviceName, privacy: .public) eingerichtet")
    }

    func start() {
        listener.resume()
    }

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection newConnection: NSXPCConnection) -> Bool {
        let userID = newConnection.effectiveUserIdentifier
        logger.notice("XPC-Verbindung von Benutzer-ID \(userID, privacy: .public)")
        newConnection.exportedInterface = NSXPCInterface(with: TunnelXPCProtocol.self)
        newConnection.exportedObject = XPCConnectionHandler(peerUserID: userID, extensionBuild: extensionBuild)
        newConnection.invalidationHandler = { [logger] in
            logger.info("XPC-Verbindung von Benutzer-ID \(userID, privacy: .public) beendet")
        }
        newConnection.resume()
        return true
    }
}

/// One instance per connection; `peerUserID` comes from the kernel's audit token
/// of the connection, never from message contents.
final class XPCConnectionHandler: NSObject, TunnelXPCProtocol, Sendable {
    private let peerUserID: uid_t
    private let extensionBuild: String
    private let logger = Logger(subsystem: Identifiers.logSubsystem, category: "xpc")

    init(peerUserID: uid_t, extensionBuild: String) {
        self.peerUserID = peerUserID
        self.extensionBuild = extensionBuild
    }

    func handle(_ request: Data, secrets: Data?, reply: @escaping @Sendable (Data) -> Void) {
        let response: XPCResponse
        do {
            if let secrets, secrets.count > XPCWire.maxSecretsSize { throw XPCFailure.messageTooLarge }
            response = respond(to: try XPCCodec.decode(XPCRequest.self, from: request), secrets: secrets)
        } catch let error as XPCFailure {
            logger.error("XPC-Nachricht abgelehnt: \(String(describing: error), privacy: .public)")
            response = .failure(error)
        } catch {
            response = .failure(.internalError)
        }
        reply((try? XPCCodec.encode(response)) ?? Data())
    }

    private func respond(to request: XPCRequest, secrets: Data?) -> XPCResponse {
        switch request {
        case .ping:
            logger.notice("XPC-Ping von Benutzer-ID \(self.peerUserID, privacy: .public)")
            return .pong(PongInfo(protocolVersion: XPCWire.protocolVersion, extensionBuild: extensionBuild, peerUserID: peerUserID))

        case .prepareSession(let request):
            let sessionSecrets: SessionSecrets
            switch Self.validate(request, secrets: secrets) {
            case .failure(let problem):
                logger.error("Übergabe abgelehnt: \(problem.reason, privacy: .public)")
                return .failure(.invalidSession(problem.reason))
            case .success(let value):
                sessionSecrets = value
            }
            if TunnelRegistry.shared.isBlocked(for: peerUserID) {
                sessionSecrets.wipe()
                logger.error("Übergabe abgelehnt: Sitzung eines anderen Benutzers aktiv")
                return .failure(.invalidSession(TunnelError.sessionOfOtherUser.localizedDescription))
            }
            TunnelRegistry.shared.clearLockOut(request.connectionID)
            let token = SessionStore.shared.store(request, secrets: sessionSecrets, ownerUserID: peerUserID)
            // Unredeemed handovers expire and are wiped even if nobody asks again.
            DispatchQueue.global().asyncAfter(deadline: .now() + XPCWire.sessionTokenLifetime + 1) {
                SessionStore.shared.discardExpired()
            }
            logger.notice("Zugangsdaten übernommen für Benutzer-ID \(self.peerUserID, privacy: .public), Stufe \(request.policy.rawValue, privacy: .public), Anmeldeart \(request.authMode.rawValue, privacy: .public)")
            return .sessionToken(token)

        case .status:
            return .status(TunnelRegistry.shared.status(for: peerUserID))

        case .saveOnDemandCopy(let request):
            guard request.policy == .never else {
                return .failure(.invalidSession("On-Demand verlangt die Stufe „Keine Abfrage“"))
            }
            guard let secrets else { return .failure(.invalidSession("Zugangsdaten fehlen")) }
            switch Self.validate(request, secrets: secrets) {
            case .failure(let problem): return .failure(.invalidSession(problem.reason))
            case .success(let checked): checked.wipe()
            }
            do {
                if let owner = try OnDemandStore.owner(request.connectionID), owner != peerUserID {
                    return .failure(.notPermitted)
                }
                try OnDemandStore.save(request, payload: secrets, ownerUserID: peerUserID)
                TunnelRegistry.shared.clearLockOut(request.connectionID)
                return .ok
            } catch {
                logger.error("On-Demand-Kopie nicht gespeichert: \(String(describing: error), privacy: .public)")
                return .failure(.internalError)
            }

        case .deleteOnDemandCopy(let connectionID):
            do {
                guard let owner = try OnDemandStore.owner(connectionID) else { return .ok }
                guard owner == peerUserID else { return .failure(.notPermitted) }
                try OnDemandStore.delete(connectionID)
                return .ok
            } catch {
                logger.error("On-Demand-Kopie nicht gelöscht: \(String(describing: error), privacy: .public)")
                return .failure(.internalError)
            }

        case .onDemandCopyExists(let connectionID):
            do {
                guard let owner = try OnDemandStore.owner(connectionID) else { return .flag(false) }
                return owner == peerUserID ? .flag(true) : .failure(.notPermitted)
            } catch {
                return .failure(.internalError)
            }

        case .pruneOnDemandCopies(let keeping):
            do {
                for copy in try OnDemandStore.allCopies() where copy.ownerUserID == peerUserID && copy.connectionID != keeping {
                    try OnDemandStore.delete(copy.connectionID)
                    logger.notice("Verwaiste On-Demand-Kopie gelöscht")
                }
                return .ok
            } catch {
                logger.error("Verwaiste On-Demand-Kopien nicht gelöscht: \(String(describing: error), privacy: .public)")
                return .failure(.internalError)
            }

        case .prepareRemoval:
            do {
                let foreign = try OnDemandStore.allCopies().contains { $0.ownerUserID != peerUserID }
                if foreign || TunnelRegistry.shared.isBlocked(for: peerUserID), !Self.isAdministrator(peerUserID) {
                    return .failure(.notPermitted)
                }
                try OnDemandStore.deleteAll()
                return .ok
            } catch {
                logger.error("On-Demand-Kopien nicht gelöscht: \(String(describing: error), privacy: .public)")
                return .failure(.internalError)
            }

        case .log(let after):
            return .log(TunnelRegistry.shared.logEntries(for: peerUserID, after: after))
        case .diagnostics:
            return .diagnostics(TunnelRegistry.shared.diagnostics())
        }
    }

    private static func isAdministrator(_ userID: uid_t) -> Bool {
        guard let user = getpwuid(userID) else { return false }
        let adminGroup: Int32 = 80
        var count: Int32 = 128
        var groups = [Int32](repeating: 0, count: Int(count))
        guard getgrouplist(user.pointee.pw_name, Int32(bitPattern: user.pointee.pw_gid), &groups, &count) >= 0 else { return false }
        return groups.prefix(Int(count)).contains(adminGroup)
    }

    struct Problem: Error {
        let reason: String
    }

    /// Checks the request and decodes its secrets; the caller owns and wipes the result.
    static func validate(_ request: SessionRequest, secrets: Data?) -> Result<SessionSecrets, Problem> {
        guard let secrets, let fields = try? SecretPayload.decode(secrets) else { return .failure(Problem(reason: "Zugangsdaten fehlen")) }
        let sessionSecrets = SessionSecrets(fields)
        func fail(_ reason: String) -> Result<SessionSecrets, Problem> {
            sessionSecrets.wipe()
            return .failure(Problem(reason: reason))
        }
        if sessionSecrets.profile.isEmpty { return fail("Profil fehlt") }
        if request.authMode != .certificateOnly, request.username.isEmpty { return fail("Benutzername fehlt") }
        if request.usesTOTP, (try? TOTP(base32: sessionSecrets.totpSecret, parameters: request.totp)) == nil {
            return fail("TOTP-Secret ungültig")
        }
        return .success(sessionSecrets)
    }
}

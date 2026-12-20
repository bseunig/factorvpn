import Foundation
import os

/// The extension's XPC service. It is reachable system-wide, so the system itself checks
/// every message against `Identifiers.appCodeRequirement`; we never trust the PID.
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
        listener.setConnectionCodeSigningRequirement(Identifiers.appCodeRequirement)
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

    func handle(_ request: Data, reply: @escaping @Sendable (Data) -> Void) {
        let response: XPCResponse
        do {
            response = try respond(to: XPCCodec.decode(XPCRequest.self, from: request))
        } catch {
            logger.error("XPC-Nachricht abgelehnt: \(String(describing: error), privacy: .public)")
            response = .failure(error)
        }
        reply((try? XPCCodec.encode(response)) ?? Data())
    }

    private func respond(to request: XPCRequest) -> XPCResponse {
        switch request {
        case .ping:
            logger.notice("XPC-Ping von Benutzer-ID \(self.peerUserID, privacy: .public)")
            return .pong(PongInfo(protocolVersion: XPCWire.protocolVersion, extensionBuild: extensionBuild, peerUserID: peerUserID))
        }
    }
}

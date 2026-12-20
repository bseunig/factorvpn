import Foundation
import os
import Synchronization

/// One OpenVPN session in the extension: runs the core on its own thread (connect() blocks, SPEC 3.7)
/// and reports to the provider. The extension process outlives sessions, so nothing here is global.
nonisolated final class TunnelSession: Sendable {
    enum Event: Sendable {
        case reconnecting
        case reconnected
        /// The session ended on its own after it had been connected.
        case ended(TunnelError?)
    }

    typealias SettingsApplier = @Sendable (TunnelNetworkPlan) async throws -> Void
    typealias PacketWriter = @Sendable (Data, NSNumber) -> Void

    let connectionID: String
    let ownerUserID: uid_t
    private let client: OVPNClient
    private let onEvent: @Sendable (Event) -> Void
    private let logger = Logger(subsystem: Identifiers.logSubsystem, category: "session")

    private struct State {
        var connected = false
        var everConnected = false
        var stopping = false
        var finished = false
        var connectedSince: Date?
        var lastError: TunnelError?
        var startContinuation: CheckedContinuation<Void, any Error>?
    }

    private let state = Mutex(State())
    private let finishedSignal = DispatchSemaphore(value: 0)

    init(handover: SessionStore.Handover,
         applySettings: @escaping SettingsApplier,
         writePacket: @escaping PacketWriter,
         onEvent: @escaping @Sendable (Event) -> Void) throws(TunnelError) {
        let request = handover.request
        connectionID = request.connectionID
        ownerUserID = handover.ownerUserID
        self.onEvent = onEvent

        let box = WeakSessionBox()
        let logger = Logger(subsystem: Identifiers.logSubsystem, category: "core")
        client = OVPNClient(
            eventHandler: { event in box.session?.handle(event) },
            logHandler: { line in logger.info("\(line, privacy: .private)") })
        let sessionLogger = Logger(subsystem: Identifiers.logSubsystem, category: "session")
        client.setSettingsHandler({ settings, completion in
            let plan = TunnelNetworkPlan(settings)
            Task {
                do {
                    try await applySettings(plan)
                    sessionLogger.notice("Netzwerkeinstellungen gesetzt")
                    completion(nil)
                } catch {
                    sessionLogger.error("Netzwerkeinstellungen abgelehnt: \(String(describing: error), privacy: .public)")
                    completion(error.localizedDescription)
                }
            }
        }, packetWriter: writePacket)

        let configuration = OVPNConfiguration()
        configuration.content = request.profile
        configuration.guiVersion = "FactorVPN \(Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "?")"
        configuration.allowNonPreferredDataCiphers = request.allowCompatibilityCiphers
        configuration.disableClientCertificate = !Self.profileHasClientCertificate(request.profile)
        configuration.connectTimeout = 30
        let info = client.apply(configuration)
        if info.isError { throw .profileRejected(info.message) }

        try Self.provideCredentials(request, to: client)
        box.session = self
    }

    /// Starts the core and returns once the tunnel is connected, or throws why it is not.
    func start() async throws {
        try await withCheckedThrowingContinuation { continuation in
            state.withLock { $0.startContinuation = continuation }
            Thread.detachNewThread { [self] in
                let status = client.connect()
                connectReturned(status)
            }
        }
    }

    func stop() {
        let alreadyFinished = state.withLock { s in
            s.stopping = true
            return s.finished
        }
        guard !alreadyFinished else { return }
        client.stop()
        if finishedSignal.wait(timeout: .now() + 10) == .timedOut {
            logger.error("Core endet nach stop() nicht innerhalb von 10 s")
        }
    }

    func receive(_ packets: [Data]) {
        client.receivePackets(packets)
    }

    var isActive: Bool {
        state.withLock { !$0.finished && !$0.stopping }
    }

    func status() -> TunnelStatus {
        let (connected, since, error) = state.withLock { ($0.connected, $0.connectedSince, $0.lastError) }
        var status = TunnelStatus(state: connected ? .connected : .connecting, ownedByCaller: true)
        status.connectionID = connectionID
        status.connectedSince = since
        status.lastError = error?.localizedDescription
        if connected, let info = client.connectionInfo() {
            status.vpnIPv4 = info.vpnIPv4.isEmpty ? nil : info.vpnIPv4
            status.vpnIPv6 = info.vpnIPv6.isEmpty ? nil : info.vpnIPv6
            status.server = info.serverHost
            status.serverProtocol = info.serverProtocol
            status.bytesIn = info.bytesIn
            status.bytesOut = info.bytesOut
        }
        return status
    }

    // MARK: - Core callbacks (core thread)

    private func handle(_ event: OVPNEvent) {
        if event.isError {
            // The name is a fixed core identifier; info may carry addresses.
            logger.error("Ereignis \(event.name, privacy: .public) (Fehler) \(event.info, privacy: .private)")
        } else {
            logger.notice("Ereignis \(event.name, privacy: .public)")
        }
        switch event.name {
        case "CONNECTED":
            let (continuation, wasConnectedBefore) = state.withLock { s in
                let c = s.startContinuation
                s.startContinuation = nil
                let before = s.everConnected
                s.connected = true
                s.everConnected = true
                if s.connectedSince == nil { s.connectedSince = .now }
                return (c, before)
            }
            continuation?.resume()
            if wasConnectedBefore { onEvent(.reconnected) }
        case "RECONNECTING":
            state.withLock { $0.connected = false }
            onEvent(.reconnecting)
        case "AUTH_FAILED":
            state.withLock { $0.lastError = .authenticationFailed }
        default:
            if event.isFatal {
                state.withLock { s in
                    if s.lastError == nil { s.lastError = .connectionFailed(event.name) }
                }
            }
        }
    }

    private func connectReturned(_ status: OVPNStatus) {
        let (continuation, everConnected, stopping, error) = state.withLock { s in
            s.finished = true
            s.connected = false
            if s.lastError == nil, status.isError {
                s.lastError = .connectionFailed(status.message.isEmpty ? status.status : status.message)
            }
            let c = s.startContinuation
            s.startContinuation = nil
            return (c, s.everConnected, s.stopping, s.lastError)
        }
        logger.notice("Core beendet (\(status.isError ? "Fehler" : "ohne Fehler", privacy: .public))")
        finishedSignal.signal()
        if let continuation {
            continuation.resume(throwing: error ?? .connectionFailed(String(localized: "Verbindung beendet")))
        } else if everConnected, !stopping {
            onEvent(.ended(error))
        }
    }

    // MARK: - Helpers

    private static func provideCredentials(_ request: SessionRequest, to client: OVPNClient) throws(TunnelError) {
        let result: OVPNStatus?
        switch request.authMode {
        case .certificateOnly:
            return
        case .passwordOnly:
            result = client.provideUsername(request.username, password: request.password)
        case .passwordCode, .codePassword:
            guard let secret = request.totpSecret, !secret.isEmpty else { throw .missingTOTPSecret }
            let totp: TOTP
            do {
                totp = try TOTP(base32Secret: secret)
            } catch {
                throw .invalidTOTPSecret
            }
            let password = request.password
            let codeFirst = request.authMode == .codePassword
            // The code is computed at the moment of each handshake (SPEC 4.1).
            result = client.provideUsername(request.username, passwordProvider: {
                let code = totp.code()
                return codeFirst ? code + password : password + code
            })
        }
        if let result { throw .credentialsRejected(result.message.isEmpty ? result.status : result.message) }
    }

    static func profileHasClientCertificate(_ profile: String) -> Bool {
        profile.split(whereSeparator: \.isNewline).contains { line in
            let trimmed = line.trimmingCharacters(in: .whitespaces).lowercased()
            return trimmed.hasPrefix("<cert>") || trimmed.hasPrefix("cert ") || trimmed.hasPrefix("<pkcs12>") || trimmed.hasPrefix("pkcs12 ")
        }
    }
}

/// Breaks the cycle client → event handler → session → client.
private nonisolated final class WeakSessionBox: Sendable {
    private let reference = Mutex<WeakReference?>(nil)

    private struct WeakReference {
        weak var session: TunnelSession?
    }

    var session: TunnelSession? {
        get { reference.withLock { $0?.session } }
        set { reference.withLock { $0 = WeakReference(session: newValue) } }
    }
}

nonisolated extension TunnelNetworkPlan {
    init(_ s: OVPNNetworkSettings) {
        func routes(_ list: [OVPNRoute]) -> [Route] { list.map { Route(address: $0.address, prefixLength: $0.prefixLength) } }
        self.init(remoteAddress: s.remoteAddress)
        ipv4Address = s.ipv4Address
        if s.ipv4PrefixLength >= 0 { ipv4PrefixLength = s.ipv4PrefixLength }
        ipv6Address = s.ipv6Address
        if s.ipv6PrefixLength >= 0 { ipv6PrefixLength = s.ipv6PrefixLength }
        redirectIPv4 = s.redirectIPv4
        redirectIPv6 = s.redirectIPv6
        includedIPv4Routes = routes(s.includedIPv4Routes)
        excludedIPv4Routes = routes(s.excludedIPv4Routes)
        includedIPv6Routes = routes(s.includedIPv6Routes)
        excludedIPv6Routes = routes(s.excludedIPv6Routes)
        dnsServers = s.dnsServers
        dnsMatchDomains = s.dnsMatchDomains
        searchDomains = s.searchDomains
        mtu = s.mtu
    }
}

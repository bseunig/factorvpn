import Foundation
import os
import Synchronization

/// One OpenVPN session in the extension. Each attempt gets its own core client, which runs on its
/// own thread because connect() blocks (SPEC 3.7). The extension process outlives sessions, so the
/// secrets are overwritten when the session ends (SPEC 5.2).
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
    let request: SessionRequest
    private let secrets: SessionSecrets
    private let totp: TOTP?
    private let applySettings: SettingsApplier
    private let writePacket: PacketWriter
    private let onEvent: @Sendable (Event) -> Void
    private let logger = Logger(subsystem: Identifiers.logSubsystem, category: "session")
    private let queue = DispatchQueue(label: "dev.seunig.FactorVPN.session")

    private struct State {
        var client: OVPNClient?
        var connected = false
        var everConnected = false
        var stopping = false
        var finished = false
        var paused = false
        var connectedSince: Date?
        var lastError: TunnelError?
        var attemptAuthFailed = false
        var authRetryUsed = false
        var failedAttempts = 0
        var tls = CoreLogParser.TLSDetails()
        var dataCipher: String?
        /// As last applied; decides which packets are dropped.
        var plan: TunnelNetworkPlan?
        var startContinuation: CheckedContinuation<Void, any Error>?
        var timers: [DispatchSourceTimer] = []
    }

    private let state = Mutex(State())
    private let finishedSignal = DispatchSemaphore(value: 0)

    init(handover: SessionStore.Handover,
         applySettings: @escaping SettingsApplier,
         writePacket: @escaping PacketWriter,
         onEvent: @escaping @Sendable (Event) -> Void) throws(TunnelError) {
        request = handover.request
        connectionID = request.connectionID
        ownerUserID = handover.ownerUserID
        secrets = handover.secrets
        self.applySettings = applySettings
        self.writePacket = writePacket
        self.onEvent = onEvent
        if request.usesTOTP {
            do {
                totp = try TOTP(base32: secrets.totpSecret, parameters: request.totp)
            } catch {
                secrets.wipe()
                throw .invalidTOTPSecret
            }
        } else {
            totp = nil
        }
    }

    /// Starts the first attempt and returns once the tunnel is connected, or throws why it is not.
    func start() async throws {
        record(String(localized: "Verbindung wird aufgebaut"))
        try await withCheckedThrowingContinuation { continuation in
            state.withLock { $0.startContinuation = continuation }
            startAttempt()
        }
    }

    func stop() {
        let (client, alreadyFinished) = state.withLock { s -> (OVPNClient?, Bool) in
            s.stopping = true
            cancelTimers(&s)
            return (s.client, s.finished)
        }
        guard !alreadyFinished else { return }
        if let client {
            client.stop()
            if finishedSignal.wait(timeout: .now() + 10) == .timedOut {
                logger.error("Core endet nach stop() nicht innerhalb von 10 s")
            }
        } else {
            // Between attempts (waiting for the next code window): nothing runs.
            finish(nil)
        }
    }

    func receive(_ packets: [Data]) {
        let (client, plan) = state.withLock { ($0.client, $0.plan) }
        guard let client else { return }
        guard let plan, plan.blockIPv4 || plan.blockIPv6 else {
            client.receivePackets(packets)
            return
        }
        client.receivePackets(packets.filter { !plan.dropsPacket($0) })
    }

    /// Wake or a changed network: build the connection anew (SPEC 9).
    func networkChanged(reason: String) {
        let (client, wasConnected, everConnected) = state.withLock { ($0.client, $0.connected, $0.everConnected) }
        guard everConnected, let client else { return }
        record(String(localized: "Neuer Aufbau nach \(reason)"))
        if !request.reconnectAutomatically {
            endWithoutReconnect()
            return
        }
        if request.policy.requiresAuthenticationToReconnect {
            logger.notice("Neuverbinden nach \(reason, privacy: .public) verlangt eine neue Anmeldung (Stufe Immer)")
            endForReauthentication()
            return
        }
        logger.notice("Neuverbinden nach \(reason, privacy: .public)")
        let wasPaused = state.withLock { s -> Bool in
            s.connected = false
            s.failedAttempts = 0
            defer { s.paused = false }
            return s.paused
        }
        if wasConnected { onEvent(.reconnecting) }
        if wasPaused { client.resume() } else { client.reconnect(after: 0) }
    }

    var isActive: Bool {
        state.withLock { !$0.finished && !$0.stopping }
    }

    var holdsSecrets: Bool { !secrets.isWiped }

    func status() -> TunnelStatus {
        let (connected, since, error, client) = state.withLock { ($0.connected, $0.connectedSince, $0.lastError, $0.client) }
        var status = TunnelStatus(state: connected ? .connected : .connecting, ownedByCaller: true)
        status.connectionID = connectionID
        status.connectedSince = since
        status.lastError = error?.localizedDescription
        let (tls, dataCipher) = state.withLock { ($0.tls, $0.dataCipher) }
        status.tlsVersion = tls.version
        status.tlsCipher = tls.cipher
        status.dataCipher = dataCipher
        if connected, let info = client?.connectionInfo() {
            status.vpnIPv4 = info.vpnIPv4.isEmpty ? nil : info.vpnIPv4
            status.vpnIPv6 = info.vpnIPv6.isEmpty ? nil : info.vpnIPv6
            status.server = info.serverHost
            status.serverProtocol = info.serverProtocol
            status.bytesIn = info.bytesIn
            status.bytesOut = info.bytesOut
        }
        return status
    }

    // MARK: - Attempts

    private func startAttempt() {
        let client: OVPNClient
        do {
            client = try makeClient()
        } catch {
            state.withLock { $0.lastError = error }
            finish(error)
            return
        }
        let proceed = state.withLock { s -> Bool in
            guard !s.stopping else { return false }
            s.client = client
            s.attemptAuthFailed = false
            s.paused = false
            if !s.everConnected { armInitialTimeout(&s) }
            s.tls = CoreLogParser.TLSDetails()
            s.dataCipher = nil
            return true
        }
        guard proceed else {
            finish(nil)
            return
        }
        Thread.detachNewThread { [self] in
            let status = client.connect()
            attemptEnded(status)
        }
    }

    private func makeClient() throws(TunnelError) -> OVPNClient {
        let coreLogger = Logger(subsystem: Identifiers.logSubsystem, category: "core")
        let box = WeakSessionBox()
        let client = OVPNClient(
            eventHandler: { event in box.session?.handle(event) },
            logHandler: { line in
                coreLogger.info("\(line, privacy: .private)")
                box.session?.coreLogged(line)
            })
        box.session = self
        let sessionLogger = logger
        let applySettings = self.applySettings
        let routing = request.routing
        client.setSettingsHandler({ settings, completion in
            let plan = TunnelNetworkPlan(settings).applying(routing)
            box.session?.willApply(plan)
            Task {
                do {
                    try await applySettings(plan)
                    sessionLogger.notice("Netzwerkeinstellungen gesetzt")
                    completion(nil)
                } catch {
                    sessionLogger.error("Netzwerkeinstellungen abgelehnt: \((error as NSError).code, privacy: .public) \(String(describing: error), privacy: .private)")
                    completion(error.localizedDescription)
                }
            }
        }, packetWriter: writePacket)

        let configuration = OVPNConfiguration()
        configuration.guiVersion = "FactorVPN \(Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "?")"
        configuration.allowNonPreferredDataCiphers = request.allowCompatibilityCiphers
        if let remote = request.remote {
            configuration.serverOverride = remote.host
            configuration.portOverride = remote.port
            configuration.protocolOverride = remote.proto
        }
        if let forced = request.forcedProtocol { configuration.protocolOverride = forced }
        configuration.disableClientCertificate = !secrets.profile.withUnsafeBytes(ProfileScan.hasClientCertificate)
        // Retries are ours: a fixed limit for the first connection, backoff afterwards.
        configuration.connectTimeout = 0
        let secrets = self.secrets
        let info = secrets.profile.withNoCopyData { profile in
            secrets.keyPassphrase.withNoCopyData { passphrase in
                configuration.profileData = profile as Data
                configuration.privateKeyPassword = passphrase.length > 0 ? passphrase as Data : nil
                defer {
                    configuration.profileData = nil
                    configuration.privateKeyPassword = nil
                }
                return client.apply(configuration)
            }
        }
        if info.isError { throw .profileRejected(info.message) }
        try provideCredentials(to: client)
        return client
    }

    private func provideCredentials(to client: OVPNClient) throws(TunnelError) {
        let result: OVPNStatus?
        switch request.authMode {
        case .certificateOnly:
            return
        case .passwordOnly:
            // Asked for at each handshake: as a plain string the core would keep its own copy.
            let password = secrets.password
            result = client.provideUsername(request.username, passwordDataProvider: {
                CredentialJoin.combine(password: password, code: "", codeFirst: false)
            })
        case .passwordCode, .codePassword:
            guard let totp else { throw .missingTOTPSecret }
            let password = secrets.password
            let codeFirst = request.authMode == .codePassword
            // The code is computed at the moment of each handshake (SPEC 4.1). The bridge copies the
            // returned buffer and overwrites it.
            result = client.provideUsername(request.username, passwordDataProvider: {
                CredentialJoin.combine(password: password, code: totp.code(), codeFirst: codeFirst)
            })
        case .staticChallenge:
            guard let totp else { throw .missingTOTPSecret }
            // The answer is computed at each handshake, like the code above.
            let password = secrets.password
            result = client.provideUsername(request.username, passwordDataProvider: {
                CredentialJoin.combine(password: password, code: "", codeFirst: false)
            }, responseDataProvider: {
                NSMutableData(data: Data(totp.code().utf8))
            })
        }
        if let result { throw .credentialsRejected(result.message.isEmpty ? result.status : result.message) }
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
                s.failedAttempts = 0
                s.authRetryUsed = false
                s.lastError = nil
                if s.connectedSince == nil { s.connectedSince = .now }
                cancelTimers(&s)
                return (c, before)
            }
            continuation?.resume()
            record(String(localized: "Verbunden"))
            if wasConnectedBefore { onEvent(.reconnected) }
        case "RECONNECTING":
            let (everConnected, wasConnected, failed) = state.withLock { s in
                let was = s.connected
                s.connected = false
                if !was { s.failedAttempts += 1 }
                return (s.everConnected, was, s.failedAttempts)
            }
            if wasConnected { record(String(localized: "Verbindung unterbrochen")) }
            if everConnected, !request.reconnectAutomatically {
                endWithoutReconnect()
                return
            }
            if everConnected, request.policy.requiresAuthenticationToReconnect {
                logger.notice("Verbindung verloren; die Stufe Immer verlangt eine neue Anmeldung")
                endForReauthentication()
                return
            }
            if wasConnected { onEvent(.reconnecting) }
            let delay = RetryPolicy.backoffDelay(failedAttempts: failed)
            if delay > 0 { pause(for: delay) }
        case "AUTH_FAILED":
            record(String(localized: "Anmeldung vom Server abgelehnt"), isError: true)
            state.withLock { s in
                s.attemptAuthFailed = true
                s.lastError = .authenticationFailed(retried: s.authRetryUsed)
            }
        default:
            if event.isFatal {
                state.withLock { s in
                    if s.lastError == nil { s.lastError = .connectionFailed(event.name) }
                }
            }
        }
    }

    private func attemptEnded(_ status: OVPNStatus) {
        enum Next { case finish(TunnelError?), retryAuth(TimeInterval) }
        let next = state.withLock { s -> Next in
            s.connected = false
            s.client = nil
            // Each attempt gets its own limit; the old timer must not stop the retry.
            cancelTimers(&s)
            if s.stopping { return .finish(nil) }
            if s.attemptAuthFailed, s.lastError != .reauthenticationRequired {
                switch RejectedLogin.next(afterConnection: s.everConnected, usesTOTP: totp != nil, alreadyRetried: s.authRetryUsed,
                                          policy: request.policy, reconnectAutomatically: request.reconnectAutomatically) {
                case .retry:
                    s.authRetryUsed = true
                    // Some servers reject a code that was already used; wait for the next window (SPEC 4.4).
                    return .retryAuth(Double(totp?.remainingSeconds() ?? 0) + 1)
                case .reauthenticate:
                    s.lastError = .reauthenticationRequired
                case .endSession:
                    break
                }
            }
            if s.lastError == nil, status.isError {
                s.lastError = .connectionFailed(status.message.isEmpty ? status.status : status.message)
            }
            return .finish(s.lastError ?? .connectionFailed(String(localized: "Verbindung beendet")))
        }
        switch next {
        case .finish(let error):
            finish(error)
        case .retryAuth(let wait):
            logger.notice("Code abgelehnt; ein weiterer Versuch in \(Int(wait), privacy: .public) s im nächsten Zeitfenster")
            record(String(localized: "Neuer Versuch in \(Int(wait)) s im nächsten Zeitfenster des Codes"))
            if !schedule(after: wait, { [self] in startAttempt() }) { finish(nil) }
        }
    }

    // MARK: - Helpers

    private func pause(for delay: TimeInterval) {
        guard let client = state.withLock({ s -> OVPNClient? in
            guard !s.stopping, !s.paused else { return nil }
            s.paused = true
            return s.client
        }) else { return }
        logger.notice("Nächster Versuch in \(Int(delay), privacy: .public) s")
        client.pause(withReason: "backoff")
        _ = schedule(after: delay) { [self] in
            let client = state.withLock { s -> OVPNClient? in
                guard s.paused, !s.stopping else { return nil }
                s.paused = false
                return s.client
            }
            client?.resume()
        }
    }

    private func armInitialTimeout(_ s: inout State) {
        let limit = TimeInterval(max(5, request.connectTimeout))
        let timer = makeTimer(after: limit) { [self] in
            let client = state.withLock { s -> OVPNClient? in
                guard !s.everConnected, !s.stopping else { return nil }
                if s.lastError == nil { s.lastError = .connectionTimeout }
                return s.client
            }
            guard let client else { return }
            logger.error("Keine Verbindung innerhalb von \(Int(limit), privacy: .public) s")
            client.stop()
        }
        s.timers.append(timer)
    }

    /// False if the session is already stopping.
    private func schedule(after delay: TimeInterval, _ work: @escaping @Sendable () -> Void) -> Bool {
        let timer = makeTimer(after: delay, work)
        let accepted = state.withLock { s -> Bool in
            guard !s.stopping else { return false }
            s.timers.append(timer)
            return true
        }
        if !accepted { timer.cancel() }
        return accepted
    }

    /// Explicit small leeway: plain asyncAfter stretched long delays by several seconds.
    private func makeTimer(after delay: TimeInterval, _ work: @escaping @Sendable () -> Void) -> DispatchSourceTimer {
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + delay, leeway: .milliseconds(200))
        timer.setEventHandler(handler: work)
        timer.resume()
        return timer
    }

    private func cancelTimers(_ s: inout State) {
        for timer in s.timers { timer.cancel() }
        s.timers.removeAll()
    }

    /// "Automatisch neu verbinden" is off: a lost connection ends the session.
    private func endWithoutReconnect() {
        logger.notice("Automatisches Neuverbinden ist aus; Sitzung endet")
        let client = state.withLock { s -> OVPNClient? in
            s.lastError = .connectionLost
            cancelTimers(&s)
            return s.client
        }
        client?.stop()
    }

    /// Set before the routes exist, so no packet of a blocked family reaches the server. What still
    /// goes past the VPN is said once per change.
    fileprivate func willApply(_ plan: TunnelNetworkPlan) {
        let previous = state.withLock { s in
            defer { s.plan = plan }
            return s.plan
        }
        if plan.leavesIPv6Outside, previous?.leavesIPv6Outside != true {
            record(String(localized: "Der Server leitet nur IPv4 durch das VPN; IPv6 läuft daran vorbei. „Gesamter Verkehr durch das VPN“ im Editor verhindert das."))
        }
        if plan.leavesDNSOutside, previous?.leavesDNSOutside != true {
            record(String(localized: "Der Server nennt keinen DNS-Server; Namen löst weiter das lokale Netz auf."))
        }
    }

    private func record(_ message: String, isError: Bool = false) {
        TunnelRegistry.shared.log(message, owner: ownerUserID, isError: isError)
    }

    /// Core thread. Picks up what the core only logs (SPEC 6).
    fileprivate func coreLogged(_ line: String) {
        if let tls = CoreLogParser.tlsDetails(in: line) {
            state.withLock { $0.tls = tls }
        }
        if let cipher = CoreLogParser.dataCipher(in: line) {
            state.withLock { $0.dataCipher = cipher }
        }
        if request.verboseLog { record(line) }
    }

    private func endForReauthentication() {
        let client = state.withLock { s -> OVPNClient? in
            s.lastError = .reauthenticationRequired
            cancelTimers(&s)
            return s.client
        }
        secrets.wipe()
        client?.stop()
    }

    private func finish(_ error: TunnelError?) {
        let (continuation, everConnected, stopping, alreadyFinished) = state.withLock { s in
            let already = s.finished
            s.finished = true
            s.client = nil
            cancelTimers(&s)
            let c = s.startContinuation
            s.startContinuation = nil
            return (c, s.everConnected, s.stopping, already)
        }
        guard !alreadyFinished else { return }
        secrets.wipe()
        if let error { record(error.localizedDescription, isError: true) }
        record(String(localized: "Sitzung beendet"))
        logger.notice("Sitzung beendet, Zugangsdaten überschrieben")
        finishedSignal.signal()
        if let continuation {
            continuation.resume(throwing: error ?? .connectionFailed(String(localized: "Verbindung beendet")))
        } else if everConnected, !stopping {
            onEvent(.ended(error))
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
        blockIPv6 = s.blockIPv6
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

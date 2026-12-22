import Foundation
import LocalAuthentication
import NetworkExtension
import Testing
@testable import FactorVPN

struct SecretPayloadTests {
    @Test func roundTrip() throws {
        let profile = Data("client\nremote vpn.example 1194\n".utf8)
        let blob = SecretPayload.encode([.profile: profile, .password: Data("pässwort".utf8), .totpSecret: Data()])
        let fields = try SecretPayload.decode(blob)
        #expect(fields[.profile]?.withUnsafeBytes { Data($0) } == profile)
        #expect(fields[.password]?.withUnsafeBytes { Data($0) } == Data("pässwort".utf8))
        #expect(fields[.totpSecret]?.isEmpty == true)
        #expect(fields[.keyPassphrase] == nil)
    }

    @Test(arguments: [
        Data(),
        Data("FVS2".utf8),
        Data("FVS1".utf8) + Data([9, 0, 0, 0, 0]),          // unknown field
        Data("FVS1".utf8) + Data([2, 0, 0, 0, 5, 1, 2]),    // length beyond end
        Data("FVS1".utf8) + Data([2, 0, 0, 0, 0, 2, 0, 0, 0, 0]), // duplicate field
    ])
    func rejectsMalformed(_ blob: Data) {
        #expect(throws: SecretPayload.DecodeError.self) { try SecretPayload.decode(blob) }
    }

    @Test func rejectsOversized() {
        let blob = Data(count: SecretPayload.maxSize + 1)
        #expect(throws: SecretPayload.DecodeError.tooLarge) { try SecretPayload.decode(blob) }
    }

    @Test func wipeZeroesAndEmptiesBuffers() {
        let bytes = SecretBytes("geheim")
        let secrets = SessionSecrets([.password: bytes])
        #expect(!secrets.isWiped)
        secrets.wipe()
        #expect(secrets.isWiped && bytes.isWiped)
        #expect(bytes.withUnsafeBytes { $0.allSatisfy { $0 == 0 } })
        #expect(bytes.withNoCopyData { $0.length } == 0)
    }
}

struct TOTPSecretTests {
    @Test func base32FromSecretBytes() throws {
        let fromBytes = try TOTP(base32: SecretBytes("jbsw y3dp-ehpk 3pxp"), parameters: TOTPParameters())
        let fromText = try TOTP(base32Secret: "JBSWY3DPEHPK3PXP")
        let date = Date(timeIntervalSince1970: 1_234_567_890)
        #expect(fromBytes.code(at: date) == fromText.code(at: date))
        #expect(throws: TOTPError.invalidBase32) { try TOTP(base32: SecretBytes("JBSW1"), parameters: TOTPParameters()) }
    }

    @Test func parsesOTPAuthURI() throws {
        let uri = try TOTPURI.parse("otpauth://totp/Firma:benutzer?secret=JBSWY3DPEHPK3PXP&issuer=Firma&algorithm=SHA256&digits=8&period=60")
        #expect(uri.secret == "JBSWY3DPEHPK3PXP")
        #expect(uri.parameters == TOTPParameters(algorithm: .sha256, digits: 8, period: 60))
        #expect(uri.label == "Firma:benutzer")
        #expect(try TOTPURI.parse("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP").parameters == TOTPParameters())
    }

    @Test func rejectsBadOTPAuthURI() {
        #expect(throws: TOTPURI.ParseError.notOTPAuth) { try TOTPURI.parse("https://totp/x?secret=JBSWY3DP") }
        #expect(throws: TOTPURI.ParseError.notTOTP) { try TOTPURI.parse("otpauth://hotp/x?secret=JBSWY3DP&counter=1") }
        #expect(throws: TOTPURI.ParseError.missingSecret) { try TOTPURI.parse("otpauth://totp/x") }
        #expect(throws: TOTPURI.ParseError.unsupportedAlgorithm("MD5")) { try TOTPURI.parse("otpauth://totp/x?secret=JBSWY3DP&algorithm=MD5") }
        #expect(throws: TOTPURI.ParseError.invalid(.unsupportedDigits(7))) { try TOTPURI.parse("otpauth://totp/x?secret=JBSWY3DP&digits=7") }
    }

    @Test func joinsPasswordAndCodeInBothOrders() {
        let password = SecretBytes("pw")
        #expect(CredentialJoin.combine(password: password, code: "123456", codeFirst: false) as Data == Data("pw123456".utf8))
        #expect(CredentialJoin.combine(password: password, code: "123456", codeFirst: true) as Data == Data("123456pw".utf8))
        password.wipe()
        #expect(CredentialJoin.combine(password: password, code: "123456", codeFirst: false).length == 0)
    }
}

struct RetryPolicyTests {
    @Test func backoffGrowsToSixtySeconds() {
        let delays = (1...10).map { RetryPolicy.backoffDelay(failedAttempts: $0) }
        #expect(delays == [0, 0, 4, 8, 16, 32, 60, 60, 60, 60])
        #expect(RetryPolicy.onDemandDelay(previousFailures: 0) == 0)
        #expect(RetryPolicy.onDemandDelay(previousFailures: 1) == 4)
        #expect(RetryPolicy.onDemandDelay(previousFailures: 20) == 60)
    }

    /// A rejected renegotiation is a lost connection: stage "Immer" must not log in again by itself.
    @Test func rejectedLoginAfterConnectionFollowsTheStage() {
        func next(_ connected: Bool, _ policy: CredentialPolicy, retried: Bool = false, reconnect: Bool = true) -> RejectedLogin {
            RejectedLogin.next(afterConnection: connected, usesTOTP: true, alreadyRetried: retried, policy: policy, reconnectAutomatically: reconnect)
        }
        #expect(next(false, .always) == .retry && next(false, .always, retried: true) == .endSession)
        #expect(next(true, .always) == .reauthenticate && next(true, .always, retried: true) == .reauthenticate)
        #expect(next(true, .onConnect) == .retry && next(true, .never, retried: true) == .endSession)
        #expect(next(true, .never, reconnect: false) == .endSession && next(true, .always, reconnect: false) == .endSession)
        #expect(RejectedLogin.next(afterConnection: false, usesTOTP: false, alreadyRetried: false, policy: .never, reconnectAutomatically: true) == .endSession)
    }

    @Test func onlyStageAlwaysAsksOnReconnect() {
        #expect(CredentialPolicy.always.requiresAuthenticationToReconnect)
        #expect(!CredentialPolicy.onConnect.requiresAuthenticationToReconnect)
        #expect(!CredentialPolicy.never.requiresAuthenticationToReconnect)
    }

    @Test(arguments: [
        ("client\nremote a 1194\n<ca>\nx\n</ca>\n", false),
        ("client\n<cert>\nx\n</cert>\n", true),
        ("client\n  CERT client.crt\n", true),
        ("client\npkcs12 id.p12\n", true),
        ("client\n# <cert> nur ein Kommentar? Nein: Zeilenanfang ist #\n", false),
        ("client\nca ca.crt\nverify-x509-name cert-server name\n", false),
    ])
    func detectsClientCertificate(_ profile: String, _ expected: Bool) {
        let bytes = Array(profile.utf8)
        #expect(bytes.withUnsafeBytes(ProfileScan.hasClientCertificate) == expected)
    }
}

@MainActor
struct SettingsGuardTests {
    final class Clock: @unchecked Sendable {
        var now = Date(timeIntervalSince1970: 1_000_000)
    }

    struct FakeAuthenticator: OwnerAuthenticator {
        let succeeds: Bool
        let calls: Calls
        final class Calls: @unchecked Sendable { var count = 0 }
        func authenticate(reason: String) async throws -> LAContext {
            calls.count += 1
            guard succeeds else { throw LAError(.userCancel) }
            return LAContext()
        }
    }

    private func makeGuard(succeeds: Bool = true) -> (SettingsGuard, Clock, FakeAuthenticator.Calls) {
        UserDefaults.removeStaleSuites(prefix: "SettingsGuardTests-")
        let defaults = UserDefaults(suiteName: "SettingsGuardTests-\(UUID().uuidString)")!
        let clock = Clock()
        let calls = FakeAuthenticator.Calls()
        let guardian = SettingsGuard(defaults: defaults, authenticator: FakeAuthenticator(succeeds: succeeds, calls: calls),
                                     now: { clock.now }, observeSystem: false)
        return (guardian, clock, calls)
    }

    @Test func protectedByDefaultForFiveMinutes() async {
        let (guardian, clock, calls) = makeGuard()
        #expect(guardian.isProtected && !guardian.isUnlocked && guardian.unlockDuration == .fiveMinutes)
        #expect(await guardian.authorize(reason: "x"))
        #expect(guardian.isUnlocked)
        clock.now += 299
        #expect(await guardian.authorize(reason: "x") && calls.count == 1)
        clock.now += 2
        #expect(!guardian.isUnlocked)
        #expect(await guardian.authorize(reason: "x") && calls.count == 2)
    }

    @Test func locksOnEventAndWithImmediately() async {
        let (guardian, clock, calls) = makeGuard()
        _ = await guardian.authorize(reason: "x")
        guardian.lock(reason: "Bildschirmsperre")
        #expect(!guardian.isUnlocked)
        await guardian.setUnlockDuration(.immediately)
        #expect(guardian.unlockDuration == .immediately && !guardian.isUnlocked)
        _ = await guardian.authorize(reason: "x")
        clock.now += 0.1
        #expect(!guardian.isUnlocked && calls.count == 3)
    }

    /// "Sofort wieder sperren": the settings must still be changeable, one at a time, and nothing else opens.
    @Test func immediatelyAllowsOneSettingsChange() async {
        let (guardian, _, calls) = makeGuard()
        await guardian.setUnlockDuration(.immediately)
        #expect(!guardian.allowsSettingsChange)
        await guardian.unlockSettings(reason: "x")
        #expect(guardian.allowsSettingsChange && !guardian.isUnlocked && calls.count == 2)
        #expect(await guardian.authorize(reason: "Verbindung löschen") && calls.count == 3)
        #expect(guardian.allowsSettingsChange)
        guardian.endOneChange()
        #expect(!guardian.allowsSettingsChange)
        await guardian.unlockSettings(reason: "x")
        guardian.lock(reason: "Bildschirmsperre")
        #expect(!guardian.allowsSettingsChange)
    }

    @Test func oneChangeExpiresAndNeedsAuthentication() async throws {
        let defaults = UserDefaults(suiteName: "SettingsGuardTests-\(UUID().uuidString)")!
        defaults.set(0, forKey: "protectChangesDuration")
        let guardian = SettingsGuard(defaults: defaults, authenticator: FakeAuthenticator(succeeds: true, calls: .init()),
                                     observeSystem: false, expirySleep: { _ in try? await Task.sleep(for: .milliseconds(50)) })
        await guardian.unlockSettings(reason: "x")
        #expect(guardian.allowsOneChange)
        for _ in 0..<100 where guardian.allowsOneChange { try await Task.sleep(for: .milliseconds(20)) }
        #expect(!guardian.allowsOneChange)
        let refused = SettingsGuard(defaults: defaults, authenticator: FakeAuthenticator(succeeds: false, calls: .init()), observeSystem: false)
        await refused.unlockSettings(reason: "x")
        #expect(!refused.allowsSettingsChange)
    }

    /// An open settings window redraws only when a property changes.
    @Test func expiryLocksByItself() async throws {
        let defaults = UserDefaults(suiteName: "SettingsGuardTests-\(UUID().uuidString)")!
        let guardian = SettingsGuard(defaults: defaults, authenticator: FakeAuthenticator(succeeds: true, calls: .init()),
                                     observeSystem: false, expirySleep: { _ in try? await Task.sleep(for: .milliseconds(50)) })
        #expect(await guardian.authorize(reason: "x"))
        let locks = guardian.lockCount
        #expect(guardian.unlockedUntil != nil)
        for _ in 0..<100 where guardian.unlockedUntil != nil { try await Task.sleep(for: .milliseconds(20)) }
        #expect(guardian.unlockedUntil == nil && guardian.lockCount == locks + 1)
    }

    @Test func failedAuthenticationKeepsLock() async {
        let (guardian, _, _) = makeGuard(succeeds: false)
        #expect(!(await guardian.authorize(reason: "x")))
        await guardian.setProtected(false)
        #expect(guardian.isProtected)
    }

    @Test func switchingOffNeedsAuthenticationEvenWhenUnlocked() async {
        let (guardian, _, calls) = makeGuard()
        _ = await guardian.authorize(reason: "x")
        await guardian.setProtected(false)
        #expect(!guardian.isProtected && guardian.isUnlocked && calls.count == 2)
        await guardian.setProtected(true)
        #expect(guardian.isProtected && !guardian.isUnlocked)
    }
}

/// SPEC 5.5 with the one system-wide VPN configuration: another user's tunnel is only shown as active.
@MainActor
struct OtherUserSessionTests {
    @Test func otherUsersTunnelShowsNoConnectionOfThisUser() async {
        let model = AppModel.simulation(connections: 3)
        model.vpn.simulateOtherUserTunnel()
        #expect(model.otherUserSession && model.configurationUsedByOtherUser)
        #expect(model.activeConnectionID == nil)
        for connection in model.library.connections {
            #expect(model.state(of: connection.id) == .disconnected)
        }
        #expect(model.overallState == .connected)
    }

    @Test func connectingDoesNotEndOtherUsersTunnel() async throws {
        let model = AppModel.simulation(connections: 3)
        model.vpn.simulateOtherUserTunnel()
        let id = try #require(model.library.connections.first?.id)
        await model.connect(id)
        #expect(model.message?.title == "Ein anderer Benutzer ist verbunden")
        #expect(model.vpn.simulatedTunnel?.ownedByCaller == false && model.vpn.status == .connected)
    }

    @Test func testingDoesNotEndOtherUsersTunnel() async {
        let model = AppModel.simulation(connections: 3)
        model.vpn.simulateOtherUserTunnel()
        let request = SessionRequest(connectionID: "import-test", username: "u", authMode: .passwordOnly)
        #expect(await model.testConnection(request: request, secrets: Data()) == AppModel.otherUserText)
        #expect(model.vpn.simulatedTunnel?.ownedByCaller == false && model.vpn.status == .connected)
    }

    @Test func protectionOptionsComeFromThisUsersSettings() async {
        let model = AppModel.simulation(connections: 1)
        #expect(model.vpn.protocolOptions == model.protocolOptions)
        model.appSettings.blockOutsideTunnel = true
        await model.settingsChanged()
        #expect(model.vpn.protocolOptions.includeAllNetworks)
    }

    @Test func onDemandOfOtherUserIsLeftAlone() async throws {
        let model = AppModel.simulation(connections: 3)
        model.vpn.simulateOtherUserTunnel()
        let connection = try #require(model.library.connections.first { $0.settings.policy == .never })
        #expect(await model.setOnDemand(true, for: connection.id, consentGiven: true, authenticate: false) == false)
        #expect(!model.vpn.onDemandEnabled)
    }

    @Test func ownTunnelIsNotOtherUsers() async throws {
        let model = AppModel.simulation(connections: 3)
        let id = try #require(model.library.connections.first?.id)
        model.vpn.simulateConnected(id: id)
        #expect(!model.otherUserSession && !model.configurationUsedByOtherUser)
        #expect(model.state(of: id) == .connected)
    }
}

/// SPEC 5.4: no higher stage and no deletion while a copy could still start the tunnel without asking.
@MainActor
struct OnDemandCopyTests {
    private func modelWithOnDemand() async throws -> (AppModel, SavedConnection) {
        let model = AppModel.simulation(connections: 3)
        let connection = try #require(model.library.connections.first { $0.settings.policy == .never })
        #expect(await model.setOnDemand(true, for: connection.id, consentGiven: true, authenticate: false))
        return (model, connection)
    }

    @Test func raisingTheStageRemovesTheCopyFirst() async throws {
        let (model, connection) = try await modelWithOnDemand()
        var form = ConnectionForm(settings: connection.settings)
        form.policy = .always
        #expect(await model.saveEdits(connection.id, form: form, connectionSettings: connection.settings))
        #expect(!model.vpn.onDemandEnabled)
        #expect(model.library.connection(connection.id)?.settings.policy == .always)
    }

    @Test func stageAndConnectionStayWhileTheCopyCannotBeDeleted() async throws {
        let (model, connection) = try await modelWithOnDemand()
        model.vpn.simulatesUnreachableExtension = true
        var form = ConnectionForm(settings: connection.settings)
        form.policy = .always
        #expect(await model.saveEdits(connection.id, form: form, connectionSettings: connection.settings) == false)
        #expect(model.library.connection(connection.id)?.settings.policy == .never)
        #expect(model.message?.title == "Änderung nicht möglich")
        #expect(model.vpn.onDemandEnabled)
        await model.delete(connection.id)
        #expect(model.library.connection(connection.id) != nil)
        // Switching On-Demand off is always possible.
        #expect(await model.setOnDemand(false, for: connection.id, consentGiven: false, authenticate: false))
        #expect(!model.vpn.onDemandEnabled)
    }

    /// A paused On-Demand must not come back after the stage was raised.
    @Test func raisingTheStageEndsThePauseForAnUpdate() async throws {
        let (model, connection) = try await modelWithOnDemand()
        model.appSettings.onDemandPausedForUpdate = true
        var form = ConnectionForm(settings: connection.settings)
        form.policy = .onConnect
        #expect(await model.saveEdits(connection.id, form: form, connectionSettings: connection.settings))
        #expect(!model.appSettings.onDemandPausedForUpdate)
    }
}

struct StaleSuiteTests {
    @Test func oldSuitesAreRemovedRecentOnesKept() throws {
        let folder = URL.libraryDirectory.appending(path: "Preferences")
        let old = "StaleSuiteTests-\(UUID().uuidString)", recent = "StaleSuiteTests-\(UUID().uuidString)"
        for name in [old, recent] {
            let suite = try #require(UserDefaults(suiteName: name))
            suite.set(true, forKey: "x")
            suite.synchronize()
        }
        let oldFile = folder.appending(path: "\(old).plist"), recentFile = folder.appending(path: "\(recent).plist")
        for _ in 0..<50 where !FileManager.default.fileExists(atPath: recentFile.path) { usleep(100_000) }
        try FileManager.default.setAttributes([.modificationDate: Date.now.addingTimeInterval(-7200)], ofItemAtPath: oldFile.path)
        UserDefaults.removeStaleSuites(prefix: "StaleSuiteTests-")
        #expect(!FileManager.default.fileExists(atPath: oldFile.path))
        #expect(FileManager.default.fileExists(atPath: recentFile.path))
        UserDefaults.standard.removePersistentDomain(forName: recent)
        try? FileManager.default.removeItem(at: recentFile)
    }
}

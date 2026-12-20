// Command-line check of OpenVPN 3 Core through OpenVPNBridge, built with OPENVPN_FORCE_TUN_NULL:
// connects without a tunnel and reports events and password-provider calls as JSON on stdout.

import Foundation
import Synchronization

struct Options {
    enum Mode: String { case fixed, provider }
    enum Order: String { case passwordCode = "password-code", codePassword = "code-password" }

    var profile = ""
    var username = ""
    var password = ""
    var totpSecret = ""
    var mode = Mode.provider
    var order = Order.passwordCode
    var duration: TimeInterval = 60
    var reconnectAt: TimeInterval?
    var verbose = false
    var compat = false

    static func parse(_ args: [String]) -> Options {
        var o = Options()
        var it = args.dropFirst().makeIterator()
        func value(_ name: String) -> String {
            guard let v = it.next() else { fail("Wert fehlt für \(name)") }
            return v
        }
        while let arg = it.next() {
            switch arg {
            case "--profile": o.profile = value(arg)
            case "--username": o.username = value(arg)
            case "--password-env": o.password = ProcessInfo.processInfo.environment[value(arg)] ?? ""
            case "--totp-secret-env": o.totpSecret = ProcessInfo.processInfo.environment[value(arg)] ?? ""
            case "--mode": o.mode = Mode(rawValue: value(arg)) ?? { fail("--mode fixed|provider") }()
            case "--order": o.order = Order(rawValue: value(arg)) ?? { fail("--order password-code|code-password") }()
            case "--duration": o.duration = TimeInterval(value(arg)) ?? 60
            case "--reconnect-at": o.reconnectAt = TimeInterval(value(arg))
            case "--verbose": o.verbose = true
            case "--compat": o.compat = true
            case "--version":
                print(OVPNClient.coreVersion())
                exit(0)
            default: fail("Unbekannte Option \(arg)")
            }
        }
        if o.profile.isEmpty || o.username.isEmpty { fail("--profile und --username sind nötig") }
        return o
    }
}

func fail(_ message: String) -> Never {
    FileHandle.standardError.write(Data("CoreCheck: \(message)\n".utf8))
    exit(2)
}

final class Recorder: Sendable {
    struct Entry: Codable {
        let t: Double
        let name: String
        let info: String
        let error: Bool
        let fatal: Bool
    }

    struct Summary: Codable {
        var core = ""
        var mode = ""
        var events: [Entry] = []
        var providerCalls: [Double] = []
        var connectStatus = ""
        var connectMessage = ""
        var connectError = false
        var sessionTokenAtEnd = false
        var reconnectRequested = false
        var stoppedByTimeout = false
    }

    private let start = Date()
    private let state = Mutex(Summary())
    private let verbose: Bool

    init(verbose: Bool) { self.verbose = verbose }

    var elapsed: Double { (Date().timeIntervalSince(start) * 10).rounded() / 10 }

    func event(_ e: OVPNEvent) {
        let entry = Entry(t: elapsed, name: e.name, info: e.info, error: e.isError, fatal: e.isFatal)
        state.withLock { $0.events.append(entry) }
        log("EVENT \(e.name) \(e.info)")
    }

    func providerCalled() {
        let t = elapsed
        state.withLock { $0.providerCalls.append(t) }
        log("Passwort-Provider aufgerufen")
    }

    func log(_ line: String) {
        guard verbose else { return }
        FileHandle.standardError.write(Data(String(format: "[%7.1f] %@\n", elapsed, line).utf8))
    }

    func update(_ body: (inout Summary) -> Void) { state.withLock { body(&$0) } }

    func json() -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data = state.withLock { (try? encoder.encode($0)) ?? Data() }
        return String(decoding: data, as: UTF8.self)
    }
}

let options = Options.parse(CommandLine.arguments)
let recorder = Recorder(verbose: options.verbose)
recorder.update { $0.core = OVPNClient.coreVersion(); $0.mode = options.mode.rawValue }

guard let profileText = try? String(contentsOfFile: options.profile, encoding: .utf8) else {
    fail("Profil nicht lesbar: \(options.profile)")
}
let totp: TOTP
do {
    totp = try TOTP(base32Secret: options.totpSecret)
} catch {
    fail("TOTP-Secret ungültig (\(error))")
}

let client = OVPNClient(
    eventHandler: { recorder.event($0) },
    logHandler: { recorder.log("CORE \($0)") })

let configuration = OVPNConfiguration()
configuration.content = profileText
configuration.disableClientCertificate = !profileText.contains("<cert>")
configuration.connectTimeout = 20
configuration.allowNonPreferredDataCiphers = options.compat
let info = client.apply(configuration)
if info.isError { fail("Profil abgelehnt: \(info.message)") }

let password = options.password
let order = options.order
@Sendable func compose(_ code: String) -> String {
    order == .passwordCode ? password + code : code + password
}

let credsStatus: OVPNStatus?
switch options.mode {
case .fixed:
    // Computed once before connect, as a client without the hook would do.
    credsStatus = client.provideUsername(options.username, password: compose(totp.code()))
case .provider:
    credsStatus = client.provideUsername(options.username, passwordProvider: {
        recorder.providerCalled()
        return compose(totp.code())
    })
}
if let credsStatus { fail("Zugangsdaten abgelehnt: \(credsStatus.status) \(credsStatus.message)") }

let finished = DispatchSemaphore(value: 0)
Thread.detachNewThread {
    let status = client.connect()
    recorder.update {
        $0.connectStatus = status.status
        $0.connectMessage = status.message
        $0.connectError = status.isError
    }
    finished.signal()
}

if let reconnectAt = options.reconnectAt {
    DispatchQueue.global().asyncAfter(deadline: .now() + reconnectAt) {
        recorder.log("Neuverbindung angefordert")
        recorder.update { $0.reconnectRequested = true }
        client.reconnect(after: 0)
    }
}

if finished.wait(timeout: .now() + options.duration) == .timedOut {
    recorder.update { $0.sessionTokenAtEnd = client.hasSessionToken }
    recorder.update { $0.stoppedByTimeout = true }
    client.stop()
    if finished.wait(timeout: .now() + 15) == .timedOut { fail("connect() endet nach stop() nicht") }
}
print(recorder.json())

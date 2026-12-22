import AppKit
import Compression
import Foundation
import NetworkExtension
import Testing
@testable import FactorVPN

// MARK: - Archive builders (CRCs are not checked by the reader, so they stay zero)

private struct ZipEntry {
    var name: String
    var data: [UInt8]
    var deflate = false
    var unixMode: UInt32 = 0o100644
    var encrypted = false
    var declaredSize: Int?
}

private func le16(_ v: Int) -> [UInt8] { [UInt8(v & 0xff), UInt8((v >> 8) & 0xff)] }
private func le32(_ v: Int) -> [UInt8] { le16(v & 0xffff) + le16((v >> 16) & 0xffff) }

private func rawDeflate(_ input: [UInt8]) -> [UInt8] {
    var output = [UInt8](repeating: 0, count: input.count + 1024)
    let n = compression_encode_buffer(&output, output.count, input, input.count, nil, COMPRESSION_ZLIB)
    return Array(output.prefix(n))
}

private func makeZip(_ entries: [ZipEntry]) -> Data {
    var body: [UInt8] = []
    var central: [UInt8] = []
    for entry in entries {
        let stored = entry.deflate ? rawDeflate(entry.data) : entry.data
        let name = Array(entry.name.utf8)
        let flags = entry.encrypted ? 1 : 0
        let method = entry.deflate ? 8 : 0
        let size = entry.declaredSize ?? entry.data.count
        let offset = body.count
        body += le32(0x0403_4b50) + le16(20) + le16(flags) + le16(method) + le16(0) + le16(0) + le32(0)
            + le32(stored.count) + le32(size) + le16(name.count) + le16(0) + name + stored
        central += le32(0x0201_4b50) + le16(3 << 8 | 20) + le16(20) + le16(flags) + le16(method) + le16(0) + le16(0)
            + le32(0) + le32(stored.count) + le32(size) + le16(name.count) + le16(0) + le16(0) + le16(0) + le16(0)
            + le32(Int(entry.unixMode) << 16) + le32(offset) + name
    }
    let eocd = le32(0x0605_4b50) + le16(0) + le16(0) + le16(entries.count) + le16(entries.count)
        + le32(central.count) + le32(body.count) + le16(0)
    return Data(body + central + eocd)
}

private struct TarEntry {
    var name: String
    var data: [UInt8] = []
    var type: UInt8 = UInt8(ascii: "0")
    var link = ""
}

private func makeTarGz(_ entries: [TarEntry]) -> Data {
    var tar: [UInt8] = []
    func field(_ s: String, _ length: Int) -> [UInt8] {
        Array(Array(s.utf8).prefix(length)) + [UInt8](repeating: 0, count: max(0, length - s.utf8.count))
    }
    for entry in entries {
        var header = field(entry.name, 100) + field("0000644", 8) + field("0000000", 8) + field("0000000", 8)
            + field(String(format: "%011o", entry.data.count), 12) + field("00000000000", 12) + [UInt8](repeating: 0x20, count: 8)
            + [entry.type] + field(entry.link, 100) + field("ustar", 6) + field("00", 2)
        header += [UInt8](repeating: 0, count: 512 - header.count)
        let checksum = header.reduce(0) { $0 + Int($1) }
        let sum = Array(String(format: "%06o", checksum).utf8) + [0, 0x20]
        header.replaceSubrange(148..<156, with: sum)
        tar += header + entry.data + [UInt8](repeating: 0, count: (512 - entry.data.count % 512) % 512)
    }
    tar += [UInt8](repeating: 0, count: 1024)
    let gzip: [UInt8] = [0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3] + rawDeflate(tar) + le32(0) + le32(tar.count)
    return Data(gzip)
}

private let profile = Array("client\ndev tun\nremote vpn.example.net 1194 udp\nca ca.crt\nremote-cert-tls server\nauth-user-pass\n".utf8)

// MARK: - ArchiveReader

struct ArchiveReaderTests {
    @Test func readsZipStoredAndDeflated() throws {
        let zip = makeZip([ZipEntry(name: "firewall/client.ovpn", data: profile, deflate: true),
                           ZipEntry(name: "firewall/ca.crt", data: Array("CERT".utf8)),
                           ZipEntry(name: "__MACOSX/firewall/._client.ovpn", data: [1, 2, 3]),
                           ZipEntry(name: "firewall/.DS_Store", data: [0])])
        let files = try ArchiveReader.read(zip)
        #expect(files.keys.sorted() == ["firewall/ca.crt", "firewall/client.ovpn"])
        #expect(files["firewall/client.ovpn"] == Data(profile))
    }

    @Test func readsTarGz() throws {
        let files = try ArchiveReader.read(makeTarGz([TarEntry(name: "export/client.ovpn", data: profile),
                                                      TarEntry(name: "export/ca.crt", data: Array("CERT".utf8))]))
        #expect(files["export/client.ovpn"] == Data(profile))
        #expect(files["export/ca.crt"] == Data("CERT".utf8))
    }

    @Test(arguments: ["../evil.ovpn", "/etc/passwd", "a/../../b", "C:/x.ovpn", "..\\..\\x.ovpn", "~/x", "a\0b"])
    func rejectsUnsafeZipPaths(_ name: String) {
        #expect(throws: ArchiveReader.Failure.unsafePath(name)) {
            try ArchiveReader.read(makeZip([ZipEntry(name: name, data: profile)]))
        }
    }

    @Test func rejectsUnsafeTarPath() {
        #expect(throws: ArchiveReader.Failure.self) {
            try ArchiveReader.read(makeTarGz([TarEntry(name: "../../escape.ovpn", data: profile)]))
        }
    }

    @Test func rejectsZipSymlink() {
        #expect(throws: ArchiveReader.Failure.link("ca.crt")) {
            try ArchiveReader.read(makeZip([ZipEntry(name: "ca.crt", data: Array("/etc/passwd".utf8), unixMode: 0o120777)]))
        }
    }

    @Test func rejectsTarLinksAndDevices() {
        #expect(throws: ArchiveReader.Failure.self) {
            try ArchiveReader.read(makeTarGz([TarEntry(name: "ca.crt", type: UInt8(ascii: "2"), link: "/etc/passwd")]))
        }
        #expect(throws: ArchiveReader.Failure.self) {
            try ArchiveReader.read(makeTarGz([TarEntry(name: "hard", type: UInt8(ascii: "1"), link: "other")]))
        }
        #expect(throws: ArchiveReader.Failure.self) {
            try ArchiveReader.read(makeTarGz([TarEntry(name: "dev", type: UInt8(ascii: "3"))]))
        }
    }

    @Test func rejectsEncryptedZip() {
        #expect(throws: ArchiveReader.Failure.encrypted("a.ovpn")) {
            try ArchiveReader.read(makeZip([ZipEntry(name: "a.ovpn", data: profile, encrypted: true)]))
        }
    }

    @Test func rejectsZipBombLyingAboutSize() {
        // 4 MiB of zeros declared as 100 bytes: the inflater must stop at the declared size.
        let bomb = ZipEntry(name: "bomb.ovpn", data: [UInt8](repeating: 0, count: 4 << 20), deflate: true, declaredSize: 100)
        #expect(throws: ArchiveReader.Failure.corrupt("bomb.ovpn")) { try ArchiveReader.read(makeZip([bomb])) }
    }

    @Test func rejectsOversizedEntryAndArchive() {
        var limits = ArchiveReader.Limits()
        limits.entryBytes = 1000
        #expect(throws: ArchiveReader.Failure.entryTooLarge("big.ovpn")) {
            try ArchiveReader.read(makeZip([ZipEntry(name: "big.ovpn", data: [UInt8](repeating: 65, count: 2000), deflate: true)]), limits: limits)
        }
        limits = ArchiveReader.Limits()
        limits.totalBytes = 64 * 1024
        let gz = makeTarGz([TarEntry(name: "a", data: [UInt8](repeating: 0, count: 2 << 20))])
        #expect(throws: ArchiveReader.Failure.self) { try ArchiveReader.read(gz, limits: limits) }
    }

    @Test func rejectsTooManyEntries() {
        var limits = ArchiveReader.Limits()
        limits.entries = 3
        let zip = makeZip((0..<4).map { ZipEntry(name: "f\($0)", data: [1]) })
        #expect(throws: ArchiveReader.Failure.tooManyEntries) { try ArchiveReader.read(zip, limits: limits) }
    }

    @Test func rejectsGarbage() {
        #expect(throws: ArchiveReader.Failure.notAnArchive) { try ArchiveReader.read(Data("client\n".utf8)) }
        var truncated = makeZip([ZipEntry(name: "a.ovpn", data: profile)])
        truncated.removeLast(10)
        #expect(throws: ArchiveReader.Failure.self) { try ArchiveReader.read(truncated) }
    }
}

// MARK: - Profile document and importer

struct ProfileDocumentTests {
    @Test func tokenizesQuotesAndEscapes() {
        #expect(ProfileDocument.tokenize(#"verify-x509-name "CN=VPN Server" name"#) == ["verify-x509-name", "CN=VPN Server", "name"])
        #expect(ProfileDocument.tokenize(#"ca "C:\\certs\\ca.crt""#) == ["ca", #"C:\certs\ca.crt"#])
        #expect(ProfileDocument.tokenize("remote a.example 443 tcp # comment") == ["remote", "a.example", "443", "tcp"])
    }

    @Test func parsesRemotesWithDefaultsAndConnectionBlocks() throws {
        let doc = try ProfileDocument.parse("""
        client
        proto tcp
        port 443
        remote a.example.net
        remote b.example.net 1194 udp6
        <connection>
        remote c.example.net 8443 tcp-client
        </connection>
        """)
        #expect(doc.remotes == [RemoteChoice(host: "a.example.net", port: "443", proto: "tcp"),
                                RemoteChoice(host: "b.example.net", port: "1194", proto: "udp"),
                                RemoteChoice(host: "c.example.net", port: "8443", proto: "tcp")])
    }

    @Test func rejectsUnterminatedBlockAndBinary() {
        #expect(throws: ProfileDocument.ParseError.self) { try ProfileDocument.parse("<ca>\nabc\n") }
        #expect(throws: ProfileDocument.ParseError.self) { try ProfileDocument.parse(Data([0x00, 0xff, 0xfe])) }
        #expect(throws: ProfileDocument.ParseError.tooLarge) {
            try ProfileDocument.parse(Data(repeating: 0x41, count: ProfileDocument.maxSize + 1))
        }
    }

    @Test func embedsFilesAndRemovesExecutingDirectives() throws {
        let doc = try ProfileDocument.parse("""
        client
        dev tun
        remote vpn.example.net 1194
        ca certs/ca.crt
        tls-auth ta.key 1
        auth-user-pass login.txt
        up /tmp/evil.sh
        script-security 2
        dh dh.pem
        """)
        let files = ["export/certs/ca.crt": Data("-----BEGIN CERTIFICATE-----\nAA\n-----END CERTIFICATE-----\n".utf8),
                     "export/ta.key": Data("STATIC KEY".utf8)]
        let result = ProfileImporter.prepare(doc, lookup: ProfileImporter.lookup(in: files, profilePath: "export/client.ovpn"))
        let out = result.document
        #expect(result.missing.isEmpty)
        #expect(out.inline("ca")?.contains("BEGIN CERTIFICATE") == true)
        #expect(out.inline("tls-auth") == "STATIC KEY")
        #expect(out.arguments(of: "key-direction") == [["1"]])
        #expect(out.arguments(of: "auth-user-pass") == [[]])
        #expect(!out.has("up") && !out.has("script-security") && !out.has("dh"))
        #expect(result.findings.contains { $0.severity == .notice && $0.message.contains("script-security") })
        #expect(result.findings.contains { $0.severity == .notice && $0.message.contains("login.txt") })
    }

    @Test func reportsMissingFilesAndAmbiguousNames() throws {
        let doc = try ProfileDocument.parse("client\nremote a 1194\nca ca.crt\ncert user.crt\n")
        let files = ["a/ca.crt": Data("x".utf8), "b/ca.crt": Data("y".utf8)]
        let result = ProfileImporter.prepare(doc, lookup: ProfileImporter.lookup(in: files, profilePath: "client.ovpn"))
        #expect(Set(result.missing.map(\.fileName)) == ["ca.crt", "user.crt"])
    }

    @Test func lookupDoesNotEscapeTheArchive() throws {
        let files = ["secret.txt": Data("x".utf8)]
        let lookup = ProfileImporter.lookup(in: files, profilePath: "export/client.ovpn")
        // "export/../secret.txt" is refused as a path; the file is found by name, inside the archive only.
        #expect(lookup("../secret.txt") == Data("x".utf8))
        #expect(lookup("/etc/passwd") == nil)
    }
}

// MARK: - Validator

struct ProfileValidatorTests {
    private func findings(_ text: String) throws -> [ImportFinding] {
        ProfileValidator.check(try ProfileDocument.parse(text))
    }

    private let base = "client\ndev tun\nremote vpn.example.net 1194\nremote-cert-tls server\n"

    @Test func acceptsModernProfile() throws {
        let result = try findings(base + "data-ciphers AES-256-GCM:CHACHA20-POLY1305\n")
        #expect(!result.contains { $0.stopsImport })
    }

    @Test(arguments: ["cipher BF-CBC", "data-ciphers AES-256-GCM:DES-EDE3-CBC", "cipher none", "auth none",
                      "secret static.key", "tls-version-max 1.1", "tls-cipher NULL-SHA"])
    func rejectsInsecure(_ line: String) throws {
        let result = try findings(base + line + "\n")
        #expect(result.contains { $0.severity == .rejected }, "\(line)")
    }

    @Test(arguments: ["dev tap", "fragment 1300"])
    func reportsImpossible(_ line: String) throws {
        #expect(try findings(base + line + "\n").contains { $0.severity == .impossible })
    }

    @Test func warnsForCBCOnlyAndMissingServerCheck() throws {
        let cbc = try findings(base + "data-ciphers AES-256-CBC\n")
        #expect(cbc.contains { $0.severity == .warning && $0.message.contains("AES-CBC") })
        let unchecked = try findings("client\ndev tun\nremote a 1194\n")
        #expect(unchecked.contains { $0.severity == .warning && $0.message.contains("remote-cert-tls") })
    }

    @Test func rejectsProfileWithoutRemote() throws {
        #expect(try findings("client\ndev tun\nremote-cert-tls server\n").contains { $0.severity == .rejected })
    }

    @Test func rejectsWeakCertificates() {
        let sha1 = CertificateSummary(subject: "CN=x", signatureDigest: "SHA1", keyType: "RSA", keyBits: 2048, isSelfSigned: false)
        let small = CertificateSummary(subject: "CN=y", signatureDigest: "SHA256", keyType: "RSA", keyBits: 1024, isSelfSigned: false)
        let root = CertificateSummary(subject: "CN=root", signatureDigest: "SHA1", keyType: "RSA", keyBits: 4096, isSelfSigned: true)
        let ok = CertificateSummary(subject: "CN=ok", signatureDigest: "SHA256", keyType: "EC", keyBits: 256, isSelfSigned: false)
        #expect(ProfileValidator.checkCertificates([("Client", sha1)]).contains { $0.severity == .rejected })
        #expect(ProfileValidator.checkCertificates([("Client", small)]).contains { $0.severity == .rejected })
        // The signature of a self-signed root is never checked by TLS; only a warning.
        #expect(ProfileValidator.checkCertificates([("CA", root)]).allSatisfy { $0.severity == .warning })
        #expect(ProfileValidator.checkCertificates([("Client", ok)]).isEmpty)
    }
}

/// Directives the core obeys although they do not look like directives.
struct HiddenDirectiveTests {
    private let base = "client\ndev tun\nremote sichtbar.example 1194\nremote-cert-tls server\n"

    @Test func setenvOptCountsAsTheDirective() throws {
        let document = try ProfileDocument.parse("setenv opt remote versteckt.example 443 tcp\n" + base + "setenv opt cipher BF-CBC\nsetenv opt auth none\n")
        #expect(document.remotes.map(\.host) == ["versteckt.example", "sichtbar.example"])
        let findings = ProfileValidator.check(document)
        #expect(findings.contains { $0.severity == .rejected && $0.message.contains("BF-CBC") })
        #expect(findings.contains { $0.severity == .rejected && $0.message.contains("auth none") })
        // Written back as before, so unknown options still only warn.
        #expect(document.render().hasPrefix("setenv opt remote versteckt.example 443 tcp\n"))
        #expect(try ProfileDocument.parse(document.render()) == document)
    }

    @Test func plainSetenvStaysASetting() throws {
        let document = try ProfileDocument.parse(base + "setenv UV_ID 1\nsetenv opt\nsetenv FORWARD_COMPATIBLE 1\n")
        #expect(document.arguments(of: "setenv") == [["UV_ID", "1"], ["opt"], ["FORWARD_COMPATIBLE", "1"]])
    }

    @Test func setenvOptUpIsRemoved() throws {
        let result = ProfileImporter.prepare(try ProfileDocument.parse(base + "setenv opt up /tmp/x.sh\n")) { _ in nil }
        #expect(!result.document.has("up") && !result.document.render().contains("x.sh"))
    }

    @Test func hiddenCommentDirectivesAreRemoved() throws {
        let text = base + "# OVPN_ACCESS_SERVER_PROFILE=test@vpn\n# OVPN_ACCESS_SERVER_remote=versteckt.example 1194\n"
            + "# OVPN_ACCESS_SERVER_WSHOST=a:443\n# gewöhnlicher Kommentar\n"
            + "# OVPN_ACCESS_SERVER_<ca>\n# X\n# OVPN_ACCESS_SERVER_</ca>\n"
            + "<ca>\n# OVPN_ACCESS_SERVER_cipher=none\nX\n</ca>\n"
        let result = ProfileImporter.prepare(try ProfileDocument.parse(text)) { _ in nil }
        let rendered = result.document.render()
        #expect(!rendered.contains("versteckt") && !rendered.contains("cipher") && !rendered.contains("WSHOST") && !rendered.contains("SERVER_<ca>"))
        #expect(rendered.contains("OVPN_ACCESS_SERVER_PROFILE=test@vpn") && rendered.contains("# gewöhnlicher Kommentar"))
        #expect(result.document.inlines("ca") == ["X"])
        #expect(result.findings.contains { $0.severity == .warning && $0.message.contains("<ca>, cipher, remote") })
    }

    @Test func previewShowsTheServersInTheOrderOfTheCore() throws {
        let text = "setenv opt remote versteckt.example 1194\n" + base + "auth-user-pass\n# OVPN_ACCESS_SERVER_remote=dritter.example\n<ca>\nX\n</ca>\n"
        let document = ProfileImporter.prepare(try ProfileDocument.parse(text)) { _ in nil }.document
        #expect(document.remotes.first?.host == "versteckt.example" && document.remotes.count == 2)
    }

    @Test func everyCABlockIsInspected() throws {
        let document = try ProfileDocument.parse(base + "<ca>\nA\n</ca>\n<ca>\nB\n</ca>\n")
        #expect(document.inlines("ca") == ["A", "B"])
    }
}

// MARK: - Core log, routing, settings

struct CoreLogParserTests {
    // Lines as logged by OpenVPN 3 Core 3.11.8 (copied from the test server runs).
    @Test func parsesHandshake() {
        let line = "SSL Handshake: peer certificate: CN=factorvpn-testserver, 256 bit EC, group:prime256v1, cipher: TLS_AES_256_GCM_SHA384         TLSv1.3 Kx=any      Au=any   Enc=AESGCM(256)            Mac=AEAD"
        #expect(CoreLogParser.tlsDetails(in: line) == .init(version: "TLSv1.3", cipher: "TLS_AES_256_GCM_SHA384"))
        #expect(CoreLogParser.tlsDetails(in: "Connected via TUN_NULL") == nil)
    }

    @Test func parsesDataChannel() {
        let block = "PROTOCOL OPTIONS:\n  key-derivation: TLS Keying Material Exporter [RFC5705]\n  control channel: dynamic tls-crypt enabled\n  data channel: cipher AES-256-CBC, digest SHA256, peer-id 1\n"
        #expect(CoreLogParser.dataCipher(in: block) == "AES-256-CBC")
        #expect(CoreLogParser.dataCipher(in: "  data channel: cipher AES-256-GCM, peer-id 0, aead-epoch") == "AES-256-GCM")
        #expect(CoreLogParser.dataCipher(in: "PROTOCOL OPTIONS:") == nil)
    }

    @Test func routingOverridesServer() {
        var plan = TunnelNetworkPlan(remoteAddress: "198.51.100.1")
        plan.ipv4Address = "10.8.0.2"
        plan.redirectIPv4 = true
        #expect(plan.applying(.serverRoutesOnly).redirectIPv4 == false)
        #expect(plan.applying(.serverDefault).redirectIPv4 == true)
        plan.redirectIPv4 = false
        let all = plan.applying(.allTraffic)
        #expect(all.redirectIPv4 == true && all.redirectIPv6 == false)
    }
}

struct ConnectionSettingsTests {
    @Test func decodesOlderSettingsWithDefaults() throws {
        // Stored by stage 4: no symbol, summary, routing or On-Demand settings yet.
        let old = #"{"username":"alice","authMode":"passwordCode","policy":"never","allowCompatibilityCiphers":false,"totp":{"algorithm":"sha1","digits":6,"period":30}}"#
        let settings = try JSONDecoder().decode(ConnectionSettings.self, from: Data(old.utf8))
        #expect(settings.username == "alice")
        #expect(settings.routing == .serverDefault)
        #expect(settings.onDemand.mode == .always)
        #expect(settings.symbol == ConnectionSymbol.defaultName)
    }

    @Test func sessionRequestCarriesOptions() {
        var settings = ConnectionSettings(username: "bob", authMode: .staticChallenge, policy: .onConnect)
        settings.routing = .serverRoutesOnly
        settings.forcedProtocol = "tcp"
        settings.remote = RemoteChoice(host: "b.example", port: "443", proto: "tcp")
        var options = SessionOptions()
        options.connectTimeout = 60
        options.reconnectAutomatically = false
        let request = settings.sessionRequest(connectionID: "c1", options: options)
        #expect(request.routing == .serverRoutesOnly && request.forcedProtocol == "tcp" && request.remote?.host == "b.example")
        #expect(request.connectTimeout == 60 && request.reconnectAutomatically == false)
        #expect(request.authMode == .staticChallenge)
    }

    @Test func sessionRequestDecodesWithoutNewFields() throws {
        let request = SessionRequest(connectionID: "x", username: "u", authMode: .passwordOnly, totp: TOTPParameters(),
                                     policy: .never, allowCompatibilityCiphers: false)
        var json = try JSONSerialization.jsonObject(with: JSONEncoder().encode(request)) as! [String: Any]
        for key in ["routing", "remote", "forcedProtocol", "connectTimeout", "reconnectAutomatically", "verboseLog"] {
            json[key] = nil
        }
        let decoded = try JSONDecoder().decode(SessionRequest.self, from: JSONSerialization.data(withJSONObject: json))
        #expect(decoded.connectTimeout == 30 && decoded.reconnectAutomatically && decoded.routing == .serverDefault)
    }

    @Test func secretMergeReplacesOnlyChangedFields() throws {
        let stored = SecretPayload.encode([.profile: Data("p".utf8), .password: Data("old".utf8), .totpSecret: Data("T".utf8)])
        let merged = try #require(SecretPayload.merge(stored, with: [.password: Data("new".utf8)], remove: [.totpSecret]))
        let fields = try SecretPayload.decode(merged)
        #expect(fields[.password]?.withUnsafeBytes { Data($0) } == Data("new".utf8))
        #expect(fields[.profile]?.withUnsafeBytes { Data($0) } == Data("p".utf8))
        #expect(fields[.totpSecret] == nil)
        #expect(SecretPayload.merge(Data("junk".utf8), with: [:]) == nil)
    }

    @Test func onDemandRules() {
        let always = VPNController.rules(for: OnDemandSettings(mode: .always, networks: []))
        #expect(always.count == 1 && always[0] is NEOnDemandRuleConnect)
        let only = VPNController.rules(for: OnDemandSettings(mode: .onlyNetworks, networks: [" Büro ", ""]))
        #expect(only.count == 2 && only[0] is NEOnDemandRuleConnect && only[0].ssidMatch == ["Büro"] && only[1] is NEOnDemandRuleDisconnect)
        let except = VPNController.rules(for: OnDemandSettings(mode: .exceptNetworks, networks: ["Zuhause"]))
        #expect(except[0] is NEOnDemandRuleDisconnect && except[0].ssidMatch == ["Zuhause"] && except[1] is NEOnDemandRuleConnect)
        // Without names "only in these networks" would never connect; it falls back to always.
        #expect(VPNController.rules(for: OnDemandSettings(mode: .onlyNetworks, networks: [])).count == 1)
    }

    @Test func totpInputAcceptsSecretAndURI() throws {
        let plain = try TOTPInput.parse(" JBSWY3DPEHPK3PXP ", parameters: TOTPParameters())
        #expect(plain.base32 == "JBSWY3DPEHPK3PXP")
        let uri = try TOTPInput.parse("otpauth://totp/Firma:alice?secret=JBSWY3DPEHPK3PXP&digits=8&period=60", parameters: TOTPParameters())
        #expect(uri.parameters.digits == 8 && uri.parameters.period == 60)
        #expect(throws: TOTPInput.Problem.invalidSecret) { try TOTPInput.parse("not base32 !", parameters: TOTPParameters()) }
        #expect(throws: TOTPInput.Problem.invalidURI) { try TOTPInput.parse("otpauth://hotp/x?secret=AA", parameters: TOTPParameters()) }
    }
}

@MainActor
struct ClipboardCodeTests {
    @Test func marksConcealedAndClearsOnlyIfUnchanged() throws {
        let board = NSPasteboard.withUniqueName()
        defer { board.releaseGlobally() }
        let clipboard = ClipboardCode(pasteboard: board)
        clipboard.copy("123456")
        #expect(board.string(forType: .string) == "123456")
        #expect(board.types?.contains(NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType")) == true)
        let count = try #require(clipboard.lastChangeCount)
        clipboard.clearIfUnchanged(count)
        #expect(board.string(forType: .string) == nil)

        clipboard.copy("654321")
        let second = clipboard.lastChangeCount!
        board.clearContents()
        board.setString("user text", forType: .string)
        clipboard.clearIfUnchanged(second)
        #expect(board.string(forType: .string) == "user text")
    }
}

struct CoreEvaluationTests {
    // The core throws internally for this profile and catches it itself; the call must return.
    // (Only under the JIT of Xcode previews does the unwinding fail and end the process.)
    @Test func incompleteProfileReturns() {
        _ = CoreEvaluation.evaluate("client\ndev tun\nremote vpn.example.net 1194\ncipher BF-CBC\nauth-user-pass\n")
        let broken = CoreEvaluation.evaluate("client\nremote\n<ca>\nkein Zertifikat\n</ca>\n")
        #expect(broken.error != nil)
    }

    @Test func testServerProfileEvaluates() throws {
        let url = URL(filePath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .appending(path: "TestServer/pki/profiles/udp.ovpn")
        let text = try String(contentsOf: url, encoding: .utf8)
        let result = CoreEvaluation.evaluate(text)
        #expect(result.error == nil, "\(result.error ?? "")")
    }
}

@Suite struct TextTests {
    /// The plural comes from the String Catalog's variations, not from the format string.
    @Test func connectionCountIsInflected() {
        let locale = Locale(identifier: "de_DE")
        #expect(String(localized: "\(1) Verbindungen", locale: locale) == "1 Verbindung")
        #expect(String(localized: "\(3) Verbindungen", locale: locale) == "3 Verbindungen")
    }
}

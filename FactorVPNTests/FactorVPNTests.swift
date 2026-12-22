import Foundation
import SystemExtensions
import Testing
@testable import FactorVPN

struct XPCCodecTests {
    @Test func requestRoundTrip() throws {
        let data = try XPCCodec.encode(XPCRequest.ping)
        #expect(try XPCCodec.decode(XPCRequest.self, from: data) == .ping)
    }

    @Test func responseRoundTrip() throws {
        let pong = XPCResponse.pong(PongInfo(protocolVersion: XPCWire.protocolVersion, extensionBuild: "42", peerUserID: 501))
        let data = try XPCCodec.encode(pong)
        #expect(try XPCCodec.decode(XPCResponse.self, from: data) == pong)
    }

    @Test func rejectsOtherProtocolVersion() throws {
        let data = try XPCCodec.encode(XPCRequest.ping, version: XPCWire.protocolVersion + 1)
        #expect(throws: XPCFailure.versionMismatch(expected: XPCWire.protocolVersion, received: XPCWire.protocolVersion + 1)) {
            try XPCCodec.decode(XPCRequest.self, from: data)
        }
    }

    @Test func rejectsOversizedMessageBeforeDecoding() {
        let data = Data(repeating: 0x20, count: XPCWire.maxMessageSize + 1)
        #expect(throws: XPCFailure.messageTooLarge) {
            try XPCCodec.decode(XPCRequest.self, from: data)
        }
    }

    @Test(arguments: [
        Data(),
        Data("nicht json".utf8),
        Data(#"{"version":\#(XPCWire.protocolVersion)}"#.utf8),
        Data(#"{"version":\#(XPCWire.protocolVersion),"body":{"unbekannt":{}}}"#.utf8),
    ])
    func rejectsMalformedMessages(_ data: Data) {
        #expect(throws: XPCFailure.malformedMessage) {
            try XPCCodec.decode(XPCRequest.self, from: data)
        }
    }

    @Test func refusesToEncodeOversizedMessage() {
        let pong = XPCResponse.pong(PongInfo(protocolVersion: 1, extensionBuild: String(repeating: "x", count: XPCWire.maxMessageSize), peerUserID: 0))
        #expect(throws: XPCFailure.messageTooLarge) {
            try XPCCodec.encode(pong)
        }
    }
}

struct IdentifierTests {
    @Test func machServiceNameIsPrefixedWithAppGroup() throws {
        let info: [String: Any] = ["NetworkExtension": ["NEMachServiceName": "V9PYQ4Z4R8.dev.seunig.FactorVPN.xpc.123"]]
        let name = try #require(Identifiers.machServiceName(extensionInfo: info))
        #expect(name.hasPrefix(Identifiers.appGroup + "."))
    }

    @Test func codeRequirementsPinTeamAndIdentifier() {
        let app = Identifiers.appCodeRequirement(build: "123")
        #expect(app.contains("anchor apple generic"))
        #expect(app.contains("identifier \"dev.seunig.FactorVPN\""))
        #expect(app.contains("certificate leaf[subject.OU] = \"V9PYQ4Z4R8\""))
        #expect(app.contains("info [CFBundleVersion] = \"123\""))
        #expect(Identifiers.extensionCodeRequirement(build: "123").contains("identifier \"dev.seunig.FactorVPN.Tunnel\""))
        #expect(!Identifiers.appCodeRequirement(build: "1\" or anchor apple or \"").contains("or anchor"))
    }

    @Test func codeRequirementsAreValid() {
        for text in [Identifiers.appCodeRequirement(build: "123"), Identifiers.extensionCodeRequirement(build: "123")] {
            var requirement: SecRequirement?
            #expect(SecRequirementCreateWithString(text as CFString, [], &requirement) == errSecSuccess)
        }
    }
}

struct ReplacementTests {
    @Test func replacesOnlyWithNewerBuild() {
        #expect(SystemExtensionController.replacementAction(existingBuild: "1766245000", newBuild: "1766245100") == .replace)
        #expect(SystemExtensionController.replacementAction(existingBuild: "1766245100", newBuild: "1766245000") == .cancel)
        #expect(SystemExtensionController.replacementAction(existingBuild: "9", newBuild: "10") == .replace)
        #expect(SystemExtensionController.replacementAction(existingBuild: "10", newBuild: "10") == .cancel)
    }
}

struct TOTPTests {
    // RFC 6238, Appendix B: 8 digits, period 30 s, ASCII seeds of 20/32/64 bytes.
    static let times: [TimeInterval] = [59, 1_111_111_109, 1_111_111_111, 1_234_567_890, 2_000_000_000, 20_000_000_000]
    static let vectors: [(TOTP.Algorithm, String, [String])] = [
        (.sha1, "12345678901234567890",
         ["94287082", "07081804", "14050471", "89005924", "69279037", "65353130"]),
        (.sha256, "12345678901234567890123456789012",
         ["46119246", "68084774", "67062674", "91819424", "90698825", "77737706"]),
        (.sha512, "1234567890123456789012345678901234567890123456789012345678901234",
         ["90693936", "25091201", "99943326", "93441116", "38618901", "47863826"]),
    ]

    @Test(arguments: vectors.indices)
    func rfc6238Vectors(index: Int) throws {
        let (algorithm, seed, expected) = Self.vectors[index]
        let totp = try TOTP(secret: Data(seed.utf8), algorithm: algorithm, digits: 8)
        let codes = Self.times.map { totp.code(at: Date(timeIntervalSince1970: $0)) }
        #expect(codes == expected)
    }

    @Test func sixDigitsKeepLeadingZeros() throws {
        let totp = try TOTP(secret: Data("12345678901234567890".utf8))
        // Last six digits of the RFC value 07081804.
        #expect(totp.code(at: Date(timeIntervalSince1970: 1_111_111_109)) == "081804")
    }

    @Test func base32Tolerance() throws {
        let expected = Data("Hello!".utf8) + Data([0xDE, 0xAD, 0xBE, 0xEF])
        #expect(try Base32.decode("JBSWY3DPEHPK3PXP") == expected)
        #expect(try Base32.decode("jbsw y3dp-ehpk 3pxp") == expected)
        #expect(try Base32.decode("JBSWY3DPEHPK3PXP====") == expected)
    }

    @Test func rejectsInvalidInput() {
        #expect(throws: TOTPError.invalidBase32) { try Base32.decode("JBSWY3DP1") }
        #expect(throws: TOTPError.invalidBase32) { try Base32.decode("JBSW=Y3DP") }
        #expect(throws: TOTPError.emptySecret) { try Base32.decode(" - ") }
        #expect(throws: TOTPError.unsupportedDigits(7)) { try TOTP(secret: Data([1]), digits: 7) }
        #expect(throws: TOTPError.invalidPeriod(0)) { try TOTP(secret: Data([1]), period: 0) }
    }
}

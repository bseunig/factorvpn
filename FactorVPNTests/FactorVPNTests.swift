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
        Data(#"{"version":1}"#.utf8),
        Data(#"{"version":1,"body":{"unbekannt":{}}}"#.utf8),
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
        #expect(Identifiers.appCodeRequirement.contains("anchor apple generic"))
        #expect(Identifiers.appCodeRequirement.contains("identifier \"dev.seunig.FactorVPN\""))
        #expect(Identifiers.appCodeRequirement.contains("certificate leaf[subject.OU] = \"V9PYQ4Z4R8\""))
        #expect(Identifiers.extensionCodeRequirement.contains("identifier \"dev.seunig.FactorVPN.Tunnel\""))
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

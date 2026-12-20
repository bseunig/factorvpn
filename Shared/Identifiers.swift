import Foundation

/// Fixed identities of the product. The code-signing requirements below are the
/// trust boundary of the XPC channel, so they must stay literal strings.
nonisolated enum Identifiers {
    static let teamID = "V9PYQ4Z4R8"
    static let appBundleID = "dev.seunig.FactorVPN"
    static let extensionBundleID = "dev.seunig.FactorVPN.Tunnel"
    static let appGroup = "\(teamID).\(appBundleID)"
    static let logSubsystem = "dev.seunig.FactorVPN"

    /// Accepted clients of the extension's XPC service: only our app, signed by Apple
    /// for our team (Apple Development or Developer ID).
    static let appCodeRequirement = codeRequirement(identifier: appBundleID)

    /// The app only talks to an extension signed for our team.
    static let extensionCodeRequirement = codeRequirement(identifier: extensionBundleID)

    private static func codeRequirement(identifier: String) -> String {
        "anchor apple generic and identifier \"\(identifier)\" and certificate leaf[subject.OU] = \"\(teamID)\""
    }

    /// `NEMachServiceName` ends with the build number (workaround for FB17032197),
    /// so the app reads it from the extension bundle it ships with.
    static func machServiceName(extensionInfo: [String: Any]?) -> String? {
        guard let networkExtension = extensionInfo?["NetworkExtension"] as? [String: Any] else { return nil }
        return networkExtension["NEMachServiceName"] as? String
    }
}

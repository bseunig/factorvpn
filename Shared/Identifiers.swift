import Foundation

/// Fixed identities of the product. The code-signing requirements below are the
/// trust boundary of the XPC channel, so they must stay literal strings.
nonisolated enum Identifiers {
    static let teamID = "V9PYQ4Z4R8"
    static let appBundleID = "dev.seunig.FactorVPN"
    static let extensionBundleID = "dev.seunig.FactorVPN.Tunnel"
    static let appGroup = "\(teamID).\(appBundleID)"
    static let logSubsystem = "dev.seunig.FactorVPN"

    /// Accepted clients of the extension's XPC service: only our app, signed by Apple for our team, and
    /// only of the extension's own build. Older versions and development builds stay valid signatures
    /// forever; they must not reach the extension with whatever flaws they had.
    static func appCodeRequirement(build: String) -> String { codeRequirement(identifier: appBundleID, build: build) }

    /// The app only talks to the extension it ships with.
    static func extensionCodeRequirement(build: String) -> String { codeRequirement(identifier: extensionBundleID, build: build) }

    private static func codeRequirement(identifier: String, build: String) -> String {
        // The build number is part of the string; anything but digits would change the requirement.
        let digits = build.allSatisfy { $0.isASCII && $0.isNumber } && !build.isEmpty ? build : "ungueltig"
        return "anchor apple generic and identifier \"\(identifier)\" and certificate leaf[subject.OU] = \"\(teamID)\""
            + " and info [CFBundleVersion] = \"\(digits)\"" + distributionRequirement
    }

    #if DEBUG
    private static let distributionRequirement = ""
    #else
    /// Developer ID, not Apple Development: released builds take no debuggable client.
    private static let distributionRequirement =
        " and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists"
    #endif

    /// `NEMachServiceName` ends with the build number (workaround for FB17032197),
    /// so the app reads it from the extension bundle it ships with.
    static func machServiceName(extensionInfo: [String: Any]?) -> String? {
        guard let networkExtension = extensionInfo?["NetworkExtension"] as? [String: Any] else { return nil }
        return networkExtension["NEMachServiceName"] as? String
    }
}

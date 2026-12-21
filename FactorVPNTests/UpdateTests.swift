import Foundation
import Testing
@testable import FactorVPN

@MainActor
struct ExtensionUpdateTests {
    private func decide(own: String = "200", enabled: String?, tunnelUp: Bool = false, onDemand: Bool = false,
                        otherUser: Bool = false) -> ExtensionUpdateAction {
        ExtensionUpdateAction.decide(ownBuild: own, enabledBuild: enabled, tunnelUp: tunnelUp, onDemand: onDemand,
                                     usedByOtherUser: otherUser)
    }

    @Test func sameOrMissingBuildNeedsNoReplacement() {
        #expect(decide(enabled: "200", tunnelUp: true, onDemand: true) == .none)
        #expect(decide(enabled: nil) == .notInstalled)
    }

    @Test func olderExtensionIsReplacedOnlyWithoutTunnel() {
        #expect(decide(enabled: "199") == .replaceNow)
        #expect(decide(enabled: "199", tunnelUp: true) == .waitForDisconnect)
    }

    @Test func onDemandAsksInsteadOfInterrupting() {
        #expect(decide(enabled: "199", tunnelUp: true, onDemand: true) == .askToInterrupt)
        #expect(decide(enabled: "199", tunnelUp: false, onDemand: true) == .askToInterrupt)
    }

    @Test func otherUsersConnectionIsLeftAlone() {
        #expect(decide(enabled: "199", tunnelUp: true, otherUser: true) == .waitForOtherUser)
        #expect(decide(enabled: "199", onDemand: true, otherUser: true) == .waitForOtherUser)
    }

    @Test func newerExtensionIsNeverReplaced() {
        #expect(decide(enabled: "201") == .newerActive)
        // Numeric, not alphabetical: "1000" is newer than "999".
        #expect(decide(own: "999", enabled: "1000") == .newerActive)
        #expect(decide(own: "1000", enabled: "999") == .replaceNow)
    }
}

@MainActor
struct UpdateConfigurationTests {
    /// SPEC 12.2. A shipped version keeps these values forever, so a slip here must fail a test.
    @Test func sparkleIsConfiguredStrictly() throws {
        let info = try #require(Bundle.main.infoDictionary)
        #expect(info["SUFeedURL"] as? String == "https://factorvpn.seunig.dev/appcast.xml")
        for key in ["SUEnableInstallerLauncherService", "SUVerifyUpdateBeforeExtraction", "SURequireSignedFeed",
                    "SURequireFeedBundleIdentifier", "SUEnableAutomaticChecks", "SUAutomaticallyUpdate"] {
            #expect(info[key] as? Bool == true, "\(key)")
        }
        #expect(info["SUAllowsPackageUpdates"] as? Bool == false)
        #expect(info["SUEnableSystemProfiling"] as? Bool == false)
        #expect(info["SUEnableDownloaderService"] == nil)
    }

    @Test func backgroundRelaunchCountsOnce() throws {
        let defaults = try #require(UserDefaults(suiteName: "FactorVPN.Tests.\(UUID().uuidString)"))
        #expect(!UpdateController.consumeBackgroundRelaunch(defaults: defaults))
        defaults.set(true, forKey: "relaunchedByUpdate")
        #expect(UpdateController.consumeBackgroundRelaunch(defaults: defaults))
        #expect(!UpdateController.consumeBackgroundRelaunch(defaults: defaults))
    }

    @Test func everyLicenseTextIsBundled() {
        for license in License.all {
            #expect(Bundle.main.url(forResource: license.resource, withExtension: "txt") != nil, "\(license.component)")
        }
    }
}

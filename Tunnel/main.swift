import Foundation
import NetworkExtension
import os

let bundleVersion = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "?"
Logger(subsystem: Identifiers.logSubsystem, category: "tunnel")
    .notice("System Extension gestartet, Build \(bundleVersion, privacy: .public)")

autoreleasepool {
    NEProvider.startSystemExtensionMode()
}

OnDemandStore.migrateLegacyCopies()

let xpcServer = XPCServer(extensionBuild: bundleVersion)
xpcServer.start()

dispatchMain()

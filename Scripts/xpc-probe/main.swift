// Test client for the extension's XPC service. Built and signed in several variants by
// Scripts/xpc-probe.sh to show that only the correctly signed app is accepted.
import Foundation

let arguments = CommandLine.arguments
let client: XPCClient?
if arguments.count > 1 {
    client = XPCClient(serviceName: arguments[1])
} else {
    client = Bundle(path: "/Applications/FactorVPN.app").flatMap { XPCClient.forEmbeddedExtension(appBundle: $0) }
}
guard let client else {
    print("FEHLER: Dienstname nicht gefunden")
    exit(2)
}
do {
    let response = try await client.send(.ping)
    guard case .pong(let info) = response else {
        print("FEHLER: unerwartete Antwort")
        exit(2)
    }
    print("ANGENOMMEN: Extension-Build \(info.extensionBuild), Benutzer-ID \(info.peerUserID)")
    exit(0)
} catch {
    print("ABGEWIESEN: \(error)")
    exit(1)
}

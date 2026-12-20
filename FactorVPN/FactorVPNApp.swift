import SwiftUI

@main
struct FactorVPNApp: App {
    @State private var model = AppModel()

    var body: some Scene {
        Window("FactorVPN", id: "main") {
            ContentView(model: model)
        }
        .commands {
            // Development aid until the setup flow of stage 5 replaces it.
            CommandMenu("Debug") {
                Button("Extension aktivieren") { model.systemExtension.activate() }
                Button("Extension deaktivieren") { model.systemExtension.deactivate() }
                Divider()
                Button("VPN-Konfiguration anlegen") { Task { await model.vpn.installTestConfiguration() } }
                Button("Verbinden") { Task { await model.connect() } }
                    .disabled(!model.form.isComplete)
                Button("Trennen") { model.vpn.disconnect() }
                Divider()
                Button("XPC-Ping senden") { Task { await model.pingExtension() } }
            }
        }
    }
}

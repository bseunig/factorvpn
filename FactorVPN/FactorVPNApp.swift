import SwiftUI

@main
struct FactorVPNApp: App {
    @State private var model: AppModel
    init() {
        #if DEBUG
        // UI tests and screenshots: no extension, no keychain, no VPN configuration.
        let defaults = UserDefaults.standard
        if defaults.bool(forKey: "FactorVPNSimulation") {
            // Launch arguments arrive as strings; integer(forKey:) converts them.
            let connections = defaults.object(forKey: "FactorVPNSimulationConnections") == nil
                ? 3 : defaults.integer(forKey: "FactorVPNSimulationConnections")
            let fresh = defaults.bool(forKey: "FactorVPNSimulationFreshSetup")
            let model = AppModel.simulation(connections: connections, setupCompleted: !fresh, freshSetup: fresh)
            if defaults.bool(forKey: "FactorVPNSimulationOtherUser") { model.vpn.simulateOtherUserTunnel() }
            _model = State(initialValue: model)
            Task { await model.start() }
            return
        }
        #endif
        let model = AppModel(relaunchedInBackground: UpdateController.consumeBackgroundRelaunch())
        _model = State(initialValue: model)
        #if DEBUG
        // Host of the unit tests: never touch the system's VPN configuration or a running tunnel.
        if AppModel.isUnitTestHost { return }
        #endif
        // Not in the window's task: replacing the extension after an update must not depend on a window.
        Task {
            await model.start()
            #if DEBUG
            await model.runLaunchEnvironmentActions()
            #endif
        }
    }

    var body: some Scene {
        Window("FactorVPN", id: "main") {
            RootView(model: model)
        }
        .defaultSize(width: 900, height: 600)
        .commands { AppCommands(model: model) }

        Window("Protokoll", id: "log") {
            LogView(model: model)
        }
        .defaultSize(width: 900, height: 520)
        .keyboardShortcut("l", modifiers: [.command])

        Settings {
            SettingsView(model: model)
        }

        MenuBarExtra(isInserted: Binding(get: { model.appSettings.showMenuBarIcon },
                                         set: { model.appSettings.showMenuBarIcon = $0 })) {
            MenuBarContent(model: model)
        } label: {
            MenuBarLabel(state: model.overallState)
        }
    }
}

struct RootView: View {
    @Bindable var model: AppModel

    var body: some View {
        Group {
            if model.showsSetup {
                SetupView(model: model)
                    .frame(minWidth: 640, minHeight: 600)
            } else {
                MainView(model: model)
                    .frame(minWidth: 720, minHeight: 460)
            }
        }
        .sheet(item: $model.sheet) { sheet in
            switch sheet {
            case .importProfile: ImportView(model: model)
            case .edit(let id): EditorView(model: model, connectionID: id)
            }
        }
        .alert("FactorVPN vollständig entfernen?", isPresented: $model.removalRequested) {
            Button("Entfernen", role: .destructive) { Task { await model.removeEverything() } }
            Button("Abbrechen", role: .cancel) {}
        } message: {
            Text("Trennt die Verbindung und löscht alle Verbindungen, Schlüsselbund-Einträge, die Systemkopien für On-Demand, die VPN-Konfiguration und die System Extension. Das gilt für alle Benutzer dieses Macs; andere Benutzer sollten ihre Verbindungen vorher in FactorVPN löschen, weil nur sie selbst an ihren Schlüsselbund kommen. Das Entfernen lässt sich nicht rückgängig machen.")
        }
        .alert("FactorVPN wurde entfernt", isPresented: $model.removalFinished) {
            Button("Beenden und im Finder zeigen") { model.quitAfterRemoval() }
        } message: {
            Text("Verbindungen, Schlüsselbund-Einträge, Systemkopien, VPN-Konfiguration und System Extension sind entfernt. Ziehen Sie FactorVPN jetzt aus dem Ordner „Programme“ in den Papierkorb. macOS löscht die letzten Dateien der System Extension beim nächsten Neustart.")
        }
        .alert(item: $model.message) { message in
            Alert(title: Text(message.title), message: Text(message.text))
        }
        .overlay {
            if model.isRemoving {
                ProgressView("FactorVPN wird entfernt …")
                    .padding(24)
                    .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 12))
            }
        }
        .onChange(of: model.showsSetup) { model.startUpdatesAfterSetup() }
        .task {
            #if DEBUG
            if AppModel.isUnitTestHost { return }
            #endif
            while !Task.isCancelled {
                await model.pollStatus()
                try? await Task.sleep(for: .seconds(1))
            }
        }
    }
}

/// Every function of the window and the menu bar has a menu command with a shortcut,
/// so all flows work by keyboard alone (SPEC 10, Etappe 5).
struct AppCommands: Commands {
    let model: AppModel
    @Environment(\.openWindow) private var openWindow

    private var selected: SavedConnection? { model.selectedConnection }

    var body: some Commands {
        CommandGroup(after: .appInfo) {
            Button("Nach Updates suchen …") { model.updates.checkNow() }
                .keyboardShortcut("u", modifiers: [.command])
                .disabled(!model.updates.canCheck && model.updates.pendingVersion == nil)
        }
        CommandGroup(replacing: .newItem) {
            Button("Profil importieren …") {
                openWindow(id: "main")
                model.sheet = .importProfile
            }
            .keyboardShortcut("o", modifiers: [.command])
            .disabled(model.showsSetup && !model.setupStepsDone)
        }
        CommandGroup(after: .textEditing) {
            Button("Verbindungen durchsuchen") {
                openWindow(id: "main")
                model.searchRequested = true
            }
            .keyboardShortcut("f", modifiers: [.command])
            .disabled(model.library.connections.count < MainView.searchThreshold)
        }
        CommandMenu("Verbindung") {
            Button("Verbinden") {
                if let id = selected?.id { Task { await model.connect(id) } }
            }
            .keyboardShortcut(.return, modifiers: [.command])
            .disabled(selected == nil || model.state(of: selected?.id ?? "").isUp)
            Button("Trennen") { model.disconnect() }
                .keyboardShortcut(.return, modifiers: [.command, .shift])
                .disabled(model.activeConnectionID == nil)
            Divider()
            Button("Bearbeiten …") {
                if let id = selected?.id { model.sheet = .edit(id) }
            }
            .keyboardShortcut("e", modifiers: [.command])
            .disabled(selected == nil)
            Button("Code kopieren") {
                if let id = selected?.id { Task { await model.copyCode(id) } }
            }
            .keyboardShortcut("c", modifiers: [.command, .shift])
            .disabled(selected?.settings.authMode.usesTOTP != true)
            Divider()
            Button("Löschen …") { model.deleteRequest = selected?.id }
                .keyboardShortcut(.delete, modifiers: [.command])
                .disabled(selected == nil)
        }
        CommandGroup(after: .help) {
            Divider()
            Button("FactorVPN vollständig entfernen …") {
                openWindow(id: "main")
                model.removalRequested = true
            }
            .keyboardShortcut(.delete, modifiers: [.command, .option, .shift])
            .disabled(model.isRemoving)
        }
        #if DEBUG
        CommandMenu("Debug") {
            Button("Extension aktivieren") { Task { await model.activateExtension() } }
            Button("Extension deaktivieren") { model.systemExtension.deactivate() }
            Divider()
            Button("XPC-Ping senden") { Task { await model.pingExtension() } }
        }
        #endif
    }
}

import SwiftUI
import UniformTypeIdentifiers

/// SPEC 8.2: connections with status on the left, details of the selection on the right.
struct MainView: View {
    @Bindable var model: AppModel
    @State private var search = ""
    @State private var confirmDelete: SavedConnection?
    @FocusState private var searchFocused: Bool
    @FocusState private var listFocused: Bool
    @Environment(\.openWindow) private var openWindow

    static let searchThreshold = 8

    private var filtered: [SavedConnection] {
        let all = model.library.connections
        guard !search.isEmpty else { return all }
        return all.filter { $0.name.localizedStandardContains(search) || ($0.settings.summary.primaryServer ?? "").localizedStandardContains(search) }
    }

    var body: some View {
        NavigationSplitView {
            sidebar
                .navigationSplitViewColumnWidth(min: 220, ideal: 260, max: 360)
        } detail: {
            // Above the details only: over the whole window the banner would cover the list.
            VStack(spacing: 0) {
                if model.extensionUpdate != .idle {
                    ExtensionUpdateBanner(model: model)
                } else if model.extensionReachable == false, !model.removalFinished {
                    ExtensionBanner(model: model)
                }
                detail
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        // Arrow keys should move through the connections right after launch.
        .initialFocus { listFocused = true }
        .toolbar {
            ToolbarItemGroup(placement: .primaryAction) {
                Button {
                    model.sheet = .importProfile
                } label: {
                    Label("Hinzufügen", systemImage: "plus")
                }
                .help("Profil importieren (⌘O)")
                Button {
                    if let id = model.selection { model.sheet = .edit(id) }
                } label: {
                    Label("Bearbeiten", systemImage: "pencil")
                }
                .help("Ausgewählte Verbindung bearbeiten (⌘E)")
                .disabled(model.selectedConnection == nil)
                Button {
                    openWindow(id: "log")
                } label: {
                    Label("Protokoll", systemImage: "list.bullet.rectangle")
                }
                .help("Protokoll anzeigen (⌘L)")
            }
        }
        .dropDestination(for: URL.self) { urls, _ in
            guard let url = urls.first else { return false }
            model.pendingImport = url
            model.sheet = .importProfile
            return true
        }
        .confirmationDialog(confirmDelete.map { String(localized: "„\($0.name)“ löschen?") } ?? "",
                            isPresented: Binding(get: { confirmDelete != nil }, set: { if !$0 { confirmDelete = nil } }),
                            presenting: confirmDelete) { connection in
            Button("Löschen", role: .destructive) { Task { await model.delete(connection.id) } }
            Button("Abbrechen", role: .cancel) {}
        } message: { _ in
            Text("Profil und Zugangsdaten werden aus dem Schlüsselbund entfernt.")
        }
        .onChange(of: model.deleteRequest) { _, request in
            if let request, let connection = model.library.connection(request) { confirmDelete = connection }
            model.deleteRequest = nil
        }
    }

    @ViewBuilder private var sidebar: some View {
        let list = List(selection: $model.selection) {
            ForEach(filtered) { connection in
                ConnectionRow(connection: connection, state: model.state(of: connection.id),
                              onDemand: model.onDemandIsOn(for: connection.id))
                    .tag(connection.id)
            }
            .onMove { model.library.move(from: $0, to: $1) }
        }
        .contextMenu(forSelectionType: String.self) { ids in
            if let id = ids.first {
                Button(model.state(of: id).isUp ? "Trennen" : "Verbinden") { Task { await model.toggle(id) } }
                Button("Bearbeiten …") { model.sheet = .edit(id) }
                if model.library.connection(id)?.settings.authMode.usesTOTP == true {
                    Button("Code kopieren") { Task { await model.copyCode(id) } }
                }
                Divider()
                Button("Löschen …", role: .destructive) { confirmDelete = model.library.connection(id) }
            }
        } primaryAction: { ids in
            if let id = ids.first { Task { await model.toggle(id) } }
        }
        .accessibilityLabel("Verbindungen")
        .focused($listFocused)
        .overlay {
            if model.library.connections.isEmpty {
                Text("Noch keine Verbindungen")
                    .foregroundStyle(.secondary)
            } else if filtered.isEmpty {
                ContentUnavailableView.search(text: search)
            }
        }
        if model.library.connections.count >= Self.searchThreshold {
            list.searchable(text: $search, placement: .sidebar, prompt: "Verbindungen durchsuchen")
                .searchFocused($searchFocused)
                .onChange(of: model.searchRequested, initial: true) { _, requested in
                    guard requested else { return }
                    searchFocused = true
                    model.searchRequested = false
                }
        } else {
            list
        }
    }

    @ViewBuilder private var detail: some View {
        if let connection = model.selectedConnection {
            ConnectionDetailView(model: model, connection: connection)
        } else if model.library.connections.isEmpty {
            EmptyStateView(model: model)
        } else {
            ContentUnavailableView("Keine Verbindung ausgewählt", systemImage: "sidebar.left",
                                   description: Text("Wählen Sie links eine Verbindung."))
        }
    }
}

struct ConnectionRow: View {
    let connection: SavedConnection
    let state: ConnectionState
    let onDemand: Bool

    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: connection.settings.symbol)
                .font(.title3)
                .frame(width: 26)
                .foregroundStyle(.secondary)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(connection.name)
                    .lineLimit(1)
                HStack(spacing: 4) {
                    ConnectionStateLabel(state: state)
                    if onDemand {
                        Text("· On-Demand")
                    }
                }
                .font(.caption)
                .foregroundStyle(.secondary)
            }
        }
        .padding(.vertical, 2)
        .accessibilityElement(children: .combine)
    }
}

struct EmptyStateView: View {
    let model: AppModel
    @State private var isTargeted = false

    var body: some View {
        VStack(spacing: 20) {
            ContentUnavailableView {
                Label("Noch keine Verbindung", systemImage: "network.badge.shield.half.filled")
            } description: {
                Text("Importieren Sie ein OpenVPN-Profil (.ovpn, .conf) oder den Export Ihrer Firewall (.zip, .tgz).")
            } actions: {
                Button("Profil importieren …") { model.sheet = .importProfile }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)
            }
            DropZone(isTargeted: isTargeted)
                .frame(maxWidth: 360, maxHeight: 140)
        }
        .padding(32)
        .dropDestination(for: URL.self) { urls, _ in
            guard let url = urls.first else { return false }
            model.pendingImport = url
            model.sheet = .importProfile
            return true
        } isTargeted: { isTargeted = $0 }
    }
}

struct DropZone: View {
    let isTargeted: Bool

    var body: some View {
        RoundedRectangle(cornerRadius: 14)
            .strokeBorder(style: StrokeStyle(lineWidth: 2, dash: [7, 5]))
            .foregroundStyle(isTargeted ? AnyShapeStyle(.tint) : AnyShapeStyle(.tertiary))
            .overlay {
                Label("Datei hierher ziehen", systemImage: "arrow.down.doc")
                    .foregroundStyle(isTargeted ? .primary : .secondary)
            }
            .accessibilityElement(children: .combine)
            .accessibilityLabel("Ablagefläche für Profile")
    }
}

/// After setup, the extension of this build may still be missing (new build, removed by the user).
struct ExtensionBanner: View {
    let model: AppModel
    @State private var working = false

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: "exclamationmark.triangle.fill")
                .foregroundStyle(.orange)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text("Die System Extension antwortet nicht.")
                    .font(.headline)
                Text(model.systemExtension.state == .needsApproval
                     ? String(localized: "Bitte in den Systemeinstellungen unter „Anmeldeobjekte & Erweiterungen“ erlauben.")
                     : String(localized: "Ohne sie lässt sich nicht verbinden. Aktivieren ersetzt eine ältere Fassung."))
                    .font(.callout)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            if model.systemExtension.state == .needsApproval {
                Button("Systemeinstellungen öffnen") { model.openExtensionSettings() }
            }
            Button("Aktivieren") {
                working = true
                Task {
                    await model.activateExtension()
                    working = false
                }
            }
            .disabled(working)
        }
        .padding(12)
        .background(.bar)
    }
}

/// SPEC 12.2: the app is updated, its extension not yet.
struct ExtensionUpdateBanner: View {
    let model: AppModel
    @State private var asksToInterrupt = false
    @State private var working = false

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: needsAttention ? "exclamationmark.triangle.fill" : "arrow.triangle.2.circlepath")
                .foregroundStyle(needsAttention ? AnyShapeStyle(.orange) : AnyShapeStyle(.tint))
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(.headline)
                Text(detail).font(.callout).foregroundStyle(.secondary)
            }
            Spacer()
            switch model.extensionUpdate {
            case .needsInterruption:
                Button("Update abschließen …") { asksToInterrupt = true }
                    .disabled(working)
            case .restartMac:
                Button("Erneut versuchen") { run { await model.reconcileExtension() } }
                    .disabled(working)
            case .appReplaced:
                Button("FactorVPN neu starten") { model.relaunch() }
            case .replacing:
                ProgressView().controlSize(.small)
            default:
                EmptyView()
            }
        }
        .padding(12)
        .background(.bar)
        .confirmationDialog("Verbindung kurz unterbrechen?", isPresented: $asksToInterrupt) {
            Button("Unterbrechen und Update abschließen") { run { await model.finishUpdateInterruptingTunnel() } }
            Button("Später", role: .cancel) {}
        } message: {
            Text("FactorVPN hält On-Demand an, trennt, tauscht die System Extension aus und schaltet On-Demand wieder ein. In dieser Zeit läuft der Datenverkehr nicht durch das VPN.")
        }
    }

    private func run(_ action: @escaping () async -> Void) {
        working = true
        Task {
            await action()
            working = false
        }
    }

    private var needsAttention: Bool {
        switch model.extensionUpdate {
        case .restartMac, .appReplaced, .newerActive, .needsInterruption: true
        default: false
        }
    }

    private var title: LocalizedStringKey {
        switch model.extensionUpdate {
        case .replacing: "Update wird abgeschlossen …"
        case .restartMac: "Bitte den Mac neu starten"
        case .appReplaced: "FactorVPN wurde aktualisiert"
        case .newerActive: "Eine neuere Fassung ist aktiv"
        default: "Update noch nicht abgeschlossen"
        }
    }

    private var detail: LocalizedStringKey {
        switch model.extensionUpdate {
        case .idle: ""
        case .waitingForDisconnect:
            "Die Verbindung läuft mit der bisherigen Erweiterung weiter. Nach dem Trennen tauscht FactorVPN sie aus. Bis dahin fehlen hier Dauer, Adressen und Datenmenge."
        case .needsInterruption:
            "On-Demand hält die Verbindung mit der bisherigen Erweiterung aufrecht. Zum Austauschen muss sie kurz unterbrochen werden."
        case .waitingForOtherUser:
            "Ein anderer Benutzer dieses Macs verwendet FactorVPN noch mit der bisherigen Erweiterung. Sie wird ausgetauscht, sobald seine Verbindung beendet ist."
        case .replacing:
            "Die System Extension wird ausgetauscht."
        case .restartMac:
            "macOS hat die neue Erweiterung übernommen, sie antwortet aber noch nicht. Das ist ein bekanntes Problem von macOS; nach einem Neustart funktioniert FactorVPN wieder."
        case .newerActive:
            "Auf diesem Mac läuft bereits eine neuere System Extension als die dieser App. Bitte laden Sie die aktuelle Fassung von FactorVPN."
        case .appReplaced:
            "Eine neue Fassung wurde installiert, während diese noch lief. Nach einem Neustart von FactorVPN geht es weiter; eine bestehende Verbindung bleibt."
        }
    }
}

#Preview("Liste – hell") {
    MainView(model: .simulation(connections: 3, connectedIndex: 0))
        .frame(width: 900, height: 560)
        .preferredColorScheme(.light)
}

#Preview("Liste – dunkel") {
    MainView(model: .simulation(connections: 9, connectedIndex: 0))
        .frame(width: 900, height: 560)
        .preferredColorScheme(.dark)
}

#Preview("Update offen – hell") {
    let model = AppModel.simulation(connections: 3, connectedIndex: 0)
    model.simulateExtensionUpdate(.waitingForDisconnect)
    return MainView(model: model)
        .frame(width: 900, height: 560)
        .preferredColorScheme(.light)
}

#Preview("Update offen – dunkel") {
    let model = AppModel.simulation(connections: 3, connectedIndex: 0)
    model.simulateExtensionUpdate(.needsInterruption)
    return MainView(model: model)
        .frame(width: 900, height: 560)
        .preferredColorScheme(.dark)
}

#Preview("Leer – hell") {
    MainView(model: .simulation(connections: 0))
        .frame(width: 900, height: 560)
        .preferredColorScheme(.light)
}

#Preview("Leer – dunkel") {
    MainView(model: .simulation(connections: 0))
        .frame(width: 900, height: 560)
        .preferredColorScheme(.dark)
}

#Preview("Anderer Benutzer verbunden – hell") {
    let model = AppModel.simulation(connections: 3)
    model.vpn.simulateOtherUserTunnel()
    return MainView(model: model)
        .frame(width: 900, height: 560)
        .preferredColorScheme(.light)
}

#Preview("Anderer Benutzer verbunden – dunkel") {
    let model = AppModel.simulation(connections: 3)
    model.vpn.simulateOtherUserTunnel()
    return MainView(model: model)
        .frame(width: 900, height: 560)
        .preferredColorScheme(.dark)
}

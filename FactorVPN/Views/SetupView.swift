import AppKit
import SwiftUI

/// SPEC 8.3: first launch, each step with a short explanation and visible state; rejected,
/// pending and restart-requiring states are shown and can be resumed later.
struct SetupView: View {
    let model: AppModel
    @State private var working = false

    enum Step: Int, CaseIterable { case location, systemExtension, configuration, profile }

    private var current: Step {
        if model.location != .applications { return .location }
        if !model.extensionReady { return .systemExtension }
        if model.vpn.configurationState != .installed { return .configuration }
        return .profile
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 22) {
                VStack(alignment: .leading, spacing: 6) {
                    Text("FactorVPN einrichten")
                        .font(.largeTitle.bold())
                        .accessibilityAddTraits(.isHeader)
                    Text("Vier Schritte, dann ist FactorVPN bereit. Sie können jederzeit abbrechen und später weitermachen.")
                        .foregroundStyle(.secondary)
                }
                ForEach(Step.allCases, id: \.self) { step in
                    SetupStepRow(number: step.rawValue + 1, title: title(step), detail: detail(step),
                                 state: state(of: step), isCurrent: step == current) {
                        actions(for: step)
                    }
                }
            }
            .padding(32)
            .frame(maxWidth: 680, alignment: .leading)
            .frame(maxWidth: .infinity)
        }
        .task { await model.checkExtension() }
    }

    // MARK: - Content

    private func title(_ step: Step) -> String {
        switch step {
        case .location: String(localized: "Aus dem Ordner „Programme“ starten")
        case .systemExtension: String(localized: "System Extension aktivieren")
        case .configuration: String(localized: "VPN-Konfiguration erlauben")
        case .profile: String(localized: "Erstes Profil importieren")
        }
    }

    private func detail(_ step: Step) -> String {
        switch step {
        case .location:
            String(localized: "macOS lädt die Netzwerk-Erweiterung nur aus dem Ordner „Programme“. Ziehen Sie FactorVPN dorthin und starten Sie es von dort neu.")
        case .systemExtension:
            String(localized: "Die Erweiterung baut den Tunnel auf. macOS fragt einmal nach Ihrer Freigabe in den Systemeinstellungen unter „Allgemein > Anmeldeobjekte & Erweiterungen“.")
        case .configuration:
            String(localized: "macOS fragt, ob FactorVPN VPN-Konfigurationen hinzufügen darf. Bitte mit „Erlauben“ bestätigen.")
        case .profile:
            String(localized: "Ein OpenVPN-Profil (.ovpn, .conf) oder der Export Ihrer Firewall (.zip, .tgz).")
        }
    }

    private func state(of step: Step) -> SetupStepState {
        switch step {
        case .location:
            switch model.location {
            case .applications: return .done(String(localized: "Startet aus „Programme“"))
            case .translocated: return .problem(String(localized: "Gestartet aus einem Download- oder Image-Ordner (App Translocation)"))
            case .elsewhere(let folder): return .problem(String(localized: "Gestartet aus \(folder)"))
            }
        case .systemExtension:
            if model.extensionReady { return .done(String(localized: "Aktiv und erreichbar")) }
            switch model.systemExtension.state {
            case .requesting: return .waiting(String(localized: "Anfrage läuft …"))
            case .needsApproval: return .waiting(String(localized: "Wartet auf Ihre Freigabe in den Systemeinstellungen"))
            case .willCompleteAfterReboot: return .problem(String(localized: "Wird nach einem Neustart wirksam. Bitte den Mac neu starten und FactorVPN wieder öffnen."))
            case .failed(let reason): return .problem(String(localized: "Abgelehnt oder fehlgeschlagen: \(reason)"))
            case .active: return .waiting(String(localized: "Aktiv, antwortet aber noch nicht …"))
            default: return model.location == .applications ? .open : .blocked
            }
        case .configuration:
            switch model.vpn.configurationState {
            case .installed: return .done(String(localized: "Erlaubt"))
            case .failed(let reason): return .problem(String(localized: "Nicht erlaubt: \(reason)"))
            default: return model.extensionReady ? .open : .blocked
            }
        case .profile:
            if !model.library.connections.isEmpty {
                return .done(String(localized: "\(model.library.connections.count) Verbindung(en)"))
            }
            return model.setupStepsDone ? .open : .blocked
        }
    }

    @ViewBuilder private func actions(for step: Step) -> some View {
        let isCurrent = step == current
        switch step {
        case .location:
            if model.location != .applications {
                Button("Im Finder zeigen") {
                    NSWorkspace.shared.activateFileViewerSelecting([Bundle.main.bundleURL])
                }
                .keyboardShortcut(isCurrent ? .defaultAction : nil)
                Button("Ordner „Programme“ öffnen") {
                    NSWorkspace.shared.open(URL(filePath: "/Applications"))
                }
            }
        case .systemExtension:
            if !model.extensionReady {
                Button(model.systemExtension.state == .needsApproval ? "Erneut anfragen" : "Aktivieren") {
                    working = true
                    Task {
                        await model.activateExtension()
                        working = false
                    }
                }
                .keyboardShortcut(isCurrent ? .defaultAction : nil)
                .disabled(!isCurrent || working)
                Button("Systemeinstellungen öffnen") { model.openExtensionSettings() }
                    .disabled(!isCurrent)
            }
        case .configuration:
            if model.vpn.configurationState != .installed {
                Button("Erlauben …") {
                    working = true
                    Task {
                        await model.installConfiguration()
                        working = false
                    }
                }
                .keyboardShortcut(isCurrent ? .defaultAction : nil)
                .disabled(!isCurrent || working)
            }
        case .profile:
            if model.library.connections.isEmpty {
                Button("Profil importieren …") { model.sheet = .importProfile }
                    .keyboardShortcut(isCurrent ? .defaultAction : nil)
                    .disabled(!isCurrent)
                Button("Später") { model.appSettings.setupCompleted = true }
                    .disabled(!isCurrent)
            } else {
                Button("Fertig") { model.appSettings.setupCompleted = true }
                    .keyboardShortcut(.defaultAction)
                    .disabled(!model.setupStepsDone)
            }
        }
    }
}

enum SetupStepState: Equatable {
    case blocked
    case open
    case waiting(String)
    case done(String)
    case problem(String)
}

struct SetupStepRow<Actions: View>: View {
    typealias State = SetupStepState

    let number: Int
    let title: String
    let detail: String
    let state: State
    let isCurrent: Bool
    @ViewBuilder var actions: Actions

    var body: some View {
        HStack(alignment: .top, spacing: 14) {
            badge
                .frame(width: 30, height: 30)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 6) {
                Text(title)
                    .font(.headline)
                Text(detail)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                statusLabel
                HStack { actions }
                    .padding(.top, 2)
            }
            Spacer(minLength: 0)
        }
        .padding(16)
        .background(.background.secondary, in: RoundedRectangle(cornerRadius: 12))
        .overlay {
            if isCurrent {
                RoundedRectangle(cornerRadius: 12).strokeBorder(.tint, lineWidth: 2)
            }
        }
        .opacity(state == .blocked ? 0.6 : 1)
        .accessibilityElement(children: .contain)
        .accessibilityLabel(String(localized: "Schritt \(number): \(title)"))
    }

    @ViewBuilder private var badge: some View {
        switch state {
        case .done:
            Image(systemName: "checkmark.circle.fill").font(.title).foregroundStyle(.green)
        case .problem:
            Image(systemName: "exclamationmark.triangle.fill").font(.title).foregroundStyle(.orange)
        case .waiting:
            ProgressView().controlSize(.small)
        case .blocked, .open:
            Image(systemName: "\(number).circle").font(.title).foregroundStyle(isCurrent ? AnyShapeStyle(.tint) : AnyShapeStyle(.secondary))
        }
    }

    @ViewBuilder private var statusLabel: some View {
        switch state {
        case .done(let text): Label(text, systemImage: "checkmark").foregroundStyle(.green)
        case .problem(let text): Label(text, systemImage: "exclamationmark.triangle").foregroundStyle(.orange)
        case .waiting(let text): Label(text, systemImage: "hourglass").foregroundStyle(.secondary)
        case .open: Label("Bereit", systemImage: "arrow.right.circle").foregroundStyle(.secondary)
        case .blocked: Label("Erst nach dem vorigen Schritt", systemImage: "lock").foregroundStyle(.secondary)
        }
    }
}

#Preview("Einrichtung – hell") {
    SetupView(model: .simulation(connections: 0, setupCompleted: false, freshSetup: true))
        .frame(width: 720, height: 720)
        .preferredColorScheme(.light)
}

#Preview("Einrichtung – dunkel") {
    SetupView(model: .simulation(connections: 0, setupCompleted: false, freshSetup: true))
        .frame(width: 720, height: 720)
        .preferredColorScheme(.dark)
}

#Preview("Letzter Schritt – hell") {
    SetupView(model: .simulation(connections: 0, setupCompleted: false))
        .frame(width: 720, height: 720)
        .preferredColorScheme(.light)
}

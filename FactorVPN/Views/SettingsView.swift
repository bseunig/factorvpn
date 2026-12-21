import ServiceManagement
import SwiftUI

/// SPEC 8.6. All changes are protected by "Änderungen schützen" (SPEC 5.3).
struct SettingsView: View {
    let model: AppModel

    var body: some View {
        TabView {
            Tab("Allgemein", systemImage: "gearshape") { GeneralSettings(model: model) }
            Tab("Updates", systemImage: "arrow.triangle.2.circlepath") { UpdateSettings(model: model) }
            Tab("Verbindung", systemImage: "network") { ConnectionSettingsPane(model: model) }
            Tab("Sicherheit", systemImage: "lock.shield") { SecuritySettings(model: model) }
            Tab("Erweitert", systemImage: "wrench.and.screwdriver") { AdvancedSettings(model: model) }
        }
        .frame(width: 560)
        .frame(minHeight: 420)
    }
}

/// Shown above locked panes; the controls stay disabled until the user unlocks.
private struct LockBar: View {
    let model: AppModel

    var body: some View {
        if !model.settingsGuard.isUnlocked {
            HStack {
                Label("Änderungen sind geschützt.", systemImage: "lock.fill")
                Spacer()
                Button("Entsperren …") {
                    Task { _ = await model.settingsGuard.authorize(reason: String(localized: "Einstellungen ändern")) }
                }
            }
            .padding(10)
            .background(.background.secondary, in: RoundedRectangle(cornerRadius: 8))
        }
    }
}

private struct Pane<Content: View>: View {
    let model: AppModel
    @ViewBuilder var content: Content

    var body: some View {
        Form {
            LockBar(model: model)
            Group { content }
                .disabled(!model.settingsGuard.isUnlocked)
        }
        .formStyle(.grouped)
        .onChange(of: model.appSettings.sessionOptions) { Task { await model.settingsChanged() } }
    }
}

private struct GeneralSettings: View {
    @Bindable var model: AppModel
    @State private var notificationsAllowed: Bool?

    var body: some View {
        Pane(model: model) {
            Section {
                Toggle("Bei der Anmeldung starten", isOn: Binding(
                    get: { model.loginItemStatus == .enabled || model.loginItemStatus == .requiresApproval },
                    set: { value in Task { await model.setLaunchAtLogin(value) } }))
                if model.loginItemStatus == .requiresApproval {
                    LabeledContent("Wartet auf Freigabe") {
                        Button("Systemeinstellungen öffnen") { SMAppService.openSystemSettingsLoginItems() }
                    }
                }
                Toggle("Symbol in der Menüleiste", isOn: Bindable(model.appSettings).showMenuBarIcon)
                    .disabled(!model.appSettings.showDockIcon)
                Toggle("Symbol im Dock", isOn: Bindable(model.appSettings).showDockIcon)
                    .disabled(!model.appSettings.showMenuBarIcon)
                    .onChange(of: model.appSettings.showDockIcon) { model.applyDockIcon() }
                Text("Eines der beiden Symbole bleibt immer sichtbar.")
                    .font(.callout).foregroundStyle(.secondary)
                Toggle("Mitteilungen", isOn: Bindable(model.appSettings).notifications)
                    .onChange(of: model.appSettings.notifications) { _, on in
                        if on { Task { notificationsAllowed = await Notifier.requestAuthorization() } }
                    }
                if notificationsAllowed == false {
                    Text("Mitteilungen sind in den Systemeinstellungen für FactorVPN ausgeschaltet.")
                        .font(.callout).foregroundStyle(.orange)
                }
                Toggle("Beim Start verbinden", isOn: Bindable(model.appSettings).connectAtLaunch)
                Text("Verbindet die zuletzt benutzte Verbindung, wenn FactorVPN startet.")
                    .font(.callout).foregroundStyle(.secondary)
            }
        }
        .onAppear { model.refreshLoginItem() }
    }
}

private struct UpdateSettings: View {
    @Bindable var model: AppModel

    var body: some View {
        Pane(model: model) {
            Section {
                Toggle("Automatisch nach Updates suchen", isOn: Bindable(model.appSettings).checkForUpdates)
                Toggle("Updates automatisch laden und installieren", isOn: Bindable(model.appSettings).installUpdates)
                    .disabled(!model.appSettings.checkForUpdates)
                LabeledContent("Version") {
                    Text("\(Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "?") (\(model.appBuild))")
                }
                Button("Jetzt suchen") {}
                    .disabled(true)
                Text("Die Update-Funktion folgt mit der ersten veröffentlichten Fassung; die Einstellungen werden schon gespeichert.")
                    .font(.callout).foregroundStyle(.secondary)
            }
        }
    }
}

private struct ConnectionSettingsPane: View {
    @Bindable var model: AppModel

    var body: some View {
        Pane(model: model) {
            Section {
                Toggle("Automatisch neu verbinden", isOn: Bindable(model.appSettings).reconnectAutomatically)
                Text("Nach Abbruch, Netzwechsel und Ruhezustand. Aus: Die Verbindung endet bei einer Unterbrechung.")
                    .font(.callout).foregroundStyle(.secondary)
                Toggle("Beim Ruhezustand trennen", isOn: Bindable(model.appSettings).disconnectOnSleep)
                Picker("Nach dem Ruhezustand", selection: Bindable(model.appSettings).afterSleep) {
                    ForEach(AppSettings.SleepBehavior.allCases, id: \.self) { Text($0.text).tag($0) }
                }
                .disabled(!model.appSettings.disconnectOnSleep)
                Toggle("Beim Abmelden trennen", isOn: Bindable(model.appSettings).disconnectOnLogout)
                Picker("Zeitlimit für den Aufbau", selection: Bindable(model.appSettings).connectTimeout) {
                    ForEach(AppSettings.timeoutChoices, id: \.self) { Text(String(localized: "\($0) s")).tag($0) }
                }
            }
            Section {
                Toggle("Datenverkehr außerhalb des VPN blockieren", isOn: Bindable(model.appSettings).blockOutsideTunnel)
                Text("Solange die Verbindung besteht, geht fast aller Verkehr durch den Tunnel, auch der von Programmen mit eigenen Routen.")
                    .font(.callout).foregroundStyle(.secondary)
                Toggle("Lokales Netz erlauben", isOn: Bindable(model.appSettings).allowLocalNetwork)
                    .disabled(!model.appSettings.blockOutsideTunnel)
                Text("Drucker, AirPlay und AirDrop bleiben erreichbar. Wirkt nur zusammen mit der Sperre darüber.")
                    .font(.callout).foregroundStyle(.secondary)
            }
        }
        .onChange(of: model.protocolOptions) { Task { await model.settingsChanged() } }
    }
}

private struct SecuritySettings: View {
    @Bindable var model: AppModel

    var body: some View {
        Form {
            Section {
                Toggle("Änderungen schützen", isOn: Binding(
                    get: { model.settingsGuard.isProtected },
                    set: { value in Task { await model.settingsGuard.setProtected(value) } }))
                Picker("Freigabe gilt", selection: Binding(
                    get: { model.settingsGuard.unlockDuration },
                    set: { value in Task { await model.settingsGuard.setUnlockDuration(value) } })) {
                    ForEach(SettingsGuard.UnlockDuration.allCases, id: \.self) { Text($0.text).tag($0) }
                }
                .disabled(!model.settingsGuard.isProtected)
                LabeledContent("Zustand") {
                    Label(model.settingsGuard.isUnlocked ? String(localized: "Freigegeben") : String(localized: "Gesperrt"),
                          systemImage: model.settingsGuard.isUnlocked ? "lock.open" : "lock.fill")
                }
                if model.settingsGuard.isUnlocked, model.settingsGuard.isProtected {
                    Button("Jetzt sperren") { model.settingsGuard.lock(reason: "Benutzer") }
                }
            } footer: {
                Text(SecuritySettings.limitText)
                    .font(.callout).foregroundStyle(.secondary)
            }
            Section {
                LockBar(model: model)
                Picker("Standardstufe für neue Verbindungen", selection: Bindable(model.appSettings).defaultPolicy) {
                    ForEach(CredentialPolicy.allCases, id: \.self) { Text($0.text).tag($0) }
                }
                .disabled(!model.settingsGuard.isUnlocked)
                Text(model.appSettings.defaultPolicy.explanation)
                    .font(.callout).foregroundStyle(.secondary)
            }
        }
        .formStyle(.grouped)
    }

    /// SPEC 5.3: the limit of this protection, said plainly.
    static let limitText = String(localized: "„Änderungen schützen“ verlangt Touch ID oder Ihr Passwort für Einstellungen sowie zum Hinzufügen, Bearbeiten und Löschen von Verbindungen. Das schützt die Oberfläche: Einfache Einstellungswerte kann ein anderes Programm desselben Benutzers ändern, und die VPN-Konfiguration lässt sich in den Systemeinstellungen löschen. Passwort und TOTP-Secret schützt der Zugriffsschutz ihres Schlüsselbund-Eintrags; daher ergibt sich die Abfragestufe einer Verbindung aus diesem Eintrag.")
}

private struct AdvancedSettings: View {
    @Bindable var model: AppModel
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        Pane(model: model) {
            Section {
                Picker("Protokollstufe", selection: Bindable(model.appSettings).logLevel) {
                    ForEach(AppSettings.LogLevel.allCases, id: \.self) { Text($0.text).tag($0) }
                }
                Text("Passwörter, Codes, Secrets, Tokens und Schlüssel werden in keiner Stufe protokolliert. Ausführlich gilt ab der nächsten Verbindung.")
                    .font(.callout).foregroundStyle(.secondary)
                Button("Protokoll anzeigen und exportieren …") { openWindow(id: "log") }
            }
            Section("Lizenzen") {
                ForEach(License.all) { license in
                    LabeledContent(license.component, value: license.name)
                }
            }
        }
    }
}

struct License: Identifiable {
    var component: String
    var name: String
    var id: String { component }

    static let all = [
        License(component: "OpenVPN 3 Core 3.11.8", name: "MPL 2.0"),
        License(component: "OpenSSL 3.5", name: "Apache 2.0"),
        License(component: "asio 1.24", name: "Boost Software License 1.0"),
    ]
}

#Preview("Einstellungen – hell") {
    SettingsView(model: .simulation())
        .preferredColorScheme(.light)
}

#Preview("Einstellungen – dunkel") {
    SettingsView(model: .simulation())
        .preferredColorScheme(.dark)
}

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
        .onChange(of: changeableSettings) { model.settingsGuard.endOneChange() }
        .onDisappear { model.settingsGuard.endOneChange() }
    }

    /// Everything the protected panes can change except "Bei der Anmeldung starten" (AppModel.setLaunchAtLogin).
    private var changeableSettings: [AnyHashable] {
        let settings = model.appSettings
        return [settings.showMenuBarIcon, settings.showDockIcon, settings.notifications, settings.connectAtLaunch,
                settings.reconnectAutomatically, settings.disconnectOnSleep, settings.afterSleep, settings.disconnectOnLogout,
                settings.connectTimeout, settings.blockOutsideTunnel, settings.allowLocalNetwork, settings.defaultPolicy,
                settings.logLevel, model.updates.automaticallyChecks, model.updates.automaticallyInstalls]
    }
}

/// Shown above locked panes; the controls stay disabled until the user unlocks.
private struct LockBar: View {
    let model: AppModel

    var body: some View {
        if model.settingsGuard.allowsOneChange {
            Label("Für eine Änderung freigegeben.", systemImage: "lock.open")
                .padding(10)
        } else if !model.settingsGuard.isUnlocked {
            HStack {
                Label("Änderungen sind geschützt.", systemImage: "lock.fill")
                Spacer()
                Button("Entsperren …") {
                    Task { await model.settingsGuard.unlockSettings(reason: String(localized: "Einstellungen ändern")) }
                }
            }
            .padding(10)
            .background(.background.secondary, in: RoundedRectangle(cornerRadius: 8))
        }
    }
}

private struct Pane<Content: View, Unprotected: View>: View {
    let model: AppModel
    @ViewBuilder var content: Content
    /// Stays usable while the settings are locked (license texts).
    @ViewBuilder var unprotected: Unprotected

    var body: some View {
        Form {
            LockBar(model: model)
            Group { content }
                .disabled(!model.settingsGuard.allowsSettingsChange)
            unprotected
        }
        .formStyle(.grouped)
        .onChange(of: model.appSettings.sessionOptions) { Task { await model.settingsChanged() } }
    }
}

extension Pane where Unprotected == EmptyView {
    init(model: AppModel, @ViewBuilder content: () -> Content) {
        self.init(model: model, content: content, unprotected: { EmptyView() })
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
    let model: AppModel

    var body: some View {
        Pane(model: model) {
            Section {
                Toggle("Automatisch nach Updates suchen", isOn: Bindable(model.updates).automaticallyChecks)
                Toggle("Updates automatisch laden und installieren", isOn: Bindable(model.updates).automaticallyInstalls)
                    .disabled(!model.updates.automaticallyChecks)
                Text("Für ein Update trennt FactorVPN nie eine laufende Verbindung. Installiert wird nach dem Trennen oder beim Beenden.")
                    .font(.callout).foregroundStyle(.secondary)
            }
        } unprotected: {
            Section {
                LabeledContent("Version") {
                    Text("\(Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "?") (\(model.appBuild))")
                }
                if let version = model.updates.pendingVersion {
                    LabeledContent("Update \(version) ist geladen") {
                        Button("Installieren und neu starten") { model.updates.installNow() }
                    }
                } else {
                    LabeledContent("Zuletzt gesucht") {
                        if let date = model.updates.lastCheck {
                            Text(date, format: .dateTime.day().month().year().hour().minute())
                        } else {
                            Text("Noch nie")
                        }
                    }
                    Button("Jetzt suchen") { model.updates.checkNow() }
                        .disabled(!model.updates.canCheck)
                }
                Text("Dabei werden keine Nutzungsdaten übertragen.")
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
                Text("Gilt ab der nächsten Verbindung auch, wenn FactorVPN beendet ist. Beim schnellen Benutzerwechsel und mit On-Demand bleibt der Tunnel für den ganzen Mac bestehen.")
                    .font(.callout).foregroundStyle(.secondary)
                Picker("Zeitlimit für den Aufbau", selection: Bindable(model.appSettings).connectTimeout) {
                    ForEach(AppSettings.timeoutChoices, id: \.self) { Text(String(localized: "\($0) s")).tag($0) }
                }
            }
            Section {
                Toggle("Datenverkehr außerhalb des VPN blockieren", isOn: Bindable(model.appSettings).blockOutsideTunnel)
                Text("Solange die Verbindung besteht, geht fast aller Verkehr durch den Tunnel, auch der von Programmen mit eigenen Routen.")
                    .font(.callout).foregroundStyle(.secondary)
                Toggle("Lokales Netz erlauben", isOn: Bindable(model.appSettings).allowLocalNetwork)
                Text("Drucker, AirPlay und AirDrop bleiben erreichbar, auch wenn aller Verkehr durch das VPN geht.")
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
                    Label(model.settingsGuard.allowsSettingsChange ? String(localized: "Freigegeben") : String(localized: "Gesperrt"),
                          systemImage: model.settingsGuard.allowsSettingsChange ? "lock.open" : "lock.fill")
                }
                if model.settingsGuard.allowsSettingsChange, model.settingsGuard.isProtected {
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
                .disabled(!model.settingsGuard.allowsSettingsChange)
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
        } unprotected: {
            LicensesSection()
        }
    }
}

#Preview("Einstellungen – hell") {
    SettingsView(model: .simulation())
        .preferredColorScheme(.light)
}

#Preview("Einstellungen – dunkel") {
    SettingsView(model: .simulation())
        .preferredColorScheme(.dark)
}

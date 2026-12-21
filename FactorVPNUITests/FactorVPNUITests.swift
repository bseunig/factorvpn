import AppKit
import Foundation
import Testing
import XCUIAutomation

/// Acceptance of stage 5: every flow by keyboard alone. The app runs in simulation
/// (no extension, no keychain, no VPN configuration). Actions are keystrokes only;
/// the accessibility tree is only read to check the result.
@MainActor
@Suite(.serialized)
struct KeyboardFlowTests {
    static let fixtures = URL(filePath: #filePath).deletingLastPathComponent().appending(path: "Fixtures")

    private func launch(connections: Int, freshSetup: Bool = false) -> XCUIApplication {
        let app = XCUIApplication()
        app.launchArguments = ["-FactorVPNSimulation", "YES", "-FactorVPNSimulationConnections", "\(connections)",
                               "-FactorVPNSimulationFreshSetup", freshSetup ? "YES" : "NO",
                               "-ApplePersistenceIgnoreState", "YES",
                               "-AppleLanguages", "(de)", "-AppleLocale", "de_DE"]
        app.launch()
        app.activate()
        return app
    }

    private func element(_ app: XCUIApplication, containing text: String) -> XCUIElement {
        app.descendants(matching: .any)
            .matching(NSPredicate(format: "label CONTAINS %@ OR title CONTAINS %@ OR value CONTAINS %@", text, text, text))
            .firstMatch
    }

    @discardableResult
    private func expectVisible(_ app: XCUIApplication, _ text: String, timeout: Double = 8,
                               sourceLocation: SourceLocation = #_sourceLocation) -> Bool {
        let found = element(app, containing: text).waitForExistence(timeout: timeout)
        #expect(found, "„\(text)“ nicht gefunden", sourceLocation: sourceLocation)
        if !found {
            print("UITREE-BEGIN \(text)\n\(app.debugDescription)\nUITREE-END")
        }
        return found
    }

    private func expectGone(_ app: XCUIApplication, _ text: String, timeout: Double = 8,
                            sourceLocation: SourceLocation = #_sourceLocation) {
        let gone = element(app, containing: text).waitForNonExistence(timeout: timeout)
        #expect(gone, "„\(text)“ ist noch da", sourceLocation: sourceLocation)
        if !gone {
            print("UITREE-BEGIN \(text)\n\(app.debugDescription)\nUITREE-END")
        }
    }

    /// The open panel by keyboard: ⇧⌘G, path, Return to go there, Return to open.
    private func choose(_ app: XCUIApplication, file: URL) {
        sleep(1)
        app.typeKey("g", modifierFlags: [.command, .shift])
        sleep(1)
        app.typeText(file.path(percentEncoded: false))
        app.typeKey(.return, modifierFlags: [])
        sleep(1)
        app.typeKey(.return, modifierFlags: [])
    }

    @Test func setupImportConnectEditAndDeleteByKeyboard() throws {
        let app = launch(connections: 0, freshSetup: true)
        defer { app.terminate() }
        try #require(expectVisible(app, "FactorVPN einrichten"))

        // Step 2 and 3: the current step's button is the default button.
        app.typeKey(.return, modifierFlags: [])
        expectVisible(app, "Aktiv und erreichbar")
        app.typeKey(.return, modifierFlags: [])
        expectVisible(app, "Erlaubt")

        // Step 4: import a valid profile.
        app.typeKey(.return, modifierFlags: [])
        expectVisible(app, "Ablagefläche für Profile")
        app.typeKey(.return, modifierFlags: [])
        choose(app, file: Self.fixtures.appending(path: "ui-good.ovpn"))
        try #require(expectVisible(app, "Profil geprüft", timeout: 15))
        expectVisible(app, "vpn.example.net:443 (TCP)")
        app.typeKey(.return, modifierFlags: [])

        // Credentials: the user name has focus; Tab moves to password and TOTP secret.
        try #require(expectVisible(app, "Benutzername"))
        app.typeText("alice")
        app.typeKey(.tab, modifierFlags: [])
        app.typeText("nur-ein-test")
        app.typeKey(.tab, modifierFlags: [])
        app.typeText("JBSWY3DPEHPK3PXP")
        expectVisible(app, "Aktueller Code")
        app.typeKey(.return, modifierFlags: [])

        // Main window with the new connection selected.
        try #require(expectVisible(app, "ui-good", timeout: 10))
        expectGone(app, "FactorVPN einrichten")

        app.typeKey(.return, modifierFlags: [.command])
        expectVisible(app, "TLS_AES_256_GCM_SHA384")
        app.typeKey(.return, modifierFlags: [.command, .shift])
        expectGone(app, "TLS_AES_256_GCM_SHA384")

        // Code kopieren: a TOTP code of six digits, marked concealed.
        NSPasteboard.general.clearContents()
        app.typeKey("c", modifierFlags: [.command, .shift])
        var code: String?
        for _ in 0..<20 where code == nil {
            usleep(250_000)
            code = NSPasteboard.general.string(forType: .string)
        }
        #expect(code?.count == 6 && code?.allSatisfy(\.isNumber) == true)
        #expect(NSPasteboard.general.types?.contains(NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType")) == true)

        // Editor: open, rename, save.
        app.typeKey("e", modifierFlags: [.command])
        try #require(expectVisible(app, "Verbindung testen"))
        app.typeKey("a", modifierFlags: [.command]) // the name field has focus
        app.typeText("Tastatur")
        app.typeKey(.return, modifierFlags: [])
        expectVisible(app, "Tastatur")

        // Log window and settings.
        app.typeKey("l", modifierFlags: [.command])
        expectVisible(app, "Verbindung „ui-good“ gespeichert")
        app.typeKey("w", modifierFlags: [.command])
        // Settings reopen on the pane used last, so look for the window rather than a pane's text.
        app.typeKey(",", modifierFlags: [.command])
        #expect(app.windows["com_apple_SwiftUI_Settings_window"].waitForExistence(timeout: 8))
        app.typeKey("w", modifierFlags: [.command])

        // Delete with confirmation. Deleting is not the default button: Tab to it, Space presses it.
        app.typeKey(.delete, modifierFlags: [.command])
        try #require(expectVisible(app, "löschen?"))
        app.typeKey(.tab, modifierFlags: [])
        app.typeKey(.space, modifierFlags: [])
        expectVisible(app, "Noch keine Verbindung")
    }

    @Test func rejectedProfileShowsReasonByKeyboard() throws {
        let app = launch(connections: 1)
        defer { app.terminate() }
        try #require(expectVisible(app, "Büro"))
        app.typeKey("o", modifierFlags: [.command])
        try #require(expectVisible(app, "Ablagefläche für Profile"))
        app.typeKey(.return, modifierFlags: [])
        choose(app, file: Self.fixtures.appending(path: "ui-reject-bf-cbc.ovpn"))
        expectVisible(app, "Profil abgelehnt", timeout: 15)
        expectVisible(app, "Unsichere Verschlüsselung: BF-CBC")
        app.typeKey(.escape, modifierFlags: [])
        expectGone(app, "Profil abgelehnt")
    }

    @Test func removalByKeyboard() throws {
        let app = launch(connections: 2)
        defer { app.terminate() }
        try #require(expectVisible(app, "Zuhause"))
        // Its own shortcut; the help menu's search (⌘?) also finds it, but depends on the keyboard layout.
        app.typeKey(.delete, modifierFlags: [.command, .option, .shift])
        try #require(expectVisible(app, "FactorVPN vollständig entfernen?"))
        app.typeKey(.escape, modifierFlags: [])
        expectGone(app, "FactorVPN vollständig entfernen?")
        expectVisible(app, "Zuhause")
    }

    @Test func switchingConnectionsAndSearchByKeyboard() throws {
        let app = launch(connections: 9)
        defer { app.terminate() }
        try #require(expectVisible(app, "Archiv"))
        // Only the sidebar: the menu bar extra's menu lists every connection too.
        let sidebar = app.outlines["Verbindungen"]
        func row(_ name: String) -> XCUIElement {
            sidebar.descendants(matching: .any).matching(NSPredicate(format: "value BEGINSWITH %@", name)).firstMatch
        }
        // The list has focus; arrow keys move the selection and the window title follows.
        app.typeKey(.downArrow, modifierFlags: [])
        app.typeKey(.downArrow, modifierFlags: [])
        #expect(app.windows.matching(NSPredicate(format: "title == %@", "Rechenzentrum")).firstMatch.waitForExistence(timeout: 5))
        // Search appears from eight connections; ⌘F focuses it.
        app.typeKey("f", modifierFlags: [.command])
        app.typeText("Labor")
        #expect(row("Rechenzentrum").waitForNonExistence(timeout: 5))
        #expect(row("Labor").exists)
        app.typeKey(.escape, modifierFlags: [])
        #expect(row("Rechenzentrum").waitForExistence(timeout: 5))
    }
}

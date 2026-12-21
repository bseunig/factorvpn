import Foundation
import Testing
import XCUIAutomation

/// Stage 6: Xcode's accessibility audit over every window, sheet and state of the app (simulation).
/// The audit checks descriptions, contrast, hit regions, clipped text, traits and the element tree;
/// it cannot judge how VoiceOver reads a screen as a whole.
@MainActor
@Suite(.serialized)
struct AccessibilityAuditTests {
    static let fixtures = URL(filePath: #filePath).deletingLastPathComponent().appending(path: "Fixtures")

    private func launch(connections: Int = 3, freshSetup: Bool = false, otherUser: Bool = false,
                        dark: Bool = false) -> XCUIApplication {
        let app = XCUIApplication()
        app.launchArguments = ["-FactorVPNSimulation", "YES", "-FactorVPNSimulationConnections", "\(connections)",
                               "-FactorVPNSimulationFreshSetup", freshSetup ? "YES" : "NO",
                               "-FactorVPNSimulationOtherUser", otherUser ? "YES" : "NO",
                               "-AppleInterfaceStyle", dark ? "Dark" : "Light",
                               "-ApplePersistenceIgnoreState", "YES", // no restored log window over the main window
                               "-AppleLanguages", "(de)", "-AppleLocale", "de_DE"]
        app.launch()
        app.activate()
        return app
    }

    /// Runs the audit. Findings in standard controls of macOS are listed with their reason and do not
    /// fail the test: unnamed layout groups of SwiftUI, Picker pop-up buttons without an AXPress action,
    /// parent/child mismatches without an element. Contrast findings are counted separately: with
    /// "Kontrast erhöhen" off, macOS draws secondary text, window titles and ContentUnavailableView
    /// below 4.5:1 itself. With AUDIT_STRICT_CONTRAST set (run with "Kontrast erhöhen" on) they fail.
    private func audit(_ app: XCUIApplication, _ screen: String, sourceLocation: SourceLocation = #_sourceLocation) {
        sleep(1)
        let env = ProcessInfo.processInfo.environment
        let strictContrast = env["AUDIT_STRICT_CONTRAST"] != nil
        var failures: [String] = [], system: [String] = [], contrast: [String] = []
        // Text behind a sheet is partly covered; its contrast cannot be measured.
        let sheets = app.sheets.allElementsBoundByIndex.map(\.frame)
        do {
            try app.performAccessibilityAudit(for: .all) { issue in
                var element = "–"
                if let e = issue.element {
                    element = "\(e.elementType.rawValue) „\(e.label)“ id=\(e.identifier) frame=\(e.frame)"
                    if env["AUDIT_VERBOSE"] != nil {
                        element += " " + e.debugDescription.prefix(600).replacingOccurrences(of: "\n", with: " ⏎ ")
                    }
                }
                let line = "\(issue.compactDescription) | \(element) | \(issue.detailedDescription)"
                let type = issue.element?.elementType
                if issue.auditType == .contrast, let frame = issue.element?.frame, !sheets.isEmpty,
                   !sheets.contains(where: { $0.insetBy(dx: -1, dy: -1).contains(frame) }) {
                    system.append("Hinter dem Blatt: " + line)
                } else if issue.auditType == .contrast {
                    contrast.append(line)
                } else if issue.auditType == .sufficientElementDescription, [.group, .splitGroup, .scrollView].contains(type),
                          issue.element?.label.isEmpty ?? true {
                    system.append("Layoutgruppe: " + line)
                } else if issue.auditType == .action, type == .popUpButton {
                    system.append("Picker: " + line)
                } else if issue.auditType == .parentChild, issue.element == nil {
                    system.append("Baum: " + line)
                } else {
                    failures.append(line)
                }
                return true
            }
        } catch {
            Issue.record("\(screen): Audit nicht ausführbar: \(error)", sourceLocation: sourceLocation)
        }
        for line in failures { print("AUDIT-FEHLER \(screen): \(line)") }
        for line in contrast { print("AUDIT-KONTRAST \(screen): \(line)") }
        for line in system { print("AUDIT-SYSTEM \(screen): \(line)") }
        print("AUDIT-SUMME \(screen): \(failures.count) eigene, \(contrast.count) Kontrast, \(system.count) System")
        #expect(failures.isEmpty, "\(screen): \(failures.count) Befund(e)\n\(failures.joined(separator: "\n"))", sourceLocation: sourceLocation)
        if strictContrast {
            #expect(contrast.isEmpty, "\(screen): \(contrast.count) Kontrastbefund(e)\n\(contrast.joined(separator: "\n"))",
                    sourceLocation: sourceLocation)
        }
    }

    private func waitFor(_ app: XCUIApplication, _ text: String) {
        let element = app.descendants(matching: .any)
            .matching(NSPredicate(format: "label CONTAINS %@ OR title CONTAINS %@ OR value CONTAINS %@", text, text, text))
            .firstMatch
        #expect(element.waitForExistence(timeout: 8), "„\(text)“ nicht gefunden")
    }

    @Test(arguments: [false, true])
    func setup(dark: Bool) {
        let app = launch(connections: 0, freshSetup: true, dark: dark)
        defer { app.terminate() }
        waitFor(app, "FactorVPN einrichten")
        audit(app, "Ersteinrichtung\(dark ? " dunkel" : "")")
    }

    @Test func emptyMainWindow() {
        let app = launch(connections: 0)
        defer { app.terminate() }
        waitFor(app, "Ablagefläche für Profile")
        audit(app, "Hauptfenster leer")
    }

    @Test(arguments: [false, true])
    func mainWindowDisconnectedAndConnected(dark: Bool) {
        let app = launch(dark: dark)
        defer { app.terminate() }
        waitFor(app, "Verbinden")
        audit(app, "Hauptfenster getrennt\(dark ? " dunkel" : "")")
        app.typeKey(.return, modifierFlags: [.command])
        waitFor(app, "Tunnel-IP")
        audit(app, "Hauptfenster verbunden\(dark ? " dunkel" : "")")
    }

    @Test func otherUsersTunnel() {
        let app = launch(otherUser: true)
        defer { app.terminate() }
        waitFor(app, "Ein anderer Benutzer dieses Macs ist verbunden.")
        audit(app, "Fremde Sitzung")
    }

    @Test func searchWithManyConnections() {
        let app = launch(connections: 10)
        defer { app.terminate() }
        waitFor(app, "Verbinden")
        audit(app, "Hauptfenster mit Suche")
    }

    @Test func editor() {
        let app = launch()
        defer { app.terminate() }
        waitFor(app, "Verbinden")
        app.typeKey("e", modifierFlags: [.command])
        waitFor(app, "Sichern")
        audit(app, "Editor")
        app.typeKey(.escape, modifierFlags: [])
    }

    @Test(arguments: ["ui-good.ovpn", "ui-reject-bf-cbc.ovpn"])
    func importSheet(file: String) {
        let app = launch()
        defer { app.terminate() }
        waitFor(app, "Verbinden")
        app.typeKey("o", modifierFlags: [.command])
        waitFor(app, "Ablagefläche für Profile")
        app.typeKey(.return, modifierFlags: [])
        sleep(1)
        app.typeKey("g", modifierFlags: [.command, .shift])
        sleep(1)
        app.typeText(Self.fixtures.appending(path: file).path(percentEncoded: false))
        app.typeKey(.return, modifierFlags: [])
        sleep(1)
        app.typeKey(.return, modifierFlags: [])
        waitFor(app, file.contains("reject") ? "Profil abgelehnt" : "Profil geprüft")
        audit(app, "Import \(file)")
        app.typeKey(.escape, modifierFlags: [])
    }

    @Test func logWindow() {
        let app = launch()
        defer { app.terminate() }
        waitFor(app, "Verbinden")
        app.typeKey(.return, modifierFlags: [.command])
        waitFor(app, "Tunnel-IP")
        app.typeKey("w", modifierFlags: [.command]) // only the window under test, active
        sleep(1)
        app.typeKey("l", modifierFlags: [.command])
        waitFor(app, "Nur Fehler")
        audit(app, "Protokoll")
    }

    @Test func settingsPanesAndLicense() {
        let app = launch()
        defer { app.terminate() }
        waitFor(app, "Verbinden")
        app.typeKey("w", modifierFlags: [.command])
        sleep(1)
        app.typeKey(",", modifierFlags: [.command])
        let settings = app.windows.matching(NSPredicate(format: "identifier CONTAINS 'Settings' OR title IN %@",
                                                        ["Allgemein", "Updates", "Verbindung", "Sicherheit", "Erweitert"])).firstMatch
        #expect(settings.waitForExistence(timeout: 8))
        func show(_ pane: String) {
            let tab = settings.toolbars.buttons[pane]
            #expect(tab.waitForExistence(timeout: 5), "Reiter \(pane) fehlt")
            tab.click()
            audit(app, "Einstellungen \(pane)")
        }
        show("Erweitert")
        let license = settings.buttons["Lizenztext von OpenVPN 3 Core 3.11.8"]
        #expect(license.waitForExistence(timeout: 5))
        // XCTest's own scrolling to the element fails in SwiftUI forms; scroll with the mouse wheel.
        settings.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.7)).scroll(byDeltaX: 0, deltaY: -800)
        sleep(1)
        license.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.5)).click()
        waitFor(app, "Mozilla Public License")
        audit(app, "Lizenztext")
        app.typeKey(.return, modifierFlags: [])
        sleep(1)
        // Settings reopen on the pane used last; end on "Allgemein" for the keyboard tests.
        for pane in ["Sicherheit", "Verbindung", "Updates", "Allgemein"] { show(pane) }
        app.typeKey("w", modifierFlags: [.command])
        #expect(settings.waitForNonExistence(timeout: 5))
    }
}

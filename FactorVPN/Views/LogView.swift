import SwiftUI
import UniformTypeIdentifiers

/// SPEC 8.2 "Protokoll" and 8.6 "Protokoll exportieren".
struct LogView: View {
    let model: AppModel
    @State private var exporting = false
    @State private var onlyErrors = false

    private var entries: [AppLog.Entry] {
        let all = model.log.entries.sorted { $0.date > $1.date }
        return onlyErrors ? all.filter(\.isError) : all
    }

    var body: some View {
        Table(entries) {
            TableColumn("Zeit") { entry in
                Text(entry.date, format: .dateTime.hour().minute().second())
                    .monospacedDigit()
            }
            .width(min: 70, ideal: 80, max: 100)
            TableColumn("Quelle") { entry in
                Text(entry.source == .app ? "App" : "Tunnel")
            }
            .width(min: 50, ideal: 60, max: 80)
            TableColumn("Meldung") { entry in
                Label {
                    Text(entry.message).textSelection(.enabled)
                } icon: {
                    if entry.isError {
                        Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange)
                            .accessibilityLabel("Fehler")
                    }
                }
            }
        }
        .accessibilityLabel("Protokolleinträge")
        .overlay {
            if entries.isEmpty {
                ContentUnavailableView("Keine Einträge", systemImage: "list.bullet.rectangle")
            }
        }
        .toolbar {
            ToolbarItemGroup {
                Toggle(isOn: $onlyErrors) { Label("Nur Fehler", systemImage: "exclamationmark.triangle") }
                Button { exporting = true } label: { Label("Exportieren …", systemImage: "square.and.arrow.up") }
                    .keyboardShortcut("s", modifiers: [.command])
                Button { model.log.clear() } label: { Label("Leeren", systemImage: "trash") }
            }
        }
        .fileExporter(isPresented: $exporting, document: LogDocument(text: model.log.exportText(appBuild: model.appBuild)),
                      contentType: .plainText, defaultFilename: "FactorVPN-Protokoll.txt") { result in
            if case .failure(let error) = result {
                model.message = AppModel.Message(title: String(localized: "Export fehlgeschlagen"), text: error.localizedDescription)
            }
        }
        // The expanded save sheet is almost 900 points wide; a narrower window cuts it off.
        .frame(minWidth: 900, minHeight: 460)
    }
}

struct LogDocument: FileDocument {
    static let readableContentTypes: [UTType] = [.plainText]
    var text: String

    init(text: String) { self.text = text }

    init(configuration: ReadConfiguration) throws {
        text = String(decoding: configuration.file.regularFileContents ?? Data(), as: UTF8.self)
    }

    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
        FileWrapper(regularFileWithContents: Data(text.utf8))
    }
}

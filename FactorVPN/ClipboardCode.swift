import AppKit

/// "Code kopieren" (SPEC 8.5): marks the code as concealed for clipboard managers and clears it
/// after 30 seconds, unless something else was copied in the meantime.
final class ClipboardCode {
    static let lifetime: Duration = .seconds(30)
    /// Convention of nspasteboard.org; clipboard history tools skip such entries.
    private static let concealed = NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType")
    private static let transient = NSPasteboard.PasteboardType("org.nspasteboard.TransientType")

    private let pasteboard: NSPasteboard
    private var clearTask: Task<Void, Never>?
    private(set) var lastChangeCount: Int?

    init(pasteboard: NSPasteboard = .general) {
        self.pasteboard = pasteboard
    }

    func copy(_ code: String) {
        // Not to the user's other devices (Universal Clipboard).
        pasteboard.prepareForNewContents(with: .currentHostOnly)
        pasteboard.setString(code, forType: .string)
        pasteboard.setData(Data(), forType: Self.concealed)
        pasteboard.setData(Data(), forType: Self.transient)
        let count = pasteboard.changeCount
        lastChangeCount = count
        clearTask?.cancel()
        clearTask = Task { [weak self] in
            try? await Task.sleep(for: Self.lifetime)
            guard !Task.isCancelled else { return }
            self?.clearIfUnchanged(count)
        }
    }

    /// Before quitting, since nobody would clear the code afterwards.
    func clearNow() {
        clearTask?.cancel()
        if let lastChangeCount { clearIfUnchanged(lastChangeCount) }
    }

    func clearIfUnchanged(_ count: Int) {
        guard pasteboard.changeCount == count else { return }
        pasteboard.clearContents()
        lastChangeCount = nil
    }
}

import SwiftUI

extension View {
    /// AppKit picks the window's first responder right after the views appear and overrides focus
    /// set in `onAppear` or by `defaultFocus` (seen in the UI tests). Setting it a moment later sticks.
    func initialFocus(_ apply: @escaping @MainActor () -> Void) -> some View {
        task {
            try? await Task.sleep(for: .milliseconds(300))
            apply()
        }
    }
}

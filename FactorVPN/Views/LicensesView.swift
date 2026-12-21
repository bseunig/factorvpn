import SwiftUI

/// SPEC 12.3: license texts of every library built in, and where the changed core files live (MPL 2.0).
struct License: Identifiable, Hashable {
    var component: String
    var copyright: String
    var name: String
    var resource: String
    var id: String { resource }

    static let sourceURL = URL(string: "https://github.com/bseunig/factorvpn")!

    static let all = [
        License(component: "OpenVPN 3 Core 3.11.8", copyright: "Copyright © 2012– OpenVPN Inc.",
                name: "Mozilla Public License 2.0", resource: "OpenVPN3-MPL-2.0"),
        License(component: "OpenSSL 3.5.10", copyright: "Copyright © 1998–2026 The OpenSSL Project Authors, © 1995–1998 Eric A. Young, Tim J. Hudson",
                name: "Apache License 2.0", resource: "OpenSSL-Apache-2.0"),
        License(component: "asio 1.24.0", copyright: "Copyright © 2003–2022 Christopher M. Kohlhoff",
                name: "Boost Software License 1.0", resource: "asio-BSL-1.0"),
        License(component: "Sparkle 2.11.0", copyright: "Copyright © 2006–2017 Andy Matuschak, Elgato Systems GmbH, Kornel Lesiński, Mayur Pawashe, C.W. Betts, Petroules Corporation, Big Nerd Ranch",
                name: "MIT-Lizenz", resource: "Sparkle-MIT"),
    ]

    var text: String {
        guard let url = Bundle.main.url(forResource: resource, withExtension: "txt"),
              let text = try? String(contentsOf: url, encoding: .utf8) else {
            return String(localized: "Lizenztext nicht gefunden.")
        }
        return text
    }
}

/// Part of Settings > Erweitert; usable while the settings are locked.
struct LicensesSection: View {
    @State private var shown: License?

    var body: some View {
        Section("Lizenzen") {
            ForEach(License.all) { license in
                LabeledContent {
                    Button("Lizenztext") { shown = license }
                        .accessibilityLabel("Lizenztext von \(license.component)")
                } label: {
                    Text(license.component)
                    Text(license.name)
                }
            }
        }
        Section("Quelltext") {
            Text("FactorVPN verwendet OpenVPN 3 Core mit eigenen Änderungen. Die geänderten Dateien und der Patch otp-hook.patch stehen gemäß der Mozilla Public License 2.0 öffentlich bereit.")
                .font(.callout).foregroundStyle(.secondary)
            Link(destination: License.sourceURL) {
                Label("Quelltext auf GitHub", systemImage: "arrow.up.right.square")
            }
            Text(verbatim: License.sourceURL.absoluteString)
                .font(.callout).foregroundStyle(.secondary)
                .textSelection(.enabled)
        }
        .sheet(item: $shown) { license in
            LicenseTextView(license: license)
        }
    }
}

private struct LicenseTextView: View {
    let license: License
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            VStack(alignment: .leading, spacing: 2) {
                Text(license.component).font(.headline)
                Text(license.copyright).foregroundStyle(.secondary)
                Text(license.name).foregroundStyle(.secondary)
            }
            ScrollView {
                Text(license.text)
                    .font(.callout.monospaced())
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(8)
            }
            .background(.background.secondary, in: RoundedRectangle(cornerRadius: 6))
            .accessibilityLabel("Lizenztext")
            HStack {
                Spacer()
                Button("Fertig") { dismiss() }
                    .keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 560, height: 520)
    }
}

#Preview("Lizenztext – hell") {
    LicenseTextView(license: License.all[2])
        .preferredColorScheme(.light)
}

#Preview("Lizenztext – dunkel") {
    LicenseTextView(license: License.all[2])
        .preferredColorScheme(.dark)
}

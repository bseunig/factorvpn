import Foundation

/// A problem or note found while importing; rejected and impossible ones stop the import (SPEC 6, 7).
nonisolated struct ImportFinding: Hashable, Sendable, Identifiable {
    enum Severity: Int, Comparable, Sendable {
        case rejected, impossible, warning, notice
        static func < (a: Self, b: Self) -> Bool { a.rawValue < b.rawValue }
    }

    var severity: Severity
    var message: String
    var id: String { "\(severity.rawValue):\(message)" }

    var stopsImport: Bool { severity == .rejected || severity == .impossible }
}

/// Embeds referenced files and removes what must never run (SPEC 7). Works only on data in
/// memory; the extension never sees anything but the finished profile.
nonisolated enum ProfileImporter {
    /// Directives whose argument names a file the profile needs, mapped to their inline tag.
    static let fileDirectives: [String: String] = [
        "ca": "ca", "cert": "cert", "key": "key", "extra-certs": "extra-certs", "tls-auth": "tls-auth",
        "tls-crypt": "tls-crypt", "tls-crypt-v2": "tls-crypt-v2", "crl-verify": "crl-verify", "pkcs12": "pkcs12",
        "secret": "secret", "dh": "dh", "http-proxy-user-pass": "http-proxy-user-pass",
    ]

    /// Run programs or load code. Never executed by FactorVPN; removed with a notice.
    static let executingDirectives: Set<String> = [
        "up", "down", "plugin", "script-security", "route-up", "route-pre-down", "ipchange", "tls-verify",
        "client-connect", "client-disconnect", "learn-address", "auth-user-pass-verify", "iproute",
        "tls-export-cert", "down-pre", "up-delay", "up-restart",
    ]

    struct Result: Sendable {
        var document: ProfileDocument
        /// File names that could not be found; asked for one by one.
        var missing: [MissingFile] = []
        var findings: [ImportFinding] = []
        /// PKCS#12 files are binary and the core cannot read them inline; the app converts them.
        var pkcs12: Data?
    }

    struct MissingFile: Hashable, Sendable, Identifiable {
        var directive: String
        var fileName: String
        var id: String { directive + ":" + fileName }
    }

    /// `lookup` finds a referenced file: by its path relative to the profile, then by name.
    static func prepare(_ source: ProfileDocument, lookup: (String) -> Data?) -> Result {
        var document = source
        var result = Result(document: document)
        var removedExecuting: [String] = []
        var index = 0
        while index < document.lines.count {
            guard case .directive(let name, let args, _) = document.lines[index] else { index += 1; continue }
            if executingDirectives.contains(name) {
                removedExecuting.append(name)
                document.lines.remove(at: index)
                continue
            }
            if name == "auth-user-pass" || name == "askpass", !args.isEmpty {
                // Credentials in a file are not taken over; they are entered in FactorVPN instead.
                document.lines[index] = .directive(name: name, arguments: [])
                result.findings.append(ImportFinding(severity: .notice, message: name == "askpass"
                    ? String(localized: "Die Passphrase aus der Datei „\(args[0])“ wird nicht übernommen. FactorVPN fragt sie selbst ab.")
                    : String(localized: "Zugangsdaten aus der Datei „\(args[0])“ werden nicht übernommen. Sie geben sie gleich in FactorVPN ein.")))
                if name == "askpass" { document.lines.remove(at: index); continue }
                index += 1
                continue
            }
            guard let tag = fileDirectives[name], let file = args.first, file != "[inline]" else { index += 1; continue }
            if name == "secret" {
                index += 1 // rejected by the validator in any case; no need to ask for the file
                continue
            }
            if name == "dh" || name == "http-proxy-user-pass" {
                // dh is for servers only; proxy credentials in a file are not supported.
                document.lines.remove(at: index)
                continue
            }
            guard let data = lookup(file) else {
                result.missing.append(MissingFile(directive: name, fileName: file))
                index += 1
                continue
            }
            if name == "pkcs12" {
                result.pkcs12 = data
                document.lines.remove(at: index)
                continue
            }
            guard let text = String(data: data, encoding: .utf8), !text.contains("\0") else {
                result.findings.append(ImportFinding(severity: .rejected,
                    message: String(localized: "Die Datei „\(file)“ für „\(name)“ ist keine Textdatei.")))
                index += 1
                continue
            }
            var replacement: [ProfileDocument.Line] = [.inline(tag: tag, body: text.trimmingCharacters(in: .newlines))]
            // "tls-auth ta.key 1": the direction moves to its own directive.
            if name == "tls-auth", args.count > 1 {
                replacement.insert(.directive(name: "key-direction", arguments: [args[1]]), at: 0)
            }
            document.replaceDirective(at: index, with: replacement)
            index += replacement.count
        }
        if !removedExecuting.isEmpty {
            let names = Array(Set(removedExecuting)).sorted().joined(separator: ", ")
            result.findings.append(ImportFinding(severity: .notice,
                message: String(localized: "Ausführende Optionen werden nie ausgeführt und wurden entfernt: \(names).")))
        }
        // After embedding, since referenced files may carry such lines as well.
        let hidden = document.removeHiddenDirectives()
        if !hidden.isEmpty {
            let names = Array(Set(hidden)).sorted().joined(separator: ", ")
            result.findings.append(ImportFinding(severity: .warning,
                message: String(localized: "In Kommentaren versteckte Anweisungen wurden entfernt: \(names). Prüfen Sie, ob das Profil aus einer vertrauenswürdigen Quelle stammt.")))
        }
        result.document = document
        return result
    }

    /// Finds a referenced file among the archive's files: exact path relative to the profile's
    /// folder first, then the same file name anywhere if that is unambiguous.
    static func lookup(in files: [String: Data], profilePath: String?) -> (String) -> Data? {
        let folder = profilePath.map { ($0 as NSString).deletingLastPathComponent } ?? ""
        return { reference in
            let unified = reference.replacingOccurrences(of: "\\", with: "/")
            if !unified.hasPrefix("/"), let relative = try? ArchiveReader.normalizedPath(folder.isEmpty ? unified : folder + "/" + unified),
               let data = files[relative] {
                return data
            }
            let name = (unified as NSString).lastPathComponent
            let matches = files.filter { ($0.key as NSString).lastPathComponent == name }
            return matches.count == 1 ? matches.first?.value : nil
        }
    }
}

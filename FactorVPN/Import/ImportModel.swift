import Foundation
import Observation
import UniformTypeIdentifiers

/// The import flow of SPEC 7: read, embed, check, preview, only then the credentials.
@Observable
final class ImportModel {
    enum Step: Equatable {
        case choose
        case pickProfile
        case missingFiles
        case pkcs12Password
        case preview
        case credentials
    }

    nonisolated static let maxFileSize = 8 << 20
    static let profileExtensions: Set<String> = ["ovpn", "conf"]
    static let contentTypes: [UTType] = [
        UTType(filenameExtension: "ovpn") ?? .data, UTType(filenameExtension: "conf") ?? .data,
        .zip, UTType(filenameExtension: "tgz") ?? .gzip, .gzip,
    ]

    private(set) var step: Step = .choose
    private(set) var sourceName = ""
    /// The file could not be read at all; shown like a rejection.
    private(set) var loadError: String?
    private(set) var candidates: [String] = []
    private(set) var missing: [ProfileImporter.MissingFile] = []
    private(set) var findings: [ImportFinding] = []
    private(set) var evaluation: CoreEvaluation?
    private(set) var summary = ProfileSummary()
    private(set) var isWorking = false
    var pkcs12Password = ""
    private(set) var pkcs12Error: String?
    var form = ConnectionForm()

    @ObservationIgnored private var files: [String: Data] = [:]
    @ObservationIgnored private var supplied: [String: Data] = [:]
    @ObservationIgnored private var profilePath: String?
    @ObservationIgnored private var original: ProfileDocument?
    @ObservationIgnored private var document: ProfileDocument?
    @ObservationIgnored private var pkcs12: Data?

    var rejections: [ImportFinding] { findings.filter(\.stopsImport) }
    var isRejected: Bool { loadError != nil || !rejections.isEmpty }
    var hints: [ImportFinding] { findings.filter { !$0.stopsImport }.sorted { $0.severity < $1.severity } }

    /// The finished profile text, only after a successful check.
    var profileText: String? { isRejected ? nil : document?.render() }

    init(defaults: ConnectionForm = ConnectionForm()) {
        form = defaults
    }

    // MARK: - Reading

    func load(_ url: URL) async {
        reset()
        sourceName = url.lastPathComponent
        isWorking = true
        defer { isWorking = false }
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        let result: Result<Data, LoadProblem> = await Task.detached { Self.readFile(url) }.value
        switch result {
        case .failure(let problem):
            loadError = problem.message
        case .success(let data):
            await load(data: data, name: url.lastPathComponent)
        }
    }

    func load(data: Data, name: String) async {
        sourceName = name
        if ArchiveReader.kind(of: data) != nil {
            let read: Result<[String: Data], ArchiveReader.Failure> = await Task.detached {
                Result { () throws(ArchiveReader.Failure) in try ArchiveReader.read(data) }
            }.value
            switch read {
            case .failure(let failure):
                loadError = Self.message(for: failure)
            case .success(let contents):
                files = contents
                candidates = contents.keys.filter { Self.profileExtensions.contains(($0 as NSString).pathExtension.lowercased()) }.sorted()
                switch candidates.count {
                case 0: loadError = String(localized: "Das Archiv enthält kein Profil (.ovpn oder .conf).")
                case 1: await selectProfile(candidates[0])
                default: step = .pickProfile
                }
            }
            return
        }
        do {
            original = try ProfileDocument.parse(data)
            await prepare()
        } catch {
            loadError = Self.message(for: error)
        }
    }

    func selectProfile(_ path: String) async {
        guard let data = files[path] else { return }
        profilePath = path
        do {
            original = try ProfileDocument.parse(data)
            await prepare()
        } catch {
            loadError = Self.message(for: error)
        }
    }

    /// Files the user picked for missing references; matched by file name.
    func supply(_ urls: [URL], for reference: ProfileImporter.MissingFile? = nil) async {
        for url in urls {
            let scoped = url.startAccessingSecurityScopedResource()
            defer { if scoped { url.stopAccessingSecurityScopedResource() } }
            guard case .success(let data) = await Task.detached(operation: { Self.readFile(url, limit: 1 << 20) }).value else {
                continue
            }
            let name = url.lastPathComponent
            if let reference, urls.count == 1 {
                supplied[reference.fileName] = data
            }
            supplied[name] = data
        }
        await prepare()
    }

    func unlockPKCS12() async {
        guard let pkcs12 else { return }
        let password = pkcs12Password
        let result = await Task.detached { CertificateInspector.openPKCS12(pkcs12, password: password) }.value
        switch result {
        case .ok(let certificate, let key, let ca):
            pkcs12Password = ""
            pkcs12Error = nil
            self.pkcs12 = nil
            var doc = document ?? ProfileDocument(lines: [])
            doc.setInline("cert", body: certificate.trimmingCharacters(in: .newlines))
            doc.setInline("key", body: String(decoding: key as Data, as: UTF8.self).trimmingCharacters(in: .newlines))
            memset_s(key.mutableBytes, key.length, 0, key.length)
            if !doc.hasInline("ca"), !ca.isEmpty { doc.setInline("ca", body: ca.trimmingCharacters(in: .newlines)) }
            document = doc
            await analyze()
        case .wrongPassword:
            pkcs12Error = String(localized: "Das Passwort der PKCS#12-Datei stimmt nicht.")
        case .invalid:
            pkcs12Error = String(localized: "Die PKCS#12-Datei lässt sich nicht lesen. Ältere Dateien mit RC2-Verschlüsselung bitte neu exportieren oder Zertifikat und Schlüssel als PEM-Dateien verwenden.")
        }
    }

    // MARK: - Checking

    private func prepare() async {
        guard let original else { return }
        let lookupFiles = files.merging(supplied) { first, _ in first }
        let path = profilePath
        let suppliedByName = supplied
        let result = ProfileImporter.prepare(original) { reference in
            ProfileImporter.lookup(in: lookupFiles, profilePath: path)(reference)
                ?? suppliedByName[(reference as NSString).lastPathComponent]
                ?? suppliedByName[reference]
        }
        document = result.document
        findings = result.findings
        missing = result.missing
        pkcs12 = result.pkcs12
        if !missing.isEmpty {
            step = .missingFiles
        } else if pkcs12 != nil {
            // Most exports have no password; only ask if the empty one fails.
            pkcs12Password = ""
            await unlockPKCS12()
            if pkcs12 != nil { step = .pkcs12Password }
        } else {
            await analyze()
        }
    }

    private func analyze() async {
        guard let document else { return }
        var all = findings + ProfileValidator.check(document)
        let text = document.render()
        let (core, certificates) = await Task.detached {
            (CoreEvaluation.evaluate(text), CertificateInspector.certificates(in: document))
        }.value
        evaluation = core
        if let error = core.error {
            all.append(ImportFinding(severity: .rejected, message: String(localized: "OpenVPN lehnt das Profil ab: \(error)")))
        }
        all += ProfileValidator.checkCertificates(certificates.certificates)
        if certificates.unreadable > 0 {
            all.append(ImportFinding(severity: .rejected, message: String(localized: "\(certificates.unreadable) Zertifikat(e) im Profil lassen sich nicht lesen.")))
        }
        var seen = Set<String>()
        findings = all.filter { seen.insert($0.id).inserted }
        summary = Self.summary(of: document, evaluation: core)
        summary.warnings = findings.filter { $0.severity == .warning }.map(\.message)
        applyDefaults()
        step = .preview
    }

    static func summary(of document: ProfileDocument, evaluation: CoreEvaluation) -> ProfileSummary {
        var summary = ProfileSummary()
        summary.remotes = document.remotes
        summary.dataCiphers = ProfileValidator.cipherNames(document).reduce(into: []) { if !$0.contains($1) { $0.append($1) } }
        summary.hasStaticChallenge = !evaluation.staticChallenge.isEmpty
        summary.staticChallengeText = evaluation.staticChallenge.isEmpty ? nil : evaluation.staticChallenge
        summary.usesClientCertificate = document.hasInline("cert") || document.has("cert")
        summary.needsPassword = document.has("auth-user-pass")
        for tag in ["tls-crypt-v2", "tls-crypt", "tls-auth"] where document.hasInline(tag) || document.has(tag) {
            summary.controlChannel = tag
            break
        }
        return summary
    }

    private func applyDefaults() {
        if form.name.isEmpty {
            let base = ((profilePath ?? sourceName) as NSString).lastPathComponent
            form.name = evaluation?.friendlyName.isEmpty == false ? evaluation!.friendlyName : (base as NSString).deletingPathExtension
        }
        if let locked = evaluation?.userlockedUsername, !locked.isEmpty { form.username = locked }
        if !summary.needsPassword {
            form.authMode = .certificateOnly
        } else if summary.hasStaticChallenge {
            form.authMode = .staticChallenge
        } else if form.authMode == .certificateOnly || form.authMode == .staticChallenge {
            form.authMode = .passwordCode
        }
        form.needsKeyPassphrase = evaluation?.privateKeyPasswordRequired ?? false
    }

    func continueToCredentials() {
        guard !isRejected, step == .preview else { return }
        step = .credentials
    }

    func back() {
        switch step {
        case .credentials: step = .preview
        case .preview, .missingFiles, .pkcs12Password: step = candidates.count > 1 ? .pickProfile : .choose
        default: step = .choose
        }
    }

    func reset() {
        step = .choose
        loadError = nil
        candidates = []
        missing = []
        findings = []
        evaluation = nil
        summary = ProfileSummary()
        files = [:]
        supplied = [:]
        profilePath = nil
        original = nil
        document = nil
        pkcs12 = nil
        pkcs12Password = ""
        pkcs12Error = nil
    }

    // MARK: - Helpers

    struct LoadProblem: Error {
        var message: String
    }

    nonisolated static func readFile(_ url: URL, limit: Int = maxFileSize) -> Result<Data, LoadProblem> {
        do {
            let values = try url.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey])
            guard values.isRegularFile == true, values.isSymbolicLink != true else {
                return .failure(LoadProblem(message: String(localized: "„\(url.lastPathComponent)“ ist keine normale Datei.")))
            }
            guard (values.fileSize ?? 0) <= limit else {
                return .failure(LoadProblem(message: String(localized: "„\(url.lastPathComponent)“ ist zu groß.")))
            }
            return .success(try Data(contentsOf: url, options: .mappedIfSafe))
        } catch {
            return .failure(LoadProblem(message: String(localized: "„\(url.lastPathComponent)“ lässt sich nicht lesen: \(error.localizedDescription)")))
        }
    }

    static func message(for failure: ArchiveReader.Failure) -> String {
        switch failure {
        case .notAnArchive: String(localized: "Die Datei ist weder Profil noch bekanntes Archiv.")
        case .archiveTooLarge: String(localized: "Das Archiv ist zu groß.")
        case .tooManyEntries: String(localized: "Das Archiv enthält zu viele Dateien.")
        case .entryTooLarge(let name): String(localized: "Die Datei „\(name)“ im Archiv ist zu groß.")
        case .unsafePath(let name): String(localized: "Das Archiv enthält einen unsicheren Pfad („\(name)“). Pfade mit „..“ oder absolute Pfade werden abgelehnt.")
        case .link(let name): String(localized: "Das Archiv enthält einen Link („\(name)“). Links werden abgelehnt.")
        case .specialFile(let name): String(localized: "Das Archiv enthält eine Sonderdatei („\(name)“).")
        case .encrypted(let name): String(localized: "Die Datei „\(name)“ im Archiv ist verschlüsselt.")
        case .unsupportedCompression(let name): String(localized: "Die Datei „\(name)“ im Archiv nutzt ein unbekanntes Kompressionsverfahren.")
        case .zip64: String(localized: "ZIP64-Archive werden nicht unterstützt.")
        case .corrupt(let detail): String(localized: "Das Archiv ist beschädigt (\(detail)).")
        }
    }

    static func message(for error: ProfileDocument.ParseError) -> String {
        switch error {
        case .tooLarge: String(localized: "Das Profil ist größer als 256 KB.")
        case .notText: String(localized: "Das Profil ist keine Textdatei (UTF-8).")
        case .unterminatedBlock(let tag): String(localized: "Der Block <\(tag)> im Profil wird nicht geschlossen.")
        }
    }
}

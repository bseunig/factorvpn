import Foundation

/// The rules of SPEC 6: insecure things are found, explained and rejected, never silently downgraded.
nonisolated enum ProfileValidator {
    static let rejectedCipherPrefixes = ["BF-", "DES", "CAST5", "RC2", "RC4", "IDEA", "SEED"]

    static func check(_ document: ProfileDocument) -> [ImportFinding] {
        var findings: [ImportFinding] = []
        func add(_ severity: ImportFinding.Severity, _ message: String) {
            findings.append(ImportFinding(severity: severity, message: message))
        }

        if document.has("secret") || document.hasInline("secret") {
            add(.rejected, String(localized: "Das Profil nutzt einen statischen Schlüssel („secret“) ohne TLS. Das ist unsicher und wird nicht unterstützt."))
        }

        let ciphers = cipherNames(document)
        let rejected = ciphers.filter(isRejectedCipher)
        if !rejected.isEmpty {
            add(.rejected, String(localized: "Unsichere Verschlüsselung: \(Set(rejected).sorted().joined(separator: ", ")). Bitte auf dem Server AES-GCM oder ChaCha20-Poly1305 einrichten."))
        }
        for args in document.arguments(of: "auth") where args.first?.lowercased() == "none" {
            add(.rejected, String(localized: "„auth none“ schaltet die Prüfung der Datenpakete ab. Das wird nicht unterstützt."))
        }
        let usable = ciphers.filter { !isRejectedCipher($0) }
        if !usable.isEmpty, usable.allSatisfy({ $0.uppercased().hasSuffix("-CBC") }) {
            add(.warning, String(localized: "Das Profil bietet nur AES-CBC an. Die Verbindung klappt nur mit eingeschaltetem Kompatibilitätsmodus (Editor > Sicherheit)."))
        }

        for args in document.arguments(of: "tls-version-max") {
            if let version = args.first, tlsVersion(version) < 1.2 {
                add(.rejected, String(localized: "Das Profil begrenzt TLS auf Version \(version). Unter TLS 1.2 wird nicht verbunden."))
            }
        }
        for args in document.arguments(of: "tls-version-min") {
            if let version = args.first, tlsVersion(version) < 1.2 {
                add(.notice, String(localized: "TLS \(version) als Mindestversion wird auf TLS 1.2 angehoben."))
            }
        }
        for args in document.arguments(of: "tls-cipher") + document.arguments(of: "tls-ciphersuites") {
            if args.first?.lowercased().contains("null") == true || args.first?.uppercased().contains("EXPORT") == true {
                add(.rejected, String(localized: "Die TLS-Verschlüsselung „\(args.first ?? "")“ ist unsicher."))
            }
        }

        let devices = (document.arguments(of: "dev") + document.arguments(of: "dev-type")).compactMap(\.first)
        if devices.contains(where: { $0.lowercased().hasPrefix("tap") }) {
            add(.impossible, String(localized: "Das Profil nutzt TAP (Layer 2). Das unterstützt OpenVPN 3 nicht; bitte ein TUN-Profil verwenden."))
        }
        if document.has("fragment") {
            add(.impossible, String(localized: "Das Profil nutzt „fragment“. Das unterstützt OpenVPN 3 nicht."))
        }

        if document.has("comp-lzo") || document.has("compress") {
            add(.notice, String(localized: "Kompression ist abgeschaltet. Schickt der Server komprimierte Daten, bricht die Verbindung mit einer Meldung ab."))
        }

        let verifies = document.arguments(of: "remote-cert-tls").contains { $0.first?.lowercased() == "server" }
            || document.has("verify-x509-name") || document.has("peer-fingerprint")
        if !verifies {
            add(.warning, String(localized: "Im Profil fehlen „remote-cert-tls server“ und „verify-x509-name“. Dann könnte sich ein anderer Inhaber eines Zertifikats derselben Zertifizierungsstelle als Server ausgeben."))
        }

        if document.remotes.isEmpty {
            add(.rejected, String(localized: "Das Profil enthält keinen Server („remote“)."))
        }
        return findings
    }

    static func cipherNames(_ document: ProfileDocument) -> [String] {
        var names: [String] = []
        for directive in ["cipher", "data-ciphers-fallback"] {
            names += document.arguments(of: directive).compactMap(\.first)
        }
        for directive in ["data-ciphers", "ncp-ciphers"] {
            for args in document.arguments(of: directive) {
                names += args.joined(separator: ":").split(separator: ":").map(String.init)
            }
        }
        return names.filter { !$0.isEmpty }
    }

    static func isRejectedCipher(_ name: String) -> Bool {
        let upper = name.uppercased()
        if upper == "NONE" { return true }
        return rejectedCipherPrefixes.contains { upper.hasPrefix($0) }
    }

    private static func tlsVersion(_ value: String) -> Double {
        Double(value.lowercased().replacingOccurrences(of: "or-highest", with: "")) ?? 1.2
    }

    // MARK: - Certificates

    /// SHA-1, MD5 and RSA below 2048 bit are rejected (SPEC 6). A self-signed root is a trust
    /// anchor whose own signature is not verified; for it SHA-1 is only a warning.
    static func checkCertificates(_ certificates: [(label: String, summary: CertificateSummary)]) -> [ImportFinding] {
        var findings: [ImportFinding] = []
        for (label, cert) in certificates {
            let digest = cert.signatureDigest.uppercased()
            let weakDigest = digest == "SHA1" || digest == "MD5" || digest == "MD4"
            if weakDigest && !cert.isSelfSigned {
                findings.append(ImportFinding(severity: .rejected,
                    message: String(localized: "Das Zertifikat „\(cert.subject)“ (\(label)) ist mit \(digest) signiert. Zertifikate mit SHA-1 oder MD5 werden abgelehnt.")))
            } else if weakDigest {
                findings.append(ImportFinding(severity: .warning,
                    message: String(localized: "Die Stammzertifizierungsstelle „\(cert.subject)“ ist mit \(digest) selbst signiert. Das ist unbedenklich, sollte aber erneuert werden.")))
            }
            if cert.keyType == "RSA", cert.keyBits < 2048 {
                findings.append(ImportFinding(severity: .rejected,
                    message: String(localized: "Das Zertifikat „\(cert.subject)“ (\(label)) hat einen RSA-Schlüssel mit \(cert.keyBits) Bit. Unter 2048 Bit wird abgelehnt.")))
            }
        }
        return findings
    }
}

/// Plain copy of OVPNCertificateSummary, so the rules stay testable without OpenSSL.
nonisolated struct CertificateSummary: Sendable, Equatable {
    var subject: String
    var signatureDigest: String
    var keyType: String
    var keyBits: Int
    var isSelfSigned: Bool
}

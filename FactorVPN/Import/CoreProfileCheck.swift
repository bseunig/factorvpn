import CoreGraphics
import Foundation
import ImageIO
import Vision

/// The core's own view of a profile (`eval_config`, SPEC 7), computed in the app.
nonisolated struct CoreEvaluation: Sendable, Equatable {
    var error: String?
    var autologin = false
    var staticChallenge = ""
    var staticChallengeEcho = false
    var privateKeyPasswordRequired = false
    var userlockedUsername = ""
    var friendlyName = ""

    static func evaluate(_ profile: String, keyPassphrase: String = "") -> CoreEvaluation {
        // C++ exceptions cannot unwind through the JIT of Xcode previews; the core throws internally.
        if ProcessInfo.processInfo.environment["XCODE_RUNNING_FOR_PREVIEWS"] == "1" { return CoreEvaluation() }
        let client = OVPNClient(eventHandler: { _ in }, logHandler: { _ in })
        let configuration = OVPNConfiguration()
        let data = Data(profile.utf8)
        configuration.profileData = data
        if !keyPassphrase.isEmpty { configuration.privateKeyPassword = Data(keyPassphrase.utf8) }
        configuration.disableClientCertificate = !data.withUnsafeBytes(ProfileScan.hasClientCertificate)
        let info = client.apply(configuration)
        configuration.profileData = nil
        configuration.privateKeyPassword = nil
        guard !info.isError else { return CoreEvaluation(error: info.message.isEmpty ? String(localized: "Unbekannter Fehler") : info.message) }
        return CoreEvaluation(autologin: info.autologin, staticChallenge: info.staticChallenge,
                              staticChallengeEcho: info.staticChallengeEcho,
                              privateKeyPasswordRequired: info.privateKeyPasswordRequired,
                              userlockedUsername: info.userlockedUsername, friendlyName: info.friendlyName)
    }
}

nonisolated enum CertificateInspector {
    /// Certificates of the inline blocks that the client checks or presents.
    static func certificates(in document: ProfileDocument) -> (certificates: [(label: String, summary: CertificateSummary)], unreadable: Int) {
        var result: [(String, CertificateSummary)] = []
        var unreadable = 0
        for (tag, label) in [("ca", String(localized: "Zertifizierungsstelle")), ("cert", String(localized: "Client-Zertifikat")),
                             ("extra-certs", String(localized: "Zwischenzertifikat"))] {
            for body in document.inlines(tag) {
                var failures = 0
                for cert in OVPNProfileTools.certificates(inPEM: Data(body.utf8), parseFailures: &failures) {
                    result.append((label, CertificateSummary(subject: cert.subject, signatureDigest: cert.signatureDigest,
                                                             keyType: cert.keyType, keyBits: cert.keyBits, isSelfSigned: cert.isSelfSigned)))
                }
                unreadable += failures
            }
        }
        return (result, unreadable)
    }

    /// The key buffer is handed over once from the worker task and never shared afterwards.
    enum PKCS12Result: @unchecked Sendable {
        case ok(certificate: String, key: NSMutableData, ca: String)
        case wrongPassword
        case invalid
    }

    static func openPKCS12(_ data: Data, password: String) -> PKCS12Result {
        let contents = OVPNProfileTools.openPKCS12(data, password: Data(password.utf8))
        switch contents.status {
        case .OK: return .ok(certificate: contents.certificatePEM, key: contents.privateKeyPEM, ca: contents.caPEM)
        case .wrongPassword: return .wrongPassword
        default: return .invalid
        }
    }
}

/// TOTP secret entry as text, `otpauth://` URI or QR image (SPEC 4.2).
nonisolated enum TOTPInput {
    enum Problem: Error, Equatable, Sendable {
        case empty
        case invalidSecret
        case invalidURI
        case noQRCode
    }

    struct Parsed: Equatable, Sendable {
        var base32: String
        var parameters: TOTPParameters
        var label: String?
    }

    static func parse(_ text: String, parameters: TOTPParameters) throws(Problem) -> Parsed {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { throw .empty }
        if trimmed.lowercased().hasPrefix("otpauth:") {
            guard let uri = try? TOTPURI.parse(trimmed) else { throw .invalidURI }
            return Parsed(base32: uri.secret, parameters: uri.parameters, label: uri.label.isEmpty ? nil : uri.label)
        }
        guard (try? TOTP(base32Secret: trimmed, algorithm: parameters.algorithm, digits: parameters.digits,
                         period: parameters.period)) != nil else { throw .invalidSecret }
        return Parsed(base32: trimmed, parameters: parameters, label: nil)
    }

    /// The first QR code with an otpauth URI in the image.
    static func uri(inImage data: Data) async throws(Problem) -> String {
        var request = DetectBarcodesRequest()
        request.symbologies = [.qr]
        let observations: [BarcodeObservation]
        do {
            observations = try await request.perform(on: data, orientation: nil)
        } catch {
            throw .noQRCode
        }
        guard let payload = observations.compactMap(\.payloadString).first(where: { $0.lowercased().hasPrefix("otpauth:") }) else {
            throw .noQRCode
        }
        return payload
    }
}

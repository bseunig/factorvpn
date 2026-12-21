import Foundation

/// An OpenVPN profile as lines: directives, inline blocks (`<ca>…</ca>`) and everything else
/// (comments, blank lines), so a profile can be changed and written back without losing anything.
nonisolated struct ProfileDocument: Sendable, Equatable {
    enum Line: Sendable, Equatable {
        case directive(name: String, arguments: [String])
        case inline(tag: String, body: String)
        case other(String)
    }

    enum ParseError: Error, Equatable, Sendable {
        case unterminatedBlock(String)
        case tooLarge
        case notText
    }

    /// The core refuses larger profiles (`ProfileParseLimits::MAX_PROFILE_SIZE`).
    static let maxSize = 256 * 1024

    var lines: [Line]

    static func parse(_ data: Data) throws(ParseError) -> ProfileDocument {
        guard data.count <= maxSize else { throw .tooLarge }
        guard let text = String(data: data, encoding: .utf8), !text.contains("\0") else { throw .notText }
        return try parse(text)
    }

    static func parse(_ text: String) throws(ParseError) -> ProfileDocument {
        var lines: [Line] = []
        var block: (tag: String, body: [Substring])?
        for raw in text.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline) {
            let trimmed = raw.trimmingCharacters(in: .whitespaces)
            if let open = block {
                if trimmed.lowercased() == "</\(open.tag)>" {
                    lines.append(.inline(tag: open.tag, body: open.body.joined(separator: "\n")))
                    block = nil
                } else {
                    block?.body.append(raw)
                }
                continue
            }
            if trimmed.hasPrefix("<"), trimmed.hasSuffix(">"), !trimmed.hasPrefix("</") {
                block = (String(trimmed.dropFirst().dropLast()).lowercased(), [])
                continue
            }
            if trimmed.isEmpty || trimmed.hasPrefix("#") || trimmed.hasPrefix(";") {
                lines.append(.other(String(raw)))
                continue
            }
            let tokens = tokenize(trimmed)
            guard let name = tokens.first else {
                lines.append(.other(String(raw)))
                continue
            }
            // Leading "--" is accepted by OpenVPN in profiles as well.
            let directive = name.hasPrefix("--") ? String(name.dropFirst(2)) : name
            lines.append(.directive(name: directive.lowercased(), arguments: Array(tokens.dropFirst())))
        }
        if let open = block { throw .unterminatedBlock(open.tag) }
        while case .other(let last)? = lines.last, last.trimmingCharacters(in: .whitespaces).isEmpty { lines.removeLast() }
        return ProfileDocument(lines: lines)
    }

    /// Whitespace-separated, with double and single quotes and backslash escapes as in OpenVPN.
    static func tokenize(_ line: String) -> [String] {
        var tokens: [String] = []
        var current = ""
        var inToken = false
        var quote: Character?
        var escape = false
        for c in line {
            if escape {
                current.append(c)
                escape = false
                continue
            }
            if c == "\\", quote != "'" {
                escape = true
                inToken = true
                continue
            }
            if let q = quote {
                if c == q { quote = nil } else { current.append(c) }
                continue
            }
            if c == "\"" || c == "'" {
                quote = c
                inToken = true
                continue
            }
            if c == "#" || c == ";", !inToken, current.isEmpty {
                break // trailing comment
            }
            if c.isWhitespace {
                if inToken { tokens.append(current); current = ""; inToken = false }
                continue
            }
            current.append(c)
            inToken = true
        }
        if inToken { tokens.append(current) }
        return tokens
    }

    func render() -> String {
        lines.map { line -> String in
            switch line {
            case .directive(let name, let arguments):
                ([name] + arguments.map(Self.quoted)).joined(separator: " ")
            case .inline(let tag, let body):
                "<\(tag)>\n\(body.hasSuffix("\n") ? String(body.dropLast()) : body)\n</\(tag)>"
            case .other(let text):
                text
            }
        }.joined(separator: "\n") + "\n"
    }

    private static func quoted(_ argument: String) -> String {
        guard argument.isEmpty || argument.contains(where: { $0.isWhitespace || $0 == "\"" || $0 == "\\" || $0 == "#" || $0 == ";" || $0 == "'" }) else {
            return argument
        }
        return "\"" + argument.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"") + "\""
    }

    // MARK: - Queries

    func arguments(of name: String) -> [[String]] {
        lines.compactMap { if case .directive(name, let args) = $0 { args } else { nil } }
    }

    func has(_ name: String) -> Bool { !arguments(of: name).isEmpty }

    func inline(_ tag: String) -> String? {
        for line in lines { if case .inline(tag, let body) = line { return body } }
        return nil
    }

    func hasInline(_ tag: String) -> Bool { inline(tag) != nil }

    var remotes: [RemoteChoice] {
        let defaultProto = Self.transport(arguments(of: "proto").last?.first ?? "udp")
        let defaultPort = arguments(of: "port").last?.first ?? "1194"
        var result: [RemoteChoice] = []
        for args in arguments(of: "remote") {
            guard let host = args.first else { continue }
            let port = args.count > 1 ? args[1] : defaultPort
            let proto = args.count > 2 ? Self.transport(args[2]) : defaultProto
            result.append(RemoteChoice(host: host, port: port, proto: proto))
        }
        // <connection> blocks carry their own remote lines.
        for line in lines {
            guard case .inline("connection", let body) = line, let inner = try? Self.parse(body) else { continue }
            result.append(contentsOf: inner.remotes)
        }
        return result
    }

    /// "udp", "tcp-client", "udp6" … reduced to what the core's protoOverride accepts.
    static func transport(_ value: String) -> String {
        value.lowercased().hasPrefix("tcp") ? "tcp" : "udp"
    }

    // MARK: - Changes

    mutating func remove(_ name: String) {
        lines.removeAll { if case .directive(name, _) = $0 { true } else { false } }
    }

    mutating func replaceDirective(at index: Int, with replacement: [Line]) {
        lines.replaceSubrange(index...index, with: replacement)
    }

    mutating func setInline(_ tag: String, body: String) {
        if let index = lines.firstIndex(where: { if case .inline(tag, _) = $0 { true } else { false } }) {
            lines[index] = .inline(tag: tag, body: body)
        } else {
            lines.append(.inline(tag: tag, body: body))
        }
    }
}

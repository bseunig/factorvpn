import Foundation

/// An OpenVPN profile as lines: directives, inline blocks (`<ca>…</ca>`) and everything else
/// (comments, blank lines), so a profile can be changed and written back without losing anything.
nonisolated struct ProfileDocument: Sendable, Equatable {
    enum Line: Sendable, Equatable {
        /// `optional`: written as `setenv opt NAME …`. The core turns that into the directive NAME and
        /// only warns if it does not know it; the import has to treat it as NAME, too.
        case directive(name: String, arguments: [String], optional: Bool = false)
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
            if directive.lowercased() == "setenv", tokens.count >= 3, tokens[1] == "opt" {
                lines.append(.directive(name: tokens[2].lowercased(), arguments: Array(tokens.dropFirst(3)), optional: true))
                continue
            }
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
            case .directive(let name, let arguments, let optional):
                ((optional ? ["setenv", "opt"] : []) + [name].map(Self.quoted) + arguments.map(Self.quoted)).joined(separator: " ")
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
        lines.compactMap { if case .directive(name, let args, _) = $0 { args } else { nil } }
    }

    func has(_ name: String) -> Bool { !arguments(of: name).isEmpty }

    func inline(_ tag: String) -> String? {
        for line in lines { if case .inline(tag, let body) = line { return body } }
        return nil
    }

    /// Every block with this tag: the core joins several `<ca>` blocks and otherwise uses the last one.
    func inlines(_ tag: String) -> [String] {
        lines.compactMap { if case .inline(tag, let body) = $0 { body } else { nil } }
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
        lines.removeAll { if case .directive(name, _, _) = $0 { true } else { false } }
    }

    private static let metaPrefix = "# OVPN_ACCESS_SERVER_"
    /// Read by the core for display only.
    private static let harmlessMeta: Set<String> = ["PROFILE", "FRIENDLY_NAME", "USERNAME"]

    /// The core reads comments `# OVPN_ACCESS_SERVER_<name>=<value>` as directives, even inside inline
    /// blocks. Returns the names of removed ones that OpenVPN would have obeyed (always lower case).
    mutating func removeHiddenDirectives() -> [String] {
        var removed: [String] = []
        func keeps(_ line: Substring) -> Bool {
            guard line.hasPrefix(Self.metaPrefix) else { return true }
            let name = String(line.dropFirst(Self.metaPrefix.count).prefix { $0 != "=" })
            if Self.harmlessMeta.contains(name) { return true }
            if !name.hasPrefix("</"), name.contains(where: \.isLowercase) { removed.append(name) }
            return false
        }
        lines = lines.compactMap { line in
            switch line {
            case .directive: line
            case .other(let text): keeps(text[...]) ? line : nil
            case .inline(let tag, let body):
                .inline(tag: tag, body: body.split(separator: "\n", omittingEmptySubsequences: false).filter(keeps).joined(separator: "\n"))
            }
        }
        return removed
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

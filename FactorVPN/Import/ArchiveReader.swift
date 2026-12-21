import Compression
import Foundation

/// Reads `.zip` and `.tgz` exports into memory. Archives are untrusted (SPEC 7): anything that is
/// not a plain file with a harmless relative path, or that is too large, rejects the whole archive.
nonisolated enum ArchiveReader {
    struct Limits: Sendable {
        var archiveBytes = 8 << 20
        var entryBytes = 1 << 20
        var totalBytes = 8 << 20
        var entries = 256
    }

    enum Failure: Error, Equatable, Sendable {
        case notAnArchive
        case archiveTooLarge
        case tooManyEntries
        case entryTooLarge(String)
        case unsafePath(String)
        case link(String)
        case specialFile(String)
        case encrypted(String)
        case unsupportedCompression(String)
        case zip64
        case corrupt(String)
    }

    enum Kind: Sendable { case zip, tarGzip }

    static func kind(of data: Data) -> Kind? {
        if data.starts(with: [0x50, 0x4b, 0x03, 0x04]) || data.starts(with: [0x50, 0x4b, 0x05, 0x06]) { return .zip }
        if data.starts(with: [0x1f, 0x8b]) { return .tarGzip }
        return nil
    }

    /// Files by normalized relative path. Directories and macOS metadata (`__MACOSX/`, `._*`) are skipped.
    static func read(_ data: Data, limits: Limits = Limits()) throws(Failure) -> [String: Data] {
        guard data.count <= limits.archiveBytes else { throw .archiveTooLarge }
        switch kind(of: data) {
        case .zip: return try readZip([UInt8](data), limits: limits)
        case .tarGzip: return try readTar(try gunzip([UInt8](data), limit: limits.totalBytes + 1024 * 1024), limits: limits)
        case nil: throw .notAnArchive
        }
    }

    // MARK: - Paths

    /// nil for entries to skip silently; throws for paths that try to leave the archive.
    static func normalizedPath(_ raw: String) throws(Failure) -> String? {
        guard !raw.contains("\0") else { throw .unsafePath(raw) }
        // Some Windows tools write backslashes; treat them as separators before checking.
        let unified = raw.replacingOccurrences(of: "\\", with: "/")
        if unified.hasPrefix("/") || unified.hasPrefix("~") { throw .unsafePath(raw) }
        if let first = unified.split(separator: "/").first, first.count == 2, first.hasSuffix(":") { throw .unsafePath(raw) }
        let parts = unified.split(separator: "/", omittingEmptySubsequences: true).filter { $0 != "." }
        if parts.contains("..") { throw .unsafePath(raw) }
        guard let last = parts.last else { return nil }
        if parts.first == "__MACOSX" || last.hasPrefix("._") || last == ".DS_Store" { return nil }
        return parts.joined(separator: "/")
    }

    // MARK: - ZIP

    private static func u16(_ b: [UInt8], _ o: Int) -> Int { Int(b[o]) | Int(b[o + 1]) << 8 }
    private static func u32(_ b: [UInt8], _ o: Int) -> Int { u16(b, o) | u16(b, o + 2) << 16 }

    private static func readZip(_ b: [UInt8], limits: Limits) throws(Failure) -> [String: Data] {
        // End of central directory: 22 bytes plus a comment of up to 65535 bytes.
        guard b.count >= 22 else { throw .corrupt("zu kurz") }
        var eocd = -1
        var i = b.count - 22
        let lowest = max(0, b.count - 22 - 65535)
        while i >= lowest {
            if b[i] == 0x50, b[i + 1] == 0x4b, b[i + 2] == 0x05, b[i + 3] == 0x06 { eocd = i; break }
            i -= 1
        }
        guard eocd >= 0 else { throw .corrupt("Verzeichnis fehlt") }
        let count = u16(b, eocd + 10)
        let cdSize = u32(b, eocd + 12)
        let cdOffset = u32(b, eocd + 16)
        if count == 0xffff || cdSize == 0xffff_ffff || cdOffset == 0xffff_ffff { throw .zip64 }
        guard count <= limits.entries else { throw .tooManyEntries }
        guard cdOffset + cdSize <= eocd else { throw .corrupt("Verzeichnis außerhalb") }

        var files: [String: Data] = [:]
        var total = 0
        var p = cdOffset
        for _ in 0..<count {
            guard p + 46 <= eocd, u32(b, p) == 0x0201_4b50 else { throw .corrupt("Eintrag") }
            let madeBy = u16(b, p + 4) >> 8
            let flags = u16(b, p + 8)
            let method = u16(b, p + 10)
            let compressed = u32(b, p + 20)
            let size = u32(b, p + 24)
            let nameLength = u16(b, p + 28)
            let extraLength = u16(b, p + 30)
            let commentLength = u16(b, p + 32)
            let external = u32(b, p + 38)
            let localOffset = u32(b, p + 42)
            guard p + 46 + nameLength <= eocd else { throw .corrupt("Name") }
            let rawName = String(decoding: b[(p + 46)..<(p + 46 + nameLength)], as: UTF8.self)
            p += 46 + nameLength + extraLength + commentLength
            if compressed == 0xffff_ffff || size == 0xffff_ffff || localOffset == 0xffff_ffff { throw .zip64 }

            let isDirectory = rawName.hasSuffix("/") || rawName.hasSuffix("\\")
            guard let name = try normalizedPath(rawName) else { continue }
            if isDirectory { continue }
            // Unix mode in the upper half of the external attributes (made by 3 = Unix).
            if madeBy == 3 {
                let type = (external >> 16) & 0o170000
                if type == 0o120000 { throw .link(name) }
                if type != 0 && type != 0o100000 { throw .specialFile(name) }
            }
            if flags & 0x1 != 0 { throw .encrypted(name) }
            guard size <= limits.entryBytes else { throw .entryTooLarge(name) }
            total += size
            guard total <= limits.totalBytes else { throw .archiveTooLarge }

            guard localOffset + 30 <= b.count, u32(b, localOffset) == 0x0403_4b50 else { throw .corrupt(name) }
            let dataStart = localOffset + 30 + u16(b, localOffset + 26) + u16(b, localOffset + 28)
            guard dataStart + compressed <= b.count else { throw .corrupt(name) }
            let raw = Array(b[dataStart..<(dataStart + compressed)])
            let content: [UInt8]
            switch method {
            case 0:
                guard compressed == size else { throw .corrupt(name) }
                content = raw
            case 8:
                content = try inflate(raw, expectedSize: size, name: name)
            default:
                throw .unsupportedCompression(name)
            }
            guard files[name] == nil else { throw .corrupt("doppelt: \(name)") }
            files[name] = Data(content)
        }
        return files
    }

    /// Raw DEFLATE (COMPRESSION_ZLIB has no header). The output buffer is one byte larger than
    /// declared, so a bomb that lies about its size shows up as a mismatch.
    private static func inflate(_ input: [UInt8], expectedSize: Int, name: String) throws(Failure) -> [UInt8] {
        if expectedSize == 0 { return [] }
        var output = [UInt8](repeating: 0, count: expectedSize + 1)
        let written = output.withUnsafeMutableBufferPointer { out in
            input.withUnsafeBufferPointer { inp in
                compression_decode_buffer(out.baseAddress!, out.count, inp.baseAddress!, inp.count, nil, COMPRESSION_ZLIB)
            }
        }
        guard written == expectedSize else { throw .corrupt(name) }
        output.removeLast()
        return output
    }

    // MARK: - gzip and tar

    static func gunzip(_ b: [UInt8], limit: Int) throws(Failure) -> [UInt8] {
        guard b.count >= 18, b[0] == 0x1f, b[1] == 0x8b, b[2] == 8 else { throw .notAnArchive }
        let flags = b[3]
        var p = 10
        if flags & 0x04 != 0 {
            guard p + 2 <= b.count else { throw .corrupt("gzip") }
            p += 2 + u16(b, p)
        }
        for bit: UInt8 in [0x08, 0x10] where flags & bit != 0 {
            while p < b.count, b[p] != 0 { p += 1 }
            p += 1
        }
        if flags & 0x02 != 0 { p += 2 }
        guard p < b.count - 8 else { throw .corrupt("gzip") }
        let body = Array(b[p..<(b.count - 8)])

        var output: [UInt8] = []
        let chunk = 64 * 1024
        let streamPointer = UnsafeMutablePointer<compression_stream>.allocate(capacity: 1)
        defer { streamPointer.deallocate() }
        guard compression_stream_init(streamPointer, COMPRESSION_STREAM_DECODE, COMPRESSION_ZLIB) == COMPRESSION_STATUS_OK else {
            throw .corrupt("gzip")
        }
        defer { compression_stream_destroy(streamPointer) }
        let buffer = UnsafeMutablePointer<UInt8>.allocate(capacity: chunk)
        defer { buffer.deallocate() }
        var failure: Failure?
        body.withUnsafeBufferPointer { input in
            streamPointer.pointee.src_ptr = input.baseAddress!
            streamPointer.pointee.src_size = input.count
            while true {
                streamPointer.pointee.dst_ptr = buffer
                streamPointer.pointee.dst_size = chunk
                let status = compression_stream_process(streamPointer, Int32(COMPRESSION_STREAM_FINALIZE.rawValue))
                let produced = chunk - streamPointer.pointee.dst_size
                output.append(contentsOf: UnsafeBufferPointer(start: buffer, count: produced))
                if output.count > limit { failure = .archiveTooLarge; return }
                if status == COMPRESSION_STATUS_END { return }
                if status != COMPRESSION_STATUS_OK || (produced == 0 && streamPointer.pointee.src_size == 0) {
                    failure = .corrupt("gzip"); return
                }
            }
        }
        if let failure { throw failure }
        return output
    }

    private static func octal(_ b: [UInt8], _ o: Int, _ length: Int) throws(Failure) -> Int {
        var value = 0
        for byte in b[o..<(o + length)] {
            if byte == 0 || byte == 0x20 { if value > 0 { break } else { continue } }
            guard (0x30...0x37).contains(byte) else { throw .corrupt("tar") }
            value = value * 8 + Int(byte - 0x30)
            guard value < 1 << 40 else { throw .corrupt("tar") }
        }
        return value
    }

    private static func cString(_ b: [UInt8], _ o: Int, _ length: Int) -> String {
        let slice = b[o..<(o + length)]
        let end = slice.firstIndex(of: 0) ?? slice.endIndex
        return String(decoding: b[o..<end], as: UTF8.self)
    }

    private static func readTar(_ b: [UInt8], limits: Limits) throws(Failure) -> [String: Data] {
        var files: [String: Data] = [:]
        var p = 0
        var total = 0
        var entries = 0
        var pendingName: String?
        while p + 512 <= b.count {
            if b[p..<(p + 512)].allSatisfy({ $0 == 0 }) { break }
            let size = try octal(b, p + 124, 12)
            let type = b[p + 156]
            var name = cString(b, p, 100)
            if Array(b[(p + 257)..<(p + 262)]) == Array("ustar".utf8) {
                let prefix = cString(b, p + 345, 155)
                if !prefix.isEmpty { name = prefix + "/" + name }
            }
            let dataStart = p + 512
            guard dataStart + size <= b.count else { throw .corrupt("tar") }
            let content = Array(b[dataStart..<(dataStart + size)])
            p = dataStart + (size + 511) / 512 * 512
            entries += 1
            guard entries <= limits.entries * 2 else { throw .tooManyEntries }

            switch type {
            case UInt8(ascii: "x"):
                // pax header: only the path matters; a link target means a link.
                guard size <= 64 * 1024 else { throw .corrupt("pax") }
                for record in String(decoding: content, as: UTF8.self).split(separator: "\n") {
                    guard let space = record.firstIndex(of: " ") else { continue }
                    let pair = record[record.index(after: space)...]
                    if pair.hasPrefix("path=") { pendingName = String(pair.dropFirst(5)) }
                    if pair.hasPrefix("linkpath=") { throw .link(pendingName ?? name) }
                }
                continue
            case UInt8(ascii: "g"):
                continue
            case UInt8(ascii: "L"):
                guard size <= 4096 else { throw .corrupt("Name") }
                pendingName = String(decoding: content.prefix { $0 != 0 }, as: UTF8.self)
                continue
            default:
                break
            }
            if let pendingName { name = pendingName }
            pendingName = nil
            switch type {
            case UInt8(ascii: "0"), 0, UInt8(ascii: "7"):
                guard let path = try normalizedPath(name) else { continue }
                guard size <= limits.entryBytes else { throw .entryTooLarge(path) }
                total += size
                guard total <= limits.totalBytes else { throw .archiveTooLarge }
                guard files.count < limits.entries else { throw .tooManyEntries }
                guard files[path] == nil else { throw .corrupt("doppelt: \(path)") }
                files[path] = Data(content)
            case UInt8(ascii: "5"):
                _ = try normalizedPath(name)
            case UInt8(ascii: "1"), UInt8(ascii: "2"):
                throw .link(name)
            default:
                throw .specialFile(name)
            }
        }
        return files
    }
}

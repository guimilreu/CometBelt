import Foundation

/// The files a packed script was made from, when the site gives them away.
nonisolated struct SourceMap: Equatable, Sendable {
    static let limit = 20_000_000

    struct File: Equatable, Identifiable, Sendable {
        let id: Int
        let name: String, text: String
    }
    enum Failure: LocalizedError, Equatable {
        case notAMap, tooBig, away(String), missing(Int), noFiles

        var errorDescription: String? {
            switch self {
            case .notAMap: "What came back is not a source map"
            case .tooBig: "The source map is bigger than 20 MB, so it was not read"
            case .away(let origin): "This map is big, so a page of its own site has to read it. Open \(origin) in the browser and try again"
            case .missing(let status): "The site has no source map there (it answered \(status))"
            case .noFiles: "The map only has the names of the files, not what they say"
            }
        }
    }
    var files: [File] = []
    /// Files that the map names without saying what they hold.
    var missing: [String] = []

    @concurrent static func make(_ text: String) async throws -> SourceMap { try read(text) }
    static func read(_ text: String) throws -> SourceMap {
        guard text.utf8.count <= limit else { throw Failure.tooBig }
        // Some sites put )]}' first, so the file can't run as a script.
        let text = text.hasPrefix(")]}") ? text.drop { !$0.isNewline } : text[...]
        guard let json = JSON(data: Data(text.utf8)), json["version"].int == 3 else { throw Failure.notAMap }
        var map = SourceMap()
        // A map can be made of others, one for each part of the script.
        let parts = json["sections"].list.map { $0["map"] }
        for part in parts.isEmpty ? [json] : parts {
            let root = part["sourceRoot"].string ?? "", texts = part["sourcesContent"].list
            for (index, source) in part["sources"].list.enumerated() {
                let name = tidy(root.isEmpty ? source.string ?? "" : root + (root.hasSuffix("/") ? "" : "/") + (source.string ?? ""))
                if index < texts.count, let text = texts[index].string { map.files.append(File(id: map.files.count, name: name, text: text)) } else { map.missing.append(name) }
            }
        }
        guard !map.files.isEmpty || !map.missing.isEmpty else { throw Failure.notAMap }
        return map
    }
    private static func tidy(_ name: String) -> String {
        let name = name.replacing(/^webpack:\/\/[^\/]*\//, with: "").replacing(/^(\.\/)+/, with: "")
        return name.isEmpty ? "(no name)" : name
    }

    /// The text of a map written inside of the script itself.
    static func inside(_ address: String) -> String? {
        guard address.hasPrefix("data:"), let comma = address.firstIndex(of: ",") else { return nil }
        let body = String(address[address.index(after: comma)...])
        guard address[..<comma].hasSuffix(";base64") else { return body.removingPercentEncoding }
        return Data(base64Encoded: body.removingPercentEncoding ?? body, options: .ignoreUnknownCharacters).map { String(decoding: $0, as: UTF8.self) }
    }
    /// Where the map of a script is. Sites often stop naming it but leave the file, which is then next to the script.
    static func address(_ given: String, script: String) -> String? {
        guard let url = URL(string: script) else { return nil }
        if !given.isEmpty { return URL(string: given, relativeTo: url)?.absoluteString }
        guard var parts = URLComponents(url: url, resolvingAgainstBaseURL: true) else { return nil }
        (parts.query, parts.fragment, parts.percentEncodedPath) = (nil, nil, parts.percentEncodedPath + ".map")
        return parts.string
    }

    /// Reads a file of the same site from inside of a page, and stops when it is too big. A redirect could leave the scope, so none is followed.
    static func fetching(_ address: String) -> String {
        """
        (async () => {
          const answer = await fetch(\(JSON.text(address).written), { redirect: "error" });
          if (!answer.ok) return { status: answer.status };
          const reader = answer.body.getReader(), decoder = new TextDecoder();
          let size = 0, text = "";
          while (true) {
            const { done, value } = await reader.read();
            if (done) return { text: text + decoder.decode() };
            size += value.length;
            if (size > \(limit)) { reader.cancel(); return { isTooBig: true }; }
            text += decoder.decode(value, { stream: true });
          }
        })()
        """
    }
}

/// A script ready to be read: with lines, when it came packed, and with its map.
nonisolated struct ScriptReading: Sendable {
    let raw: String, shown: String, map: ScriptMap
    let isTidied: Bool
    private let tidy: String
    private static let longestLine = 20_000

    @concurrent static func make(_ raw: String, page: URL?, scope: Scope) async -> ScriptReading { ScriptReading(raw, page: page, scope: scope) }
    init(_ raw: String, page: URL?, scope: Scope) {
        (self.raw, isTidied) = (raw, ScriptPieces.isPacked(raw))
        tidy = isTidied ? ScriptPieces.tidy(raw) : raw
        map = ScriptMap.read(tidy, page: page, scope: scope)
        shown = Self.cut(tidy)
    }
    /// One text of a megabyte in a single line would freeze the screen.
    private static func cut(_ text: String) -> String {
        var isLong = false, start = 0, at = 0
        for byte in text.utf8 { at += 1; if byte == 10 { start = at } else if at - start > longestLine { isLong = true; break } }
        guard isLong else { return text }
        return text.split(separator: "\n", omittingEmptySubsequences: false).map { line in
            line.utf8.count <= longestLine ? String(line) : "\(line.prefix(longestLine / 4)) [\((line.utf8.count - longestLine / 4).formatted(.byteCount(style: .file))) more in this line, not shown]"
        }.joined(separator: "\n")
    }

    /// Where a line starts in the text that shows, counted as the text view counts.
    func start(of line: Int) -> Int {
        var left = line - 1, at = 0
        guard left > 0 else { return 0 }
        for unit in shown.utf16 { at += 1; if unit == 10 { left -= 1; if left == 0 { return at } } }
        return 0
    }

    /// The place in the original of a place in the text that shows. Both have the same pieces in the same order.
    @concurrent func original(_ place: Int) async -> Int {
        let before = shown.utf16.prefix(place), line = before.count { $0 == 10 }
        let column = String(decoding: Array(before.reversed().prefix { $0 != 10 }.reversed()), as: UTF16.self).utf8.count
        var start = 0, left = line
        if left > 0 { for (index, byte) in tidy.utf8.enumerated() where byte == 10 { left -= 1; if left == 0 { start = index + 1; break } } }
        let target = min(start + column, tidy.utf8.count)
        guard isTidied else { return target }
        let now = ScriptPieces(tidy, keepsComments: true), first = ScriptPieces(raw, keepsComments: true)
        guard now.count == first.count, let index = now.starts.lastIndex(where: { $0 <= target }) else { return 0 }
        return first.starts[index] + min(target - now.starts[index], now.ends[index] - now.starts[index])
    }

    @concurrent static func find(_ query: String, in text: String) async -> [NSRange] {
        let text = text as NSString
        var found: [NSRange] = [], from = 0
        while found.count < 5000, !Task.isCancelled {
            let hit = text.range(of: query, options: .caseInsensitive, range: NSRange(location: from, length: text.length - from))
            guard hit.location != NSNotFound, hit.length > 0 else { break }
            found.append(hit)
            from = NSMaxRange(hit)
        }
        return found
    }
}

/// An original on its way to be changed. Of a big one only a piece is open at a time, so writing stays quick.
nonisolated struct ScriptDraft: Equatable, Sendable {
    private var before = "", after = ""
    var piece = ""
    let isWhole: Bool
    /// Where the piece was opened for, counted from its start.
    private var place = 0

    init(_ text: String, at place: Int = 0) {
        isWhole = text.utf8.count <= 50_000 && !text.utf8.split(separator: 10).contains { $0.count > 10_000 }
        if isWhole { piece = text } else { open(text, at: place) }
    }
    var whole: String { before + piece + after }

    private mutating func open(_ text: String, at place: Int) {
        let letters = text.unicodeScalars, count = text.utf8.count
        func index(_ offset: Int) -> String.Index {
            var offset = min(max(0, offset), count)
            while true {
                if let index = text.utf8.index(text.startIndex, offsetBy: offset).samePosition(in: letters) { return index }
                offset -= 1
            }
        }
        let start = index(place - 600), end = index(place + 12_000)
        (before, piece, after) = (String(letters[..<start]), String(letters[start..<end]), String(letters[end...]))
        self.place = place - before.utf8.count
    }
    /// Goes to the next place with a text, and keeps what was written until now.
    mutating func go(to query: String) -> Bool {
        let text = whole, from = text.utf8.index(text.startIndex, offsetBy: min(before.utf8.count + place + 1, text.utf8.count))
        let start = from.samePosition(in: text.unicodeScalars) ?? text.startIndex
        guard !query.isEmpty, let hit = text.range(of: query, options: .caseInsensitive, range: start..<text.endIndex) ?? text.range(of: query, options: .caseInsensitive) else { return false }
        open(text, at: text.utf8.distance(from: text.startIndex, to: hit.lowerBound))
        return true
    }
}

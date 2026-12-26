import Foundation

/// The words, texts and marks of a script, found in one pass and without running anything.
nonisolated struct ScriptPieces: Sendable {
    enum Kind: UInt8, Sendable { case word, number, text, template, regex, comment, mark }

    let bytes: [UInt8]
    private(set) var kinds: [Kind] = [], starts: [Int] = [], ends: [Int] = []
    /// The other end of a bracket, or the next part of a template with ${...}. The outer one is the bracket a piece is inside of. Both are -1 for none.
    private(set) var partners: [Int] = [], outers: [Int] = []
    var count: Int { kinds.count }

    init(_ text: String, keepsComments: Bool = false) {
        let bytes = Array(text.utf8)
        self.bytes = bytes
        var kinds: [Kind] = [], starts: [Int] = [], ends: [Int] = [], partners: [Int] = [], outers: [Int] = [], open: [Int] = []
        bytes.withUnsafeBufferPointer { code in
            let count = code.count
            var at = 0, last = -1, noRegexBefore = 0
            func add(_ kind: Kind, to end: Int) {
                kinds.append(kind)
                starts.append(at)
                ends.append(end)
                partners.append(-1)
                outers.append(open.last ?? -1)
                if kind != .comment { last = kinds.count - 1 }
                at = end
            }
            func close() {
                guard let opener = open.popLast() else { return }
                partners[opener] = kinds.count
            }
            func template(from start: Int) {
                var end = start + 1
                while end < count {
                    if code[end] == UInt8(ascii: "\\") { end += 2; continue }
                    if code[end] == UInt8(ascii: "`") { return add(.template, to: end + 1) }
                    if code[end] == UInt8(ascii: "$"), end + 1 < count, code[end + 1] == UInt8(ascii: "{") {
                        add(.template, to: end + 2)
                        return open.append(kinds.count - 1)
                    }
                    end += 1
                }
                add(.template, to: count)
            }
            func word(_ index: Int) -> String { index >= 0 && kinds[index] == .word && ends[index] - starts[index] <= 10 ? String(decoding: code[starts[index]..<ends[index]], as: UTF8.self) : "" }
            /// A slash after a value divides. Anywhere else it starts a regular expression.
            func startsRegex() -> Bool {
                guard last >= 0 else { return true }
                switch kinds[last] {
                case .number, .text, .regex, .comment: return false
                case .template: return open.last == last
                case .word: return Self.beforeValue.contains(word(last)) && !(last > 0 && ends[last - 1] - starts[last - 1] == 1 && code[starts[last - 1]] == UInt8(ascii: "."))
                case .mark:
                    switch code[starts[last]] {
                    case UInt8(ascii: "]"): return false
                    case UInt8(ascii: ")"): return ["if", "while", "for", "with"].contains(word((partners[last] >= 0 ? partners[last] : 0) - 1))
                    case UInt8(ascii: "+"), UInt8(ascii: "-"): return !(ends[last] - starts[last] == 2 && code[starts[last] + 1] == code[starts[last]] && last > 0 && kinds[last - 1] != .mark)
                    default: return true
                    }
                }
            }
            func regexEnd() -> Int? {
                var end = at + 1, isInClass = false
                while end < count, end - at < 50_000 {
                    switch code[end] {
                    case UInt8(ascii: "\\"): end += 1
                    case UInt8(ascii: "["): isInClass = true
                    case UInt8(ascii: "]"): isInClass = false
                    case UInt8(ascii: "/") where !isInClass:
                        end += 1
                        while end < count, Self.isWord(code[end]) { end += 1 }
                        return end
                    // Without this, a file where each slash looks like a start would be read over and over.
                    case 10, 13: noRegexBefore = end; return nil
                    default: break
                    }
                    end += 1
                }
                noRegexBefore = min(end, count)
                return nil
            }

            while at < count {
                let byte = code[at], next = at + 1 < count ? code[at + 1] : 0
                switch byte {
                case 9...13, 32: at += 1
                case UInt8(ascii: "\""), UInt8(ascii: "'"):
                    var end = at + 1
                    while end < count, code[end] != byte, code[end] != 10, code[end] != 13 {
                        if code[end] == UInt8(ascii: "\\") { end += end + 2 < count && code[end + 1] == 13 && code[end + 2] == 10 ? 3 : 2 } else { end += 1 }
                    }
                    add(.text, to: min(count, end < count && code[end] == byte ? end + 1 : end))
                case UInt8(ascii: "`"): template(from: at)
                case UInt8(ascii: "/") where next == UInt8(ascii: "/"), UInt8(ascii: "#") where at == 0 && next == UInt8(ascii: "!"):
                    var end = at + 2
                    while end < count, code[end] != 10, code[end] != 13 { end += 1 }
                    if keepsComments { add(.comment, to: end) } else { at = end }
                case UInt8(ascii: "/") where next == UInt8(ascii: "*"):
                    var end = at + 2
                    while end + 1 < count, !(code[end] == UInt8(ascii: "*") && code[end + 1] == UInt8(ascii: "/")) { end += 1 }
                    end = min(count, end + 2)
                    if keepsComments { add(.comment, to: end) } else { at = end }
                case UInt8(ascii: "/"):
                    if at >= noRegexBefore, startsRegex(), let end = regexEnd() { add(.regex, to: min(end, count)) } else { add(.mark, to: at + 1) }
                case UInt8(ascii: "0")...UInt8(ascii: "9"):
                    var end = at + 1
                    while end < count, Self.isWord(code[end]) || code[end] == UInt8(ascii: ".") { end += 1 }
                    add(.number, to: end)
                case UInt8(ascii: "("), UInt8(ascii: "["), UInt8(ascii: "{"):
                    add(.mark, to: at + 1)
                    open.append(kinds.count - 1)
                case UInt8(ascii: ")"), UInt8(ascii: "]"), UInt8(ascii: "}"):
                    guard let opener = open.last else { add(.mark, to: at + 1); continue }
                    if byte == UInt8(ascii: "}"), kinds[opener] == .template { close(); template(from: at); continue }
                    guard kinds[opener] == .mark, code[starts[opener]] == (byte == UInt8(ascii: ")") ? byte - 1 : byte - 2) else { add(.mark, to: at + 1); continue }
                    close()
                    add(.mark, to: at + 1)
                    partners[kinds.count - 1] = opener
                case _ where Self.isWord(byte):
                    var end = at + 1
                    while end < count, Self.isWord(code[end]) { end += 1 }
                    add(.word, to: end)
                default:
                    var end = at + 1
                    if byte == UInt8(ascii: "=") {
                        while end < count, end - at < 3, code[end] == byte { end += 1 }
                        if end == at + 1, next == UInt8(ascii: ">") { end += 1 }
                    } else if byte == UInt8(ascii: "+") || byte == UInt8(ascii: "-"), next == byte || next == UInt8(ascii: "=") { end += 1 }
                    add(.mark, to: end)
                }
            }
        }
        (self.kinds, self.starts, self.ends, self.partners, self.outers) = (kinds, starts, ends, partners, outers)
    }

    private static let beforeValue: Set<String> = ["return", "typeof", "case", "in", "of", "delete", "void", "throw", "new", "instanceof", "do", "else", "yield", "await"]

    static func isWord(_ byte: UInt8) -> Bool {
        switch byte {
        case UInt8(ascii: "a")...UInt8(ascii: "z"), UInt8(ascii: "A")...UInt8(ascii: "Z"), UInt8(ascii: "0")...UInt8(ascii: "9"), UInt8(ascii: "_"), UInt8(ascii: "$"), UInt8(ascii: "#"), UInt8(ascii: "@"), UInt8(ascii: "\\"), 128...255: true
        default: false
        }
    }

    func text(_ index: Int) -> String { String(decoding: bytes[starts[index]..<ends[index]], as: UTF8.self) }
    func `is`(_ index: Int, _ mark: Unicode.Scalar) -> Bool { index >= 0 && index < kinds.count && kinds[index] == .mark && ends[index] - starts[index] == 1 && UInt32(bytes[starts[index]]) == mark.value }
    func isTemplateOpen(_ index: Int) -> Bool { kinds[index] == .template && ends[index] - starts[index] >= 3 && bytes[ends[index] - 1] == UInt8(ascii: "{") }

    // MARK: To read

    /// One long line is not for people.
    static func isPacked(_ text: String) -> Bool {
        var lines = 1, longest = 0, start = 0, count = 0
        for byte in text.utf8 {
            count += 1
            if byte == 10 { (lines, longest, start) = (lines + 1, max(longest, count - start), count) }
        }
        return count / lines > 200 || max(longest, count - start) > 2000
    }

    /// The same pieces with lines and margins. Only spaces are added, so it still says the same, but it is only meant to be read.
    static func tidy(_ text: String) -> String {
        let pieces = ScriptPieces(text, keepsComments: true), bytes = pieces.bytes
        var out: [UInt8] = [], level = 0, line = 0, templates = 0
        out.reserveCapacity(bytes.count + bytes.count / 2)
        /// The mark before, or 0 when it is something else.
        var before: UInt8 = 0
        for index in 0..<pieces.kinds.count {
            let start = pieces.starts[index], end = pieces.ends[index], kind = pieces.kinds[index], mark = kind == .mark && end - start == 1 ? bytes[start] : 0, isEnd = mark == UInt8(ascii: "}")
            if isEnd { level = max(0, level - 1) }
            if index > 0 {
                let gap = pieces.ends[index - 1]..<start
                var breaks = !gap.isEmpty && bytes[gap].contains { $0 == 10 || $0 == 13 }
                if !breaks, templates == 0 {
                    switch before {
                    case UInt8(ascii: "{"): breaks = !isEnd
                    case _ where isEnd: breaks = true
                    case UInt8(ascii: ";"): breaks = !pieces.is(pieces.outers[index], "(")
                    case UInt8(ascii: ","): breaks = pieces.outers[index] < 0 || pieces.is(pieces.outers[index], "{") || out.count - line > 120
                    case UInt8(ascii: "}"): breaks = mark == UInt8(ascii: "{") || kind == .word && !joining.contains(end - start <= 10 ? pieces.text(index) : "")
                    default: break
                    }
                }
                if breaks {
                    out.append(10)
                    line = out.count
                    out.append(contentsOf: repeatElement(32, count: min(level, 30) * 2))
                } else if !gap.isEmpty { out.append(32) }
            }
            before = mark
            out.append(contentsOf: bytes[start..<end])
            if mark == UInt8(ascii: "{") { level += 1 }
            if kind == .template {
                if bytes[start] == UInt8(ascii: "}") { templates -= 1 }
                if pieces.isTemplateOpen(index) { templates += 1 }
            }
        }
        return String(decoding: out, as: UTF8.self)
    }
    private static let joining: Set<String> = ["else", "catch", "finally", "while", "in", "of", "instanceof", "from", "as"]
}

/// What a script says about the site: where it asks, with what, and which places are worth reading.
nonisolated struct ScriptMap: Equatable, Sendable {
    struct Route: Equatable, Identifiable, Sendable {
        /// As it is written, with {name} for what is only known when the page runs.
        var address: String
        var method: String?
        var line: Int
        /// The whole address, when it is in scope and can be opened.
        var url: String?
        var id: String { label }
        var label: String { (method.map { $0 + " " } ?? "") + address }
    }
    struct Key: Equatable, Identifiable, Sendable {
        var kind: String, value: String, line: Int
        /// Why it is probably meant to be seen by everybody.
        var note: String?
        var id: String { value }
        var masked: String { "\(value.prefix(4))••••••••\(value.suffix(2))" }
    }
    struct Risk: Equatable, Identifiable, Sendable {
        var kind: String, line: Int, snippet: String, place: Int
        var id: Int { place }
    }
    var routes: [Route] = [], outside: [String] = [], operations: [String] = [], parameters: [String] = [], keys: [Key] = [], risks: [Risk] = []

    /// Takes a while with a big file, so it runs aside.
    @concurrent static func make(_ source: String, page: URL?, scope: Scope) async -> ScriptMap { read(source, page: page, scope: scope) }
    static func read(_ source: String, page: URL?, scope: Scope) -> ScriptMap {
        var reader = ScriptReader(source, page: page, scope: scope)
        return reader.read()
    }
}

private nonisolated struct ScriptReader {
    private let code: ScriptPieces, page: URL?, scope: Scope
    private var lines: [Int] = []
    private var map = ScriptMap()
    private var routes: Set<String> = [], outside: Set<String> = [], operations: Set<String> = [], parameters: Set<String> = [], keys: Set<String> = []
    /// Texts that were already read as part of a longer address.
    private var used: Set<Int> = []
    /// Where the keys are, so nothing else that shows a piece of the code shows them.
    private var hidden: [(range: Range<Int>, text: String)] = []

    init(_ source: String, page: URL?, scope: Scope) {
        (code, self.page, self.scope) = (ScriptPieces(source), page, scope)
        lines = positions(of: "\n")
    }

    mutating func read() -> ScriptMap {
        findKnownKeys()
        for index in 0..<code.count {
            switch code.kinds[index] {
            case .text: readText(index)
            case .template: if code.bytes[code.starts[index]] == UInt8(ascii: "`") { readText(index) }
            case .word:
                let length = code.ends[index] - code.starts[index]
                if (4...23).contains(length) { readWord(index, code.text(index)) }
            default: break
            }
        }
        let known = Set(map.routes.filter { $0.method != nil }.map(\.address))
        map.routes.removeAll { $0.method == nil && known.contains($0.address) }
        (map.outside, map.operations, map.parameters) = (outside.sorted(), operations.sorted(), parameters.sorted())
        map.keys.sort { $0.line < $1.line }
        for index in map.risks.indices { map.risks[index].snippet = snippet(map.risks[index].place) }
        for index in map.routes.indices { for key in map.keys where map.routes[index].address.contains(key.value) { map.routes[index].address = map.routes[index].address.replacingOccurrences(of: key.value, with: key.masked) } }
        return map
    }

    // MARK: Small questions

    /// Where some letters are, as fast as the system can look.
    private func positions(of word: String, limit: Int = .max) -> [Int] {
        var found: [Int] = []
        code.bytes.withUnsafeBytes { bytes in
            guard let base = bytes.baseAddress else { return }
            var at = 0
            while at < bytes.count, found.count < limit, let hit = memmem(base + at, bytes.count - at, word, word.utf8.count) {
                let place = hit - UnsafeMutableRawPointer(mutating: base)
                found.append(place)
                at = place + 1
            }
        }
        return found
    }
    private func line(_ place: Int) -> Int {
        var low = 0, high = lines.count
        while low < high { let middle = (low + high) / 2; if lines[middle] < place { low = middle + 1 } else { high = middle } }
        return low + 1
    }
    private func word(_ index: Int) -> String? { index >= 0 && index < code.count && code.kinds[index] == .word && code.ends[index] - code.starts[index] <= 60 ? code.text(index) : nil }
    private func isMark(_ index: Int, _ text: String) -> Bool { index >= 0 && index < code.count && code.kinds[index] == .mark && code.ends[index] - code.starts[index] == text.utf8.count && code.text(index) == text }

    /// What a text says, without its quotes and escapes.
    private func inside(_ index: Int) -> String {
        var bytes = code.bytes[code.starts[index]..<code.ends[index]].dropFirst()
        if code.isTemplateOpen(index) { bytes = bytes.dropLast(2) } else if let last = bytes.last, [UInt8(ascii: "\""), UInt8(ascii: "'"), UInt8(ascii: "`")].contains(last) { bytes = bytes.dropLast() }
        let text = String(decoding: bytes, as: UTF8.self)
        guard bytes.contains(UInt8(ascii: "\\")) else { return text }
        return text.replacing(/\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|u\{([0-9a-fA-F]{1,6})\}|\r?\n|(.))/) { match in
            if let hex = match.1 ?? match.2 ?? match.3 { return UInt32(hex, radix: 16).flatMap(Unicode.Scalar.init).map { String(Character($0)) } ?? "" }
            return switch match.4 { case "n": "\n"; case "t": "\t"; case "r": "\r"; case let other?: String(other); case nil: "" }
        }
    }
    /// A name for something only known when the page runs.
    private func name(_ range: Range<Int>) -> String {
        for index in range.suffix(60).reversed() { if let word = word(index), !Self.wrappers.contains(word) { return word } }
        return "value"
    }
    private static let wrappers: Set<String> = ["encodeURIComponent", "encodeURI", "String", "toString", "join", "concat", "trim", "toLowerCase", "null", "void"]

    /// Where a value such as a.b(c)[d] ends.
    private func valueEnd(_ start: Int) -> Int? {
        var index = start
        guard index < code.count else { return nil }
        if code.is(index, "("), code.partners[index] > 0 { index = code.partners[index] } else if ![.word, .number].contains(code.kinds[index]) { return nil }
        while index + 1 < code.count {
            if code.is(index + 1, "."), word(index + 2) != nil { index += 2 } else if code.is(index + 1, "(") || code.is(index + 1, "["), code.partners[index + 1] > 0 { index = code.partners[index + 1] } else { break }
        }
        return index
    }

    /// A text with all that is joined to it, and where it starts and ends.
    private mutating func whole(_ index: Int) -> (text: String, start: Int, end: Int) {
        func one(_ index: Int) -> (String, Int) {
            var text = inside(index), end = index, steps = 0
            while code.isTemplateOpen(end), code.partners[end] > 0, steps < 100 {
                let next = code.partners[end]
                text += "{\(name(end + 1..<next))}" + inside(next)
                (end, steps) = (next, steps + 1)
            }
            return (text, end)
        }
        func isText(_ index: Int) -> Bool { index < code.count && (code.kinds[index] == .text || code.kinds[index] == .template) }
        var (text, end) = one(index), start = index
        if code.is(index - 1, "+"), index >= 2, !used.contains(index) {
            let before = index - 2
            if code.kinds[before] == .word { start = before } else if code.partners[before] >= 0, code.partners[before] < before { start = code.partners[before] }
            if start < index { text = "{\(name(start..<index))}" + text }
            while code.is(start - 1, "."), word(start - 2) != nil { start -= 2 }
        }
        if code.is(end + 1, "."), word(end + 2) == "concat", code.is(end + 3, "("), code.partners[end + 3] > 0 {
            let last = code.partners[end + 3]
            var next = end + 4
            while next < last, text.utf8.count < 4000 {
                if isText(next) { let part = one(next); used.insert(next); text += part.0; next = part.1 + 1 } else if let stop = valueEnd(next) { text += "{\(name(next..<stop + 1))}"; next = stop + 1 } else { break }
                guard code.is(next, ",") else { break }
                next += 1
            }
            end = last
        }
        while code.is(end + 1, "+"), end + 2 < code.count, text.utf8.count < 4000 {
            if isText(end + 2) { let part = one(end + 2); used.insert(end + 2); text += part.0; end = part.1 } else if let stop = valueEnd(end + 2) { text += "{\(name(end + 2..<stop + 1))}"; end = stop } else { break }
        }
        return (text, start, end)
    }

    /// The names of an object and where each value starts. A name alone is its own value.
    private func fields(_ open: Int) -> [(name: String, value: Int)] {
        guard code.is(open, "{"), code.partners[open] > 0 else { return [] }
        var found: [(String, Int)] = [], index = open + 1, steps = 0
        while index < code.partners[open], found.count < 200, steps < 4000 {
            let name = code.kinds[index] == .text ? inside(index) : word(index)
            if let name, code.is(index + 1, ":") { found.append((name, index + 2)); index += 2 } else if let name, code.kinds[index] == .word, code.is(index + 1, ",") || index + 1 == code.partners[open] { found.append((name, index)) }
            while index < code.partners[open], !code.is(index, ",") { index = code.partners[index] > index ? code.partners[index] : index + 1; steps += 1 }
            index += 1
        }
        return found
    }

    // MARK: Requests

    private static let methods: Set<String> = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]
    private static let clients: Set<String> = ["axios", "$http", "http", "$", "jQuery", "ky", "superagent", "httpClient", "apiClient", "client", "api"]

    private func method(_ index: Int) -> String? {
        guard index < code.count, code.kinds[index] == .text, code.ends[index] - code.starts[index] <= 9 else { return nil }
        let name = inside(index).uppercased()
        return Self.methods.contains(name) ? name : nil
    }

    /// The names sent in a body: an object, also inside of JSON.stringify(...) or new URLSearchParams(...).
    private mutating func readBody(_ start: Int, depth: Int = 0) {
        var index = start
        while index < code.count, index < start + 6, !code.is(index, "{") {
            guard word(index) != nil || code.is(index, ".") || code.is(index, "(") else { return }
            index += 1
        }
        for field in fields(index) {
            parameters.insert(field.name)
            if field.name == "variables", depth == 0 { readBody(field.value, depth: 1) }
        }
    }
    private mutating func readOptions(_ open: Int) -> String? {
        var found: String?
        for field in fields(open) {
            switch field.name {
            case "method", "type": found = method(field.value) ?? found
            case "body", "data", "params", "json", "query", "searchParams": if !code.is(field.value + 1, ",") { readBody(field.value) }
            default: break
            }
        }
        return found
    }

    /// Whether a text is the address of a request, and how it is made.
    private mutating func request(_ start: Int, _ end: Int) -> (isSure: Bool, method: String?) {
        let before = start - 1, options = code.is(end + 1, ",") ? end + 2 : -1
        if code.is(before, "("), let callee = word(before - 1) {
            let owner = code.is(before - 2, ".") ? word(before - 3) : nil, isClient = owner.map(Self.clients.contains) ?? false
            switch callee {
            case "fetch", "Request", "axios", "ajax", "request":
                let isAlone = code.is(end + 1, ")")
                return (callee != "request" || isAlone || code.is(options, "{"), readOptions(options) ?? (isAlone || code.is(options, "{") ? "GET" : nil))
            case "sendBeacon":
                if options > 0 { readBody(options) }
                return (true, "POST")
            case "EventSource": return (true, "GET")
            case "WebSocket": return (true, nil)
            case "get", "post", "put", "patch", "delete", "head", "options":
                guard owner != nil || code.is(before - 2, ".") else { return (false, nil) }
                if options > 0, isClient || code.kinds[start] != .word {
                    if callee == "get" || callee == "delete" || callee == "head", owner != "$", owner != "jQuery" { _ = readOptions(options) } else if code.is(options, "{") || word(options) == "JSON" { readBody(options) }
                }
                return (isClient, callee.uppercased())
            default: return (false, nil)
            }
        }
        if code.is(before, ","), word(before - 3) == "open", code.is(before - 2, "("), let method = method(before - 1) { return (true, method) }
        if code.is(before, ":"), let key = word(before - 1), ["url", "uri", "path", "endpoint"].contains(key), code.outers[start] >= 0 {
            let method = readOptions(code.outers[start])
            return (key == "url" && method != nil, method)
        }
        return (false, nil)
    }

    // MARK: Texts

    private mutating func readText(_ index: Int) {
        let length = code.ends[index] - code.starts[index]
        guard length > 2 || code.is(index + 1, ".") || code.is(index + 1, "+") || code.isTemplateOpen(index), !used.contains(index) else { return }
        if length > 4000 { return length < 200_000 ? readOperations(inside(index), index) : () }
        let (text, start, end) = whole(index)
        readOperations(text, index)
        readNamedKey(text, index)
        guard text.utf8.count <= 2000, !text.isEmpty, !text.utf8.contains(where: { $0 <= 32 || Self.neverInAddress.contains($0) }) else { return }
        let isQuery = text.contains("="), (isSure, method) = request(start, end)
        if isQuery { readQuery(text) }
        guard map.routes.count < 3000 else { return }
        if let (host, isWhole) = Self.host(of: text) {
            guard !host.isEmpty else { return }
            let plain = ScriptName.filled(host, with: "x")
            if !isWhole || scope.contains(plain) { add(text, method, index, url: isWhole && plain == host ? open(text) : nil) } else if outside.count < 500, !Self.standards.contains(host) { outside.insert(host) }
            return
        }
        guard isSure ? text.contains(where: \.isLetter) : Self.looksLikeRoute(text) else { return }
        add(text, method, index, url: open(text))
    }
    private static let neverInAddress = Set("<>\"'\\^|`".utf8)
    private static let standards: Set<String> = ["www.w3.org", "w3.org", "schemas.xmlsoap.org", "schemas.microsoft.com", "schemas.openxmlformats.org", "purl.org", "ns.adobe.com"]

    private mutating func add(_ address: String, _ method: String?, _ index: Int, url: String?) {
        let route = ScriptMap.Route(address: address, method: method, line: line(code.starts[index]), url: url)
        if routes.insert(route.label).inserted { map.routes.append(route) }
    }

    /// The host of a whole address, and whether it is written there and not put together later. Nothing for a path.
    private static func host(of text: String) -> (String, isWhole: Bool)? {
        let schemes = ["https://", "http://", "wss://", "ws://", "//"], lower = text.prefix(8).lowercased()
        guard let scheme = schemes.first(where: lower.hasPrefix) else { return nil }
        var name = text.dropFirst(scheme.count).prefix { !"/?#".contains($0) }.lowercased()
        if let sign = name.lastIndex(of: "@") { name = String(name[name.index(after: sign)...]) }
        if let port = name.lastIndex(of: ":") { name = String(name[..<port]) }
        if name.hasPrefix("{"), name.firstIndex(of: "}") == name.indices.last { return (name, false) }
        let isName = name.utf8.allSatisfy { ScriptPieces.isWord($0) && $0 < 128 || ".{}-".utf8.contains($0) } && (name.contains(".") || name == "localhost") && !name.hasPrefix(".") && !name.hasSuffix(".")
        // Without a scheme, "//" may also be the start of a comment or of a pattern.
        let ending = name.split(separator: ".").last ?? ""
        return (isName && (scheme != "//" || ending.count >= 2 && ending.allSatisfy(\.isLetter)) ? name : "", true)
    }

    /// The path after a {base} that is only known when the page runs.
    private static func withoutBase(_ text: String) -> String {
        guard text.hasPrefix("{"), let end = text.firstIndex(of: "}"), text[text.index(after: end)...].hasPrefix("/") else { return text }
        return String(text[text.index(after: end)...])
    }
    private static let files: Set<String> = ["png", "jpg", "jpeg", "gif", "svg", "ico", "webp", "avif", "css", "woff", "woff2", "ttf", "eot", "otf", "mp3", "mp4", "webm", "ogg", "wav"]
    private static let dates: Set<String> = ["d", "dd", "ddd", "dddd", "m", "mm", "mmm", "mmmm", "y", "yy", "yyyy", "h", "hh", "ss", "do"]
    static func looksLikeRoute(_ text: String) -> Bool {
        let path = withoutBase(text), bare = ScriptName.filled(path, with: "0"), place = bare.prefix { $0 != "?" && $0 != "#" }
        guard place.contains("/") || place.contains("."), place.count(where: \.isLetter) >= 2, !place.contains(where: { "*()[],;$".contains($0) }), !place.contains("//"), !place.hasPrefix("/.") else { return false }
        if let dot = place.lastIndex(of: "."), files.contains(place[place.index(after: dot)...].lowercased()) { return false }
        let parts = place.split(separator: "/")
        if parts.allSatisfy({ dates.contains($0.lowercased()) }) { return false }
        if path.hasPrefix("/") { return true }
        // Without a slash first, most texts are types of files, time zones or names of modules.
        guard let first = parts.first?.lowercased() else { return false }
        if place.contains("/"), ["api", "rest", "graphql", "ajax", "rpc", "oauth", "oauth2", "auth"].contains(first) || first.hasPrefix("v") && (2...3).contains(first.count) && first.dropFirst().allSatisfy(\.isNumber) { return true }
        let name = place.split(separator: ".", omittingEmptySubsequences: false)
        return name.count == 2 && !name[0].isEmpty && ["php", "asp", "aspx", "ashx", "asmx", "jsp", "cgi", "action"].contains(name[1])
    }

    private func open(_ text: String) -> String? {
        guard !text.lowercased().hasPrefix("ws") else { return nil }
        let path = Self.withoutBase(text).replacingOccurrences(of: "{", with: "%7B").replacingOccurrences(of: "}", with: "%7D")
        guard let url = URL(string: path, relativeTo: page)?.absoluteURL, scope.contains(url) else { return nil }
        return url.absoluteString.replacingOccurrences(of: "%7B", with: "{").replacingOccurrences(of: "%7D", with: "}")
    }

    private mutating func readQuery(_ text: String) {
        let query = text.hasPrefix("&") ? text[...] : text.firstIndex(of: "?").map { text[text.index(after: $0)...] } ?? ""
        for pair in query.split(whereSeparator: { "&?#".contains($0) }).prefix(100) {
            guard let sign = pair.firstIndex(of: "="), let first = pair.first, first.isASCII, first.isLetter || first == "_" else { continue }
            let name = pair[..<sign]
            if name.utf8.count <= 60, name.utf8.allSatisfy({ ScriptPieces.isWord($0) && $0 < 128 || ".[]-".utf8.contains($0) }) { parameters.insert(String(name)) }
        }
    }

    private mutating func readOperations(_ text: String, _ index: Int) {
        if code.is(index - 1, ":"), let key = word(index - 2) {
            if key == "operationName", text.wholeMatch(of: /[A-Za-z_]\w{0,80}/) != nil { operations.insert(text) }
            // How a query looks after a tool turned it into an object.
            if key == "operation", ["query", "mutation", "subscription"].contains(text), code.outers[index] >= 0,
               let name = fields(code.outers[index]).first(where: { $0.name == "name" }), let value = fields(name.value).first(where: { $0.name == "value" }), code.kinds[value.value] == .text {
                operations.insert("\(text) \(inside(value.value))")
            }
        }
        guard text.utf8.contains(UInt8(ascii: "{")), ["query", "mutation", "subscription"].contains(where: text.contains) else { return }
        for match in text.matches(of: /\b(query|mutation|subscription)\s{1,20}([A-Za-z_]\w{0,80})\s{0,20}[({@]/).prefix(200) { operations.insert("\(match.1) \(match.2)") }
    }

    // MARK: Keys

    private static let known: [(start: String, kind: String, count: ClosedRange<Int>, note: String?)] = [
        ("AKIA", "AWS access key", 20...20, nil), ("ASIA", "AWS temporary key", 20...20, nil),
        ("AIza", "Google API key", 39...39, "Usually public in a page. What matters is whether it is limited to this site."),
        ("sk_live_", "Stripe secret key", 20...260, nil), ("sk_test_", "Stripe secret key for tests", 20...260, nil), ("rk_live_", "Stripe restricted key", 20...260, nil),
        ("pk_live_", "Stripe publishable key", 20...260, "Made to be public."), ("pk_test_", "Stripe publishable key for tests", 20...260, "Made to be public."),
        ("ghp_", "GitHub token", 40...255, nil), ("gho_", "GitHub token", 40...255, nil), ("ghu_", "GitHub token", 40...255, nil), ("ghs_", "GitHub token", 40...255, nil), ("ghr_", "GitHub token", 40...255, nil), ("github_pat_", "GitHub token", 50...255, nil),
        ("xoxb-", "Slack token", 20...255, nil), ("xoxp-", "Slack token", 20...255, nil), ("xoxa-", "Slack token", 20...255, nil), ("xoxr-", "Slack token", 20...255, nil), ("xoxs-", "Slack token", 20...255, nil),
        ("hooks.slack.com/services/", "Slack webhook", 50...120, nil), ("eyJ", "JWT", 30...8000, nil)
    ]

    private mutating func add(_ key: ScriptMap.Key, _ range: Range<Int>) {
        hidden.append((range, key.masked))
        if map.keys.count < 200, keys.insert(key.value).inserted { map.keys.append(key) }
    }

    private mutating func findKnownKeys() {
        let bytes = code.bytes
        func isKey(_ byte: UInt8) -> Bool { byte < 128 && byte != UInt8(ascii: "$") && byte != UInt8(ascii: "\\") && byte != UInt8(ascii: "#") && byte != UInt8(ascii: "@") && (ScriptPieces.isWord(byte) || byte == UInt8(ascii: "-")) }
        for (start, kind, count, note) in Self.known {
            for place in positions(of: start, limit: 5000) where place == 0 || start.hasPrefix("hooks") || !isKey(bytes[place - 1]) {
                let isJWT = start == "eyJ", isHook = start.hasPrefix("hooks")
                var end = place + start.utf8.count
                while end < bytes.count, end - place <= count.upperBound, isKey(bytes[end]) || isJWT && bytes[end] == UInt8(ascii: ".") || isHook && bytes[end] == UInt8(ascii: "/") { end += 1 }
                let value = String(decoding: bytes[place..<end], as: UTF8.self)
                guard count.contains(end - place), !isJWT || value.wholeMatch(of: /eyJ[\w-]+\.eyJ[\w-]+\.[\w-]*/) != nil, count.lowerBound != 20 || count.upperBound != 20 || value.allSatisfy({ $0.isNumber || $0.isUppercase }) else { continue }
                add(ScriptMap.Key(kind: kind, value: value, line: line(place), note: note), place..<end)
            }
        }
        for place in positions(of: "-----BEGIN ", limit: 100) {
            let text = String(decoding: bytes[place..<min(bytes.count, place + 8000)], as: UTF8.self)
            guard let head = text.prefixMatch(of: /-----BEGIN [A-Z ]{0,30}PRIVATE KEY-----/) else { continue }
            let end = text.range(of: "-----END ", range: head.range.upperBound..<text.endIndex)?.lowerBound ?? head.range.upperBound
            // Libraries carry the first line alone, to read or write keys.
            if text.distance(from: head.range.upperBound, to: end) > 40 { add(ScriptMap.Key(kind: "Private key", value: String(text[..<end]), line: line(place), note: nil), place..<place + text[..<end].utf8.count) }
        }
    }

    /// A long text of chance given to a name such as apiKey, secret or token.
    private mutating func readNamedKey(_ text: String, _ index: Int) {
        guard (16...200).contains(text.utf8.count), code.is(index - 1, ":") || code.is(index - 1, "="), index >= 2 else { return }
        let given = code.kinds[index - 2] == .text ? inside(index - 2) : word(index - 2) ?? ""
        let name = given.lowercased().filter(\.isLetter)
        guard ["apikey", "secret", "token", "password", "passwd", "credential", "privatekey", "accesskey", "authkey"].contains(where: name.contains) || name.hasSuffix("sitekey") || name.hasSuffix("publickey"),
              text.wholeMatch(of: /[\w+\/=.:~-]+/) != nil, text.contains(where: \.isNumber), text.contains(where: \.isLetter), !text.contains("://"), !text.hasPrefix("/"), Self.entropy(text) >= 3.3,
              !map.keys.contains(where: { text.contains($0.value) }) else { return }
        let isPublic = ["public", "publishable", "anon", "sitekey"].contains { name.contains($0) }
        add(ScriptMap.Key(kind: given, value: text, line: line(code.starts[index]), note: isPublic ? "Its name says it is public." : nil), code.starts[index]..<code.ends[index])
    }
    /// Bits for each letter: words have few, and keys made by chance have many.
    static func entropy(_ text: String) -> Double {
        let count = Double(text.count)
        return Dictionary(grouping: text) { $0 }.values.reduce(0) { let part = Double($1.count) / count; return $0 - part * log2(part) }
    }

    // MARK: Places worth reading

    private mutating func readWord(_ index: Int, _ word: String) {
        let hasDot = code.is(index - 1, ".")
        /// A fixed text can't carry anything from outside.
        func takesValue(_ mark: Int) -> Bool {
            guard isMark(mark, "=") || isMark(mark, "+=") else { return false }
            guard mark + 2 < code.count, code.kinds[mark + 1] == .text || code.kinds[mark + 1] == .template && !code.isTemplateOpen(mark + 1) else { return true }
            return !(code.is(mark + 2, ";") || code.is(mark + 2, ",") || code.is(mark + 2, ")") || code.is(mark + 2, "}"))
        }
        func isSite(_ owner: String?) -> Bool { owner.map { ["window", "document", "self", "top", "parent", "globalThis", "opener"].contains($0) } ?? false }
        let owner = hasDot ? self.word(index - 2) : nil, isCall = code.is(index + 1, "(")
        switch word {
        case "innerHTML", "outerHTML": if hasDot, takesValue(index + 1) { add(word, index) }
        case "dangerouslySetInnerHTML": if code.is(index + 1, ":") || isMark(index + 1, "=") { add(word, index) }
        case "insertAdjacentHTML": if hasDot, isCall { add(word, index) }
        case "write", "writeln": if isCall, owner == "document" { add("document.write", index) }
        case "eval": if isCall, !hasDot || isSite(owner), self.word(index - 1) != "function" { add("eval", index) }
        case "Function": if isCall, self.word(index - 1) == "new" { add("new Function", index) }
        case "addEventListener": if isCall, index + 2 < code.count, code.kinds[index + 2] == .text, inside(index + 2) == "message" { add("message listener", index) }
        case "onmessage": if isMark(index + 1, "="), !["null"].contains(self.word(index + 2)) { add("message listener", index) }
        case "location":
            let isDeclared = ["const", "let", "var"].contains(self.word(index - 1))
            guard hasDot ? isSite(owner) : !isDeclared else { return }
            if takesValue(index + 1) || code.is(index + 1, "."), takesValue(index + 1) || self.word(index + 2) == "href" && takesValue(index + 3) || ["assign", "replace"].contains(self.word(index + 2)) && code.is(index + 3, "(") { add("location change", index) }
        case "send": if hasDot, isCall, self.word(index + 2) == "JSON" { readBody(index + 2) }
        case "append": if hasDot, isCall, index + 3 < code.count, code.kinds[index + 2] == .text, code.is(index + 3, ",") { parameters.insert(inside(index + 2)) }
        default: break
        }
    }
    private mutating func add(_ kind: String, _ index: Int) {
        guard map.risks.count < 2000 else { return }
        let place = code.starts[index]
        map.risks.append(ScriptMap.Risk(kind: kind, line: line(place), snippet: "", place: place))
    }
    /// The code around a place, with the keys covered also when only a part of them is in it.
    private func snippet(_ place: Int) -> String {
        let bytes = code.bytes
        var start = max(0, place - 60), end = min(bytes.count, place + 120)
        while start < place, bytes[start] & 0xC0 == 0x80 { start += 1 }
        while end > place, end < bytes.count, bytes[end] & 0xC0 == 0x80 { end -= 1 }
        var text = "", at = start
        for one in hidden.filter({ $0.range.overlaps(start..<end) }).sorted(by: { $0.range.lowerBound < $1.range.lowerBound }) where one.range.upperBound > at {
            if one.range.lowerBound > at { text += String(decoding: bytes[at..<one.range.lowerBound], as: UTF8.self) }
            text += one.text
            at = one.range.upperBound
        }
        if at < end { text += String(decoding: bytes[at..<end], as: UTF8.self) }
        return text.split(whereSeparator: \.isWhitespace).joined(separator: " ")
    }
}

/// What a script file held at one moment.
nonisolated struct ScriptRecord: Codable, Identifiable, Equatable, Sendable {
    static let limit = 400, kept = 4

    var id = UUID()
    var date = Date()
    var address: String, hash: String
    /// The same for every build of one script.
    var stem = ""
    var size = 0
    /// Without the names of what is only known when the page runs, because each build gives them other names.
    var routes: [String] = [], parameters: [String] = []
    /// How many places worth reading there are of each kind.
    var risks: [String: Int] = [:]

    init(address: String, hash: String, stem: String? = nil, size: Int = 0, map: ScriptMap = ScriptMap(), date: Date = Date()) {
        (self.address, self.hash, self.size, self.date) = (ScriptName.clean(address), hash, size, date)
        self.stem = stem ?? ScriptName.stem(address)
        let names = map.routes.map(\.label) + map.operations
        routes = Array(Set(names.filter { name in ![".js", ".mjs", ".map"].contains(where: name.hasSuffix) }.map { ScriptName.filled($0, with: "{}") }).sorted().prefix(2000))
        parameters = Array(map.parameters.prefix(2000))
        risks = Dictionary(grouping: map.risks, by: \.kind).mapValues(\.count)
    }

    /// Keeps the last few of each script, and not too many in all.
    static func add(_ new: [ScriptRecord], to records: inout [ScriptRecord]) {
        for one in new where !records.contains(where: { $0.stem == one.stem && $0.hash == one.hash }) {
            records.append(one)
            let same = records.filter { $0.stem == one.stem }
            if same.count > kept { records.removeAll { $0.id == same[0].id } }
        }
        if records.count > limit { records.removeFirst(records.count - limit) }
    }
}

/// What is different between two moments of a script.
nonisolated struct ScriptChange: Equatable, Sendable {
    let since: Date
    let newRoutes: [String], goneRoutes: [String], newParameters: [String], goneParameters: [String]
    let risks: [String]
    var isEmpty: Bool { newRoutes.isEmpty && goneRoutes.isEmpty && newParameters.isEmpty && goneParameters.isEmpty && risks.isEmpty }

    init(from old: ScriptRecord, to new: ScriptRecord) {
        since = old.date
        func gained(_ before: [String], _ after: [String]) -> [String] { Set(after).subtracting(before).sorted() }
        (newRoutes, goneRoutes) = (gained(old.routes, new.routes), gained(new.routes, old.routes))
        (newParameters, goneParameters) = (gained(old.parameters, new.parameters), gained(new.parameters, old.parameters))
        risks = Set(old.risks.keys).union(new.risks.keys).sorted().compactMap { kind in
            let before = old.risks[kind] ?? 0, now = new.risks[kind] ?? 0
            return before == now ? nil : "\(kind): \(before) before, \(now) now"
        }
    }
    /// Against the version seen before the one with this hash, when there was one.
    static func find(_ stems: [String], hash: String, in records: [ScriptRecord]) -> ScriptChange? {
        guard let now = records.last(where: { $0.hash == hash && stems.contains($0.stem) }), let old = records.last(where: { $0.stem == now.stem && $0.date < now.date }) else { return nil }
        return ScriptChange(from: old, to: now)
    }

    var text: String {
        let lists = [("New routes", newRoutes), ("Removed routes", goneRoutes), ("New parameters", newParameters), ("Removed parameters", goneParameters), ("Places worth reading", risks)]
        return lists.filter { !$0.1.isEmpty }.map { "\($0.0):\n" + $0.1.map { "- " + $0 }.joined(separator: "\n") }.joined(separator: "\n\n")
    }
}

/// The names of script files, which many sites change with each build.
nonisolated enum ScriptName {
    /// An address with the same word in the place of each {name}.
    static func filled(_ text: String, with word: String) -> String {
        guard text.contains("{") else { return text }
        var out = "", isInside = false
        for letter in text { if letter == "{" { isInside = true; out += word } else if letter == "}" { isInside = false } else if !isInside { out.append(letter) } }
        return out
    }

    /// Without what is there only to skip the cache.
    static func clean(_ address: String) -> String {
        guard var parts = URLComponents(string: address) else { return address }
        parts.fragment = nil
        let items = parts.percentEncodedQueryItems?.filter { !["v", "ver", "version", "t", "ts", "_", "h", "hash", "cb", "rev", "build"].contains($0.name.lowercased()) && !($0.value == nil && isHash($0.name)) && !isHash($0.value ?? "") } ?? []
        parts.percentEncodedQueryItems = items.isEmpty ? nil : items
        return parts.string ?? address
    }

    /// The address with * for each hash. A name that is only a hash stays, because nothing else tells it from the others.
    static func stem(_ address: String) -> String {
        let address = clean(address)
        guard let start = address.range(of: "://"), let path = address[start.upperBound...].firstIndex(of: "/") else { return address }
        let end = address[path...].firstIndex(of: "?") ?? address.endIndex
        var folders = address[path..<end].split(separator: "/", omittingEmptySubsequences: false).map(String.init)
        guard let file = folders.popLast(), let new = stem(file: file, isInAssets: folders.last == "assets") else { return address }
        folders = folders.map { $0.count >= 8 && isHash($0) && ($0.count >= 20 || $0.allSatisfy(\.isHexDigit)) ? "*" : $0 }
        return address[..<path] + (folders + [new]).joined(separator: "/") + address[end...]
    }
    private static func stem(file: String, isInAssets: Bool) -> String? {
        let name = file.prefix { $0 != "." }
        // This is how Vite names its files, and its hashes may have dashes and no numbers.
        if isInAssets, name.count > 9, name.dropLast(8).last == "-", name.suffix(8).contains(where: { !$0.isLowercase }) { return name.dropLast(8) + "*" + file.dropFirst(name.count) }
        var out = "", part = "", hasName = false
        func take() {
            let isOld = isHash(part)
            if !isOld, part.contains(where: { $0.isLetter || $0.isNumber }), !["js", "mjs", "min", "chunk", "bundle"].contains(part.lowercased()) { hasName = true }
            out += isOld ? "*" : part
            part = ""
        }
        for letter in file { if ".-_~".contains(letter) { take(); out.append(letter) } else { part.append(letter) } }
        take()
        return hasName ? out : nil
    }

    static func isHash(_ text: String) -> Bool {
        guard (6...64).contains(text.count), text.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "_" || $0 == "-") }), text.contains(where: \.isNumber) else { return false }
        guard text.contains(where: \.isLetter) else { return text.count >= 8 }
        if text.allSatisfy({ $0.isHexDigit }) { return true }
        guard text.count >= 8 else { return false }
        let turns = zip(text, text.dropFirst()).count { $0.isNumber != $1.isNumber }
        return turns >= 3 || text.contains(where: \.isUppercase) && text.contains(where: \.isLowercase) && turns >= 2 || text.count == 8 && !text.contains(where: \.isLowercase)
    }
}

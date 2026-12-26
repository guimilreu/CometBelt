import Foundation

/// What is different between two answers that are already here. Nothing is sent.
nonisolated struct Compare: Equatable, Sendable {
    enum Place: String, Sendable { case status, header, body }

    /// Without the old value it was added, and without the new one it was removed.
    struct Change: Identifiable, Equatable, Sendable {
        let id: Int, place: Place, path: String
        let old: String?, new: String?
    }

    private(set) var changes: [Change] = []
    /// How many differences were left out, because these values change in every answer.
    private(set) var hidden = 0
    /// From 0 to 1, over what was not left out. The body weighs the most.
    private(set) var likeness = 1.0
    /// What the comparison could not see.
    private(set) var notes: [String] = []

    @concurrent static func of(_ old: Exchange, _ new: Exchange, showsNoise: Bool = false) async -> Compare { Compare(old, new, showsNoise: showsNoise) }

    init(_ old: Exchange, _ new: Exchange, showsNoise: Bool = false) {
        var work = Comparer(oldNoise: Noise(date: old.date, isShown: showsNoise), newNoise: Noise(date: new.date, isShown: showsNoise))
        var parts: [(weight: Double, tally: Comparer.Tally)] = []
        func close(_ weight: Double) { parts.append((weight, work.tally)); work.tally = Comparer.Tally() }

        work.compare(.status, "Status", "\(old.status)", "\(new.status)")
        close(1)
        work.headers(old.responseHeaders, new.responseHeaders)
        close(1)
        work.body(old.responseBody, new.responseBody)
        close(3)

        (changes, hidden) = (work.changes, work.hidden)
        parts.removeAll { $0.tally.total == 0 }
        likeness = parts.reduce(0) { $0 + $1.weight * $1.tally.same / $1.tally.total } / parts.reduce(0) { $0 + $1.weight }

        let bodies = [old.responseBody, new.responseBody]
        if bodies.contains(where: { $0.count >= Client.kept }) { notes.append("Only the first \(Client.kept.formatted()) characters of each body are kept, and only they were compared.") }
        if bodies.contains(where: { $0.hasSuffix(" that are not text)") }) { notes.append("A body that is not text is not kept, so only its size was compared.") }
        if old.frames != nil || new.frames != nil { notes.append("The messages of a WebSocket were not compared.") }
        if hidden == 0, !changes.contains(where: { $0.place == .body }), !bodies[0].utf8.elementsEqual(bodies[1].utf8) { notes.append("The bodies have the same values, but are not written in the same way.") }
    }
}

/// Knows the values that are new in every answer, whoever asks.
nonisolated private struct Noise {
    /// When the answer came. A time close to it is only the clock of the site.
    let date: Date
    let isShown: Bool

    private static let headers: Set<String> = [
        "date", "age", "etag", "requestid", "xrequestid", "correlationid", "xcorrelationid", "traceid", "xtraceid", "traceparent", "xamznrequestid", "xamzrequestid",
        "xamzid2", "xamzcfid", "xamzntraceid", "xb3traceid", "xb3spanid", "xcloudtracecontext", "xmsrequestid", "xgithubrequestid", "cfray", "xruntime", "xresponsetime", "xtimer", "servertiming"
    ]
    private static let keys: Set<String> = ["requestid", "xrequestid", "correlationid", "traceid", "spanid", "nonce", "timestamp", "servertime"]
    private static let months = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"]
    /// Every form begins with a known letter or digit and none looks behind, which lets the search skip through a long text.
    private static let pattern = try! NSRegularExpression(pattern: [
        #"(\d{4})-(\d\d)-(\d\d)[T ](\d\d):(\d\d):(\d\d)(?:\.\d+)?(?:Z|([+-]\d\d):?(\d\d))?"#,
        #"(?:(?:mon|tue|wed|thu|fri|sat|sun), )?(\d\d) (jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec) (\d{4}) (\d\d):(\d\d):(\d\d) GMT"#,
        #"(1\d{9})(?:\d{3})?(?!\w)"#,
        #"(?:request|correlation|trace|span)[-_ ]?id["']?[ \t]?[:=][ \t]?["']?[\w.+/=-]+"#,
        #"nonce["']?[ \t]?[-:=][ \t]?["']?[\w+/=-]+"#
    ].joined(separator: "|"), options: .caseInsensitive)
    private static let calendar = { var calendar = Calendar(identifier: .gregorian); calendar.timeZone = .gmt; return calendar }()

    func isHeader(_ name: String) -> Bool { !isShown && Self.headers.contains(Self.plain(name)) }
    func isKey(_ name: String) -> Bool { !isShown && Self.keys.contains(Self.plain(name)) }
    private static func plain(_ name: String) -> String { name.lowercased().filter { $0 != "-" && $0 != "_" } }

    /// The text with one same mark in the place of each value that always changes. Lines stay as they are.
    func cover(_ text: String) -> String {
        guard !isShown, text.utf8.count >= 7 else { return text }
        let source = text as NSString, matches = Self.pattern.matches(in: text, range: NSRange(location: 0, length: source.length))
        guard !matches.isEmpty else { return text }
        var result = "", end = 0
        for match in matches where isNoise(match, in: source) {
            result += source.substring(with: NSRange(location: end, length: match.range.location - end)) + "\u{FFFC}"
            end = match.range.upperBound
        }
        return result + source.substring(from: end)
    }

    private func isNoise(_ match: NSTextCheckingResult, in text: NSString) -> Bool {
        func group(_ index: Int) -> String? { match.range(at: index).location == NSNotFound ? nil : text.substring(with: match.range(at: index)) }
        func number(_ index: Int) -> Int { group(index).flatMap { Int($0) } ?? 0 }
        func isNear(_ parts: DateComponents, _ offset: Int = 0) -> Bool { Self.calendar.date(from: parts).map { isClock($0.timeIntervalSince1970 - Double(offset)) } ?? false }
        if group(1) != nil {
            let hours = number(7), minutes = group(7)?.hasPrefix("-") == true ? -number(8) : number(8)
            return isNear(DateComponents(year: number(1), month: number(2), day: number(3), hour: number(4), minute: number(5), second: number(6)), hours * 3600 + minutes * 60)
        }
        if let month = group(10).flatMap({ Self.months.firstIndex(of: $0.lowercased()) }) {
            return isNear(DateComponents(year: number(11), month: month + 1, day: number(9), hour: number(12), minute: number(13), second: number(14)))
        }
        guard group(15) != nil else { return true }
        // The end of a longer number, or of a word, is not a time.
        let before = match.range.location == 0 ? nil : Unicode.Scalar(text.character(at: match.range.location - 1))
        return before.map { !$0.properties.isAlphabetic && $0.properties.numericType == nil && $0 != "_" } ?? true && isClock(Double(number(15)))
    }
    private func isClock(_ seconds: Double) -> Bool { abs(seconds - date.timeIntervalSince1970) < 300 }
}

nonisolated private struct Comparer {
    struct Tally { var same = 0.0, total = 0.0 }

    let oldNoise: Noise, newNoise: Noise
    var changes: [Compare.Change] = [], hidden = 0, tally = Tally()
    /// How many pairs of lines may still be looked at one by one. Past it, whole blocks are compared.
    private var budget = 1_000_000

    init(oldNoise: Noise, newNoise: Noise) { (self.oldNoise, self.newNoise) = (oldNoise, newNoise) }

    private mutating func add(_ place: Compare.Place, _ path: String, _ old: String?, _ new: String?, size: Int, credit: Double = 0) {
        changes.append(Compare.Change(id: changes.count, place: place, path: path, old: old, new: new))
        tally.total += Double(size)
        tally.same += credit * Double(size)
    }

    mutating func compare(_ place: Compare.Place, _ path: String, _ old: String, _ new: String) {
        if old == new { tally.same += 2; tally.total += 2 } else if oldNoise.cover(old) == newNoise.cover(new) { hidden += 1 } else { add(place, path, old, new, size: 2) }
    }

    // MARK: Headers

    /// The order of the names says nothing. A name that comes many times is matched by value first.
    mutating func headers(_ old: [Header], _ new: [Header]) {
        let before = Dictionary(grouping: old) { $0.name.lowercased() }, after = Dictionary(grouping: new) { $0.name.lowercased() }
        for name in Set(before.keys).union(after.keys).sorted() {
            var gone = before[name, default: []], come = after[name, default: []]
            let title = (gone.first ?? come.first)?.name ?? name
            gone.removeAll { header in
                guard let index = come.firstIndex(where: { $0.value == header.value }) else { return false }
                come.remove(at: index)
                tally.same += 2
                tally.total += 2
                return true
            }
            if oldNoise.isHeader(name) { hidden += max(gone.count, come.count); continue }
            for index in 0..<max(gone.count, come.count) {
                let left = index < gone.count ? gone[index].value : nil, right = index < come.count ? come[index].value : nil
                if let left, let right { compare(.header, title, left, right) } else { add(.header, title, left, right, size: 1) }
            }
        }
    }

    // MARK: Body

    mutating func body(_ old: String, _ new: String) {
        if let before = Node(body: old, noise: oldNoise), let after = Node(body: new, noise: newNoise) { walk(before, after, "") } else { lines(old, new) }
    }

    /// A JSON value, with a mark that is the same for two values that only differ in noise.
    private struct Node {
        enum Content { case leaf(String), list([Node]), object([String: Node]) }
        let any: Any, content: Content, mark: Int, size: Int

        init?(body: String, noise: Noise) {
            guard let first = body.first(where: { !$0.isWhitespace }), "{[".contains(first), let any = try? JSONSerialization.jsonObject(with: Data(body.utf8)) else { return nil }
            self.init(any, noise: noise, depth: 0)
        }
        private init(_ any: Any, noise: Noise, depth: Int) {
            self.any = any
            var hasher = Hasher()
            // What is deeper than this is compared as one value: each step takes room in a small stack.
            if depth < 64, let list = any as? [Any], !list.isEmpty {
                let nodes = list.map { Node($0, noise: noise, depth: depth + 1) }
                (content, size) = (.list(nodes), nodes.reduce(0) { $0 + $1.size })
                hasher.combine(1)
                for node in nodes { hasher.combine(node.mark) }
            } else if depth < 64, let object = any as? [String: Any], !object.isEmpty {
                let nodes = object.mapValues { Node($0, noise: noise, depth: depth + 1) }
                (content, size) = (.object(nodes), nodes.reduce(0) { $0 + $1.value.size })
                hasher.combine(2)
                for (key, node) in nodes.sorted(by: { $0.key < $1.key }) where !noise.isKey(key) { hasher.combine(key); hasher.combine(node.mark) }
            } else {
                let text = Self.write(any)
                (content, size) = (.leaf(text), 1)
                hasher.combine(noise.cover(text))
            }
            mark = hasher.finalize()
        }

        var text: String { if case .leaf(let text) = content { text } else { Self.write(any) } }
        /// Numbers come out as they were, also the long ones that a Double can't hold.
        private static func write(_ any: Any) -> String {
            // Long lists are mostly whole numbers, and these are many times faster to write alone.
            if let number = any as? NSNumber, CFGetTypeID(number) != CFBooleanGetTypeID(), !CFNumberIsFloatType(number) { return number.stringValue }
            return (try? JSONSerialization.data(withJSONObject: any, options: [.fragmentsAllowed, .withoutEscapingSlashes, .sortedKeys])).map { String(decoding: $0, as: UTF8.self) } ?? "\(any)"
        }
    }

    private mutating func walk(_ old: Node, _ new: Node, _ path: String) {
        switch (old.content, new.content) {
        case (.object(let before), .object(let after)):
            for key in Set(before.keys).union(after.keys).sorted() {
                let left = before[key], right = after[key], place = Self.path(path, key)
                if oldNoise.isKey(key) { if left?.text != right?.text { hidden += 1 } } else { pair(left, right, place, place) }
            }
        case (.list(let before), .list(let after)):
            for (left, right) in align(before.map(\.mark), after.map(\.mark)) {
                pair(left.map { before[$0] }, right.map { after[$0] }, "\(path)[\(left ?? 0)]", "\(path)[\(right ?? 0)]")
            }
        case (.leaf(let left), .leaf(let right)): compare(.body, path, left, right)
        default: add(.body, path, old.text, new.text, size: old.size + new.size)
        }
    }
    private mutating func pair(_ old: Node?, _ new: Node?, _ oldPath: String, _ newPath: String) {
        if let old, let new { walk(old, new, newPath) } else if let old { add(.body, oldPath, old.text, nil, size: old.size) } else if let new { add(.body, newPath, nil, new.text, size: new.size) }
    }
    private static func path(_ path: String, _ key: String) -> String {
        let isPlain = !key.isEmpty && key.allSatisfy { $0.isLetter || $0.isNumber || $0 == "_" || $0 == "-" || $0 == "$" }
        return isPlain ? (path.isEmpty ? key : "\(path).\(key)") : "\(path)[\(JSON.text(key).written)]"
    }

    private mutating func lines(_ old: String, _ new: String) {
        // By bytes, which is many times faster than by characters.
        func split(_ text: String) -> [Substring] { text.isEmpty ? [] : text.replacingOccurrences(of: "\r\n", with: "\n").utf8.split(separator: 10, omittingEmptySubsequences: false).map { Substring($0) } }
        let before = split(old), after = split(new), left = split(oldNoise.cover(old)), right = split(newNoise.cover(new))
        let pairs = align(left.map(\.hashValue), right.map(\.hashValue))
        func isSame(_ pair: (old: Int?, new: Int?)) -> Bool { if let old = pair.old, let new = pair.new { left[old] == right[new] } else { false } }

        var index = 0
        while index < pairs.count {
            if isSame(pairs[index]), let one = pairs[index].old, let other = pairs[index].new {
                if before[one] == after[other] { tally.same += 2; tally.total += 2 } else { hidden += 1 }
                index += 1
                continue
            }
            let end = pairs[index...].firstIndex(where: isSame) ?? pairs.count, block = pairs[index..<end]
            let gone = block.compactMap(\.old), come = block.compactMap(\.new)
            if gone.count == come.count {
                for (one, other) in zip(gone, come) { add(.body, "Line \(other + 1)", String(before[one]), String(after[other]), size: 2, credit: Self.credit(left[one], right[other])) }
            } else {
                let shown = come.isEmpty ? gone : come, first = (shown.first ?? 0) + 1, last = (shown.last ?? 0) + 1
                func text(_ lines: [Substring], _ indices: [Int]) -> String? { indices.isEmpty ? nil : indices.map { lines[$0] }.joined(separator: "\n") }
                add(.body, first == last ? "Line \(first)" : "Lines \(first) to \(last)", text(before, gone), text(after, come), size: gone.count + come.count)
            }
            index = end
        }
    }
    /// How much of two lines is the same at their start and end. A page written in one line is not all new for one word.
    private static func credit(_ old: Substring, _ new: Substring) -> Double {
        let old = Array(old.utf8), new = Array(new.utf8), room = min(old.count, new.count)
        var start = 0, end = 0
        while start < room, old[start] == new[start] { start += 1 }
        while end < room - start, old[old.count - 1 - end] == new[new.count - 1 - end] { end += 1 }
        return Double(start + end) / Double(max(old.count, new.count, 1))
    }

    // MARK: Order

    /// Puts two lists side by side. What sits between two matches is paired in order, and the rest is alone.
    private mutating func align(_ old: [Int], _ new: [Int]) -> [(old: Int?, new: Int?)] {
        var matches: [(Int, Int)] = []
        match(old, new, 0..<old.count, 0..<new.count, into: &matches, canSplit: true)
        var pairs: [(old: Int?, new: Int?)] = [], left = 0, right = 0
        for (one, other) in matches + [(old.count, new.count)] {
            while left < one || right < other {
                pairs.append((left < one ? left : nil, right < other ? right : nil))
                left = min(one, left + 1)
                right = min(other, right + 1)
            }
            if one < old.count { pairs.append((one, other)) }
            (left, right) = (one + 1, other + 1)
        }
        return pairs
    }

    private mutating func match(_ old: [Int], _ new: [Int], _ oldRange: Range<Int>, _ newRange: Range<Int>, into matches: inout [(Int, Int)], canSplit: Bool) {
        var (start, end, first, last) = (oldRange.lowerBound, oldRange.upperBound, newRange.lowerBound, newRange.upperBound)
        while start < end, first < last, old[start] == new[first] { matches.append((start, first)); start += 1; first += 1 }
        var tail: [(Int, Int)] = []
        while start < end, first < last, old[end - 1] == new[last - 1] { end -= 1; last -= 1; tail.append((end, last)) }
        defer { matches += tail.reversed() }
        let rows = end - start, columns = last - first
        guard rows > 0, columns > 0 else { return }

        if rows <= budget / columns {
            budget -= rows * columns
            // The longest list of matches from each place to the end.
            var best = [Int32](repeating: 0, count: (rows + 1) * (columns + 1))
            let width = columns + 1
            for row in stride(from: rows - 1, through: 0, by: -1) {
                for column in stride(from: columns - 1, through: 0, by: -1) {
                    best[row * width + column] = old[start + row] == new[first + column] ? best[(row + 1) * width + column + 1] + 1 : max(best[(row + 1) * width + column], best[row * width + column + 1])
                }
            }
            var row = 0, column = 0
            while row < rows, column < columns {
                if old[start + row] == new[first + column] { matches.append((start + row, first + column)); row += 1; column += 1 }
                else if best[(row + 1) * width + column] >= best[row * width + column + 1] { row += 1 } else { column += 1 }
            }
        } else if canSplit {
            // Too many to look at each pair: the lines that come only once in each side hold the rest in place.
            var next = (start, first)
            for anchor in Self.anchors(old, new, start..<end, first..<last) + [(end, last)] {
                match(old, new, next.0..<anchor.0, next.1..<anchor.1, into: &matches, canSplit: false)
                if anchor.0 < end { matches.append(anchor) }
                next = (min(end, anchor.0 + 1), min(last, anchor.1 + 1))
            }
        }
    }

    /// The longest run, in the same order in both sides, of values that come once in each.
    private static func anchors(_ old: [Int], _ new: [Int], _ oldRange: Range<Int>, _ newRange: Range<Int>) -> [(Int, Int)] {
        func once(_ values: [Int], _ range: Range<Int>) -> [Int: Int] {
            var places: [Int: Int] = [:]
            for index in range { places[values[index]] = places[values[index]] == nil ? index : -1 }
            return places
        }
        let before = once(old, oldRange), after = once(new, newRange)
        let pairs = oldRange.compactMap { index -> (Int, Int)? in
            guard before[old[index]] == index, let other = after[old[index]], other >= 0 else { return nil }
            return (index, other)
        }
        var ends: [Int] = [], previous = [Int](repeating: -1, count: pairs.count)
        for index in pairs.indices {
            var low = 0, high = ends.count
            while low < high { let middle = (low + high) / 2; if pairs[ends[middle]].1 < pairs[index].1 { low = middle + 1 } else { high = middle } }
            if low > 0 { previous[index] = ends[low - 1] }
            if low == ends.count { ends.append(index) } else { ends[low] = index }
        }
        var result: [(Int, Int)] = [], place = ends.last ?? -1
        while place >= 0 { result.append(pairs[place]); place = previous[place] }
        return result.reversed()
    }
}

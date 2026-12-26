import Foundation

/// A place where a word typed by the person testing showed up again.
nonisolated struct Echo: Identifiable, Equatable, Sendable {
    enum Origin: Equatable, Sendable {
        /// The answer with this number.
        case answer(UUID)
        case page
    }
    let id = UUID(), date: Date
    let origin: Origin
    /// The page or the request it was in.
    let address: String
    /// In the words of a person, such as "Attribute href".
    let place: String
    let note: String
    /// The symbols did something here, or could.
    let isLoose: Bool
    let snippet: String
    /// The request brought the word. When it did not, the site had it kept. Nothing for a page.
    var wasSent: Bool?

    var host: String { URL(string: address)?.host()?.lowercased() ?? "" }
    var text: String { "Address: \(address)\nPlace: \(place)\n\(note)\(wasSent == false ? "\n" + Trace.keptNote : "")\n\n\(snippet)" }

    /// The same place in another visit says nothing new.
    func isSame(as other: Echo) -> Bool { origin == other.origin && address == other.address && place == other.place && note == other.note }
}

/// Looks for a word, and for what became of the symbols sent right after it.
nonisolated enum Trace {
    /// They change nothing by themselves, and show what a page would let through. The letters at the end tell them from the symbols of the page.
    static let symbols = #"'"<>"# + end
    private static let end = "zq9"
    static let limit = 500, perText = 30, dataLimit = 20_000
    static let keptNote = "The request did not have the word, so the site had kept it."

    enum Kind: Sendable { case html, script, json, plain }

    static func word() -> String { "cb" + String((0..<8).map { _ in "abcdefghjkmnpqrstuvwxyz23456789".randomElement()! }) }
    /// Letters and digits go through every encoding as they are. A short word would be in any page.
    static func isGood(_ word: String) -> Bool { (6...40).contains(word.utf8.count) && word.utf8.allSatisfy { ScriptPieces.isWord($0) && $0 < 128 && $0 != 36 && $0 != 95 } }

    /// Every place of the word in what a site answered.
    static func find(_ word: String, in exchange: Exchange) -> [Echo] {
        let sent = (exchange.url + "\n" + exchange.requestHeaders.text + "\n" + exchange.requestBody).range(of: word, options: .caseInsensitive) != nil
        var found: [Echo] = []
        func add(_ hit: Hit) { found.append(Echo(date: exchange.date, origin: .answer(exchange.id), address: exchange.url, place: hit.place, note: hit.note, isLoose: hit.isLoose, snippet: hit.snippet, wasSent: sent)) }
        for header in exchange.responseHeaders where header.value.range(of: word, options: .caseInsensitive) != nil { add(inHeader(header, word)) }
        find(word, in: exchange.responseBody, as: kind(exchange)).forEach(add)
        for frame in exchange.frames ?? [] where !frame.isSent { find(word, in: frame.text, as: .plain).forEach { add(Hit(place: "Message of a WebSocket", note: $0.note, isLoose: false, snippet: $0.snippet)) } }
        return found.reduce(into: []) { kept, one in if !kept.contains(where: { $0.isSame(as: one) }) { kept.append(one) } }
    }

    @concurrent static func search(_ word: String, in exchanges: [Exchange]) async -> [Echo] { exchanges.flatMap { Task.isCancelled ? [] : find(word, in: $0) } }

    /// What a page did with the word. The page may lie, so only known shapes come in.
    static func read(_ told: JSON, _ word: String, scope: Scope) -> [Echo] {
        guard let page = told["page"].string.map({ String($0.prefix(2000)) }), let url = URL(string: page), scope.contains(url), let kind = told["kind"].string,
              let text = told["text"].string.map({ String($0.prefix(dataLimit * 2)) }), text.range(of: word, options: .caseInsensitive) != nil else { return [] }
        let name = String((told["name"].string ?? "").prefix(60))
        func echo(_ place: String, _ note: String, _ isLoose: Bool, _ snippet: String) -> Echo { Echo(date: Date(), origin: .page, address: page, place: place, note: note, isLoose: isLoose, snippet: snippet) }
        switch kind {
        case "html": return find(word, in: text, as: .html).map { echo("Written as HTML by \(name)", "\($0.place). \($0.note)", $0.isLoose, $0.snippet) }
        case "code": return find(word, in: text, as: .script).map { echo("Run as code by \(name)", $0.note, $0.isLoose, $0.snippet) }
        case "attribute":
            let isCode = name.lowercased().hasPrefix("on"), isStart = startsLink(name, text, word)
            return [echo("Attribute \(name) of the open page", isCode ? "The browser runs it as code." : isStart ? linkNote : "The page has it now. What matters is how it got there.", isCode || isStart, snippet(text, word))]
        case "text", "value", "script":
            let place = ["text": "Text of the open page", "value": "Value of a field", "script": "Script of the open page"][kind]!
            return [echo(place, "The page has it now. What matters is how it got there.", false, snippet(text, word))]
        default: return []
        }
    }

    // MARK: Where a text has it

    struct Hit: Equatable, Sendable { let place: String, note: String, isLoose: Bool, snippet: String }

    static func kind(_ exchange: Exchange) -> Kind {
        let type = exchange.responseHeaders.value("Content-Type")?.lowercased() ?? ""
        if type.contains("html") || type.contains("svg") { return .html }
        if type.contains("javascript") || type.contains("ecmascript") { return .script }
        if type.contains("json") { return .json }
        // Without a type, the browser guesses from how it starts.
        return type.isEmpty && exchange.responseBody.drop(while: \.isWhitespace).hasPrefix("<") ? .html : .plain
    }

    static func find(_ word: String, in text: String, as kind: Kind) -> [Hit] {
        guard text.range(of: word, options: .caseInsensitive) != nil else { return [] }
        let bytes = Array(text.utf8), starts = places(of: word, in: bytes), length = word.utf8.count
        func hit(_ start: Int, _ place: String, _ judged: (note: String, isLoose: Bool)) -> Hit { Hit(place: place, note: judged.note, isLoose: judged.isLoose, snippet: snippet(bytes, start, length)) }
        switch kind {
        case .html:
            var page = Markup(bytes)
            return starts.map { start in
                let spot = page.spot(at: start)
                let (place, judged) = judge(spot, Fate(bytes, start + length), bytes, start)
                return hit(start, place, judged)
            }
        case .script:
            let code = ScriptPieces(text, keepsComments: true)
            return starts.map { hit($0, "Script file", judge(code, at: $0, Fate(bytes, $0 + length), isInPage: false)) }
        case .json: return starts.map { hit($0, "JSON", ("It is only data here. What matters is what a page does with it.", false)) }
        case .plain: return starts.map { hit($0, "Plain answer", ("The browser does not read it as a page.", false)) }
        }
    }

    private static func inHeader(_ header: Header, _ word: String) -> Hit {
        let name = header.name.lowercased(), isLink = name == "location" || name == "refresh"
        // Up to the third slash is the site, and what comes later stays in it.
        let before = header.value.range(of: word, options: .caseInsensitive).map { header.value[..<$0.lowerBound] } ?? ""
        let isStart = isLink && !before.contains("?") && !before.contains("#") && before.count { $0 == "/" } < 3 && !(before.hasPrefix("/") && !before.hasPrefix("//"))
        return Hit(place: "Header \(header.name)", note: isStart ? "It is in the part that says to which site the browser goes." : "It came back in a header.", isLoose: isStart, snippet: "\(header.name): \(snippet(header.value, word))")
    }

    // MARK: What it means

    /// What became of the symbols that went right after the word.
    struct Fate: Equatable {
        /// As they were sent, and written with entities.
        private(set) var raw: Set<Character> = [], entities: Set<Character> = []
        /// With a backslash before. HTML gives it no meaning, so there the symbol is as good as sent.
        private(set) var slashed: Set<Character> = []
        /// They were sent, even if nothing is left of them.
        private(set) var hasSymbols = false

        private static let codes: [(Character, entity: [String], code: [String])] = [
            ("'", ["&#39;", "&#039;", "&#x27;", "&apos;"], [#"\u0027"#, #"\x27"#, "%27"]), ("\"", ["&quot;", "&#34;", "&#034;", "&#x22;"], [#"\u0022"#, #"\x22"#, "%22"]),
            ("<", ["&lt;", "&#60;", "&#060;", "&#x3c;"], [#"\u003c"#, #"\x3c"#, "%3c"]), (">", ["&gt;", "&#62;", "&#062;", "&#x3e;"], [#"\u003e"#, #"\x3e"#, "%3e"])
        ]

        init(_ bytes: [UInt8], _ start: Int) {
            let near = String(decoding: bytes[start..<min(bytes.count, start + 64)], as: UTF8.self).lowercased()
            guard let stop = near.range(of: Trace.end) else { return }
            var rest = near[..<stop.lowerBound]
            hasSymbols = true
            for (symbol, entity, code) in Self.codes {
                let slashes = rest.prefix { $0 == "\\" }.count
                if let one = code.first(where: { rest.hasPrefix($0) }) { rest = rest.dropFirst(one.count) }
                else if let one = entity.first(where: { rest.hasPrefix($0) }) { entities.insert(symbol); rest = rest.dropFirst(one.count) }
                else if rest.dropFirst(slashes).first == symbol {
                    // Two backslashes are one that was escaped, and the symbol after them is free.
                    if slashes.isMultiple(of: 2) { raw.insert(symbol) } else { slashed.insert(symbol) }
                    rest = rest.dropFirst(slashes + 1)
                }
            }
        }
        func isRawInHTML(_ symbol: Character) -> Bool { raw.contains(symbol) || slashed.contains(symbol) }
    }

    private static let onlyWord = "Only the word is here. Send it with the symbols to see which ones the site escapes."
    private static let linkNote = "The address starts with it, so it can say where the link goes."
    private static let links: Set<String> = ["href", "src", "action", "formaction", "data", "xlink:href"]
    private static func startsLink(_ name: String, _ value: String, _ word: String) -> Bool { links.contains(name.lowercased()) && value.drop(while: \.isWhitespace).lowercased().hasPrefix(word.lowercased()) }

    private static func judge(_ spot: Markup.Spot, _ fate: Fate, _ bytes: [UInt8], _ start: Int) -> (String, (String, Bool)) {
        func open(_ symbol: Character, _ what: String) -> (String, Bool) {
            if fate.isRawInHTML(symbol) { return ("\(symbol) came back as it was sent, so it can \(what).", true) }
            return (fate.hasSymbols ? "\(symbol) did not come back as it was sent, so it stays inside." : onlyWord, false)
        }
        switch spot {
        case .text: return ("Text of the page", open("<", "open a tag"))
        case .raw(let name): return ("Inside \(name)", open("<", "end the \(name) and open a tag"))
        case .comment: return ("Comment", open(">", "end the comment"))
        case .tag: return ("Name or attribute of a tag", ("It is part of the tag itself, so it can add an attribute.", true))
        case .script(let from, let to):
            let code = ScriptPieces(String(decoding: bytes[from..<to], as: UTF8.self), keepsComments: true)
            return ("Inside a script", judge(code, at: start - from, fate, isInPage: true))
        case .attribute(let name, let quote, let from):
            let place = "Attribute \(name)"
            guard let quote else { return (place, ("The value has no quotes, so a space is enough to add an attribute.", true)) }
            if fate.isRawInHTML(quote) { return (place, open(quote, "end the value and add an attribute")) }
            // The browser reads the entities first, and then runs what is left.
            if name.hasPrefix("on") {
                guard fate.raw.union(fate.entities).isDisjoint(with: ["'", "\""]) else { return (place, ("The browser reads the entities and then runs it as code, so the quotes are free.", true)) }
                return (place, (fate.hasSymbols ? "The browser runs it as code, but the quotes did not come back as they were sent." : "The browser runs it as code. " + onlyWord, false))
            }
            if links.contains(name), bytes[from..<start].allSatisfy({ $0 <= 32 }) { return (place, (linkNote, true)) }
            return (place, open(quote, ""))
        }
    }

    private static func judge(_ code: ScriptPieces, at start: Int, _ fate: Fate, isInPage: Bool) -> (note: String, isLoose: Bool) {
        if isInPage, fate.raw.contains("<") { return ("< came back as it was sent, so it can end the script and open a tag.", true) }
        guard let index = code.starts.indices.last(where: { code.starts[$0] <= start }), code.ends[index] > start else { return ("It is between the pieces of the code.", true) }
        switch code.kinds[index] {
        case .text:
            let quote = Character(Unicode.Scalar(code.bytes[code.starts[index]]))
            if fate.raw.contains(quote) { return ("\(quote) came back as it was sent, so it can end the text and run as code.", true) }
            return (fate.hasSymbols ? "It is in a text between \(quote), which did not come back as it was sent." : "It is in a text between \(quote). " + onlyWord, false)
        case .template: return ("It is in a template. Send ${1} after the word: if it comes back as it was sent, it runs as code.", false)
        case .comment: return ("It is in a comment. A new line or the end of the comment would make it code.", false)
        case .regex: return ("It is in a regular expression.", false)
        case .word, .number, .mark: return ("It is not inside of a text, so it is part of the code.", true)
        }
    }

    // MARK: Pieces

    private static func places(of word: String, in bytes: [UInt8]) -> [Int] {
        func low(_ byte: UInt8) -> UInt8 { (65...90).contains(byte) ? byte + 32 : byte }
        let word = word.utf8.map(low), first = word[0]
        var found: [Int] = [], at = 0
        while at + word.count <= bytes.count, found.count < perText {
            if low(bytes[at]) == first, (1..<word.count).allSatisfy({ low(bytes[at + $0]) == word[$0] }) { found.append(at); at += word.count } else { at += 1 }
        }
        return found
    }
    private static func snippet(_ bytes: [UInt8], _ start: Int, _ length: Int) -> String {
        let from = max(0, start - 160), to = min(bytes.count, start + length + 160)
        return (from > 0 ? "…" : "") + String(decoding: bytes[from..<to], as: UTF8.self).trimmingCharacters(in: CharacterSet(charactersIn: "\u{FFFD}")) + (to < bytes.count ? "…" : "")
    }
    private static func snippet(_ text: String, _ word: String) -> String {
        let bytes = Array(text.utf8)
        return places(of: word, in: bytes).first.map { snippet(bytes, $0, word.utf8.count) } ?? ""
    }
}

/// Reads HTML only as far as needed to say what is at a place. It goes forward, so places are asked in order.
private nonisolated struct Markup {
    enum Spot { case text, comment, tag, raw(String), script(from: Int, to: Int), attribute(name: String, quote: Character?, from: Int) }
    private struct Piece { let from: Int, to: Int, spot: Spot }

    private let bytes: [UInt8]
    private var at = 0, pieces: [Piece] = [], next = 0
    /// Nothing inside of these is a tag.
    private static let raw: Set<String> = ["script", "style", "textarea", "title", "noscript", "iframe", "xmp"]

    init(_ bytes: [UInt8]) { self.bytes = bytes }

    mutating func spot(at place: Int) -> Spot {
        while at <= place, at < bytes.count { step() }
        while next < pieces.count, pieces[next].to <= place { next += 1 }
        return next < pieces.count && pieces[next].from <= place ? pieces[next].spot : .text
    }

    private func has(_ text: StaticString, _ place: Int) -> Bool {
        guard place + text.utf8CodeUnitCount <= bytes.count else { return false }
        return (0..<text.utf8CodeUnitCount).allSatisfy { bytes[place + $0] == text.utf8Start[$0] }
    }
    private func isLetter(_ place: Int) -> Bool { place < bytes.count && (65...90).contains(bytes[place] & 0xDF) }
    private func isSpace(_ place: Int) -> Bool { [9, 10, 12, 13, 32].contains(bytes[place]) }
    private func lower(_ range: Range<Int>) -> String { String(decoding: bytes[range], as: UTF8.self).lowercased() }

    private mutating func step() {
        guard bytes[at] == UInt8(ascii: "<") else { at += 1; return }
        if has("<!--", at) {
            var end = at + 4
            while end < bytes.count, !has("-->", end) { end += 1 }
            pieces.append(Piece(from: at, to: min(bytes.count, end + 3), spot: .comment))
            at = min(bytes.count, end + 3)
        } else if isLetter(at + 1) || (has("</", at) && isLetter(at + 2)) { tag() } else { at += 1 }
    }

    private mutating func tag() {
        let start = at, isEnd = bytes[at + 1] == UInt8(ascii: "/")
        at += isEnd ? 2 : 1
        let from = at
        while at < bytes.count, !isSpace(at), bytes[at] != UInt8(ascii: ">"), bytes[at] != UInt8(ascii: "/") { at += 1 }
        let name = lower(from..<at)
        pieces.append(Piece(from: start, to: at, spot: .tag))
        while at < bytes.count, bytes[at] != UInt8(ascii: ">") { attribute() }
        at = min(bytes.count, at + 1)
        guard !isEnd, Self.raw.contains(name) else { return }
        let inside = at
        while at < bytes.count, !(has("</", at) && at + 2 + name.utf8.count <= bytes.count && lower(at + 2..<at + 2 + name.utf8.count) == name) { at += 1 }
        pieces.append(Piece(from: inside, to: at, spot: name == "script" ? .script(from: inside, to: at) : .raw(name)))
    }

    private mutating func attribute() {
        if isSpace(at) || bytes[at] == UInt8(ascii: "/") { at += 1; return }
        let start = at
        at += 1
        while at < bytes.count, !isSpace(at), ![UInt8(ascii: "="), UInt8(ascii: ">"), UInt8(ascii: "/")].contains(bytes[at]) { at += 1 }
        let name = lower(start..<at)
        pieces.append(Piece(from: start, to: at, spot: .tag))
        var look = at
        while look < bytes.count, isSpace(look) { look += 1 }
        guard look < bytes.count, bytes[look] == UInt8(ascii: "=") else { return }
        look += 1
        while look < bytes.count, isSpace(look) { look += 1 }
        guard look < bytes.count else { at = look; return }
        let mark = bytes[look], isQuoted = mark == UInt8(ascii: "\"") || mark == UInt8(ascii: "'"), from = isQuoted ? look + 1 : look
        at = from
        while at < bytes.count, isQuoted ? bytes[at] != mark : !isSpace(at) && bytes[at] != UInt8(ascii: ">") { at += 1 }
        pieces.append(Piece(from: from, to: at, spot: .attribute(name: name, quote: isQuoted ? Character(Unicode.Scalar(mark)) : nil, from: from)))
        if isQuoted { at = min(bytes.count, at + 1) }
    }
}

nonisolated extension Trace {
    /// Looks at the open page, and at what its scripts write or run. The functions of the page still do the same.
    static func probe(_ word: String) -> String {
        """
        const word = \(JSON.text(word.lowercased()).written), limit = \(dataLimit);
        """ + #"""

        const { apply } = Reflect, told = new Set(), later = setTimeout.bind(globalThis), root = document;
        const has = (text) => typeof text === "string" && text.toLowerCase().includes(word);
        const tell = (kind, name, given) => {
          const text = String(given);
          if (!has(text)) return;
          const at = text.toLowerCase().indexOf(word), near = text.slice(Math.max(0, at - limit), at + 2000).toWellFormed(), key = kind + name + near.slice(-4000);
          if (told.size >= 200 || told.has(key)) return;
          told.add(key);
          send({ kind, name, text: near, page: location.href });
        };
        const wrap = (owner, name, kind, pick, isSetter) => {
          const old = owner && Object.getOwnPropertyDescriptor(owner, name), part = isSetter ? "set" : "value";
          if (typeof old?.[part] !== "function" || !old.configurable) return;
          Object.defineProperty(owner, name, { ...old, [part]: new Proxy(old[part], {
            apply(target, self, given) { try { tell(kind, name, pick(given)); } catch {} return apply(target, self, given); },
            construct(target, given, made) { try { tell(kind, name, pick(given)); } catch {} return Reflect.construct(target, given, made); }
          }) });
        };
        // Any other object could notice that it was read twice.
        const textOf = (one) => typeof one === "string" ? one : ["TrustedHTML", "TrustedScript"].some((kind) => globalThis[kind] && one instanceof globalThis[kind]) ? String(one) : "";
        const first = (given) => textOf(given[0]), all = (given) => Array.from(given, textOf).join("");
        wrap(Element.prototype, "innerHTML", "html", first, true);
        wrap(Element.prototype, "outerHTML", "html", first, true);
        wrap(ShadowRoot.prototype, "innerHTML", "html", first, true);
        wrap(HTMLIFrameElement.prototype, "srcdoc", "html", first, true);
        wrap(Element.prototype, "insertAdjacentHTML", "html", (given) => textOf(given[1]));
        wrap(Element.prototype, "setHTMLUnsafe", "html", first);
        wrap(Range.prototype, "createContextualFragment", "html", first);
        wrap(Document.prototype, "write", "html", all);
        wrap(Document.prototype, "writeln", "html", all);
        wrap(globalThis, "setTimeout", "code", first);
        wrap(globalThis, "setInterval", "code", first);
        wrap(globalThis, "Function", "code", all);
        Object.defineProperty(Function.prototype, "constructor", { ...Object.getOwnPropertyDescriptor(Function.prototype, "constructor"), value: Function });
        // eval stays as it is: with another function in its place, the code would no longer see the names around it.

        const look = () => {
          const walk = root.createTreeWalker(root, 1 | 4);
          for (let count = 0; count < 200000 && walk.nextNode(); count++) {
            const one = walk.currentNode;
            if (one.nodeType === 3) { if (has(one.data)) tell(one.parentNode?.localName === "script" ? "script" : "text", "", one.data); continue; }
            for (const { name, value } of one.attributes) if (has(value)) tell("attribute", name, value);
            if (/^(?:input|textarea)$/.test(one.localName) && one.type !== "password" && has(one.value)) tell("value", "", one.value);
          }
        };
        let isWaiting = false;
        const soon = () => { if (isWaiting) return; isWaiting = true; later(() => { isWaiting = false; try { look(); } catch {} }, 300); };
        new MutationObserver(soon).observe(root, { subtree: true, childList: true, characterData: true, attributes: true });
        for (const name of ["DOMContentLoaded", "load", "change"]) addEventListener(name, soon, true);
        """#
    }
}

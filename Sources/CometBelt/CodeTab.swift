import SwiftUI

/// Reads the JavaScript of the pages in scope: what it asks, what is worth a look, and what changed since the last visit.
struct CodeTab: View {
    let hunt: Hunt
    @State private var filter = ""
    @State private var picked: PageScript?
    @State private var part = Part.source
    @State private var reading: ScriptReading?
    @State private var readingID = UUID()
    @State private var problem: String?
    @State private var query = ""
    @State private var matches: [NSRange] = []
    @State private var match = 0
    @State private var jump: Jump?
    /// The line to stop at, after a search in every script.
    @State private var wantedLine: Int?
    @State private var cursor = Cursor()
    @State private var draft: ScriptDraft?
    @State private var original = ""
    @State private var sourceMap: SourceMap?
    @State private var file: SourceMap.File?
    @State private var fileFilter = ""
    @State private var isFetching = false
    @State private var everyQuery = ""
    @State private var hits: [Hit] = []
    @State private var isSearching = false
    @State private var hasSearched = false
    @State private var revealed: Set<String> = []

    private enum Part: String, CaseIterable { case source, map, changes, files = "original files", search = "search all" }
    private struct Hit: Identifiable { let id = UUID(), script: PageScript, line: Int, text: String }

    private var window: BrowserWindow? { hunt.chrome.window }
    /// A reload gives new numbers to the same scripts, so the one that was open is found again by its place.
    private var script: PageScript? {
        guard let picked, let scripts = window?.scripts else { return nil }
        return scripts.first { $0.key == picked.key } ?? scripts.last { !picked.address.isEmpty && $0.address == picked.address && $0.line == picked.line }
    }
    private var scope: Scope { hunt.project?.scope ?? Scope(allowed: []) }

    var body: some View {
        Group {
            if let window {
                HStack(alignment: .top, spacing: 12) {
                    list(window).frame(width: 250)
                    if let script { reader(script, window) } else {
                        Empty(title: window.scripts.isEmpty ? "No scripts yet" : "Pick a script", text: window.scripts.isEmpty ? "Open a page in scope, and the JavaScript it loads shows here." : "See its code, the addresses it asks and the places worth reading.")
                    }
                }
            } else { Empty(title: "No browser is open", text: "Open one in Live, and the JavaScript of the pages in scope shows here.") }
        }
        .onAppear { ScriptWatch.of(hunt) }
    }

    // MARK: The list

    private func list(_ window: BrowserWindow) -> some View {
        let shown = window.scripts.filter { filter.isEmpty || $0.address.localizedCaseInsensitiveContains(filter) }
        return VStack(spacing: 8) {
            if hunt.chrome.windows.count > 1 {
                Menu(window.account.name) { ForEach(hunt.chrome.windows) { one in Button(one.account.name) { hunt.chrome.chosen = one.id } } }
                    .menuStyle(.button).buttonStyle(Pill()).frame(maxWidth: .infinity, alignment: .leading).help("Whose browser to look at")
            }
            Field(hint: "Filter by address", text: $filter)
            ScrollView {
                LazyVStack(spacing: 4) { ForEach(shown, id: \.key) { row($0, window) } }.padding(.bottom, PocketView.beltSpace)
            }
            .scrollIndicators(.never)
        }
    }

    private func row(_ script: PageScript, _ window: BrowserWindow) -> some View {
        let isOn = script.key == self.script?.key, isReplaced = hunt.replacement(of: script.address) != nil
        let place = script.address.isEmpty ? "Made while the page runs" : window.isInside(script) ? "Inside the page, line \(script.line + 1)" : URL(string: script.address)?.host() ?? ""
        return Button { pick(script) } label: {
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text(script.name).font(.system(size: 13, weight: .bold)).lineLimit(1).truncationMode(.middle)
                    Spacer(minLength: 0)
                    if isReplaced || change(of: script) != nil { Text(isReplaced ? "Yours" : "Changed").font(.system(size: 11, weight: .bold)).foregroundStyle(isOn ? Palette.hot : Palette.mark) }
                }
                Text("\(place), \(script.length.formatted(.byteCount(style: .file)))").font(.system(size: 12, weight: .medium)).opacity(0.65).lineLimit(1).truncationMode(.middle)
            }
            .padding(.horizontal, 14)
            .frame(height: 46)
            .foregroundStyle(isOn ? Palette.onInk : Palette.ink)
            .background(isOn ? Palette.ink : Palette.mist, in: .rect(cornerRadius: 18, style: .continuous))
            .contentShape(.rect)
        }
        .buttonStyle(.plain)
        .help(script.address)
        .accessibilityAddTraits(isOn ? .isSelected : [])
    }

    private func change(of script: PageScript) -> ScriptChange? {
        guard !script.address.isEmpty else { return nil }
        return ScriptChange.find([ScriptName.stem(script.address), ScriptName.clean(script.address)], hash: script.hash, in: hunt.project?.scripts ?? [])
    }
    private func pick(_ script: PageScript) {
        guard script.key != self.script?.key else { return }
        (picked, sourceMap, file, draft, problem, revealed, fileFilter) = (script, nil, nil, nil, nil, [], "")
    }

    // MARK: One script

    private func reader(_ script: PageScript, _ window: BrowserWindow) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 16) {
                ForEach(Part.allCases, id: \.self) { one in
                    Button(one.rawValue.prefix(1).uppercased() + one.rawValue.dropFirst()) { part = one }
                        .buttonStyle(.plain).font(.wide(12, .bold)).foregroundStyle(part == one ? Palette.ink : Palette.soft).fixedSize()
                        .accessibilityAddTraits(part == one ? .isSelected : [])
                }
                Spacer(minLength: 0)
            }
            if let file {
                HStack(spacing: 6) {
                    Text(file.name).font(.system(size: 13, weight: .bold)).lineLimit(1).truncationMode(.middle)
                    Button { self.file = nil } label: { Image(systemName: "xmark").font(.system(size: 9, weight: .heavy)).frame(width: 22, height: 22).contentShape(.circle) }
                        .buttonStyle(.plain).foregroundStyle(Palette.soft).help("Back to the script the page runs").accessibilityLabel("Close the original file")
                }
            }
            if let problem { Text(problem).font(.system(size: 13, weight: .medium)).foregroundStyle(Palette.bad).textSelection(.enabled) }
            switch part {
            case .source: if draft != nil { editor(script, window) } else { source(script, window) }
            case .map: if let reading { mapList(reading.map, script) } else { waiting }
            case .changes: changes(script, window)
            case .files: files(script, window)
            case .search: search(window)
            }
        }
        .padding([.horizontal, .top], 18)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .background(Palette.mist, in: .rect(cornerRadius: 30, style: .continuous))
        .padding(.bottom, PocketView.beltSpace)
        .task(id: "\(script.key) \(file?.id ?? -1)") { await load(script, window) }
        .task(id: "\(readingID) \(query)") { await find() }
    }

    @ViewBuilder private var waiting: some View {
        if problem == nil { ProgressView("Reading the script…").controlSize(.small).frame(maxWidth: .infinity, maxHeight: .infinity) } else { Spacer() }
    }

    private func load(_ script: PageScript, _ window: BrowserWindow) async {
        (reading, problem, matches, jump) = (nil, nil, [], nil)
        cursor.place = 0
        do {
            guard script.length <= SourceMap.limit else { return problem = "This script is bigger than 20 MB, so it was not read" }
            let raw = if let file { file.text } else { try await window.source(of: script) }
            let new = await ScriptReading.make(raw, page: window.page(of: script, scope), scope: scope)
            guard !Task.isCancelled else { return }
            (reading, readingID) = (new, UUID())
        } catch { if !Task.isCancelled { problem = error.localizedDescription } }
    }

    // MARK: Source

    @ViewBuilder private func source(_ script: PageScript, _ window: BrowserWindow) -> some View {
        let isInside = window.isInside(script) || script.address.isEmpty, isReplaced = hunt.replacement(of: script.address) != nil
        HStack(spacing: 6) {
            PanelField(hint: "Search in this file", text: $query, note: query.isEmpty ? "" : matches.isEmpty ? "None" : "\(match + 1) of \(matches.count)\(matches.count == 5000 ? "+" : "")") { step(1) }
            Button { step(-1) } label: { Image(systemName: "chevron.up") }.buttonStyle(Pill(tone: .back, isRound: true)).disabled(matches.isEmpty).help("The one before").accessibilityLabel("The one before")
            Button { step(1) } label: { Image(systemName: "chevron.down") }.buttonStyle(Pill(tone: .back, isRound: true)).disabled(matches.isEmpty).help("The next one").accessibilityLabel("The next one")
            if file == nil {
                Button("Change") { Task { await change(script) } }.buttonStyle(Pill(tone: .hot)).disabled(isInside || reading == nil).opacity(isInside || reading == nil ? 0.45 : 1).fixedSize()
                    .help(isInside ? "Only a script with a file of its own can be changed here" : "Write another text, that your browser gets in the place of this one")
            }
        }
        if isReplaced, file == nil {
            HStack(spacing: 8) {
                Circle().fill(Palette.hot).frame(width: 8, height: 8)
                Text("Your browser gets your text in the place of this script.").font(.system(size: 13, weight: .medium))
                Spacer(minLength: 0)
                Button("Use the original again") { hunt.restore(script.address); window.reload() }.buttonStyle(.plain).font(.system(size: 13, weight: .semibold)).foregroundStyle(Palette.mark)
            }
        }
        if let reading {
            if reading.isTidied { Text("It came packed in long lines, so lines were added to read it.").font(.system(size: 12, weight: .medium)).foregroundStyle(Palette.soft) }
            SourceView(id: readingID, text: reading.shown, jump: jump, cursor: cursor).padding(.bottom, 14)
        } else { waiting }
    }

    private func find() async {
        guard let reading else { return }
        guard !query.isEmpty else { return matches = [] }
        try? await Task.sleep(for: .milliseconds(200))
        guard !Task.isCancelled else { return }
        let found = await ScriptReading.find(query, in: reading.shown)
        guard !Task.isCancelled else { return }
        matches = found
        let start = reading.isTidied ? nil : wantedLine.map(reading.start)
        wantedLine = nil
        match = start.flatMap { start in found.firstIndex { $0.location >= start } } ?? 0
        if !found.isEmpty { jump = Jump(range: found[match]) }
    }
    private func step(_ count: Int) {
        guard !matches.isEmpty else { return }
        match = (match + count + matches.count) % matches.count
        jump = Jump(range: matches[match])
    }
    private func go(to line: Int) {
        guard let reading else { return }
        let start = reading.start(of: line), text = reading.shown as NSString
        jump = Jump(range: NSRange(location: start, length: min(400, text.lineRange(for: NSRange(location: start, length: 0)).length)))
        (part, draft) = (.source, nil)
    }

    // MARK: Change

    private func change(_ script: PageScript) async {
        guard let reading else { return }
        let given = hunt.replacement(of: script.address) ?? reading.raw, place = given == reading.raw ? await reading.original(cursor.place) : 0
        draft = ScriptDraft(given, at: place)
    }
    @ViewBuilder private func editor(_ script: PageScript, _ window: BrowserWindow) -> some View {
        HStack(spacing: 6) {
            if draft?.isWhole == false {
                PanelField(hint: "Go to a text in the original", text: $original) { if draft?.go(to: original) == false { problem = "That text is not in the file" } else { problem = nil } }
            } else { Spacer(minLength: 0) }
            Button("Cancel") { (draft, problem) = (nil, nil) }.buttonStyle(Pill(tone: .back)).fixedSize()
            Button("Save and reload") {
                guard let draft else { return }
                hunt.replace(script.address, with: draft.whole)
                (self.draft, problem) = (nil, nil)
                window.reload()
            }
            .buttonStyle(Pill(tone: .hot)).fixedSize()
        }
        Text((draft?.isWhole == false ? "This file is big, so a piece of it is open at a time. " : "") + "Only your browser gets this text. A page that checks its files with integrity will refuse it.")
            .font(.system(size: 12, weight: .medium)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true)
        CodeText(Binding { draft?.piece ?? "" } set: { draft?.piece = $0 }).padding(16).background(Palette.back, in: .rect(cornerRadius: 22, style: .continuous)).padding(.bottom, 18)
    }

    // MARK: Map

    private func mapList(_ map: ScriptMap, _ script: PageScript) -> some View {
        ScrollView {
            LazyVStack(alignment: .leading, spacing: 4) {
                if map == ScriptMap() { Text("Nothing in this script looks like an address, a key or a place worth reading.").font(.system(size: 13, weight: .medium)).foregroundStyle(Palette.soft) }
                if !map.keys.isEmpty {
                    title("Possible keys", map.keys.count)
                    ForEach(map.keys) { key in
                        HStack(alignment: .top, spacing: 10) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(key.kind).fontWeight(.bold)
                                Text(revealed.contains(key.id) ? key.value : key.masked).font(.system(size: 12, weight: .medium, design: .monospaced)).textSelection(.enabled).lineLimit(8)
                                if let note = key.note { Text(note).foregroundStyle(Palette.soft) }
                            }
                            Spacer(minLength: 0)
                            Button(revealed.contains(key.id) ? "Hide" : "Show") { if revealed.remove(key.id) == nil { revealed.insert(key.id) } }.buttonStyle(.plain).foregroundStyle(Palette.mark)
                            line(key.line)
                            ProofMenu(hunt: hunt) { proof("\(key.kind) in \(script.name)", "\(key.kind): \(key.masked)\nLine \(key.line) of \(name(script))", script) }
                        }
                        .padding(.vertical, 4)
                    }
                }
                if !map.routes.isEmpty {
                    title("Addresses", map.routes.count)
                    ForEach(map.routes) { route in
                        HStack(spacing: 10) {
                            Text(route.method ?? "").fontWeight(.bold).frame(width: 58, alignment: .leading)
                            Text(route.address).lineLimit(1).truncationMode(.middle).textSelection(.enabled).help(route.address)
                            Spacer(minLength: 0)
                            if let url = route.url {
                                Button("Write a request") { withAnimation(.liquid) { hunt.openInWeb(url); if let method = route.method { hunt.draft.method = method } } }.buttonStyle(.plain).foregroundStyle(Palette.mark).fixedSize().help(url)
                            }
                            line(route.line)
                        }
                        .frame(height: 26)
                    }
                }
                if !map.risks.isEmpty {
                    title("Places worth reading", map.risks.count)
                    ForEach(map.risks) { risk in
                        HStack(alignment: .top, spacing: 10) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(risk.kind).fontWeight(.bold)
                                Text(risk.snippet).font(.system(size: 12, weight: .medium, design: .monospaced)).foregroundStyle(Palette.soft).lineLimit(3).textSelection(.enabled)
                            }
                            Spacer(minLength: 0)
                            line(risk.line)
                            ProofMenu(hunt: hunt) { proof("\(risk.kind) in \(script.name)", "\(name(script)), line \(risk.line)\n\n\(risk.snippet)", script) }
                        }
                        .padding(.vertical, 4)
                    }
                }
                names("GraphQL operations", map.operations)
                names("Parameters", map.parameters)
                names("Other hosts, out of scope", map.outside)
            }
            .font(.system(size: 13, weight: .medium))
            .padding(.bottom, 18)
        }
    }
    private func title(_ text: String, _ count: Int) -> some View { Text("\(text) (\(count))").font(.wide(12, .bold)).padding(.top, 10).padding(.bottom, 2) }
    private func line(_ line: Int) -> some View { Button("Line " + String(line)) { go(to: line) }.buttonStyle(.plain).foregroundStyle(Palette.soft).monospacedDigit().fixedSize().help("See it in the source") }
    @ViewBuilder private func names(_ title: String, _ names: [String]) -> some View {
        if !names.isEmpty {
            HStack {
                self.title(title, names.count)
                Spacer(minLength: 0)
                Button("Copy") { PocketView.copy(names.joined(separator: "\n")) }.buttonStyle(.plain).foregroundStyle(Palette.mark).accessibilityLabel("Copy \(title)")
            }
            Text(names.joined(separator: "   ")).font(.system(size: 12, weight: .medium, design: .monospaced)).foregroundStyle(Palette.soft).textSelection(.enabled)
        }
    }
    /// The original file, when one is open, and the script it came in.
    private func name(_ script: PageScript) -> String { (file.map { $0.name + " of " } ?? "") + (script.address.isEmpty ? script.name : script.address) }
    private func proof(_ title: String, _ text: String, _ script: PageScript) -> Evidence {
        Evidence(title: title, host: URL(string: script.address)?.host()?.lowercased() ?? "", text: text, pocket: Pocket.browser.rawValue)
    }

    // MARK: Changes

    @ViewBuilder private func changes(_ script: PageScript, _ window: BrowserWindow) -> some View {
        if window.isInside(script) || script.address.isEmpty { note("Only scripts with a file of their own are compared between visits.") } else if let change = change(of: script) {
            HStack {
                Text("Changed since \(change.since.formatted(date: .abbreviated, time: .shortened))").font(.system(size: 14, weight: .bold))
                Spacer(minLength: 0)
                ProofMenu(hunt: hunt) { proof("Changes in \(script.name)", "\(script.address)\nChanged since \(change.since.formatted(date: .abbreviated, time: .shortened))\n\n\(change.text)", script) }
            }
            if change.isEmpty { note("The text is different, but it has the same addresses, parameters and places worth reading.") } else {
                ScrollView { Text(change.text).font(.system(size: 12, weight: .medium, design: .monospaced)).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading).padding(.bottom, 18) }
            }
        } else if hunt.replacement(of: script.address) != nil { note("This is your own text, so it is not compared.") } else { note("No other version of this script was seen. When the site changes it, what is new shows here.") }
    }
    @ViewBuilder private func note(_ text: String) -> some View {
        Text(text).font(.system(size: 13, weight: .medium)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true)
        Spacer(minLength: 0)
    }

    // MARK: Original files

    @ViewBuilder private func files(_ script: PageScript, _ window: BrowserWindow) -> some View {
        if let sourceMap {
            PanelField(hint: "Filter by name", text: $fileFilter)
            if !sourceMap.missing.isEmpty { Text("\(sourceMap.missing.count) more \(sourceMap.missing.count == 1 ? "file is" : "files are") named without their text.").font(.system(size: 12, weight: .medium)).foregroundStyle(Palette.soft) }
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 2) {
                    ForEach(sourceMap.files.filter { fileFilter.isEmpty || $0.name.localizedCaseInsensitiveContains(fileFilter) }) { one in
                        Button { (file, part, draft) = (one, .source, nil) } label: {
                            HStack {
                                Text(one.name).lineLimit(1).truncationMode(.middle).fontWeight(one.id == file?.id ? .bold : .medium)
                                Spacer(minLength: 0)
                                Text(one.text.utf8.count.formatted(.byteCount(style: .file))).foregroundStyle(Palette.soft)
                            }
                            .font(.system(size: 13)).frame(height: 26).contentShape(.rect)
                        }
                        .buttonStyle(.plain)
                    }
                }
                .padding(.bottom, 18)
            }
        } else {
            Button(isFetching ? "Looking…" : "Look for the original files") { Task { await fetchMap(script, window) } }.buttonStyle(Pill(tone: .hot)).disabled(isFetching || script.address.isEmpty)
            note(script.sourceMap.isEmpty
                ? "This script does not name a source map, but the site may still have one next to it. One request is sent to see."
                : script.sourceMap.hasPrefix("data:") ? "The map is inside of the script, so nothing is sent." : "The script names its source map. It is asked for only if it is in scope.")
        }
    }
    private func fetchMap(_ script: PageScript, _ window: BrowserWindow) async {
        (isFetching, problem) = (true, nil)
        defer { isFetching = false }
        do {
            let new = try await hunt.sourceMap(of: script, in: window)
            guard picked?.address == script.address, picked?.line == script.line else { return }
            if new.files.isEmpty { throw SourceMap.Failure.noFiles }
            sourceMap = new
        } catch { problem = error.localizedDescription }
    }

    // MARK: Search in every script

    @ViewBuilder private func search(_ window: BrowserWindow) -> some View {
        HStack(spacing: 6) {
            PanelField(hint: "Search in every script of this browser", text: $everyQuery) { Task { await searchAll(window) } }
            Button(isSearching ? "Searching…" : "Search") { Task { await searchAll(window) } }.buttonStyle(Pill(tone: .hot)).disabled(isSearching || everyQuery.isEmpty).fixedSize()
        }
        if hasSearched, hits.isEmpty, !isSearching { note("No script has that text.") } else {
            if hits.count >= 500 { Text("Only the first 500 are here.").font(.system(size: 12, weight: .medium)).foregroundStyle(Palette.soft) }
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 8) {
                    ForEach(hits) { hit in
                        Button { open(hit) } label: {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(verbatim: "\(hit.script.name), line \(hit.line)").font(.system(size: 13, weight: .bold))
                                Text(hit.text).font(.system(size: 12, weight: .medium, design: .monospaced)).foregroundStyle(Palette.soft).lineLimit(2)
                            }
                            .frame(maxWidth: .infinity, alignment: .leading).contentShape(.rect)
                        }
                        .buttonStyle(.plain)
                    }
                }
                .padding(.bottom, 18)
            }
        }
    }
    private func searchAll(_ window: BrowserWindow) async {
        guard !everyQuery.isEmpty, !isSearching else { return }
        (isSearching, hits, hasSearched) = (true, [], true)
        defer { isSearching = false }
        let wanted = everyQuery
        for script in window.scripts {
            // A script of a page that is gone can't be asked, and the others still can.
            guard let found = try? await window.search(wanted, in: script) else { continue }
            hits += found.prefix(500 - hits.count).map { Hit(script: script, line: $0.line, text: $0.text) }
            if hits.count >= 500 { break }
        }
    }
    private func open(_ hit: Hit) {
        let isOpen = script?.key == hit.script.key && file == nil && query == everyQuery
        pick(hit.script)
        (file, draft, query, wantedLine, part) = (nil, nil, everyQuery, hit.line, .source)
        // Nothing is searched again when the same text was already found in the same script.
        guard isOpen, let reading, !matches.isEmpty else { return }
        wantedLine = nil
        match = reading.isTidied ? 0 : matches.firstIndex { $0.location >= reading.start(of: hit.line) } ?? 0
        jump = Jump(range: matches[match])
    }
}

/// A field over the panel, which has the color that fields have elsewhere.
private struct PanelField: View {
    let hint: String
    @Binding var text: String
    var note = ""
    var onSubmit: () -> Void = {}

    var body: some View {
        HStack(spacing: 8) {
            TextField(hint, text: $text).textFieldStyle(.plain).font(.system(size: 13, weight: .medium)).onSubmit(onSubmit)
            if !note.isEmpty { Text(note).font(.system(size: 12, weight: .medium)).monospacedDigit().foregroundStyle(Palette.soft).fixedSize() }
        }
        .padding(.horizontal, 16).frame(height: 36).background(Palette.back, in: .capsule)
    }
}

/// Keeps something as text, in a new finding or in one that is already there.
private struct ProofMenu: View {
    let hunt: Hunt
    let make: () -> Evidence

    var body: some View {
        Menu {
            Button("New finding") { let new = make(); hunt.add { $0.evidence.append(new) }; withAnimation(.liquid) { hunt.addFinding(proof: new.id) } }
            ForEach(hunt.findings) { finding in Button(finding.name) { let new = make(); hunt.add { $0.evidence.append(new) }; hunt.toggle(new.id, in: finding.id) } }
        } label: { Image(systemName: "bookmark.fill") }
            .menuStyle(.button).buttonStyle(.plain).foregroundStyle(Palette.soft).fixedSize().help("Keep as proof").accessibilityLabel("Keep as proof")
    }
}

private struct Jump: Equatable { let id = UUID(), range: NSRange }
/// Where the person is in the text. Nothing on the screen depends on it, so it doesn't redraw anything.
private final class Cursor { var place = 0 }

/// A text of many megabytes, that is only laid out where it shows.
private struct SourceView: NSViewRepresentable {
    let id: UUID, text: String, jump: Jump?, cursor: Cursor

    final class Keeper: NSObject, NSTextViewDelegate {
        var id: UUID?, jump: UUID?
        let cursor: Cursor
        init(_ cursor: Cursor) { self.cursor = cursor }
        func textViewDidChangeSelection(_ notification: Notification) { if let view = notification.object as? NSTextView { cursor.place = view.selectedRange().location } }
    }

    func makeCoordinator() -> Keeper { Keeper(cursor) }
    func makeNSView(context: Context) -> NSScrollView {
        let scroll = NSScrollView(), view = NSTextView(usingTextLayoutManager: false)
        scroll.drawsBackground = false
        scroll.hasVerticalScroller = true
        scroll.scrollerStyle = .overlay
        view.layoutManager?.allowsNonContiguousLayout = true
        view.drawsBackground = false
        view.font = .monospacedSystemFont(ofSize: 12, weight: .medium)
        view.isRichText = false
        view.isEditable = false
        view.isVerticallyResizable = true
        view.maxSize = NSSize(width: CGFloat.greatestFiniteMagnitude, height: .greatestFiniteMagnitude)
        view.autoresizingMask = .width
        view.textContainer?.widthTracksTextView = true
        view.textContainer?.lineFragmentPadding = 0
        view.setAccessibilityLabel("Source")
        view.delegate = context.coordinator
        scroll.documentView = view
        return scroll
    }
    func updateNSView(_ scroll: NSScrollView, context: Context) {
        let view = scroll.documentView as! NSTextView, keeper = context.coordinator
        if keeper.id != id {
            keeper.id = id
            view.string = text
            view.textColor = NSColor(Palette.ink)
            view.scroll(.zero)
        }
        guard let jump, keeper.jump != jump.id else { return }
        keeper.jump = jump.id
        // A view that was just made has no size yet.
        DispatchQueue.main.async {
            guard NSMaxRange(jump.range) <= (view.string as NSString).length else { return }
            view.setSelectedRange(jump.range)
            view.scrollRangeToVisible(jump.range)
            view.showFindIndicator(for: jump.range)
        }
    }
}

extension PageScript {
    /// Two pages can give the same number to different scripts.
    var key: String { session + " " + id }
    var name: String {
        guard let url = URL(string: address), !address.isEmpty else { return "Script \(id)" }
        return url.lastPathComponent.isEmpty || url.lastPathComponent == "/" ? url.host() ?? address : url.lastPathComponent
    }
}

extension BrowserWindow {
    /// Written in the page, and not in a file of its own.
    func isInside(_ script: PageScript) -> Bool { script.line > 0 || script.address == tabs.first { $0.id == script.tab }.map { String($0.address.prefix { $0 != "#" }) } }
    /// What the addresses in a script start from.
    func page(of script: PageScript, _ scope: Scope) -> URL? { [tabs.first { $0.id == script.tab }?.address ?? "", script.address].lazy.compactMap(URL.init(string:)).first(where: scope.contains) }

    func search(_ text: String, in script: PageScript) async throws -> [(line: Int, text: String)] {
        try await cdp.call("Debugger.searchInContent", ["scriptId": .text(script.id), "query": .text(text)], session: script.session)["result"].list.prefix(500).map { one in
            let line = one["lineContent"].string ?? "", hit = line.range(of: text, options: .caseInsensitive)?.lowerBound ?? line.startIndex
            let start = line.index(hit, offsetBy: -40, limitedBy: line.startIndex) ?? line.startIndex
            return ((one["lineNumber"].int ?? 0) + 1, line[start...].prefix(200).trimmingCharacters(in: .whitespaces))
        }
    }
}

extension Hunt {
    private static func isReplacing(_ rule: Rule, _ address: String) -> Bool { !address.isEmpty && rule.side == .answer && rule.pattern == address && rule.changes.count == 1 && rule.changes[0].kind == .setBody }

    /// The text that the browser gets in the place of a script.
    func replacement(of address: String) -> String? { project?.rules.last { $0.isOn && Self.isReplacing($0, address) }?.changes[0].value }
    func replace(_ address: String, with text: String) {
        ScriptWatch.of(self).ignore(text)
        change { project in
            project.rules.removeAll { Self.isReplacing($0, address) }
            project.rules.append(.replacing(address, with: text))
        }
    }
    func restore(_ address: String) {
        if let text = replacement(of: address) { ScriptWatch.of(self).ignore(text) }
        change { $0.rules.removeAll { Self.isReplacing($0, address) } }
    }

    /// Asks for the map of a script. What the app sends is kept with the other requests.
    func sourceMap(of script: PageScript, in window: BrowserWindow) async throws -> SourceMap {
        if let text = SourceMap.inside(script.sourceMap) { return try await SourceMap.make(text) }
        guard let project, let address = SourceMap.address(script.sourceMap, script: script.address), let url = URL(string: address) else { throw SourceMap.Failure.notAMap }
        let answer = try await Client.send(method: "GET", address: address, headers: [], body: "", scope: project.scope)
        guard self.project?.id == project.id else { throw CancellationError() }
        add { $0.exchanges.append(answer) }
        guard answer.status == 200 else { throw SourceMap.Failure.missing(answer.status) }
        guard answer.responseBody.count >= Client.kept else { return try await SourceMap.make(answer.responseBody) }
        // Only the start of a big answer is kept, so a page of the same site reads the whole.
        let origin = { (url: URL) in "\(url.scheme ?? "")://\(url.host() ?? "")" + (url.port.map { ":\($0)" } ?? "") }
        guard let page = window.tabs.first(where: { URL(string: $0.address).map(origin) == origin(url) }) else { throw SourceMap.Failure.away(origin(url)) }
        let whole = try await window.evaluate(SourceMap.fetching(address), in: page)
        if whole["isTooBig"].bool == true { throw SourceMap.Failure.tooBig }
        guard let text = whole["text"].string else { throw SourceMap.Failure.missing(whole["status"].int ?? 0) }
        return try await SourceMap.make(text)
    }
}

/// Remembers what each script of the project had, from the moment it starts and also while the Code tab is not on the screen.
final class ScriptWatch {
    private static var all: [ScriptWatch] = []
    private weak var hunt: Hunt?
    /// Texts of the person testing, that are not news of the site.
    private var ignored: Set<Int> = []
    private var isScanning = false, isLate = false

    @discardableResult static func of(_ hunt: Hunt) -> ScriptWatch {
        all.removeAll { $0.hunt == nil }
        if let old = all.first(where: { $0.hunt === hunt }) { return old }
        let new = ScriptWatch(hunt)
        all.append(new)
        return new
    }
    private init(_ hunt: Hunt) {
        self.hunt = hunt
        watch()
        Task { await scan() }
    }
    func ignore(_ text: String) { ignored.insert(text.hashValue) }

    private func watch() {
        guard let hunt else { return }
        withObservationTracking { hunt.chrome.windows.forEach { _ = $0.scripts.count } } onChange: { [weak self] in
            Task { @MainActor in
                // A page loads many scripts at once.
                try? await Task.sleep(for: .milliseconds(700))
                self?.watch()
                await self?.scan()
            }
        }
    }

    private func scan() async {
        guard !isScanning else { return isLate = true }
        isScanning = true
        defer { isScanning = false }
        repeat {
            isLate = false
            guard let hunt, let project = hunt.project else { return }
            for window in hunt.chrome.windows where window.project == project.id { await scan(window, project.id) }
        } while isLate
    }

    private func scan(_ window: BrowserWindow, _ id: UUID) async {
        let files = window.scripts.filter { !$0.address.isEmpty && !window.isInside($0) && $0.length <= SourceMap.limit }
        // Two files on one page with the same name but for the hash are two scripts, not two builds.
        let names = Dictionary(grouping: Set(files.map { ScriptName.clean($0.address) }), by: ScriptName.stem)
        for script in files {
            let stem = ScriptName.stem(script.address), name = names[stem, default: []].count > 1 ? ScriptName.clean(script.address) : stem
            guard let project = hunt?.project, project.id == id, let url = URL(string: script.address), project.scope.contains(url),
                  !project.scripts.contains(where: { $0.stem == name && $0.hash == script.hash }), !isChanged(script.address, by: project.rules),
                  let source = try? await window.source(of: script), !source.isEmpty, !ignored.contains(source.hashValue) else { continue }
            let map = await ScriptMap.make(source, page: window.page(of: script, project.scope), scope: project.scope)
            guard hunt?.project?.id == id else { return }
            let new = ScriptRecord(address: script.address, hash: script.hash, stem: name, size: source.utf8.count, map: map)
            hunt?.change { ScriptRecord.add([new], to: &$0.scripts) }
        }
    }
    private func isChanged(_ address: String, by rules: [Rule]) -> Bool { rules.contains { $0.matches(address, .answer) && $0.changes.contains { $0.kind == .setBody || $0.kind == .replaceText } } }
}

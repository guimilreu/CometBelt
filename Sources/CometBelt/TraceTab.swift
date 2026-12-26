import Observation
import SwiftUI

/// Follows one word through a project: in the answers that were kept, and in the pages while they are open.
@Observable final class Tracer {
    private static var all: [UUID: Tracer] = [:]
    static func of(_ project: UUID) -> Tracer {
        if let old = all[project] { return old }
        let new = Tracer(project)
        all[project] = new
        return new
    }
    private static let key = "trace"

    let project: UUID
    private(set) var word = Trace.word()
    private(set) var echoes: [Echo] = []
    private(set) var isReading = false
    /// The answers already read. A WebSocket is read again when it has more messages.
    @ObservationIgnored private var read: [UUID: Int] = [:]

    private init(_ project: UUID) { self.project = project }

    func set(_ new: String, _ chrome: Chrome) {
        guard new != word else { return }
        word = new
        clear()
        listen(chrome)
    }
    func clear() { (echoes, read) = ([], [:]) }

    /// One word at a time is looked for in the pages, the one of the project on the screen.
    func listen(_ chrome: Chrome) {
        guard Trace.isGood(word) else { return chrome.setProbe(Self.key, nil) }
        let word = word
        chrome.setProbe(Self.key, Trace.probe(word)) { [weak self, weak chrome] value, _, window in
            guard let self, let chrome, window.project == project, word == self.word else { return }
            add(Trace.read(value, word, scope: chrome.scope(of: project)))
        }
    }
    func stop(_ chrome: Chrome) { chrome.setProbe(Self.key, nil) }

    /// Reads the answers that are new since the last time.
    func look(in exchanges: [Exchange], scope: Scope) async {
        let word = word
        guard Trace.isGood(word) else { return }
        isReading = true
        defer { isReading = false }
        let new = exchanges.filter { read[$0.id] != $0.frames?.count ?? 0 && URL(string: $0.url).map(scope.contains) == true }
        for start in stride(from: 0, to: new.count, by: 20) {
            let some = Array(new[start..<min(new.count, start + 20)]), found = await Trace.search(word, in: some)
            guard !Task.isCancelled, word == self.word else { return }
            some.forEach { read[$0.id] = $0.frames?.count ?? 0 }
            add(found)
        }
    }

    private func add(_ new: [Echo]) {
        for one in new where !echoes.contains(where: one.isSame) { echoes.append(one) }
        if echoes.count > Trace.limit { echoes.removeFirst(echoes.count - Trace.limit) }
    }
}

/// Shows where a word you type in a site comes back, and which symbols came with it.
struct TraceTab: View {
    let hunt: Hunt

    var body: some View { if let project = hunt.project { TraceList(hunt: hunt, tracer: .of(project.id)).id(project.id) } }
}

private struct TraceList: View {
    let hunt: Hunt
    let tracer: Tracer
    @State private var word = ""
    @State private var onlyLoose = false
    @State private var chosen: UUID?

    private struct Turn: Equatable { let word: String, count: Int, frames: Int, scope: Scope? }
    private var turn: Turn {
        let exchanges = hunt.project?.exchanges ?? []
        return Turn(word: tracer.word, count: exchanges.count, frames: exchanges.reduce(0) { $0 + ($1.frames?.count ?? 0) }, scope: hunt.project?.scope)
    }

    var body: some View {
        let known = tracer.echoes.filter { one in hunt.past.map { one.date < $0 } ?? true }.reversed()
        let loose = known.count(where: \.isLoose), shown = known.filter { !onlyLoose || $0.isLoose }
        VStack(spacing: 10) {
            HStack(spacing: 6) {
                Field(hint: "A word that is nowhere else", text: $word, isCode: true).accessibilityLabel("Word to look for")
                Button { word = Trace.word() } label: { Image(systemName: "dice.fill") }.buttonStyle(Pill(isRound: true)).help("Make another word").accessibilityLabel("Make another word")
                Button("Copy the word") { PocketView.copy(word) }.buttonStyle(Pill()).fixedSize().disabled(!Trace.isGood(word))
                Button("Copy with symbols") { PocketView.copy(word + Trace.symbols) }.buttonStyle(Pill(tone: .hot)).fixedSize().disabled(!Trace.isGood(word)).help("Adds \(Trace.symbols) to see which ones the site escapes")
                Button("Loose (\(loose))") { withAnimation(.liquid) { onlyLoose.toggle() } }
                    .buttonStyle(Pill(tone: onlyLoose ? .dark : .mist)).monospacedDigit().fixedSize().help("Show only the places where it can do something").accessibilityAddTraits(onlyLoose ? .isSelected : [])
                Button { hunt.chrome.window?.reload() } label: { Image(systemName: "arrow.clockwise") }
                    .buttonStyle(Pill(isRound: true)).help("Reload the page").accessibilityLabel("Reload the page").disabled(hunt.window == nil)
            }
            if !Trace.isGood(word) {
                Text("Use from 6 to 40 letters and numbers, without spaces, so it doesn't show up by chance.").font(.system(size: 12, weight: .medium)).foregroundStyle(Palette.soft).frame(maxWidth: .infinity, alignment: .leading).padding(.horizontal, 18)
            }
            HStack(alignment: .top, spacing: 12) {
                if !shown.isEmpty {
                    ScrollView { LazyVStack(spacing: 2) { ForEach(shown) { row($0) } }.padding(.bottom, PocketView.beltSpace) }
                } else if !known.isEmpty { Empty(title: "Nothing loose", text: "The word came back, but always as harmless text.") } else if tracer.isReading { Empty(title: "Looking…", text: "Reading the answers that were kept.") } else {
                    Empty(title: "It didn't come back yet", text: "Copy the word and type it in a page in scope, in a field or in the address. Every place where it shows up comes here. Reload the pages that were already open.")
                }
                if let one = shown.first(where: { $0.id == chosen }) {
                    panel(one).frame(maxWidth: 420).padding(.bottom, PocketView.beltSpace).transition(.move(edge: .trailing).combined(with: .opacity))
                }
            }
        }
        .onAppear { word = tracer.word; tracer.listen(hunt.chrome) }
        .onChange(of: word) { tracer.set(word.trimmingCharacters(in: .whitespaces), hunt.chrome) }
        .task(id: turn) { if let project = hunt.project { await tracer.look(in: project.exchanges, scope: project.scope) } }
    }

    private func row(_ one: Echo) -> some View {
        let isOn = one.id == chosen
        return Button { withAnimation(.liquid) { chosen = isOn ? nil : one.id } } label: {
            HStack(spacing: 12) {
                Circle().fill(one.isLoose ? Palette.hot : .clear).frame(width: 8, height: 8).accessibilityLabel(one.isLoose ? "Loose" : "").accessibilityHidden(!one.isLoose)
                Text(one.place).fontWeight(.bold).lineLimit(1).truncationMode(.middle).frame(width: 220, alignment: .leading)
                Text(one.address).opacity(0.65).lineLimit(1).truncationMode(.middle).frame(maxWidth: .infinity, alignment: .leading)
                if one.wasSent == false { Text("Kept by the site").foregroundStyle(isOn ? Palette.onInk : Palette.mark).fixedSize() }
            }
            .font(.system(size: 13, weight: .medium))
            .padding(.horizontal, 18)
            .frame(height: 32)
            .foregroundStyle(isOn ? Palette.onInk : Palette.ink)
            .background(isOn ? Palette.ink : .clear, in: .capsule)
            .contentShape(.capsule)
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(isOn ? .isSelected : [])
    }

    private func panel(_ one: Echo) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(one.place).font(.wide(16, .heavy)).lineLimit(2)
            Text(one.note + (one.wasSent == false ? " " + Trace.keptNote : "")).font(.system(size: 13, weight: .semibold)).fixedSize(horizontal: false, vertical: true)
            Text(one.address).font(.system(size: 12, weight: .semibold)).foregroundStyle(.white.opacity(0.65)).lineLimit(2).truncationMode(.middle).textSelection(.enabled)
            CodeText(one.snippet, color: Palette.onPanel)
            HStack(spacing: 6) {
                if case .answer(let id) = one.origin {
                    KeepMenu(hunt: hunt, id: id)
                    Button("See the request") { withAnimation(.liquid) { hunt.openProof(id) } }.buttonStyle(Pill(tone: .ghost))
                } else {
                    KeepMenu(hunt: hunt, id: one.id) { hunt.keep(Evidence(id: one.id, date: one.date, title: "\(one.place) in \(one.host)", host: one.host, text: one.text, pocket: Pocket.browser.rawValue)) }
                }
                Button("Copy") { PocketView.copy(one.text) }.buttonStyle(Pill(tone: .ghost))
            }
        }
        .foregroundStyle(.white)
        .padding(20)
        .background(Palette.panel, in: .rect(cornerRadius: 30, style: .continuous))
    }
}

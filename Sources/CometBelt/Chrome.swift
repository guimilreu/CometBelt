import AppKit
import Observation

/// The browsers this app opens, one for each account, and everything that waits for a decision.
@Observable final class Chrome {
    /// A script of a tool of this app, that runs in every page in scope and tells what it sees.
    struct Probe {
        /// It can call `send(value)` with anything that fits in JSON. The page may lie, so what arrives is only shown, never trusted.
        let source: String
        let receive: (JSON, BrowserTab?, BrowserWindow) -> Void

        fileprivate init(_ source: String, _ receive: @escaping (JSON, BrowserTab?, BrowserWindow) -> Void) { (self.source, self.receive) = (source, receive) }
        func wrapped(_ key: String) -> String {
            let name = JSON.text(Chrome.binding(key)).written
            return "const raw = globalThis[\(name)], pack = JSON.stringify; if (!raw) return; delete globalThis[\(name)]; const send = (value) => { try { raw(pack(value)); } catch {} };\n\(source)"
        }
    }
    struct Held: Identifiable {
        let id = UUID(), account: Account, original: Parcel
        /// The status is only used by an answer.
        var draft: Draft, status: String
        var isAnswer: Bool { original.status != nil }
        var hasText: Bool { original.text != nil }
        fileprivate let answer: CheckedContinuation<Parcel?, Never>

        fileprivate var parcel: Parcel {
            var parcel = original
            (parcel.method, parcel.address, parcel.headers) = (draft.method, isAnswer ? original.address : draft.address, Header.parse(draft.headers))
            if hasText, draft.body != original.text { parcel.body = Data(draft.body.utf8) }
            if isAnswer { parcel.status = Int(status).flatMap { (100...599).contains($0) ? $0 : nil } ?? original.status }
            return parcel
        }
    }

    private(set) var windows: [BrowserWindow] = []
    private(set) var held: [Held] = []
    /// The window that tools act on.
    var chosen: UUID?
    var window: BrowserWindow? { windows.first { $0.id == chosen } ?? windows.last }
    var holdsRequests = false { didSet { if !holdsRequests { letGo { !$0.isAnswer } } } }
    var holdsAnswers = false { didSet { if !holdsAnswers { letGo(\.isAnswer) } } }
    /// Opens the pages without their Content-Security-Policy.
    var ignoresPolicy = false { didSet { windows.forEach { $0.refresh() } } }

    @ObservationIgnored private(set) var probes: [String: Probe] = [:]
    @ObservationIgnored private var listeners: [String: (CDP.Event, BrowserWindow) -> Void] = [:]
    @ObservationIgnored private var fresh: [UUID: [Exchange]] = [:]
    @ObservationIgnored private var isWaiting = false
    @ObservationIgnored private weak var hunt: Hunt?
    @ObservationIgnored var engine = Engine.installed
    @ObservationIgnored var isHeadless = false

    static func binding(_ key: String) -> String { "__cometbelt_" + key }

    func belong(to hunt: Hunt) { self.hunt = hunt }

    // MARK: Windows

    @discardableResult func open(_ account: Account, at address: String? = nil) async throws -> BrowserWindow {
        guard let hunt, let project = hunt.project else { throw CDP.Failure.closed }
        let window: BrowserWindow
        if let old = windows.first(where: { $0.id == account.id }) { window = old } else {
            guard let engine else { throw CDP.Failure.refused("no browser of the Chromium family was found on this Mac") }
            window = try BrowserWindow(account, project: project.id, engine: engine, profile: hunt.profile(of: account), isHeadless: isHeadless, chrome: self)
            windows.append(window)
        }
        chosen = window.id
        if let address { try await window.go(to: address) }
        return window
    }
    func quit() { windows.forEach { $0.quit() } }
    func closed(_ window: BrowserWindow) {
        flush()
        windows.removeAll { $0 === window }
        let gone = held.filter { $0.account.id == window.id }
        held.removeAll { $0.account.id == window.id }
        gone.forEach { $0.answer.resume(returning: nil) }
    }
    func refresh() { windows.forEach { $0.refresh() } }

    // MARK: Tools

    /// Pages that are already open need a reload.
    func setProbe(_ key: String, _ source: String?, receive: @escaping (JSON, BrowserTab?, BrowserWindow) -> Void = { _, _, _ in }) {
        probes[key] = source.map { Probe($0, receive) }
        refresh()
    }
    /// Everything the browser tells, also about pages out of scope: whoever listens has to look at the scope before keeping anything.
    func listen(_ key: String, _ action: ((CDP.Event, BrowserWindow) -> Void)?) { listeners[key] = action }
    func tell(_ event: CDP.Event, _ window: BrowserWindow) { listeners.values.forEach { $0(event, window) } }

    // MARK: What windows ask

    private func project(_ id: UUID) -> Project? { hunt?.projects.first { $0.id == id } }
    func scope(of id: UUID) -> Scope { project(id)?.scope ?? Scope(allowed: []) }
    func rules(of id: UUID) -> [Rule] { project(id)?.rules ?? [] }
    func snippets(of id: UUID) -> [Snippet] { project(id)?.snippets ?? [] }
    func report(_ problem: String) { hunt?.problem = problem }

    /// A page makes many requests at once, so they are saved together.
    func keep(_ exchanges: [Exchange], in project: UUID) {
        guard !exchanges.isEmpty else { return }
        fresh[project, default: []] += exchanges
        guard !isWaiting else { return }
        isWaiting = true
        Task {
            try? await Task.sleep(for: .milliseconds(250))
            isWaiting = false
            flush()
        }
    }
    func flush() {
        let ready = fresh
        fresh = [:]
        for (project, exchanges) in ready { hunt?.keep(exchanges, in: project) }
    }

    // MARK: Decisions

    func hold(_ parcel: Parcel, _ account: Account) async -> Parcel? {
        await withCheckedContinuation { answer in
            held.append(Held(
                account: account, original: parcel, draft: Draft(method: parcel.method, address: parcel.address, headers: parcel.headers.text, body: parcel.text ?? ""),
                status: parcel.status.map(String.init) ?? "", answer: answer
            ))
        }
    }
    func edit(_ id: UUID, _ change: (inout Held) -> Void) { if let index = held.firstIndex(where: { $0.id == id }) { change(&held[index]) } }
    func decide(_ id: UUID, sends: Bool) {
        guard let index = held.firstIndex(where: { $0.id == id }) else { return }
        let one = held.remove(at: index)
        one.answer.resume(returning: sends ? one.parcel : nil)
    }
    private func letGo(_ fits: (Held) -> Bool) {
        let free = held.filter(fits)
        held.removeAll(where: fits)
        free.forEach { $0.answer.resume(returning: $0.parcel) }
    }
}

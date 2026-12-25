import Foundation
import Observation

enum Pocket: String, CaseIterable, Identifiable {
    case map, web, decode, binaries, network, passwords, training, report

    var id: Self { self }
    var name: String { rawValue.capitalized }
    var symbol: String {
        switch self {
        case .map: "point.3.connected.trianglepath.dotted"
        case .web: "globe"
        case .decode: "wand.and.stars"
        case .binaries: "cpu.fill"
        case .network: "wave.3.right"
        case .passwords: "key.fill"
        case .training: "graduationcap.fill"
        case .report: "doc.text.fill"
        }
    }
}

struct Site: Identifiable {
    let host: String, first: Date?
    let requests: Int, findings: Int, waiting: Int
    var id: String { host }
}

/// A request being written.
struct Draft: Equatable {
    var method = "GET", address = "", headers = "User-Agent: CometBelt", body = ""
}

/// What is on the screen: a project, a pocket of the belt and a moment in time.
@Observable final class Hunt {
    private(set) var projects: [Project] = []
    private(set) var project: Project?
    private(set) var timeline = Timeline([])
    /// Nothing while the screen shows now.
    private(set) var past: Date?
    var pocket = Pocket.map
    private(set) var belt: [Pocket]
    var host: String?
    var exchange: UUID?
    var finding: UUID?
    var draft = Draft()
    var decoding = ""
    var problem: String?
    private(set) var isSending = false

    let training: Training
    private let store: Store, settings: UserDefaults
    private var saving: Task<Void, Never>?

    init(store: Store = Store(), settings: UserDefaults = .standard) {
        (self.store, self.settings) = (store, settings)
        training = Training(store: store)
        let kept = (settings.stringArray(forKey: "belt") ?? []).compactMap(Pocket.init)
        belt = kept + Pocket.allCases.filter { !kept.contains($0) }
        projects = store.load()
        if let first = projects.last { select(first.id) }
    }

    // MARK: Projects

    func select(_ id: UUID) {
        guard id != project?.id, let new = projects.first(where: { $0.id == id }) else { return }
        flush()
        project = new
        (past, host, exchange, finding, problem) = (nil, nil, nil, nil, nil)
        draft = Draft(address: new.scope.allowed.first.map { "https://" + ($0.hasPrefix("*.") ? String($0.dropFirst(2)) : $0) + "/" } ?? "")
        refresh()
    }
    func create(name: String, allowed: String, denied: String) {
        let project = Project(name: name.trimmingCharacters(in: .whitespaces), scope: Scope(allowed: Scope.parse(allowed), denied: Scope.parse(denied)))
        projects.append(project)
        select(project.id)
        change { _ in }
        pocket = .web
    }
    func edit(name: String, allowed: String, denied: String) {
        change { ($0.name, $0.scope) = (name.trimmingCharacters(in: .whitespaces), Scope(allowed: Scope.parse(allowed), denied: Scope.parse(denied))) }
    }
    func openExample() {
        if !projects.contains(where: \.isExample) { projects.append(.example()) }
        if let id = projects.first(where: \.isExample)?.id { select(id) }
        pocket = .map
    }
    func delete() {
        guard let project else { return }
        saving?.cancel()
        saving = nil
        do { if !project.isExample { try store.delete(project.id) } } catch { return problem = "The project could not be moved to the Trash: \(error.localizedDescription)" }
        projects.removeAll { $0.id == project.id }
        self.project = nil
        past = nil
        if let next = projects.last { select(next.id) }
    }

    private func change(_ edit: (inout Project) -> Void) {
        guard var project else { return }
        edit(&project)
        self.project = project
        if let index = projects.firstIndex(where: { $0.id == project.id }) { projects[index] = project }
        refresh()
        guard !project.isExample else { return }
        saving?.cancel()
        saving = Task { [store] in
            try? await Task.sleep(for: .milliseconds(400))
            guard !Task.isCancelled else { return }
            do { try await store.saveAside(project) } catch { problem = "The project could not be saved: \(error.localizedDescription)" }
        }
    }
    /// Writes at once what is waiting to be saved.
    func flush() {
        guard let saving, let project, !project.isExample else { return }
        saving.cancel()
        self.saving = nil
        do { try store.save(project) } catch { problem = "The project could not be saved: \(error.localizedDescription)" }
    }

    // MARK: Time

    var isNow: Bool { past == nil }
    var moment: Int { past.map { timeline.index(of: $0.addingTimeInterval(-1)) } ?? timeline.last }

    func go(to index: Int) {
        past = index >= timeline.last ? nil : timeline.ends[max(0, index)]
        if let exchange, !exchanges.contains(where: { $0.id == exchange }) { self.exchange = nil }
        if let finding, !findings.contains(where: { $0.id == finding }) { self.finding = nil }
    }
    private func has(_ date: Date) -> Bool { past.map { date < $0 } ?? true }

    // MARK: What was known at the moment

    var exchanges: [Exchange] { project?.exchanges.filter { has($0.date) } ?? [] }
    var shown: [Exchange] { exchanges.filter { host == nil || $0.host == host }.sorted { $0.date > $1.date } }
    var findings: [Finding] { project?.findings.filter { has($0.date) } ?? [] }
    func isReady(_ finding: Finding) -> Bool { finding.readyAt.map(has) ?? false }

    /// Addresses that a page points to and nobody opened.
    var waiting: [String] {
        let opened = Set(exchanges.map { Links.clean($0.url) })
        return Set(exchanges.flatMap(\.links)).subtracting(opened).sorted()
    }
    var explored: Double {
        let opened = Set(exchanges.map { Links.clean($0.url) }).count, waiting = waiting.count
        return opened == 0 ? 0 : Double(opened) / Double(opened + waiting)
    }
    var sites: [Site] {
        let requests = Dictionary(grouping: exchanges, by: \.host), waiting = Dictionary(grouping: waiting) { URL(string: $0)?.host()?.lowercased() ?? "" }
        let untouched = (project?.scope.allowed ?? []).filter { !$0.hasPrefix("*.") }
        return Set(requests.keys).union(waiting.keys).union(untouched).map { host in
            let own = Set(requests[host, default: []].map(\.id))
            return Site(host: host, first: requests[host]?.map(\.date).min(), requests: own.count, findings: findings.count { !own.isDisjoint(with: $0.proofs) }, waiting: waiting[host]?.count ?? 0)
        }.sorted { ($0.first ?? .distantFuture, $0.host) < ($1.first ?? .distantFuture, $1.host) }
    }

    var title: String {
        let ready = findings.count(where: isReady)
        if ready > 0 { return ready == 1 ? "1 finding ready" : "\(ready) findings ready" }
        return findings.isEmpty ? exchanges.isEmpty ? "Ready to explore" : "Looking around" : "On to something"
    }
    var detail: String {
        let open = findings.count { !isReady($0) }, sites = sites.count { $0.requests > 0 }
        if exchanges.isEmpty { return "Send your first request, or bring in what your browser recorded" }
        return "\(sites) \(sites == 1 ? "site" : "sites"), \(Int((explored * 100).rounded()))% of the known pages opened" + (open > 0 ? ", \(open) \(open == 1 ? "finding" : "findings") to finish" : "")
    }

    private func refresh() {
        guard let project else { return }
        timeline = Timeline([project.created] + project.exchanges.map(\.date) + project.findings.map(\.date))
    }

    // MARK: Work

    func openWeb(_ site: Site) {
        (host, exchange, pocket) = (site.host, nil, .web)
        if site.requests == 0 { write("https://\(site.host)/") }
    }
    func write(_ address: String) { draft = Draft(address: address, headers: draft.headers) }
    func write(_ old: Exchange) { draft = Draft(method: old.method, address: old.url, headers: old.requestHeaders.text, body: old.requestBody) }

    func send() async {
        guard let project, !isSending else { return }
        (isSending, problem) = (true, nil)
        defer { isSending = false }
        do {
            let new = try await Client.send(method: draft.method, address: draft.address, headers: Header.parse(draft.headers), body: draft.body, scope: project.scope)
            // Another project may be open by the time the answer comes.
            guard self.project?.id == project.id else { return }
            past = nil
            change { $0.exchanges.append(new) }
            if let host, host != new.host { self.host = nil }
            exchange = new.id
        } catch { problem = error.localizedDescription }
    }

    func bringIn(_ data: Data) {
        guard let project else { return }
        do {
            let new = try Archive.read(data, scope: project.scope)
            guard !new.isEmpty else { return problem = "Nothing in that file is in scope" }
            past = nil
            change { $0.exchanges += new }
        } catch { problem = "That is not a HAR file" }
    }

    func addFinding(proof: UUID? = nil) {
        let new = Finding(proofs: proof.map { [$0] } ?? [])
        past = nil
        change { $0.findings.append(new) }
        (finding, pocket) = (new.id, .report)
    }
    func update(_ id: UUID, _ edit: (inout Finding) -> Void) {
        change { project in if let index = project.findings.firstIndex(where: { $0.id == id }) { edit(&project.findings[index]) } }
    }
    func toggle(_ proof: UUID, in finding: UUID) {
        update(finding) { if let index = $0.proofs.firstIndex(of: proof) { $0.proofs.remove(at: index) } else { $0.proofs.append(proof) } }
    }
    func deleteFinding(_ id: UUID) {
        change { $0.findings.removeAll { $0.id == id } }
        if finding == id { finding = nil }
    }

    func move(_ pocket: Pocket, to index: Int) {
        guard let now = belt.firstIndex(of: pocket), now != index, belt.indices.contains(index) else { return }
        belt.remove(at: now)
        belt.insert(pocket, at: index)
        settings.set(belt.map(\.rawValue), forKey: "belt")
    }
}

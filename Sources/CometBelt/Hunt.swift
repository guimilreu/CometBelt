import Foundation
import Observation

enum Pocket: String, CaseIterable, Identifiable {
    case map, web, browser, decode, binaries, network, passwords, training, report

    var id: Self { self }
    var name: String { rawValue.capitalized }
    var symbol: String {
        switch self {
        case .map: "point.3.connected.trianglepath.dotted"
        case .web: "globe"
        case .browser: "macwindow.on.rectangle"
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

struct NetDraft: Equatable {
    var kind = NetKind.tls
    var target = ""
    var extraPorts = ""
    var payload = ""
}

struct ProofItem: Identifiable, Equatable {
    let id: UUID
    let symbol: String
    let title: String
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
    var netRecord: UUID?
    var binary: UUID?
    var passwordRecord: UUID?
    var finding: UUID?
    /// The recording that was asked for from another pocket, until it shows.
    var recording: UUID?
    /// The access check asked for from another pocket, until it shows.
    var accessCheck: UUID?
    var draft = Draft()
    var netDraft = NetDraft()
    var decoding = ""
    var passwordInput = ""
    var passwordSalt = ""
    var passwordCandidates = ""
    var problem: String?
    private(set) var isSending = false
    private(set) var isFinding = false
    private(set) var isCheckingNet = false
    private(set) var isInspectingBinary = false

    let training: Training
    let proxy = ProxyDesk()
    let chrome = Chrome()
    private let store: Store, settings: UserDefaults
    private var saving: Task<Void, Never>?

    init(store: Store = Store(), settings: UserDefaults = .standard) {
        (self.store, self.settings) = (store, settings)
        training = Training(store: store)
        let kept = (settings.stringArray(forKey: "belt") ?? []).compactMap(Pocket.init)
        belt = kept + Pocket.allCases.filter { !kept.contains($0) }
        projects = store.load()
        chrome.belong(to: self)
        if let first = projects.last { select(first.id) }
    }

    // MARK: Projects

    func select(_ id: UUID) {
        guard id != project?.id, let new = projects.first(where: { $0.id == id }) else { return }
        if let old = project { AccessRunner.stop(old.id) }
        flush()
        chrome.quit()
        project = new
        (past, host, exchange, netRecord, binary, passwordRecord, finding, recording, accessCheck, problem) = (nil, nil, nil, nil, nil, nil, nil, nil, nil, nil)
        let firstHost = new.scope.allowed.first.map { $0.hasPrefix("*.") ? String($0.dropFirst(2)) : $0 }
        draft = Draft(address: firstHost.map { "https://\($0)/" } ?? "")
        netDraft = NetDraft(target: firstHost ?? "")
        binary = new.binaries.last?.id
        passwordRecord = new.passwordRecords.last?.id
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
        chrome.refresh()
    }
    func openExample() {
        if !projects.contains(where: \.isExample) { projects.append(.example()) }
        if let id = projects.first(where: \.isExample)?.id { select(id) }
        pocket = .map
    }
    func delete() {
        guard let project else { return }
        AccessRunner.stop(project.id)
        saving?.cancel()
        saving = nil
        chrome.quit()
        do { if !project.isExample { try store.delete(project.id) } } catch { return problem = "The project could not be moved to the Trash: \(error.localizedDescription)" }
        projects.removeAll { $0.id == project.id }
        self.project = nil
        past = nil
        if let next = projects.last { select(next.id) }
    }

    /// Every change to the open project goes through here, so it is also saved.
    func change(_ edit: (inout Project) -> Void) {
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
    /// A change that adds something new, which only shows in the present.
    func add(_ edit: (inout Project) -> Void) { past = nil; change(edit) }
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
        if let netRecord, !netRecords.contains(where: { $0.id == netRecord }) { self.netRecord = nil }
        if let binary, !binaries.contains(where: { $0.id == binary }) { self.binary = nil }
        if let passwordRecord, !passwordRecords.contains(where: { $0.id == passwordRecord }) { self.passwordRecord = nil }
        if let finding, !findings.contains(where: { $0.id == finding }) { self.finding = nil }
        if let accessCheck, !accessChecks.contains(where: { $0.id == accessCheck }) { self.accessCheck = nil }
    }
    private func has(_ date: Date) -> Bool { past.map { date < $0 } ?? true }

    // MARK: What was known at the moment

    var exchanges: [Exchange] { project?.exchanges.filter { has($0.date) } ?? [] }
    var shown: [Exchange] { exchanges.filter { host == nil || $0.host == host }.sorted { $0.date > $1.date } }
    var netRecords: [NetRecord] { project?.netRecords.filter { has($0.date) } ?? [] }
    var shownNetRecords: [NetRecord] { netRecords.filter { host == nil || $0.host == host }.sorted { $0.date > $1.date } }
    var binaries: [BinaryRecord] { (project?.binaries.filter { has($0.date) } ?? []).sorted { $0.date > $1.date } }
    var passwordRecords: [PasswordRecord] { (project?.passwordRecords.filter { has($0.date) } ?? []).sorted { $0.date > $1.date } }
    var findings: [Finding] { project?.findings.filter { has($0.date) } ?? [] }
    var accessChecks: [AccessCheck] { (project?.accessChecks.filter { has($0.date) } ?? []).sorted { $0.date > $1.date } }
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
        let requests = Dictionary(grouping: exchanges, by: \.host)
        let checks = Dictionary(grouping: netRecords.filter { !$0.host.isEmpty }, by: \.host)
        let waiting = Dictionary(grouping: waiting) { URL(string: $0)?.host()?.lowercased() ?? "" }
        let untouched = (project?.scope.allowed ?? []).filter { !$0.hasPrefix("*.") }
        let places = findings.compactMap { project?.hosts(of: $0) }
        return Set(requests.keys).union(checks.keys).union(waiting.keys).union(untouched).map { host in
            let reqIDs = Set(requests[host, default: []].map(\.id))
            let earliest = ((requests[host]?.map(\.date) ?? []) + (checks[host]?.map(\.date) ?? [])).min()
            return Site(host: host, first: earliest, requests: reqIDs.count, findings: places.count { $0.contains(host) }, waiting: waiting[host]?.count ?? 0)
        }.sorted { ($0.first ?? .distantFuture, $0.host) < ($1.first ?? .distantFuture, $1.host) }
    }

    var title: String {
        let ready = findings.count(where: isReady)
        if ready > 0 { return ready == 1 ? "1 finding ready" : "\(ready) findings ready" }
        let hasWork = !exchanges.isEmpty || !netRecords.isEmpty || !binaries.isEmpty || !passwordRecords.isEmpty
        return findings.isEmpty ? (!hasWork ? "Ready to explore" : "Looking around") : "On to something"
    }
    var detail: String {
        let open = findings.count { !isReady($0) }, sites = sites.count { $0.requests > 0 }
        if exchanges.isEmpty {
            let parts = [
                netRecords.isEmpty ? nil : "\(netRecords.count) \(netRecords.count == 1 ? "network check" : "network checks")",
                binaries.isEmpty ? nil : "\(binaries.count) \(binaries.count == 1 ? "binary" : "binaries")",
                passwordRecords.isEmpty ? nil : "\(passwordRecords.count) \(passwordRecords.count == 1 ? "auth audit" : "auth audits")"
            ].compactMap { $0 }
            if !parts.isEmpty {
                return parts.joined(separator: ", ") + (open > 0 ? ", \(open) \(open == 1 ? "finding" : "findings") to finish" : "")
            }
            return "Send your first request, or bring in what your browser recorded"
        }
        return "\(sites) \(sites == 1 ? "site" : "sites"), \(Int((explored * 100).rounded()))% of the known pages opened" + (open > 0 ? ", \(open) \(open == 1 ? "finding" : "findings") to finish" : "")
    }

    private func refresh() {
        guard let project else { return }
        timeline = Timeline(
            [project.created]
                + project.exchanges.map(\.date)
                + project.netRecords.map(\.date)
                + project.binaries.map(\.date)
                + project.passwordRecords.map(\.date)
                + project.findings.map(\.date)
                + project.evidence.map(\.date) + project.accessChecks.map(\.date) + project.scripts.map(\.date) + project.recordings.map(\.date) + project.runs.map(\.date)
        )
    }

    // MARK: Work

    func openWeb(_ site: Site) {
        (host, exchange, pocket) = (site.host, nil, .web)
        if site.requests == 0 { write("https://\(site.host)/") }
    }
    func openInWeb(_ address: String) {
        (host, exchange, pocket) = (nil, nil, .web)
        write(address)
    }
    func write(_ address: String) { draft = Draft(address: address, headers: draft.headers) }
    func write(_ old: Exchange) { draft = Draft(method: old.method, address: old.url, headers: old.requestHeaders.text, body: old.requestBody) }
    func writeNet(_ old: NetRecord) {
        netDraft = NetDraft(kind: old.kind == .capture ? .tcp : old.kind, target: old.title, extraPorts: "", payload: "")
    }

    func send() async {
        guard let project, !isSending else { return }
        (isSending, problem) = (true, nil)
        defer { isSending = false }
        do {
            let ready = try draft.filled(with: project.variables)
            let new = try await Client.send(method: ready.method, address: ready.address, headers: Header.parse(ready.headers), body: ready.body, scope: project.scope)
            // Another project may be open by the time the answer comes.
            guard self.project?.id == project.id else { return }
            past = nil
            change { $0.exchanges.append(new) }
            if let host, host != new.host { self.host = nil }
            exchange = new.id
        } catch { problem = error.localizedDescription }
    }

    /// What the browser did, unless another project was opened in the meantime.
    func keep(_ exchange: Exchange, in id: UUID) {
        guard project?.id == id else { return }
        change { $0.exchanges.append(exchange) }
    }
    /// A WebSocket comes again each time it has new messages.
    func keep(_ new: [Exchange], in id: UUID) {
        guard project?.id == id else { return }
        change { project in
            for one in new {
                if one.frames != nil, let index = project.exchanges.lastIndex(where: { $0.id == one.id }) { project.exchanges[index] = one } else { project.exchanges.append(one) }
            }
        }
    }
    /// Where the browser of an account keeps its cookies.
    func profile(of account: Account) -> URL { store.folder(of: project?.id ?? UUID(), isPassing: project?.isExample ?? true).appending(path: "Browsers/\(account.id.uuidString)") }
    /// Files too big for the project itself, such as pictures.
    var files: URL? { project.map { store.folder(of: $0.id, isPassing: $0.isExample).appending(path: "Files") } }

    /// Asks each known site for the addresses it publishes.
    func findPages() async {
        guard let project, !isFinding else { return }
        (isFinding, problem) = (true, nil)
        defer { isFinding = false }
        let before = Set(waiting), new = project.isExample ? [] : await Published.read(project)
        guard self.project?.id == project.id else { return }
        if !new.isEmpty { past = nil; change { $0.exchanges += new } }
        if Set(waiting).subtracting(before).isEmpty { problem = project.isExample ? "The example has no real sites to ask" : "The sites in scope don't publish any new address" }
    }
    func setTemplate(_ text: String) { change { $0.template = text.trimmingCharacters(in: .whitespacesAndNewlines) } }

    func bringIn(_ data: Data) {
        guard let project else { return }
        if let collection = Postman.read(data) ?? Schema.read(data, base: apiAddress) {
            return change {
                $0.saved += collection.saved
                if let new = collection.environment { $0.environments.append(new); $0.environment = new.id }
            }
        }
        do {
            let new = try Archive.read(data, scope: project.scope)
            guard !new.isEmpty else { return problem = "Nothing in that file is in scope" }
            past = nil
            change { $0.exchanges += new }
        } catch { problem = "That is not a HAR file, a collection or environment of Postman, or an OpenAPI or GraphQL schema in JSON" }
    }
    /// Where an API is likely to be, for a schema that doesn't say it. A GraphQL one never does.
    private var apiAddress: String {
        let known = exchanges.last { $0.path.lowercased().contains("graphql") }?.url
        if let known, let parts = URLComponents(string: known), let host = parts.host { return "\(parts.scheme ?? "https")://\(host)\(parts.port.map { ":\($0)" } ?? "")\(parts.path)" }
        return (firstAddress ?? "https://example.com/") + "graphql"
    }

    func saveDraft(name: String, folder: String) {
        change { $0.saved.append(Saved(folder: folder.trimmingCharacters(in: .whitespaces), name: name.trimmingCharacters(in: .whitespaces), draft: draft)) }
    }
    func deleteSaved(_ id: UUID) { change { $0.saved.removeAll { $0.id == id } } }
    func use(_ environment: UUID?) { change { $0.environment = environment } }
    func setEnvironments(_ new: [Environment]) {
        change { project in
            project.environments = new
            if !new.contains(where: { $0.id == project.environment }) { project.environment = new.first?.id }
        }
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
    /// Puts what a tool saw in the project, so it can be proof.
    func keep(_ evidence: Evidence) {
        if project?.evidence.contains(where: { $0.id == evidence.id }) == false { add { $0.evidence.append(evidence) } }
    }
    func deleteFinding(_ id: UUID) {
        change { $0.findings.removeAll { $0.id == id } }
        if finding == id { finding = nil }
    }
    func update(accessCheck id: UUID, _ edit: (inout AccessCheck) -> Void) {
        change { project in if let index = project.accessChecks.firstIndex(where: { $0.id == id }) { edit(&project.accessChecks[index]) } }
    }
    /// The requests it sent stay in the project.
    func deleteAccessCheck(_ id: UUID) {
        change { $0.accessChecks.removeAll { $0.id == id } }
        if accessCheck == id { accessCheck = nil }
    }

    // MARK: Network, Binaries and Passwords

    func checkNetwork() async {
        guard let project, !isCheckingNet else { return }
        (isCheckingNet, problem) = (true, nil)
        defer { isCheckingNet = false }
        do {
            let target = try Environment.fill(netDraft.target, with: project.variables)
            let extra = try Environment.fill(netDraft.extraPorts, with: project.variables)
            let payload = try Environment.fill(netDraft.payload, with: project.variables)
            let created: [NetRecord] = switch netDraft.kind {
            case .tls: [try await NetScanner.auditTLSVersions(host: target, scope: project.scope)]
            case .tcp: try await Net.probeTCP(host: target, extraPorts: extra, send: payload, scope: project.scope)
            case .dns, .capture: [try await DNSWire.queryAll(host: target, scope: project.scope)]
            }
            guard self.project?.id == project.id, let last = created.last else { return }
            past = nil
            change { $0.netRecords += created }
            if let host, host != last.host { self.host = nil }
            netRecord = last.id
        } catch { problem = error.localizedDescription }
    }

    func scanPorts(ports: [Int]) async {
        guard let project, !isCheckingNet else { return }
        (isCheckingNet, problem) = (true, nil)
        defer { isCheckingNet = false }
        do {
            let target = try Environment.fill(netDraft.target, with: project.variables)
            let open = try await NetScanner.scanPorts(host: target, ports: ports, scope: project.scope)
            guard self.project?.id == project.id else { return }
            if open.isEmpty {
                problem = "No open ports responded in that profile on \(target)"
                return
            }
            past = nil
            change { $0.netRecords += open }
            netRecord = open.first?.id
        } catch { problem = error.localizedDescription }
    }

    func saveNetRecord(_ record: NetRecord) {
        guard project != nil else { return }
        past = nil
        change { $0.netRecords.append(record) }
        netRecord = record.id
        problem = nil
    }

    func useBearerToken(_ token: String) {
        var lines = Header.parse(draft.headers).filter { $0.name.caseInsensitiveCompare("Authorization") != .orderedSame }
        lines.append(Header(name: "Authorization", value: "Bearer \(token)"))
        draft.headers = lines.text
        pocket = .web
    }

    func bringInCapture(_ data: Data) {
        guard let project else { return }
        do {
            let imported = try Pcap.read(data, scope: project.scope)
            past = nil
            change { $0.netRecords += imported }
            netRecord = imported.last?.id
            problem = nil
        } catch { problem = error.localizedDescription }
    }

    func deleteNetRecord(_ id: UUID) {
        change { $0.netRecords.removeAll { $0.id == id } }
        if netRecord == id { netRecord = nil }
    }

    func inspectBinary(at url: URL) async {
        guard let project, !isInspectingBinary else { return }
        (isInspectingBinary, problem) = (true, nil)
        defer { isInspectingBinary = false }
        let isOpen = url.startAccessingSecurityScopedResource()
        defer { if isOpen { url.stopAccessingSecurityScopedResource() } }
        do {
            let record = try await BinaryAnalyzer.inspect(at: url, scope: project.scope)
            guard self.project?.id == project.id else { return }
            past = nil
            change { $0.binaries.append(record) }
            binary = record.id
        } catch { problem = error.localizedDescription }
    }

    func inspectBinary(name: String, data: Data) {
        guard let project else { return }
        do {
            let record = try BinaryAnalyzer.inspect(name: name, data: data, scope: project.scope)
            past = nil
            change { $0.binaries.append(record) }
            binary = record.id
            problem = nil
        } catch { problem = error.localizedDescription }
    }

    func deleteBinary(_ id: UUID) {
        change { $0.binaries.removeAll { $0.id == id } }
        if binary == id { binary = binaries.first?.id }
    }

    func savePasswordAudit(_ record: PasswordRecord) {
        past = nil
        change { $0.passwordRecords.append(record) }
        passwordRecord = record.id
        problem = nil
    }

    func scanWebAuth() {
        guard project != nil else { return }
        let scanned = Passwords.fromExchanges(exchanges)
        let existingTitles = Set(project?.passwordRecords.map(\.title) ?? [])
        let fresh = scanned.filter { !existingTitles.contains($0.title) }
        guard !fresh.isEmpty else {
            if scanned.isEmpty { problem = "No Set-Cookie or Authorization headers in the Web requests yet" }
            return
        }
        past = nil
        change { $0.passwordRecords += fresh }
        passwordRecord = fresh.last?.id
        problem = nil
    }

    func deletePasswordRecord(_ id: UUID) {
        change { $0.passwordRecords.removeAll { $0.id == id } }
        if passwordRecord == id { passwordRecord = passwordRecords.first?.id }
    }

    func proofItem(_ id: UUID) -> ProofItem? {
        guard let project else { return nil }
        if let ex = project.exchanges.first(where: { $0.id == id }) {
            return ProofItem(id: id, symbol: "bookmark.fill", title: "\(ex.method) \(ex.host)\(ex.path)")
        }
        if let net = project.netRecords.first(where: { $0.id == id }) {
            return ProofItem(id: id, symbol: Pocket.network.symbol, title: "\(net.kind.label) \(net.title)")
        }
        if let bin = project.binaries.first(where: { $0.id == id }) {
            return ProofItem(id: id, symbol: Pocket.binaries.symbol, title: "\(bin.name) (\(bin.format.rawValue))")
        }
        if let auth = project.passwordRecords.first(where: { $0.id == id }) {
            return ProofItem(id: id, symbol: Pocket.passwords.symbol, title: auth.title)
        }
        if let one = project.evidence.first(where: { $0.id == id }) { return ProofItem(id: id, symbol: "text.quote", title: one.title) }
        if let one = project.recordings.first(where: { $0.id == id }) { return ProofItem(id: id, symbol: "record.circle", title: one.title) }
        if let check = project.accessChecks.first(where: { $0.id == id }) { return ProofItem(id: id, symbol: "person.2.fill", title: "Access: \(check.method) \(check.host)\(check.path)") }
        return nil
    }

    func openProof(_ id: UUID) {
        guard let project else { return }
        if project.exchanges.contains(where: { $0.id == id }) {
            (host, exchange, pocket) = (nil, id, .web)
        } else if project.netRecords.contains(where: { $0.id == id }) {
            (host, netRecord, pocket) = (nil, id, .network)
        } else if project.binaries.contains(where: { $0.id == id }) {
            (binary, pocket) = (id, .binaries)
        } else if project.passwordRecords.contains(where: { $0.id == id }) {
            (passwordRecord, pocket) = (id, .passwords)
        } else if let one = project.evidence.first(where: { $0.id == id }) {
            pocket = one.pocket.flatMap(Pocket.init) ?? .browser
        } else if project.recordings.contains(where: { $0.id == id }) {
            (recording, pocket) = (id, .browser)
        } else if project.accessChecks.contains(where: { $0.id == id }) {
            (accessCheck, pocket) = (id, .web)
        }
    }

    func move(_ pocket: Pocket, to index: Int) {
        guard let now = belt.firstIndex(of: pocket), now != index, belt.indices.contains(index) else { return }
        belt.remove(at: now)
        belt.insert(pocket, at: index)
        settings.set(belt.map(\.rawValue), forKey: "belt")
    }
}

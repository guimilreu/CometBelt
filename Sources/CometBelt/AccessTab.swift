import Observation
import SwiftUI

/// Replays one request or an account's requests as other identities, one at a time, only in scope.
@Observable final class AccessRunner {
    enum Target: Equatable {
        case draft
        case exchange(UUID)
        case account(UUID)
    }

    private enum Identity {
        case signedOut
        case account(Account)
        case environment(Environment)
        case custom(name: String, headers: [Header])

        var accountID: UUID? {
            if case .account(let account) = self { account.id } else { nil }
        }
        var label: String {
            switch self {
            case .signedOut: "Signed out"
            case .account(let account): account.name
            case .environment(let environment): environment.name
            case .custom(let name, _): name
            }
        }
    }

    private final class Weak {
        weak var value: AccessRunner?
        init(_ value: AccessRunner) { self.value = value }
    }

    private static var all: [UUID: AccessRunner] = [:]
    private static var active: [UUID: [Weak]] = [:]

    static func of(_ project: UUID) -> AccessRunner {
        if let old = all[project] { return old }
        let new = AccessRunner()
        all[project] = new
        return new
    }

    /// Cancels any check running for a project (called when switching or deleting projects).
    static func stop(_ project: UUID) {
        let runners = active.removeValue(forKey: project) ?? []
        for entry in runners { entry.value?.stop() }
    }

    private func register(for project: UUID) {
        Self.active[project, default: []].removeAll { $0.value == nil || $0.value === self }
        Self.active[project, default: []].append(Weak(self))
    }

    private func unregister(for project: UUID) {
        Self.active[project]?.removeAll { $0.value == nil || $0.value === self }
        if Self.active[project]?.isEmpty == true { Self.active[project] = nil }
    }

    private var rate: Int { max(1, min(speed, Access.speeds.max() ?? 10)) }

    private static func safeError(_ error: any Error, in project: Project?) -> String {
        let secrets = project?.environments.flatMap(\.variables).filter(\.isSecret).map(\.value) ?? []
        return Secrets.hide(error.localizedDescription, values: secrets)
    }

    var target = Target.draft
    var includesSignedOut = true
    /// Accounts turned off by the user. New accounts start enabled.
    var excludedAccounts: Set<UUID> = []
    /// Non-active environments turned on when checking the composer draft.
    var selectedEnvironments: Set<UUID> = []
    var usesCustom = false
    var customName = "Custom"
    var customHeaders = ""
    /// Only used in batch mode for an account's captured requests.
    var includeMutations = false
    /// Requests in each second, at the most.
    var speed = 2
    /// The check expanded on screen.
    var chosen: UUID?
    private(set) var isRunning = false
    private(set) var done = 0
    private(set) var total = 0
    @ObservationIgnored private var task: Task<Void, Never>?

    func pick(_ exchange: Exchange) {
        target = .exchange(exchange.id)
    }

    func toggleAccount(_ id: UUID) {
        if excludedAccounts.contains(id) { excludedAccounts.remove(id) } else { excludedAccounts.insert(id) }
    }

    func toggleEnvironment(_ id: UUID) {
        if selectedEnvironments.contains(id) { selectedEnvironments.remove(id) } else { selectedEnvironments.insert(id) }
    }

    func isAccountSelected(_ id: UUID) -> Bool { !excludedAccounts.contains(id) }

    func canStart(in hunt: Hunt) -> Bool {
        guard !isRunning, let project = hunt.project, !project.isExample else { return false }
        let baselineAccount = baselineAccountID(in: project)
        let identities = buildIdentities(in: project, excluding: baselineAccount)
        guard !identities.isEmpty else { return false }
        switch target {
        case .draft:
            return !hunt.draft.address.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        case .exchange(let id):
            return project.exchanges.contains { $0.id == id }
        case .account(let id):
            return !Access.uniqueExchanges(in: project.exchanges, account: id, scope: project.scope, includeMutations: includeMutations).isEmpty
        }
    }

    func start(_ hunt: Hunt) {
        guard !isRunning, let project = hunt.project, !project.isExample else { return }
        hunt.problem = nil

        let baselineAccount = baselineAccountID(in: project)
        let identities = buildIdentities(in: project, excluding: baselineAccount)
        guard !identities.isEmpty else {
            hunt.problem = "Pick Signed out, another account, or paste custom headers to check with"
            return
        }

        let projectID = project.id
        switch target {
        case .draft:
            let rawDraft = hunt.draft
            let filled: Draft
            do {
                filled = try rawDraft.filled(with: project.variables)
            } catch {
                hunt.problem = Self.safeError(error, in: project)
                return
            }
            let activeEnvName = project.environments.first { $0.id == project.environment }?.name ?? ""
            (isRunning, done, total) = (true, 0, identities.count + 1)
            register(for: projectID)
            task = Task {
                defer {
                    unregister(for: projectID)
                    (isRunning, task) = (false, nil)
                }
                let clock = ContinuousClock(), baselineStart = clock.now
                let base: Exchange
                do {
                    guard !Task.isCancelled, let now = hunt.project, now.id == projectID else { return }
                    var sent = try await Client.send(
                        method: filled.method,
                        address: filled.address,
                        headers: Header.parse(filled.headers),
                        body: filled.body,
                        scope: now.scope
                    )
                    let fullBase = sent
                    sent.responseBody = String(sent.responseBody.prefix(Access.kept))
                    guard !Task.isCancelled, hunt.project?.id == projectID else { return }
                    hunt.keep(sent, in: projectID)
                    base = fullBase
                    done += 1
                    if sent.status == 429 || (sent.status == 503 && sent.responseHeaders.value("Retry-After") != nil) {
                        hunt.problem = "Stopped, because the site asked to slow down"
                        return
                    }
                } catch {
                    if !Task.isCancelled, let now = hunt.project, now.id == projectID {
                        hunt.problem = Self.safeError(error, in: now)
                    }
                    return
                }
                try? await clock.sleep(until: baselineStart + .seconds(1) / rate)
                guard !Task.isCancelled, hunt.project?.id == projectID else { return }
                await run(
                    baselines: [(exchange: base, who: activeEnvName, rawDraft: rawDraft)],
                    identities: identities,
                    projectID: projectID,
                    hunt: hunt
                )
            }

        case .exchange(let id):
            guard let base = project.exchanges.first(where: { $0.id == id }) else {
                hunt.problem = "That request is no longer in the project"
                return
            }
            let who = project.accounts.first { $0.id == base.account }?.name ?? ""
            (isRunning, done, total) = (true, 0, identities.count)
            register(for: projectID)
            task = Task {
                defer {
                    unregister(for: projectID)
                    (isRunning, task) = (false, nil)
                }
                await run(
                    baselines: [(exchange: base, who: who, rawDraft: nil)],
                    identities: identities,
                    projectID: projectID,
                    hunt: hunt
                )
            }

        case .account(let accountID):
            let bases = Access.uniqueExchanges(in: project.exchanges, account: accountID, scope: project.scope, includeMutations: includeMutations)
            guard !bases.isEmpty else {
                hunt.problem = "That account has no requests in scope to check yet"
                return
            }
            let who = project.accounts.first { $0.id == accountID }?.name ?? ""
            (isRunning, done, total) = (true, 0, bases.count * identities.count)
            register(for: projectID)
            task = Task {
                defer {
                    unregister(for: projectID)
                    (isRunning, task) = (false, nil)
                }
                await run(
                    baselines: bases.map { ($0, who, nil) },
                    identities: identities,
                    projectID: projectID,
                    hunt: hunt
                )
            }
        }
    }

    func stop() { task?.cancel() }

    private func baselineAccountID(in project: Project) -> UUID? {
        switch target {
        case .draft: nil
        case .exchange(let id): project.exchanges.first { $0.id == id }?.account
        case .account(let id): id
        }
    }

    private func buildIdentities(in project: Project, excluding owner: UUID?) -> [Identity] {
        var list: [Identity] = []
        if includesSignedOut { list.append(.signedOut) }
        for account in project.accounts where account.id != owner && isAccountSelected(account.id) {
            list.append(.account(account))
        }
        if target == .draft {
            for environment in project.environments where environment.id != project.environment && selectedEnvironments.contains(environment.id) {
                list.append(.environment(environment))
            }
        }
        if usesCustom {
            let parsed = Header.parse(customHeaders)
            if !parsed.isEmpty {
                let label = customName.trimmingCharacters(in: .whitespacesAndNewlines)
                list.append(.custom(name: label.isEmpty ? "Custom" : label, headers: parsed))
            }
        }
        return list
    }

    private func run(
        baselines: [(exchange: Exchange, who: String, rawDraft: Draft?)],
        identities: [Identity],
        projectID: UUID,
        hunt: Hunt
    ) async {
        let clock = ContinuousClock()
        var failures = 0

        for item in baselines {
            guard !Task.isCancelled, let now = hunt.project, now.id == projectID else { return }
            let base = item.exchange
            guard let url = URL(string: base.url), url.host() != nil else {
                hunt.problem = SendError.badAddress.localizedDescription
                return
            }
            guard now.scope.contains(url) else {
                hunt.problem = SendError.outOfScope(url.host() ?? base.host).localizedDescription
                return
            }
            let check = AccessCheck(
                method: base.method,
                url: base.url,
                original: base.id,
                originalWho: item.who,
                originalStatus: base.status,
                originalSize: base.responseBody.utf8.count
            )
            hunt.add { $0.accessChecks.append(check) }
            chosen = check.id

            for identity in identities {
                guard !Task.isCancelled, let current = hunt.project, current.id == projectID,
                      current.accessChecks.contains(where: { $0.id == check.id }) else { return }

                let start = clock.now
                let prepared: (method: String, address: String, headers: [Header], body: String, source: AccessCheck.Source, note: String?)?

                switch identity {
                case .signedOut:
                    prepared = (base.method, base.url, Access.stripAuth(base.requestHeaders), base.requestBody, .signedOut, nil)

                case .account(let account):
                    let liveCookies: String?
                    if let window = hunt.chrome.windows.first(where: { $0.id == account.id }) {
                        liveCookies = try? await window.cookies(for: base.url)
                    } else {
                        liveCookies = nil
                    }
                    guard !Task.isCancelled, let afterCookies = hunt.project, afterCookies.id == projectID,
                          afterCookies.accessChecks.contains(where: { $0.id == check.id }) else { return }
                    let (creds, source) = Access.credentials(for: account.id, url: base.url, liveCookies: liveCookies, in: afterCookies.exchanges)
                    if let source {
                        let note = source == .browser ? "Cookies from open browser" : "Sign-in headers from past requests"
                        prepared = (base.method, base.url, Access.swap(base.requestHeaders, with: creds), base.requestBody, source, note)
                    } else {
                        let missing = AccessCheck.Attempt(
                            who: account.name,
                            account: account.id,
                            source: .history,
                            verdict: .failed,
                            problem: "No sign-in found for \(base.host). Open \(account.name) and sign in first."
                        )
                        hunt.update(accessCheck: check.id) { $0.attempts.append(missing) }
                        done += 1
                        continue
                    }

                case .environment(let environment):
                    if let rawDraft = item.rawDraft {
                        do {
                            let filled = try rawDraft.filled(with: Access.mergedVariables(primary: environment.variables, fallback: current.variables))
                            prepared = (filled.method, filled.address, Header.parse(filled.headers), filled.body, .environment, nil)
                        } catch {
                            let missing = AccessCheck.Attempt(
                                who: environment.name,
                                source: .environment,
                                verdict: .failed,
                                problem: Self.safeError(error, in: current)
                            )
                            hunt.update(accessCheck: check.id) { $0.attempts.append(missing) }
                            done += 1
                            continue
                        }
                    } else {
                        prepared = nil
                    }

                case .custom(_, let headers):
                    prepared = (base.method, base.url, Access.swap(base.requestHeaders, with: headers), base.requestBody, .custom, nil)
                }

                guard let prepared else {
                    done += 1
                    continue
                }

                guard !Task.isCancelled, let fresh = hunt.project, fresh.id == projectID,
                      fresh.accessChecks.contains(where: { $0.id == check.id }) else { return }

                var shouldStop = false
                do {
                    var sent = try await Client.send(
                        method: prepared.method,
                        address: prepared.address,
                        headers: prepared.headers,
                        body: prepared.body,
                        scope: fresh.scope
                    )
                    let attempt = Access.evaluate(
                        original: base,
                        replay: sent,
                        who: identity.label,
                        account: identity.accountID,
                        source: prepared.source,
                        note: prepared.note
                    )
                    sent.responseBody = String(sent.responseBody.prefix(Access.kept))
                    guard !Task.isCancelled, hunt.project?.id == projectID else { return }
                    hunt.keep(sent, in: projectID)
                    hunt.update(accessCheck: check.id) { $0.attempts.append(attempt) }
                    failures = 0
                    if sent.status == 429 || (sent.status == 503 && sent.responseHeaders.value("Retry-After") != nil) {
                        hunt.problem = "Stopped, because the site asked to slow down"
                        shouldStop = true
                    }
                } catch let error as SendError {
                    if !Task.isCancelled, let now = hunt.project, now.id == projectID {
                        hunt.problem = Self.safeError(error, in: now)
                    }
                    return
                } catch {
                    guard let now = hunt.project, now.id == projectID else { return }
                    let message = Task.isCancelled ? "Stopped before the answer. The site may have got it" : Self.safeError(error, in: now)
                    let failed = AccessCheck.Attempt(
                        who: identity.label,
                        account: identity.accountID,
                        source: prepared.source,
                        verdict: .failed,
                        problem: message
                    )
                    hunt.update(accessCheck: check.id) { $0.attempts.append(failed) }
                    failures += 1
                    if Task.isCancelled {
                        shouldStop = true
                    } else if failures >= 3 {
                        hunt.problem = "Stopped, because the site stopped answering"
                        shouldStop = true
                    }
                }
                done += 1
                if shouldStop { return }
                try? await clock.sleep(until: start + .seconds(1) / rate)
            }
        }
    }
}

/// Replay a request as other accounts or signed out, and compare who is let in.
struct AccessList: View {
    let hunt: Hunt

    var body: some View {
        if let project = hunt.project, !project.isExample {
            AccessBoard(hunt: hunt, runner: .of(project.id)).id(project.id)
        } else {
            Empty(title: "Nothing to check here", text: "The sites of the example do not exist. Create a project to check access.")
        }
    }
}

private struct AccessBoard: View {
    let hunt: Hunt
    @Bindable var runner: AccessRunner
    @State private var onlySame = false
    @State private var comparing: Comparison?

    private struct Comparison: Identifiable {
        let id = UUID()
        let first: Exchange
        let second: Exchange
    }

    private var checks: [AccessCheck] {
        hunt.accessChecks.filter { hunt.host == nil || $0.host == hunt.host }
    }

    private var baselineAccount: UUID? {
        guard let project = hunt.project else { return nil }
        switch runner.target {
        case .draft: return nil
        case .exchange(let id): return project.exchanges.first { $0.id == id }?.account
        case .account(let id): return id
        }
    }

    var body: some View {
        let all = checks
        let sameCount = all.count(where: \.hasSame)
        let shown = all.filter { !onlySame || $0.hasSame }

        VStack(spacing: 8) {
            setup
            if !all.isEmpty {
                HStack(spacing: 8) {
                    Text("\(all.count) \(all.count == 1 ? "check" : "checks")")
                        .font(.system(size: 12, weight: .semibold))
                        .monospacedDigit()
                        .foregroundStyle(Palette.soft)
                        .padding(.leading, 8)
                    Spacer()
                    Button("Same answer (\(sameCount))") { withAnimation(.liquid) { onlySame.toggle() } }
                        .buttonStyle(Pill(tone: onlySame ? .dark : .mist))
                        .monospacedDigit()
                        .fixedSize()
                        .help("Show only checks where another sign-in got the same answer")
                        .accessibilityAddTraits(onlySame ? .isSelected : [])
                }
            }
            if shown.isEmpty {
                if all.isEmpty, runner.isRunning {
                    Empty(
                        title: "Checking…",
                        text: "Sending requests one at a time, only in scope."
                    )
                } else if all.isEmpty {
                    Empty(
                        title: "See who is let in",
                        text: "Check the request above, pick one from Requests, or replay an account's pages as Signed out, another account, or custom headers."
                    )
                } else {
                    Empty(
                        title: "Nobody else got the same answer",
                        text: "Every check was blocked or returned a different answer."
                    )
                }
            } else {
                ScrollView {
                    LazyVStack(spacing: 4) {
                        ForEach(shown) { check in
                            checkView(check)
                        }
                    }
                    .padding(.bottom, PocketView.beltSpace)
                }
            }
        }
        .onChange(of: hunt.accessCheck, initial: true) {
            if let id = hunt.accessCheck {
                runner.chosen = id
                hunt.accessCheck = nil
            }
        }
        .sheet(item: $comparing) { pair in
            CompareView(hunt: hunt, first: pair.first, second: pair.second)
        }
    }

    // MARK: Setup

    private var setup: some View {
        let project = hunt.project
        let accounts = project?.accounts ?? []
        let otherEnvironments = (project?.environments ?? []).filter { $0.id != project?.environment }
        let canStart = runner.canStart(in: hunt)

        return VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 6) {
                targetMenu(project)
                Spacer(minLength: 0)
                Menu("\(runner.speed) a second") {
                    ForEach(Access.speeds, id: \.self) { speed in
                        Button("\(speed) a second") { runner.speed = speed }
                    }
                }
                .menuStyle(.button)
                .buttonStyle(Pill(tone: .back))
                .fixedSize()
                .disabled(runner.isRunning)
                .help("The most that is sent in a second. The rules of the program may ask for less")
                .accessibilityLabel("Speed")
                if runner.isRunning {
                    Button { runner.stop() } label: { Label("Stop", systemImage: "stop.fill") }
                        .buttonStyle(Pill(tone: .dark))
                        .fixedSize()
                        .help("Nothing more is sent")
                } else {
                    Button { withAnimation(.liquid) { runner.start(hunt) } } label: { Label("Check", systemImage: "play.fill") }
                        .buttonStyle(Pill(tone: .hot))
                        .fixedSize()
                        .disabled(!canStart)
                        .opacity(canStart ? 1 : 0.45)
                        .help("Sends the same request as each chosen sign-in, only in scope")
                }
            }

            if case .account = runner.target {
                HStack(spacing: 8) {
                    Button(runner.includeMutations ? "All methods" : "Read-only") { runner.includeMutations.toggle() }
                        .buttonStyle(Pill(tone: runner.includeMutations ? .dark : .back))
                        .fixedSize()
                        .disabled(runner.isRunning)
                        .help(runner.includeMutations ? "Includes POST, PUT, PATCH and DELETE requests" : "Only checks GET, HEAD and OPTIONS requests")
                    if runner.isRunning {
                        Text("\(runner.done) of \(runner.total)")
                            .font(.system(size: 12, weight: .semibold))
                            .monospacedDigit()
                            .foregroundStyle(Palette.soft)
                    }
                    Spacer(minLength: 0)
                }
            } else if runner.isRunning {
                Text("Checking \(runner.done) of \(runner.total)…")
                    .font(.system(size: 12, weight: .semibold))
                    .monospacedDigit()
                    .foregroundStyle(Palette.soft)
            }

            HStack(spacing: 8) {
                Text("As")
                    .font(.wide(12, .bold))
                    .foregroundStyle(Palette.soft)
                ScrollView(.horizontal) {
                    HStack(spacing: 6) {
                        identityChip("Signed out", isOn: runner.includesSignedOut, isOpen: nil) {
                            runner.includesSignedOut.toggle()
                        }
                        .help("Strip cookies, Authorization and API key headers")

                        ForEach(accounts) { account in
                            let isOwner = account.id == baselineAccount
                            let isOpen = hunt.chrome.windows.contains { $0.id == account.id }
                            identityChip(account.name, isOn: !isOwner && runner.isAccountSelected(account.id), isOpen: isOpen) {
                                runner.toggleAccount(account.id)
                            }
                            .disabled(isOwner || runner.isRunning)
                            .opacity(isOwner ? 0.45 : 1)
                            .help(isOwner ? "This account made the original request" : isOpen ? "Uses cookies from its open browser and its latest headers for this site" : "Uses sign-in headers from its past requests on this site")
                        }

                        if runner.target == .draft {
                            ForEach(otherEnvironments) { env in
                                identityChip(env.name, isOn: runner.selectedEnvironments.contains(env.id), isOpen: nil) {
                                    runner.toggleEnvironment(env.id)
                                }
                                .disabled(runner.isRunning)
                                .help("Fill {{variables}} in the request above with this environment")
                            }
                        }

                        identityChip("Custom headers", isOn: runner.usesCustom, isOpen: nil) {
                            withAnimation(.liquid) { runner.usesCustom.toggle() }
                        }
                        .disabled(runner.isRunning)
                        .help("Paste a Cookie, Authorization or API key header to test with")
                    }
                }
                .scrollIndicators(.never)
            }

            if runner.usesCustom {
                HStack(alignment: .top, spacing: 8) {
                    TextField("Name", text: $runner.customName)
                        .textFieldStyle(.plain)
                        .font(.system(size: 13, weight: .semibold))
                        .padding(.horizontal, 14)
                        .frame(width: 120, height: 34)
                        .background(Palette.back, in: .capsule)
                        .disabled(runner.isRunning)
                    CodeText($runner.customHeaders)
                        .overlay(alignment: .topLeading) {
                            if runner.customHeaders.isEmpty {
                                Text("Authorization: Bearer …\nCookie: session=…")
                                    .font(.system(size: 12, weight: .medium, design: .monospaced))
                                    .foregroundStyle(Palette.soft)
                                    .allowsHitTesting(false)
                            }
                        }
                        .padding(.horizontal, 12)
                        .padding(.vertical, 8)
                        .frame(height: 58)
                        .background(Palette.back, in: .rect(cornerRadius: 16, style: .continuous))
                        .disabled(runner.isRunning)
                }
                .transition(.move(edge: .top).combined(with: .opacity))
            }
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 12)
        .background(Palette.mist, in: .rect(cornerRadius: 26, style: .continuous))
    }

    private func targetMenu(_ project: Project?) -> some View {
        let accounts = project?.accounts ?? []
        let recent = Array(hunt.shown.filter { $0.frames == nil && $0.status > 0 }.prefix(12))
        return Menu {
            Button("Request above") { runner.target = .draft }
            if !accounts.isEmpty, let project {
                Divider()
                ForEach(accounts) { account in
                    let count = Access.uniqueExchanges(in: project.exchanges, account: account.id, scope: project.scope, includeMutations: runner.includeMutations).count
                    Button("Requests of \(account.name) (\(count))") { runner.target = .account(account.id) }
                        .disabled(count == 0)
                }
            }
            if !recent.isEmpty {
                Divider()
                ForEach(recent) { exchange in
                    let who = project?.accounts.first { $0.id == exchange.account }?.name
                    let suffix = who.map { " · \($0)" } ?? ""
                    Button("\(exchange.method) \(exchange.path.prefix(48)) (\(exchange.status))\(suffix)") {
                        runner.target = .exchange(exchange.id)
                    }
                }
            }
        } label: {
            Text(targetTitle(project))
                .lineLimit(1)
                .truncationMode(.middle)
        }
        .menuStyle(.button)
        .buttonStyle(Pill(tone: .back))
        .frame(maxWidth: 280, alignment: .leading)
        .disabled(runner.isRunning)
        .help("Choose what to check: the request above, one captured request, or an account's requests")
        .accessibilityLabel("What to check")
    }

    private func targetTitle(_ project: Project?) -> String {
        switch runner.target {
        case .draft:
            let address = hunt.draft.address.trimmingCharacters(in: .whitespacesAndNewlines)
            if address.isEmpty { return "Request above" }
            let path = URLComponents(string: address).map { ($0.host ?? "") + ($0.path.isEmpty ? "/" : $0.path) } ?? address
            return "\(hunt.draft.method) \(path)"
        case .exchange(let id):
            if let ex = project?.exchanges.first(where: { $0.id == id }) {
                return "\(ex.method) \(ex.path) (\(ex.status))"
            }
            return "Request above"
        case .account(let id):
            if let project, let account = project.accounts.first(where: { $0.id == id }) {
                let count = Access.uniqueExchanges(in: project.exchanges, account: id, scope: project.scope, includeMutations: runner.includeMutations).count
                return "\(account.name) (\(count) \(count == 1 ? "request" : "requests"))"
            }
            return "Account requests"
        }
    }

    private func identityChip(_ title: String, isOn: Bool, isOpen: Bool?, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 6) {
                if let isOpen {
                    Circle().fill(isOpen ? Palette.run : Palette.soft.opacity(0.5)).frame(width: 7, height: 7)
                }
                Text(title).lineLimit(1)
            }
        }
        .buttonStyle(Pill(tone: isOn ? .dark : .back))
        .fixedSize()
        .accessibilityAddTraits(isOn ? .isSelected : [])
    }

    // MARK: Results

    @ViewBuilder private func checkView(_ check: AccessCheck) -> some View {
        let isOpen = runner.chosen == check.id
        let isProof = hunt.findings.contains { $0.proofs.contains(check.id) }

        if isOpen {
            VStack(alignment: .leading, spacing: 10) {
                Button { withAnimation(.liquid) { runner.chosen = nil } } label: {
                    HStack(spacing: 10) {
                        Circle().fill(check.hasSame ? Palette.hot : .clear).frame(width: 8, height: 8)
                            .accessibilityLabel(check.hasSame ? "Same answer" : "")
                            .accessibilityHidden(!check.hasSame)
                        Text(check.method).fontWeight(.bold).frame(width: 54, alignment: .leading)
                        Text("\(Text(check.host).foregroundStyle(Palette.soft))\(check.path)")
                            .lineLimit(1).truncationMode(.middle)
                            .frame(maxWidth: .infinity, alignment: .leading)
                        if isProof {
                            Image(systemName: "bookmark.fill").foregroundStyle(Palette.hot).accessibilityLabel("Kept as proof")
                        }
                        Text("\(check.originalStatus)").fontWeight(.bold).foregroundStyle(Palette.soft)
                    }
                    .font(.system(size: 13, weight: .semibold))
                    .monospacedDigit()
                    .contentShape(.rect)
                }
                .buttonStyle(.plain)

                Text("Baseline\(check.originalWho.isEmpty ? "" : " (\(check.originalWho))"): \(check.originalStatus), \(check.originalSize.formatted()) B")
                    .font(.system(size: 12, weight: .medium))
                    .monospacedDigit()
                    .foregroundStyle(Palette.soft)
                    .lineLimit(1)

                HStack(spacing: 6) {
                    if let originalID = check.original, let original = hunt.exchanges.first(where: { $0.id == originalID }) {
                        Button("See baseline") {
                            withAnimation(.liquid) { hunt.exchange = hunt.exchange == originalID ? nil : originalID }
                        }
                        .buttonStyle(Pill(tone: hunt.exchange == originalID ? .dark : .back))
                        Button {
                            runner.pick(original)
                            withAnimation(.liquid) { runner.start(hunt) }
                        } label: { Image(systemName: "arrow.clockwise") }
                            .buttonStyle(Pill(tone: .back, isRound: true))
                            .disabled(runner.isRunning)
                            .help("Check this request again")
                            .accessibilityLabel("Check this request again")
                    }
                    KeepMenu(hunt: hunt, id: check.id)
                    Spacer(minLength: 0)
                    Button { withAnimation(.liquid) { hunt.deleteAccessCheck(check.id) } } label: { Image(systemName: "trash.fill") }
                        .buttonStyle(Pill(tone: .back, isRound: true))
                        .help("Delete this check. Its requests stay")
                        .accessibilityLabel("Delete this check")
                }

                if check.attempts.isEmpty {
                    Text("Checking…")
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(Palette.soft)
                        .padding(.horizontal, 6)
                } else {
                    VStack(spacing: 4) {
                        ForEach(check.attempts) { attempt in
                            attemptRow(attempt, in: check)
                        }
                    }
                }
            }
            .padding(16)
            .background(Palette.mist, in: .rect(cornerRadius: 24, style: .continuous))
        } else {
            Button { withAnimation(.liquid) { runner.chosen = check.id } } label: {
                HStack(spacing: 12) {
                    Circle().fill(check.hasSame ? Palette.hot : .clear).frame(width: 8, height: 8)
                        .accessibilityLabel(check.hasSame ? "Same answer" : "")
                        .accessibilityHidden(!check.hasSame)
                    Text(check.method).fontWeight(.bold).frame(width: 54, alignment: .leading)
                    Text("\(Text(check.host).foregroundStyle(Palette.soft))\(check.path)")
                        .lineLimit(1).truncationMode(.middle)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .layoutPriority(1)
                    Text(summaryLine(check))
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundStyle(check.hasSame ? Palette.mark : Palette.soft)
                        .lineLimit(1)
                        .truncationMode(.tail)
                        .frame(maxWidth: 200, alignment: .trailing)
                    if isProof {
                        Image(systemName: "bookmark.fill").foregroundStyle(Palette.hot).accessibilityLabel("Kept as proof")
                    }
                    Text("\(check.originalStatus)").fontWeight(.bold).frame(width: 34, alignment: .trailing)
                }
                .font(.system(size: 13, weight: .medium))
                .monospacedDigit()
                .padding(.horizontal, 18)
                .frame(height: 34)
                .foregroundStyle(Palette.ink)
                .contentShape(.capsule)
            }
            .buttonStyle(.plain)
        }
    }

    private func attemptRow(_ attempt: AccessCheck.Attempt, in check: AccessCheck) -> some View {
        let isOn = attempt.exchange != nil && attempt.exchange == hunt.exchange
        let dotColor: Color = switch attempt.verdict {
        case .same: Palette.hot
        case .different: Palette.mark
        case .blocked: Palette.soft.opacity(0.45)
        case .failed: Palette.bad
        }
        let baseline = check.original.flatMap { id in hunt.exchanges.first { $0.id == id } }
        let replay = attempt.exchange.flatMap { id in hunt.exchanges.first { $0.id == id } }

        return HStack(spacing: 8) {
            Button {
                if let id = attempt.exchange {
                    withAnimation(.liquid) { hunt.exchange = isOn ? nil : id }
                }
            } label: {
                HStack(spacing: 10) {
                    Circle().fill(dotColor).frame(width: 8, height: 8)
                        .accessibilityLabel(attempt.verdict.name)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(attempt.who).fontWeight(.semibold).lineLimit(1)
                        if let problem = attempt.problem {
                            Text(problem)
                                .font(.system(size: 12, weight: .medium))
                                .foregroundStyle(isOn ? Palette.onInk : Palette.bad)
                                .lineLimit(2)
                        } else {
                            let detail = "\(attempt.size.formatted()) B" + (attempt.note.map { " · \($0)" } ?? "")
                            Text(detail)
                                .font(.system(size: 11, weight: .medium))
                                .opacity(0.65)
                                .lineLimit(1)
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    if attempt.problem == nil {
                        Text(attempt.verdict == .blocked ? "Blocked" : "\(attempt.verdict.name) · \(attempt.percent)%")
                            .font(.system(size: 12, weight: .semibold))
                            .foregroundStyle(isOn ? Palette.onInk : attempt.verdict == .same ? Palette.mark : Palette.soft)
                            .fixedSize()
                        Text("\(attempt.status)")
                            .fontWeight(.bold)
                            .frame(width: 34, alignment: .trailing)
                    }
                }
                .font(.system(size: 13, weight: .medium))
                .monospacedDigit()
                .padding(.horizontal, 14)
                .padding(.vertical, 8)
                .foregroundStyle(isOn ? Palette.onInk : Palette.ink)
                .background(isOn ? Palette.ink : Palette.back, in: .rect(cornerRadius: 16, style: .continuous))
                .contentShape(.rect(cornerRadius: 16, style: .continuous))
            }
            .buttonStyle(.plain)
            .disabled(attempt.exchange == nil)
            .accessibilityAddTraits(isOn ? .isSelected : [])

            if let baseline, let replay {
                Button("Compare") { comparing = Comparison(first: baseline, second: replay) }
                    .buttonStyle(Pill(tone: .back))
                    .fixedSize()
                    .help("See what is different from the baseline answer")
            }
        }
    }

    private func summaryLine(_ check: AccessCheck) -> String {
        guard !check.attempts.isEmpty else { return "Checking…" }
        return check.attempts.prefix(3).map { one in
            one.problem != nil ? "\(one.who): failed" : "\(one.who) \(one.status)"
        }.joined(separator: " · ") + (check.attempts.count > 3 ? " +\(check.attempts.count - 3)" : "")
    }
}

import SwiftUI

nonisolated extension Rule {
    /// Ready to use, or to change into what is needed. New ones each time.
    static var starts: [Rule] {
        [
            Rule(name: "Remove the CSP", side: .answer, changes: ["Content-Security-Policy", "Content-Security-Policy-Report-Only"].map { Change(kind: .removeHeader, name: $0) }),
            Rule(name: "Allow any origin", side: .answer, changes: [
                Change(name: "Access-Control-Allow-Origin", value: "*"), Change(name: "Access-Control-Allow-Methods", value: "*"),
                // The star doesn't cover Authorization.
                Change(name: "Access-Control-Allow-Headers", value: "*, Authorization"), Change(name: "Access-Control-Expose-Headers", value: "*")
            ]),
            Rule(name: "Remove a security header", side: .answer, changes: [Change(kind: .removeHeader, name: "X-Frame-Options")]),
            Rule(name: "Change the User-Agent", side: .request, changes: [Change(name: "User-Agent", value: "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1")]),
            Rule(name: "Block an address", pattern: "*/analytics*", side: .request, changes: [Change(kind: .block)])
        ]
    }
    /// What doesn't fit in the other side goes away.
    mutating func turn(to side: Side) {
        self.side = side
        changes.removeAll { !$0.kind.fits(side) }
        if changes.isEmpty { changes = [Change()] }
    }
}

private extension Rule.Change.Kind {
    var name: String {
        switch self {
        case .setHeader: "Set a header"
        case .removeHeader: "Remove a header"
        case .replaceText: "Replace text"
        case .setBody: "Change the whole body"
        case .setStatus: "Change the status"
        case .block: "Block it"
        }
    }
}

/// What changes on its way to a site or back, and the scripts that run in its pages.
struct RulesTab: View {
    let hunt: Hunt
    @State private var chosen: UUID?
    @State private var settling: Task<Void, Never>?

    private var rules: [Rule] { hunt.project?.rules ?? [] }
    private var snippets: [Snippet] { hunt.project?.snippets ?? [] }

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            VStack(spacing: 8) {
                HStack(spacing: 6) {
                    Menu {
                        Button("Empty rule") { add(Rule()) }
                        Divider()
                        ForEach(Rule.starts) { rule in Button(rule.name) { add(rule) } }
                    } label: { Label("New rule", systemImage: "plus") }
                        .menuStyle(.button).buttonStyle(Pill()).fixedSize()
                    Button { add(Snippet()) } label: { Label("New script", systemImage: "plus") }.buttonStyle(Pill()).fixedSize()
                    Spacer(minLength: 0)
                }
                ScrollView {
                    VStack(alignment: .leading, spacing: 8) {
                        if !rules.isEmpty { title("Rules") }
                        ForEach(rules) { rule in
                            row(rule.id, rule.name.isEmpty ? "New rule" : rule.name, rule.pattern.isEmpty ? "Every address in scope" : rule.pattern, isOn: rule.isOn) { hunt.update(rule: rule.id) { $0.isOn.toggle() } }
                        }
                        if !snippets.isEmpty { title("Scripts") }
                        ForEach(snippets) { snippet in
                            row(snippet.id, snippet.name.isEmpty ? "New script" : snippet.name, "Every page in scope", isOn: snippet.isOn) { hunt.update(snippet: snippet.id) { $0.isOn.toggle() } }
                        }
                    }
                    .padding(.bottom, PocketView.beltSpace)
                }
                .scrollIndicators(.never)
            }
            .frame(width: 290)
            if let rule = rules.first(where: { $0.id == chosen }) { RuleEditor(hunt: hunt, rule: rule).id(rule.id) }
            else if let snippet = snippets.first(where: { $0.id == chosen }) { SnippetEditor(hunt: hunt, snippet: snippet).id(snippet.id) }
            else if rules.isEmpty, snippets.isEmpty { Empty(title: "Nothing is changed yet", text: "A rule changes requests and answers on their way. A script runs in each page. Both only act in scope.") }
            else { Empty(title: "Pick a rule or a script", text: "Changes to a rule work from the next request.") }
        }
        // Each refresh installs every script again, so it waits for a pause in the typing. It also goes on after leaving the tab.
        .onChange(of: snippets) {
            settling?.cancel()
            settling = Task { [chrome = hunt.chrome] in
                try? await Task.sleep(for: .milliseconds(600))
                if !Task.isCancelled { chrome.refresh() }
            }
        }
    }

    private func add(_ rule: Rule) { withAnimation(.liquid) { hunt.change { $0.rules.append(rule) }; chosen = rule.id } }
    private func add(_ snippet: Snippet) { withAnimation(.liquid) { hunt.change { $0.snippets.append(snippet) }; chosen = snippet.id } }

    private func title(_ text: String) -> some View { Text(text).font(.system(size: 12, weight: .bold)).foregroundStyle(Palette.soft).padding(.horizontal, 12).padding(.top, 6) }

    private func row(_ id: UUID, _ name: String, _ detail: String, isOn: Bool, toggle: @escaping () -> Void) -> some View {
        let isChosen = id == chosen
        return HStack(spacing: 12) {
            Button { withAnimation(.liquid) { toggle() } } label: {
                Image(systemName: isOn ? "checkmark" : "pause.fill")
                    .font(.system(size: 12, weight: .heavy))
                    .frame(width: 32, height: 32)
                    .foregroundStyle(isOn ? Palette.onHot : Palette.ink)
                    .background(isOn ? Palette.hot : Palette.mistHover, in: .circle)
            }
            .buttonStyle(.plain)
            .help(isOn ? "Turn off" : "Turn on")
            .accessibilityLabel(isOn ? "Turn off \(name)" : "Turn on \(name)")
            Button { withAnimation(.liquid) { chosen = id } } label: {
                VStack(alignment: .leading, spacing: 2) {
                    Text(name).font(.system(size: 14, weight: .bold)).lineLimit(1)
                    Text(detail).font(.system(size: 12, weight: .medium)).opacity(0.65).lineLimit(1).truncationMode(.middle)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .contentShape(.rect)
            }
            .buttonStyle(.plain)
            .accessibilityAddTraits(isChosen ? .isSelected : [])
        }
        .padding(12)
        .foregroundStyle(isChosen ? Palette.onInk : Palette.ink)
        .background(isChosen ? Palette.ink : Palette.mist, in: .rect(cornerRadius: 24, style: .continuous))
    }
}

private extension Hunt {
    func update(rule id: UUID, _ edit: (inout Rule) -> Void) {
        change { project in if let index = project.rules.firstIndex(where: { $0.id == id }) { edit(&project.rules[index]) } }
    }
    func update(snippet id: UUID, _ edit: (inout Snippet) -> Void) {
        change { project in if let index = project.snippets.firstIndex(where: { $0.id == id }) { edit(&project.snippets[index]) } }
    }
}

private struct Hint: View {
    let text: String
    init(_ text: String) { self.text = text }
    var body: some View { Text(text).font(.system(size: 13, weight: .medium)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true) }
}

private struct RuleEditor: View {
    let hunt: Hunt
    let rule: Rule

    private func binding(_ path: WritableKeyPath<Rule, String>) -> Binding<String> { Binding { rule[keyPath: path] } set: { new in hunt.update(rule: rule.id) { $0[keyPath: path] = new } } }
    private func binding(_ change: Rule.Change, _ path: WritableKeyPath<Rule.Change, String>) -> Binding<String> { Binding { change[keyPath: path] } set: { new in edit(change) { $0[keyPath: path] = new } } }
    private func edit(_ change: Rule.Change, _ action: (inout Rule.Change) -> Void) {
        hunt.update(rule: rule.id) { rule in if let index = rule.changes.firstIndex(where: { $0.id == change.id }) { action(&rule.changes[index]) } }
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                HStack(spacing: 8) {
                    TextField("Name of the rule", text: binding(\.name)).textFieldStyle(.plain).font(.wide(20, .heavy))
                    Button { withAnimation(.liquid) { hunt.change { $0.rules.removeAll { $0.id == rule.id } } } } label: { Image(systemName: "trash.fill") }.buttonStyle(Pill(isRound: true)).help("Delete this rule").accessibilityLabel("Delete this rule")
                }
                HStack(spacing: 6) {
                    side("Request", .request, "Changes what goes to the site")
                    side("Answer", .answer, "Changes what comes back, before the page reads it")
                    Field(hint: "Every address in scope", text: binding(\.pattern), isCode: true)
                }
                Hint("Write * for anything, as in https://example.com/api/*. Leave it empty for every address in scope.")
                ForEach(rule.changes) { row($0) }
                Button { withAnimation(.liquid) { hunt.update(rule: rule.id) { $0.changes.append(Rule.Change()) } } } label: { Label("Add a change", systemImage: "plus") }.buttonStyle(Pill())
            }
            .padding(.bottom, PocketView.beltSpace)
        }
        .scrollIndicators(.never)
    }

    private func side(_ title: String, _ side: Rule.Side, _ help: String) -> some View {
        Button(title) { withAnimation(.liquid) { hunt.update(rule: rule.id) { $0.turn(to: side) } } }
            .buttonStyle(Pill(tone: rule.side == side ? .dark : .mist)).fixedSize().help(help).accessibilityAddTraits(rule.side == side ? .isSelected : [])
    }

    private func row(_ change: Rule.Change) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 6) {
                Menu(change.kind.name) {
                    ForEach(Rule.Change.Kind.allCases.filter { $0.fits(rule.side) }, id: \.self) { kind in Button(kind.name) { withAnimation(.liquid) { edit(change) { $0.kind = kind } } } }
                }
                .menuStyle(.button).buttonStyle(Pill()).fixedSize().accessibilityLabel("Kind of change")
                switch change.kind {
                case .setHeader, .removeHeader: Field(hint: "Header", text: binding(change, \.name), isCode: true)
                case .replaceText: Field(hint: "Text to look for", text: binding(change, \.name), isCode: true)
                case .setStatus: Field(hint: "From 100 to 599", text: binding(change, \.value), isCode: true)
                case .setBody, .block: Spacer(minLength: 0)
                }
                Button { withAnimation(.liquid) { hunt.update(rule: rule.id) { $0.changes.removeAll { $0.id == change.id } } } } label: { Image(systemName: "xmark") }.buttonStyle(Pill(isRound: true)).help("Remove this change").accessibilityLabel("Remove this change")
            }
            switch change.kind {
            case .setHeader: Field(hint: "Value", text: binding(change, \.value), isCode: true)
            case .replaceText: Field(hint: "What goes in its place", text: binding(change, \.value), isCode: true)
            case .setBody: CodeText(binding(change, \.value)).frame(height: 160).padding(16).background(Palette.mist, in: .rect(cornerRadius: 22, style: .continuous)).accessibilityLabel("New body")
            case .block: Hint("Nothing is sent, and the page gets an error.")
            case .removeHeader, .setStatus: EmptyView()
            }
        }
    }
}

private struct SnippetEditor: View {
    let hunt: Hunt
    let snippet: Snippet
    @State private var result: (text: String, isBad: Bool)?
    @State private var isRunning = false

    private func binding(_ path: WritableKeyPath<Snippet, String>) -> Binding<String> { Binding { snippet[keyPath: path] } set: { new in hunt.update(snippet: snippet.id) { $0[keyPath: path] = new } } }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 8) {
                TextField("Name of the script", text: binding(\.name)).textFieldStyle(.plain).font(.wide(20, .heavy))
                Button(isRunning ? "Running…" : "Run now", action: run).buttonStyle(Pill(tone: .hot)).disabled(isRunning || hunt.window == nil || snippet.source.isEmpty).opacity(hunt.window == nil || snippet.source.isEmpty ? 0.45 : 1)
                    .help(hunt.window == nil ? "Open an account in Live first" : "Run it once in the page that is open")
                Button { withAnimation(.liquid) { hunt.change { $0.snippets.removeAll { $0.id == snippet.id } } } } label: { Image(systemName: "trash.fill") }.buttonStyle(Pill(isRound: true)).help("Delete this script").accessibilityLabel("Delete this script")
            }
            Hint("While it is on, it runs in each page in scope before the scripts of the page. Reload a page that is already open.")
            CodeText(binding(\.source))
                .overlay(alignment: .topLeading) {
                    if snippet.source.isEmpty { Text("window.alert = console.log").font(.system(size: 12, weight: .medium, design: .monospaced)).foregroundStyle(Palette.soft).allowsHitTesting(false) }
                }
                .padding(16)
                .background(Palette.mist, in: .rect(cornerRadius: 22, style: .continuous))
            if let result {
                ScrollView { Text(result.text.prefix(4000)).font(.system(size: 12, weight: .medium, design: .monospaced)).foregroundStyle(result.isBad ? Palette.bad : Palette.ink).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading) }
                    .frame(maxHeight: 80).fixedSize(horizontal: false, vertical: true).padding(.horizontal, 16)
            }
        }
        .padding(.bottom, PocketView.beltSpace)
    }

    private func run() {
        guard let window = hunt.window, let scope = hunt.project?.scope else { return }
        isRunning = true
        Task {
            defer { isRunning = false }
            do {
                // Wrapped as in the pages, so what works here works there.
                let value = try await window.evaluate(scope.guarding(snippet.source))
                result = (value.isNull ? "It ran. Use return to see a value here." : value.string ?? value.written, false)
            } catch { result = (error.localizedDescription, true) }
        }
    }
}

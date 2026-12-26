import SwiftUI

extension Hunt {
    /// The chosen window of this project. Those of another one may still be closing.
    var window: BrowserWindow? { chrome.window.flatMap { $0.project == project?.id ? $0 : nil } }
    var firstAddress: String? { project?.scope.allowed.first.map { "https://\($0.hasPrefix("*.") ? String($0.dropFirst(2)) : $0)/" } }

    func addAccount() -> Account {
        let taken = Set(project?.accounts.map(\.name) ?? []), letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZ".map { "Account \($0)" }
        let new = Account(name: letters.first { !taken.contains($0) } ?? "Account \(taken.count + 1)")
        change { $0.accounts.append(new) }
        return new
    }
    func rename(_ account: UUID, to name: String) {
        let name = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty else { return }
        change { project in if let index = project.accounts.firstIndex(where: { $0.id == account }) { project.accounts[index].name = name } }
    }
    /// The cookies go to the Trash, so a wrong click can be undone. Gives back where they are now.
    @discardableResult func remove(_ account: Account) async -> URL? {
        let profile = profile(of: account)
        change { $0.accounts.removeAll { $0.id == account.id } }
        chrome.windows.first { $0.id == account.id }?.quit()
        // A browser writes to its folder until it closes.
        for _ in 0..<160 where chrome.windows.contains(where: { $0.id == account.id }) { try? await Task.sleep(for: .milliseconds(50)) }
        guard FileManager.default.fileExists(atPath: profile.path) else { return nil }
        do {
            var place: NSURL?
            try FileManager.default.trashItem(at: profile, resultingItemURL: &place)
            return place as URL?
        } catch {
            problem = "The browser profile of \(account.name) could not be moved to the Trash: \(error.localizedDescription)"
            return nil
        }
    }

    /// An account that is already open keeps its page.
    func open(_ account: Account) async {
        problem = nil
        let isOpen = chrome.windows.contains { $0.id == account.id }
        await visit { try await self.chrome.open(account, at: isOpen ? nil : self.firstAddress) }
    }
    func go(to address: String, in window: BrowserWindow) async {
        problem = nil
        await visit { try await window.go(to: address.trimmingCharacters(in: .whitespacesAndNewlines)) }
    }
    private func visit(_ action: () async throws -> Void) async {
        do { try await action() }
        // The page takes as long as the decision about it.
        catch CDP.Failure.late where !chrome.held.isEmpty {}
        catch { problem = error.localizedDescription }
    }
}

/// The accounts, the page in front of you, and what waits for a decision.
struct LiveTab: View {
    let hunt: Hunt
    @State private var renaming: UUID?
    @State private var removing: Account?
    @State private var name = ""

    private var about: String { "Each account opens your own \(chrome.engine?.name ?? "Chrome") with a separate profile, so its sign-ins stay apart from yours." }

    private var chrome: Chrome { hunt.chrome }
    private var accounts: [Account] { hunt.project?.accounts ?? [] }

    var body: some View {
        if hunt.project?.isExample == true {
            Empty(title: "Nothing to open here", text: "The sites of the example do not exist. Create a project to open its sites in a browser.")
        } else if chrome.engine == nil {
            Empty(title: "A browser is needed", text: "Install Chrome, Edge, Brave or Chromium, then open CometBelt again.")
        } else if accounts.isEmpty, hunt.window == nil {
            start("See your sites as they work", about) {
                Button("Open the first account") { add() }.buttonStyle(Pill(tone: .hot)).help(hunt.firstAddress.map { "Opens \($0)" } ?? "Opens an empty page")
            }
        } else {
            VStack(spacing: 10) {
                top
                if let window = hunt.window { PageView(hunt: hunt, window: window).id(window.id) } else {
                    start("Pick an account to open it", about) { EmptyView() }
                }
            }
            .confirmationDialog("Remove \(removing?.name ?? "")?", isPresented: Binding { removing != nil } set: { if !$0 { removing = nil } }, presenting: removing) { account in
                Button("Remove", role: .destructive) { Task { await hunt.remove(account) } }
            } message: { _ in Text("Its window closes, and its cookies and sign-ins go to the Trash. The requests it made stay.") }
        }
    }

    private func start(_ title: String, _ text: String, @ViewBuilder button: () -> some View) -> some View {
        VStack(spacing: 8) {
            Text(title).font(.wide(20, .heavy))
            Text(text).font(.system(size: 14, weight: .medium)).foregroundStyle(Palette.soft)
            button().padding(.top, 8)
        }
        .multilineTextAlignment(.center)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .padding(.bottom, PocketView.beltSpace)
    }

    private var top: some View {
        HStack(spacing: 6) {
            ScrollView(.horizontal) {
                HStack(spacing: 6) {
                    ForEach(accounts) { chip($0) }
                    Button { add() } label: { Image(systemName: "plus") }.buttonStyle(Pill(isRound: true)).help("Add an account, with a window of its own").accessibilityLabel("Add an account")
                }
            }
            .scrollIndicators(.never)
            toggle("Hold requests", chrome.holdsRequests, "Stop each request, to change or drop it. Turning this off sends what is waiting.") { chrome.holdsRequests.toggle() }
            toggle("Hold answers", chrome.holdsAnswers, "Stop each answer before the page reads it. Turning this off lets in what is waiting.") { chrome.holdsAnswers.toggle() }
            toggle("Ignore CSP", chrome.ignoresPolicy, "Open pages without their Content-Security-Policy. Reload a page that is already open.") { chrome.ignoresPolicy.toggle() }
        }
    }
    private func toggle(_ title: String, _ isOn: Bool, _ help: String, action: @escaping () -> Void) -> some View {
        Button(title) { withAnimation(.liquid) { action() } }.buttonStyle(Pill(tone: isOn ? .dark : .mist)).fixedSize().help(help).accessibilityAddTraits(isOn ? .isSelected : [])
    }

    private func chip(_ account: Account) -> some View {
        let isOpen = chrome.windows.contains { $0.id == account.id }, isOn = hunt.window?.id == account.id
        return HStack(spacing: 10) {
            Button { Task { await hunt.open(account) } } label: {
                HStack(spacing: 7) {
                    Circle().fill(isOpen ? Palette.run : Palette.soft.opacity(0.5)).frame(width: 8, height: 8)
                    Text(account.name).lineLimit(1).frame(maxWidth: 160)
                }
                .frame(height: 36)
                .contentShape(.rect)
            }
            .buttonStyle(.plain)
            .help(isOpen ? "Work with this window" : "Open the browser of \(account.name)")
            .accessibilityValue(isOpen ? "Open" : "Closed")
            .accessibilityAddTraits(isOn ? .isSelected : [])
            Menu {
                Button("Rename…") { (name, renaming) = (account.name, account.id) }
                if isOpen { Button("Close window") { chrome.windows.first { $0.id == account.id }?.quit() } }
                Button("Remove…", role: .destructive) { removing = account }
            } label: { Image(systemName: "ellipsis").frame(width: 18, height: 36).contentShape(.rect) }
                .menuStyle(.button).buttonStyle(.plain).menuIndicator(.hidden).help("Rename, close or remove").accessibilityLabel("Options of \(account.name)")
        }
        .fixedSize()
        .font(.system(size: 13, weight: .semibold))
        .padding(.leading, 15)
        .padding(.trailing, 12)
        .foregroundStyle(isOn ? Palette.onInk : Palette.ink)
        .background(isOn ? Palette.ink : Palette.mist, in: .capsule)
        .popover(isPresented: Binding { renaming == account.id } set: { if !$0 { renaming = nil } }) {
            VStack(alignment: .leading, spacing: 10) {
                Text("Rename this account").font(.wide(16, .heavy))
                Field(hint: "Name", text: $name) { rename(account) }
                Button("Rename") { rename(account) }.buttonStyle(Pill(tone: .hot)).disabled(name.allSatisfy(\.isWhitespace))
            }
            .padding(20)
            .frame(width: 300)
        }
    }

    private func add() {
        let new = withAnimation(.liquid) { hunt.addAccount() }
        Task { await hunt.open(new) }
    }
    private func rename(_ account: Account) {
        hunt.rename(account.id, to: name)
        renaming = nil
    }
}

private struct PageView: View {
    let hunt: Hunt
    let window: BrowserWindow
    @State private var address = ""

    private var isOutOfScope: Bool {
        guard let url = window.tab.flatMap({ URL(string: $0.address) }), url.scheme?.hasPrefix("http") == true else { return false }
        return hunt.project?.scope.contains(url) == false
    }

    var body: some View {
        let isHolding = !hunt.chrome.held.isEmpty
        VStack(spacing: 10) {
            bar
            if isOutOfScope {
                Label("This page is out of scope, so it is not read", systemImage: "eye.slash.fill")
                    .font(.system(size: 13, weight: .semibold)).foregroundStyle(Palette.mark).frame(maxWidth: .infinity, alignment: .leading).padding(.horizontal, 18)
            }
            HStack(alignment: .top, spacing: 12) {
                if isHolding { HeldList(hunt: hunt) }
                ConsoleView(window: window).frame(maxWidth: isHolding ? 320 : .infinity).padding(.bottom, PocketView.beltSpace)
                if !isHolding { SocketList(hunt: hunt, account: window.id).frame(width: 320).padding(.bottom, PocketView.beltSpace) }
            }
        }
        .onChange(of: window.tab, initial: true) { old, new in
            guard old?.id != new?.id || old?.address != new?.address || address.isEmpty else { return }
            address = new.map { $0.address == "about:blank" ? "" : $0.address } ?? ""
        }
    }

    private var bar: some View {
        HStack(spacing: 6) {
            Menu(window.tab.map(title) ?? "Opening…") {
                ForEach(window.tabs) { tab in
                    Button(title(tab)) {
                        window.chosen = tab.id
                        window.cdp.post("Page.bringToFront", session: tab.session)
                    }
                }
            }
            .menuStyle(.button)
            .buttonStyle(Pill())
            .frame(maxWidth: 220)
            .fixedSize()
            .disabled(window.tabs.count < 2)
            .help(window.tabs.count < 2 ? "The page that is open" : "Choose a page of this window")
            .accessibilityLabel("Page")
            Field(hint: "https://", text: $address, isCode: true, onSubmit: go)
            Button { window.reload() } label: { Image(systemName: "arrow.clockwise") }.buttonStyle(Pill(isRound: true)).help("Reload the page").accessibilityLabel("Reload the page")
            Button("Go", action: go).buttonStyle(Pill(tone: .hot)).disabled(address.allSatisfy(\.isWhitespace))
        }
    }
    private func title(_ tab: BrowserTab) -> String {
        let text = !tab.title.isEmpty ? tab.title : tab.address == "about:blank" ? "Empty page" : URL(string: tab.address)?.host() ?? tab.address
        return text.count > 28 ? text.prefix(27) + "…" : text
    }
    private func go() {
        guard !address.allSatisfy(\.isWhitespace) else { return }
        Task { await hunt.go(to: address, in: window) }
    }
}

// MARK: What waits for a decision

private struct HeldList: View {
    let hunt: Hunt

    var body: some View {
        ScrollView {
            LazyVStack(spacing: 10) {
                ForEach(hunt.chrome.held) { held in
                    HeldCard(chrome: hunt.chrome, held: held, name: hunt.project?.accounts.first { $0.id == held.account.id }?.name ?? held.account.name)
                }
            }
            .padding(.bottom, PocketView.beltSpace)
        }
        .scrollIndicators(.never)
    }
}

private struct HeldCard: View {
    let chrome: Chrome
    let held: Chrome.Held
    let name: String

    /// More than this makes the editor too slow to type in.
    private static let editable = 1_000_000

    private func binding(_ path: WritableKeyPath<Chrome.Held, String>) -> Binding<String> { Binding { held[keyPath: path] } set: { new in chrome.edit(held.id) { $0[keyPath: path] = new } } }
    private var isReady: Bool {
        held.isAnswer ? Int(held.status).map { (100...599).contains($0) } == true : !held.draft.method.isEmpty && !held.draft.method.contains(where: \.isWhitespace) && URL(string: held.draft.address)?.host() != nil
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                Text(held.isAnswer ? "Answer" : "Request").font(.wide(13, .heavy))
                Text("for \(name)").font(.system(size: 13, weight: .medium)).foregroundStyle(Palette.soft).lineLimit(1)
                Spacer(minLength: 0)
                Button("Drop") { decide(false) }.buttonStyle(Pill(tone: .back)).help(held.isAnswer ? "The page gets an error" : "Nothing is sent, and the page gets an error")
                Button("Send") { decide(true) }.buttonStyle(Pill(tone: .hot)).disabled(!isReady).opacity(isReady ? 1 : 0.45)
                    .help(isReady ? held.isAnswer ? "Give this answer to the page" : "Send this request to the site" : held.isAnswer ? "The status goes from 100 to 599" : "The method or the address is not valid")
            }
            if held.isAnswer {
                HStack(spacing: 8) {
                    box(TextField("200", text: binding(\.status)).textFieldStyle(.plain).accessibilityLabel("Status").frame(height: 16)).frame(width: 74)
                    Text("\(held.original.method) \(held.original.address)").lineLimit(2).truncationMode(.middle).textSelection(.enabled)
                }
                .font(.system(size: 13, weight: .medium, design: .monospaced))
            } else {
                HStack(spacing: 8) {
                    box(TextField("GET", text: binding(\.draft.method)).textFieldStyle(.plain).accessibilityLabel("Method").frame(height: 16)).frame(width: 92)
                    box(TextField("https://", text: binding(\.draft.address)).textFieldStyle(.plain).accessibilityLabel("Address").frame(height: 16))
                }
                .font(.system(size: 13, weight: .medium, design: .monospaced))
            }
            title("Headers")
            box(CodeText(binding(\.draft.headers)).frame(height: 96))
            title("Body")
            if held.original.body.count > Self.editable { note("\(size), too long to change here. It goes as it is.") }
            else if !held.hasText { note("\(size) that are not text. They go as they are.") }
            else { box(CodeText(binding(\.draft.body)).frame(height: held.original.body.isEmpty ? 32 : 110)) }
        }
        .padding(18)
        .background(Palette.mist, in: .rect(cornerRadius: 26, style: .continuous))
    }

    private var size: String { held.original.body.count.formatted(.byteCount(style: .file)) }
    private func title(_ text: String) -> some View { Text(text).font(.wide(12, .bold)) }
    private func note(_ text: String) -> some View { Text(text).font(.system(size: 13, weight: .medium)).foregroundStyle(Palette.soft) }
    private func box(_ content: some View) -> some View { content.padding(.horizontal, 14).padding(.vertical, 10).background(Palette.back, in: .rect(cornerRadius: 18, style: .continuous)) }
    private func decide(_ sends: Bool) { withAnimation(.liquid) { chrome.decide(held.id, sends: sends) } }
}

// MARK: What the page says

private struct ConsoleView: View {
    let window: BrowserWindow
    @State private var source = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("Console").font(.wide(12, .bold))
                Spacer()
                if !window.console.isEmpty { Button("Clear") { window.clearConsole() }.buttonStyle(.plain).font(.system(size: 12, weight: .semibold)).foregroundStyle(Palette.mark) }
            }
            if window.console.isEmpty {
                Text("What the page writes shows here.").font(.system(size: 13, weight: .medium)).foregroundStyle(Palette.soft).frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            } else {
                ScrollView { LazyVStack(alignment: .leading, spacing: 5) { ForEach(window.console) { row($0) } } }.defaultScrollAnchor(.bottom)
            }
            HStack(spacing: 8) {
                Image(systemName: "chevron.right").foregroundStyle(Palette.hot).accessibilityHidden(true)
                TextField("Run in this page", text: $source).textFieldStyle(.plain).autocorrectionDisabled().onSubmit(run)
            }
            .font(.system(size: 12, weight: .medium, design: .monospaced))
            .padding(.horizontal, 14)
            .frame(height: 34)
            .background(Palette.back, in: .capsule)
        }
        .padding(16)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(Palette.mist, in: .rect(cornerRadius: 26, style: .continuous))
    }

    private func row(_ line: ConsoleLine) -> some View {
        let (symbol, name, color) = switch line.kind {
        case .log: ("circle.fill", "Message", Palette.ink)
        case .warning: ("exclamationmark.triangle.fill", "Warning", Palette.mark)
        case .error: ("xmark.octagon.fill", "Error", Palette.bad)
        case .input: ("chevron.right", "You ran", Palette.soft)
        case .output: ("arrow.turn.down.right", "Result", Palette.ink)
        }
        return HStack(alignment: .firstTextBaseline, spacing: 8) {
            Image(systemName: symbol).font(.system(size: line.kind == .log ? 4 : 9, weight: .bold)).frame(width: 12).accessibilityLabel(name)
            Text(line.text).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading)
        }
        .font(.system(size: 12, weight: .medium, design: .monospaced))
        .foregroundStyle(color)
        .help("\(name), \(line.date.formatted(date: .omitted, time: .standard))")
    }

    private func run() {
        let text = source.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty else { return }
        source = ""
        Task { await window.run(text) }
    }
}

private struct SocketList: View {
    let hunt: Hunt
    let account: UUID

    private struct Message: Identifiable { let id: String, exchange: Exchange, frame: SocketFrame }
    private static let shown = 100

    private var messages: [Message] {
        let all = hunt.exchanges.filter { $0.account == account }.flatMap { exchange in
            (exchange.frames ?? []).enumerated().suffix(Self.shown).map { Message(id: "\(exchange.id) \($0.offset)", exchange: exchange, frame: $0.element) }
        }
        return Array(all.sorted { $0.frame.date > $1.frame.date }.prefix(Self.shown))
    }

    var body: some View {
        let messages = messages
        VStack(alignment: .leading, spacing: 8) {
            Text("WebSocket messages").font(.wide(12, .bold))
            if messages.isEmpty {
                Text("What this account sends and receives by WebSocket shows here.").font(.system(size: 13, weight: .medium)).foregroundStyle(Palette.soft).frame(maxHeight: .infinity, alignment: .top)
            } else {
                ScrollView { LazyVStack(alignment: .leading, spacing: 10) { ForEach(messages) { row($0) } } }.scrollIndicators(.never)
            }
        }
        .padding(16)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .background(Palette.mist, in: .rect(cornerRadius: 26, style: .continuous))
    }

    private func row(_ message: Message) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            HStack(spacing: 6) {
                Image(systemName: message.frame.isSent ? "arrow.up" : "arrow.down").foregroundStyle(message.frame.isSent ? Palette.mark : Palette.soft).accessibilityHidden(true)
                Text(message.frame.isSent ? "Sent" : "Received")
                Text(message.exchange.host).foregroundStyle(Palette.soft).lineLimit(1).truncationMode(.middle)
                Spacer(minLength: 0)
                Button("See it") { withAnimation(.liquid) { hunt.openProof(message.exchange.id) } }.buttonStyle(.plain).foregroundStyle(Palette.mark).help("Open this WebSocket in Web")
            }
            .font(.system(size: 12, weight: .semibold))
            Text(message.frame.text.prefix(300)).font(.system(size: 12, weight: .medium, design: .monospaced)).lineLimit(3).textSelection(.enabled)
        }
    }
}

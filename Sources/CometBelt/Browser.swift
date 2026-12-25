import AppKit
import SwiftUI
import UniformTypeIdentifiers

/// The proxy as the screen sees it: on or off, and the requests that wait for a decision.
@Observable final class Browser {
    struct Held: Identifiable {
        let id = UUID(), original: Draft
        var draft: Draft
        fileprivate let answer: CheckedContinuation<Draft?, Never>
    }

    static let port: UInt16 = 8877

    private(set) var port: UInt16?
    private(set) var isStarting = false
    private(set) var held: [Held] = []
    /// Letting go also lets out what was waiting.
    var isHolding = false { didSet { if !isHolding { held.forEach { $0.answer.resume(returning: $0.draft) }; held = [] } } }

    private var proxy: Proxy?

    var address: String? { port.map { "127.0.0.1:\($0)" } }

    func start(for hunt: Hunt, port: UInt16 = Browser.port, authority: () throws -> Authority = Authority.kept) async throws {
        guard proxy == nil, !isStarting else { return }
        isStarting = true
        defer { isStarting = false }
        let new = Proxy(authority: try authority(), desk: Proxy.Desk(
            scope: { [weak hunt] in await hunt?.project.map { ($0.id, $0.scope) } },
            hold: { [weak self] draft in await self?.hold(draft) },
            keep: { [weak hunt] exchange, project in await hunt?.keep(exchange, in: project) }
        ))
        self.port = try await new.start(port: port)
        proxy = new
    }
    func stop() async {
        let old = proxy
        (proxy, port) = (nil, nil)
        held.forEach { $0.answer.resume(returning: nil) }
        held = []
        await old?.stop()
    }

    private func hold(_ draft: Draft) async -> Draft? {
        guard isHolding else { return draft }
        return await withCheckedContinuation { held.append(Held(original: draft, draft: draft, answer: $0)) }
    }
    func edit(_ id: UUID, _ change: (inout Draft) -> Void) { if let index = held.firstIndex(where: { $0.id == id }) { change(&held[index].draft) } }
    func decide(_ id: UUID, sends: Bool) {
        guard let index = held.firstIndex(where: { $0.id == id }) else { return }
        let one = held.remove(at: index)
        one.answer.resume(returning: sends ? one.draft : nil)
    }
}

struct BrowserList: View {
    let hunt: Hunt

    private var browser: Browser { hunt.browser }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 12) {
                    VStack(alignment: .leading, spacing: 3) {
                        Text(browser.address.map { "Listening on \($0)" } ?? "See what your browser sends").font(.wide(16, .heavy)).textSelection(.enabled)
                        Text("Only what is in scope is read and kept. The rest goes through closed.").font(.system(size: 13, weight: .medium)).foregroundStyle(Palette.soft)
                    }
                    Spacer(minLength: 0)
                    if browser.port != nil {
                        Button { withAnimation(.liquid) { browser.isHolding.toggle() } } label: { Label(browser.isHolding ? "Let go" : "Hold requests", systemImage: browser.isHolding ? "play.fill" : "pause.fill") }
                            .buttonStyle(Pill(tone: browser.isHolding ? .dark : .back)).help("Stop each request, to change or drop it before it goes")
                    }
                    Button(browser.port == nil ? "Turn on" : "Turn off", action: toggle).buttonStyle(Pill(tone: browser.port == nil ? .hot : .back)).disabled(browser.isStarting)
                }
                .modifier(Card())
                ForEach(browser.held) { HeldCard(browser: browser, held: $0) }
                if browser.isHolding, browser.held.isEmpty { Text("Waiting for the next request.").font(.system(size: 13, weight: .medium)).foregroundStyle(Palette.soft).padding(.horizontal, 18) }
                if let address = browser.address, browser.held.isEmpty { steps(address) }
            }
            .padding(.bottom, PocketView.beltSpace)
        }
        .scrollIndicators(.never)
    }

    private func steps(_ address: String) -> some View {
        VStack(alignment: .leading, spacing: 14) {
            step("1", "Point a browser here", "In Firefox, open Settings → Network Settings, choose the manual proxy, and write \(address) for HTTP and HTTPS. For a Chrome window apart from yours, run this in Terminal.") {
                Button("Copy the Chrome command") { PocketView.copy("open -na \"Google Chrome\" --args --proxy-server=http://\(address) --user-data-dir=\"$TMPDIR/cometbelt-chrome\"") }.buttonStyle(Pill(tone: .back))
            }
            step("2", "Trust the certificate, for HTTPS", "Firefox keeps its own list, so there it stays out of the rest of the Mac: Settings → Certificates → Import. For Chrome and Safari, open the file in Keychain Access and set it to Always Trust.") {
                Button("Save certificate…", action: save).buttonStyle(Pill(tone: .back))
            }
            step("3", "Take it back when you are done", "Turn the proxy off in the browser. Delete “CometBelt on this Mac” from the certificates of Firefox or Keychain Access.") { EmptyView() }
        }
        .modifier(Card())
    }
    private func step(_ number: String, _ title: String, _ text: String, @ViewBuilder button: () -> some View) -> some View {
        HStack(alignment: .top, spacing: 12) {
            Text(number).font(.wide(12, .heavy)).frame(width: 26, height: 26).background(Palette.mistHover, in: .circle)
            VStack(alignment: .leading, spacing: 5) {
                Text(title).font(.system(size: 14, weight: .bold))
                Text(text).font(.system(size: 13, weight: .medium)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true)
                button()
            }
            Spacer(minLength: 0)
        }
    }

    private func toggle() {
        Task {
            do { if browser.port == nil { hunt.problem = nil; try await browser.start(for: hunt) } else { await browser.stop() } }
            catch { hunt.problem = "The proxy could not start: \(error.localizedDescription)" }
        }
    }
    private func save() {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "CometBelt.cer"
        panel.allowedContentTypes = [UTType(filenameExtension: "cer") ?? .data]
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do { try Authority.kept().certificate.write(to: url) } catch { hunt.problem = "The certificate could not be saved: \(error.localizedDescription)" }
    }
}

private struct HeldCard: View {
    let browser: Browser
    let held: Browser.Held

    private func binding(_ path: WritableKeyPath<Draft, String>) -> Binding<String> { Binding { held.draft[keyPath: path] } set: { new in browser.edit(held.id) { $0[keyPath: path] = new } } }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                Text(held.draft.method).font(.wide(13, .heavy))
                Field(hint: "https://", text: binding(\.address), isCode: true)
                Button("Drop") { withAnimation(.liquid) { browser.decide(held.id, sends: false) } }.buttonStyle(Pill(tone: .back))
                Button("Send") { withAnimation(.liquid) { browser.decide(held.id, sends: true) } }.buttonStyle(Pill(tone: .hot))
            }
            CodeText(binding(\.headers)).frame(height: 110)
            if !held.original.body.isEmpty { Divider(); CodeText(binding(\.body)).frame(height: 80) }
        }
        .modifier(Card())
    }
}

private struct Card: ViewModifier {
    func body(content: Content) -> some View { content.padding(18).background(Palette.mist, in: .rect(cornerRadius: 26, style: .continuous)) }
}

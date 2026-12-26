import Foundation
import Network
import Testing
@testable import CometBelt

/// A small site on this Mac that answers each path in its own way.
nonisolated final class Site: Sendable {
    typealias Answer = @Sendable (_ request: String, _ path: String) -> String
    let listener: NWListener
    nonisolated(unsafe) private(set) var requests: [String] = []
    var address: String { "http://127.0.0.1:\(listener.port!.rawValue)" }

    init(_ answer: @escaping Answer) async throws {
        let settings = NWParameters.tcp
        settings.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
        listener = try NWListener(using: settings)
        listener.newConnectionHandler = { connection in
            connection.start(queue: .main)
            self.read(connection, Data(), answer)
        }
        await withCheckedContinuation { done in
            listener.stateUpdateHandler = { if case .ready = $0 { done.resume() } }
            listener.start(queue: .main)
        }
    }
    private func read(_ connection: NWConnection, _ before: Data, _ answer: @escaping Answer) {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 65536) { data, _, isDone, _ in
            guard let data else { return connection.cancel() }
            let all = before + data, text = String(decoding: all, as: UTF8.self)
            let length = text.firstMatch(of: /(?i)content-length: (\d+)/).flatMap { Int($0.1) } ?? 0
            guard let end = text.range(of: "\r\n\r\n"), text[end.upperBound...].utf8.count >= length else { return self.read(connection, all, answer) }
            self.requests.append(text)
            connection.send(content: Data(answer(text, text.split(separator: " ").dropFirst().first.map(String.init) ?? "/").utf8), completion: .contentProcessed { _ in connection.cancel() })
        }
    }
    static func page(_ body: String, type: String = "text/html", status: String = "200 OK", headers: [String] = []) -> String {
        (["HTTP/1.1 \(status)", "Content-Type: \(type)", "Content-Length: \(body.utf8.count)", "Connection: close"] + headers).joined(separator: "\r\n") + "\r\n\r\n" + body
    }
}

/// A project with a real browser of its own, without a window.
final class Bench {
    let folder = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString), hunt: Hunt

    init(_ allowed: String = "127.0.0.1") {
        hunt = Hunt(store: Store(folder: folder), settings: UserDefaults(suiteName: UUID().uuidString)!)
        hunt.create(name: "Mine", allowed: allowed, denied: "")
        hunt.chrome.isHeadless = true
    }
    func open(_ name: String = "One", at address: String? = nil) async throws -> BrowserWindow { try await hunt.chrome.open(Account(name: name), at: address) }
    func close() async {
        hunt.chrome.quit()
        await Bench.wait { self.hunt.chrome.windows.isEmpty }
        try? FileManager.default.removeItem(at: folder)
    }
    static func wait(_ seconds: Double = 8, _ isTrue: () -> Bool) async { for _ in 0..<Int(seconds * 50) where !isTrue() { try? await Task.sleep(for: .milliseconds(20)) } }
}

@Suite(.serialized, .enabled(if: Engine.installed != nil)) struct BrowserTests {
    @Test func keepsWhatPagesDo() async throws {
        let site = try await Site { request, path in
            switch path {
            case "/": Site.page("<title>Home</title><a href='/next'>x</a><script>console.log('hi', {a: 1}); fetch('/api?x=1', {method: 'POST', body: 'a=b'})</script><img src=/dot.png>", headers: ["Set-Cookie: sid=abc; HttpOnly", "Set-Cookie: b=2"])
            case "/old": Site.page("", status: "302 Found", headers: ["Location: /"])
            default: Site.page(#"{"ok": true}"#, type: "application/json")
            }
        }
        let bench = Bench(), hunt = bench.hunt
        defer { site.listener.cancel() }
        let window = try await bench.open(at: site.address + "/old")
        await Bench.wait { hunt.exchanges.count >= 3 && !window.console.isEmpty }
        let api = try #require(hunt.exchanges.first { $0.path == "/api?x=1" })
        #expect(api.method == "POST" && api.requestBody == "a=b" && api.responseBody == #"{"ok": true}"# && api.status == 200 && api.account == window.id && api.isChanged == nil)
        #expect(api.requestHeaders.value("Cookie")?.contains("sid=abc") == true)
        #expect(hunt.exchanges.first { $0.path == "/old" }?.status == 302)
        let home = try #require(hunt.exchanges.first { $0.path == "/" })
        #expect(home.links.contains(site.address + "/next"))
        #expect(home.responseHeaders.filter { $0.name.lowercased() == "set-cookie" }.count == 2)
        #expect(!hunt.exchanges.contains { $0.path == "/dot.png" })
        #expect(window.console.first?.text == "hi Object")
        await Bench.wait { window.tab?.title == "Home" }
        #expect(window.tab?.title == "Home")
        #expect(try await window.evaluate("1 + 1") == .number(2))
        #expect(try await window.cookies(for: site.address).contains("sid=abc"))
        let script = try #require(window.scripts.first { $0.address == site.address + "/" })
        #expect(try await window.source(of: script).contains("console.log"))
        await bench.close()
    }

    @Test func rulesAndScriptsChangeThePage() async throws {
        let site = try await Site { request, path in
            switch path {
            case "/": Site.page("<script>window.inline = 'yes'</script><script src=/a.js></script>", headers: ["Content-Security-Policy: script-src 'self'"])
            case "/a.js": Site.page("window.file = 'original'", type: "text/javascript")
            default: Site.page("")
            }
        }
        let bench = Bench(), hunt = bench.hunt
        defer { site.listener.cancel() }
        hunt.change {
            $0.rules = [
                Rule(pattern: "*/", side: .answer, changes: [Rule.Change(kind: .removeHeader, name: "content-security-policy")]),
                Rule.replacing(site.address + "/a.js", with: "window.file = 'mine'"),
                Rule(side: .request, changes: [Rule.Change(kind: .setHeader, name: "X-Test", value: "1"), Rule.Change(kind: .setHeader, name: "Cookie", value: "who=me")])
            ]
            $0.snippets = [Snippet(source: "window.first = typeof window.inline")]
        }
        let window = try await bench.open(at: site.address + "/")
        await Bench.wait { hunt.exchanges.contains { $0.path == "/a.js" } }
        #expect(try await window.evaluate("[window.inline, window.file, window.first].join()") == "yes,mine,undefined")
        #expect(site.requests.first?.contains("X-Test: 1") == true && site.requests.first?.contains("Cookie: who=me") == true)
        // What is kept is what the site really said.
        let file = try #require(hunt.exchanges.first { $0.path == "/a.js" })
        #expect(file.responseBody == "window.file = 'original'" && file.isChanged == true && file.requestHeaders.value("X-Test") == "1")
        await bench.close()
    }

    @Test func holdsRequestsAndAnswers() async throws {
        let site = try await Site { _, path in Site.page(path == "/" ? "<p>page</p>" : "from " + path, type: path == "/" ? "text/html" : "text/plain") }
        let bench = Bench(), chrome = bench.hunt.chrome
        defer { site.listener.cancel() }
        let window = try await bench.open(at: site.address + "/")
        chrome.holdsRequests = true
        async let changed = window.evaluate("fetch('/a', {method: 'POST', body: 'x'}).then(r => r.text())")
        await Bench.wait { !chrome.held.isEmpty }
        chrome.edit(try #require(chrome.held.first).id) { $0.draft.address = site.address + "/b"; $0.draft.body = "longer" }
        chrome.decide(chrome.held[0].id, sends: true)
        #expect(try await changed == "from /b")
        #expect(site.requests.contains { $0.hasPrefix("POST /b") && $0.hasSuffix("longer") } && !site.requests.contains { $0.hasPrefix("POST /a") })
        async let away = window.evaluate("fetch('/a').then(() => 'sent', () => 'stopped')")
        await Bench.wait { !chrome.held.isEmpty }
        chrome.edit(try #require(chrome.held.first).id) { $0.draft.address = "http://localhost:\(site.listener.port!.rawValue)/" }
        chrome.decide(chrome.held[0].id, sends: true)
        #expect(try await away == "stopped")
        #expect(bench.hunt.problem == "localhost is out of scope, so nothing was sent")
        (chrome.holdsRequests, chrome.holdsAnswers) = (false, true)
        async let answer = window.evaluate("fetch('/c').then(async r => r.status + await r.text())")
        await Bench.wait { !chrome.held.isEmpty }
        chrome.edit(try #require(chrome.held.first).id) { $0.status = "403"; $0.draft.body = "no" }
        chrome.decide(chrome.held[0].id, sends: true)
        #expect(try await answer == "403no")
        await bench.close()
    }

    @Test func leavesTheRestAlone() async throws {
        let site = try await Site { _, path in Site.page("<script>window.x = 1; console.log('secret')</script>") }
        let bench = Bench("example.com"), hunt = bench.hunt
        defer { site.listener.cancel() }
        hunt.change { $0.rules = [Rule(side: .request, changes: [Rule.Change(kind: .block)])]; $0.snippets = [Snippet(source: "window.mine = 1")] }
        var said = 0
        hunt.chrome.setProbe("test", "send(1)") { _, _, _ in said += 1 }
        hunt.chrome.holdsRequests = true
        let window = try await bench.open(at: site.address + "/")
        try await Task.sleep(for: .milliseconds(600))
        #expect(site.requests.count >= 1 && hunt.exchanges.isEmpty && hunt.chrome.held.isEmpty && window.console.isEmpty && window.scripts.isEmpty && said == 0)
        await #expect(throws: SendError.outOfScope("127.0.0.1")) { try await window.evaluate("1") }
        await #expect(throws: SendError.outOfScope("127.0.0.1")) { try await window.cookies(for: site.address) }
        await bench.close()
    }

    @Test func probesTellAndSocketsAreKept() async throws {
        let tcp = NWParameters.tcp
        tcp.defaultProtocolStack.applicationProtocols.insert(NWProtocolWebSocket.Options(), at: 0)
        let echo = try NWListener(using: tcp)
        echo.newConnectionHandler = { connection in
            connection.start(queue: .main)
            connection.receiveMessage { data, context, _, _ in connection.send(content: data, contentContext: context ?? .defaultMessage, completion: .idempotent) }
        }
        await withCheckedContinuation { done in
            echo.stateUpdateHandler = { if case .ready = $0 { done.resume() } }
            echo.start(queue: .main)
        }
        let port = echo.port!.rawValue
        let site = try await Site { _, _ in Site.page("<script>window.found = typeof __cometbelt_test; const s = new WebSocket('ws://127.0.0.1:\(port)/ws'); s.onopen = () => s.send('ping')</script>") }
        let bench = Bench(), hunt = bench.hunt
        defer { site.listener.cancel(); echo.cancel() }
        var heard: [JSON] = []
        hunt.chrome.setProbe("test", "send({at: location.pathname})") { value, tab, _ in if tab != nil { heard.append(value) } }
        let window = try await bench.open(at: site.address + "/p")
        await Bench.wait { hunt.exchanges.contains { $0.frames?.count == 2 } && !heard.isEmpty }
        #expect(heard == [["at": "/p"]])
        #expect(try await window.evaluate("window.found") == "undefined")
        #expect(hunt.exchanges.first { $0.frames != nil }?.frames?.map(\.text) == ["ping", "ping"])
        await bench.close()
    }

    @Test func scriptsChangedInAHurryDontStay() async throws {
        let site = try await Site { _, _ in Site.page("<p>page</p>") }
        let bench = Bench(), hunt = bench.hunt
        defer { site.listener.cancel() }
        let window = try await bench.open(at: site.address + "/")
        for number in 1...5 {
            hunt.change { $0.snippets = [Snippet(source: "(window.ran ??= []).push(\(number))")] }
            hunt.chrome.refresh()
        }
        try await Task.sleep(for: .milliseconds(300))
        try await window.go(to: site.address + "/again")
        #expect(try await window.evaluate("window.ran") == [5])
        await bench.close()
    }

    @Test func aWorkerIsHeardOnceAndTheAppLeavesNoScripts() async throws {
        let site = try await Site { _, path in
            path == "/worker.js"
                ? Site.page("onmessage = (event) => event.waitUntil(fetch('/from-worker').then((answer) => answer.text()).then((text) => event.source.postMessage(text)))", type: "text/javascript")
                : Site.page(path == "/from-worker" ? "done" : """
                <script>
                  const ready = navigator.serviceWorker.register("/worker.js").then(() => navigator.serviceWorker.ready);
                  window.ask = async () => { const { active } = await ready; const answer = new Promise((done) => navigator.serviceWorker.onmessage = (event) => done(event.data)); active.postMessage(1); return answer; };
                </script>
                """)
        }
        let bench = Bench(), hunt = bench.hunt
        defer { site.listener.cancel() }
        hunt.chrome.setProbe("test", "send(1)")
        let window = try await bench.open(at: site.address + "/")
        #expect(try await window.evaluate("ask()") == "done")
        // Each new page tells again about the worker that is already known.
        for number in 2...3 {
            try await window.cdp.call("Target.createTarget", ["url": .text(site.address + "/\(number)")])
            await Bench.wait { window.tabs.count == number && window.tab?.address == site.address + "/\(number)" }
            #expect(try await window.evaluate("ask()") == "done")
        }
        await Bench.wait { hunt.exchanges.count { $0.path == "/from-worker" } >= 3 }
        try await Task.sleep(for: .milliseconds(500))
        #expect(site.requests.count { $0.hasPrefix("GET /from-worker") } == 3)
        #expect(hunt.exchanges.count { $0.path == "/from-worker" } == 3)
        #expect(window.scripts.count { $0.address.hasSuffix("/worker.js") } == 1)
        // The page has one script, and what the app runs in it is not one more.
        let tab = try #require(window.tab)
        #expect(window.scripts.filter { $0.tab == tab.id && !$0.address.hasSuffix("/worker.js") }.map(\.address) == [tab.address])
        await bench.close()
    }

    @Test func patternsTakeStars() {
        #expect(Rule.matches("", "https://a.b/") && Rule.matches("*/x*", "https://a.b/x?1") && Rule.matches("https://a.b/*.js", "https://a.b/c/d.js"))
        #expect(!Rule.matches("https://a.b/", "https://a.b/c") && !Rule.matches("*.js", "https://a.b/c.json") && !Rule.matches("ab*ba", "aba"))
    }
}

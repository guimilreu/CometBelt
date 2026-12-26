import Foundation
import Testing
@testable import CometBelt

@Suite(.serialized, .enabled(if: Engine.installed != nil)) struct StorageTests {
    private nonisolated static let page = """
    <iframe src=/frame></iframe><script>
      window.log = [];
      const say = (name) => function (event) { log.push([name, this === window, event.data?.n ?? event.data, event.currentTarget === window].join()); };
      const removed = say("removed"), object = { handleEvent(event) { log.push(["object", this === object, event.data?.n].join()); } };
      addEventListener("message", removed);
      window.addEventListener("message", object);
      window.addEventListener("message", object);
      addEventListener("message", say("once"), { once: true });
      addEventListener("message", (event) => { if (event.origin === location.origin) log.push("checked"); });
      window.onmessage = say("on");
      removeEventListener("message", removed);
      const stop = new AbortController();
      addEventListener("message", say("aborted"), { signal: stop.signal });
      stop.abort();
      addEventListener("message", (event) => { if (event.data?.n === 2) event.stopImmediatePropagation(); }, true);
      try { addEventListener("message", 5); } catch (error) { log.push(error.name); }
      log.push(typeof onmessage, addEventListener.name, String(addEventListener.length), /\\[native code\\]/.test(addEventListener) + "", Object.keys(window).filter((one) => one.includes("comet")).join());
      window.dispatchEvent(new MessageEvent("message", { data: "made up" }));
    </script>
    """
    private nonisolated static let frame = #"<script>onload = () => { parent.postMessage({ n: 1, when: new Date(0), map: new Map([["a", 1n]]), bytes: new Uint8Array(3), half: "\ud800" }, "*"); parent.postMessage({ n: 2 }, "*"); parent.postMessage({ n: 3, end: true }, "*"); }</script>"#

    @Test func messagesAreSeenAndThePageIsTheSame() async throws {
        let site = try await Site { _, path in Site.page(path == "/frame" ? Self.frame : path == "/" ? Self.page : "") }
        let bench = Bench(), hunt = bench.hunt, desk = MessageDesk()
        defer { site.listener.cancel() }
        let window = try await bench.open(at: site.address + "/")
        let read = "new Promise((done) => { const look = () => log.some((one) => one.startsWith('on,true,3')) ? done(log.join('\\n')) : setTimeout(look, 20); look(); })"
        let before = try await window.evaluate(read).string
        #expect(desk.log(of: hunt.project?.id) == MessageLog())
        desk.start(hunt.chrome)
        try await Task.sleep(for: .milliseconds(300))
        try await window.go(to: site.address + "/")
        let after = try await window.evaluate(read).string
        #expect(before == after && before?.contains("object,true,1") == true && before?.contains("removed") == false)
        await Bench.wait { desk.log(of: hunt.project?.id).messages.count >= 3 }
        let log = desk.log(of: hunt.project?.id)
        // The one that a listener of the page stopped is here too, and the one that the page made up is not.
        #expect(log.messages.count == 3 && log.messages.allSatisfy { $0.origin == site.address && $0.page == site.address + "/" })
        let data = try #require(log.messages.first.flatMap { JSON(data: Data($0.data.utf8)) })
        #expect(data == ["n": 1, "when": "1970-01-01T00:00:00.000Z", "map": ["(Map)": [["a", "1n"]]], "bytes": "(Uint8Array, 3 bytes)", "half": "\u{FFFD}"])
        #expect(log.listeners.contains { $0.source.contains("location.origin") && $0.mentionsOrigin == true })
        #expect(log.listeners.contains { $0.source.hasPrefix("handleEvent") && $0.mentionsOrigin == false })
        desk.stop(hunt.chrome)
        await bench.close()
    }

    @Test func messagesHaveLimits() {
        let scope = Scope(allowed: ["a.com"])
        var log = MessageLog()
        log.take(["kind": "message", "page": "https://b.com/", "origin": "x", "data": "1"], scope: scope)
        log.take(["kind": "message", "page": "https://a.com/", "data": 5], scope: scope)
        #expect(log == MessageLog())
        for index in 0..<(MessageLog.messageLimit + 20) { log.take(["kind": "message", "page": "https://a.com/", "origin": "x", "data": .text("\(index)")], scope: scope) }
        #expect(log.messages.count == MessageLog.messageLimit && log.messages.last?.data == "\(MessageLog.messageLimit + 19)")
        for _ in 0..<2 { log.take(["kind": "listener", "page": "https://a.com/", "source": "f", "mentionsOrigin": .null], scope: scope) }
        #expect(log.listeners.count == 1 && log.listeners[0].mentionsOrigin == nil)
    }

    private func storage(_ bench: Bench, _ window: BrowserWindow) throws -> PageStorage {
        let tab = try #require(window.tab), project = try #require(bench.hunt.project)
        return try #require(PageStorage(window, tab, scope: project.scope))
    }

    @Test func cookiesChangeForTheServerToo() async throws {
        let site = try await Site { _, path in Site.page("", headers: path == "/" ? ["Set-Cookie: sid=abc; HttpOnly; SameSite=Lax", "Set-Cookie: deep=1; Path=/admin; Max-Age=9000"] : []) }
        let bench = Bench()
        defer { site.listener.cancel() }
        let window = try await bench.open(at: site.address + "/")
        await Bench.wait { window.tab?.address == site.address + "/" }
        let storage = try storage(bench, window)
        // From another site, in the same browser.
        try await window.cdp.call("Network.setCookie", ["name": "other", "value": "1", "url": "https://example.com/"], session: storage.tab.session)
        let cookies = try await storage.cookies()
        #expect(cookies.map(\.name) == ["deep", "sid"])
        #expect(cookies[0].path == "/admin" && cookies[0].expires != nil)
        var sid = cookies[1]
        #expect(sid.isHTTPOnly && sid.sameSite == "Lax" && sid.expires == nil && sid.value == "abc" && sid.domain == "127.0.0.1")
        sid.value = "changed"
        try await storage.save(sid, replacing: cookies[1])
        var new = Cookie(name: "mine", value: "2", domain: "127.0.0.1")
        try await storage.save(new)
        let first = new
        new.name = "renamed"
        try await storage.save(new, replacing: first)
        _ = try await window.evaluate("fetch('/one').then((answer) => answer.text())")
        let sent = try #require(site.requests.last { $0.hasPrefix("GET /one") })
        #expect(sent.contains("sid=changed") && sent.contains("renamed=2") && !sent.contains("mine=2"))
        #expect(try await window.evaluate("document.cookie") == "renamed=2")
        #expect(try await storage.cookies().first { $0.name == "sid" }?.isHTTPOnly == true)
        try await storage.delete(sid)
        _ = try await window.evaluate("fetch('/two').then((answer) => answer.text())")
        #expect(site.requests.last { $0.hasPrefix("GET /two") }?.contains("sid=") == false)
        #expect(try await storage.cookies().map(\.name) == ["deep", "renamed"])
        await #expect(throws: SendError.outOfScope("example.com")) { try await storage.save(Cookie(name: "a", domain: "example.com")) }
        await bench.close()
    }

    @Test func valuesAndDatabasesAreRead() async throws {
        let site = try await Site { _, path in
            path == "/worker.js" ? Site.page("", type: "text/javascript") : Site.page("""
            <script>
              localStorage.setItem("token", "it's \\"mine\\"");
              localStorage.setItem("broken", "\\ud800");
              const ask = indexedDB.open("shop", 3);
              ask.onupgradeneeded = () => {
                const people = ask.result.createObjectStore("people", { keyPath: "id" });
                for (let id = 1; id <= 60; id++) people.add({ id, name: "Person " + id, born: new Date(0) });
                ask.result.createObjectStore("empty");
              };
              window.ready = new Promise((done) => ask.onsuccess = done)
                .then(() => navigator.serviceWorker.register("/worker.js"))
                .then(() => caches.open("files")).then((one) => one.put("/kept", new Response("x"))).then(() => "ready");
            </script>
            """)
        }
        let bench = Bench()
        defer { site.listener.cancel() }
        let window = try await bench.open(at: site.address + "/")
        #expect(try await window.evaluate("window.ready") == "ready")
        await Bench.wait { window.tab?.address == site.address + "/" }
        let storage = try storage(bench, window)

        #expect(try await storage.items(.local) == [StoredItem(key: "broken", value: "\u{FFFD}", isWhole: false), StoredItem(key: "token", value: #"it's "mine""#)])
        try await storage.save(StoredItem(key: "new\n\"key\"", value: "línea </script> \u{2028}"), replacing: "token", in: .local)
        #expect(try await window.evaluate(#"localStorage.getItem("new\n\"key\"")"#) == "línea </script> \u{2028}")
        try await storage.delete("broken", in: .local)
        #expect(try await storage.items(.local).map(\.key) == ["new\n\"key\""])
        try await storage.save(StoredItem(key: "a", value: "1"), in: .session)
        #expect(try await storage.items(.session) == [StoredItem(key: "a", value: "1")])
        try await storage.clear(.local)
        #expect(try await window.evaluate("[localStorage.length, sessionStorage.length].join()") == "0,1")

        #expect(try await storage.databases() == [StoredDatabase(name: "shop", version: 3, stores: [.init(name: "empty", count: 0), .init(name: "people", count: 60)], problem: nil)])
        let rest = try await storage.records(of: "people", in: "shop", from: 50)
        #expect(rest.count == 60 && rest.items.count == 10 && rest.items.first?.key == "51")
        #expect(rest.items.first.flatMap { JSON(data: Data($0.value.utf8)) } == ["id": 51, "name": "Person 51", "born": "1970-01-01T00:00:00.000Z"])
        #expect(try await storage.records(of: "people", in: "shop", from: 0).items.count == StoredRecords.size)
        #expect(try await storage.records(of: "empty", in: "shop", from: 0) == StoredRecords(count: 0, items: []))
        // Looking at a database that is not there doesn't make it.
        await #expect(throws: CDP.Failure.self) { try await storage.records(of: "x", in: "gone", from: 0) }
        #expect(try await storage.databases().map(\.name) == ["shop"])

        let worker = try #require(try await storage.workers().first)
        #expect(worker.address == site.address + "/worker.js" && worker.scope == site.address + "/")
        try await storage.unregister(worker)
        #expect(try await storage.workers().isEmpty)
        #expect(try await storage.caches() == [StoredCache(name: "files", count: 1, addresses: ["GET \(site.address)/kept"])])
        await bench.close()
    }

    @Test func nothingIsReadOutOfScope() async throws {
        let site = try await Site { _, _ in Site.page("<script>localStorage.setItem('a', '1'); addEventListener('message', () => {}); postMessage('hi', '*'); window.native = Object.getOwnPropertyDescriptor(EventTarget.prototype, 'addEventListener').value.name</script>", headers: ["Set-Cookie: a=1"]) }
        let bench = Bench(), hunt = bench.hunt, desk = MessageDesk()
        defer { site.listener.cancel() }
        desk.start(hunt.chrome)
        let window = try await bench.open(at: site.address + "/")
        await Bench.wait { !desk.log(of: hunt.project?.id).messages.isEmpty }
        let old = try storage(bench, window), seen = desk.log(of: hunt.project?.id)
        let away = "http://localhost:\(site.listener.port!.rawValue)/"
        try await window.go(to: away)
        await Bench.wait { window.tab?.address == away }
        let tab = try #require(window.tab)
        #expect(PageStorage(window, tab, scope: Scope(allowed: ["127.0.0.1"])) == nil)
        // One made before the page left must not read the new site either.
        await #expect(throws: SendError.outOfScope("localhost")) { try await old.cookies() }
        await #expect(throws: SendError.outOfScope("localhost")) { try await old.items(.local) }
        await #expect(throws: SendError.outOfScope("localhost")) { try await old.databases() }
        await #expect(throws: SendError.outOfScope("localhost")) { try await old.clear(.local) }
        // Also when the new site is in scope.
        hunt.edit(name: "Mine", allowed: "127.0.0.1 localhost", denied: "")
        await #expect(throws: CDP.Failure.refused("Error: the page went to another site")) { try await old.items(.local) }
        #expect(desk.log(of: hunt.project?.id) == seen)
        #expect(try await window.evaluate("localStorage.getItem('a')") == "1")
        await bench.close()
    }

    @Test func cookiesReachTheRightHosts() {
        #expect(Cookie(domain: ".a.com").reaches("a.com") && Cookie(domain: ".a.com").reaches("x.a.com") && Cookie(domain: "a.com").reaches("A.com"))
        #expect(!Cookie(domain: "a.com").reaches("x.a.com") && !Cookie(domain: ".a.com").reaches("ba.com") && !Cookie(domain: "x.a.com").reaches("a.com"))
        #expect(["PHPSESSID", "connect.sid", "csrf_token", "apiKey"].allSatisfy(PageStorage.isPrivate) && !["theme", "inside", "lang"].contains(where: PageStorage.isPrivate))
    }
}

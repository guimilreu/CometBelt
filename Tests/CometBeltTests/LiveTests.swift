import Foundation
import Testing
@testable import CometBelt

/// The accounts and the ready rules, with a real browser.
@Suite(.serialized, .enabled(if: Engine.installed != nil)) struct LiveTests {
    @Test func accountsComeAndGo() async throws {
        let site = try await Site { _, _ in Site.page("<title>Home</title>") }
        let bench = Bench(), hunt = bench.hunt
        defer { site.listener.cancel() }
        let first = hunt.addAccount(), second = hunt.addAccount()
        #expect([first.name, second.name] == ["Account A", "Account B"])
        hunt.rename(first.id, to: "  Admin ")
        hunt.rename(second.id, to: "  ")
        #expect(hunt.project?.accounts.map(\.name) == ["Admin", "Account B"])
        #expect(hunt.addAccount().name == "Account A")

        for account in [first, second] { try await hunt.chrome.open(account, at: site.address + "/") }
        let profile = hunt.profile(of: first)
        #expect(hunt.window?.id == second.id && FileManager.default.fileExists(atPath: profile.path))
        let trashed = await hunt.remove(first)
        defer { if let trashed { try? FileManager.default.removeItem(at: trashed) } }
        #expect(trashed != nil && hunt.problem == nil)
        #expect(hunt.chrome.windows.map(\.id) == [second.id] && hunt.project?.accounts.contains { $0.id == first.id } == false)
        try await Task.sleep(for: .milliseconds(500))
        #expect(!FileManager.default.fileExists(atPath: profile.path) && FileManager.default.fileExists(atPath: hunt.profile(of: second).path))
        // Without a window there is nothing to close or keep.
        #expect(await hunt.remove(try #require(hunt.project?.accounts.last)) == nil)
        await bench.close()
    }

    @Test func startingRulesActOnPages() async throws {
        let api = try await Site { request, path in Site.page(request.contains("iPhone") ? "phone" : "computer", type: "text/plain", headers: path == "/hidden" ? ["X-Secret: 1"] : []) }
        let site = try await Site { _, _ in Site.page("<script>window.inline = 'ran'</script>", headers: ["Content-Security-Policy: script-src 'none'", "X-Frame-Options: DENY"]) }
        let bench = Bench(), hunt = bench.hunt
        defer { site.listener.cancel(); api.listener.cancel() }
        let window = try await bench.open(at: site.address + "/")
        func read(_ path: String, _ options: String = "{}") async throws -> String? {
            try await window.evaluate("fetch('\(api.address)\(path)', \(options)).then(async r => await r.text() + (r.headers.get('X-Secret') ?? ''), () => 'closed')").string
        }
        #expect(try await window.evaluate("typeof window.inline") == "undefined")
        #expect(try await read("/") == "closed")
        let starts = Rule.starts
        func use(_ name: String) throws { let rule = try #require(starts.first { $0.name == name }); hunt.change { $0.rules.append(rule) } }

        try use("Allow any origin")
        #expect(try await read("/hidden") == "computer1")
        #expect(try await read("/", "{method: 'PUT', headers: {Authorization: 'x', 'X-Mine': '1'}}") == "computer")
        try use("Change the User-Agent")
        #expect(try await read("/") == "phone")
        try use("Block an address")
        let before = api.requests.count
        #expect(try await read("/analytics.js") == "closed" && api.requests.count == before)
        try use("Remove the CSP")
        try use("Remove a security header")
        try await window.go(to: site.address + "/again")
        await Bench.wait { window.tab?.address.hasSuffix("/again") == true }
        #expect(try await window.evaluate("window.inline") == "ran")
        #expect(try await window.evaluate("fetch('/').then(r => r.headers.get('X-Frame-Options') ?? 'none')") == "none")
        await bench.close()
    }

    @Test func turningARuleKeepsWhatFits() {
        var rule = Rule(side: .answer, changes: [Rule.Change(kind: .setStatus, value: "500"), Rule.Change(kind: .removeHeader, name: "X")])
        rule.turn(to: .request)
        #expect(rule.changes.map(\.kind) == [.removeHeader])
        rule.changes = [Rule.Change(kind: .block)]
        rule.turn(to: .answer)
        #expect(rule.changes.map(\.kind) == [.setHeader])
    }

    @Test func scriptsChangeWhileAPageIsOpen() async throws {
        let site = try await Site { _, _ in Site.page("<p>page</p>") }
        let bench = Bench(), hunt = bench.hunt
        defer { site.listener.cancel() }
        let window = try await bench.open(at: site.address + "/")
        func seen(at path: String) async throws -> JSON {
            hunt.chrome.refresh()
            // The answers of the browser say which scripts to take out next time.
            try await Task.sleep(for: .milliseconds(300))
            try await window.go(to: site.address + path)
            return try await window.evaluate("window.mine ?? 'nothing'")
        }
        hunt.change { $0.snippets = [Snippet(source: "window.mine = 'one'")] }
        #expect(try await seen(at: "/1") == "one")
        hunt.change { $0.snippets[0].source = "window.mine = 'two'" }
        #expect(try await seen(at: "/2") == "two")
        hunt.change { $0.snippets[0].isOn = false }
        #expect(try await seen(at: "/3") == "nothing")
        await bench.close()
    }
}

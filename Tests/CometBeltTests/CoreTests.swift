import Foundation
import Network
import Testing
@testable import CometBelt

struct CoreTests {
    @Test func scopeOnlyTakesWhatTheRulesSay() {
        let scope = Scope(allowed: Scope.parse("https://Example.com/path, *.example.com\nlab.test:8080"), denied: Scope.parse("admin.example.com"))
        #expect(scope.allowed == ["example.com", "*.example.com", "lab.test"])
        for host in ["example.com", "shop.example.com", "a.b.example.com", "SHOP.example.com", "lab.test"] { #expect(scope.contains(host), "\(host)") }
        for host in ["", "admin.example.com", "notexample.com", "example.com.other.test", "sub.lab.test", ".example.com"] { #expect(!scope.contains(host), "\(host)") }
        #expect(!Scope(allowed: ["*.example.com"]).contains("example.com"))
        #expect(Scope.parse("* *.") == [])
        #expect(!scope.contains(URL(string: "ftp://example.com/")!))
        #expect(!scope.contains(URL(string: "https://example.com@other.test/")!))
    }

    @Test func linksStayInScope() {
        let scope = Scope(allowed: ["example.com"]), page = URL(string: "https://example.com/a/b")!
        let html = #"<a href="/one">1</a> <a href='two?x=1&amp;y=2#part'>2</a> <a href="/one#again">1</a> <img src="https://other.test/x.png"> <a href="mailto:a@example.com">m</a>"#
        #expect(Links.find(in: html, headers: [Header(name: "content-type", value: "text/html")], from: page, scope: scope) == ["https://example.com/one", "https://example.com/a/two?x=1&y=2"])
        #expect(Links.find(in: html, headers: [Header(name: "Content-Type", value: "text/plain")], from: page, scope: scope) == [])
        #expect(Links.find(in: "", headers: [Header(name: "Location", value: "/next")], from: page, scope: scope) == ["https://example.com/next"])
    }

    @Test func reportsHideSecrets() {
        let text = """
            Authorization: Bearer abc123
            Cookie: id=abc123
            X-Api-Key: abc123
            Accept: text/html
            {"password": "abc123", "accessToken":"abc\\"123", "name": "Ana"}
            user=ana&password=abc123&page=2
            https://example.com/?api_key=abc123
            eyJhbGciOiJIUzI1NiJ9.eyJhYmMxMjMiOjF9.abc123
            """
        let hidden = Secrets.hide(text)
        #expect(!hidden.contains("abc"))
        #expect(!hidden.contains("eyJ"))
        for kept in ["Accept: text/html", #""name": "Ana""#, "user=ana&", "&page=2"] { #expect(hidden.contains(kept), "\(kept)") }
    }

    @Test func reportHasOnlyWhatIsReady() {
        var project = Project.example()
        project.exchanges[0].responseBody = "```\n# not a title"
        project.findings[0].proofs = [project.exchanges[0].id]
        let text = Report.markdown(project)
        #expect(text.contains("## The old store is still online"))
        #expect(!text.contains("Help center has no contact"))
        #expect(text.contains("````http"))
    }

    @Test func whereComesFromEveryProof() throws {
        let hunt = Hunt(store: Store(folder: FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)), settings: UserDefaults(suiteName: UUID().uuidString)!)
        defer { hunt.delete() }
        hunt.create(name: "Mine", allowed: "a.com", denied: "")
        let steps = [Recording.Step(kind: .open, label: "https://app.a.com/x?y=1"), Recording.Step(kind: .click, label: "https://not-opened.com/")]
        let recording = Recording(title: "Steps", steps: steps), evidence = Evidence(title: "Message", host: "b.a.com", text: "x"), nowhere = Evidence(title: "Hash", text: "x")
        hunt.add { $0.recordings.append(recording); $0.evidence += [evidence, nowhere] }
        hunt.addFinding(proof: recording.id)
        let finding = try #require(hunt.finding)
        func place() throws -> String? { Report.markdown(try #require(hunt.findings.first { $0.id == finding }), in: try #require(hunt.project)).split(separator: "\n").first { $0.hasPrefix("- **Where:**") }.map(String.init) }
        #expect(try place() == "- **Where:** app.a.com")
        hunt.toggle(evidence.id, in: finding)
        hunt.toggle(nowhere.id, in: finding)
        #expect(try place() == "- **Where:** app.a.com, b.a.com")
        // The map counts the finding in the same sites.
        hunt.edit(name: "Mine", allowed: "a.com app.a.com b.a.com", denied: "")
        #expect(hunt.sites.filter { $0.findings == 1 }.map(\.host).sorted() == ["app.a.com", "b.a.com"] && hunt.sites.count == 3)
        hunt.openProof(recording.id)
        #expect(hunt.pocket == .browser && hunt.recording == recording.id)
    }

    @Test func decoderReadsAndWrites() {
        func read(_ text: String) -> [String: String] { Dictionary(uniqueKeysWithValues: Decoder.read(text).map { ($0.name, $0.text) }) }
        #expect(read("aGVsbG8gd29ybGQ=")["From Base64"] == "hello world")
        #expect(read("68 65 6c 6c 6f")["From hex"] == "hello")
        #expect(read("a%20b%3Fc")["From URL"] == "a b?c")
        #expect(read("1700000000")["From Unix time"] == "2023-11-14T22:13:20Z")
        #expect(read("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.x").keys.contains { $0.hasPrefix("Token (JWT)") })
        #expect(read("").isEmpty)
        #expect(read("é😀 plain")["From hex"] == nil)
        let written = Dictionary(uniqueKeysWithValues: Decoder.write("a b?é").map { ($0.name, $0.text) })
        #expect(written["To URL"] == "a%20b%3F%C3%A9")
        #expect(written["To hex"] == "6120623fc3a9")
        #expect(Decoder.write("abc").last?.text == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    }

    @Test func timelineShrinksBreaksAndLongProjects() {
        let start = Date(timeIntervalSince1970: 1_700_000_400)
        #expect(Timeline([]).ends.count == 12)
        let day = Timeline([start, start.addingTimeInterval(86400)])
        #expect(day.ends.count == 12)
        #expect(day.index(of: start) == 8)
        #expect(day.index(of: start.addingTimeInterval(86400)) == 11)
        let year = Timeline((0..<3000).map { start.addingTimeInterval(Double($0) * 10_000) })
        #expect(year.ends.count <= 60)
        #expect(year.activity.allSatisfy { (0...1).contains($0) })
    }

    @Test func harBringsOnlyWhatIsInScope() throws {
        let har = #"""
            {"log": {"entries": [
              {"startedDateTime": "2026-01-02T03:04:05.678Z", "time": 12.6, "request": {"method": "POST", "url": "https://example.com/a", "headers": [{"name": ":method", "value": "POST"}, {"name": "Accept", "value": "*/*"}], "postData": {"text": "x=1"}}, "response": {"status": 200, "headers": [{"name": "content-type", "value": "text/html"}], "content": {"text": "PGEgaHJlZj0iL2IiPmI8L2E+", "encoding": "base64", "mimeType": "text/html"}}},
              {"startedDateTime": "2026-01-02T03:04:05Z", "time": 1, "request": {"method": "GET", "url": "https://other.test/", "headers": []}, "response": {"status": 200, "headers": []}}
            ]}}
            """#
        let read = try Archive.read(Data(har.utf8), scope: Scope(allowed: ["example.com"]))
        let one = try #require(read.first)
        #expect(read.count == 1)
        #expect(one.requestHeaders == [Header(name: "Accept", value: "*/*")])
        #expect(one.requestBody == "x=1" && one.milliseconds == 12 && one.links == ["https://example.com/b"])
        #expect(abs(one.date.timeIntervalSince1970 - 1_767_323_045.678) < 0.01)
        #expect(throws: (any Error).self) { try Archive.read(Data("{}".utf8), scope: Scope(allowed: ["example.com"])) }
    }

    @Test func projectsAreKeptPrivateOnDisk() throws {
        let store = Store(folder: FileManager.default.temporaryDirectory.appending(path: UUID().uuidString))
        defer { try? FileManager.default.removeItem(at: store.folder) }
        let project = Project(name: "One", scope: Scope(allowed: ["example.com"]), exchanges: [Exchange(url: "https://example.com/")])
        try store.save(project)
        #expect(store.load() == [project])
        let file = store.folder.appending(path: "\(project.id.uuidString).json").path
        #expect(try FileManager.default.attributesOfItem(atPath: file)[.posixPermissions] as? Int == 0o600)
    }
}

/// Real requests, to a small server on this Mac.
@Suite(.serialized) struct ClientTests {
    nonisolated final class Server: Sendable {
        let listener: NWListener
        nonisolated(unsafe) private(set) var requests: [String] = []

        init(_ answer: String) async throws {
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
        /// The body may come after the headers, in a piece of its own.
        private func read(_ connection: NWConnection, _ before: Data, _ answer: String) {
            connection.receive(minimumIncompleteLength: 1, maximumLength: 65536) { data, _, _, _ in
                let all = before + (data ?? Data()), text = String(decoding: all, as: UTF8.self)
                let length = text.firstMatch(of: /(?i)content-length: (\d+)/).flatMap { Int($0.1) } ?? 0
                guard let end = text.range(of: "\r\n\r\n"), text[end.upperBound...].utf8.count >= length else { return self.read(connection, all, answer) }
                self.requests.append(text)
                connection.send(content: Data(answer.utf8), completion: .contentProcessed { _ in connection.cancel() })
            }
        }
        var address: String { "http://127.0.0.1:\(listener.port!.rawValue)" }
    }
    private let scope = Scope(allowed: ["127.0.0.1"])

    @Test func sendsAndReads() async throws {
        let body = #"<a href="/next">next</a>"#
        let server = try await Server("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: \(body.utf8.count)\r\nSet-Cookie: a=1\r\nConnection: close\r\n\r\n\(body)")
        defer { server.listener.cancel() }
        let got = try await Client.send(method: "PUT", address: server.address + "/x?y=1", headers: [Header(name: "X-Test", value: "yes")], body: "hello", scope: scope)
        #expect(got.status == 200 && got.responseBody == body && got.path == "/x?y=1")
        #expect(got.links == [server.address + "/next"])
        let sent = try #require(server.requests.first)
        #expect(sent.hasPrefix("PUT /x?y=1 HTTP/1.1") && sent.contains("X-Test: yes") && sent.hasSuffix("hello"))
        // Cookies are never sent back by themselves.
        _ = try await Client.send(method: "GET", address: server.address, headers: [], body: "", scope: scope)
        #expect(!server.requests[1].lowercased().contains("cookie:"))
    }

    @Test func redirectsAreShownAndNotFollowed() async throws {
        let server = try await Server("HTTP/1.1 302 Found\r\nLocation: /other\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        defer { server.listener.cancel() }
        let got = try await Client.send(method: "GET", address: server.address, headers: [], body: "", scope: scope)
        #expect(got.status == 302 && got.links == [server.address + "/other"])
        #expect(server.requests.count == 1)
    }

    @Test func nothingLeavesTheScope() async throws {
        let server = try await Server("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        defer { server.listener.cancel() }
        await #expect(throws: SendError.outOfScope("127.0.0.1")) { try await Client.send(method: "GET", address: server.address, headers: [], body: "", scope: Scope(allowed: ["example.com"])) }
        await #expect(throws: SendError.badAddress) { try await Client.send(method: "GET", address: "", headers: [], body: "", scope: scope) }
        #expect(server.requests.isEmpty)
    }
}

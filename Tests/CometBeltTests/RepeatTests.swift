import Foundation
import Network
import Testing
@testable import CometBelt

@Suite(.serialized) struct RepeatTests {
    private func hunt(_ allowed: String = "127.0.0.1") -> Hunt {
        let hunt = Hunt(store: Store(folder: FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)), settings: UserDefaults(suiteName: UUID().uuidString)!)
        hunt.create(name: "Mine", allowed: allowed, denied: "")
        return hunt
    }

    @Test func eachValueGoesTheWayItsPlaceAsks() throws {
        let odd = #"a"b&c=1 {{who}}"#, variables = [Variable(name: "who", value: "me")]
        var draft = Draft(method: "POST", address: "https://a.b/{{who}}/{{ value }}", headers: "X-Id: {{value}}\nContent-Type: application/json", body: #"{"id": "{{value}}"}"#)
        let json = try #require(try Repeat.requests(draft, [odd], isEscaped: true, variables: variables).first)
        #expect(json.address == "https://a.b/me/a%22b%26c%3D1%20%7B%7Bwho%7D%7D" && json.headers.hasPrefix("X-Id: " + odd))
        #expect(JSON(data: Data(json.body.utf8)) == ["id": .text(odd)])
        (draft.headers, draft.body) = ("Content-Type: application/x-www-form-urlencoded", "id={{value}}")
        #expect(try Repeat.requests(draft, [odd], isEscaped: true, variables: variables).first?.body == "id=a%22b%26c%3D1%20%7B%7Bwho%7D%7D")
        #expect(try Repeat.requests(draft, [odd], isEscaped: false, variables: variables).first?.body == "id=" + odd)
        #expect(throws: Repeat.Unmarked()) { try Repeat.requests(Draft(address: "https://a.b/"), ["1"], isEscaped: true, variables: []) }
        #expect(throws: Environment.Missing(name: "gone")) { try Repeat.requests(Draft(address: "https://a.b/{{gone}}/{{value}}"), ["1"], isEscaped: true, variables: []) }
        #expect(Repeat.values("a\r\n\n b \nc\n") == ["a", " b ", "c"])
    }

    @Test func tellsWhatIsDifferent() {
        let sizes = [(200, 100), (200, 104), (200, 98), (200, 900), (403, 100)]
        let run = Run(results: sizes.map { Run.Result(value: "x", status: $0.0, size: $0.1) } + [Run.Result(value: "y", problem: "late")])
        #expect(run.odd == Set(run.results[3...4].map(\.id)))
        #expect(Run(results: Array(run.results[2...3])).odd.isEmpty)
    }

    @Test func sendsInOrderAndKeepsEachAnswer() async throws {
        let site = try await Site { _, path in Site.page(path == "/2" ? String(repeating: "x", count: 30_000) : "no", status: path == "/2" ? "200 OK" : "404 Not Found") }
        let hunt = hunt(), repeater = Repeater()
        defer { site.listener.cancel(); hunt.delete() }
        (hunt.draft, repeater.values, repeater.speed) = (Draft(address: site.address + "/{{value}}"), "1\n2\n3\n4", 10)
        let clock = ContinuousClock(), start = clock.now
        repeater.start(hunt)
        repeater.start(hunt)
        await Bench.wait { repeater.running == nil }
        #expect(clock.now - start >= .milliseconds(300))
        #expect(site.requests.map { $0.prefix(6) } == ["GET /1", "GET /2", "GET /3", "GET /4"])
        let run = try #require(hunt.project?.runs.first)
        #expect(hunt.project?.runs.count == 1 && run.end == .done && run.results.map(\.status) == [404, 200, 404, 404] && run.odd == [run.results[1].id])
        let big = try #require(hunt.exchanges.first { $0.id == run.results[1].exchange })
        #expect(run.results[1].size == 30_000 && big.responseBody.count == Repeat.kept)
        #expect(try JSONDecoder().decode(Run.self, from: JSONEncoder().encode(run)) == run)
    }

    @Test func stopReallyStops() async throws {
        let site = try await Site { _, _ in Site.page("ok") }
        let hunt = hunt(), repeater = Repeater()
        defer { site.listener.cancel(); hunt.delete() }
        (hunt.draft, repeater.values, repeater.speed) = (Draft(address: site.address + "/{{value}}"), (1...50).map(String.init).joined(separator: "\n"), 10)
        repeater.start(hunt)
        await Bench.wait { hunt.project?.runs.first?.results.count == 2 }
        repeater.stop()
        await Bench.wait(1) { repeater.running == nil }
        let count = site.requests.count
        try await Task.sleep(for: .milliseconds(500))
        #expect(repeater.running == nil && site.requests.count == count && count <= 3 && hunt.project?.runs.first?.end == .stopped)
    }

    @Test func stopDoesNotWaitForAnAnswer() async throws {
        let silent = try NWListener(using: .tcp)
        nonisolated(unsafe) var connections: [NWConnection] = []
        silent.newConnectionHandler = { connection in connections.append(connection); connection.start(queue: .main) }
        await withCheckedContinuation { done in
            silent.stateUpdateHandler = { if case .ready = $0 { done.resume() } }
            silent.start(queue: .main)
        }
        let hunt = hunt(), repeater = Repeater()
        defer { silent.cancel(); hunt.delete() }
        (hunt.draft, repeater.values) = (Draft(address: "http://127.0.0.1:\(silent.port!.rawValue)/{{value}}"), "1\n2")
        repeater.start(hunt)
        await Bench.wait { !connections.isEmpty }
        repeater.stop()
        await Bench.wait(2) { repeater.running == nil }
        let run = try #require(hunt.project?.runs.first)
        #expect(repeater.running == nil && run.end == .stopped && run.results.count == 1 && run.results[0].problem?.hasPrefix("Stopped") == true && hunt.exchanges.isEmpty)
    }

    @Test func stopsWhenItShould() async throws {
        let site = try await Site { _, path in path == "/busy2" ? Site.page("", status: "429 Too Many Requests") : Site.page("ok") }
        let hunt = hunt(), repeater = Repeater()
        defer { site.listener.cancel(); hunt.delete() }
        (hunt.draft, repeater.speed) = (Draft(address: site.address + "/{{value}}"), 10)
        repeater.values = "busy1\nbusy2\nbusy3"
        repeater.start(hunt)
        await Bench.wait { repeater.running == nil }
        #expect(hunt.project?.runs.last?.end == .slowed && site.requests.count == 2)
        // The scope counts for each request, also in the middle.
        repeater.values = (1...30).map(String.init).joined(separator: "\n")
        repeater.start(hunt)
        await Bench.wait { hunt.project?.runs.last?.results.isEmpty == false }
        hunt.edit(name: "Mine", allowed: "example.com", denied: "")
        await Bench.wait { repeater.running == nil }
        #expect(site.requests.count <= 5 && hunt.problem == "127.0.0.1 is out of scope, so nothing was sent" && hunt.project?.runs.last?.end == .stopped)
        // A value can't take the request to another site.
        let count = site.requests.count
        (hunt.draft.address, repeater.values, repeater.isEscaped) = ("http://{{value}}", String(site.address.dropFirst(7)), false)
        repeater.start(hunt)
        await Bench.wait { repeater.running == nil }
        #expect(site.requests.count == count)
    }
}

@Suite struct SchemaTests {
    @Test func openAPIBecomesRequests() throws {
        let file = #"""
        {"openapi": "3.0.1", "info": {"title": "Shop"}, "servers": [{"url": "https://{region}.a.com/v1/", "variables": {"region": {"default": "eu"}}}], "security": [{"login": []}],
         "paths": {
          "/orders/{id}": {"parameters": [{"$ref": "#/components/parameters/id"}],
            "get": {"summary": "One order", "tags": ["orders"], "parameters": [{"name": "full", "in": "query", "required": true, "schema": {"type": "boolean"}}, {"name": "page", "in": "query", "schema": {"type": "integer"}}]},
            "put": {"operationId": "change", "security": [{"key": []}], "requestBody": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/Order"}}}}}},
          "/open": {"post": {"security": [], "requestBody": {"content": {"application/x-www-form-urlencoded": {"schema": {"type": "object", "properties": {"a": {"type": "string", "example": "x y"}, "b": {"enum": ["q"]}}}}}}}}},
         "components": {"parameters": {"id": {"name": "id", "in": "path", "required": true, "schema": {"type": "integer", "minimum": 7}}},
          "securitySchemes": {"login": {"type": "http", "scheme": "bearer"}, "key": {"type": "apiKey", "in": "header", "name": "X-Key"}},
          "schemas": {"Order": {"allOf": [{"properties": {"note": {"type": ["null", "string"]}}}, {"type": "object", "properties": {"id": {"type": "integer", "readOnly": true}, "at": {"type": "string", "format": "date"}, "parts": {"type": "array", "items": {"$ref": "#/components/schemas/Order"}}}}]}}}}
        """#
        let read = try #require(Schema.read(Data(file.utf8), base: "https://a.com/graphql"))
        #expect(read.saved.map(\.name) == ["POST /open", "One order", "change"] && read.saved[1].folder == "Shop / orders")
        let get = read.saved[1].draft, put = read.saved[2].draft, form = read.saved[0].draft
        #expect(get.method == "GET" && get.address == "https://eu.a.com/v1/orders/{{id}}?full=true" && get.headers.contains("Authorization: Bearer {{token}}"))
        #expect(put.headers.contains("X-Key: {{X-Key}}") && !put.headers.contains("Authorization"))
        let body = try #require(JSON(data: Data(put.body.utf8)))
        #expect(body["note"] == "text" && body["at"] == "2026-01-01" && body["id"].isNull && !body["parts"].list.isEmpty)
        #expect(form.body == "a=x%20y&b=q" && !form.headers.contains("Authorization"))
        let variables = try #require(read.environment?.variables)
        #expect(variables.map(\.name).sorted() == ["X-Key", "id", "token"] && variables.first { $0.name == "id" }?.value == "7" && variables.first { $0.name == "token" }?.isSecret == true)
        #expect(try get.filled(with: variables).address == "https://eu.a.com/v1/orders/7?full=true")
    }

    @Test func swaggerAndFilesWithoutAServer() throws {
        let old = #"{"swagger": "2.0", "host": "a.com", "basePath": "/v2", "schemes": ["http"], "securityDefinitions": {"b": {"type": "basic"}}, "security": [{"b": []}], "paths": {"/x": {"post": {"parameters": [{"in": "body", "name": "body", "schema": {"properties": {"n": {"type": "number"}}}}]}}}}"#
        let one = try #require(Schema.read(Data(old.utf8), base: "https://b.com/")?.saved.first?.draft)
        #expect(one.address == "http://a.com/v2/x" && one.body == #"{"n":1}"# && one.headers.contains("Basic {{basic}}"))
        let bare = #"{"openapi": "3.1.0", "paths": {"/x": {"get": {}}}}"#
        #expect(Schema.read(Data(bare.utf8), base: "https://b.com/graphql")?.saved.first?.draft.address == "https://b.com/x")
        #expect(Schema.read(Data("{}".utf8), base: "") == nil && Schema.read(Data(#"{"log": {"entries": []}}"#.utf8), base: "") == nil && Schema.read(Data("openapi: 3".utf8), base: "") == nil)
    }

    @Test func aSchemaThatHoldsItselfEnds() throws {
        let fields = (0..<40).map { ##""f\##($0)": {"$ref": "#/components/schemas/A"}"## }.joined(separator: ",")
        let file = ##"{"openapi": "3.0.0", "paths": {"/x": {"post": {"requestBody": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/A"}}}}}}, "/y": {"$ref": "#/paths/~1y"}}, "components": {"schemas": {"A": {"type": "object", "properties": {\##(fields)}}}}}"##
        #expect(try #require(Schema.read(Data(file.utf8), base: "https://a.com/")).saved.first?.draft.body.count ?? .max < 50_000)
    }

    @Test func graphQLBecomesRequests() throws {
        func scalar(_ name: String) -> String { #"{"kind": "SCALAR", "name": "\#(name)"}"# }
        func needed(_ type: String) -> String { #"{"kind": "NON_NULL", "ofType": \#(type)}"# }
        let user = #"{"kind": "OBJECT", "name": "User"}"#
        let file = #"""
        {"data": {"__schema": {"queryType": {"name": "Query"}, "mutationType": {"name": "Mutation"}, "types": [
          {"kind": "OBJECT", "name": "Query", "fields": [{"name": "user", "args": [{"name": "id", "type": \#(needed(scalar("ID")))}, {"name": "first", "type": \#(scalar("Int"))}], "type": \#(user)}]},
          {"kind": "OBJECT", "name": "Mutation", "fields": [{"name": "rename", "args": [{"name": "input", "type": \#(needed(#"{"kind": "INPUT_OBJECT", "name": "Rename"}"#))}], "type": \#(scalar("Boolean"))}]},
          {"kind": "OBJECT", "name": "User", "fields": [{"name": "name", "args": [], "type": \#(scalar("String"))}, {"name": "friends", "args": [], "type": {"kind": "LIST", "ofType": \#(user)}}, {"name": "photo", "args": [{"name": "size", "type": \#(needed(scalar("Int")))}], "type": \#(scalar("String"))}]},
          {"kind": "INPUT_OBJECT", "name": "Rename", "inputFields": [{"name": "role", "type": \#(needed(#"{"kind": "ENUM", "name": "Role"}"#))}, {"name": "note", "type": \#(scalar("String"))}]},
          {"kind": "ENUM", "name": "Role", "enumValues": [{"name": "ADMIN"}]}]}}}
        """#
        let read = try #require(Schema.read(Data(file.utf8), base: "https://a.com/graphql"))
        #expect(read.saved.map(\.folder) == ["GraphQL / Queries", "GraphQL / Mutations"] && read.saved.allSatisfy { $0.draft.method == "POST" && $0.draft.address == "https://a.com/graphql" })
        let bodies = read.saved.compactMap { JSON(data: Data($0.draft.body.utf8)) }
        #expect(bodies.map { $0["query"].string } == ["query user($id: ID!, $first: Int) { user(id: $id, first: $first) { name friends { name } } }", "mutation rename($input: Rename!) { rename(input: $input) }"])
        #expect(bodies.map { $0["variables"] } == [["id": "1"], ["input": ["role": "ADMIN"]]])
    }

    @Test func aSchemaGoesToTheSavedOnes() {
        let hunt = Hunt(store: Store(folder: FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)), settings: UserDefaults(suiteName: UUID().uuidString)!)
        defer { hunt.delete() }
        hunt.create(name: "Mine", allowed: "*.a.com", denied: "")
        let graph = Data(#"{"__schema": {"queryType": {"name": "Q"}, "types": [{"name": "Q", "fields": [{"name": "me", "args": [], "type": {"kind": "SCALAR"}}]}]}}"#.utf8)
        hunt.bringIn(graph)
        hunt.add { $0.exchanges.append(Exchange(url: "https://api.a.com:8443/v1/graphql?x=1")) }
        hunt.bringIn(graph)
        #expect(hunt.project?.saved.map(\.draft.address) == ["https://a.com/graphql", "https://api.a.com:8443/v1/graphql"] && hunt.problem == nil)
        hunt.bringIn(Data("type Query { me: Int }".utf8))
        #expect(hunt.problem?.contains("GraphQL schema in JSON") == true)
    }
}

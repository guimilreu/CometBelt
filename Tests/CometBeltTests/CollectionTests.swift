import Foundation
import Testing
@testable import CometBelt

struct CollectionTests {
    @Test func valuesGoInTheirPlace() throws {
        let values = [Variable(name: "host", value: "{{sub}}.example.com"), Variable(name: "sub", value: "api"), Variable(name: "loop", value: "{{loop}}")]
        #expect(try Environment.fill("https://{{host}}/{{ sub }}?q={x}", with: values) == "https://api.example.com/api?q={x}")
        #expect(throws: Environment.Missing(name: "other")) { try Environment.fill("{{other}}", with: values) }
        #expect(throws: Environment.Missing.self) { try Environment.fill("{{loop}}", with: values) }
    }

    @Test func aValueCannotLeaveTheScope() async throws {
        let store = Store(folder: FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)), hunt = Hunt(store: store, settings: UserDefaults(suiteName: UUID().uuidString)!)
        defer { try? FileManager.default.removeItem(at: store.folder) }
        hunt.create(name: "Mine", allowed: "example.com", denied: "")
        hunt.setEnvironments([Environment(name: "One", variables: [Variable(name: "host", value: "other.test")])])
        hunt.draft.address = "https://{{host}}/"
        await hunt.send()
        #expect(hunt.problem == "other.test is out of scope, so nothing was sent")
        hunt.use(nil)
        await hunt.send()
        #expect(hunt.problem == "{{host}} has no value in this environment, so nothing was sent")
        hunt.saveDraft(name: "Home", folder: "")
        hunt.flush()
        #expect(store.load().first?.saved.first?.draft.address == "https://{{host}}/" && store.load().first?.environments.count == 1)
    }

    @Test func postmanCollectionsComeIn() throws {
        let file = #"""
            {"info": {"name": "Store"}, "variable": [{"key": "base", "value": "https://example.com"}], "auth": {"type": "bearer", "bearer": [{"key": "token", "value": "{{token}}"}]},
             "item": [{"name": "Cart", "item": [{"name": "Add", "request": {"method": "POST", "header": [{"key": "X-A", "value": "1"}, {"key": "X-B", "value": "2", "disabled": true}], "url": {"raw": "{{base}}/cart"}, "body": {"mode": "urlencoded", "urlencoded": [{"key": "name", "value": "a b"}, {"key": "id", "value": "{{id}}"}]}}}]},
                      {"name": "Home", "request": "https://example.com/"}]}
            """#
        let read = try #require(Postman.read(Data(file.utf8))), add = try #require(read.saved.first)
        #expect(read.saved.map(\.folder) == ["Store / Cart", "Store"] && read.environment?.variables.first?.name == "base")
        #expect(add.draft == Draft(method: "POST", address: "{{base}}/cart", headers: "X-A: 1\nAuthorization: Bearer {{token}}\nContent-Type: application/x-www-form-urlencoded", body: "name=a%20b&id={{id}}"))
        let values = Postman.read(Data(#"{"name": "Test", "values": [{"key": "k", "value": "v", "type": "secret", "enabled": true}, {"key": "off", "value": "v", "enabled": false}]}"#.utf8))
        #expect(values?.environment?.variables.map(\.name) == ["k"] && values?.environment?.variables.first?.isSecret == true)
        #expect(Postman.read(Data(#"{"log": {"entries": []}}"#.utf8)) == nil)
    }

    @Test func projectsOfTheFirstVersionStillOpen() throws {
        let old = #"{"id":"6B1B2C3D-0000-4000-8000-000000000001","created":0,"name":"Old","scope":{"allowed":["example.com"],"denied":[]},"exchanges":[],"isExample":false,"findings":[{"id":"6B1B2C3D-0000-4000-8000-000000000002","date":0,"title":"T","severity":"low","notes":"N","proofs":[]}]}"#
        let project = try JSONDecoder().decode(Project.self, from: Data(old.utf8))
        #expect(project.name == "Old" && project.findings.first?.notes == "N" && project.saved.isEmpty)
        #expect(try JSONDecoder().decode(Project.self, from: JSONEncoder().encode(project)) == project)
    }

    @Test func reportsHaveEveryPartAndHideSecretValues() {
        var project = Project.example()
        project.environments = [Environment(variables: [Variable(name: "a", value: "hush-hush", isSecret: true), Variable(name: "b", value: "visible")])]
        project.findings[0].steps = "Send hush-hush and visible"
        project.findings[0].impact = "Everyone"
        project.findings[0].fix = ""
        project.findings = [project.findings[0]]
        let text = Report.markdown(project)
        for part in ["### Summary", "### Steps to reproduce\n\nSend [hidden] and visible", "### Impact"] { #expect(text.contains(part), "\(part)") }
        #expect(!text.contains("### How to fix it"))
    }

    @Test func terminalCommandsAreQuoted() {
        let curl = Exchange(method: "POST", url: "https://example.com/?a=1&b=2", requestHeaders: [Header(name: "X", value: "it's")], requestBody: "$(x)").curl
        #expect(curl == "curl -i \\\n  -X 'POST' \\\n  'https://example.com/?a=1&b=2' \\\n  -H 'X: it'\\''s' \\\n  --data-raw '$(x)'")
    }

    @Test func htmlComesAndGoes() {
        #expect(Decoder.read("&lt;b&gt; &amp;lt; &#233; &#x1F600; &nope;").first { $0.name == "From HTML" }?.text == "<b> &lt; é 😀 &nope;")
        #expect(Decoder.write("<a&\"'>").first { $0.name == "To HTML" }?.text == "&lt;a&amp;&quot;&#39;&gt;")
    }
}

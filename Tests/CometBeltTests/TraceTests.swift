import Foundation
import Testing
@testable import CometBelt

@Suite struct TraceTests {
    private let word = "cbabc123"
    private func find(_ text: String, _ kind: Trace.Kind = .html) -> [String] { Trace.find(word, in: text, as: kind).map { "\($0.place): \($0.isLoose)" } }

    @Test func saysWhereItIsAndIfItIsLoose() {
        let raw = word + Trace.symbols, safe = word + "&#39;&quot;&lt;&gt;zq9"
        #expect(find("<p>\(raw)</p>") == ["Text of the page: true"] && find("<p>\(safe)</p>") == ["Text of the page: false"] && find("a < b \(word) > c") == ["Text of the page: false"])
        #expect(find("<title>\(raw)</title><textarea>\(safe)</textarea>") == ["Inside title: true", "Inside textarea: false"])
        #expect(find("<!-- <p x='\(raw) --><b>\(word)</b>") == ["Comment: true", "Text of the page: false"])
        #expect(find("<input value=\"\(safe)\" alt=\(word) \(word)=1 title='\(raw)'>") == ["Attribute value: false", "Attribute alt: true", "Name or attribute of a tag: true", "Attribute title: true"])
        // The symbols after the word may be of the page.
        #expect(find("<b title='\(word)'>\(word)<>\(word)</b>") == ["Attribute title: false", "Text of the page: false", "Text of the page: false"])
        // Only the quote that holds the value matters, and in HTML a backslash holds nothing.
        #expect(find("<input value=\"\(word)'&quot;<>zq9\">") == ["Attribute value: false"])
        #expect(find("<input value=\"\(word)\\'\\\"<>zq9\">") == ["Attribute value: true"])
        #expect(find("<a href='\(safe)'>") == ["Attribute href: true"] && find("<a href='/x?q=\(safe)'>") == ["Attribute href: false"])
        #expect(find("<a onclick=\"go('\(safe)')\">") == ["Attribute onclick: true"] && find("<a onclick=\"go('\(word)\\u0027zq9')\">") == ["Attribute onclick: false"])
    }

    @Test func readsScripts() {
        #expect(find("<script>var a = '\(word)\\'\\\"\\u003c\\u003ezq9', b = 1</script>") == ["Inside a script: false"])
        #expect(find("<script>var a = '\(word)\\'\\\"<>zq9'</script>") == ["Inside a script: true"])
        // The slash was escaped too, or it was not: one of them frees the quote.
        #expect(find("a = \"\(word)'\\\\\"<>zq9\"", .script) == ["Script file: true"])
        #expect(find("a = \"\(word)'\\\"<>zq9\"", .script) == ["Script file: false"])
        #expect(find("a = \(word); /* \(word) */ b = `x${1}\(word)`", .script) == ["Script file: true", "Script file: false", "Script file: false"])
        #expect(find("<script>if (a</b/.exec(c)) x = '</p>'; y = \"\(word)\"</script><i>\(word)") == ["Inside a script: false", "Text of the page: false"])
        #expect(find(#"{"q": "\#(word)<"}"#, .json) == ["JSON: false"])
    }

    @Test func readsAnswersAndHeaders() {
        func answer(_ url: String, _ headers: [Header], _ body: String = "") -> [Echo] { Trace.find(word, in: Exchange(url: url, responseHeaders: headers, responseBody: body)) }
        #expect(answer("https://a.b/?next=//\(word)", [Header(name: "Location", value: "//\(word)")]).map(\.isLoose) == [true])
        #expect(answer("https://a.b/?q=\(word)", [Header(name: "Location", value: "https://a.b/s/\(word)"), Header(name: "X-Q", value: word)]).map(\.isLoose) == [false, false])
        #expect(answer("https://a.b/?q=\(word)", [Header(name: "Location", value: "/\(word)")]).map(\.isLoose) == [false])
        let html = [Header(name: "Content-Type", value: "text/html")]
        #expect(answer("https://a.b/me", html, "<b>\(word.uppercased())</b> <b>\(word)</b>").map(\.wasSent) == [false])
        #expect(answer("https://a.b/me?\(word)", html, "<b>\(word)</b>").map(\.wasSent) == [true])
        #expect(Trace.isGood(Trace.word()) && !Trace.isGood("abc") && !Trace.isGood("two words") && !Trace.isGood("ação123"))
    }

    @Test func pagesCanNotLieTheirWayIn() {
        let scope = Scope(allowed: ["a.b"])
        #expect(Trace.read(["kind": "html", "name": "innerHTML", "page": "https://a.b/", "text": .text("<i>\(word)<")], word, scope: scope).count == 1)
        for told: JSON in [["kind": "html", "page": "https://c.d/", "text": .text(word)], ["kind": "odd", "page": "https://a.b/", "text": .text(word)], ["kind": "text", "page": "https://a.b/", "text": "other"], ["kind": "text", "page": 5, "text": .text(word)], .text(word)] {
            #expect(Trace.read(told, word, scope: scope).isEmpty)
        }
    }

    @Test func endsOnAnyText() {
        for piece in ["<", "<a ", "<a b='", "<!--", "<script>", "</", "<a b=", "\u{1F600}<a \u{1F600}="] {
            _ = find(String(repeating: piece, count: 3000) + word)
            _ = find(word + String(repeating: piece, count: 3000))
            _ = find(String(repeating: word + piece, count: 200))
        }
    }
}

@Suite(.serialized, .enabled(if: Engine.installed != nil)) struct TraceBrowserTests {
    @Test func followsAWordInPagesAndAnswers() async throws {
        let site = try await Site { request, path in
            switch path.split(separator: "?").first ?? "" {
            case "/me": Site.page("<p id=name></p><script>fetch('/api').then((answer) => answer.json()).then((one) => { document.getElementById('name').innerHTML = '<i>' + one.name + '</i>'; })</script>")
            case "/api": Site.page("{\"name\": \"\(path.isEmpty ? "" : "cbabc123<>zq9")\"}", type: "application/json")
            case "/find": Site.page("""
                <input id=q><div id=out></div><script>
                  const q = new URLSearchParams(location.search).get("q");
                  document.getElementById("q").value = q;
                  document.write("<b title='x'>" + q + "</b>");
                  document.getElementById("out").setAttribute("data-q", q);
                  setTimeout("window.ran = '" + q.slice(0, 8) + "'", 0);
                  window.same = [Function.prototype.constructor === Function, (() => {}).constructor === Function, new Function("a", "return a + 1")(1), document.getElementById("out").innerHTML].join();
                </script>
                """)
            default: Site.page("")
            }
        }
        let bench = Bench(), hunt = bench.hunt, project = try #require(hunt.project)
        defer { site.listener.cancel() }
        let tracer = Tracer.of(project.id)
        tracer.set("cbabc123", hunt.chrome)
        let window = try await bench.open(at: site.address + "/find?q=cbabc123%27%22%3C%3Ezq9")
        func places() -> Set<String> { Set(tracer.echoes.map { "\($0.place): \($0.isLoose)" }) }
        let wanted: Set = ["Written as HTML by write: true", "Attribute data-q of the open page: false", "Value of a field: false", "Text of the open page: false", "Run as code by setTimeout: false"]
        await Bench.wait { places().isSuperset(of: wanted) }
        #expect(places().isSuperset(of: wanted), "\(places())")
        #expect(try await window.evaluate("[window.same, window.ran].join('|')") == "true,true,2,|cbabc123")

        try await window.go(to: site.address + "/me")
        await Bench.wait { places().contains("Written as HTML by innerHTML: true") && hunt.exchanges.contains { $0.path == "/api" } }
        #expect(places().contains("Written as HTML by innerHTML: true"))
        await tracer.look(in: hunt.exchanges, scope: project.scope)
        #expect(tracer.echoes.contains { $0.place == "JSON" && $0.wasSent == false })
        let count = tracer.echoes.count
        await tracer.look(in: hunt.exchanges, scope: project.scope)
        #expect(tracer.echoes.count == count)

        // Nothing comes from a page out of scope.
        tracer.clear()
        try await window.go(to: "http://localhost:\(site.listener.port!.rawValue)/find?q=cbabc123")
        try await Task.sleep(for: .milliseconds(800))
        #expect(tracer.echoes.isEmpty)
        await bench.close()
    }
}

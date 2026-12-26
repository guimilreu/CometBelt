import Foundation
import Testing
@testable import CometBelt

@Suite struct CodeTests {
    private let scope = Scope(allowed: ["example.com", "*.example.com"], denied: ["pay.example.com"])
    private func map(_ source: String) -> ScriptMap { ScriptMap.read(source, page: URL(string: "https://example.com/app/"), scope: scope) }

    @Test func findsAddressesInPackedCode() throws {
        let found = map(#"""
        !function(e,t){var n=t(12),r="/api/v2/me";fetch("/api/users?page=1&size="+e,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({email:e,role:t.role,nested:{no:1}})}).then(e=>e.json());
        n.a.get(`/api/orders/${encodeURIComponent(t.orderId)}/items`,{params:{expand:!0}});n.a.delete("/api/carts/".concat(e.cartId,"/lines/").concat(t.lineId));
        fetch(`${t.base}/v1/export`);axios.post("sessions",{user:e,pass:t});var o=new XMLHttpRequest;o.open("PUT","https:\/\/api.example.com\/files",!0),o.send(JSON.stringify({blob:e}));
        $.ajax({url:"/legacy/save.php",type:"POST",data:{csrf:e}});var u="https://cdn.other.net/x.js",p="https://pay.example.com/charge",w="wss://ws.example.com/live";
        i({method:"PATCH",path:"/api/settings"});const Q="query GetUser($id: ID!) { user(id: $id) { name } }",z={kind:"OperationDefinition",operation:"mutation",name:{kind:"Name",value:"DropUser"}}}();
        """#)
        let routes = Set(found.routes.map(\.label))
        for one in [
            "/api/v2/me", "POST /api/users?page=1&size={e}", "GET /api/orders/{orderId}/items", "DELETE /api/carts/{cartId}/lines/", "GET {base}/v1/export", "POST sessions",
            "PUT https://api.example.com/files", "POST /legacy/save.php", "PATCH /api/settings", "wss://ws.example.com/live"
        ] { #expect(routes.contains(one), "\(one) is not in \(routes.sorted())") }
        #expect(found.outside == ["cdn.other.net", "pay.example.com"])
        #expect(found.operations == ["mutation DropUser", "query GetUser"])
        #expect(Set(found.parameters).isSuperset(of: ["page", "size", "email", "role", "nested", "expand", "user", "pass", "blob", "csrf"]) && !found.parameters.contains("no") && !found.parameters.contains("Content-Type"))
        #expect(found.routes.first { $0.address.hasPrefix("/api/orders") }?.url == "https://example.com/api/orders/{orderId}/items")
        #expect(found.routes.first { $0.address == "{base}/v1/export" }?.url == "https://example.com/v1/export")
        #expect(found.routes.first { $0.address.hasPrefix("wss") }?.url == nil)
        #expect(found.routes.allSatisfy { $0.url.map { scope.contains(URL(string: $0.replacing(/[{}]/, with: ""))!) } ?? true })
    }

    @Test func leavesJunkOut() {
        let found = map(#"""
        var a=["application/json","text/html; charset=utf-8","image/svg+xml","MM/DD/YYYY","/YYYY/MM/","**/*.js","/src/**","M10 10L20 20/","M0,0h24v24H0z","/","//","/>","</div>","n/a","America/New_York","../lib/x","/logo.png"];
        var ns="http://www.w3.org/2000/svg",r=/\/api\/hidden\/[/"]+/g,d=a/2/b;/* fetch("/commented") */ // "/also/commented"
        x=e+"/"+t;"and/or";
        """#)
        #expect(found.routes.isEmpty && found.outside.isEmpty && found.parameters.isEmpty, "\(found.routes) \(found.outside)")
    }

    @Test func findsKeysAndHidesThem() throws {
        // Put together here, so nothing that looks like a key is in this file.
        let letters = "aB3dE5fG7hI9jK1lM2nO4pQ6rS8tU0vW", aws = "AK" + "IA" + "QWERTYUIOP123456", google = "AI" + "za" + letters + "xyz"
        let live = "sk" + "_live_" + letters, open = "pk" + "_live_" + letters, git = "gh" + "p_" + letters + "abcd", slack = "xo" + "xb-1234567890-" + letters
        let jwt = "ey" + "JhbGciOiJIUzI1NiJ9.ey" + "JzdWIiOiIxMjM0NSJ9." + letters, pem = "-----BEGIN " + "PRIVATE KEY-----\\n" + letters + letters + "\\n-----END " + "PRIVATE KEY-----"
        let found = map(#"a={k:"\#(aws)",src:"https://maps.example.com/js?key=\#(google)",s:"\#(live)",p:"\#(open)"};b=["\#(git)","\#(slack)","\#(jwt)"];c="\#(pem)";d={apiKey:"\#(letters)",clientSecret:"changemechangeme1",tokenLabel:"forgotPasswordTokenExpired",authToken:"/api/token/refresh/v1"};e="-----BEGIN \#("PRIVATE KEY-----")""#)
        #expect(Set(found.keys.map(\.kind)) == ["AWS access key", "Google API key", "Stripe secret key", "Stripe publishable key", "GitHub token", "Slack token", "JWT", "Private key", "apiKey"], "\(found.keys.map(\.kind))")
        #expect(Set(found.keys.filter { $0.note != nil }.map(\.kind)) == ["Google API key", "Stripe publishable key"])
        #expect(found.keys.allSatisfy { !$0.masked.contains($0.value) && $0.masked.count < 16 })
        #expect(found.keys.first { $0.kind == "GitHub token" }?.value == git)
        // Not even a part of a key shows where the code or the addresses do.
        let near = map(#"a={apiKey:"\#(letters)"};eval(x);fetch("/api/maps?key=\#(google)")"#)
        #expect(near.risks.first?.snippet.contains(letters.suffix(8)) == false && near.risks.first?.snippet.contains("eval(x)") == true)
        #expect(near.routes.first?.address.contains(google) == false && near.routes.first?.url?.hasSuffix(google) == true)
    }

    @Test func findsPlacesWorthReading() {
        let found = map("""
        el.innerHTML = location.hash;
        el.innerHTML = "";
        if (el.innerHTML == x) {}
        document.write(x); eval(y); new Function("a", z)();
        addEventListener("message", e => run(e.data));
        const location = 1; window.location.href = next; location.replace(next);
        el.insertAdjacentHTML("beforeend", html);
        """)
        #expect(found.risks.map { "\($0.line) \($0.kind)" } == ["1 innerHTML", "4 document.write", "4 eval", "4 new Function", "5 message listener", "6 location change", "6 location change", "7 insertAdjacentHTML"])
        #expect(found.risks[0].snippet.contains("innerHTML = location.hash"))
    }

    @Test func tidyOnlyAddsSpaces() async {
        let source = #"""
        #!/usr/bin/env node
        var a={b:1,c:[1,2]},r=/[/;{}]\/"/gi,s='it\'s; {ok}',t=`x;${a.b?`in{${s}}`:"}"};{y}`;for(var i=0;i<3;i++){if(a)/x;y/.test(s);else b=i++/2/1}function f(){return/* {;} */{a:1}}// end; {
        do{x()}while(y)try{}catch(e){g(function(){h();k()})}finally{}a=b+ +c;d=e- -f;x=()=>{};class A{#p=1;m(){}n(){}}
        """#
        let tidy = ScriptPieces.tidy(source), before = ScriptPieces(source, keepsComments: true), after = ScriptPieces(tidy, keepsComments: true)
        #expect((0..<before.count).map(before.text) == (0..<after.count).map(after.text) && before.kinds == after.kinds)
        let texts = (0..<before.count).map(before.text)
        #expect(texts.contains(#"/[/;{}]\/"/gi"#) && texts.contains("/x;y/") && !texts.contains("/2/") && texts.contains("// end; {"))
        #expect(tidy.contains("for(var i=0;i<3;i++){\n") && tidy.contains("}while(y)"))
        let packed = String(repeating: "f(1);", count: 500) + "wanted(2);é=1", reading = ScriptReading(packed, page: nil, scope: scope)
        #expect(reading.isTidied)
        let place = (reading.shown as NSString).range(of: "wanted").location
        #expect(await reading.original(place + 2) == packed.utf8.count - "nted(2);é=1".utf8.count)
        #expect(reading.start(of: 501) == place)
    }

    @Test func readsSourceMaps() throws {
        let text = #"{"version":3,"sourceRoot":"","sources":["webpack://shop/./src/api.js","webpack:///node_modules/x.js"],"sourcesContent":["fetch('/api/secret')",null],"mappings":"AAAA"}"#
        let read = try SourceMap.read(")]}'\n" + text)
        #expect(read.files == [SourceMap.File(id: 0, name: "src/api.js", text: "fetch('/api/secret')")] && read.missing == ["node_modules/x.js"])
        #expect(try SourceMap.read(#"{"version":3,"sections":[{"offset":{"line":0,"column":0},"map":\#(text)}]}"#).files.count == 1)
        #expect(SourceMap.inside("data:application/json;charset=utf-8;base64," + Data(text.utf8).base64EncodedString()) == text)
        #expect(throws: SourceMap.Failure.notAMap) { try SourceMap.read("<html>") }
        #expect(SourceMap.address("app.js.map", script: "https://example.com/js/app.js?v=1") == "https://example.com/js/app.js.map")
        #expect(SourceMap.address("", script: "https://example.com/js/app.js?v=1") == "https://example.com/js/app.js.map")
    }

    @Test func knowsTheSameScriptByItsStem() {
        let same = [("js/app.3f2a1b.js", "js/app.9c8d7e.js"), ("assets/index-DiwrgTda.js", "assets/index-B_x9-a2Q.js"), ("static/main.8f3a2b1c.chunk.js", "static/main.11aa22bb.chunk.js"), ("a.js?v=1", "a.js?v=2"), ("_next/3f2a1b4c5d6e/m.js", "_next/aa2a1b4c5d6e/m.js")]
        for (one, other) in same { #expect(ScriptName.stem("https://example.com/" + one) == ScriptName.stem("https://example.com/" + other), "\(one)") }
        let others = [("jquery-3.6.0.js", "jquery-3.7.1.js"), ("3f2a1b.js", "9c8d7e.js"), ("assets/app-settings.js", "assets/app-checkout.js"), ("a.js?file=x", "a.js?file=y"), ("chunk-ABCD2345.js", "chunk-WXYZ6789.js")]
        for (one, other) in others { #expect(ScriptName.stem("https://example.com/" + one) != ScriptName.stem("https://example.com/" + other), "\(one)") }
    }

    @Test func tellsWhatChanged() throws {
        var records: [ScriptRecord] = []
        let address = "https://example.com/app.3f2a1b.js", next = "https://example.com/app.9c8d7e.js"
        ScriptRecord.add([ScriptRecord(address: address, hash: "1", map: map("fetch(`/api/a/${e}`);fetch('/api/old?x=1')"), date: Date(timeIntervalSince1970: 1))], to: &records)
        ScriptRecord.add([ScriptRecord(address: next, hash: "2", map: map("fetch(`/api/a/${t}`);fetch('/api/new?y=1');eval(q)"))], to: &records)
        ScriptRecord.add([ScriptRecord(address: next, hash: "2")], to: &records)
        #expect(records.count == 2)
        let change = try #require(ScriptChange.find([ScriptName.stem(next)], hash: "2", in: records))
        #expect(change.since == Date(timeIntervalSince1970: 1) && change.newRoutes == ["GET /api/new?y=1"] && change.goneRoutes == ["GET /api/old?x=1"])
        #expect(change.newParameters == ["y"] && change.goneParameters == ["x"] && change.risks == ["eval: 0 before, 1 now"])
        #expect(ScriptChange.find([ScriptName.stem(address)], hash: "1", in: records) == nil)
        for index in 0..<900 { ScriptRecord.add([ScriptRecord(address: "https://example.com/\(index % 450).js", hash: "h\(index)")], to: &records) }
        for index in 0..<9 { ScriptRecord.add([ScriptRecord(address: "https://example.com/449.js", hash: "k\(index)")], to: &records) }
        #expect(records.count <= ScriptRecord.limit && records.count { $0.address.hasSuffix("/449.js") } == ScriptRecord.kept)
        #expect(try JSONDecoder().decode([ScriptRecord].self, from: JSONEncoder().encode(records)) == records)
    }

    @Test func opensAPieceOfABigOriginal() {
        let text = String(repeating: "aé=1;", count: 60_000) + "needle=1;" + String(repeating: "b=2;", count: 10_000)
        var draft = ScriptDraft(text)
        #expect(!draft.isWhole && draft.piece.utf8.count < 20_000 && draft.whole == text)
        draft.piece = "first;" + draft.piece
        #expect(draft.go(to: "NEEDLE") && draft.piece.contains("needle=1;"))
        draft.piece = draft.piece.replacingOccurrences(of: "needle=1", with: "needle=2")
        #expect(draft.whole == "first;" + text.replacingOccurrences(of: "needle=1", with: "needle=2") && !draft.go(to: "nowhere"))
        #expect(ScriptDraft("a\nb").isWhole)
    }

    /// The limits are for a build without optimizations, which is some ten times slower than the app, on a shared machine that may be ten times slower than a Mac. What matters is that no shape of file makes it hang.
    @Test func readsBigFilesQuickly() async {
        let call = #"function a(e,t){var n=t(12);return fetch("/api/users/"+e.id,{method:"POST",body:JSON.stringify({a:e})}).then(function(e){return e.x/2>1?`v${e.y}`:/a[/]b/.test(e)})}"#
        let code = #"function b(e,t,n){"use strict";for(var r=n(41),o=0;o<e.length;o++)r.isValid(e[o])&&(t.exports=Object.assign({},r.defaults,{label:"Some words that people read",value:o}));return t}"#
        let packed = String(repeating: call + String(repeating: code, count: 50), count: 2_000_000 / (call.utf8.count + 50 * code.utf8.count))
        for source in [packed, String(repeating: "`${", count: 100_000), String(repeating: "a=(/", count: 100_000), String(repeating: #""a"+b+"#, count: 50_000), String(repeating: "{", count: 100_000)] {
            let clock = ContinuousClock(), start = clock.now
            let reading = await ScriptReading.make(source, page: URL(string: "https://example.com/"), scope: scope)
            let time = clock.now - start
            #expect(time < .seconds(25), "\(source.prefix(20)) of \(source.utf8.count) bytes")
            if source == packed { #expect(reading.map.routes.map(\.label) == ["POST /api/users/{id}"]); print("2 MB took \(time)") }
        }
    }
}

@Suite(.serialized, .enabled(if: Engine.installed != nil)) struct CodeBrowserTests {
    @Test func listsChangesAndPutsBack() async throws {
        let big = #"{"version":3,"sources":["src/a.js"],"sourcesContent":["/* \#(String(repeating: "x", count: 150_000)) */fetch('/api/hidden')"]}"#
        let site = try await Site { request, path in
            switch path {
            case "/": Site.page("<script>window.first = 1</script>\n<script src=/app.\(request.contains("build=2") ? "9c8d7e" : "3f2a1b").js></script>")
            case "/app.3f2a1b.js": Site.page("window.said = 'site'; window.a = () => fetch('/api/one')", type: "text/javascript")
            case "/app.9c8d7e.js": Site.page("window.said = 'site 2'; window.a = () => fetch('/api/two')\n//# sourceMappingURL=app.js.map", type: "text/javascript")
            case "/app.js.map": Site.page(big, type: "application/json")
            default: Site.page("", status: "404 Not Found")
            }
        }
        let bench = Bench(), hunt = bench.hunt
        defer { site.listener.cancel() }
        ScriptWatch.of(hunt)
        let window = try await bench.open(at: site.address + "/")
        await Bench.wait { hunt.project?.scripts.count == 1 }
        #expect(hunt.project?.scripts.first?.routes == ["GET /api/one"])
        let script = try #require(window.scripts.first { $0.name == "app.3f2a1b.js" })
        #expect(!window.isInside(script) && window.scripts.contains { window.isInside($0) })
        #expect(try await window.search("API/one", in: script).map(\.line) == [1])

        hunt.replace(script.address, with: "window.said = 'mine'; fetch('/api/mine')")
        hunt.replace(script.address, with: "window.said = 'mine'")
        #expect(hunt.project?.rules.count == 1 && hunt.replacement(of: script.address) == "window.said = 'mine'")
        window.reload()
        await Bench.wait { window.scripts.contains { $0.name == script.name && $0.hash != script.hash } }
        #expect(try await window.evaluate("window.said") == "mine")
        try await Task.sleep(for: .milliseconds(1200))
        #expect(hunt.project?.scripts.count == 1)

        hunt.restore(script.address)
        _ = try await window.evaluate("document.cookie = 'build=2'")
        window.reload()
        await Bench.wait { hunt.project?.scripts.count == 2 }
        #expect(try await window.evaluate("window.said") == "site 2")
        let new = try #require(window.scripts.first { $0.name == "app.9c8d7e.js" })
        let change = try #require(ScriptChange.find([ScriptName.stem(new.address)], hash: new.hash, in: hunt.project?.scripts ?? []))
        #expect(change.newRoutes == ["GET /api/two"] && change.goneRoutes == ["GET /api/one"])

        // The app keeps only the start of this map, so the page reads it.
        let map = try await hunt.sourceMap(of: new, in: window)
        #expect(map.files.first?.name == "src/a.js" && map.files.first?.text.hasSuffix("fetch('/api/hidden')") == true)
        await #expect(throws: SourceMap.Failure.missing(404)) { try await hunt.sourceMap(of: script, in: window) }
        hunt.edit(name: "Mine", allowed: "example.com", denied: "")
        await #expect(throws: SendError.outOfScope("127.0.0.1")) { try await hunt.sourceMap(of: new, in: window) }
        await bench.close()
    }
}

import Foundation
import Testing
@testable import CometBelt

@Suite(.serialized) struct PublishedTests {
    @Test func listsAreReadAndStayInScope() {
        let scope = Scope(allowed: ["example.com", "*.example.com"]), robots = URL(string: "https://example.com/robots.txt")!
        let text = "User-agent: *\nDisallow: /private/ # old\nDisallow: /*.pdf$\nDisallow:\nAllow: /open\nSitemap: https://www.example.com/sitemap.xml\nSitemap: https://other.test/sitemap.xml"
        #expect(Links.find(in: text, headers: [], from: robots, scope: scope) == ["https://example.com/private/", "https://example.com/open", "https://www.example.com/sitemap.xml"])
        let map = "<urlset><url><loc> https://shop.example.com/a?x=1&amp;y=2 </loc></url><url><loc><![CDATA[https://example.com/b]]></loc></url><url><loc>https://other.test/</loc></url></urlset>"
        #expect(Links.find(in: map, headers: [], from: URL(string: "https://example.com/sitemap.xml")!, scope: scope) == ["https://shop.example.com/a?x=1&y=2", "https://example.com/b"])
    }

    @Test func searchFillsTheMap() async throws {
        let body = "Disallow: /hidden\nSitemap: /sitemap-a.xml"
        let server = try await ClientTests.Server("HTTP/1.1 200 OK\r\nContent-Length: \(body.utf8.count)\r\nConnection: close\r\n\r\n\(body)")
        let store = Store(folder: FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)), hunt = Hunt(store: store, settings: UserDefaults(suiteName: UUID().uuidString)!)
        defer { try? FileManager.default.removeItem(at: store.folder); server.listener.cancel() }
        hunt.create(name: "Mine", allowed: "127.0.0.1", denied: "")
        hunt.draft.address = server.address + "/"
        await hunt.send()
        await hunt.findPages()
        #expect(hunt.waiting == [server.address + "/hidden"])
        #expect(server.requests.map { String($0.prefix { !$0.isNewline }) } == ["GET / HTTP/1.1", "GET /robots.txt HTTP/1.1", "GET /sitemap-a.xml HTTP/1.1"])
        #expect(!hunt.isFinding && hunt.problem == nil)
    }

    @Test func templatesTakeTheFinding() {
        var project = Project.example()
        project.findings[0].steps = "Open it"
        project.findings[0].impact = "Everyone"
        project.template = "# {{title}}\nSeverity: {{severity}}\n{{ steps }}"
        let named = Report.markdown(project.findings[0], in: project)
        #expect(named.hasPrefix("# The old store is still online\nSeverity: Low\nOpen it"))
        #expect(named.contains("## Impact\n\nEveryone") && named.contains("### Proof 1"))
        project.template = "## Steps To Reproduce:\n\n## Impact\n\n## Anything else"
        let titled = Report.markdown(project.findings[0], in: project)
        #expect(titled.contains("## Steps To Reproduce:\n\nOpen it") && titled.contains("## Impact\n\nEveryone") && titled.contains("## Anything else"))
        #expect(titled.components(separatedBy: "Everyone").count == 2)
    }
}

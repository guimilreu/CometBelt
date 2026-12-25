import Foundation
import Network
import Security
import Testing
@testable import CometBelt

/// A real curl, through the real proxy, to servers on this Mac.
@Suite(.serialized) struct ProxyTests {
    private let folder = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)

    private func hunt(_ allowed: String) -> Hunt {
        let hunt = Hunt(store: Store(folder: folder), settings: UserDefaults(suiteName: UUID().uuidString)!)
        hunt.create(name: "Mine", allowed: allowed, denied: "")
        return hunt
    }
    @concurrent private nonisolated func curl(_ arguments: [String]) async throws -> String {
        let process = Process(), pipe = Pipe()
        process.executableURL = URL(filePath: "/usr/bin/curl")
        process.arguments = ["-sS", "--max-time", "8", "--noproxy", ""] + arguments
        (process.standardOutput, process.standardError) = (pipe, pipe)
        try process.run()
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        return String(decoding: data, as: UTF8.self)
    }
    private func waitUntil(_ isTrue: () -> Bool) async { for _ in 0..<200 where !isTrue() { try? await Task.sleep(for: .milliseconds(20)) } }
    private func page(_ body: String) -> String { "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: \(body.utf8.count)\r\n\r\n\(body)" }

    @Test func keepsWhatIsInScope() async throws {
        let server = try await ClientTests.Server(page(#"<a href="/next">"#)), hunt = hunt("127.0.0.1")
        defer { server.listener.cancel(); try? FileManager.default.removeItem(at: folder) }
        try await hunt.browser.start(for: hunt, port: 0) { try Authority() }
        let proxy = "http://" + hunt.browser.address!
        #expect(try await curl(["-x", proxy, "-H", "X-A: 1", "-d", "a=b", server.address + "/in?x=1"]) == #"<a href="/next">"#)
        await waitUntil { !hunt.exchanges.isEmpty }
        let one = try #require(hunt.exchanges.first)
        #expect(one.path == "/in?x=1" && one.method == "POST" && one.requestBody == "a=b" && one.status == 200 && hunt.waiting == [server.address + "/next"])
        #expect(server.requests.first?.contains("X-A: 1\r\n") == true && server.requests.first?.lowercased().contains("proxy-connection") == false)
        #expect(try await curl([proxy + "/"]).hasPrefix("CometBelt is on."))
        await hunt.browser.stop()
        #expect(try await curl(["-x", proxy, server.address]).contains("curl: (7)"))
    }

    @Test func leavesTheRestAlone() async throws {
        let server = try await ClientTests.Server(page("other")), hunt = hunt("example.com")
        defer { server.listener.cancel(); try? FileManager.default.removeItem(at: folder) }
        hunt.browser.isHolding = true
        try await hunt.browser.start(for: hunt, port: 0) { try Authority() }
        let proxy = "http://" + hunt.browser.address!
        #expect(try await curl(["-x", proxy, server.address]) == "other")
        #expect(try await curl(["-x", proxy, "--proxytunnel", server.address]) == "other")
        #expect(hunt.exchanges.isEmpty && hunt.browser.held.isEmpty && server.requests.count == 2)
        await hunt.browser.stop()
    }

    @Test func holdsEditsAndDrops() async throws {
        let server = try await ClientTests.Server(page("ok")), hunt = hunt("127.0.0.1")
        defer { server.listener.cancel(); try? FileManager.default.removeItem(at: folder) }
        try await hunt.browser.start(for: hunt, port: 0) { try Authority() }
        let proxy = "http://" + hunt.browser.address!
        hunt.browser.isHolding = true
        func send(_ decide: (UUID) -> Void) async throws -> String {
            async let answer = curl(["-x", proxy, "-d", "a=b", server.address + "/first"])
            await waitUntil { !hunt.browser.held.isEmpty }
            decide(try #require(hunt.browser.held.first).id)
            return try await answer
        }
        #expect(try await send { id in hunt.browser.edit(id) { $0.address = server.address + "/second"; $0.body = "longer=body" }; hunt.browser.decide(id, sends: true) } == "ok")
        #expect(server.requests.first?.hasPrefix("POST /second HTTP/1.1") == true && server.requests.first?.hasSuffix("longer=body") == true)
        #expect(try await send { hunt.browser.decide($0, sends: false) }.contains("You dropped this request"))
        #expect(try await send { id in hunt.browser.edit(id) { $0.address = "http://localhost/" }; hunt.browser.decide(id, sends: true) }.contains("out of scope"))
        #expect(server.requests.count == 1)
        await hunt.browser.stop()
    }

    @Test func opensHTTPSWithItsOwnCertificate() async throws {
        // The site has an authority of its own, that the proxy is told to trust.
        let theirs = try Authority(), mine = try Authority(), scope = Scope(allowed: ["localhost"]), project = UUID()
        let kept = Kept()
        let desk = Proxy.Desk(scope: { (project, scope) }, hold: { $0 }, keep: { exchange, _ in await kept.add(exchange) })
        let proxy = Proxy(authority: mine, trusted: [theirs.certificate], desk: desk), port = try await proxy.start(port: 0)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        let file = folder.appending(path: "ca.pem")
        try Data("-----BEGIN CERTIFICATE-----\n\(mine.certificate.base64EncodedString(options: .lineLength64Characters))\n-----END CERTIFICATE-----\n".utf8).write(to: file)
        let tls = try await TLSSite(theirs)
        let address = "https://localhost:\(tls.port)/secret"
        #expect(try await curl(["-x", "http://127.0.0.1:\(port)", "--cacert", file.path, address]) == "hello")
        await waitUntil { kept.all.count == 1 }
        #expect(kept.all.first?.url == address && kept.all.first?.responseBody == "hello")
        // Without trusting the authority, the browser refuses.
        #expect(try await curl(["-x", "http://127.0.0.1:\(port)", address]).contains("curl: (60)"))
        // And the proxy refuses a site that macOS would not trust.
        let strict = Proxy(authority: mine, desk: desk), strictPort = try await strict.start(port: 0)
        #expect(try await curl(["-x", "http://127.0.0.1:\(strictPort)", "--cacert", file.path, address]).hasPrefix("The site did not answer"))
        for one in [proxy, strict] { await one.stop() }
    }

    @Test func webSocketsStayOpen() async throws {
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
        let hunt = hunt("127.0.0.1")
        defer { echo.cancel(); try? FileManager.default.removeItem(at: folder) }
        try await hunt.browser.start(for: hunt, port: 0) { try Authority() }
        let host = "127.0.0.1:\(echo.port!.rawValue)"
        let wire = Wire(NWConnection(host: "127.0.0.1", port: NWEndpoint.Port(rawValue: hunt.browser.port!)!, using: .tcp))
        try await wire.open()
        try await wire.send(Data("GET http://\(host)/ws HTTP/1.1\r\nHost: \(host)\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n\r\n".utf8))
        #expect(try await wire.readHead()?.first[1] == "101")
        // "hi", masked with zeros, comes back without the mask.
        try await wire.send(Data([0x81, 0x82, 0, 0, 0, 0, 0x68, 0x69]))
        #expect(try await wire.read() == Data([0x81, 0x02, 0x68, 0x69]))
        #expect(hunt.exchanges.first?.status == 101)
        wire.close()
        await hunt.browser.stop()
    }

    @Test func piecesHaveAnEnd() throws {
        var chunks = Chunks(limit: 7)
        for byte in Data("5;x=1\r\nhello\r\n6\r\n world\r\n0\r\nA: b\r\n\r\n".utf8) { #expect(!chunks.isDone); try chunks.take(Data([byte])) }
        #expect(chunks.isDone && String(decoding: chunks.content, as: UTF8.self) == "hello w")
        #expect(Place("https://example.com@other.test/a")?.host == "other.test")
        #expect(Place("http://example.com?a=%zz")?.target == "/?a=%zz" && Place("ftp://example.com/") == nil)
    }
}

final class Kept { var all: [Exchange] = []; func add(_ one: Exchange) { all.append(one) } }

/// Answers "hello" in pieces, over TLS.
private final class TLSSite {
    let listener: NWListener
    var port: UInt16 { listener.port!.rawValue }

    init(_ authority: Authority) async throws {
        let tls = NWProtocolTLS.Options()
        sec_protocol_options_set_local_identity(tls.securityProtocolOptions, sec_identity_create(try authority.identity(for: "localhost"))!)
        listener = try NWListener(using: NWParameters(tls: tls))
        listener.newConnectionHandler = { connection in
            connection.start(queue: .main)
            connection.receive(minimumIncompleteLength: 1, maximumLength: 65536) { _, _, _, _ in
                connection.send(content: Data("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhe\r\n3\r\nllo\r\n0\r\n\r\n".utf8), completion: .idempotent)
            }
        }
        await withCheckedContinuation { done in
            listener.stateUpdateHandler = { if case .ready = $0 { done.resume() } }
            listener.start(queue: .main)
        }
    }
    deinit { listener.cancel() }
}

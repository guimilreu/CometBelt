import Foundation
import Network
import Security

/// Stands between a browser and the sites, only on this Mac. What is out of scope goes through closed: it is neither read nor kept.
actor Proxy {
    /// How the proxy reaches the project that is open.
    nonisolated struct Desk: Sendable {
        var scope: @Sendable () async -> (project: UUID, scope: Scope)?
        /// Waits for the person when requests are being held. Nothing means drop it.
        var hold: @Sendable (Draft) async -> Draft?
        var keep: @Sendable (Exchange, UUID) async -> Void
    }

    static let bodyLimit = 20_000_000

    private let authority: Authority, desk: Desk
    /// Certificates to trust besides the ones of macOS.
    private let trusted: [Data]
    private var listeners: [String: NWListener] = [:]
    private var tasks: [UUID: Task<Void, Never>] = [:]
    private var isOn = true

    init(authority: Authority, trusted: [Data] = [], desk: Desk) { (self.authority, self.trusted, self.desk) = (authority, trusted, desk) }

    /// The port in use.
    func start(port: UInt16) async throws -> UInt16 { try await listen(as: "", port: port, tls: nil) { proxy, wire in await proxy.serve(wire, base: nil) } }

    func stop() {
        isOn = false
        listeners.values.forEach { $0.cancel() }
        listeners = [:]
        tasks.values.forEach { $0.cancel() }
        tasks = [:]
    }

    private func listen(as name: String, port: UInt16, tls: NWProtocolTLS.Options?, serve: @escaping @Sendable (Proxy, Wire) async -> Void) async throws -> UInt16 {
        let settings = NWParameters(tls: tls)
        settings.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: NWEndpoint.Port(rawValue: port) ?? .any)
        settings.allowLocalEndpointReuse = true
        let listener = try NWListener(using: settings)
        listener.newConnectionHandler = { [weak self] connection in Task { await self?.welcome(Wire(connection), serve) ?? connection.cancel() } }
        let ready: UInt16 = try await withCheckedThrowingContinuation { done in
            listener.stateUpdateHandler = { [weak listener] state in
                switch state {
                case .ready: listener?.stateUpdateHandler = nil; done.resume(returning: listener?.port?.rawValue ?? 0)
                case .failed(let error), .waiting(let error): listener?.stateUpdateHandler = nil; listener?.cancel(); done.resume(throwing: error)
                default: break
                }
            }
            listener.start(queue: .global())
        }
        guard isOn else { listener.cancel(); throw Wire.Failure.closed }
        // Two connections to a new site may get here together: the first stays.
        if let before = listeners[name]?.port?.rawValue { listener.cancel(); return before }
        listeners[name] = listener
        return ready
    }

    private func welcome(_ wire: Wire, _ serve: @escaping @Sendable (Proxy, Wire) async -> Void) {
        guard isOn else { return wire.close() }
        let id = UUID()
        tasks[id] = Task {
            if (try? await wire.open()) != nil { await serve(self, wire) }
            wire.close()
            self.tasks[id] = nil
        }
    }

    /// A door that speaks for one site, with a certificate of its own.
    private func door(host: String, port: Int) async throws -> UInt16 {
        let name = "\(host):\(port)"
        if let known = listeners[name]?.port?.rawValue { return known }
        let tls = NWProtocolTLS.Options()
        guard let identity = sec_identity_create(try authority.identity(for: host)) else { throw Wire.Failure.closed }
        sec_protocol_options_set_local_identity(tls.securityProtocolOptions, identity)
        let base = "https://" + (host.contains(":") ? "[\(host)]" : host) + (port == 443 ? "" : ":\(port)")
        return try await listen(as: name, port: 0, tls: tls) { proxy, wire in await proxy.serve(wire, base: base) }
    }

    // MARK: One request

    /// With a base, the connection was opened for one site and addresses come without it.
    private nonisolated func serve(_ wire: Wire, base: String?) async {
        do {
            guard let head = try await wire.readHead(), head.first.count == 3 else { return await answer(wire, 400, "That is not a request") }
            let (method, target) = (head.first[0], head.first[1])
            if base == nil, method == "CONNECT" { return try await tunnel(wire, to: target) }
            // A page can't use the proxy by asking it directly.
            guard base != nil || target.lowercased().hasPrefix("http://") else { return await answer(wire, 400, "CometBelt is on. Use this address as the proxy of your browser.") }
            let address = base.map { target.hasPrefix("/") ? $0 + target : $0 + "/" } ?? target
            guard let place = Place(address) else { return await answer(wire, 400, "That is not a web address") }
            guard let (project, scope) = await desk.scope(), scope.contains(place.url) else {
                guard base == nil else { return await answer(wire, 403, "\(place.host) is out of scope now, so nothing was sent") }
                return try await pass(wire, head, place)
            }
            guard let body = try await readBody(wire, head) else { return await answer(wire, 413, "The request is too big for CometBelt") }
            let isUpgrade = head.headers.value("Upgrade") != nil
            let headers = head.headers.filter { !Self.own.contains($0.name.lowercased()) && (isUpgrade || $0.name.lowercased() != "upgrade") }
            let text = Client.text(body, type: head.headers.value("Content-Type") ?? "")
            let draft = Draft(method: method, address: address, headers: headers.text, body: text)
            guard let ready = await desk.hold(draft) else { return await answer(wire, 403, "You dropped this request, so nothing was sent") }
            guard let final = Place(ready.address), let now = await desk.scope(), now.project == project, now.scope.contains(final.url) else { return await answer(wire, 403, "That address is out of scope, so nothing was sent") }
            // Bytes that are not text stay as they came, unless the body was edited.
            try await send(ready, body: ready.body == text ? body : Data(ready.body.utf8), to: final, isUpgrade: isUpgrade, scope: now.scope, project: project, wire)
        } catch { await answer(wire, 502, "The site did not answer: \(error.localizedDescription)") }
    }

    /// Headers about the connection, which are written again for each side.
    private static let own: Set<String> = ["host", "connection", "proxy-connection", "keep-alive", "proxy-authorization", "transfer-encoding", "content-length", "expect", "accept-encoding", "te"]

    private nonisolated func readBody(_ wire: Wire, _ head: Head) async throws -> Data? {
        if head.headers.value("Expect")?.lowercased() == "100-continue" { try await wire.send(Data("HTTP/1.1 100 Continue\r\n\r\n".utf8)) }
        if head.isChunked {
            var chunks = Chunks()
            while !chunks.isDone {
                guard let data = try await wire.read() else { throw Wire.Failure.closed }
                try chunks.take(data)
                if chunks.content.count > Self.bodyLimit { return nil }
            }
            return chunks.content
        }
        let length = head.length ?? 0
        guard length <= Self.bodyLimit else { return nil }
        var body = Data()
        while body.count < length {
            guard let data = try await wire.read() else { throw Wire.Failure.closed }
            body += data
        }
        if body.count > length { wire.giveBack(Data(body.dropFirst(length))) }
        return Data(body.prefix(length))
    }

    private nonisolated func send(_ draft: Draft, body: Data, to place: Place, isUpgrade: Bool, scope: Scope, project: UUID, _ wire: Wire) async throws {
        let date = Date(), clock = ContinuousClock.now, headers = Header.parse(draft.headers).filter { !Self.own.contains($0.name.lowercased()) }
        let site = Wire(NWConnection(host: NWEndpoint.Host(place.host), port: place.port, using: place.isSecure ? secure() : .tcp))
        defer { site.close() }
        try await site.open()
        // Compressed answers could not be read, so they are asked for as plain text.
        var lines = ["\(draft.method) \(place.target) HTTP/1.1", "Host: \(place.authority)"] + headers.map { "\($0.name): \($0.value)" }
        lines += ["Accept-Encoding: identity", "Connection: \(isUpgrade ? "Upgrade" : "close")"]
        if !body.isEmpty || ["POST", "PUT", "PATCH"].contains(draft.method) { lines.append("Content-Length: \(body.count)") }
        try await site.send(Data((lines.joined(separator: "\r\n") + "\r\n\r\n").utf8) + body)

        var head: Head
        repeat {
            guard let next = try await site.readHead(), next.first.count >= 2 else { throw Wire.Failure.closed }
            head = next
        } while (100..<200).contains(Int(head.first[1]) ?? 0) && head.first[1] != "101"
        let status = Int(head.first[1]) ?? 0

        func keep(_ content: Data) async {
            let time = clock.duration(to: .now), text = Client.text(content, type: head.headers.value("Content-Type") ?? "")
            await desk.keep(Exchange(
                date: date, method: draft.method, url: place.url.absoluteString, requestHeaders: headers, requestBody: String(Client.text(body, type: headers.value("Content-Type") ?? "").prefix(Client.kept)),
                status: status, responseHeaders: head.headers, responseBody: String(text.prefix(Client.kept)), milliseconds: Int(time / .milliseconds(1)),
                links: Links.find(in: text, headers: head.headers, from: place.url, scope: scope)
            ), project)
        }
        func write(_ connection: [String]) async throws {
            let kept = head.headers.filter { status == 101 || !["connection", "keep-alive", "proxy-connection"].contains($0.name.lowercased()) }
            try await wire.send(Data((([head.first.joined(separator: " ")] + kept.map { "\($0.name): \($0.value)" } + connection).joined(separator: "\r\n") + "\r\n\r\n").utf8))
        }
        if status == 101 {
            try await write([])
            await keep(Data())
            return await Wire.join(wire, site)
        }
        try await write(["Connection: close"])
        var content = Data(), chunks = Chunks(limit: Client.limit), missing = head.isChunked ? nil : head.length
        if draft.method == "HEAD" || status == 204 || status == 304 { missing = 0 }
        // The browser may leave in the middle. What came until then is still kept.
        do {
            while missing != 0, !chunks.isDone, let data = try await site.read() {
                let part = missing.map { Data(data.prefix($0)) } ?? data
                if head.isChunked { try chunks.take(part) } else { content += part.prefix(max(0, Client.limit - content.count)) }
                missing = missing.map { $0 - part.count }
                try await wire.send(part)
            }
        } catch {}
        await wire.finish()
        await keep(head.isChunked ? chunks.content : content)
    }

    private nonisolated func secure() -> NWParameters {
        let options = NWProtocolTLS.Options(), anchors = trusted
        if !anchors.isEmpty {
            sec_protocol_options_set_verify_block(options.securityProtocolOptions, { _, trust, done in
                let trust = sec_trust_copy_ref(trust).takeRetainedValue()
                SecTrustSetAnchorCertificates(trust, anchors.compactMap { SecCertificateCreateWithData(nil, $0 as CFData) } as CFArray)
                SecTrustSetAnchorCertificatesOnly(trust, false)
                done(SecTrustEvaluateWithError(trust, nil))
            }, .global())
        }
        return NWParameters(tls: options)
    }

    // MARK: Going through

    private nonisolated func tunnel(_ wire: Wire, to target: String) async throws {
        guard let place = Place("https://" + target) else { return await answer(wire, 400, "That is not a web address") }
        let isMine = await desk.scope()?.scope.contains(place.url) == true
        let other = isMine
            ? Wire(NWConnection(host: "127.0.0.1", port: NWEndpoint.Port(rawValue: try await door(host: place.host, port: Int(place.port.rawValue)))!, using: .tcp))
            : Wire(NWConnection(host: NWEndpoint.Host(place.host), port: place.port, using: .tcp))
        defer { other.close() }
        try await other.open()
        try await wire.send(Data("HTTP/1.1 200 Connection Established\r\n\r\n".utf8))
        await Wire.join(wire, other)
    }

    private nonisolated func pass(_ wire: Wire, _ head: Head, _ place: Place) async throws {
        let other = Wire(NWConnection(host: NWEndpoint.Host(place.host), port: place.port, using: .tcp))
        defer { other.close() }
        try await other.open()
        let isUpgrade = head.headers.value("Upgrade") != nil
        let headers = head.headers.filter { !["proxy-connection", "proxy-authorization"].contains($0.name.lowercased()) && (isUpgrade || !["connection", "keep-alive"].contains($0.name.lowercased())) }
        let lines = ["\(head.first[0]) \(place.target) HTTP/1.1"] + headers.map { "\($0.name): \($0.value)" } + (isUpgrade ? [] : ["Connection: close"])
        try await other.send(Data((lines.joined(separator: "\r\n") + "\r\n\r\n").utf8))
        await Wire.join(wire, other)
    }

    private nonisolated func answer(_ wire: Wire, _ status: Int, _ text: String) async {
        let body = Data((text + "\n").utf8)
        try? await wire.send(Data("HTTP/1.1 \(status) CometBelt\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: \(body.count)\r\nConnection: close\r\n\r\n".utf8) + body)
        await wire.finish()
    }
}

/// Where a request goes. The host that is checked is the same one that is called.
nonisolated struct Place: Sendable {
    let url: URL, host: String, port: NWEndpoint.Port, isSecure: Bool, target: String

    init?(_ address: String) {
        guard let url = URL(string: address), let scheme = url.scheme?.lowercased(), ["http", "https"].contains(scheme), let host = url.host()?.lowercased(), !host.isEmpty,
              let start = address.range(of: "://"), !address.contains(where: \.isNewline) else { return nil }
        (self.url, self.host, isSecure) = (url, host.trimmingCharacters(in: ["[", "]"]), scheme == "https")
        guard let number = UInt16(exactly: url.port ?? (scheme == "https" ? 443 : 80)), number > 0, let port = NWEndpoint.Port(rawValue: number) else { return nil }
        self.port = port
        // The path goes exactly as it was written.
        let rest = address[start.upperBound...].drop { !"/?#".contains($0) }.prefix { $0 != "#" }.replacingOccurrences(of: " ", with: "%20")
        target = rest.hasPrefix("/") ? rest : "/" + rest
    }
    var authority: String { (host.contains(":") ? "[\(host)]" : host) + (port.rawValue == (isSecure ? 443 : 80) ? "" : ":\(port.rawValue)") }
}

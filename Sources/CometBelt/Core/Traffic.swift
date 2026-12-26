import Foundation

/// One message of a WebSocket.
nonisolated struct SocketFrame: Codable, Equatable, Sendable {
    var date = Date()
    /// Sent by the page, or received from the site.
    var isSent: Bool
    var text: String
}

/// Puts together the pieces a browser tells about each request, which come apart and in no fixed order.
nonisolated struct Traffic: Sendable {
    /// Pictures, fonts, styles and films are many, and say little about a site.
    static let skipped: Set<String> = ["Image", "Font", "Media", "Stylesheet"]
    static let frameLimit = 500

    /// What went over the network, when it is not what the page asked or got.
    struct Truth: Sendable {
        var sent: Parcel?, answer: Parcel?
        var isChanged: Bool { sent != nil || answer != nil }
    }
    private struct Hop: Sendable { var request: JSON, date: Date, start: Double, type: String, answer: JSON = .null }
    private struct Entry: Sendable { var hops: [Hop] = [], sent: [[Header]] = [], answers: [(status: Int, headers: [Header])] = [], truths: [String: Truth] = [:] }

    private var entries: [String: Entry] = [:]

    mutating func willSend(_ params: JSON) {
        guard let id = params["requestId"].string else { return }
        if !params["redirectResponse"].isNull, let last = entries[id]?.hops.indices.last { entries[id]?.hops[last].answer = params["redirectResponse"] }
        entries[id, default: Entry()].hops.append(Hop(
            request: params["request"], date: Date(timeIntervalSince1970: params["wallTime"].number ?? Date().timeIntervalSince1970),
            start: params["timestamp"].number ?? 0, type: params["type"].string ?? ""
        ))
    }
    /// The headers as they left, with the cookies that the page can't see. This may come before the request itself.
    mutating func sent(_ params: JSON) { if let id = params["requestId"].string { entries[id, default: Entry()].sent.append(params["headers"].headers) } }
    mutating func answered(_ params: JSON) { if let id = params["requestId"].string { entries[id, default: Entry()].answers.append((params["statusCode"].int ?? 0, params["headers"].headers)) } }
    mutating func received(_ params: JSON) {
        guard let id = params["requestId"].string, let last = entries[id]?.hops.indices.last else { return }
        entries[id]?.hops[last].answer = params["response"]
        if let type = params["type"].string { entries[id]?.hops[last].type = type }
    }
    mutating func note(_ id: String, _ address: String, _ edit: (inout Truth) -> Void) { edit(&entries[id, default: Entry()].truths[Links.clean(address), default: Truth()]) }
    mutating func forget(_ id: String) { entries[id] = nil }

    func wantsBody(_ id: String) -> Bool { entries[id]?.hops.last.map { !Self.skipped.contains($0.type) } ?? false }

    /// Every step of the request, redirects included. Only what is in scope comes out.
    mutating func finish(_ id: String, at end: Double?, body: String, account: UUID?, scope: Scope) -> [Exchange] {
        guard let entry = entries.removeValue(forKey: id) else { return [] }
        return entry.hops.enumerated().compactMap { index, hop in
            let truth = entry.truths[Links.clean(hop.request["url"].string ?? "")], isLast = index == entry.hops.count - 1
            let address = truth?.sent?.address ?? hop.request["url"].string ?? ""
            guard let url = URL(string: address), scope.contains(url), !Self.skipped.contains(hop.type) else { return nil }
            let raw = entry.answers.indices.contains(index) ? entry.answers[index] : nil
            let sent = entry.sent.indices.contains(index) ? entry.sent[index] : truth?.sent?.headers ?? hop.request["headers"].headers
            let status = truth?.answer?.status ?? raw?.status ?? hop.answer["status"].int ?? 0
            let headers = truth?.answer?.headers ?? raw?.headers ?? hop.answer["headers"].headers
            let text = truth?.answer.map { Client.text($0.body, type: headers.value("Content-Type") ?? "") } ?? (isLast ? body : "")
            let time = isLast ? end.map { ($0 - hop.start) * 1000 } : hop.answer["timing"]["receiveHeadersEnd"].number
            return Exchange(
                date: hop.date, method: truth?.sent?.method ?? hop.request["method"].string ?? "GET", url: address,
                requestHeaders: sent.filter { !$0.name.hasPrefix(":") && $0.name.lowercased() != "host" },
                requestBody: String((truth?.sent.map { Client.text($0.body, type: "text") } ?? hop.request["postData"].string ?? "").prefix(Client.kept)),
                status: status, responseHeaders: headers.filter { !$0.name.hasPrefix(":") }, responseBody: String(text.prefix(Client.kept)),
                milliseconds: Int(max(0, time ?? 0)), links: Links.find(in: text, headers: headers, from: url, scope: scope),
                account: account, isChanged: truth?.isChanged == true ? true : nil
            )
        }
    }
}

import Foundation

nonisolated enum SendError: LocalizedError, Equatable {
    case badAddress, outOfScope(String)

    var errorDescription: String? {
        switch self {
        case .badAddress: "That is not a web address"
        case .outOfScope(let host): "\(host) is out of scope, so nothing was sent"
        }
    }
}

/// Sends one request, only inside the scope. It keeps no cookies and follows no redirects: what you see is what was sent.
nonisolated enum Client {
    static let limit = 2_000_000, kept = 100_000

    private final class Guard: NSObject, URLSessionTaskDelegate {
        func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest) async -> URLRequest? { nil }
    }

    private static let session: URLSession = {
        let settings = URLSessionConfiguration.ephemeral
        settings.httpShouldSetCookies = false
        settings.httpCookieAcceptPolicy = .never
        settings.urlCache = nil
        settings.timeoutIntervalForRequest = 30
        return URLSession(configuration: settings, delegate: Guard(), delegateQueue: nil)
    }()

    @concurrent static func send(method: String, address: String, headers: [Header], body: String, scope: Scope) async throws -> Exchange {
        let address = address.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let url = URL(string: address.contains("://") ? address : "https://" + address), url.host() != nil else { throw SendError.badAddress }
        guard scope.contains(url) else { throw SendError.outOfScope(url.host() ?? address) }
        var request = URLRequest(url: url)
        request.httpMethod = method
        headers.forEach { request.addValue($0.value, forHTTPHeaderField: $0.name) }
        if !body.isEmpty { request.httpBody = Data(body.utf8) }
        let date = Date(), clock = ContinuousClock.now
        let (bytes, answer) = try await session.bytes(for: request)
        var data = Data()
        for try await byte in bytes {
            data.append(byte)
            if data.count >= limit { break }
        }
        bytes.task.cancel()
        let time = clock.duration(to: .now), response = answer as? HTTPURLResponse
        let fields = (response?.allHeaderFields ?? [:]).map { Header(name: "\($0.key)", value: "\($0.value)") }.sorted { $0.name < $1.name }
        let text = Self.text(data, type: fields.value("Content-Type") ?? "")
        return Exchange(
            date: date, method: method, url: url.absoluteString, requestHeaders: headers, requestBody: body,
            status: response?.statusCode ?? 0, responseHeaders: fields, responseBody: String(text.prefix(kept)),
            milliseconds: Int(time / .milliseconds(1)), links: Links.find(in: text, headers: fields, from: url, scope: scope)
        )
    }

    static func text(_ data: Data, type: String) -> String {
        if data.isEmpty { return "" }
        let isText = ["text", "json", "xml", "javascript", "form"].contains { type.lowercased().contains($0) }
        if let text = String(data: data, encoding: .utf8), isText || !text.contains("\0") { return text }
        return isText ? String(decoding: data, as: UTF8.self) : "(\(data.count.formatted(.byteCount(style: .file))) that are not text)"
    }
}

/// The addresses a page points to. They are only listed: nothing opens them by itself.
nonisolated enum Links {
    static func find(in text: String, headers: [Header], from page: URL, scope: Scope) -> [String] {
        var found: [String] = headers.value("Location").map { [$0] } ?? []
        if (headers.value("Content-Type") ?? "").lowercased().contains("html") {
            found += text.matches(of: /(?i)\b(?:href|src|action)\s*=\s*["']([^"'<>]+)["']/).map { String($0.1).replacingOccurrences(of: "&amp;", with: "&") }
        }
        found += Published.addresses(in: text, from: page)
        var seen = Set<String>()
        return found.compactMap { link in
            guard let url = URL(string: link.trimmingCharacters(in: .whitespaces), relativeTo: page)?.absoluteURL, scope.contains(url) else { return nil }
            let address = clean(url.absoluteString)
            return seen.insert(address).inserted ? address : nil
        }.prefix(500).map(\.self)
    }

    /// The same page with and without a fragment is one address.
    static func clean(_ address: String) -> String {
        guard var parts = URLComponents(string: address) else { return address }
        parts.fragment = nil
        if parts.path.isEmpty { parts.path = "/" }
        return parts.string ?? address
    }
}

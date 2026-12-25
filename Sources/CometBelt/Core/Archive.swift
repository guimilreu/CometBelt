import Foundation

/// Reads a HAR file, which every browser saves from its network panel.
nonisolated enum Archive {
    private struct File: Decodable { let log: Log }
    private struct Log: Decodable { let entries: [Entry] }
    private struct Entry: Decodable { let startedDateTime: String, time: Double?, request: Request, response: Response }
    private struct Request: Decodable { let method: String, url: String, headers: [Header], postData: Post? }
    private struct Post: Decodable { let text: String? }
    private struct Response: Decodable { let status: Int, headers: [Header], content: Content? }
    private struct Content: Decodable { let text: String?, encoding: String?, mimeType: String? }

    /// Only what is in scope comes in.
    static func read(_ data: Data, scope: Scope) throws -> [Exchange] {
        try JSONDecoder().decode(File.self, from: data).log.entries.compactMap { entry in
            guard let url = URL(string: entry.request.url), scope.contains(url) else { return nil }
            var text = entry.response.content?.text ?? ""
            if entry.response.content?.encoding == "base64" { text = Client.text(Data(base64Encoded: text) ?? Data(), type: entry.response.content?.mimeType ?? "") }
            // Names that start with a colon belong to HTTP/2 and repeat the address.
            let sent = entry.request.headers.filter { !$0.name.hasPrefix(":") && $0.name.lowercased() != "host" }
            return Exchange(
                date: date(entry.startedDateTime) ?? Date(), method: entry.request.method, url: entry.request.url, requestHeaders: sent, requestBody: entry.request.postData?.text ?? "",
                status: entry.response.status, responseHeaders: entry.response.headers.filter { !$0.name.hasPrefix(":") }, responseBody: String(text.prefix(Client.kept)),
                milliseconds: Int(max(0, entry.time ?? 0)), links: Links.find(in: text, headers: entry.response.headers, from: url, scope: scope)
            )
        }
    }

    private static func date(_ text: String) -> Date? {
        (try? Date(text, strategy: .iso8601.year().month().day().time(includingFractionalSeconds: true).timeZone(separator: .colon))) ?? (try? Date(text, strategy: .iso8601))
    }
}

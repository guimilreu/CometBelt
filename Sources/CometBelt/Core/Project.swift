import Foundation

nonisolated struct Header: Codable, Equatable, Sendable {
    var name: String, value: String

    /// One "Name: value" for each line. Lines without a name are left out.
    static func parse(_ text: String) -> [Header] {
        text.split(whereSeparator: \.isNewline).compactMap { line in
            let parts = line.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false).map { $0.trimmingCharacters(in: .whitespaces) }
            return parts.count == 2 && !parts[0].isEmpty ? Header(name: parts[0], value: parts[1]) : nil
        }
    }
}

nonisolated extension [Header] {
    var text: String { map { "\($0.name): \($0.value)" }.joined(separator: "\n") }
    func value(_ name: String) -> String? { first { $0.name.caseInsensitiveCompare(name) == .orderedSame }?.value }
}

/// A request and what came back.
nonisolated struct Exchange: Codable, Identifiable, Equatable, Sendable {
    var id = UUID()
    var date = Date()
    var method = "GET"
    var url: String
    var requestHeaders: [Header] = []
    var requestBody = ""
    var status = 0
    var responseHeaders: [Header] = []
    var responseBody = ""
    var milliseconds = 0
    /// Addresses of the same project that the answer points to.
    var links: [String] = []

    var host: String { URL(string: url)?.host()?.lowercased() ?? "" }
    var path: String {
        guard let parts = URLComponents(string: url) else { return url }
        return (parts.percentEncodedPath.isEmpty ? "/" : parts.percentEncodedPath) + (parts.percentEncodedQuery.map { "?" + $0 } ?? "")
    }
    var requestText: String { ["\(method) \(path)", (["Host: \(host)"] + (requestHeaders.isEmpty ? [] : [requestHeaders.text])).joined(separator: "\n"), requestBody.isEmpty ? "" : "\n" + requestBody].filter { !$0.isEmpty }.joined(separator: "\n") }
    var responseText: String { ["HTTP \(status)", responseHeaders.text, responseBody.isEmpty ? "" : "\n" + responseBody].filter { !$0.isEmpty }.joined(separator: "\n") }
}

nonisolated enum Severity: String, Codable, CaseIterable, Sendable {
    case low, medium, high, critical
    var name: String { rawValue.capitalized }
}

nonisolated struct Finding: Codable, Identifiable, Equatable, Sendable {
    var id = UUID()
    var date = Date()
    var title = ""
    var severity = Severity.medium
    var notes = ""
    var proofs: [UUID] = []
    var readyAt: Date?

    var name: String { title.isEmpty ? "New finding" : title }
}

nonisolated struct Project: Codable, Identifiable, Equatable, Sendable {
    var id = UUID()
    var created = Date()
    var name: String
    var scope: Scope
    var exchanges: [Exchange] = []
    var findings: [Finding] = []
    /// The example lives only in memory.
    var isExample = false
}

/// What the rules of a program let you test. Nothing is sent anywhere else.
nonisolated struct Scope: Codable, Equatable, Sendable {
    var allowed: [String]
    var denied: [String] = []

    /// Takes one entry for each line, comma or space, and also whole addresses.
    static func parse(_ text: String) -> [String] {
        text.lowercased().split { $0.isWhitespace || $0 == "," }.compactMap { entry in
            var name = String(entry)
            if let start = name.range(of: "://") { name = String(name[start.upperBound...]) }
            name = String(name.prefix { !"/?#".contains($0) })
            if let port = name.lastIndex(of: ":"), name[name.index(after: port)...].allSatisfy(\.isNumber), name.filter({ $0 == ":" }).count == 1 { name = String(name[..<port]) }
            return name.isEmpty || name == "*" || name == "*." ? nil : name
        }
    }

    func contains(_ host: String) -> Bool {
        let host = host.lowercased()
        func matches(_ entry: String) -> Bool { entry.hasPrefix("*.") ? host.hasSuffix(entry.dropFirst()) && host.count > entry.count - 1 : host == entry }
        return !host.isEmpty && allowed.contains(where: matches) && !denied.contains(where: matches)
    }
    func contains(_ url: URL) -> Bool { ["http", "https"].contains(url.scheme?.lowercased() ?? "") && contains(url.host() ?? "") }
}

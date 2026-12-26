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
    /// Whose browser made it. Nothing for what came by another way.
    var account: UUID?
    /// The messages, when it is a WebSocket.
    var frames: [SocketFrame]?
    /// The request or the answer was changed on its way, by a rule or by hand.
    var isChanged: Bool?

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
    /// What happens. The other three are why it matters, how to see it, and how to fix it.
    var notes = ""
    var steps = "", impact = "", fix = ""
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
    var netRecords: [NetRecord] = []
    var binaries: [BinaryRecord] = []
    var passwordRecords: [PasswordRecord] = []
    var findings: [Finding] = []
    /// The example lives only in memory.
    var isExample = false
    var environments: [Environment] = []
    /// The environment in use.
    var environment: UUID?
    var saved: [Saved] = []
    /// How the program wants its reports. Empty for the form of CometBelt.
    var template = ""
    var accounts: [Account] = []
    var rules: [Rule] = []
    var snippets: [Snippet] = []
    var evidence: [Evidence] = []
    var accessChecks: [AccessCheck] = []
    var scripts: [ScriptRecord] = []
    var recordings: [Recording] = []
    var runs: [Run] = []

    var variables: [Variable] { environments.first { $0.id == environment }?.variables ?? [] }
}

// Projects written by an older version don't have the newer parts.
nonisolated extension Project {
    init(from decoder: any Swift.Decoder) throws {
        let file = try decoder.container(keyedBy: CodingKeys.self)
        self.init(
            id: try file.decode(UUID.self, forKey: .id), created: try file.decode(Date.self, forKey: .created), name: try file.decode(String.self, forKey: .name), scope: try file.decode(Scope.self, forKey: .scope),
            exchanges: try file.decodeIfPresent([Exchange].self, forKey: .exchanges) ?? [],
            netRecords: try file.decodeIfPresent([NetRecord].self, forKey: .netRecords) ?? [],
            binaries: try file.decodeIfPresent([BinaryRecord].self, forKey: .binaries) ?? [],
            passwordRecords: try file.decodeIfPresent([PasswordRecord].self, forKey: .passwordRecords) ?? [],
            findings: try file.decodeIfPresent([Finding].self, forKey: .findings) ?? [],
            isExample: try file.decodeIfPresent(Bool.self, forKey: .isExample) ?? false,
            environments: try file.decodeIfPresent([Environment].self, forKey: .environments) ?? [], environment: try file.decodeIfPresent(UUID.self, forKey: .environment), saved: try file.decodeIfPresent([Saved].self, forKey: .saved) ?? [],
            template: try file.decodeIfPresent(String.self, forKey: .template) ?? "",
            accounts: try file.decodeIfPresent([Account].self, forKey: .accounts) ?? [],
            rules: try file.decodeIfPresent([Rule].self, forKey: .rules) ?? [],
            snippets: try file.decodeIfPresent([Snippet].self, forKey: .snippets) ?? [],
            evidence: try file.decodeIfPresent([Evidence].self, forKey: .evidence) ?? [],
            accessChecks: try file.decodeIfPresent([AccessCheck].self, forKey: .accessChecks) ?? [],
            scripts: try file.decodeIfPresent([ScriptRecord].self, forKey: .scripts) ?? [],
            recordings: try file.decodeIfPresent([Recording].self, forKey: .recordings) ?? [],
            runs: try file.decodeIfPresent([Run].self, forKey: .runs) ?? []
        )
    }
}
nonisolated extension Finding {
    init(from decoder: any Swift.Decoder) throws {
        let file = try decoder.container(keyedBy: CodingKeys.self)
        func text(_ key: CodingKeys) throws -> String { try file.decodeIfPresent(String.self, forKey: key) ?? "" }
        self.init(
            id: try file.decode(UUID.self, forKey: .id), date: try file.decode(Date.self, forKey: .date), title: try text(.title), severity: try file.decode(Severity.self, forKey: .severity),
            notes: try text(.notes), steps: try text(.steps), impact: try text(.impact), fix: try text(.fix), proofs: try file.decode([UUID].self, forKey: .proofs), readyAt: try file.decodeIfPresent(Date.self, forKey: .readyAt)
        )
    }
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

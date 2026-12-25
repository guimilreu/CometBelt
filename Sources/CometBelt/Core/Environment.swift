import Foundation

nonisolated struct Variable: Codable, Identifiable, Equatable, Sendable {
    var id = UUID()
    var name = "", value = ""
    /// Reports cover the value wherever it shows up.
    var isSecret = false
}

/// Values that requests take by name, so the same request works for each account or server.
nonisolated struct Environment: Codable, Identifiable, Equatable, Sendable {
    var id = UUID()
    var name = "New environment"
    var variables: [Variable] = []

    struct Missing: LocalizedError, Equatable {
        let name: String
        var errorDescription: String? { "{{\(name)}} has no value in this environment, so nothing was sent" }
    }

    /// Puts the value in the place of each {{name}}. A value may use other names.
    static func fill(_ text: String, with variables: [Variable], depth: Int = 0) throws -> String {
        var result = "", rest = text[...]
        while let match = rest.firstMatch(of: /\{\{\s*([^{}]+?)\s*\}\}/) {
            guard depth < 8, let variable = variables.first(where: { $0.name == match.1 && !$0.name.isEmpty }) else { throw Missing(name: String(match.1)) }
            result += rest[..<match.range.lowerBound]
            result += try fill(variable.value, with: variables, depth: depth + 1)
            rest = rest[match.range.upperBound...]
        }
        return result + rest
    }
}

/// A request being written.
nonisolated struct Draft: Codable, Equatable, Sendable {
    var method = "GET", address = "", headers = "User-Agent: CometBelt", body = ""

    func filled(with variables: [Variable]) throws -> Draft {
        try Draft(method: method, address: Environment.fill(address, with: variables), headers: Environment.fill(headers, with: variables), body: Environment.fill(body, with: variables))
    }
}

/// A request kept to be used again.
nonisolated struct Saved: Codable, Identifiable, Equatable, Sendable {
    var id = UUID()
    var folder = ""
    var name: String
    var draft: Draft
}

nonisolated extension Exchange {
    /// The same request as a command for the terminal.
    var curl: String {
        func quoted(_ text: String) -> String { "'" + text.replacingOccurrences(of: "'", with: #"'\''"#) + "'" }
        var parts = ["curl -i", method == "HEAD" ? "--head" : "-X \(quoted(method))", quoted(url)]
        parts += requestHeaders.map { "-H \(quoted("\($0.name): \($0.value)"))" }
        if !requestBody.isEmpty { parts.append("--data-raw \(quoted(requestBody))") }
        return parts.joined(separator: " \\\n  ")
    }
}

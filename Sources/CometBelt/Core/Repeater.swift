import Foundation

/// One request sent many times, with a part that changes.
nonisolated struct Run: Codable, Identifiable, Equatable, Sendable {
    struct Result: Codable, Identifiable, Equatable, Sendable {
        var id = UUID()
        var value: String
        var status = 0, size = 0, milliseconds = 0
        /// The request in the project. Nothing when no answer came.
        var exchange: UUID?
        var problem: String?
    }
    enum End: String, Codable, Sendable {
        case done, stopped, slowed, failed

        var name: String {
            switch self {
            case .done: "Finished"
            case .stopped: "Stopped by you"
            case .slowed: "Stopped, because the site asked to slow down"
            case .failed: "Stopped, because the site stopped answering"
            }
        }
    }
    var id = UUID()
    var date = Date()
    var title = ""
    /// How many values there were to send.
    var total = 0
    var results: [Result] = []
    /// Nothing while it runs, and when the project or the app closed in the middle.
    var end: End?

    /// The answers that are not like most: another status, or a size that the value itself doesn't explain.
    var odd: Set<UUID> {
        let answers = results.filter { $0.problem == nil }
        guard answers.count > 2 else { return [] }
        let status = Dictionary(grouping: answers, by: \.status).max { ($0.value.count, $1.key) < ($1.value.count, $0.key) }?.key
        let sizes = answers.filter { $0.status == status }.map(\.size).sorted(), middle = sizes[sizes.count / 2]
        return Set(answers.filter { $0.status != status || abs($0.size - middle) > 16 + 2 * $0.value.utf8.count }.map(\.id))
    }
}

nonisolated enum Repeat {
    static let mark = "{{value}}", limit = 500, speeds = [1, 2, 5, 10]
    /// The list can be long, so less of each answer is kept than when a request is sent alone.
    static let kept = 20_000

    struct Unmarked: LocalizedError, Equatable {
        var errorDescription: String? { "Write \(mark) in the address, the headers or the body, where each value goes" }
    }

    static func values(_ text: String) -> [String] { text.split(whereSeparator: \.isNewline).map(String.init) }

    /// Makes the request for each value. What is in braces in a value goes as it is.
    static func requests(_ draft: Draft, _ values: [String], isEscaped: Bool, variables: [Variable]) throws -> [Draft] {
        let place = "cometbelt-\(UUID().uuidString)"
        let ready = try draft.filled(with: [Variable(name: "value", value: place)] + variables)
        guard [ready.address, ready.headers, ready.body].contains(where: { $0.contains(place) }) else { throw Unmarked() }
        let type = Header.parse(ready.headers).value("Content-Type")?.lowercased() ?? "", first = ready.body.first { !$0.isWhitespace }
        return values.map { value in
            let inAddress = isEscaped ? value.addingPercentEncoding(withAllowedCharacters: free) ?? value : value
            let inBody = !isEscaped ? value : type.contains("form-urlencoded") ? inAddress : type.contains("json") || first == "{" || first == "[" ? String(JSON.text(value).written.dropFirst().dropLast()) : value
            var one = ready
            one.address = ready.address.replacingOccurrences(of: place, with: inAddress)
            one.headers = ready.headers.replacingOccurrences(of: place, with: value)
            one.body = ready.body.replacingOccurrences(of: place, with: inBody)
            return one
        }
    }
    private static let free = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
}

import Foundation

/// Puts a finding in the form that a program asks for.
nonisolated enum Template {
    struct Part { let name: String, words: [String], text: String }

    /// Names in braces are filled in. Without any, each part goes under the title that asks for it. What has no place goes at the end, so nothing is lost.
    static func fill(_ template: String, with parts: [Part]) -> String {
        let parts = parts.filter { !$0.text.isEmpty }
        var placed = Set<String>()
        if template.contains(/\{\{\s*\w+\s*\}\}/) {
            let filled = template.replacing(/\{\{\s*(\w+)\s*\}\}/) { match in
                let name = match.1.lowercased()
                placed.insert(name)
                return parts.first { $0.name == name }?.text ?? ""
            }
            return ([filled] + rest(parts, placed)).joined(separator: "\n\n")
        }
        var lines: [String] = []
        for line in template.split(separator: "\n", omittingEmptySubsequences: false).map(String.init) {
            lines.append(line)
            guard let title = line.firstMatch(of: /^\s*(?:#{1,6}\s+(.+)|\*\*(.+?)\*\*:?\s*)$/) else { continue }
            let words = String(title.1 ?? title.2 ?? "").lowercased()
            guard let part = parts.first(where: { part in !placed.contains(part.name) && part.words.contains { words.contains($0) } }) else { continue }
            placed.insert(part.name)
            lines += ["", part.text]
        }
        return ([lines.joined(separator: "\n")] + rest(parts, placed)).joined(separator: "\n\n")
    }

    private static func rest(_ parts: [Part], _ placed: Set<String>) -> [String] {
        parts.filter { !placed.contains($0.name) && !$0.words.isEmpty }.map { "## \($0.name.capitalized)\n\n\($0.text)" }
    }
}

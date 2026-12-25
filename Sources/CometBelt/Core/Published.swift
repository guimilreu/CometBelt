import Foundation

/// Reads the lists of addresses that sites publish themselves: robots.txt, and the sitemaps it names. It never guesses an address.
nonisolated enum Published {
    /// Requests for one search, so a site with thousands of sitemaps ends too.
    static let limit = 40

    static func starts(_ project: Project) -> [String] {
        let known = project.exchanges.compactMap { exchange -> String? in
            guard var parts = URLComponents(string: exchange.url) else { return nil }
            (parts.user, parts.password, parts.path, parts.query, parts.fragment) = (nil, nil, "/robots.txt", nil, nil)
            return parts.string
        }
        let hosts = Set(known.compactMap { URL(string: $0)?.host()?.lowercased() })
        let untouched = project.scope.allowed.filter { !$0.hasPrefix("*.") && !hosts.contains($0) }.map { "https://\($0)/robots.txt" }
        var seen = Set<String>()
        return (known + untouched).filter { seen.insert($0).inserted && URL(string: $0).map(project.scope.contains) == true }
    }

    /// One request at a time. A site that doesn't answer doesn't stop the others.
    @concurrent static func read(_ project: Project) async -> [Exchange] {
        var queue = starts(project), seen = Set(queue), found: [Exchange] = []
        var tries = 0
        while !queue.isEmpty, tries < limit, !Task.isCancelled {
            let address = queue.removeFirst()
            tries += 1
            guard let new = try? await Client.send(method: "GET", address: address, headers: [Header(name: "User-Agent", value: "CometBelt")], body: "", scope: project.scope) else { continue }
            found.append(new)
            // Without a sitemap in robots.txt, the usual place is worth one look.
            var next = new.links.filter(isList)
            if isRobots(address), next.isEmpty, let usual = URL(string: "/sitemap.xml", relativeTo: URL(string: address))?.absoluteString { next = [usual] }
            queue += next.filter { seen.insert($0).inserted }
        }
        return found
    }

    static func isRobots(_ address: String) -> Bool { URL(string: address)?.path() == "/robots.txt" }
    static func isList(_ address: String) -> Bool {
        guard let path = URL(string: address)?.path().lowercased() else { return false }
        return path == "/robots.txt" || path.contains("sitemap") && path.hasSuffix(".xml")
    }

    /// The addresses in one of these files. Rules with a wildcard are no address.
    static func addresses(in text: String, from page: URL) -> [String] {
        if page.path() == "/robots.txt" {
            return text.matches(of: /(?im)^[ \t]*(?:sitemap|allow|disallow)[ \t]*:[ \t]*([^\s#]+)/).map { String($0.1) }.filter { !$0.contains("*") && !$0.contains("$") }
        }
        guard text.contains("<urlset") || text.contains("<sitemapindex") else { return [] }
        return text.matches(of: /<loc>\s*(?:<!\[CDATA\[)?\s*([^<\]\s]+)/).map { String($0.1).replacingOccurrences(of: "&amp;", with: "&") }
    }
}

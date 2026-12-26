import Foundation

/// The same request made by other accounts, to see who is let in.
nonisolated struct AccessCheck: Codable, Identifiable, Equatable, Sendable {
    enum Verdict: String, Codable, Equatable, Sendable {
        case same, different, blocked, failed

        var name: String {
            switch self {
            case .same: "Same"
            case .different: "Different"
            case .blocked: "Blocked"
            case .failed: "Failed"
            }
        }
    }

    enum Source: String, Codable, Equatable, Sendable {
        case signedOut, browser, history, environment, custom

        var name: String {
            switch self {
            case .signedOut: "Signed out"
            case .browser: "Open browser"
            case .history: "Past request"
            case .environment: "Environment"
            case .custom: "Custom headers"
            }
        }
    }

    struct Attempt: Codable, Identifiable, Equatable, Sendable {
        var id = UUID()
        var who: String
        var account: UUID?
        var source: Source
        var status = 0
        var size = 0
        var milliseconds = 0
        var likeness = 0.0
        var changes = 0
        var verdict: Verdict
        /// The replayed request in the project. Nothing when no answer came.
        var exchange: UUID?
        var note: String?
        var problem: String?

        /// Never says 100% while something is different.
        var percent: Int { changes == 0 ? 100 : min(99, Int((likeness * 100).rounded())) }
    }

    var id = UUID()
    var date = Date()
    var method = "GET"
    var url = ""
    /// The baseline request in the project.
    var original: UUID?
    var originalWho = ""
    var originalStatus = 0
    var originalSize = 0
    var attempts: [Attempt] = []

    var host: String { URL(string: url)?.host()?.lowercased() ?? "" }
    var path: String {
        guard let parts = URLComponents(string: url) else { return url }
        return (parts.percentEncodedPath.isEmpty ? "/" : parts.percentEncodedPath) + (parts.percentEncodedQuery.map { "?" + $0 } ?? "")
    }
    var hasSame: Bool { attempts.contains { $0.verdict == .same } }
    var sameCount: Int { attempts.count { $0.verdict == .same } }

    func reportText(in project: Project) -> String {
        var parts = [
            "Checked on \(date.formatted(.iso8601)). Baseline\(originalWho.isEmpty ? "" : " (\(originalWho))"): HTTP \(originalStatus), \(originalSize.formatted()) B."
        ]
        if !attempts.isEmpty {
            let rows = attempts.map { one -> String in
                let who = one.who.replacingOccurrences(of: "|", with: "\\|")
                if let problem = one.problem {
                    return "| \(who) | \(one.source.name) | — | — | — | \(one.verdict.name): \(problem.replacingOccurrences(of: "|", with: "\\|")) |"
                }
                return "| \(who) | \(one.source.name) | \(one.status) | \(one.size.formatted()) B | \(one.percent)% | \(one.verdict.name) |"
            }
            parts.append((["| Who | Sign-in | Status | Size | Alike | Result |", "| --- | --- | --- | --- | --- | --- |"] + rows).joined(separator: "\n"))
        }
        if let original, let base = project.exchanges.first(where: { $0.id == original }) {
            parts.append("#### Baseline\(originalWho.isEmpty ? "" : " (\(originalWho))")")
            parts += [Self.block(base.requestText), Self.block(base.responseText)]
        }
        let highlighted = attempts.filter { $0.verdict == .same && $0.exchange != nil }
        let shown = highlighted.isEmpty ? Array(attempts.filter { $0.exchange != nil }.prefix(1)) : highlighted
        for one in shown {
            guard let id = one.exchange, let replay = project.exchanges.first(where: { $0.id == id }) else { continue }
            parts.append("#### \(one.who) — HTTP \(one.status) (\(one.verdict.name), \(one.percent)% alike)")
            parts += [Self.block(replay.requestText), Self.block(replay.responseText)]
        }
        return parts.joined(separator: "\n\n")
    }

    private static func block(_ text: String) -> String {
        let lines = text.split(separator: "\n", omittingEmptySubsequences: false), kept = lines.prefix(40).joined(separator: "\n").prefix(2500)
        let isCut = lines.count > 40 || kept.count == 2500
        let longest = kept.matches(of: /`+/).map(\.output.count).max() ?? 0, fence = String(repeating: "`", count: max(3, longest + 1))
        return "\(fence)http\n\(kept)\(isCut ? "\n[cut here]" : "")\n\(fence)"
    }
}

// Projects written by an older version may have empty AccessCheck placeholders.
nonisolated extension AccessCheck {
    init(from decoder: any Swift.Decoder) throws {
        let file = try decoder.container(keyedBy: CodingKeys.self)
        self.init(
            id: try file.decode(UUID.self, forKey: .id),
            date: try file.decode(Date.self, forKey: .date),
            method: try file.decodeIfPresent(String.self, forKey: .method) ?? "GET",
            url: try file.decodeIfPresent(String.self, forKey: .url) ?? "",
            original: try file.decodeIfPresent(UUID.self, forKey: .original),
            originalWho: try file.decodeIfPresent(String.self, forKey: .originalWho) ?? "",
            originalStatus: try file.decodeIfPresent(Int.self, forKey: .originalStatus) ?? 0,
            originalSize: try file.decodeIfPresent(Int.self, forKey: .originalSize) ?? 0,
            attempts: try file.decodeIfPresent([Attempt].self, forKey: .attempts) ?? []
        )
    }
}

/// Pure rules for swapping sign-in headers, classifying access results, and choosing requests to check.
nonisolated enum Access {
    static let speeds = [1, 2, 5, 10]
    /// Maximum number of endpoints checked in one batch.
    static let limit = 100
    /// Same body cap as Repeat so large checks don't bloat project files.
    static let kept = 20_000
    static let safeMethods: Set<String> = ["GET", "HEAD", "OPTIONS"]
    /// Likeness threshold at or above which a matching-status answer counts as the same access.
    static let sameThreshold = 0.90

    private static let exactAuthHeaders: Set<String> = [
        "cookie", "authorization", "proxy-authorization",
        "api-key", "apikey", "csrf-token", "xsrf-token"
    ]
    private static let authTokens: Set<String> = [
        "auth", "authorization", "token", "authtoken", "accesstoken", "sessiontoken", "idtoken",
        "secret", "key", "apikey", "session", "sessionid", "sid",
        "csrf", "csrftoken", "xsrf", "xsrftoken", "jwt", "bearer", "credential", "credentials"
    ]

    /// True for headers that carry identity, session, API key or CSRF credentials.
    static func isAuthHeader(_ name: String) -> Bool {
        let low = name.lowercased().trimmingCharacters(in: .whitespaces)
        if exactAuthHeaders.contains(low) { return true }
        guard low.hasPrefix("x-") else { return false }
        let parts = low.split { $0 == "-" || $0 == "_" }.map(String.init)
        return parts.contains { authTokens.contains($0) }
    }

    /// Removes every sign-in, cookie, API key and CSRF header, leaving the rest untouched.
    static func stripAuth(_ headers: [Header]) -> [Header] {
        headers.filter { !isAuthHeader($0.name) }
    }

    /// Replaces the sign-in headers of a request with another identity's headers.
    static func swap(_ headers: [Header], with credentials: [Header]) -> [Header] {
        let overridden = Set(credentials.map { $0.name.lowercased() })
        let base = headers.filter { !isAuthHeader($0.name) && !overridden.contains($0.name.lowercased()) }
        return base + credentials
    }

    /// Gathers sign-in headers for an account on a given URL: live cookies from its open browser first,
    /// plus the latest auth headers that account sent to the same host.
    static func credentials(
        for account: UUID,
        url: String,
        liveCookies: String?,
        in exchanges: [Exchange]
    ) -> (headers: [Header], source: AccessCheck.Source?) {
        let host = URL(string: url)?.host()?.lowercased() ?? ""
        var gathered: [Header] = []
        var seen = Set<String>()
        if !host.isEmpty {
            let matching = exchanges
                .filter { $0.account == account && $0.host == host && $0.frames == nil }
                .sorted { $0.date > $1.date }
            for exchange in matching {
                let auths = exchange.requestHeaders.filter { isAuthHeader($0.name) }
                for header in auths {
                    let key = header.name.lowercased()
                    if seen.insert(key).inserted {
                        gathered.append(header)
                    }
                }
            }
        }
        let trimmedCookies = liveCookies?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        if !trimmedCookies.isEmpty {
            gathered.removeAll { $0.name.caseInsensitiveCompare("Cookie") == .orderedSame }
            gathered.insert(Header(name: "Cookie", value: trimmedCookies), at: 0)
            return (gathered, .browser)
        }
        return gathered.isEmpty ? ([], nil) : (gathered, .history)
    }

    /// Classifies how a replayed answer compares to the baseline answer.
    static func verdict(original: Exchange, replay: Exchange, compare: Compare) -> AccessCheck.Verdict {
        if [401, 403, 407].contains(replay.status) { return .blocked }
        if (200...299).contains(original.status), replay.status == 404 || (300...399).contains(replay.status) { return .blocked }
        if (200...399).contains(original.status), replay.status == original.status,
           compare.changes.isEmpty || compare.likeness >= sameThreshold {
            return .same
        }
        return .different
    }

    /// Compares a replayed exchange against its baseline and builds an Attempt summary.
    static func evaluate(
        original: Exchange,
        replay: Exchange,
        who: String,
        account: UUID? = nil,
        source: AccessCheck.Source,
        note: String? = nil
    ) -> AccessCheck.Attempt {
        let diff = Compare(original, replay)
        return AccessCheck.Attempt(
            who: who,
            account: account,
            source: source,
            status: replay.status,
            size: replay.responseBody.utf8.count,
            milliseconds: replay.milliseconds,
            likeness: diff.likeness,
            changes: diff.changes.count,
            verdict: verdict(original: original, replay: replay, compare: diff),
            exchange: replay.id,
            note: note
        )
    }

    /// Unique in-scope HTTP requests (newest first), excluding WebSockets. Safe methods only by default.
    static func uniqueExchanges(
        in exchanges: [Exchange],
        account: UUID?,
        scope: Scope,
        includeMutations: Bool = false
    ) -> [Exchange] {
        var seen = Set<String>()
        var result: [Exchange] = []
        for exchange in exchanges.sorted(by: { $0.date > $1.date }) {
            guard exchange.frames == nil, exchange.status > 0 else { continue }
            if let account, exchange.account != account { continue }
            guard includeMutations || safeMethods.contains(exchange.method.uppercased()) else { continue }
            guard let url = URL(string: exchange.url), scope.contains(url) else { continue }
            let key = "\(exchange.method.uppercased()) \(Links.clean(exchange.url))"
            if seen.insert(key).inserted {
                result.append(exchange)
                if result.count >= limit { break }
            }
        }
        return result
    }

    /// Combines a target environment's variables with fallback variables from the active environment.
    static func mergedVariables(primary: [Variable], fallback: [Variable]) -> [Variable] {
        let names = Set(primary.map(\.name))
        return primary + fallback.filter { !names.contains($0.name) }
    }
}

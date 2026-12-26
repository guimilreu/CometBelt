import Foundation

/// Someone who signs in to the sites of a project, with a browser window of their own.
nonisolated struct Account: Codable, Identifiable, Equatable, Sendable {
    var id = UUID()
    var name: String
}

/// A script of the person testing, that runs in the pages in scope.
nonisolated struct Snippet: Codable, Identifiable, Equatable, Sendable {
    var id = UUID()
    var name = "", source = ""
    /// Runs in each page, before the scripts of the page.
    var isOn = true
}

/// A request on its way out, or an answer on its way in.
nonisolated struct Parcel: Equatable, Sendable {
    var address: String
    var method = "GET", headers: [Header] = [], body = Data()
    /// Only an answer has one.
    var status: Int?
    var isBlocked = false

    var text: String? { String(data: body, encoding: .utf8) }
    mutating func set(_ header: Header) {
        headers.removeAll { $0.name.caseInsensitiveCompare(header.name) == .orderedSame }
        headers.append(header)
    }
}

/// Changes what the browser sends or receives, each time it happens.
nonisolated struct Rule: Codable, Identifiable, Equatable, Sendable {
    enum Side: String, Codable, CaseIterable, Sendable { case request, answer }
    struct Change: Codable, Identifiable, Equatable, Sendable {
        enum Kind: String, Codable, CaseIterable, Sendable {
            case setHeader, removeHeader, replaceText, setBody, setStatus, block

            func fits(_ side: Side) -> Bool { side == .answer ? self != .block : self != .setStatus }
        }
        var id = UUID()
        var kind = Kind.setHeader
        /// The header, or the text to look for. The value is what goes in, or the new body or status.
        var name = "", value = ""
    }

    var id = UUID()
    var name = "", isOn = true
    /// An address where * stands for anything. Empty for every address in scope.
    var pattern = ""
    var side = Side.answer
    var changes: [Change] = [Change()]

    func matches(_ address: String, _ side: Side) -> Bool { isOn && self.side == side && Self.matches(pattern, address) }

    static func matches(_ pattern: String, _ address: String) -> Bool {
        let pattern = pattern.trimmingCharacters(in: .whitespaces)
        guard !pattern.isEmpty else { return true }
        let parts = pattern.split(separator: "*", omittingEmptySubsequences: false).map(String.init)
        guard parts.count > 1 else { return address == pattern }
        guard address.hasPrefix(parts[0]) else { return false }
        var rest = address.dropFirst(parts[0].count)
        for part in parts.dropFirst().dropLast() where !part.isEmpty {
            guard let place = rest.range(of: part) else { return false }
            rest = rest[place.upperBound...]
        }
        return rest.hasSuffix(parts.last!)
    }

    func apply(to parcel: inout Parcel) {
        for change in changes where change.kind.fits(side) {
            switch change.kind {
            case .setHeader: if !change.name.isEmpty { parcel.set(Header(name: change.name, value: change.value)) }
            case .removeHeader: parcel.headers.removeAll { $0.name.caseInsensitiveCompare(change.name) == .orderedSame }
            case .replaceText: if !change.name.isEmpty, let text = parcel.text { parcel.body = Data(text.replacingOccurrences(of: change.name, with: change.value).utf8) }
            case .setBody: parcel.body = Data(change.value.utf8)
            case .setStatus: if let status = Int(change.value), (100...599).contains(status) { parcel.status = status }
            case .block: parcel.isBlocked = true
            }
        }
    }

    /// Serves another text in the place of one file.
    static func replacing(_ address: String, with text: String) -> Rule {
        Rule(name: URL(string: address)?.lastPathComponent ?? address, pattern: address, side: .answer, changes: [Change(kind: .setBody, value: text)])
    }
}

nonisolated extension Scope {
    /// The scope as the browser takes it. It is wider than the real one, which is still checked for each request.
    var patterns: [String] { allowed.flatMap { ["*://\($0)/*", "*://\($0):*/*"] } }

    /// Wraps a script so it only runs in the pages in scope.
    func guarding(_ source: String) -> String {
        let lists = JSON.list([.list(allowed.map(JSON.text)), .list(denied.map(JSON.text))]).written
        return """
        (() => {
          const [allowed, denied] = \(lists), host = location.hostname.toLowerCase();
          const fits = (one) => one.startsWith("*.") ? host.endsWith(one.slice(1)) && host.length > one.length - 1 : host === one;
          if (!host || !allowed.some(fits) || denied.some(fits)) return;
          \(source)
        })();
        """
    }
}

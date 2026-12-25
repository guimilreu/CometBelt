import Foundation

nonisolated enum Report {
    static func markdown(_ project: Project) -> String {
        let ready = project.findings.filter { $0.readyAt != nil }
        return (["# \(project.name)"] + ready.map { markdown($0, in: project) }).joined(separator: "\n\n") + "\n"
    }

    static func markdown(_ finding: Finding, in project: Project) -> String {
        let proofs = finding.proofs.compactMap { id in project.exchanges.first { $0.id == id } }
        let sites = Set(proofs.map(\.host)).sorted().joined(separator: ", ")
        var parts = ["## \(finding.name)", (["- **Severity:** \(finding.severity.name)", "- **Found:** \(finding.date.formatted(.iso8601.year().month().day()))"] + (sites.isEmpty ? [] : ["- **Where:** \(sites)"])).joined(separator: "\n")]
        if !finding.notes.isEmpty { parts.append(Secrets.hide(finding.notes)) }
        for (index, proof) in proofs.enumerated() {
            parts.append("### Proof \(index + 1): \(proof.method) \(Secrets.hide(Links.clean(proof.url)))")
            parts.append("Sent on \(proof.date.formatted(.iso8601)), answered in \(proof.milliseconds) ms.")
            parts += [block(proof.requestText), block(proof.responseText)]
        }
        return parts.joined(separator: "\n\n")
    }

    private static func block(_ text: String) -> String {
        let lines = Secrets.hide(text).split(separator: "\n", omittingEmptySubsequences: false), kept = lines.prefix(60).joined(separator: "\n").prefix(4000)
        let isCut = lines.count > 60 || kept.count == 4000
        // A fence longer than any inside keeps the page from ending the block.
        let longest = kept.matches(of: /`+/).map(\.output.count).max() ?? 0, fence = String(repeating: "`", count: max(3, longest + 1))
        return "\(fence)http\n\(kept)\(isCut ? "\n[cut here]" : "")\n\(fence)"
    }
}

/// Covers what should not leave the Mac: sign-in headers, and fields named like a password or a token.
nonisolated enum Secrets {
    static func hide(_ text: String) -> String {
        text
            .replacing(/(?im)^((?:proxy-)?authorization|cookie|set-cookie|x-[\w-]*(?:key|token|secret|auth)[\w-]*|api-?key)(:[ \t]*).+$/) { "\($0.1)\($0.2)[hidden]" }
            .replacing(/(?i)("[\w-]*(?:password|passwd|secret|token|api_?key|session_?id)[\w-]*"\s*:\s*)(?:"(?:[^"\\]|\\.)*"|[\w.+-]+)/) { "\($0.1)\"[hidden]\"" }
            .replacing(/(?i)([?&\s]|^)([\w-]*(?:password|passwd|secret|token|api_?key|session_?id)[\w-]*=)[^&\s"']+/) { "\($0.1)\($0.2)[hidden]" }
            .replacing(/\beyJ[\w-]+\.[\w-]+\.[\w-]*/, with: "[hidden]")
    }
}

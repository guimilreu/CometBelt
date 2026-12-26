import Foundation

nonisolated extension Project {
    /// The sites that the proofs of a finding come from.
    func hosts(of finding: Finding) -> Set<String> {
        Set(finding.proofs.flatMap { id in
            [exchanges.first { $0.id == id }?.host, netRecords.first { $0.id == id }?.host, evidence.first { $0.id == id }?.host, accessChecks.first { $0.id == id }?.host].compactMap(\.self) + (recordings.first { $0.id == id }?.hosts ?? [])
        }).subtracting([""])
    }
}

nonisolated enum Report {
    static func markdown(_ project: Project) -> String {
        let ready = project.findings.filter { $0.readyAt != nil }
        return (["# \(project.name)"] + ready.map { markdown($0, in: project) }).joined(separator: "\n\n") + "\n"
    }

    static func markdown(_ finding: Finding, in project: Project) -> String {
        let sites = project.hosts(of: finding).sorted().joined(separator: ", ")
        var parts = ["## \(finding.name)", (["- **Severity:** \(finding.severity.name)", "- **Found:** \(finding.date.formatted(.iso8601.year().month().day()))"] + (sites.isEmpty ? [] : ["- **Where:** \(sites)"])).joined(separator: "\n")]
        let hide = { (text: String) in Secrets.hide(text, values: project.environments.flatMap(\.variables).filter(\.isSecret).map(\.value)) }
        if !project.template.isEmpty { parts = [] }
        else { for (title, text) in [("Summary", finding.notes), ("Steps to reproduce", finding.steps), ("Impact", finding.impact), ("How to fix it", finding.fix)] where !text.isEmpty { parts += ["### \(title)", hide(text)] } }
        var number = 0
        for id in finding.proofs {
            if let proof = project.exchanges.first(where: { $0.id == id }) {
                number += 1
                parts.append("### Proof \(number): \(proof.method) \(hide(Links.clean(proof.url)))")
                parts.append("Sent on \(proof.date.formatted(.iso8601)), answered in \(proof.milliseconds) ms.\(proof.isChanged == true ? " This request or its answer was changed on the way, by the person testing." : "")")
                parts += [block(hide(proof.requestText)), block(hide(proof.responseText))]
            } else if let net = project.netRecords.first(where: { $0.id == id }) {
                number += 1
                parts.append("### Proof \(number): \(net.kind.label) \(hide(net.title))")
                parts.append("Checked on \(net.date.formatted(.iso8601)) (\(net.status)\(net.milliseconds > 0 ? ", \(net.milliseconds) ms" : "")).")
                parts.append(block(hide(net.reportText), language: "text"))
            } else if let binary = project.binaries.first(where: { $0.id == id }) {
                number += 1
                parts.append("### Proof \(number): Binary \(binary.name)")
                parts.append("Inspected on \(binary.date.formatted(.iso8601)), SHA-256 `\(binary.sha256)`.")
                parts.append(block(hide(binary.reportText), language: "text"))
            } else if let one = project.evidence.first(where: { $0.id == id }) {
                number += 1
                parts.append("### Proof \(number): \(hide(one.title))")
                parts.append("Seen on \(one.date.formatted(.iso8601))\(one.host.isEmpty ? "" : " in \(one.host)").")
                parts.append(block(hide(one.text), language: "text"))
            } else if let one = project.recordings.first(where: { $0.id == id }) {
                number += 1
                parts.append("### Proof \(number): \(hide(one.title))")
                parts.append(hide(one.reportText))
            } else if let auth = project.passwordRecords.first(where: { $0.id == id }) {
                number += 1
                parts.append("### Proof \(number): \(auth.kind.label) audit — \(hide(auth.title))")
                parts.append("Recorded on \(auth.date.formatted(.iso8601)) (\(auth.verdict.label)).")
                parts.append(block(hide(auth.reportText), language: "text"))
            } else if let check = project.accessChecks.first(where: { $0.id == id }) {
                number += 1
                parts.append("### Proof \(number): Access — \(check.method) \(hide(Links.clean(check.url)))")
                parts.append(hide(check.reportText(in: project)))
            }
        }
        guard !project.template.isEmpty else { return parts.joined(separator: "\n\n") }
        return Template.fill(project.template, with: [
            Template.Part(name: "title", words: [], text: hide(finding.name)), Template.Part(name: "severity", words: [], text: finding.severity.name), Template.Part(name: "sites", words: [], text: sites),
            Template.Part(name: "steps", words: ["steps", "reproduc"], text: hide(finding.steps)), Template.Part(name: "impact", words: ["impact"], text: hide(finding.impact)),
            Template.Part(name: "fix", words: ["fix", "remediation", "mitigation", "recommend"], text: hide(finding.fix)),
            Template.Part(name: "proof", words: ["proof", "supporting", "evidence", "poc"], text: parts.joined(separator: "\n\n")),
            Template.Part(name: "summary", words: ["summary", "description", "overview", "details"], text: hide(finding.notes))
        ])
    }

    private static func block(_ text: String, language: String = "http") -> String {
        let lines = text.split(separator: "\n", omittingEmptySubsequences: false), kept = lines.prefix(60).joined(separator: "\n").prefix(4000)
        let isCut = lines.count > 60 || kept.count == 4000
        // A fence longer than any inside keeps the page from ending the block.
        let longest = kept.matches(of: /`+/).map(\.output.count).max() ?? 0, fence = String(repeating: "`", count: max(3, longest + 1))
        return "\(fence)\(language)\n\(kept)\(isCut ? "\n[cut here]" : "")\n\(fence)"
    }
}

/// Covers what should not leave the Mac: sign-in headers, and fields named like a password or a token.
nonisolated enum Secrets {
    /// Very short values are left alone: covering every "1" would ruin the text.
    static func hide(_ text: String, values: [String] = []) -> String {
        values.filter { $0.count >= 4 }.sorted { $0.count > $1.count }.reduce(text) { $0.replacingOccurrences(of: $1, with: "[hidden]") }
            .replacing(/(?im)^((?:proxy-)?authorization|cookie|set-cookie|x-[\w-]*(?:key|token|secret|auth|session|csrf|xsrf|jwt|credential)[\w-]*|(?:api|csrf|xsrf)-?(?:key|token))(:[ \t]*).+$/) { "\($0.1)\($0.2)[hidden]" }
            .replacing(/(?i)("[\w-]*(?:password|passwd|secret|token|api_?key|session_?id)[\w-]*"\s*:\s*)(?:"(?:[^"\\]|\\.)*"|[\w.+-]+)/) { "\($0.1)\"[hidden]\"" }
            .replacing(/(?i)([?&\s]|^)([\w-]*(?:password|passwd|secret|token|api_?key|session_?id)[\w-]*=)[^&\s"']+/) { "\($0.1)\($0.2)[hidden]" }
            .replacing(/\beyJ[\w-]+\.[\w-]+\.[\w-]*/, with: "[hidden]")
            .replacing(/\bAKIA[0-9A-Z]{16}\b/, with: "[hidden]")
            .replacing(/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/, with: "[hidden]")
    }
}

import Foundation

/// A lesson or a practice lab, with what you learned and how long it took.
nonisolated struct Lab: Codable, Identifiable, Equatable, Sendable {
    var id = UUID()
    var title = ""
    var address = ""
    var notes = ""
    /// Seconds of finished study.
    var spent = 0.0
    /// When the study going on now began.
    var startedAt: Date?
    var doneAt: Date?

    var name: String { title.isEmpty ? "New lab" : title }
    var url: URL? {
        let text = address.trimmingCharacters(in: .whitespaces)
        guard !text.isEmpty, let url = URL(string: text.contains("://") ? text : "https://" + text), ["http", "https"].contains(url.scheme?.lowercased() ?? ""), url.host() != nil else { return nil }
        return url
    }
    func time(at now: Date) -> Double { spent + (startedAt.map { max(0, now.timeIntervalSince($0)) } ?? 0) }
    mutating func pause(at now: Date) { (spent, startedAt) = (time(at: now), nil) }

    static func text(_ seconds: Double) -> String {
        let minutes = Int(seconds) / 60
        return minutes < 60 ? "\(minutes) min" : "\(minutes / 60) h \(minutes % 60) min"
    }
}

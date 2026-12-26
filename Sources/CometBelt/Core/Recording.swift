import Foundation

/// What a person did in the browser, step by step.
nonisolated struct Recording: Codable, Identifiable, Equatable, Sendable {
    var id = UUID()
    var date = Date()
    var title = ""

    var reportText: String { "" }
}

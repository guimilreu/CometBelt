import Foundation

/// One request sent many times, with a part that changes.
nonisolated struct Run: Codable, Identifiable, Equatable, Sendable {
    var id = UUID()
    var date = Date()
}

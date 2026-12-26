import Foundation

/// The same request made by other accounts, to see who is let in.
nonisolated struct AccessCheck: Codable, Identifiable, Equatable, Sendable {
    var id = UUID()
    var date = Date()
}

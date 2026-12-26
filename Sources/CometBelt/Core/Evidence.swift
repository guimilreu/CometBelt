import Foundation

/// Something seen by a tool, kept as text to serve as proof.
nonisolated struct Evidence: Codable, Identifiable, Equatable, Sendable {
    var id = UUID()
    var date = Date()
    var title: String, host = "", text: String
    /// The pocket it came from.
    var pocket: String?
}

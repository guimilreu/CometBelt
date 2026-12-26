import Foundation

/// What a script file held at one moment.
nonisolated struct ScriptRecord: Codable, Identifiable, Equatable, Sendable {
    var id = UUID()
    var date = Date()
    var address: String, hash: String
}

import Foundation

/// One file for each project, which only the person using this Mac can read.
nonisolated struct Store: Sendable {
    var folder = URL.applicationSupportDirectory.appending(path: "CometBelt")

    func load() -> [Project] {
        let files = (try? FileManager.default.contentsOfDirectory(at: folder, includingPropertiesForKeys: nil)) ?? []
        return files.filter { $0.pathExtension == "json" }
            .compactMap { try? JSONDecoder().decode(Project.self, from: Data(contentsOf: $0)) }
            .sorted { $0.created < $1.created }
    }

    func save(_ project: Project) throws { try write(project, to: file(project.id)) }

    func loadLabs() -> [Lab] { (try? JSONDecoder().decode([Lab].self, from: Data(contentsOf: training))) ?? [] }
    func save(_ labs: [Lab]) throws { try write(labs, to: training) }
    private var training: URL { folder.appending(path: "training.json") }

    private func write(_ value: some Encodable, to file: URL) throws {
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try JSONEncoder().encode(value).write(to: file, options: .atomic)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
    }

    /// Big projects take a while to write, so this stays away from the screen.
    @concurrent func saveAside(_ project: Project) async throws { try save(project) }

    /// Goes to the Trash, so a wrong click can be undone.
    func delete(_ id: UUID) throws {
        let file = file(id)
        for place in [file, folder(of: id)] where FileManager.default.fileExists(atPath: place.path) { try FileManager.default.trashItem(at: place, resultingItemURL: nil) }
    }

    /// What belongs to a project and doesn't fit in its file. The example leaves nothing behind for long.
    func folder(of id: UUID, isPassing: Bool = false) -> URL { (isPassing ? FileManager.default.temporaryDirectory.appending(path: "CometBelt") : folder).appending(path: id.uuidString) }
    private func file(_ id: UUID) -> URL { folder.appending(path: "\(id.uuidString).json") }
}

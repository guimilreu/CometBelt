import Foundation
import Observation

/// Study belongs to the person, not to a project, so it is the same in all of them.
@Observable final class Training {
    private(set) var labs: [Lab]
    var selected: UUID?
    private(set) var problem: String?
    private let store: Store

    init(store: Store) {
        self.store = store
        labs = store.loadLabs()
    }

    var spent: Double { labs.reduce(0) { $0 + $1.time(at: Date()) } }

    func add(title: String = "", address: String = "") {
        let lab = Lab(title: title, address: address)
        labs.append(lab)
        selected = lab.id
        save()
    }
    func update(_ id: UUID, _ edit: (inout Lab) -> Void) {
        guard let index = labs.firstIndex(where: { $0.id == id }) else { return }
        edit(&labs[index])
        save()
    }
    /// Only one lab counts time at once.
    func toggleClock(_ id: UUID, now: Date = Date()) {
        let wasRunning = labs.first { $0.id == id }?.startedAt != nil
        for index in labs.indices where labs[index].startedAt != nil { labs[index].pause(at: now) }
        if !wasRunning, let index = labs.firstIndex(where: { $0.id == id }) { labs[index].startedAt = now }
        save()
    }
    func toggleDone(_ id: UUID, now: Date = Date()) {
        update(id) {
            $0.pause(at: now)
            $0.doneAt = $0.doneAt == nil ? now : nil
        }
    }
    func delete(_ id: UUID) {
        labs.removeAll { $0.id == id }
        if selected == id { selected = nil }
        save()
    }
    /// Study doesn't go on while the app is closed.
    func close(now: Date = Date()) {
        guard labs.contains(where: { $0.startedAt != nil }) else { return }
        for index in labs.indices where labs[index].startedAt != nil { labs[index].pause(at: now) }
        save()
    }

    private func save() {
        do { try store.save(labs); problem = nil } catch { problem = "Your training could not be saved: \(error.localizedDescription)" }
    }
}

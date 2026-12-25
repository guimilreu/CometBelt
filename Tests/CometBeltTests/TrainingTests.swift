import Foundation
import Testing
@testable import CometBelt

struct TrainingTests {
    @Test func timeIsCountedOnceAndKept() throws {
        let store = Store(folder: FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)), training = Training(store: store), start = Date()
        defer { try? FileManager.default.removeItem(at: store.folder) }
        training.add(title: "One")
        training.add(title: "Two")
        let (one, two) = (training.labs[0].id, training.labs[1].id)
        training.toggleClock(one, now: start)
        training.toggleClock(two, now: start.addingTimeInterval(600))
        #expect(training.labs[0].spent == 600 && training.labs[0].startedAt == nil)
        training.toggleDone(two, now: start.addingTimeInterval(4500))
        #expect(training.labs[1].doneAt != nil && Lab.text(training.labs[1].spent) == "1 h 5 min")
        training.toggleClock(one, now: start.addingTimeInterval(5000))
        training.close(now: start.addingTimeInterval(5060))
        #expect(Training(store: store).labs == training.labs)
        #expect(training.labs[0].spent == 660)
        // The file of the labs is not taken for a project.
        #expect(store.load().isEmpty)
    }

    @Test func onlyWebAddressesOpen() {
        #expect(Lab(address: "example.com/a").url?.absoluteString == "https://example.com/a")
        for address in ["", "file:///etc/hosts", "javascript://x/1"] { #expect(Lab(address: address).url == nil, "\(address)") }
    }
}

import AppKit
import Testing
@testable import CometBelt

/// The whole app, with a real window and real mouse events.
@Suite(.serialized) struct WindowTests {
    private static let settings = UserDefaults(suiteName: "CometBeltTests-\(UUID().uuidString)")!
    private static let folder = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
    private static let app: AppDelegate = {
        NSApplication.shared.setActivationPolicy(.regular)
        let app = AppDelegate(hunt: Hunt(store: Store(folder: folder), settings: settings))
        app.applicationWillFinishLaunching(Notification(name: NSApplication.willFinishLaunchingNotification))
        app.window.setFrameAutosaveName("")
        app.window.setContentSize(CGSize(width: 1000, height: 690))
        app.window.orderFrontRegardless()
        return app
    }()
    private var hunt: Hunt { Self.app.hunt }
    private var window: NSWindow { Self.app.window }

    private func mouse(_ type: NSEvent.EventType, _ x: Double, _ y: Double) async throws {
        let event = NSEvent.mouseEvent(with: type, location: CGPoint(x: x, y: window.contentView!.bounds.height - y), modifierFlags: [], timestamp: ProcessInfo.processInfo.systemUptime, windowNumber: window.windowNumber, context: nil, eventNumber: 0, clickCount: 1, pressure: 1)
        window.sendEvent(try #require(event))
        try await Task.sleep(for: .milliseconds(15))
    }
    private func drag(from: Double, to: Double, y: Double) async throws {
        try await mouse(.leftMouseDown, from, y)
        for step in 1...12 { try await mouse(.leftMouseDragged, from + (to - from) * Double(step) / 12, y) }
        try await mouse(.leftMouseUp, to, y)
        try await Task.sleep(for: .milliseconds(500))
    }
    /// The middle of the belt, which stays at the bottom of the window.
    private var belt: Double { window.contentView!.bounds.height - 48 }
    private var width: Double { window.contentView!.bounds.width }
    private func pocket(_ index: Int) -> Double { width / 2 + (Double(index) - Double(Pocket.allCases.count - 1) / 2) * Belt.slot }

    @Test func theCometGoesBackInTime() async throws {
        hunt.openExample()
        try await Task.sleep(for: .milliseconds(600))
        let all = hunt.exchanges.count
        #expect(hunt.isNow)
        try await drag(from: width - 60, to: width / 2, y: 340)
        #expect(!hunt.isNow)
        #expect((hunt.timeline.last * 4 / 10...hunt.timeline.last * 6 / 10).contains(hunt.moment))
        #expect(hunt.exchanges.count < all && hunt.findings.count < 3)
        try await drag(from: width / 2, to: width - 30, y: 340)
        #expect(hunt.isNow && hunt.exchanges.count == all)
    }

    @Test func pocketsOpenAndMove() async throws {
        hunt.openExample()
        try await Task.sleep(for: .milliseconds(600))
        #expect(hunt.belt == Pocket.allCases)
        try await mouse(.leftMouseDown, pocket(1), belt)
        try await mouse(.leftMouseUp, pocket(1), belt)
        #expect(hunt.pocket == .web)
        try await drag(from: pocket(Pocket.allCases.count - 1), to: pocket(0), y: belt)
        #expect(hunt.belt == [.report] + Pocket.allCases.dropLast())
        #expect(hunt.pocket == .web)
        #expect(Hunt(store: Store(folder: Self.folder), settings: Self.settings).belt == hunt.belt)
        hunt.move(.report, to: Pocket.allCases.count - 1)
    }

    @Test func workIsSavedAndTheExampleIsNot() throws {
        let store = Store(folder: FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)), hunt = Hunt(store: store, settings: Self.settings)
        defer { try? FileManager.default.removeItem(at: store.folder) }
        hunt.openExample()
        hunt.addFinding()
        hunt.create(name: "Mine", allowed: "example.com", denied: "")
        hunt.addFinding()
        hunt.update(hunt.finding!) { $0.title = "Kept" }
        hunt.flush()
        #expect(store.load().map(\.name) == ["Mine"])
        #expect(store.load().first?.findings.first?.title == "Kept")
    }

    @Test func sendingOutOfScopeOnlyWarns() async {
        let hunt = Hunt(store: Store(folder: FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)), settings: Self.settings)
        hunt.openExample()
        let count = hunt.exchanges.count
        for host in ["other.test", "billing.northwind.example"] {
            hunt.draft.address = "https://\(host)/"
            await hunt.send()
            #expect(hunt.problem == "\(host) is out of scope, so nothing was sent")
        }
        #expect(hunt.exchanges.count == count)
    }
}

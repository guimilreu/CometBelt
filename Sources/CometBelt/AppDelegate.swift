import AppKit
import SwiftUI

final class AppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate {
    let hunt: Hunt
    private(set) var window: NSWindow!

    init(hunt: Hunt = Hunt()) {
        self.hunt = hunt
        super.init()
    }

    func applicationWillFinishLaunching(_ notification: Notification) {
        NSWindow.allowsAutomaticWindowTabbing = false
        buildMenu()
        window = NSWindow(contentRect: CGRect(x: 0, y: 0, width: 1160, height: 840), styleMask: [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView], backing: .buffered, defer: false)
        window.contentView = NSHostingView(rootView: HuntView(hunt: hunt))
        window.title = "CometBelt"
        window.titleVisibility = .hidden
        window.titlebarAppearsTransparent = true
        // The empty toolbar only moves the window buttons down to the middle of the pills.
        window.toolbar = NSToolbar()
        window.toolbarStyle = .unified
        window.backgroundColor = NSColor(Palette.back)
        window.isReleasedWhenClosed = false
        window.delegate = self
        window.center()
        window.setFrameAutosaveName("hunt")
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        window.makeKeyAndOrderFront(nil)
        NSApplication.shared.activate()
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }

    func applicationWillTerminate(_ notification: Notification) {
        hunt.chrome.flush()
        hunt.chrome.quit()
        hunt.flush()
        hunt.training.close()
    }

    // In full screen the empty toolbar would become a strip over the panel.
    func windowWillEnterFullScreen(_ notification: Notification) { window.toolbar = nil }
    func windowDidExitFullScreen(_ notification: Notification) { window.toolbar = NSToolbar() }

    private func buildMenu() {
        let main = NSMenu()
        func menu(_ title: String, _ items: [NSMenuItem]) {
            let item = NSMenuItem(), menu = NSMenu(title: title)
            menu.items = items
            item.submenu = menu
            main.addItem(item)
        }
        func item(_ title: String, _ action: Selector, _ key: String, tag: Int = 0) -> NSMenuItem {
            let item = NSMenuItem(title: title, action: action, keyEquivalent: key)
            item.tag = tag
            return item
        }
        menu("CometBelt", [
            item("About CometBelt", #selector(NSApplication.orderFrontStandardAboutPanel(_:)), ""),
            .separator(),
            item("Hide CometBelt", #selector(NSApplication.hide(_:)), "h"),
            item("Quit CometBelt", #selector(NSApplication.terminate(_:)), "q")
        ])
        menu("Edit", [item("Undo", Selector(("undo:")), "z"), item("Cut", #selector(NSText.cut(_:)), "x"), item("Paste", #selector(NSText.paste(_:)), "v"), item("Copy", #selector(NSText.copy(_:)), "c"), item("Select All", #selector(NSText.selectAll(_:)), "a")])
        menu("Belt", Pocket.allCases.indices.map { item("Pocket \($0 + 1)", #selector(openPocket), "\($0 + 1)", tag: $0) })
        menu("Time", [
            item("Earlier", #selector(goEarlier), "["),
            item("Later", #selector(goLater), "]"),
            item("Back to Now", #selector(goNow), "0")
        ])
        menu("Help", [item("Open the Example", #selector(openExample), "")])
        menu("Window", [item("Minimize", #selector(NSWindow.performMiniaturize(_:)), "m"), item("Close", #selector(NSWindow.performClose(_:)), "w")])
        NSApplication.shared.mainMenu = main
    }

    @objc private func openPocket(_ item: NSMenuItem) { withAnimation(.liquid) { hunt.pocket = hunt.belt[item.tag] } }
    @objc private func openExample() { withAnimation(.liquid) { hunt.openExample() } }
    @objc private func goEarlier() { withAnimation(.liquid) { hunt.go(to: hunt.moment - 1) } }
    @objc private func goLater() { withAnimation(.liquid) { hunt.go(to: hunt.moment + 1) } }
    @objc private func goNow() { withAnimation(.liquid) { hunt.go(to: hunt.timeline.last) } }
}

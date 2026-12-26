import AppKit
import Testing
@testable import CometBelt

/// Recording what a person does, with real mouse and keyboard events.
@Suite(.serialized, .enabled(if: Engine.installed != nil)) struct RecordTests {
    private nonisolated static let form = """
    <title>Sign up</title><style>* { box-sizing: border-box } body { margin: 0; background: white } input, button, iframe { position: absolute; left: 20px; width: 200px; height: 40px; border: 0; background: #eee; transition: all 2s }</style>
    <label for=n style="position: absolute; left: 240px; top: 20px">Full name</label>
    <input id=n style="top: 20px"><input type=password name=p placeholder=Password style="top: 80px; background: rgb(255, 0, 0)"><input name=cardNumber style="top: 140px">
    <button style="top: 200px" onclick="fetch('/api/save', {method: 'POST', body: 'x'})">Save <b>it</b></button>
    <form action="/done"><input name=q aria-label="Search [all]" style="top: 260px"><button style="top: 320px">Find</button></form>
    """

    private func click(_ window: BrowserWindow, _ y: Int, x: Int = 100) async throws {
        let tab = try #require(window.tab)
        for type in ["mousePressed", "mouseReleased"] {
            try await window.cdp.call("Input.dispatchMouseEvent", ["type": .text(type), "x": .number(Double(x)), "y": .number(Double(y)), "button": "left", "clickCount": 1], session: tab.session)
        }
    }
    private func type(_ window: BrowserWindow, _ text: String) async throws {
        let tab = try #require(window.tab)
        for letter in text { try await window.cdp.call("Input.dispatchKeyEvent", ["type": "char", "text": .text(String(letter))], session: tab.session) }
    }
    private func enter(_ window: BrowserWindow) async throws {
        let tab = try #require(window.tab)
        try await window.cdp.call("Input.dispatchKeyEvent", ["type": "keyDown", "key": "Enter", "code": "Enter", "text": "\r", "windowsVirtualKeyCode": 13], session: tab.session)
        try await window.cdp.call("Input.dispatchKeyEvent", ["type": "keyUp", "key": "Enter", "code": "Enter", "windowsVirtualKeyCode": 13], session: tab.session)
    }

    @Test func writesStepsWithPicturesAndNoSecrets() async throws {
        let site = try await Site { _, path in Site.page(path == "/" ? Self.form : "<title>Other</title>") }
        let bench = Bench(), hunt = bench.hunt
        defer { site.listener.cancel() }
        let window = try await bench.open(at: site.address + "/")
        await Bench.wait { window.tab?.title == "Sign up" }
        // A frame of a site out of scope, on the same page.
        _ = try await window.evaluate("document.body.insertAdjacentHTML('beforeend', '<iframe src=\"http://localhost:\(site.listener.port!.rawValue)/frame\" style=\"left: 300px; top: 80px; background: rgb(0, 255, 0)\"></iframe>'); 1")
        let look = "[...document.querySelectorAll('input, button, iframe')].map(e => e.getAttribute('style')).join('|')", before = try await window.evaluate(look)
        let recorder = Recorder.of(try #require(hunt.project).id)
        var steps: [Recording.Step] { hunt.project?.recordings.first?.steps ?? [] }
        func settle(_ count: Int) async { await Bench.wait { steps.count == count && steps.allSatisfy { $0.picture != nil } } }

        // The page was open before, and doesn't need a reload.
        await recorder.start(window, for: hunt)
        await settle(1)
        try await click(window, 40)
        try await type(window, "Ana Lima")
        await settle(2)
        try await click(window, 100)
        try await type(window, "hunter2-long")
        await settle(3)
        try await click(window, 160)
        try await type(window, "4111")
        await settle(4)
        try await click(window, 220)
        await settle(5)
        let clicked = steps.last?.picture
        #expect(try await window.evaluate(look) == before)
        try await click(window, 280)
        try await type(window, "boots")
        await settle(6)
        try await enter(window)
        await Bench.wait { window.tab?.title == "Other" }
        await settle(7)
        try await window.go(to: site.address + "/last?token=abcd1234")
        await settle(8)
        await Bench.wait { hunt.exchanges.contains { $0.path == "/api/save" } }
        recorder.stop()

        #expect(steps.map(\.sentence) == [
            "Open \(site.address)/", #"Fill "Full name" with "Ana Lima""#, #"Fill "Password" with [hidden]"#, #"Fill "cardNumber" with [hidden]"#, #"Click "Save it""#,
            #"Fill "Search [all]" with "boots""#, #"Press Enter in "Search [all]" to send the form"#, "Open \(site.address)/last?token=hidden"
        ])
        let recording = try #require(hunt.project?.recordings.first), files = try #require(hunt.files)
        #expect(recording.exchanges(after: steps[4].id, in: hunt.exchanges).map(\.path) == ["/api/save"])
        #expect(recording.exchanges(after: steps[6].id, in: hunt.exchanges).map(\.path).contains("/done?q=boots"))

        hunt.flush()
        let saved = String(decoding: try Data(contentsOf: bench.folder.appending(path: "\(hunt.project!.id.uuidString).json")), as: UTF8.self)
        #expect(saved.contains("Ana Lima") && !saved.contains("hunter2") && !saved.contains("4111"))

        let names = try FileManager.default.contentsOfDirectory(atPath: files.path)
        #expect(Set(names) == Set(steps.compactMap(\.picture).map(Recording.file)))
        for name in names { #expect(try FileManager.default.attributesOfItem(atPath: files.appending(path: name).path)[.posixPermissions] as? Int == 0o600) }
        // The covers are black in the picture: the password, the card, and the frame.
        let name = Recording.file(try #require(clicked)), picture = try #require(NSBitmapImageRep(data: Data(contentsOf: files.appending(path: name))))
        let width = try await window.evaluate("innerWidth").number, scale = Double(picture.pixelsWide) / (try #require(width))
        func light(_ x: Double, _ y: Double) -> Double { Double(picture.colorAt(x: Int(x * scale), y: Int(y * scale))?.usingColorSpace(.deviceRGB)?.brightnessComponent ?? -1) }
        #expect(light(200, 100) < 0.1 && light(200, 160) < 0.1 && light(400, 100) < 0.1 && light(200, 25) > 0.8)

        // A finding, and its report with the pictures beside it.
        hunt.use(recording.id, in: nil, with: recording.exchanges(after: steps[4].id, in: hunt.exchanges).map(\.id))
        let finding = try #require(hunt.findings.first)
        #expect(finding.steps == recording.stepsText && finding.steps.contains(#"6. Fill "Search \[all\]" with "boots""#) && finding.proofs.count == 2 && finding.proofs.first == recording.id)
        let report = bench.folder.appending(path: "out/report.md")
        try FileManager.default.createDirectory(at: report.deletingLastPathComponent(), withIntermediateDirectories: true)
        try hunt.project?.savePictures(from: files, beside: report)
        #expect(!FileManager.default.fileExists(atPath: bench.folder.appending(path: "out/images").path))
        hunt.update(finding.id) { $0.readyAt = Date() }
        try hunt.project?.savePictures(from: files, beside: report)
        let text = Report.markdown(try #require(hunt.project)), links = text.matches(of: /\]\((images\/[^)]+)\)/).map { String($0.1) }
        #expect(links.count == 8 && links.allSatisfy { FileManager.default.fileExists(atPath: bench.folder.appending(path: "out/" + $0).path) })

        hunt.deleteRecording(recording.id)
        #expect(try FileManager.default.contentsOfDirectory(atPath: files.path).isEmpty && hunt.findings.first?.proofs.count == 1)
        await bench.close()
    }

    @Test func followsChoicesLabelsAndLinks() async throws {
        let site = try await Site { _, path in
            Site.page(path == "/" ? """
            <title>Start</title><style>body > * { position: absolute; left: 20px; width: 200px; height: 30px; margin: 0 }</style>
            <select aria-label=Country style="top: 20px"><option>Austria<option>Brazil</select><label style="top: 60px"><span>Remember me</span><input type=checkbox></label>
            <textarea aria-label=Message style="top: 100px" onkeydown="if (event.key === 'Enter') { event.preventDefault(); this.value = '' }"></textarea><input aria-label=Note type=password style="top: 140px" onfocus="setTimeout(() => this.type = 'text', 50)">
            <p style="top: 180px">Only text</p><a href="/next" style="top: 220px">Go on</a>
            """ : "<title>Next</title><body style='background: black'>")
        }
        let bench = Bench(), hunt = bench.hunt
        defer { site.listener.cancel() }
        let window = try await bench.open()
        let recorder = Recorder.of(try #require(hunt.project).id)
        await recorder.start(window, for: hunt)
        #expect(hunt.project?.recordings.first?.steps.isEmpty == true)
        try await window.go(to: site.address + "/")
        await Bench.wait { window.tab?.title == "Start" }
        var steps: [Recording.Step] { hunt.project?.recordings.first?.steps ?? [] }
        _ = try await window.evaluate("document.querySelector('select').focus(); 1")
        try await type(window, "B")
        try await click(window, 75, x: 40)
        try await click(window, 115)
        try await type(window, "hi")
        try await enter(window)
        try await click(window, 195)
        try await click(window, 155)
        try await Task.sleep(for: .milliseconds(150))
        try await type(window, "seen")
        await Bench.wait { steps.count == 6 && steps.allSatisfy { $0.picture != nil } }
        // Taking the pictures runs code in the page, which is not of the page.
        #expect(!window.scripts.contains { $0.address.isEmpty })
        try await click(window, 235)
        await Bench.wait { window.tab?.title == "Next" }
        try await Task.sleep(for: .milliseconds(1200))
        recorder.stop()
        #expect(steps.map(\.sentence) == [
            "Open \(site.address)/", #"Choose "Brazil" in "Country""#, #"Click "Remember me""#, #"Fill "Message" with "hi""#, #"Press Enter in "Message""#, #"Fill "Note" with [hidden]"#, #"Click "Go on""#
        ])
        // The picture of a click shows where it led.
        let recording = try #require(hunt.project?.recordings.first), last = try #require(steps.last), file = try #require(hunt.files).appending(path: Recording.file(try #require(last.picture)))
        let picture = try #require(NSBitmapImageRep(data: Data(contentsOf: file)))
        #expect(try #require(picture.colorAt(x: 100, y: 100)?.usingColorSpace(.deviceRGB)).brightnessComponent < 0.1)
        hunt.deletePicture(of: last.id, in: recording.id)
        #expect(!FileManager.default.fileExists(atPath: file.path) && steps.last?.picture == nil)
        hunt.deleteStep(last.id, of: recording.id)
        #expect(steps.count == 6)
        await bench.close()
    }

    @Test func recordsNothingOutOfScope() async throws {
        let site = try await Site { _, _ in Site.page(Self.form) }
        let bench = Bench("example.com"), hunt = bench.hunt
        defer { site.listener.cancel() }
        let window = try await bench.open(at: site.address + "/")
        let recorder = Recorder.of(try #require(hunt.project).id)
        await recorder.start(window, for: hunt)
        try await window.go(to: site.address + "/again")
        try await click(window, 40)
        try await type(window, "Ana")
        try await click(window, 220)
        try await Task.sleep(for: .milliseconds(1200))
        #expect(site.requests.contains { $0.hasPrefix("POST /api/save") })
        #expect(recorder.recording != nil && hunt.project?.recordings.first?.steps.isEmpty == true)
        #expect(!FileManager.default.fileExists(atPath: try #require(hunt.files).path))
        await bench.close()
        await Bench.wait { recorder.recording == nil }
        #expect(recorder.recording == nil && hunt.project?.recordings.first?.end != nil)
    }

    @Test func pagesCantWriteWhatTheyWant() {
        let now = Date()
        #expect(Recording.Step(["kind": "open", "label": "https://evil.example/"]) == nil && Recording.Step("click") == nil)
        let long = Recording.Step(["kind": "fill", "at": 1, "label": .text(String(repeating: "a", count: 9000)), "value": "x\ny"], now: now)
        #expect(long?.label.count == 81 && long?.value == "x y" && long?.date == now.addingTimeInterval(-5))
        #expect(Recording.Step(["kind": "fill", "label": "n", "hidden": true, "value": "hunter2"])?.value == "")
        let link = Recording(steps: [Recording.Step(kind: .click, label: "![x](https://evil.example/a.png)<img>")])
        #expect(link.reportText == #"1. Click "!\[x\](https://evil.example/a.png)\<img>""#)
    }

    @Test func knowsTheNamesOfSecrets() {
        for name in ["password", "user_pass", "newPassword", "cardNumber", "cc-csc", "CVV", "otp", "one-time-code", "sms code", "client_secret", "apiKey", "PIN", "Senha", "Cartão"] { #expect(Recording.isSecret(name), "\(name)") }
        for name in ["Full name", "email", "postal-code", "shipping address", "compass", "opinion", "city"] { #expect(!Recording.isSecret(name), "\(name)") }
        #expect(Recording.clean("https://me:pw@a.example/x?code=123&page=2#access_token=z") == "https://a.example/x?code=hidden&page=2")
    }
}

import AppKit
import ImageIO
import SwiftUI

/// Writes down what the person does in one window. Each project has its own.
@Observable final class Recorder {
    private static var all: [UUID: Recorder] = [:]
    static func of(_ project: UUID) -> Recorder {
        if let old = all[project] { return old }
        let new = Recorder()
        all[project] = new
        return new
    }
    private struct Visit { let date: Date, isByPage: Bool }

    /// The recording being written.
    private(set) var recording: UUID?
    private(set) var isStarting = false
    @ObservationIgnored private weak var hunt: Hunt?
    @ObservationIgnored private var window: BrowserWindow?
    @ObservationIgnored private var watch: Task<Void, Never>?
    /// The field of the last step, while nothing else happens.
    @ObservationIgnored private var field: String?
    /// When a page itself asked to go somewhere, and the visits that began.
    @ObservationIgnored private var asked: [String: Date] = [:]
    @ObservationIgnored private var visits: [String: Visit] = [:]
    @ObservationIgnored private var pictures: [UUID: Task<Void, Never>] = [:]
    @ObservationIgnored private var isShooting = false

    // MARK: Start and stop

    func start(_ window: BrowserWindow, for hunt: Hunt) async {
        guard recording == nil, !isStarting, let project = hunt.project, project.id == window.project, !project.isExample else { return }
        isStarting = true
        defer { isStarting = false }
        hunt.problem = nil
        // A page may change its address by itself, so it is asked where it is.
        let tab = window.tab
        var address = ""
        if let tab { address = await place(of: tab, in: window) }
        guard hunt.project?.id == project.id, hunt.chrome.windows.contains(where: { $0 === window }) else { return }
        let new = Recording(title: "Steps of \(window.account.name)", account: window.id)
        (self.hunt, self.window, recording, field, asked, visits) = (hunt, window, new.id, nil, [:], [:])
        hunt.add { $0.recordings.append(new) }
        if let tab, isInScope(address) { add(Recording.Step(kind: .open, label: Recording.clean(address)), tab) }
        hunt.chrome.setProbe("record", Recording.probe) { [weak self] value, tab, window in self?.take(value, tab, window) }
        hunt.chrome.listen("record") { [weak self] event, window in self?.hear(event, window) }
        watch = Task { [weak self, weak window] in
            while !Task.isCancelled, let window, hunt.chrome.windows.contains(where: { $0 === window }) { try? await Task.sleep(for: .milliseconds(400)) }
            if !Task.isCancelled { self?.stop() }
        }
        // The pages that are already open don't need a reload.
        guard let probe = hunt.chrome.probes["record"] else { return }
        for tab in window.tabs { _ = try? await window.evaluate(project.scope.guarding(probe.wrapped("record")), in: tab) }
    }
    /// The pictures on their way still arrive.
    func stop() {
        guard let recording else { return }
        watch?.cancel()
        hunt?.chrome.setProbe("record", nil)
        hunt?.chrome.listen("record", nil)
        if hunt?.project?.id == window?.project { hunt?.update(recording: recording) { $0.end = Date() } }
        (self.recording, field) = (nil, nil)
        if pictures.isEmpty { window = nil }
    }

    // MARK: Steps

    private var steps: [Recording.Step]? {
        guard let hunt, hunt.project?.id == window?.project else { return nil }
        return hunt.project?.recordings.first { $0.id == recording }?.steps
    }
    private func isInScope(_ address: String) -> Bool { URL(string: address).flatMap { hunt?.project?.scope.contains($0) } ?? false }

    private func take(_ told: JSON, _ tab: BrowserTab?, _ window: BrowserWindow) {
        guard window === self.window, let tab, isInScope(tab.address), let steps, let step = Recording.Step(told) else { return }
        let place = told["field"].string.map { String($0.prefix(60)) }
        if step.kind == .fill, let place, place == field, let last = steps.last, last.kind == .fill {
            change(last.id) { old in
                // What the person hid by hand stays hidden.
                if !old.isHidden { (old.value, old.isHidden) = (step.value, step.isHidden) }
            }
            return shoot(last.id, tab)
        }
        if step.kind == .submit, let last = steps.last, last.kind == .click || last.kind == .press, step.date.timeIntervalSince(last.date) < 1.5 { return change(last.id) { $0.isSending = true } }
        add(step, tab)
        field = step.kind == .fill ? place : nil
    }

    private func hear(_ event: CDP.Event, _ window: BrowserWindow) {
        guard window === self.window, let tab = window.tabs.first(where: { $0.session == event.session }) else { return }
        let params = event.params
        switch event.method {
        case "Page.frameRequestedNavigation": if params["frameId"].string == tab.id { asked[tab.id] = Date() }
        case "Network.requestWillBeSent":
            guard params["type"].string == "Document", params["frameId"].string == tab.id, let id = params["loaderId"].string, id == params["requestId"].string, visits[id] == nil else { return }
            if visits.count >= 100 { visits = [:] }
            let isByPage = asked.removeValue(forKey: tab.id).map { Date().timeIntervalSince($0) < 2 } ?? false
            visits[id] = Visit(date: params["wallTime"].number.map { Date(timeIntervalSince1970: $0) } ?? Date(), isByPage: isByPage)
        case "Page.frameNavigated":
            let frame = params["frame"], address = (frame["url"].string ?? "") + (frame["urlFragment"].string ?? "")
            guard frame["parentId"].isNull, let steps else { return }
            let visit = frame["loaderId"].string.flatMap { visits.removeValue(forKey: $0) }
            field = nil
            // The page of these steps is gone, so a picture now would show another one.
            for step in steps.suffix(5) where step.kind == .fill || step.kind == .choose { pictures.removeValue(forKey: step.id)?.cancel() }
            guard frame["unreachableUrl"].isNull, isInScope(address) else { return }
            if visit?.isByPage == true, isInScope(tab.address), let last = steps.last {
                // Where a click leads is not a step of its own, but its picture should show it.
                if [.click, .press, .submit].contains(last.kind), Date().timeIntervalSince(last.date) < 30 { shoot(last.id, tab) }
            } else { add(Recording.Step(date: visit?.date ?? Date(), kind: .open, label: Recording.clean(address)), tab) }
        default: break
        }
    }

    private func add(_ step: Recording.Step, _ tab: BrowserTab) {
        guard let recording, let steps else { return }
        hunt?.update(recording: recording) { $0.steps.append(step) }
        shoot(step.id, tab)
        if steps.count + 1 >= Recording.limit {
            stop()
            hunt?.problem = "The recording stopped at \(Recording.limit) steps, the most it can hold"
        }
    }
    private func change(_ step: UUID, _ edit: (inout Recording.Step) -> Void) { if let recording { hunt?.update(step: step, of: recording, edit) } }

    // MARK: Pictures

    /// A moment later, so the page has time to answer. More of the same step starts the wait again.
    private func shoot(_ step: UUID, _ tab: BrowserTab) {
        guard let recording, let window else { return }
        pictures[step]?.cancel()
        pictures[step] = Task {
            try? await Task.sleep(for: .milliseconds(500))
            while isShooting, !Task.isCancelled { try? await Task.sleep(for: .milliseconds(50)) }
            guard !Task.isCancelled else { return }
            isShooting = true
            let picture = await picture(of: tab, in: window)
            isShooting = false
            guard !Task.isCancelled else { return }
            pictures[step] = nil
            if let picture, hunt?.project?.id == window.project { hunt?.keep(picture, for: step, of: recording) }
            if self.recording == nil, pictures.isEmpty { self.window = nil }
        }
    }

    private func place(of tab: BrowserTab, in window: BrowserWindow) async -> String {
        guard let frame = try? await window.cdp.call("Page.getFrameTree", session: tab.session, timeout: 5)["frameTree"]["frame"] else { return "" }
        return (frame["url"].string ?? "") + (frame["urlFragment"].string ?? "")
    }

    /// Nothing comes out if the page changed or left the scope on the way, or if a secret could be seen.
    private func picture(of tab: BrowserTab, in window: BrowserWindow) async -> Data? {
        for turn in 0..<20 {
            guard !Task.isCancelled, await isInScope(place(of: tab, in: window)) else { return nil }
            let cover: JSON = ["expression": .text(Recording.cover(waits: turn < 19) + CDP.mark), "allowUnsafeEvalBlockedByCSP": true]
            guard let answer = try? await window.cdp.call("Runtime.evaluate", cover, session: tab.session, timeout: 5), answer["exceptionDetails"].isNull else { return nil }
            guard let id = answer["result"]["objectId"].string else { try? await Task.sleep(for: .milliseconds(250)); continue }
            let shot = try? await window.cdp.call("Page.captureScreenshot", ["format": "jpeg", "quality": 70], session: tab.session, timeout: 5)
            // This fails when the page that was covered is no longer there.
            let undone = try? await window.cdp.call("Runtime.callFunctionOn", ["objectId": .text(id), "functionDeclaration": .text("function() { return this.restore(); }" + CDP.mark), "returnByValue": true], session: tab.session, timeout: 5)
            window.cdp.post("Runtime.releaseObject", ["objectId": .text(id)], session: tab.session)
            guard undone?["result"]["value"].bool == true, await isInScope(place(of: tab, in: window)) else { return nil }
            return shot?["data"].string.flatMap { Data(base64Encoded: $0) }
        }
        return nil
    }
}

extension Hunt {
    func update(recording id: UUID, _ edit: (inout Recording) -> Void) {
        change { project in if let index = project.recordings.firstIndex(where: { $0.id == id }) { edit(&project.recordings[index]) } }
    }
    func update(step id: UUID, of recording: UUID, _ edit: (inout Recording.Step) -> Void) {
        update(recording: recording) { one in if let index = one.steps.firstIndex(where: { $0.id == id }) { edit(&one.steps[index]) } }
    }
    private func step(_ id: UUID, of recording: UUID) -> Recording.Step? { project?.recordings.first { $0.id == recording }?.steps.first { $0.id == id } }

    /// Only the person using this Mac can open the pictures.
    fileprivate func keep(_ picture: Data, for id: UUID, of recording: UUID) {
        guard let step = step(id, of: recording), let files else { return }
        let new = UUID()
        do {
            try FileManager.default.createDirectory(at: files, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            guard FileManager.default.createFile(atPath: files.appending(path: Recording.file(new)).path, contents: picture, attributes: [.posixPermissions: 0o600]) else { throw CocoaError(.fileWriteUnknown) }
        } catch { return problem = "The picture of a step could not be saved: \(error.localizedDescription)" }
        update(step: id, of: recording) { $0.picture = new }
        if let old = step.picture { erase([old]) }
    }
    private func erase(_ pictures: [UUID]) {
        guard let files else { return }
        for file in pictures.map({ files.appending(path: Recording.file($0)) }) where FileManager.default.fileExists(atPath: file.path) {
            do { try FileManager.default.removeItem(at: file) } catch { problem = "A picture could not be deleted: \(error.localizedDescription)" }
        }
    }
    func deletePicture(of step: UUID, in recording: UUID) {
        guard let picture = self.step(step, of: recording)?.picture else { return }
        update(step: step, of: recording) { $0.picture = nil }
        erase([picture])
    }
    func deleteStep(_ id: UUID, of recording: UUID) {
        deletePicture(of: id, in: recording)
        update(recording: recording) { $0.steps.removeAll { $0.id == id } }
    }
    func deleteRecording(_ id: UUID) {
        guard let project, let old = project.recordings.first(where: { $0.id == id }) else { return }
        let recorder = Recorder.of(project.id)
        if recorder.recording == id { recorder.stop() }
        change { project in
            project.recordings.removeAll { $0.id == id }
            for index in project.findings.indices { project.findings[index].proofs.removeAll { $0 == id } }
        }
        erase(old.steps.compactMap(\.picture))
    }

    /// The steps go after what is already written.
    func use(_ id: UUID, in given: UUID?, with exchanges: [UUID]) {
        guard let recording = project?.recordings.first(where: { $0.id == id }) else { return }
        if given == nil { addFinding(proof: id) }
        guard let target = given ?? finding else { return }
        let text = recording.stepsText
        update(target) { finding in
            if !finding.steps.contains(text) { finding.steps = finding.steps.isEmpty ? text : finding.steps + "\n\n" + text }
            for proof in [id] + exchanges where !finding.proofs.contains(proof) { finding.proofs.append(proof) }
        }
        (finding, pocket) = (target, .report)
    }
}

/// Records what you do in the browser, and turns it into the steps of a report.
struct RecordTab: View {
    let hunt: Hunt
    @State private var chosen: UUID?

    private var window: BrowserWindow? { hunt.chrome.window.flatMap { $0.project == hunt.project?.id ? $0 : nil } }
    private var recordings: [Recording] { (hunt.project?.recordings.filter { one in hunt.past.map { one.date < $0 } ?? true } ?? []).sorted { $0.date > $1.date } }

    var body: some View {
        if let project = hunt.project, !project.isExample {
            content(Recorder.of(project.id)).onChange(of: hunt.recording, initial: true) { if let asked = hunt.recording { (chosen, hunt.recording) = (asked, nil) } }
        } else {
            Empty(title: "Nothing to record here", text: "The sites of the example do not exist. Create a project to record what you do in its sites.")
        }
    }

    private func content(_ recorder: Recorder) -> some View {
        let recordings = recordings, shown = recordings.first { $0.id == chosen } ?? recordings.first
        return VStack(spacing: 10) {
            bar(recorder)
            if let shown {
                HStack(alignment: .top, spacing: 12) {
                    ScrollView { LazyVStack(spacing: 6) { ForEach(recordings) { row($0, isOn: $0.id == shown.id, isLive: $0.id == recorder.recording) } }.padding(.bottom, PocketView.beltSpace) }
                        .scrollIndicators(.never)
                        .frame(width: 230)
                    RecordingEditor(hunt: hunt, recording: shown, isLive: shown.id == recorder.recording).id(shown.id)
                }
            } else {
                Empty(title: "Show how it happens", text: window == nil ? "Open an account in Live first. Then record what you do there, with a picture of each step." : "Press Record and use the browser. Each click, field and page becomes a step, with a picture.")
            }
        }
    }

    private func bar(_ recorder: Recorder) -> some View {
        HStack(spacing: 12) {
            if recorder.recording != nil { Circle().fill(Palette.bad).frame(width: 8, height: 8).accessibilityHidden(true) }
            VStack(alignment: .leading, spacing: 2) {
                Text(recorder.recording != nil ? "Recording" : window.map { "Record \($0.account.name)" } ?? "No browser is open").font(.wide(13, .heavy)).lineLimit(1)
                Text("Only pages in scope. Passwords, cards and codes are hidden, in the text and in the pictures.").font(.system(size: 12, weight: .medium)).foregroundStyle(Palette.soft).lineLimit(2)
            }
            Spacer(minLength: 0)
            if recorder.recording != nil {
                Button { withAnimation(.liquid) { recorder.stop() } } label: { Label("Stop", systemImage: "stop.fill") }.buttonStyle(Pill(tone: .dark))
            } else {
                Button { if let window { Task { await recorder.start(window, for: hunt); chosen = recorder.recording ?? chosen } } } label: { Label("Record", systemImage: "record.circle") }
                    .buttonStyle(Pill(tone: .hot)).disabled(window == nil || recorder.isStarting).opacity(window == nil ? 0.45 : 1)
                    .help(window == nil ? "Open an account in Live first" : "Write down what you do in this window")
            }
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 12)
        .background(Palette.mist, in: .rect(cornerRadius: 26, style: .continuous))
    }

    private func row(_ recording: Recording, isOn: Bool, isLive: Bool) -> some View {
        Button { chosen = recording.id } label: {
            VStack(alignment: .leading, spacing: 2) {
                Text(recording.title).font(.system(size: 13, weight: .bold)).lineLimit(2).multilineTextAlignment(.leading)
                Text(isLive ? "Recording now" : "\(recording.steps.count) \(recording.steps.count == 1 ? "step" : "steps"), \(recording.date.formatted(date: .abbreviated, time: .shortened))").lineLimit(1).font(.system(size: 12, weight: .medium)).opacity(0.65)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(14)
            .foregroundStyle(isOn ? Palette.onInk : Palette.ink)
            .background(isOn ? Palette.ink : Palette.mist, in: .rect(cornerRadius: 22, style: .continuous))
            .contentShape(.rect)
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(isOn ? .isSelected : [])
    }
}

private struct RecordingEditor: View {
    let hunt: Hunt
    let recording: Recording
    let isLive: Bool
    @State private var title = ""
    @State private var picked: Set<UUID> = []
    @State private var large: Large?
    @State private var isDeleting = false

    private struct Large: Identifiable { let id: UUID, number: Int, sentence: String }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                TextField("Name of this recording", text: $title).textFieldStyle(.plain).font(.wide(18, .heavy))
                    .onChange(of: title) { if !title.allSatisfy(\.isWhitespace), title != recording.title { hunt.update(recording: recording.id) { $0.title = title } } }
                Menu(picked.isEmpty ? "Use in a finding" : "Use with \(picked.count) \(picked.count == 1 ? "request" : "requests")") {
                    Button("New finding") { use(nil) }
                    if !hunt.findings.isEmpty { Divider() }
                    ForEach(hunt.findings) { finding in Button(finding.name) { use(finding.id) } }
                }
                .menuStyle(.button).buttonStyle(Pill(tone: .hot)).fixedSize().disabled(isLive || recording.steps.isEmpty).opacity(isLive || recording.steps.isEmpty ? 0.45 : 1)
                .help(isLive ? "Stop the recording first" : "Writes the steps, and keeps the recording and the requests you picked as proof")
                Button { isDeleting = true } label: { Image(systemName: "trash.fill") }.buttonStyle(Pill(tone: .back, isRound: true)).help("Delete this recording").accessibilityLabel("Delete this recording")
            }
            if recording.steps.isEmpty {
                Text(isLive ? "Use the browser. What you do in pages in scope shows here." : "This recording has no steps.").font(.system(size: 13, weight: .medium)).foregroundStyle(Palette.soft).frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            } else {
                ScrollView {
                    LazyVStack(spacing: 8) { ForEach(Array(recording.steps.enumerated()), id: \.element.id) { row($0.offset + 1, $0.element) } }
                }
                .scrollIndicators(.never)
            }
        }
        .padding(18)
        .background(Palette.mist, in: .rect(cornerRadius: 30, style: .continuous))
        .padding(.bottom, PocketView.beltSpace)
        .onAppear { title = recording.title }
        .confirmationDialog("Delete this recording?", isPresented: $isDeleting) {
            Button("Delete", role: .destructive) { withAnimation(.liquid) { hunt.deleteRecording(recording.id) } }
        } message: { Text("Its pictures are deleted too, and it leaves the findings that use it as proof.") }
        .sheet(item: $large) { one in
            VStack(alignment: .leading, spacing: 14) {
                HStack {
                    Text("Step \(one.number)").font(.wide(20, .heavy))
                    Text(one.sentence).font(.system(size: 13, weight: .medium)).foregroundStyle(Palette.soft).lineLimit(1).truncationMode(.middle)
                    Spacer()
                    Button("Done") { large = nil }.buttonStyle(Pill()).keyboardShortcut(.cancelAction)
                }
                Picture(file: file(one.id), size: 2400, name: "Picture of step \(one.number)").frame(maxWidth: .infinity, maxHeight: .infinity)
            }
            .padding(24)
            .frame(width: 860, height: 620)
            .background(Palette.back)
            .foregroundStyle(Palette.ink)
        }
    }

    private func file(_ picture: UUID) -> URL? { hunt.files?.appending(path: Recording.file(picture)) }
    private func use(_ finding: UUID?) {
        let chosen = hunt.exchanges.filter { picked.contains($0.id) }.sorted { $0.date < $1.date }.map(\.id)
        withAnimation(.liquid) { hunt.use(recording.id, in: finding, with: chosen) }
    }

    private func row(_ number: Int, _ step: Recording.Step) -> some View {
        let exchanges = recording.exchanges(after: step.id, in: hunt.exchanges)
        return HStack(alignment: .top, spacing: 12) {
            Text("\(number)").font(.wide(12, .heavy)).monospacedDigit().frame(minWidth: 26, minHeight: 26).background(Palette.mistHover, in: .capsule)
            VStack(alignment: .leading, spacing: 8) {
                TextField("What happens in this step", text: Binding { step.sentence } set: { new in if new != step.sentence { hunt.update(step: step.id, of: recording.id) { $0.text = new } } }, axis: .vertical)
                    .textFieldStyle(.plain).font(.system(size: 13, weight: .semibold)).lineLimit(1...4)
                HStack(spacing: 14) {
                    if !exchanges.isEmpty { requests(exchanges) }
                    if !step.isHidden, !step.value.isEmpty {
                        Button("Hide the value") { hunt.update(step: step.id, of: recording.id) { ($0.value, $0.isHidden, $0.text) = ("", true, nil) } }
                            .help("Writes [hidden] in its place. Pictures may still show it, so look at them too")
                    }
                    if step.picture != nil { Button("Remove picture") { withAnimation(.liquid) { hunt.deletePicture(of: step.id, in: recording.id) } } }
                    Button("Remove step") { withAnimation(.liquid) { hunt.deleteStep(step.id, of: recording.id) } }
                }
                .buttonStyle(.plain).font(.system(size: 12, weight: .semibold)).foregroundStyle(Palette.mark).lineLimit(1)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            if let picture = step.picture {
                Button { large = Large(id: picture, number: number, sentence: step.sentence) } label: { Picture(file: file(picture), size: 320, name: "Picture of step \(number)").frame(width: 112, height: 70) }
                    .buttonStyle(.plain).help("See it large")
            }
        }
        .padding(14)
        .background(Palette.back, in: .rect(cornerRadius: 22, style: .continuous))
    }

    private func requests(_ exchanges: [Exchange]) -> some View {
        let count = exchanges.count { picked.contains($0.id) }
        return Menu("\(exchanges.count) \(exchanges.count == 1 ? "request" : "requests")\(count > 0 ? ", \(count) picked" : "")") {
            ForEach(exchanges.prefix(50)) { one in
                Toggle("\(one.method) \(one.host)\(one.path.prefix(80)) (\(one.status))", isOn: Binding { picked.contains(one.id) } set: { if $0 { picked.insert(one.id) } else { picked.remove(one.id) } })
            }
        }
        .menuStyle(.button).fixedSize().help("What the site was asked after this step. Pick the ones to keep as proof")
    }
}

/// A picture from the disk, read away from the screen.
private struct Picture: View {
    let file: URL?
    let size: Int
    let name: String
    @State private var image: CGImage?
    @State private var isMissing = false

    var body: some View {
        ZStack {
            if let image { Image(decorative: image, scale: 1).resizable().scaledToFit().clipShape(.rect(cornerRadius: 10, style: .continuous)) }
            else if isMissing { Text("The picture is gone").font(.system(size: 12, weight: .medium)).foregroundStyle(Palette.soft).multilineTextAlignment(.center) }
            else { ProgressView().controlSize(.small) }
        }
        .contentShape(.rect)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(name)
        .task(id: file) {
            guard let file else { return isMissing = true }
            image = await Self.read(file, size)
            isMissing = image == nil
        }
    }

    @concurrent private nonisolated static func read(_ file: URL, _ size: Int) async -> CGImage? {
        guard let source = CGImageSourceCreateWithURL(file as CFURL, nil) else { return nil }
        return CGImageSourceCreateThumbnailAtIndex(source, 0, [kCGImageSourceCreateThumbnailFromImageAlways: true, kCGImageSourceThumbnailMaxPixelSize: size] as CFDictionary)
    }
}

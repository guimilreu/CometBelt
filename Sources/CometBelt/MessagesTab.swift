import Observation
import SwiftUI

/// What was heard in each project. It stays while the app is open, also when the tab is not on the screen.
@Observable final class MessageDesk {
    static let shared = MessageDesk()
    private static let key = "messages"

    private(set) var isOn = false
    private var logs: [UUID: MessageLog] = [:]

    func log(of project: UUID?) -> MessageLog { project.flatMap { logs[$0] } ?? MessageLog() }
    func start(_ chrome: Chrome) {
        isOn = true
        chrome.setProbe(Self.key, PageMessages.probe) { [weak self, weak chrome] value, _, window in
            guard let self, let chrome else { return }
            logs[window.project, default: MessageLog()].take(value, scope: chrome.scope(of: window.project))
        }
    }
    func stop(_ chrome: Chrome) {
        isOn = false
        chrome.setProbe(Self.key, nil)
    }
    func clear(_ project: UUID?) { if let project { logs[project] = nil } }
}

/// The messages that pages send to each other, and the functions that receive them.
struct MessagesTab: View {
    let hunt: Hunt
    @State private var showsListeners = false
    @State private var filter = ""
    @State private var chosen: UUID?

    private var desk: MessageDesk { .shared }

    var body: some View {
        let log = desk.log(of: hunt.project?.id)
        let messages = log.messages.reversed().filter { fits($0.origin, $0.page, $0.data) }, listeners = log.listeners.reversed().filter { fits($0.page, $0.source, $0.hint) }
        VStack(spacing: 10) {
            HStack(spacing: 6) {
                if desk.isOn { Button("Stop") { desk.stop(hunt.chrome) }.buttonStyle(Pill(tone: .dark)).help("Stop listening to messages") } else {
                    Button("Listen") { desk.start(hunt.chrome) }.buttonStyle(Pill(tone: .hot)).help("Show the messages of the pages in scope")
                }
                choice("Messages (\(log.messages.count))", false)
                choice("Listeners (\(log.listeners.count))", true)
                Field(hint: "Filter", text: $filter)
                Button { hunt.chrome.window?.reload() } label: { Image(systemName: "arrow.clockwise") }
                    .buttonStyle(Pill(isRound: true)).help("Reload the page").accessibilityLabel("Reload the page").disabled(hunt.chrome.window == nil)
                Button { withAnimation(.liquid) { desk.clear(hunt.project?.id); chosen = nil } } label: { Image(systemName: "trash.fill") }
                    .buttonStyle(Pill(isRound: true)).help("Clear messages and listeners").accessibilityLabel("Clear messages and listeners").disabled(log == MessageLog())
            }
            if log.isCut {
                Text("A page sent more than \(PageMessages.visitLimit.formatted()) messages in one visit. The rest only shows after a reload.")
                    .font(.system(size: 12, weight: .medium)).foregroundStyle(Palette.soft).frame(maxWidth: .infinity, alignment: .leading).padding(.horizontal, 18)
            }
            HStack(alignment: .top, spacing: 12) {
                if showsListeners { list(listeners, isEmpty: log.listeners.isEmpty, row) } else { list(messages, isEmpty: log.messages.isEmpty, row) }
                Group {
                    if showsListeners, let one = listeners.first(where: { $0.id == chosen }) {
                        panel(one.hint, "\(one.page)\n\(one.advice)", one.source, Evidence(id: one.id, date: one.date, title: "Message listener of \(one.host)", host: one.host, text: one.text, pocket: Pocket.browser.rawValue))
                    } else if !showsListeners, let one = messages.first(where: { $0.id == chosen }) {
                        panel("From \(one.origin)", "To \(one.page)", one.data, Evidence(id: one.id, date: one.date, title: "Message from \(one.origin) to \(one.host)", host: one.host, text: one.text, pocket: Pocket.browser.rawValue))
                    }
                }
                .frame(maxWidth: 420)
                .padding(.bottom, PocketView.beltSpace)
                .transition(.move(edge: .trailing).combined(with: .opacity))
            }
        }
    }

    private func fits(_ texts: String...) -> Bool { filter.isEmpty || texts.contains { $0.localizedCaseInsensitiveContains(filter) } }

    private func choice(_ title: String, _ value: Bool) -> some View {
        Button(title) { withAnimation(.liquid) { (showsListeners, chosen) = (value, nil) } }
            .buttonStyle(Pill(tone: showsListeners == value ? .dark : .mist)).monospacedDigit().fixedSize().accessibilityAddTraits(showsListeners == value ? .isSelected : [])
    }

    @ViewBuilder private func list<One: Identifiable>(_ shown: [One], isEmpty: Bool, _ row: @escaping (One) -> some View) -> some View {
        if !shown.isEmpty {
            ScrollView { LazyVStack(spacing: 2) { ForEach(shown) { row($0) } }.padding(.bottom, PocketView.beltSpace) }
        } else if !isEmpty { Empty(title: "Nothing fits the filter", text: "Try fewer letters.") } else {
            Empty(title: showsListeners ? "No listeners yet" : "No messages yet", text: desk.isOn ? "Only pages in scope show here. Reload the ones that were already open." : "Press Listen, then open or reload a page in scope.")
        }
    }

    private func row(_ one: PageMessage) -> some View {
        line(one.id, one.date) {
            Text(one.origin).fontWeight(.bold).lineLimit(1).truncationMode(.middle).frame(width: chosen == nil ? 190 : 130, alignment: .leading)
            // With the panel open there is no room, and the panel says it.
            if chosen == nil { Text(one.page).opacity(0.65).lineLimit(1).truncationMode(.middle).frame(width: 170, alignment: .leading) }
            Text(one.data.prefix(200)).lineLimit(1).frame(maxWidth: .infinity, alignment: .leading)
        }
    }
    private func row(_ one: PageListener) -> some View {
        line(one.id, one.date) {
            Text(one.page).fontWeight(.bold).lineLimit(1).truncationMode(.middle).frame(maxWidth: .infinity, alignment: .leading)
            Text(one.hint).foregroundStyle(chosen == one.id ? Palette.onInk : one.mentionsOrigin == false ? Palette.mark : Palette.soft).lineLimit(1).fixedSize()
        }
    }
    private func line(_ id: UUID, _ date: Date, @ViewBuilder content: () -> some View) -> some View {
        let isOn = id == chosen
        return Button { withAnimation(.liquid) { chosen = isOn ? nil : id } } label: {
            HStack(spacing: 12) {
                Text(date.formatted(date: .omitted, time: .standard)).opacity(0.65).lineLimit(1).frame(width: 80, alignment: .leading)
                content()
                if hunt.findings.contains(where: { $0.proofs.contains(id) }) { Image(systemName: "bookmark.fill").foregroundStyle(Palette.hot).accessibilityLabel("Kept as proof") }
            }
            .font(.system(size: 13, weight: .medium))
            .monospacedDigit()
            .padding(.horizontal, 18)
            .frame(height: 32)
            .foregroundStyle(isOn ? Palette.onInk : Palette.ink)
            .background(isOn ? Palette.ink : .clear, in: .capsule)
            .contentShape(.capsule)
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(isOn ? .isSelected : [])
    }

    private func panel(_ title: String, _ detail: String, _ text: String, _ evidence: Evidence) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(title).font(.wide(16, .heavy)).lineLimit(1).truncationMode(.middle)
            Text(detail).font(.system(size: 12, weight: .semibold)).foregroundStyle(.white.opacity(0.65)).lineLimit(4).textSelection(.enabled)
            CodeText(text, color: Palette.onPanel)
            HStack(spacing: 6) {
                Menu("Keep as proof") {
                    Button("New finding") { withAnimation(.liquid) { keep(evidence); hunt.addFinding(proof: evidence.id) } }
                    if !hunt.findings.isEmpty { Divider() }
                    ForEach(hunt.findings) { finding in
                        Toggle(finding.name, isOn: Binding { finding.proofs.contains(evidence.id) } set: { _ in keep(evidence); hunt.toggle(evidence.id, in: finding.id) })
                    }
                }
                .menuStyle(.button)
                .buttonStyle(Pill(tone: .hot))
                .fixedSize()
                Button("Copy") { PocketView.copy(text) }.buttonStyle(Pill(tone: .ghost))
            }
        }
        .foregroundStyle(.white)
        .padding(20)
        .background(Palette.panel, in: .rect(cornerRadius: 30, style: .continuous))
    }
    private func keep(_ evidence: Evidence) {
        if hunt.project?.evidence.contains(where: { $0.id == evidence.id }) == false { hunt.add { $0.evidence.append(evidence) } }
    }
}

import SwiftUI

/// Two answers side by side: what was added, removed and changed from the first to the second.
struct CompareView: View {
    let hunt: Hunt
    let first: Exchange
    @SwiftUI.Environment(\.dismiss) private var dismiss
    @State private var second: Exchange?
    @State private var others: [Exchange] = []
    @State private var search = ""
    @State private var showsNoise = false
    @State private var result: Compare?

    init(hunt: Hunt, first: Exchange, second: Exchange? = nil) {
        self.hunt = hunt
        self.first = first
        _second = State(initialValue: second)
    }

    private struct Question: Equatable { var second: UUID?, showsNoise: Bool }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Compare answers").font(.wide(26, .black)).tracking(-0.5)
            VStack(spacing: 6) {
                name("First", first)
                if let second { name("Second", second) }
            }
            if second == nil { picker } else if let result { differences(result) } else { ProgressView().controlSize(.small).frame(maxWidth: .infinity, maxHeight: .infinity).accessibilityLabel("Comparing") }
            HStack(spacing: 8) {
                if second != nil {
                    Button("Choose another") { withAnimation(.liquid) { (second, result) = (nil, nil) } }.buttonStyle(Pill())
                    Button("Show values that always change") { showsNoise.toggle() }
                        .buttonStyle(Pill(tone: showsNoise ? .dark : .mist))
                        .help("Dates, ages, ETags, request ids and the time of the answer")
                        .accessibilityAddTraits(showsNoise ? .isSelected : [])
                }
                Spacer()
                Button("Close") { dismiss() }.buttonStyle(Pill()).keyboardShortcut(.cancelAction)
            }
        }
        .padding(28)
        .frame(width: 780, height: 620)
        .background(Palette.back)
        .foregroundStyle(Palette.ink)
        .onAppear {
            let host = first.host
            others = hunt.exchanges.filter { $0.id != first.id }.map { (isSame: $0.host == host, one: $0) }
                .sorted { $0.isSame != $1.isSame ? $0.isSame : $0.one.date > $1.one.date }.map(\.one)
        }
        .task(id: Question(second: second?.id, showsNoise: showsNoise)) {
            guard let second else { return }
            let new = await Compare.of(first, second, showsNoise: showsNoise)
            if !Task.isCancelled { result = new }
        }
    }

    private func name(_ title: String, _ exchange: Exchange) -> some View {
        HStack(spacing: 12) {
            Text(title).foregroundStyle(Palette.soft).frame(width: 52, alignment: .leading)
            line(exchange)
        }
        .font(.system(size: 13, weight: .medium))
        .monospacedDigit()
        .padding(.horizontal, 18)
        .frame(height: 36)
        .background(Palette.mist, in: .capsule)
        .help(exchange.url)
        .accessibilityElement(children: .combine)
    }

    @ViewBuilder private func line(_ exchange: Exchange) -> some View {
        Text(exchange.method).fontWeight(.bold).frame(width: 62, alignment: .leading)
        Text("\(Text(exchange.host).foregroundStyle(Palette.soft))\(exchange.path)").lineLimit(1).truncationMode(.middle).frame(maxWidth: .infinity, alignment: .leading)
        Text(exchange.date.formatted(date: .abbreviated, time: .standard)).foregroundStyle(Palette.soft).fixedSize()
        Text("\(exchange.status)").fontWeight(.bold).foregroundStyle(exchange.status >= 500 ? Palette.bad : Palette.ink)
    }

    // MARK: The second answer

    @ViewBuilder private var picker: some View {
        let found = search.isEmpty ? others : others.filter { "\($0.method) \($0.url) \($0.status)".localizedCaseInsensitiveContains(search) }
        if others.isEmpty { Empty(title: "Nothing to compare with", text: "Send another request, and its answer will be here.") } else {
            Field(hint: "Choose the second answer, or search by address", text: $search)
            if found.isEmpty { Empty(title: "No request like that", text: "Try a part of its address.") } else {
                ScrollView {
                    LazyVStack(spacing: 2) {
                        ForEach(found) { exchange in
                            Button { withAnimation(.liquid) { second = exchange } } label: {
                                HStack(spacing: 12) { line(exchange) }
                                    .font(.system(size: 13, weight: .medium)).monospacedDigit().padding(.horizontal, 18).frame(height: 32).contentShape(.capsule)
                            }
                            .buttonStyle(.plain)
                            .help("Compare with this answer")
                        }
                    }
                }
            }
        }
    }

    // MARK: The differences

    @ViewBuilder private func differences(_ result: Compare) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(summary(result)).font(.system(size: 13, weight: .semibold)).monospacedDigit()
            ForEach(result.notes, id: \.self) { Text($0).font(.system(size: 12, weight: .medium)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true) }
        }
        .padding(.horizontal, 18)
        if result.changes.isEmpty { Empty(title: "These answers are the same", text: result.hidden > 0 ? "Only values that always change are different." : "") } else {
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 6) {
                    section("Added", "Only in the second", result.changes.filter { $0.old == nil })
                    section("Removed", "Only in the first", result.changes.filter { $0.new == nil })
                    section("Changed", "From the first to the second", result.changes.filter { $0.old != nil && $0.new != nil })
                }
            }
        }
    }

    private func summary(_ result: Compare) -> String {
        // Never says 100% while something is different.
        let percent = result.changes.isEmpty ? 100 : min(99, Int((result.likeness * 100).rounded()))
        return "\(percent)% alike" + (result.hidden == 0 ? "" : ", \(result.hidden) \(result.hidden == 1 ? "value that always changes" : "values that always change") left out")
    }

    private static let limit = 500

    @ViewBuilder private func section(_ title: String, _ detail: String, _ changes: [Compare.Change]) -> some View {
        if !changes.isEmpty {
            HStack(spacing: 8) {
                Text("\(title) (\(changes.count))").font(.wide(13, .bold))
                Text(detail).font(.system(size: 12, weight: .medium)).foregroundStyle(Palette.soft)
            }
            .padding(.horizontal, 18)
            .padding(.top, 8)
            ForEach(changes.prefix(Self.limit)) { ChangeRow(change: $0) }
            if changes.count > Self.limit { Text("And \(changes.count - Self.limit) more").font(.system(size: 12, weight: .medium)).foregroundStyle(Palette.soft).padding(.horizontal, 18) }
        }
    }
}

private struct ChangeRow: View {
    let change: Compare.Change
    @State private var isOpen = false

    private static let shown = 160

    var body: some View {
        let isLong = [change.old, change.new].contains { $0.map { $0.utf8.count > Self.shown || $0.contains(where: \.isNewline) } ?? false }
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
                Text(change.path.isEmpty ? "Whole body" : change.path).font(.system(size: 13, weight: .bold)).lineLimit(1).truncationMode(.middle).textSelection(.enabled).help(change.path)
                if change.place == .header { Text("Header").font(.system(size: 12, weight: .medium)).foregroundStyle(Palette.soft) }
                Spacer(minLength: 0)
                if isLong { Button(isOpen ? "Show less" : "Show all") { withAnimation(.liquid) { isOpen.toggle() } }.buttonStyle(.plain).font(.system(size: 12, weight: .semibold)).foregroundStyle(Palette.mark) }
            }
            if isOpen {
                if let old = change.old { whole("First", old) }
                if let new = change.new { whole("Second", new) }
            } else {
                let start = start
                if let old = change.old { excerpt("First", old, from: start) }
                if let new = change.new { excerpt("Second", new, from: start) }
            }
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Palette.mist, in: .rect(cornerRadius: 20, style: .continuous))
    }

    /// Two long values may only differ far from their start, so what is shown begins a little before that.
    private var start: Int {
        guard let old = change.old, let new = change.new, max(old.utf8.count, new.utf8.count) > Self.shown else { return 0 }
        return max(0, zip(old, new).prefix { $0 == $1 }.count - 30)
    }

    private func excerpt(_ side: String, _ text: String, from start: Int) -> some View {
        let rest = text.dropFirst(start), part = rest.prefix(Self.shown)
        let short = "\(start > 0 ? "…" : "")\(part)\(part.endIndex < rest.endIndex ? "…" : "")"
        return HStack(alignment: .firstTextBaseline, spacing: 10) {
            label(side)
            Text(text.isEmpty ? "(empty)" : short)
                .font(.system(size: 12, weight: .medium, design: .monospaced)).lineLimit(3).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading)
        }
    }
    private func whole(_ side: String, _ text: String) -> some View {
        HStack(alignment: .top, spacing: 10) {
            label(side)
            CodeText(text, color: NSColor(Palette.ink)).frame(height: text.utf8.count > 600 || text.count(where: \.isNewline) > 6 ? 200 : 100)
        }
    }
    private func label(_ side: String) -> some View { Text(side).font(.system(size: 12, weight: .semibold)).foregroundStyle(Palette.soft).frame(width: 52, alignment: .leading) }
}

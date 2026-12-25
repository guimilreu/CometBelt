import SwiftUI
import UniformTypeIdentifiers

/// Write a request, send it, and look at what came back.
struct WebPocket: View {
    @Bindable var hunt: Hunt
    @State private var isWritingMore = false
    @State private var showsWaiting = false
    @State private var isPicking = false

    private static let methods = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]

    var body: some View {
        VStack(spacing: 10) {
            composer
            if isWritingMore {
                HStack(spacing: 10) { area("Headers", $hunt.draft.headers); area("Body", $hunt.draft.body) }
                    .frame(height: 130)
                    .transition(.move(edge: .top).combined(with: .opacity))
            }
            HStack(alignment: .top, spacing: 12) {
                VStack(spacing: 4) {
                    header
                    if showsWaiting { waiting } else { requests }
                }
                if let exchange = hunt.exchanges.first(where: { $0.id == hunt.exchange }) {
                    ExchangeView(hunt: hunt, exchange: exchange) { withAnimation(.liquid) { (hunt.pocket, isWritingMore) = (.web, true) } }
                        .frame(maxWidth: 460)
                        .padding(.bottom, PocketView.beltSpace)
                        .transition(.move(edge: .trailing).combined(with: .opacity))
                }
            }
        }
        .padding([.horizontal, .top], 14)
        .fileImporter(isPresented: $isPicking, allowedContentTypes: [UTType(filenameExtension: "har") ?? .json, .json]) { result in
            guard case .success(let url) = result else { return }
            let isOpen = url.startAccessingSecurityScopedResource()
            defer { if isOpen { url.stopAccessingSecurityScopedResource() } }
            do { let data = try Data(contentsOf: url); withAnimation(.liquid) { hunt.bringIn(data) } } catch { hunt.problem = error.localizedDescription }
        }
    }

    private var composer: some View {
        HStack(spacing: 6) {
            Menu(hunt.draft.method) { ForEach(Self.methods, id: \.self) { method in Button(method) { hunt.draft.method = method } } }
                .menuStyle(.button)
                .buttonStyle(Pill())
                .fixedSize()
                .accessibilityLabel("Method")
            Field(hint: "https://", text: $hunt.draft.address, isCode: true, onSubmit: send)
            Button { withAnimation(.liquid) { isWritingMore.toggle() } } label: { Image(systemName: "text.alignleft") }
                .buttonStyle(Pill(tone: isWritingMore ? .dark : .mist, isRound: true)).help("Headers and body").accessibilityLabel("Headers and body")
            Button { isPicking = true } label: { Image(systemName: "square.and.arrow.down.fill") }
                .buttonStyle(Pill(isRound: true)).help("Bring in a HAR file, saved from the network panel of a browser").accessibilityLabel("Bring in a HAR file")
            Button(hunt.isSending ? "Sending…" : "Send", action: send).buttonStyle(Pill(tone: .hot)).disabled(hunt.isSending)
        }
    }

    private func send() { Task { await hunt.send() } }

    private func area(_ title: String, _ text: Binding<String>) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title).font(.wide(12, .bold))
            CodeText(text)
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 14)
        .background(Palette.mist, in: .rect(cornerRadius: 26, style: .continuous))
    }

    private var addresses: [String] { hunt.waiting.filter { hunt.host == nil || URL(string: $0)?.host()?.lowercased() == hunt.host } }

    private var header: some View {
        HStack(spacing: 16) {
            tab("Requests", isOn: !showsWaiting) { showsWaiting = false }
            tab("Not opened (\(addresses.count))", isOn: showsWaiting) { showsWaiting = true }
            Spacer()
            if let host = hunt.host {
                Button { withAnimation(.liquid) { hunt.host = nil } } label: { Label("Only \(host)", systemImage: "xmark") }
                    .buttonStyle(.plain).font(.system(size: 12, weight: .semibold)).foregroundStyle(Palette.mark).lineLimit(1).help("Show every site")
            }
        }
        .padding(.horizontal, 18)
        .frame(height: 38)
        .background(Palette.mist, in: .capsule)
    }
    private func tab(_ title: String, isOn: Bool, action: @escaping () -> Void) -> some View {
        Button(title, action: action).buttonStyle(.plain).font(.wide(12, .bold)).foregroundStyle(isOn ? Palette.ink : Palette.soft).fixedSize().accessibilityAddTraits(isOn ? .isSelected : [])
    }

    @ViewBuilder private var requests: some View {
        if hunt.shown.isEmpty { Empty(title: "No requests yet", text: "Write an address above and press Send.") } else {
            ScrollView { LazyVStack(spacing: 2) { ForEach(hunt.shown) { row($0) } }.padding(.bottom, PocketView.beltSpace) }
        }
    }

    @ViewBuilder private var waiting: some View {
        if addresses.isEmpty { Empty(title: "Nothing left behind", text: "Every address found in the pages was opened.") } else {
            ScrollView {
                LazyVStack(spacing: 2) {
                    ForEach(addresses, id: \.self) { address in
                        Button { hunt.write(address) } label: {
                            Text(address).font(.system(size: 13, weight: .medium)).lineLimit(1).truncationMode(.middle).frame(maxWidth: .infinity, alignment: .leading).padding(.horizontal, 18).frame(height: 32).contentShape(.capsule)
                        }
                        .buttonStyle(.plain)
                        .help("Write a request to this address")
                    }
                }
                .padding(.bottom, PocketView.beltSpace)
            }
        }
    }

    private func row(_ exchange: Exchange) -> some View {
        let isOn = exchange.id == hunt.exchange, isProof = hunt.findings.contains { $0.proofs.contains(exchange.id) }
        return Button { withAnimation(.liquid) { hunt.exchange = isOn ? nil : exchange.id } } label: {
            HStack(spacing: 12) {
                Text(exchange.date.formatted(date: .omitted, time: .shortened)).opacity(0.65).frame(width: 62, alignment: .leading)
                Text(exchange.method).fontWeight(.bold).frame(width: 62, alignment: .leading)
                Text("\(Text(exchange.host).foregroundStyle(isOn ? Palette.onInk.opacity(0.65) : Palette.soft))\(exchange.path)").lineLimit(1).truncationMode(.middle).frame(maxWidth: .infinity, alignment: .leading)
                if isProof { Image(systemName: "bookmark.fill").foregroundStyle(Palette.hot).accessibilityLabel("Kept as proof") }
                Text("\(exchange.status)").fontWeight(.bold).foregroundStyle(isOn ? Palette.onInk : exchange.status >= 500 ? Palette.bad : Palette.ink)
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
}

private struct ExchangeView: View {
    let hunt: Hunt
    let exchange: Exchange
    let onEdit: () -> Void
    @State private var showsRequest = false

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("\(exchange.method) \(exchange.path)").font(.wide(16, .heavy)).lineLimit(1).truncationMode(.middle)
            HStack(spacing: 14) {
                part("Response", isOn: !showsRequest) { showsRequest = false }
                part("Request", isOn: showsRequest) { showsRequest = true }
                Spacer()
                Text("\(exchange.status) in \(exchange.milliseconds) ms").font(.system(size: 12, weight: .semibold)).monospacedDigit().foregroundStyle(.white.opacity(0.65))
            }
            CodeText(showsRequest ? exchange.requestText : exchange.responseText, color: Palette.onPanel)
            HStack(spacing: 6) {
                Menu("Keep as proof") {
                    Button("New finding") { withAnimation(.liquid) { hunt.addFinding(proof: exchange.id) } }
                    if !hunt.findings.isEmpty { Divider() }
                    ForEach(hunt.findings) { finding in
                        Toggle(finding.name, isOn: Binding { finding.proofs.contains(exchange.id) } set: { _ in hunt.toggle(exchange.id, in: finding.id) })
                    }
                }
                .menuStyle(.button)
                .buttonStyle(Pill(tone: .hot))
                .fixedSize()
                Button("Edit and resend") { hunt.write(exchange); onEdit() }.buttonStyle(Pill(tone: .ghost))
            }
        }
        .foregroundStyle(.white)
        .padding(20)
        .background(Palette.panel, in: .rect(cornerRadius: 30, style: .continuous))
    }

    private func part(_ title: String, isOn: Bool, action: @escaping () -> Void) -> some View {
        Button(title, action: action).buttonStyle(.plain).font(.wide(12, .bold)).foregroundStyle(.white.opacity(isOn ? 1 : 0.5)).accessibilityAddTraits(isOn ? .isSelected : [])
    }
}

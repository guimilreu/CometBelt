import AppKit
import SwiftUI
import UniformTypeIdentifiers

/// Live packet capture & Wireshark-grade dissector, plus in-scope TLS, DNS wire and port/service scanner.
struct NetworkPocket: View {
    @Bindable var hunt: Hunt
    @State private var mode = Mode.live
    @State private var isWritingMore = false
    @State private var filter = Filter.all
    @State private var isPicking = false

    // Live / PCAP Wireshark state
    @State private var interfaces = NetInterface.all()
    @State private var selectedInterface = NetInterface.all().first?.name ?? "en0"
    @State private var bpfFilter = ""
    @State private var displayFilter = ""
    @State private var inScopeOnly = false
    @State private var isCapturing = false
    @State private var packets: [DissectedPacket] = []
    @State private var selectedPacketID: Int?
    @State private var packetInspectorTab = PacketTab.layers
    @State private var captureEngine = LiveCaptureEngine()

    private enum Mode: String, CaseIterable {
        case live = "Live Capture & PCAP"
        case probes = "Scanner, TLS & DNS"
    }

    private enum Filter: String, CaseIterable {
        case all = "All"
        case tls = "TLS"
        case tcp = "TCP"
        case dns = "DNS"
        case captures = "Captures"
    }

    private enum PacketTab: String, CaseIterable {
        case layers = "Layers"
        case stream = "Follow Stream"
        case hex = "Hex & ASCII"
        case conversations = "Conversations"
    }

    private static let checkKinds: [(NetKind, String)] = [
        (.tls, "TLS Audit (1.0–1.3)"),
        (.tcp, "TCP & Banner"),
        (.dns, "DNS Records (A..CAA)")
    ]

    private var captureTypes: [UTType] {
        ["pcap", "pcapng", "cap"].compactMap { UTType(filenameExtension: $0) } + [.data]
    }

    var body: some View {
        VStack(spacing: 10) {
            topModeBar
            switch mode {
            case .live: liveCaptureView
            case .probes: probesView
            }
        }
        .padding([.horizontal, .top], 14)
        .onDisappear {
            if isCapturing { stopCapture() }
        }
        .fileImporter(isPresented: $isPicking, allowedContentTypes: captureTypes) { result in
            guard case .success(let url) = result else { return }
            importFile(at: url)
        }
        .onDrop(of: [.fileURL], isTargeted: nil) { providers in
            guard let first = providers.first else { return false }
            _ = first.loadObject(ofClass: URL.self) { url, _ in
                guard let url else { return }
                Task { @MainActor in importFile(at: url) }
            }
            return true
        }
    }

    private var topModeBar: some View {
        HStack(spacing: 8) {
            HStack(spacing: 16) {
                ForEach(Mode.allCases, id: \.self) { item in
                    let label = item == .live && !packets.isEmpty
                        ? "\(item.rawValue) (\(packets.count))"
                        : (item == .probes && !hunt.shownNetRecords.isEmpty ? "\(item.rawValue) (\(hunt.shownNetRecords.count))" : item.rawValue)
                    Button(label) { withAnimation(.liquid) { mode = item } }
                        .buttonStyle(.plain)
                        .font(.wide(12, .bold))
                        .foregroundStyle(mode == item ? Palette.ink : Palette.soft)
                        .fixedSize()
                        .accessibilityAddTraits(mode == item ? .isSelected : [])
                }
            }
            .padding(.horizontal, 18)
            .frame(height: 36)
            .background(Palette.mist, in: .capsule)

            Spacer()

            if isCapturing {
                HStack(spacing: 6) {
                    Circle().fill(Palette.run).frame(width: 8, height: 8)
                    Text("Capturing \(selectedInterface)").font(.system(size: 12, weight: .bold))
                }
                .padding(.horizontal, 12)
                .frame(height: 32)
                .background(Palette.mist, in: .capsule)
            }
        }
    }

    // MARK: - Wireshark-Grade Live Capture & PCAP Dissector

    private var filteredPackets: [DissectedPacket] {
        let scope = hunt.project?.scope
        return packets.filter { pkt in
            if inScopeOnly, let scope {
                let inS = scope.contains(pkt.host) || scope.contains(pkt.dstIP) || scope.contains(pkt.srcIP)
                if !inS { return false }
            }
            return PacketFilter.matches(pkt, query: displayFilter)
        }
    }

    private var liveCaptureView: some View {
        VStack(spacing: 8) {
            // Capture Controls
            HStack(spacing: 6) {
                Menu(interfaces.first { $0.name == selectedInterface }?.label ?? selectedInterface) {
                    ForEach(interfaces) { iface in
                        Button(iface.label) { selectedInterface = iface.name }
                    }
                    Divider()
                    Button("Refresh interfaces") { interfaces = NetInterface.all() }
                }
                .menuStyle(.button)
                .buttonStyle(Pill())
                .fixedSize()
                .disabled(isCapturing)

                Field(hint: "BPF filter (e.g. tcp port 443 or udp port 53)", text: $bpfFilter, isCode: true)
                    .disabled(isCapturing)

                Button { withAnimation(.liquid) { inScopeOnly.toggle() } } label: {
                    Label("In scope", systemImage: inScopeOnly ? "scope" : "globe")
                }
                .buttonStyle(Pill(tone: inScopeOnly ? .dark : .mist))
                .help("Show only packets matching the project scope")

                Button { isPicking = true } label: { Image(systemName: "square.and.arrow.down.fill") }
                    .buttonStyle(Pill(isRound: true))
                    .help("Open a .pcap or .pcapng file")

                if !packets.isEmpty {
                    Button { exportPCAP() } label: { Image(systemName: "square.and.arrow.up.fill") }
                        .buttonStyle(Pill(isRound: true))
                        .help("Save displayed packets as .pcap")
                    Button { packets.removeAll(); selectedPacketID = nil } label: { Image(systemName: "trash.fill") }
                        .buttonStyle(Pill(isRound: true))
                        .help("Clear packet list")
                }

                Button(isCapturing ? "Stop capture" : "Start live capture") {
                    if isCapturing { stopCapture() } else { startCapture() }
                }
                .buttonStyle(Pill(tone: isCapturing ? .bad : .hot))
            }

            // Display Filter Bar (Wireshark-style)
            HStack(spacing: 8) {
                Field(hint: "Display filter: tcp && port == 443  |  dns || tls  |  host contains \"api\"  |  contains \"Bearer\"", text: $displayFilter, isCode: true)
                ForEach(["http", "tls", "dns", "tcp", "alert"], id: \.self) { chip in
                    Button(chip.uppercased()) {
                        displayFilter = displayFilter == chip ? "" : chip
                    }
                    .buttonStyle(Pill(tone: displayFilter.lowercased() == chip ? .dark : .mist))
                }
            }

            // Packet Table + Dissector Inspector
            HStack(alignment: .top, spacing: 12) {
                if filteredPackets.isEmpty {
                    Empty(
                        title: packets.isEmpty ? "Ready to capture live traffic" : "No packets match filter",
                        text: packets.isEmpty
                            ? "Pick an interface above and click Start live capture, or open/drop a .pcap or .pcapng file."
                            : "Adjust the Wireshark display filter or toggle In scope."
                    )
                } else {
                    ScrollView {
                        LazyVStack(spacing: 2) {
                            ForEach(filteredPackets.suffix(1500)) { pkt in
                                packetRow(pkt)
                            }
                        }
                        .padding(.bottom, PocketView.beltSpace)
                    }
                }

                if let active = filteredPackets.first(where: { $0.id == selectedPacketID }) ?? filteredPackets.last {
                    packetInspector(active)
                        .frame(maxWidth: 490)
                        .padding(.bottom, PocketView.beltSpace)
                }
            }
        }
    }

    private func packetRow(_ pkt: DissectedPacket) -> some View {
        let isOn = pkt.id == (selectedPacketID ?? filteredPackets.last?.id)
        let protoColor: Color = switch pkt.proto {
        case "HTTP": Palette.hot
        case "TLS": Palette.run
        case "DNS", "mDNS": .blue
        case "ICMP", "ICMPv6": .purple
        default: Palette.soft
        }
        return Button { selectedPacketID = pkt.id } label: {
            HStack(spacing: 8) {
                Text("#\(pkt.number)").frame(width: 44, alignment: .leading).opacity(0.6)
                Text(pkt.proto)
                    .font(.system(size: 11, weight: .heavy, design: .monospaced))
                    .foregroundStyle(isOn ? Palette.onInk : protoColor)
                    .frame(width: 46, alignment: .leading)
                Text("\(pkt.srcIP)\(pkt.srcPort > 0 ? ":\(pkt.srcPort)" : "") → \(pkt.dstIP)\(pkt.dstPort > 0 ? ":\(pkt.dstPort)" : "")")
                    .font(.system(size: 12, weight: .semibold, design: .monospaced))
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .frame(width: 210, alignment: .leading)
                Text(pkt.info)
                    .lineLimit(1)
                    .truncationMode(.tail)
                    .foregroundStyle(isOn ? Palette.onInk.opacity(0.85) : Palette.soft)
                    .frame(maxWidth: .infinity, alignment: .leading)
                if pkt.hasAlert {
                    Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(Palette.hot)
                }
                Text("\(pkt.length)B").opacity(0.65).frame(width: 48, alignment: .trailing)
            }
            .font(.system(size: 12, weight: .medium))
            .monospacedDigit()
            .padding(.horizontal, 14)
            .frame(height: 28)
            .foregroundStyle(isOn ? Palette.onInk : Palette.ink)
            .background(isOn ? Palette.ink : .clear, in: .capsule)
            .contentShape(.capsule)
        }
        .buttonStyle(.plain)
    }

    private func packetInspector(_ pkt: DissectedPacket) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("Packet #\(pkt.number) · \(pkt.proto)").font(.wide(15, .heavy))
                Spacer()
                Text("\(pkt.length) bytes").font(.system(size: 12, weight: .semibold)).foregroundStyle(.white.opacity(0.65))
            }

            HStack(spacing: 14) {
                ForEach(PacketTab.allCases, id: \.self) { t in
                    Button(t.rawValue) { packetInspectorTab = t }
                        .buttonStyle(.plain)
                        .font(.wide(11, .bold))
                        .foregroundStyle(.white.opacity(packetInspectorTab == t ? 1 : 0.5))
                }
            }

            switch packetInspectorTab {
            case .layers:
                let text = pkt.layers.map { layer in
                    "▾ \(layer.name)\n" + layer.fields.map { "    \($0.name): \($0.value)" }.joined(separator: "\n")
                }.joined(separator: "\n\n")
                CodeText(text, color: Palette.onPanel)
            case .stream:
                let segs = PacketDissector.followStream(for: pkt, in: packets)
                let text = segs.isEmpty
                    ? "No application payload bytes in this stream."
                    : segs.map { seg in
                        let dir = seg.fromClient ? ">>> CLIENT" : "<<< SERVER"
                        return "\(dir) (\(seg.endpoint), \(seg.bytes.count) B)\n\(Net.formatPayload(seg.bytes))"
                    }.joined(separator: "\n\n")
                CodeText(text, color: Palette.onPanel)
            case .hex:
                CodeText(Net.hexDump(pkt.rawFrame, limit: 2048), color: Palette.onPanel)
            case .conversations:
                let stats = PacketDissector.conversations(in: filteredPackets)
                let text = stats.prefix(60).map {
                    "\($0.proto.padding(toLength: 6, withPad: " ", startingAt: 0)) \($0.endpointA) ↔ \($0.endpointB)  (\($0.packets) pkts, \($0.bytes) B) \($0.host)"
                }.joined(separator: "\n")
                CodeText(text.isEmpty ? "No conversations yet." : text, color: Palette.onPanel)
            }

            HStack(spacing: 6) {
                Button("Keep stream in project") {
                    savePacketStreamToProject(pkt)
                }
                .buttonStyle(Pill(tone: .hot))
                .help("Saves this packet/stream to the project timeline so it can be attached as proof")

                Button("Copy Hex") { PocketView.copy(Net.hexDump(pkt.rawFrame, limit: 4096)) }
                    .buttonStyle(Pill(tone: .ghost))
            }
        }
        .foregroundStyle(.white)
        .padding(18)
        .background(Palette.panel, in: .rect(cornerRadius: 28, style: .continuous))
    }

    private func startCapture() {
        hunt.problem = nil
        isCapturing = true
        let iface = selectedInterface
        let bpf = bpfFilter
        captureEngine.start(
            interface: iface,
            bpfFilter: bpf,
            onPacket: { pkt in
                Task { @MainActor in
                    if packets.count >= 5000 { packets.removeFirst(500) }
                    packets.append(pkt)
                }
            },
            onError: { err in
                Task { @MainActor in
                    isCapturing = false
                    hunt.problem = err
                }
            }
        )
    }

    private func stopCapture() {
        captureEngine.stop()
        isCapturing = false
    }

    private func exportPCAP() {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "cometbelt-capture.pcap"
        panel.allowedContentTypes = [UTType(filenameExtension: "pcap") ?? .data]
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            try PcapWriter.write(filteredPackets).write(to: url, options: .atomic)
        } catch {
            hunt.problem = error.localizedDescription
        }
    }

    private func savePacketStreamToProject(_ pkt: DissectedPacket) {
        let segs = PacketDissector.followStream(for: pkt, in: packets)
        let streamText = segs.isEmpty
            ? Net.hexDump(pkt.rawFrame, limit: 1024)
            : segs.map { "\($0.fromClient ? ">>>" : "<<<") \($0.endpoint)\n\(Net.formatPayload($0.bytes))" }.joined(separator: "\n\n")
        let record = NetRecord(
            date: pkt.date, kind: .capture, host: pkt.host, port: pkt.dstPort,
            transport: pkt.proto, status: "\(max(1, segs.count)) turns", isOpen: true,
            addresses: ["\(pkt.srcIP):\(pkt.srcPort) → \(pkt.dstIP):\(pkt.dstPort)"],
            summary: pkt.info,
            details: pkt.layers.flatMap(\.fields),
            payload: streamText,
            notes: pkt.hasAlert ? ["Cleartext credential or authorization header seen on wire"] : []
        )
        withAnimation(.liquid) {
            hunt.saveNetRecord(record)
            mode = .probes
        }
    }

    private func importFile(at url: URL) {
        let isOpen = url.startAccessingSecurityScopedResource()
        defer { if isOpen { url.stopAccessingSecurityScopedResource() } }
        do {
            let data = try Data(contentsOf: url)
            let dissected = PacketDissector.dissectPCAP(data)
            if !dissected.isEmpty {
                withAnimation(.liquid) {
                    packets = dissected
                    selectedPacketID = dissected.first?.id
                    mode = .live
                }
            }
            // Also import in-scope conversations into project timeline
            if let scope = hunt.project?.scope, let records = try? Pcap.read(data, scope: scope), !records.isEmpty {
                withAnimation(.liquid) {
                    for rec in records { hunt.saveNetRecord(rec) }
                }
            }
        } catch {
            hunt.problem = error.localizedDescription
        }
    }

    // MARK: - Probes, Port Scanner, TLS Multi-Version & Full DNS Wire

    private var probesView: some View {
        VStack(spacing: 10) {
            composer
            if isWritingMore && hunt.netDraft.kind == .tcp {
                HStack(spacing: 10) {
                    area("Ports (optional, up to 32)", "80, 443, 8080 or 8000-8005", $hunt.netDraft.extraPorts)
                    area("Send after connect", "HEAD / HTTP/1.0", $hunt.netDraft.payload)
                }
                .frame(height: 112)
                .transition(.move(edge: .top).combined(with: .opacity))
            }
            HStack(alignment: .top, spacing: 12) {
                VStack(spacing: 4) {
                    header
                    recordsList
                }
                if let record = hunt.netRecords.first(where: { $0.id == hunt.netRecord }) {
                    NetRecordView(hunt: hunt, record: record) {
                        withAnimation(.liquid) {
                            hunt.writeNet(record)
                            isWritingMore = record.kind == .tcp && !hunt.netDraft.payload.isEmpty
                        }
                    }
                    .frame(maxWidth: 470)
                    .padding(.bottom, PocketView.beltSpace)
                    .transition(.move(edge: .trailing).combined(with: .opacity))
                }
            }
        }
    }

    private var placeholder: String {
        switch hunt.netDraft.kind {
        case .tls: "host or host:443"
        case .tcp: "host:port (for example example.com:80)"
        case .dns, .capture: "host to query (A, AAAA, CNAME, MX, TXT, NS, SOA, CAA)"
        }
    }

    private var composer: some View {
        HStack(spacing: 6) {
            Menu(hunt.netDraft.kind.label) {
                ForEach(Self.checkKinds, id: \.0) { kind, title in
                    Button(title) {
                        withAnimation(.liquid) {
                            hunt.netDraft.kind = kind
                            if kind != .tcp { isWritingMore = false }
                        }
                    }
                }
            }
            .menuStyle(.button)
            .buttonStyle(Pill())
            .fixedSize()
            .accessibilityLabel("Check kind")

            Field(hint: placeholder, text: $hunt.netDraft.target, isCode: true, onSubmit: check)

            if hunt.netDraft.kind == .tcp {
                Button { withAnimation(.liquid) { isWritingMore.toggle() } } label: { Image(systemName: "text.alignleft") }
                    .buttonStyle(Pill(tone: isWritingMore ? .dark : .mist, isRound: true))
                    .help("Ports and TCP payload")
            }

            Menu("Port scan") {
                Button("Web & API (12 ports)") { Task { await hunt.scanPorts(ports: NetScanner.webProfile) } }
                Button("Common Services (29 ports)") { Task { await hunt.scanPorts(ports: NetScanner.commonProfile) } }
            }
            .menuStyle(.button)
            .buttonStyle(Pill())
            .fixedSize()
            .disabled(hunt.isCheckingNet)
            .help("Concurrent service scan strictly inside the project scope")

            Button(hunt.isCheckingNet ? "Checking…" : "Check", action: check)
                .buttonStyle(Pill(tone: .hot))
                .disabled(hunt.isCheckingNet)
        }
    }

    private func check() { Task { await hunt.checkNetwork() } }

    private func area(_ title: String, _ hint: String, _ text: Binding<String>) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title).font(.wide(12, .bold))
            CodeText(text)
                .overlay(alignment: .topLeading) {
                    if text.wrappedValue.isEmpty {
                        Text(hint).font(.system(size: 12, weight: .medium, design: .monospaced)).foregroundStyle(Palette.soft).allowsHitTesting(false)
                    }
                }
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 14)
        .background(Palette.mist, in: .rect(cornerRadius: 26, style: .continuous))
    }

    private var filtered: [NetRecord] {
        hunt.shownNetRecords.filter { record in
            switch filter {
            case .all: true
            case .tls: record.kind == .tls
            case .tcp: record.kind == .tcp
            case .dns: record.kind == .dns
            case .captures: record.kind == .capture
            }
        }
    }

    private var header: some View {
        HStack(spacing: 16) {
            ForEach(Filter.allCases, id: \.self) { item in
                Button(item.rawValue) { filter = item }
                    .buttonStyle(.plain)
                    .font(.wide(12, .bold))
                    .foregroundStyle(filter == item ? Palette.ink : Palette.soft)
                    .fixedSize()
                    .accessibilityAddTraits(filter == item ? .isSelected : [])
            }
            Spacer()
            if let host = hunt.host {
                Button { withAnimation(.liquid) { hunt.host = nil } } label: { Label("Only \(host)", systemImage: "xmark") }
                    .buttonStyle(.plain)
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundStyle(Palette.mark)
                    .lineLimit(1)
            }
        }
        .padding(.horizontal, 18)
        .frame(height: 38)
        .background(Palette.mist, in: .capsule)
    }

    @ViewBuilder private var recordsList: some View {
        if filtered.isEmpty {
            Empty(
                title: hunt.shownNetRecords.isEmpty ? "No network checks yet" : "Nothing in \(filter.rawValue)",
                text: "Run a TLS 1.0–1.3 audit, full DNS record query or in-scope port scan above."
            )
        } else {
            ScrollView {
                LazyVStack(spacing: 2) {
                    ForEach(filtered) { row($0) }
                }
                .padding(.bottom, PocketView.beltSpace)
            }
        }
    }

    private func row(_ record: NetRecord) -> some View {
        let isOn = record.id == hunt.netRecord
        let isProof = hunt.findings.contains { $0.proofs.contains(record.id) }
        return Button { withAnimation(.liquid) { hunt.netRecord = isOn ? nil : record.id } } label: {
            HStack(spacing: 12) {
                Text(record.date.formatted(date: .omitted, time: .shortened)).opacity(0.65).frame(width: 62, alignment: .leading)
                Text(record.kind.label).fontWeight(.bold).frame(width: 52, alignment: .leading)
                Text(record.title).fontWeight(.semibold).lineLimit(1).truncationMode(.middle)
                Text(record.summary)
                    .foregroundStyle(isOn ? Palette.onInk.opacity(0.65) : Palette.soft)
                    .lineLimit(1)
                    .truncationMode(.tail)
                    .frame(maxWidth: .infinity, alignment: .leading)
                if !record.notes.isEmpty {
                    Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(Palette.hot)
                }
                if isProof {
                    Image(systemName: "bookmark.fill").foregroundStyle(Palette.hot)
                }
                Text(record.status)
                    .fontWeight(.bold)
                    .foregroundStyle(isOn ? Palette.onInk : (!record.isOpen || record.status == "Untrusted" ? Palette.bad : Palette.ink))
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

private struct NetRecordView: View {
    let hunt: Hunt
    let record: NetRecord
    let onRepeat: () -> Void
    @State private var showsPayload = false

    private var detailsText: String {
        var lines: [String] = []
        if !record.transport.isEmpty { lines.append("Transport: \(record.transport)") }
        if !record.addresses.isEmpty { lines.append("Addresses: \(record.addresses.joined(separator: ", "))") }
        if !record.details.isEmpty { lines.append(record.details.text) }
        return lines.joined(separator: "\n")
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("\(record.kind.label) \(record.title)").font(.wide(16, .heavy)).lineLimit(1).truncationMode(.middle)
            HStack(spacing: 14) {
                part("Details", isOn: !showsPayload || record.payload.isEmpty) { showsPayload = false }
                if !record.payload.isEmpty {
                    part(record.kind == .tls ? "Chain" : "Payload", isOn: showsPayload) { showsPayload = true }
                }
                Spacer()
                Text(record.milliseconds > 0 ? "\(record.status) in \(record.milliseconds) ms" : record.status)
                    .font(.system(size: 12, weight: .semibold)).monospacedDigit().foregroundStyle(.white.opacity(0.65))
            }

            if !record.notes.isEmpty {
                VStack(alignment: .leading, spacing: 4) {
                    ForEach(record.notes, id: \.self) { note in
                        HStack(alignment: .top, spacing: 6) {
                            Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(Palette.hot).font(.system(size: 11))
                            Text(note).font(.system(size: 12, weight: .semibold)).foregroundStyle(.white.opacity(0.92))
                        }
                    }
                }
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(.white.opacity(0.08), in: .rect(cornerRadius: 16, style: .continuous))
            }

            if !record.discoveredHosts.isEmpty {
                ScrollView(.horizontal) {
                    HStack(spacing: 6) {
                        ForEach(record.discoveredHosts, id: \.self) { host in
                            Button("Open \(host) in Web") { withAnimation(.liquid) { hunt.openInWeb("https://\(host)/") } }
                                .buttonStyle(Pill(tone: .ghost))
                        }
                    }
                }
                .scrollIndicators(.never)
            }

            CodeText(showsPayload && !record.payload.isEmpty ? record.payload : detailsText, color: Palette.onPanel)

            HStack(spacing: 6) {
                Menu("Keep as proof") {
                    Button("New finding") { withAnimation(.liquid) { hunt.addFinding(proof: record.id) } }
                    if !hunt.findings.isEmpty { Divider() }
                    ForEach(hunt.findings) { finding in
                        Toggle(finding.name, isOn: Binding { finding.proofs.contains(record.id) } set: { _ in hunt.toggle(record.id, in: finding.id) })
                    }
                }
                .menuStyle(.button)
                .buttonStyle(Pill(tone: .hot))
                .fixedSize()

                Button("Copy") { PocketView.copy(record.reportText) }.buttonStyle(Pill(tone: .ghost))
                if record.kind != .capture {
                    Button("Check again", action: onRepeat).buttonStyle(Pill(tone: .ghost))
                }
                Spacer(minLength: 0)
                Button { withAnimation(.liquid) { hunt.deleteNetRecord(record.id) } } label: { Image(systemName: "trash.fill") }
                    .buttonStyle(Pill(tone: .ghost, isRound: true))
            }
        }
        .foregroundStyle(.white)
        .padding(20)
        .background(Palette.panel, in: .rect(cornerRadius: 30, style: .continuous))
    }

    private func part(_ title: String, isOn: Bool, action: @escaping () -> Void) -> some View {
        Button(title, action: action).buttonStyle(.plain).font(.wide(12, .bold)).foregroundStyle(.white.opacity(isOn ? 1 : 0.5))
    }
}

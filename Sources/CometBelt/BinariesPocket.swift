import AppKit
import SwiftUI
import UniformTypeIdentifiers

/// Full Reverse Engineering Workbench: Disassembly, Pseudo-C Decompiler, CFG Graph, Xrefs, Hex Patcher, Entropy Map & Binary Diff.
struct BinariesPocket: View {
    @Bindable var hunt: Hunt
    @State private var filter = Filter.all
    @State private var query = ""
    @State private var isPicking = false

    private enum Filter: String, CaseIterable {
        case all = "All"
        case warnings = "Warnings"
        case apps = "Apps"
        case native = "Native"
    }

    var body: some View {
        VStack(spacing: 10) {
            toolbar
            if filtered.isEmpty {
                Empty(
                    title: hunt.binaries.isEmpty ? "Drop a binary, .app, .ipa or .apk" : "No matching binaries",
                    text: hunt.binaries.isEmpty
                        ? "Disassemble functions, decompile to Pseudo-C, inspect CFG graphs, xrefs, hex patches, entitlements and manifests."
                        : "Clear the filter or open another file."
                )
            } else {
                HStack(alignment: .top, spacing: 12) {
                    ScrollView {
                        VStack(spacing: 8) {
                            ForEach(filtered) { row($0) }
                        }
                        .padding(.bottom, PocketView.beltSpace)
                    }
                    .scrollIndicators(.never)
                    .frame(width: 280)

                    if let active = activeBinary {
                        BinaryWorkbenchView(hunt: hunt, record: active)
                            .id(active.id)
                            .padding(.bottom, PocketView.beltSpace)
                    } else {
                        Empty(title: "Pick a binary", text: "Select an item on the left to open the workbench.")
                    }
                }
            }
        }
        .padding([.horizontal, .top], 14)
        .fileImporter(isPresented: $isPicking, allowedContentTypes: [.item, .applicationBundle, .package, .archive, .data]) { result in
            guard case .success(let url) = result else { return }
            Task { await hunt.inspectBinary(at: url) }
        }
        .onDrop(of: [.fileURL], isTargeted: nil) { providers in
            guard let first = providers.first else { return false }
            _ = first.loadObject(ofClass: URL.self) { url, _ in
                guard let url else { return }
                Task { await hunt.inspectBinary(at: url) }
            }
            return true
        }
    }

    private var activeBinary: BinaryRecord? {
        if let id = hunt.binary, let found = filtered.first(where: { $0.id == id }) ?? hunt.binaries.first(where: { $0.id == id }) {
            return found
        }
        return filtered.first
    }

    private var filtered: [BinaryRecord] {
        let needle = query.trimmingCharacters(in: .whitespaces).lowercased()
        return hunt.binaries.filter { item in
            let matchesTab = switch filter {
            case .all: true
            case .warnings: item.warningCount > 0
            case .apps: item.format.isApp
            case .native: !item.format.isApp
            }
            guard matchesTab else { return false }
            guard !needle.isEmpty else { return true }
            return item.name.lowercased().contains(needle)
                || item.identifier.lowercased().contains(needle)
                || item.format.rawValue.lowercased().contains(needle)
                || item.strings.contains { $0.value.lowercased().contains(needle) }
                || item.symbols.contains { $0.lowercased().contains(needle) }
        }
    }

    private var toolbar: some View {
        HStack(spacing: 8) {
            Button { isPicking = true } label: {
                Label(hunt.isInspectingBinary ? "Inspecting…" : "Open binary or app…", systemImage: "plus")
            }
            .buttonStyle(Pill(tone: .hot))
            .disabled(hunt.isInspectingBinary)

            HStack(spacing: 14) {
                ForEach(Filter.allCases, id: \.self) { item in
                    Button(item.rawValue) { filter = item }
                        .buttonStyle(.plain)
                        .font(.wide(12, .bold))
                        .foregroundStyle(filter == item ? Palette.ink : Palette.soft)
                        .fixedSize()
                }
            }
            .padding(.horizontal, 18)
            .frame(height: 36)
            .background(Palette.mist, in: .capsule)

            Field(hint: "Filter binaries, functions, strings or symbols", text: $query)
        }
    }

    private func row(_ item: BinaryRecord) -> some View {
        let isOn = item.id == activeBinary?.id
        let isProof = hunt.findings.contains { $0.proofs.contains(item.id) }
        let symbol: String = switch item.format {
        case .ipa, .apk: "iphone"
        case .appBundle: "app.badge.checkmark"
        case .zip: "shippingbox.fill"
        default: "cpu.fill"
        }
        return Button { withAnimation(.liquid) { hunt.binary = item.id } } label: {
            HStack(spacing: 10) {
                Image(systemName: symbol)
                    .font(.system(size: 13, weight: .heavy))
                    .frame(width: 34, height: 34)
                    .foregroundStyle(item.warningCount > 0 ? Palette.onHot : Palette.ink)
                    .background(item.warningCount > 0 ? Palette.hot : Palette.mistHover, in: .circle)
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 5) {
                        Text(item.name).font(.system(size: 13, weight: .bold)).lineLimit(1).truncationMode(.middle)
                        if isProof { Image(systemName: "bookmark.fill").font(.system(size: 10)).foregroundStyle(Palette.hot) }
                    }
                    Text("\(item.subtitle)\(item.warningCount > 0 ? " · \(item.warningCount) notes" : "")")
                        .font(.system(size: 11, weight: .medium)).opacity(0.65).lineLimit(1)
                }
                Spacer(minLength: 0)
            }
            .padding(10)
            .foregroundStyle(isOn ? Palette.onInk : Palette.ink)
            .background(isOn ? Palette.ink : Palette.mist, in: .rect(cornerRadius: 22, style: .continuous))
            .contentShape(.rect)
        }
        .buttonStyle(.plain)
    }
}

private struct BinaryWorkbenchView: View {
    let hunt: Hunt
    let record: BinaryRecord

    @State private var workspace: BinaryWorkspace?
    @State private var tab = Tab.decompiler
    @State private var selectedFunctionAddr: UInt64?
    @State private var fnSearch = ""
    @State private var showPseudoC = true
    @State private var renames: [UInt64: String] = [:]
    @State private var comments: [UInt64: String] = [:]
    @State private var renameDraft = ""
    @State private var commentDraft = ""

    // Hex, Search, Patch & Cyclic Pattern state
    @State private var hexQuery = ""
    @State private var hexHits: [HexSearchHit] = []
    @State private var hexOffset = 0
    @State private var patchOffsetHex = "0x0"
    @State private var patchBytesHex = ""
    @State private var patches: [BinaryPatch] = []
    @State private var cyclicLen = "128"
    @State private var cyclicProbe = ""
    @State private var cyclicOutput = ""

    // Strings / Container / Diff state
    @State private var stringFilter: ExtractedString.Kind?
    @State private var selectedContainerPath: String?
    @State private var diffTargetID: UUID?

    private enum Tab: String, CaseIterable {
        case overview = "Overview"
        case decompiler = "Decompiler"
        case cfg = "CFG Graph"
        case xrefs = "Xrefs"
        case hex = "Hex & Patch"
        case strings = "Strings"
        case files = "Manifest & Files"
        case diff = "Diff"
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            // Header + Entropy Map
            HStack(alignment: .center, spacing: 12) {
                VStack(alignment: .leading, spacing: 2) {
                    Text(record.name).font(.wide(17, .heavy)).lineLimit(1).truncationMode(.middle)
                    Text("\(record.subtitle) · \(record.size.formatted(.byteCount(style: .file))) · Entropy \(String(format: "%.2f", record.entropy))/8.00")
                        .font(.system(size: 11, weight: .semibold)).monospacedDigit().foregroundStyle(.white.opacity(0.65))
                }
                Spacer()
                if let ws = workspace, !ws.entropyBuckets.isEmpty {
                    EntropyBar(buckets: ws.entropyBuckets) { fraction in
                        hexOffset = max(0, min(ws.data.count - 1, Int(fraction * Double(ws.data.count))))
                        tab = .hex
                    }
                    .frame(width: 210, height: 26)
                    .help("Shannon entropy map across binary (click to jump in Hex)")
                }
            }

            if !record.mitigations.isEmpty {
                ScrollView(.horizontal) {
                    HStack(spacing: 6) {
                        ForEach(record.mitigations) { mitigationBadge($0) }
                        if let engines = workspace?.availableEngines.first {
                            Text(engines)
                                .font(.system(size: 11, weight: .semibold))
                                .foregroundStyle(.white.opacity(0.55))
                                .padding(.horizontal, 10)
                        }
                    }
                }
                .scrollIndicators(.never)
            }

            // Workbench Tabs
            ScrollView(.horizontal) {
                HStack(spacing: 14) {
                    ForEach(Tab.allCases, id: \.self) { item in
                        Button(item.rawValue) { tab = item }
                            .buttonStyle(.plain)
                            .font(.wide(12, .bold))
                            .foregroundStyle(.white.opacity(tab == item ? 1 : 0.5))
                            .accessibilityAddTraits(tab == item ? .isSelected : [])
                    }
                }
            }
            .scrollIndicators(.never)

            // Tab Body
            Group {
                switch tab {
                case .overview: overviewTab
                case .decompiler: decompilerTab
                case .cfg: cfgTab
                case .xrefs: xrefsTab
                case .hex: hexAndPatchTab
                case .strings: stringsTab
                case .files: filesAndManifestTab
                case .diff: diffTab
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)

            // Action Bar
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

                Button("Copy summary") { PocketView.copy(record.reportText) }.buttonStyle(Pill(tone: .ghost))
                Button("Copy SHA-256") { PocketView.copy(record.sha256) }.buttonStyle(Pill(tone: .ghost))
                Spacer()
                Button { withAnimation(.liquid) { hunt.deleteBinary(record.id) } } label: { Image(systemName: "trash.fill") }
                    .buttonStyle(Pill(tone: .ghost, isRound: true))
            }
        }
        .foregroundStyle(.white)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .padding(18)
        .background(Palette.panel, in: .rect(cornerRadius: 30, style: .continuous))
        .onAppear { loadWorkspace() }
    }

    private func loadWorkspace() {
        if let path = record.filePath, let data = try? Data(contentsOf: URL(fileURLWithPath: path), options: .mappedIfSafe), !data.isEmpty {
            let ws = BinaryEngine.open(name: record.name, data: data)
            workspace = ws
            selectedFunctionAddr = ws.functions.first?.address
            tab = ws.functions.isEmpty ? .overview : .decompiler
            return
        }
        // Fallback for example/in-memory records without an on-disk path
        tab = .overview
    }

    private var activeFunction: BinaryFunction? {
        guard let ws = workspace else { return nil }
        if let addr = selectedFunctionAddr, let fn = ws.functions.first(where: { $0.address == addr }) { return fn }
        return ws.functions.first
    }

    // MARK: Decompiler + Disassembly + Function List

    @ViewBuilder private var decompilerTab: some View {
        if let ws = workspace, !ws.functions.isEmpty {
            let matchingFns = ws.functions.filter { fn in
                fnSearch.isEmpty || fn.displayName(renames: renames).lowercased().contains(fnSearch.lowercased()) || fn.addressHex.contains(fnSearch.lowercased())
            }
            HStack(alignment: .top, spacing: 10) {
                // Function Navigator
                VStack(spacing: 6) {
                    TextField("Search \(ws.functions.count) functions", text: $fnSearch)
                        .textFieldStyle(.plain)
                        .font(.system(size: 12, weight: .medium, design: .monospaced))
                        .padding(.horizontal, 12).frame(height: 30)
                        .background(.white.opacity(0.1), in: .capsule)
                    ScrollView {
                        LazyVStack(alignment: .leading, spacing: 2) {
                            ForEach(matchingFns.prefix(400)) { fn in
                                let isOn = fn.address == activeFunction?.address
                                Button {
                                    selectedFunctionAddr = fn.address
                                    renameDraft = fn.displayName(renames: renames)
                                } label: {
                                    VStack(alignment: .leading, spacing: 1) {
                                        Text(fn.displayName(renames: renames)).font(.system(size: 11, weight: .bold, design: .monospaced)).lineLimit(1)
                                        Text("\(fn.addressHex) · \(fn.size) B").font(.system(size: 10, design: .monospaced)).opacity(0.6)
                                    }
                                    .padding(.horizontal, 10).padding(.vertical, 5)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                    .background(isOn ? Palette.hot : .clear, in: .rect(cornerRadius: 10))
                                    .foregroundStyle(isOn ? Palette.onHot : .white)
                                }
                                .buttonStyle(.plain)
                            }
                        }
                    }
                }
                .frame(width: 200)

                // Pseudo-C / Disassembly Pane + Rename & Comment
                if let fn = activeFunction {
                    VStack(alignment: .leading, spacing: 8) {
                        HStack(spacing: 6) {
                            Button("Pseudo-C") { showPseudoC = true }.buttonStyle(Pill(tone: showPseudoC ? .hot : .ghost))
                            Button("Assembly") { showPseudoC = false }.buttonStyle(Pill(tone: !showPseudoC ? .hot : .ghost))
                            Spacer()
                            TextField("Rename function", text: $renameDraft)
                                .textFieldStyle(.plain)
                                .font(.system(size: 12, design: .monospaced))
                                .padding(.horizontal, 10).frame(width: 145, height: 30)
                                .background(.white.opacity(0.1), in: .capsule)
                                .onSubmit {
                                    let clean = renameDraft.trimmingCharacters(in: .whitespaces)
                                    if !clean.isEmpty { renames[fn.address] = clean }
                                }
                            Button("Rename") {
                                let clean = renameDraft.trimmingCharacters(in: .whitespaces)
                                if !clean.isEmpty { renames[fn.address] = clean }
                            }
                            .buttonStyle(Pill(tone: .ghost))
                        }

                        if showPseudoC {
                            CodeText(ws.decompile(fn, renames: renames, comments: comments), color: Palette.onPanel)
                        } else {
                            let asmText = ws.disassemble(fn).map { insn in
                                let note = comments[insn.address] ?? insn.comment
                                let notePart = note.isEmpty ? "" : "   ; \(note)"
                                return String(format: "0x%llx:  %-12@  %-7@ %@%@", insn.address, insn.bytesHex, insn.mnemonic, insn.operands, notePart)
                            }.joined(separator: "\n")
                            CodeText(asmText, color: Palette.onPanel)
                        }

                        HStack(spacing: 6) {
                            TextField("Add comment at \(fn.addressHex)", text: $commentDraft)
                                .textFieldStyle(.plain)
                                .font(.system(size: 12))
                                .padding(.horizontal, 12).frame(height: 30)
                                .background(.white.opacity(0.1), in: .capsule)
                                .onSubmit {
                                    if !commentDraft.isEmpty { comments[fn.address] = commentDraft; commentDraft = "" }
                                }
                            Button("Annotate") {
                                if !commentDraft.isEmpty { comments[fn.address] = commentDraft; commentDraft = "" }
                            }
                            .buttonStyle(Pill(tone: .ghost))
                        }
                    }
                }
            }
        } else {
            CodeText(record.preview.isEmpty ? "Open a real Mach-O, ELF, PE, .ipa or .apk file from disk to explore full function disassembly and Pseudo-C." : record.preview, color: Palette.onPanel)
        }
    }

    // MARK: Control Flow Graph (CFG Canvas)

    @ViewBuilder private var cfgTab: some View {
        if let ws = workspace, let fn = activeFunction {
            let graph = ws.cfg(for: fn)
            VStack(alignment: .leading, spacing: 6) {
                Text("Control Flow Graph — \(fn.displayName(renames: renames)) (\(graph.blocks.count) basic blocks, \(graph.edges.count) edges)")
                    .font(.system(size: 12, weight: .bold)).foregroundStyle(.white.opacity(0.75))
                if graph.blocks.isEmpty {
                    Text("No basic blocks decoded.").foregroundStyle(.white.opacity(0.6))
                } else {
                    ScrollView([.horizontal, .vertical]) {
                        CFGCanvasView(graph: graph)
                    }
                    .background(.white.opacity(0.05), in: .rect(cornerRadius: 18))
                }
            }
        } else {
            Text("Open a binary file from disk and select a function to view its Control Flow Graph.")
                .font(.system(size: 13)).foregroundStyle(.white.opacity(0.6))
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    // MARK: Cross-References (Xrefs)

    @ViewBuilder private var xrefsTab: some View {
        if let ws = workspace, let fn = activeFunction {
            let x = ws.xrefs(for: fn)
            let lines: [String] = [
                "Function: \(fn.displayName(renames: renames)) @ \(fn.addressHex)",
                "",
                "Callers (\(x.callers.count)):"
            ] + (x.callers.isEmpty ? ["  (none detected in indexed functions)"] : x.callers.map { "  ← \($0.detail)" }) + [
                "",
                "Callees (\(x.callees.count)):"
            ] + (x.callees.isEmpty ? ["  (leaf function)"] : x.callees.map { "  → \($0.detail)  @ \(String(format: "0x%llx", $0.fromAddress))" }) + [
                "",
                "Referenced Strings (\(x.strings.count)):"
            ] + (x.strings.isEmpty ? ["  (none resolved)"] : x.strings.map { "  # \($0.detail)  @ \(String(format: "0x%llx", $0.fromAddress))" })
            CodeText(lines.joined(separator: "\n"), color: Palette.onPanel)
        } else {
            Text("Open a binary file from disk to compute Callers, Callees and String cross-references.")
                .font(.system(size: 13)).foregroundStyle(.white.opacity(0.6))
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    // MARK: Hex Editor, Wildcard Search, Patcher & De Bruijn Cyclic Pattern

    @ViewBuilder private var hexAndPatchTab: some View {
        if let ws = workspace {
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 6) {
                    TextField("Search hex (e.g. fd 7b ?? a9) or text", text: $hexQuery)
                        .textFieldStyle(.plain)
                        .font(.system(size: 12, design: .monospaced))
                        .padding(.horizontal, 12).frame(height: 30)
                        .background(.white.opacity(0.1), in: .capsule)
                        .onSubmit { hexHits = HexSearcher.search(in: ws.data, query: hexQuery) }
                    Button("Search") {
                        hexHits = HexSearcher.search(in: ws.data, query: hexQuery)
                        if let first = hexHits.first { hexOffset = first.offset }
                    }
                    .buttonStyle(Pill(tone: .hot))

                    TextField("Patch @ 0x0", text: $patchOffsetHex)
                        .textFieldStyle(.plain).font(.system(size: 12, design: .monospaced))
                        .padding(.horizontal, 10).frame(width: 92, height: 30)
                        .background(.white.opacity(0.1), in: .capsule)
                    TextField("Bytes (1f 20 03 d5)", text: $patchBytesHex)
                        .textFieldStyle(.plain).font(.system(size: 12, design: .monospaced))
                        .padding(.horizontal, 10).frame(width: 140, height: 30)
                        .background(.white.opacity(0.1), in: .capsule)
                    Button("Patch") { applyPatch(ws) }.buttonStyle(Pill(tone: .ghost))
                    if !patches.isEmpty {
                        Button("Export patched…") { exportPatched(ws) }.buttonStyle(Pill(tone: .hot))
                    }
                }

                if !hexHits.isEmpty {
                    ScrollView(.horizontal) {
                        HStack(spacing: 6) {
                            ForEach(hexHits.prefix(20)) { hit in
                                Button(hit.offsetHex) { hexOffset = hit.offset; patchOffsetHex = hit.offsetHex }
                                    .buttonStyle(Pill(tone: hexOffset == hit.offset ? .hot : .ghost))
                            }
                        }
                    }
                    .scrollIndicators(.never)
                }

                let liveData = patches.isEmpty ? ws.data : ws.applyPatches(patches)
                let start = max(0, min(liveData.count, hexOffset))
                let slice = liveData.subdata(in: start..<min(liveData.count, start + 512))
                CodeText(Net.hexDump(slice, baseOffset: start, limit: 512), color: Palette.onPanel)

                // De Bruijn Cyclic Pattern helper bar
                HStack(spacing: 6) {
                    Text("Cyclic pattern").font(.system(size: 11, weight: .bold)).foregroundStyle(.white.opacity(0.65))
                    TextField("Len", text: $cyclicLen).textFieldStyle(.plain).font(.system(size: 11, design: .monospaced))
                        .padding(.horizontal, 8).frame(width: 56, height: 26).background(.white.opacity(0.1), in: .capsule)
                    Button("Generate") {
                        cyclicOutput = CyclicPattern.generate(length: Int(cyclicLen) ?? 128)
                        PocketView.copy(cyclicOutput)
                    }
                    .buttonStyle(Pill(tone: .ghost))
                    TextField("Find offset (0x41346141 or Aa4A)", text: $cyclicProbe).textFieldStyle(.plain).font(.system(size: 11, design: .monospaced))
                        .padding(.horizontal, 10).frame(height: 26).background(.white.opacity(0.1), in: .capsule)
                    if let off = CyclicPattern.offset(of: cyclicProbe) {
                        Text("Offset: \(off)").font(.system(size: 12, weight: .bold, design: .monospaced)).foregroundStyle(Palette.hot)
                    }
                }
            }
        } else {
            CodeText(record.preview, color: Palette.onPanel)
        }
    }

    private func applyPatch(_ ws: BinaryWorkspace) {
        let cleanOff = patchOffsetHex.lowercased().hasPrefix("0x") ? String(patchOffsetHex.dropFirst(2)) : patchOffsetHex
        guard let off = Int(cleanOff, radix: 16), let newBytes = HexSearcher.parseHex(patchBytesHex),
              off >= 0, off + newBytes.count <= ws.data.count else { return }
        let orig = ws.data.subdata(in: off..<(off + newBytes.count)).map { String(format: "%02x", $0) }.joined(separator: " ")
        patches.append(BinaryPatch(offset: off, originalHex: orig, patchedHex: patchBytesHex))
        hexOffset = off
    }

    private func exportPatched(_ ws: BinaryWorkspace) {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "\(record.name).patched"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        try? ws.applyPatches(patches).write(to: url, options: .atomic)
    }

    // MARK: Overview, Strings, Manifest/Container Files, Diff

    private var overviewTab: some View {
        VStack(alignment: .leading, spacing: 8) {
            if !record.inScopeURLs.isEmpty {
                ScrollView(.horizontal) {
                    HStack(spacing: 6) {
                        ForEach(record.inScopeURLs, id: \.self) { address in
                            Button("Open \(address) in Web") { withAnimation(.liquid) { hunt.openInWeb(address) } }
                                .buttonStyle(Pill(tone: .ghost))
                        }
                    }
                }
                .scrollIndicators(.never)
            }
            CodeText(overviewText, color: Palette.onPanel)
        }
    }

    private var stringsTab: some View {
        let shown = stringFilter == nil ? record.strings : record.strings.filter { $0.kind == stringFilter }
        return VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 6) {
                Button("All (\(record.strings.count))") { stringFilter = nil }.buttonStyle(Pill(tone: stringFilter == nil ? .hot : .ghost))
                ForEach(ExtractedString.Kind.allCases, id: \.self) { kind in
                    let count = record.strings.count { $0.kind == kind }
                    if count > 0 {
                        Button("\(kind.rawValue) (\(count))") { stringFilter = kind }
                            .buttonStyle(Pill(tone: stringFilter == kind ? .hot : .ghost))
                    }
                }
            }
            CodeText(shown.map { "[\($0.kind.rawValue.uppercased())] \($0.offset)  \($0.value)" }.joined(separator: "\n"), color: Palette.onPanel)
        }
    }

    @ViewBuilder private var filesAndManifestTab: some View {
        if let ws = workspace, !ws.containerFiles.isEmpty {
            HStack(alignment: .top, spacing: 10) {
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 2) {
                        ForEach(ws.containerFiles) { entry in
                            let isOn = entry.path == selectedContainerPath
                            Button { selectedContainerPath = entry.path } label: {
                                Text(entry.path).font(.system(size: 11, weight: .medium, design: .monospaced)).lineLimit(1).truncationMode(.head)
                                    .padding(.horizontal, 8).padding(.vertical, 4)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                    .background(isOn ? Palette.hot : .clear, in: .rect(cornerRadius: 8))
                                    .foregroundStyle(isOn ? Palette.onHot : .white)
                            }
                            .buttonStyle(.plain)
                        }
                    }
                }
                .frame(width: 220)
                let preview = selectedContainerPath.map { ws.previewContainerFile($0) } ?? (record.manifest.isEmpty ? "Pick a file on the left to preview its contents." : record.manifest)
                CodeText(preview, color: Palette.onPanel)
            }
        } else {
            CodeText(record.manifest.isEmpty ? "No manifest or embedded container files." : record.manifest, color: Palette.onPanel)
        }
    }

    @ViewBuilder private var diffTab: some View {
        let others = hunt.binaries.filter { $0.id != record.id }
        if others.isEmpty {
            Text("Open a second binary in this project to compare mitigations, libraries, symbols and endpoints.")
                .font(.system(size: 13)).foregroundStyle(.white.opacity(0.6))
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        } else {
            let target = others.first(where: { $0.id == diffTargetID }) ?? others[0]
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 8) {
                    Text("Compare with:").font(.system(size: 12, weight: .bold))
                    Menu(target.name) {
                        ForEach(others) { other in Button(other.name) { diffTargetID = other.id } }
                    }
                    .menuStyle(.button).buttonStyle(Pill(tone: .ghost)).fixedSize()
                }
                CodeText(BinaryDiff.compare(record, target).text, color: Palette.onPanel)
            }
        }
    }

    private func mitigationBadge(_ item: Mitigation) -> some View {
        let dot: Color = switch item.status {
        case .enabled: Palette.run
        case .partial: Palette.hot
        case .disabled: Palette.bad
        case .info: .white.opacity(0.45)
        }
        return HStack(spacing: 5) {
            Circle().fill(dot).frame(width: 7, height: 7)
            Text(item.name).font(.system(size: 11, weight: .bold))
        }
        .padding(.horizontal, 10).frame(height: 26)
        .background(.white.opacity(0.1), in: .capsule)
        .help("\(item.name): \(item.detail)")
    }

    private var overviewText: String {
        var lines: [String] = []
        if !record.notes.isEmpty {
            lines.append("Observations:")
            lines += record.notes.map { "  ! \($0)" }
            lines.append("")
        }
        if !record.identifier.isEmpty { lines.append("Identifier:  \(record.identifier)") }
        if !record.entryPoint.isEmpty { lines.append("Entry point: \(record.entryPoint)") }
        lines.append("SHA-256:     \(record.sha256)")
        lines.append("SHA-1:       \(record.sha1)")
        lines.append("MD5:         \(record.md5)")
        if !record.sections.isEmpty {
            lines.append("")
            lines.append("Sections (\(record.sections.count)):")
            for s in record.sections {
                lines.append(String(format: "  %-22@ %-14@ %@  %8d B  ent %.2f", s.name, s.address, s.permissions, s.size, s.entropy))
            }
        }
        if !record.libraries.isEmpty {
            lines.append("")
            lines.append("Linked Libraries (\(record.libraries.count)):")
            lines += record.libraries.map { "  \($0)" }
        }
        return lines.joined(separator: "\n")
    }
}

/// Interactive Shannon entropy bar across the binary (like Binary Ninja / Iaito).
private struct EntropyBar: View {
    let buckets: [Double]
    let onPick: (Double) -> Void

    var body: some View {
        Canvas { ctx, size in
            let w = size.width / Double(max(1, buckets.count))
            for (i, e) in buckets.enumerated() {
                let norm = min(1, max(0.05, e / 8.0))
                let h = norm * size.height
                let color: Color = e >= 7.2 ? Palette.bad : (e >= 6.0 ? Palette.hot : Palette.run.opacity(0.8))
                ctx.fill(Path(CGRect(x: Double(i) * w, y: size.height - h, width: max(1, w - 0.5), height: h)), with: .color(color))
            }
        }
        .background(.white.opacity(0.08), in: .rect(cornerRadius: 8))
        .clipShape(.rect(cornerRadius: 8))
        .overlay {
            MouseArea(onPress: { x, width in
                guard width > 0 else { return }
                onPick(min(1, max(0, x / width)))
            })
        }
    }
}

/// Interactive Control Flow Graph Canvas (Basic Blocks + Directed Colored Branch Edges).
private struct CFGCanvasView: View {
    let graph: ControlFlowGraph
    private let blockW: CGFloat = 230
    private let gapX: CGFloat = 34
    private let gapY: CGFloat = 32

    private func blockHeight(_ b: BasicBlock) -> CGFloat {
        CGFloat(26 + min(10, b.instructions.count) * 14 + 10)
    }

    var body: some View {
        let layers = Dictionary(grouping: graph.blocks, by: \.layer)
        let maxLayer = layers.keys.max() ?? 0
        var frames: [Int: CGRect] = [:]
        var y: CGFloat = 18
        var maxX: CGFloat = 520

        for layer in 0...maxLayer {
            let items = (layers[layer] ?? []).sorted { $0.column < $1.column }
            let rowH = items.map(blockHeight).max() ?? 60
            for (idx, block) in items.enumerated() {
                let x = 18 + CGFloat(idx) * (blockW + gapX)
                frames[block.id] = CGRect(x: x, y: y, width: blockW, height: blockHeight(block))
                maxX = max(maxX, x + blockW + 24)
            }
            y += rowH + gapY
        }
        let totalHeight = max(260, y + 24)

        return ZStack(alignment: .topLeading) {
            Canvas { ctx, _ in
                for edge in graph.edges {
                    guard let src = frames[edge.from], let dst = frames[edge.to] else { continue }
                    let start = CGPoint(x: src.midX, y: src.maxY)
                    let end = CGPoint(x: dst.midX, y: dst.minY)
                    var path = Path()
                    path.move(to: start)
                    let ctrlY = (start.y + end.y) / 2
                    path.addCurve(to: end, control1: CGPoint(x: start.x, y: ctrlY), control2: CGPoint(x: end.x, y: ctrlY))
                    let color: Color = switch edge.kind {
                    case .trueBranch: Palette.run
                    case .falseBranch: Palette.bad
                    case .unconditional: .white.opacity(0.55)
                    case .backEdge: Palette.hot
                    }
                    ctx.stroke(path, with: .color(color), lineWidth: 1.8)
                }
            }

            ForEach(graph.blocks) { block in
                if let rect = frames[block.id] {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(String(format: "0x%llx", block.startAddress))
                            .font(.system(size: 10, weight: .heavy, design: .monospaced))
                            .foregroundStyle(Palette.hot)
                        ForEach(block.instructions.prefix(10)) { insn in
                            Text(insn.text)
                                .font(.system(size: 10, weight: .medium, design: .monospaced))
                                .foregroundStyle(.white.opacity(0.9))
                                .lineLimit(1)
                        }
                    }
                    .padding(8)
                    .frame(width: rect.width, height: rect.height, alignment: .topLeading)
                    .background(Color(white: 0.14), in: .rect(cornerRadius: 12))
                    .overlay(RoundedRectangle(cornerRadius: 12).stroke(.white.opacity(0.18), lineWidth: 1))
                    .position(x: rect.midX, y: rect.midY)
                }
            }
        }
        .frame(width: maxX, height: totalHeight)
    }
}

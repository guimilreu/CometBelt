import SwiftUI
import UniformTypeIdentifiers

struct PocketView: View {
    let hunt: Hunt

    var body: some View {
        switch hunt.pocket {
        case .map: MapPocket(hunt: hunt)
        case .web: WebPocket(hunt: hunt)
        case .browser: BrowserPocket(hunt: hunt)
        case .decode: DecodePocket(hunt: hunt)
        case .binaries: BinariesPocket(hunt: hunt)
        case .network: NetworkPocket(hunt: hunt)
        case .passwords: PasswordsPocket(hunt: hunt)
        case .report: ReportPocket(hunt: hunt)
        case .training: TrainingPocket(training: hunt.training)
        }
    }

    /// What the belt covers at the bottom of the window.
    static let beltSpace = 112.0

    static func copy(_ text: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
    }
}

/// What to do when a pocket has nothing yet.
struct Empty: View {
    let title: String, text: String

    var body: some View {
        VStack(spacing: 8) {
            Text(title).font(.wide(20, .heavy))
            Text(text).font(.system(size: 14, weight: .medium)).foregroundStyle(Palette.soft)
        }
        .multilineTextAlignment(.center)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .padding(.bottom, PocketView.beltSpace)
    }
}

private struct MapPocket: View {
    let hunt: Hunt

    var body: some View {
        ScrollView {
            HStack(spacing: 12) {
                Button { Task { await hunt.findPages() } } label: { Label(hunt.isFinding ? "Asking the sites…" : "Find more pages", systemImage: "sparkle.magnifyingglass") }.buttonStyle(Pill()).disabled(hunt.isFinding)
                Text("Reads the lists of addresses that the sites publish, only in scope.").font(.system(size: 13, weight: .medium)).foregroundStyle(Palette.soft)
                Spacer()
            }
            .padding([.horizontal, .top], 14)
            LazyVGrid(columns: [GridItem(.adaptive(minimum: 250), spacing: 12)], spacing: 12) {
                ForEach(hunt.sites) { site in
                    Button { withAnimation(.liquid) { hunt.openWeb(site) } } label: { card(site) }.buttonStyle(.plain).help("See the requests of \(site.host)")
                }
            }
            .padding(14)
            .padding(.bottom, PocketView.beltSpace)
        }
    }

    private func card(_ site: Site) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(site.host).font(.system(size: 14, weight: .bold)).lineLimit(1).truncationMode(.middle)
            Text(site.first.map { "Since \($0.formatted(date: .abbreviated, time: .shortened))" } ?? "Not opened yet").font(.system(size: 13, weight: .medium)).foregroundStyle(Palette.soft)
            HStack(spacing: 7) {
                Circle().fill(site.findings > 0 ? Palette.hot : site.requests > 0 ? Palette.run : Palette.soft.opacity(0.5)).frame(width: 8, height: 8)
                Text(site.findings > 0 ? "\(site.findings) \(site.findings == 1 ? "finding" : "findings")" : "\(site.requests) \(site.requests == 1 ? "request" : "requests")")
                Spacer()
                if site.waiting > 0 { Text("\(site.waiting) not opened").foregroundStyle(Palette.soft) }
            }
            .font(.system(size: 12, weight: .semibold))
            .padding(.top, 10)
        }
        .padding(18)
        .background(Palette.mist, in: .rect(cornerRadius: 26, style: .continuous))
        .contentShape(.rect)
    }
}

private struct DecodePocket: View {
    @Bindable var hunt: Hunt

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            CodeText($hunt.decoding)
                .overlay(alignment: .topLeading) {
                    if hunt.decoding.isEmpty { Text("Paste a token, Base64, hex, a link or JSON").font(.system(size: 13, weight: .medium)).foregroundStyle(Palette.soft).allowsHitTesting(false) }
                }
                .padding(20)
                .background(Palette.mist, in: .rect(cornerRadius: 30, style: .continuous))
                .padding(.bottom, PocketView.beltSpace)
            ScrollView {
                VStack(spacing: 10) {
                    ForEach(Decoder.read(hunt.decoding)) { card($0, isHot: true) }
                    ForEach(Decoder.write(hunt.decoding)) { card($0, isHot: false) }
                }
                .padding(.bottom, PocketView.beltSpace)
            }
            .scrollIndicators(.never)
        }
        .padding([.horizontal, .top], 14)
    }

    private func card(_ result: Decoder.Result, isHot: Bool) -> some View {
        HStack(alignment: .top, spacing: 12) {
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 7) {
                    if isHot { Circle().fill(Palette.hot).frame(width: 8, height: 8) }
                    Text(result.name).font(.system(size: 13, weight: .bold))
                }
                Text(result.text.prefix(4000)).font(.system(size: 12, weight: .medium, design: .monospaced)).foregroundStyle(Palette.soft).textSelection(.enabled).lineLimit(14)
            }
            Spacer(minLength: 0)
            Button { withAnimation(.liquid) { hunt.decoding = result.text } } label: { Image(systemName: "arrow.left") }.buttonStyle(Pill(tone: .back, isRound: true)).help("Continue from this").accessibilityLabel("Continue from \(result.name)")
            Button { PocketView.copy(result.text) } label: { Image(systemName: "doc.on.doc.fill") }.buttonStyle(Pill(tone: .back, isRound: true)).help("Copy").accessibilityLabel("Copy \(result.name)")
        }
        .padding(16)
        .background(Palette.mist, in: .rect(cornerRadius: 26, style: .continuous))
    }
}

private struct ReportPocket: View {
    let hunt: Hunt
    @State private var isEditingTemplate = false

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            VStack(spacing: 8) {
                HStack(spacing: 6) {
                    Button { withAnimation(.liquid) { hunt.addFinding() } } label: { Label("New finding", systemImage: "plus") }.buttonStyle(Pill())
                    Button { isEditingTemplate = true } label: { Image(systemName: "doc.badge.gearshape") }
                        .buttonStyle(Pill(tone: hunt.project?.template.isEmpty == false ? .dark : .mist, isRound: true)).help("The form this program wants for its reports").accessibilityLabel("Report template")
                        .sheet(isPresented: $isEditingTemplate) { TemplateForm(hunt: hunt) }
                    Spacer()
                    if hunt.findings.contains(where: { $0.readyAt != nil }) {
                        Button("Save report…", action: save).buttonStyle(Pill(tone: .hot)).help("Every finding that is ready, in Markdown. Pictures go in a folder beside it, named images")
                    }
                }
                ScrollView {
                    VStack(spacing: 8) { ForEach(hunt.findings) { row($0) } }.padding(.bottom, PocketView.beltSpace)
                }
                .scrollIndicators(.never)
            }
            .frame(width: 330)
            if let finding = hunt.findings.first(where: { $0.id == hunt.finding }) {
                FindingEditor(hunt: hunt, finding: finding).id(finding.id).padding(.bottom, PocketView.beltSpace)
            } else {
                Empty(title: hunt.findings.isEmpty ? "Nothing to report yet" : "Pick a finding", text: "Keep a request, network check, binary or auth audit as proof, and it lands here.")
            }
        }
        .padding([.horizontal, .top], 14)
    }

    private func row(_ finding: Finding) -> some View {
        let isOn = finding.id == hunt.finding, isReady = hunt.isReady(finding)
        return Button { withAnimation(.liquid) { hunt.finding = finding.id } } label: {
            HStack(spacing: 12) {
                Image(systemName: isReady ? "checkmark" : "hourglass")
                    .font(.system(size: 13, weight: .heavy))
                    .frame(width: 36, height: 36)
                    .foregroundStyle(isReady ? Palette.onHot : Palette.ink)
                    .background(isReady ? Palette.hot : Palette.mistHover, in: .circle)
                VStack(alignment: .leading, spacing: 2) {
                    Text(finding.name).font(.system(size: 14, weight: .bold)).lineLimit(2).multilineTextAlignment(.leading)
                    Text("\(finding.severity.name), \(finding.proofs.count) \(finding.proofs.count == 1 ? "proof" : "proofs")").font(.system(size: 12, weight: .medium)).opacity(0.65)
                }
                Spacer(minLength: 0)
            }
            .padding(12)
            .foregroundStyle(isOn ? Palette.onInk : Palette.ink)
            .background(isOn ? Palette.ink : Palette.mist, in: .rect(cornerRadius: 24, style: .continuous))
            .contentShape(.rect)
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(isOn ? .isSelected : [])
    }

    private func save() {
        guard let project = hunt.project else { return }
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "\(project.name) report.md"
        panel.allowedContentTypes = [UTType(filenameExtension: "md") ?? .plainText]
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do { try Report.markdown(project).write(to: url, atomically: true, encoding: .utf8) } catch { return hunt.problem = "The report could not be saved: \(error.localizedDescription)" }
        do { if let files = hunt.files { try project.savePictures(from: files, beside: url) } } catch { hunt.problem = "The report was saved without all of its pictures: \(error.localizedDescription)" }
    }
}

private struct FindingEditor: View {
    let hunt: Hunt
    let finding: Finding
    @State private var part = 0

    private static let parts: [(name: String, path: WritableKeyPath<Finding, String>, hint: String)] = [
        ("Summary", \.notes, "What happens"), ("Steps", \.steps, "How someone else can see it, one step at a time"),
        ("Impact", \.impact, "Why it matters, and to whom"), ("Fix", \.fix, "What would solve it")
    ]

    private func binding<Value>(_ path: WritableKeyPath<Finding, Value>) -> Binding<Value> {
        Binding { finding[keyPath: path] } set: { value in hunt.update(finding.id) { $0[keyPath: path] = value } }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            TextField("What did you find?", text: binding(\.title)).textFieldStyle(.plain).font(.wide(20, .heavy))
            HStack(spacing: 6) {
                ForEach(Severity.allCases, id: \.self) { severity in
                    Button(severity.name) { hunt.update(finding.id) { $0.severity = severity } }
                        .buttonStyle(Pill(tone: finding.severity == severity ? .dark : .back))
                        .accessibilityAddTraits(finding.severity == severity ? .isSelected : [])
                }
            }
            HStack(spacing: 18) {
                ForEach(Self.parts.indices, id: \.self) { index in
                    let isEmpty = finding[keyPath: Self.parts[index].path].isEmpty
                    Button { part = index } label: {
                        HStack(spacing: 6) {
                            Text(Self.parts[index].name)
                            if !isEmpty { Circle().fill(Palette.hot).frame(width: 6, height: 6) }
                        }
                    }
                    .buttonStyle(.plain).font(.wide(12, .bold)).foregroundStyle(part == index ? Palette.ink : Palette.soft)
                    .accessibilityAddTraits(part == index ? .isSelected : [])
                }
            }
            CodeText(binding(Self.parts[part].path), isCode: false)
                .id(part)
                .overlay(alignment: .topLeading) {
                    if finding[keyPath: Self.parts[part].path].isEmpty { Text(Self.parts[part].hint).font(.system(size: 14, weight: .medium)).foregroundStyle(Palette.soft).allowsHitTesting(false) }
                }
                .padding(16)
                .background(Palette.back, in: .rect(cornerRadius: 22, style: .continuous))
            ForEach(finding.proofs, id: \.self) { id in
                if let proof = hunt.proofItem(id) {
                    HStack(spacing: 8) {
                        Image(systemName: proof.symbol).foregroundStyle(Palette.hot)
                        Text(proof.title).lineLimit(1).truncationMode(.middle)
                        Spacer(minLength: 0)
                        Button("See it") { withAnimation(.liquid) { hunt.openProof(id) } }.buttonStyle(.plain).foregroundStyle(Palette.mark)
                        Button { withAnimation(.liquid) { hunt.toggle(id, in: finding.id) } } label: { Image(systemName: "xmark") }.buttonStyle(.plain).accessibilityLabel("Remove this proof")
                    }
                    .font(.system(size: 13, weight: .semibold))
                }
            }
            HStack(spacing: 6) {
                Button { withAnimation(.liquid) { hunt.update(finding.id) { $0.readyAt = $0.readyAt == nil ? Date() : nil } } } label: { Label(finding.readyAt == nil ? "Mark as ready" : "Ready", systemImage: "checkmark") }
                    .buttonStyle(Pill(tone: finding.readyAt == nil ? .hot : .dark))
                Button("Copy as Markdown") { if let project = hunt.project { PocketView.copy(Report.markdown(finding, in: project)) } }.buttonStyle(Pill(tone: .back)).help("Passwords, tokens and cookies are hidden")
                if hunt.project?.pictures(of: finding).isEmpty == false {
                    Text("Pictures are not in the copy").font(.system(size: 12, weight: .medium)).foregroundStyle(Palette.soft).lineLimit(2).help("Save the report to get them")
                }
                Spacer(minLength: 0)
                Button { withAnimation(.liquid) { hunt.deleteFinding(finding.id) } } label: { Image(systemName: "trash.fill") }.buttonStyle(Pill(tone: .back, isRound: true)).help("Delete this finding").accessibilityLabel("Delete this finding")
            }
        }
        .padding(20)
        .background(Palette.mist, in: .rect(cornerRadius: 30, style: .continuous))
    }
}

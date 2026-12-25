import SwiftUI
import UniformTypeIdentifiers

/// Multi-core Hashcat-grade offline auditor (Dictionary, Rules, Masks, Combinator, bcrypt), Burp-grade Sequencer & JWT Workbench.
struct PasswordsPocket: View {
    @Bindable var hunt: Hunt
    @State private var tab = Tab.crack

    // Multi-core Crack / Batch state
    @State private var attackMode = AttackMode.rules
    @State private var maskText = "Admin?d?d?d"
    @State private var secondList = "2024\n2025\n2026\n123\n!"
    @State private var combinatorSep = ""
    @State private var rules = MutationRuleSet()
    @State private var isRunningCrack = false
    @State private var crackTask: Task<Void, Never>?
    @State private var crackProgress: CrackProgress?
    @State private var isLoadingWordlist = false

    // Sequencer state
    @State private var seqInput = ""

    // JWT Workbench state
    @State private var jwtHeader = "{\n  \"alg\": \"HS256\",\n  \"typ\": \"JWT\"\n}"
    @State private var jwtPayload = "{\n  \"sub\": \"1001\",\n  \"role\": \"user\"\n}"
    @State private var jwtAlg = "HS256"
    @State private var jwtSecret = "secret"
    @State private var jwtOutput = ""
    @State private var jwtVerified: Bool?

    // Generator state
    @State private var genLength = 20
    @State private var genSymbols = true
    @State private var generated = Passwords.generate(length: 20, includeSymbols: true)

    private enum Tab: String, CaseIterable {
        case crack = "Crack & Batch"
        case audit = "Audit & Digests"
        case sequencer = "Sequencer"
        case jwt = "JWT Editor"
        case generator = "Generator"
        case project = "Saved Audits"
    }

    var body: some View {
        VStack(spacing: 10) {
            header
            switch tab {
            case .crack: crackWorkbench
            case .audit: auditAndDigestsView
            case .sequencer: sequencerView
            case .jwt: jwtWorkbenchView
            case .generator: generatorView
            case .project: projectAuditsView
            }
        }
        .padding([.horizontal, .top], 14)
        .onChange(of: hunt.passwordRecord) { _, newValue in
            if newValue != nil { tab = .project }
        }
        .onDisappear {
            crackTask?.cancel()
            isRunningCrack = false
        }
        .fileImporter(isPresented: $isLoadingWordlist, allowedContentTypes: [.plainText, .text, .data]) { result in
            guard case .success(let url) = result else { return }
            let isOpen = url.startAccessingSecurityScopedResource()
            defer { if isOpen { url.stopAccessingSecurityScopedResource() } }
            do {
                let data = try Data(contentsOf: url)
                hunt.passwordCandidates = String(decoding: data.prefix(8_000_000), as: UTF8.self)
            } catch {
                hunt.problem = error.localizedDescription
            }
        }
    }

    private var header: some View {
        HStack(spacing: 8) {
            ScrollView(.horizontal) {
                HStack(spacing: 14) {
                    ForEach(Tab.allCases, id: \.self) { item in
                        let title = item == .project ? "Saved (\(hunt.passwordRecords.count))" : item.rawValue
                        Button(title) { tab = item }
                            .buttonStyle(.plain)
                            .font(.wide(12, .bold))
                            .foregroundStyle(tab == item ? Palette.ink : Palette.soft)
                            .fixedSize()
                            .accessibilityAddTraits(tab == item ? .isSelected : [])
                    }
                }
                .padding(.horizontal, 18)
                .frame(height: 36)
                .background(Palette.mist, in: .capsule)
            }
            .scrollIndicators(.never)

            Spacer()

            if !hunt.exchanges.isEmpty {
                Button {
                    withAnimation(.liquid) {
                        hunt.scanWebAuth()
                        tab = .project
                    }
                } label: {
                    Label("Scan Web traffic", systemImage: "globe")
                }
                .buttonStyle(Pill())
            }
        }
    }

    // MARK: - 1. Multi-Core Hashcat-Style Crack & Batch Auditor

    private var crackWorkbench: some View {
        let cores = ProcessInfo.processInfo.activeProcessorCount
        return HStack(alignment: .top, spacing: 12) {
            VStack(alignment: .leading, spacing: 10) {
                // Hashes input (single or batch)
                VStack(alignment: .leading, spacing: 6) {
                    HStack {
                        Text("Hashes / JWTs (single or batch: user:hash, pwdump, $2b$, PBKDF2, MD5, NTLM, SHA…)").font(.system(size: 12, weight: .bold))
                        Spacer()
                        let targetCount = CrackEngine.parseBatchTargets(hunt.passwordInput).count
                        if targetCount > 0 {
                            Text("\(targetCount) \(targetCount == 1 ? "target" : "targets")").font(.system(size: 11, weight: .bold)).foregroundStyle(Palette.mark)
                        }
                    }
                    CodeText($hunt.passwordInput)
                        .frame(height: 92)
                        .overlay(alignment: .topLeading) {
                            if hunt.passwordInput.isEmpty {
                                Text("Paste 1 or more hashes (one per line). Supports bcrypt ($2b$), JWT HS256/384/512, PBKDF2, MD5, NTLM, SHA-1/256/512, MySQL 4.1+.")
                                    .font(.system(size: 12, weight: .medium)).foregroundStyle(Palette.soft).allowsHitTesting(false)
                            }
                        }
                }
                .padding(14)
                .background(Palette.mist, in: .rect(cornerRadius: 24, style: .continuous))

                // Mode & Rules / Mask Config
                VStack(alignment: .leading, spacing: 8) {
                    HStack(spacing: 6) {
                        ForEach(AttackMode.allCases) { m in
                            Button(m.rawValue) { attackMode = m }
                                .buttonStyle(Pill(tone: attackMode == m ? .dark : .back))
                        }
                        Spacer()
                        Button("Wordlist…") { isLoadingWordlist = true }.buttonStyle(Pill(tone: .back))
                    }

                    Field(hint: "Optional salt or HMAC key", text: $hunt.passwordSalt, isCode: true)

                    switch attackMode {
                    case .dictionary, .rules:
                        if attackMode == .rules {
                            HStack(spacing: 6) {
                                ruleToggle("Capitalize", $rules.capitalize)
                                ruleToggle("UPPER", $rules.uppercase)
                                ruleToggle("+Digits", $rules.appendDigits)
                                ruleToggle("+Years", $rules.appendYears)
                                ruleToggle("+Symbols", $rules.appendSymbols)
                                ruleToggle("L33t", $rules.leet)
                                ruleToggle("Reverse", $rules.reverse)
                            }
                        }
                        CodeText($hunt.passwordCandidates)
                            .frame(height: 82)
                            .overlay(alignment: .topLeading) {
                                if hunt.passwordCandidates.isEmpty {
                                    Text("Base wordlist (one per line). Built-in lab defaults are always included.")
                                        .font(.system(size: 12)).foregroundStyle(Palette.soft).allowsHitTesting(false)
                                }
                            }
                            .padding(10)
                            .background(Palette.back, in: .rect(cornerRadius: 16, style: .continuous))
                    case .mask:
                        HStack(spacing: 8) {
                            Field(hint: "Mask: ?u?l?l?d?d or Admin?d?d?d", text: $maskText, isCode: true)
                            if let spec = MaskSpec.parse(maskText) {
                                Text("Space: \(spec.keyspace.formatted())").font(.system(size: 12, weight: .bold)).monospacedDigit().foregroundStyle(Palette.soft)
                            }
                        }
                        Text("Placeholders: ?l (a-z)  ?u (A-Z)  ?d (0-9)  ?h (hex)  ?s (symbols)  ?a (all ASCII)")
                            .font(.system(size: 11, weight: .medium)).foregroundStyle(Palette.soft)
                    case .combinator:
                        HStack(spacing: 8) {
                            CodeText($hunt.passwordCandidates).frame(height: 76).padding(8).background(Palette.back, in: .rect(cornerRadius: 14))
                            Field(hint: "Sep", text: $combinatorSep, isCode: true).frame(width: 56)
                            CodeText($secondList).frame(height: 76).padding(8).background(Palette.back, in: .rect(cornerRadius: 14))
                        }
                    }

                    HStack(spacing: 8) {
                        Button(isRunningCrack ? "Stop" : "Run on \(cores) cores") {
                            if isRunningCrack { stopCrack() } else { startCrack() }
                        }
                        .buttonStyle(Pill(tone: isRunningCrack ? .bad : .hot))
                        .disabled(hunt.passwordInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)

                        if let firstTarget = CrackEngine.parseBatchTargets(hunt.passwordInput).first {
                            Button("Copy hashcat CLI") {
                                PocketView.copy(CrackEngine.hashcatCommand(for: firstTarget.hash))
                            }
                            .buttonStyle(Pill(tone: .back))
                        }
                        Spacer()
                    }
                }
                .padding(14)
                .background(Palette.mist, in: .rect(cornerRadius: 24, style: .continuous))
            }
            .padding(.bottom, PocketView.beltSpace)

            // Right Panel: Live Multi-Core Progress + Cracked Table + Policy Summary
            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    Text("Offline Engine (\(cores) cores)").font(.wide(15, .heavy))
                    Spacer()
                    if let p = crackProgress {
                        Text(formatSpeed(p.hashesPerSecond))
                            .font(.system(size: 12, weight: .bold, design: .monospaced))
                            .foregroundStyle(Palette.hot)
                    }
                }

                if let p = crackProgress {
                    ProgressView(value: Double(p.tested), total: Double(max(1, p.total)))
                        .tint(Palette.hot)
                    Text("\(p.tested.formatted()) / \(p.total.formatted()) tested · \(p.matches.count) matched")
                        .font(.system(size: 12, weight: .semibold)).monospacedDigit().foregroundStyle(.white.opacity(0.75))

                    if !p.policySummary.isEmpty {
                        Text(p.policySummary)
                            .font(.system(size: 12, weight: .semibold))
                            .padding(10)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(.white.opacity(0.08), in: .rect(cornerRadius: 14))
                    }

                    let matchText = p.matches.isEmpty
                        ? (p.isFinished ? "No weak candidates matched in this run." : "Searching across \(cores) CPU cores…")
                        : p.matches.map { "[\($0.algorithm)] \($0.label)  →  \($0.candidate)" }.joined(separator: "\n")
                    CodeText(matchText, color: Palette.onPanel)

                    if !p.matches.isEmpty {
                        Button("Keep results in project") {
                            let rec = PasswordRecord(
                                kind: .hash, verdict: .weak,
                                title: "\(p.matches.count) weak credential(s) matched offline",
                                summary: p.policySummary,
                                details: p.matches.prefix(25).map { Header(name: $0.label, value: "\($0.algorithm) matched") },
                                notes: ["Offline audit matched weak or predictable secrets; enforce strong policy and Argon2id/bcrypt(12+)."],
                                sample: p.matches.prefix(5).map(\.target).joined(separator: "\n")
                            )
                            withAnimation(.liquid) { hunt.savePasswordAudit(rec); tab = .project }
                        }
                        .buttonStyle(Pill(tone: .hot))
                    }
                } else {
                    Text("All verification runs 100% locally in memory across your Mac's CPU cores — zero network traffic.\n\nSupports bcrypt ($2a$/$2b$/$2y$), PBKDF2-SHA256, JWT HMAC (HS256/384/512), MD5, NTLM, SHA-1/256/384/512, and MySQL 4.1+.")
                        .font(.system(size: 13, weight: .medium)).foregroundStyle(.white.opacity(0.65))
                    Spacer()
                }
            }
            .foregroundStyle(.white)
            .padding(18)
            .frame(maxWidth: 440, maxHeight: .infinity, alignment: .topLeading)
            .background(Palette.panel, in: .rect(cornerRadius: 28, style: .continuous))
            .padding(.bottom, PocketView.beltSpace)
        }
    }

    private func ruleToggle(_ title: String, _ binding: Binding<Bool>) -> some View {
        Button(title) { binding.wrappedValue.toggle() }
            .buttonStyle(Pill(tone: binding.wrappedValue ? .hot : .back))
    }

    private func startCrack() {
        crackTask?.cancel()
        isRunningCrack = true
        let input = hunt.passwordInput
        let salt = hunt.passwordSalt
        let mode = attackMode
        let words = hunt.passwordCandidates
        let list2 = secondList
        let sep = combinatorSep
        let r = rules
        let mask = maskText

        crackTask = Task {
            let final = await CrackEngine.run(
                targets: input, salt: salt, mode: mode,
                wordlistText: words, secondListText: list2, separator: sep,
                rules: r, mask: mask
            ) { progress in
                Task { @MainActor in crackProgress = progress }
            }
            crackProgress = final
            isRunningCrack = false
        }
    }

    private func stopCrack() {
        crackTask?.cancel()
        isRunningCrack = false
    }

    private func formatSpeed(_ hps: Double) -> String {
        if hps >= 1_000_000 { return String(format: "%.2f MH/s", hps / 1_000_000) }
        if hps >= 1_000 { return String(format: "%.1f kH/s", hps / 1_000) }
        return String(format: "%.0f H/s", hps)
    }

    // MARK: - 2. Audit & Digests (including Bcrypt generator)

    private var auditAndDigestsView: some View {
        let audit = Passwords.audit(hunt.passwordInput)
        let trimmed = hunt.passwordInput.trimmingCharacters(in: .whitespacesAndNewlines)
        let digests = Passwords.digests(of: trimmed, salt: hunt.passwordSalt)
        return HStack(alignment: .top, spacing: 12) {
            VStack(spacing: 10) {
                CodeText($hunt.passwordInput)
                    .overlay(alignment: .topLeading) {
                        if hunt.passwordInput.isEmpty {
                            Text("Paste any password, hash, JWT or Basic Auth header to inspect strength, format and digests")
                                .font(.system(size: 13)).foregroundStyle(Palette.soft).allowsHitTesting(false)
                        }
                    }
                    .padding(18)
                    .background(Palette.mist, in: .rect(cornerRadius: 28, style: .continuous))

                Field(hint: "Optional salt / HMAC key (unlocks PBKDF2-SHA256 & HMAC-SHA256)", text: $hunt.passwordSalt, isCode: true)
            }
            .padding(.bottom, PocketView.beltSpace)

            ScrollView {
                VStack(spacing: 10) {
                    if !trimmed.isEmpty {
                        auditCard(audit)
                    }
                    ForEach(digests) { digestCard($0) }
                }
                .padding(.bottom, PocketView.beltSpace)
            }
            .scrollIndicators(.never)
        }
    }

    private func auditCard(_ report: AuditReport) -> some View {
        let dot: Color = switch report.verdict {
        case .strong: Palette.run
        case .warning: Palette.hot
        case .weak: Palette.bad
        case .info: Palette.soft
        }
        return VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                Circle().fill(dot).frame(width: 9, height: 9)
                Text(report.headline).font(.wide(15, .heavy))
                Spacer()
                Text(report.verdict.label).font(.system(size: 11, weight: .bold))
                    .padding(.horizontal, 10).frame(height: 24).background(Palette.back, in: .capsule)
            }
            Text(report.summary).font(.system(size: 13, weight: .medium)).foregroundStyle(Palette.soft)
            if !report.metrics.isEmpty {
                VStack(alignment: .leading, spacing: 4) {
                    ForEach(report.metrics, id: \.name) { item in
                        HStack {
                            Text(item.name).foregroundStyle(Palette.soft)
                            Spacer()
                            Text(item.value).fontWeight(.semibold).monospacedDigit()
                        }
                        .font(.system(size: 12))
                    }
                }
                .padding(12)
                .background(Palette.back, in: .rect(cornerRadius: 18, style: .continuous))
            }
            ForEach(report.notes, id: \.self) { note in
                HStack(alignment: .top, spacing: 6) {
                    Image(systemName: "info.circle.fill").foregroundStyle(Palette.mark).font(.system(size: 12))
                    Text(note).font(.system(size: 12, weight: .medium))
                }
            }
            Button("Keep in project") {
                withAnimation(.liquid) {
                    hunt.savePasswordAudit(report.toRecord(sample: hunt.passwordInput))
                    tab = .project
                }
            }
            .buttonStyle(Pill(tone: .hot))
        }
        .padding(18)
        .background(Palette.mist, in: .rect(cornerRadius: 26, style: .continuous))
    }

    private func digestCard(_ result: Decoder.Result) -> some View {
        HStack(alignment: .top, spacing: 12) {
            VStack(alignment: .leading, spacing: 4) {
                Text(result.name).font(.system(size: 13, weight: .bold))
                Text(result.text).font(.system(size: 12, weight: .medium, design: .monospaced)).foregroundStyle(Palette.soft).textSelection(.enabled).lineLimit(3)
            }
            Spacer(minLength: 0)
            Button { PocketView.copy(result.text) } label: { Image(systemName: "doc.on.doc.fill") }
                .buttonStyle(Pill(tone: .back, isRound: true))
        }
        .padding(14)
        .background(Palette.mist, in: .rect(cornerRadius: 24, style: .continuous))
    }

    // MARK: - 3. Burp-Grade Statistical Token Sequencer

    private var sequencerView: some View {
        let report = TokenSequencer.analyze(seqInput)
        return HStack(alignment: .top, spacing: 12) {
            VStack(alignment: .leading, spacing: 8) {
                Text("Paste session cookies, CSRF or password-reset tokens (one per line)").font(.system(size: 12, weight: .bold))
                CodeText($seqInput)
                    .overlay(alignment: .topLeading) {
                        if seqInput.isEmpty {
                            Text("Paste 3+ tokens to run FIPS 140-2 monobit/runs tests, Chi-Square uniformity and per-position entropy chart.")
                                .font(.system(size: 12)).foregroundStyle(Palette.soft).allowsHitTesting(false)
                        }
                    }
                    .padding(14)
                    .background(Palette.mist, in: .rect(cornerRadius: 24, style: .continuous))
            }
            .padding(.bottom, PocketView.beltSpace)

            VStack(alignment: .leading, spacing: 12) {
                HStack {
                    Text("Token Randomness (Sequencer)").font(.wide(15, .heavy))
                    Spacer()
                    Text(report.verdict.label).font(.system(size: 12, weight: .bold))
                        .foregroundStyle(report.verdict == .strong ? Palette.run : (report.verdict == .weak ? Palette.bad : Palette.hot))
                }

                if report.sampleCount > 0 {
                    // Per-Position Character Entropy Bar Chart
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Shannon entropy by character position (bits)").font(.system(size: 11, weight: .bold)).foregroundStyle(.white.opacity(0.65))
                        Canvas { ctx, size in
                            let count = max(1, report.positionEntropy.count)
                            let barW = size.width / Double(count)
                            for (i, bits) in report.positionEntropy.enumerated() {
                                let norm = min(1, bits / 6.0)
                                let h = max(2, norm * size.height)
                                let col: Color = bits < 0.2 ? Palette.bad : (bits < 2.5 ? Palette.hot : Palette.run)
                                ctx.fill(Path(CGRect(x: Double(i) * barW, y: size.height - h, width: max(2, barW - 1.5), height: h)), with: .color(col))
                            }
                        }
                        .frame(height: 86)
                        .padding(8)
                        .background(.white.opacity(0.06), in: .rect(cornerRadius: 14))
                    }

                    let statsText = [
                        "Samples:           \(report.sampleCount) (\(report.uniqueCount) unique)",
                        String(format: "Effective entropy: %.1f bits across %d positions", report.totalEffectiveBits, report.positionEntropy.count),
                        String(format: "FIPS Monobit 1s:   %.2f%% (ideal 50.0%%)", report.monobitOnesRatio * 100),
                        String(format: "FIPS Runs Z-score: %+.2f (|z| < 2.0 expected)", report.runsZScore),
                        String(format: "Chi-Square stat:   %.2f", report.chiSquare)
                    ] + (report.findings.isEmpty ? ["", "No structural bias detected in this sample."] : ["", "Observations:"] + report.findings.map { "  ! \($0)" })

                    CodeText(statsText.joined(separator: "\n"), color: Palette.onPanel)

                    Button("Keep Sequencer audit in project") {
                        let rec = PasswordRecord(
                            kind: .tokens, verdict: report.verdict,
                            title: "Sequencer: \(report.sampleCount) tokens · ~\(Int(report.totalEffectiveBits.rounded())) bits",
                            summary: String(format: "%d unique, monobit %.1f%%, runs z=%+.2f", report.uniqueCount, report.monobitOnesRatio * 100, report.runsZScore),
                            details: [
                                Header(name: "Samples", value: "\(report.sampleCount) (\(report.uniqueCount) unique)"),
                                Header(name: "Effective entropy", value: String(format: "%.1f bits", report.totalEffectiveBits)),
                                Header(name: "Monobit 1s", value: String(format: "%.2f%%", report.monobitOnesRatio * 100)),
                                Header(name: "Runs Z-score", value: String(format: "%+.2f", report.runsZScore))
                            ],
                            notes: report.findings, sample: String(seqInput.prefix(800))
                        )
                        withAnimation(.liquid) { hunt.savePasswordAudit(rec); tab = .project }
                    }
                    .buttonStyle(Pill(tone: .hot))
                } else {
                    Text("Paste at least 3 tokens on the left to inspect per-position character entropy, bit balance and predictability.")
                        .font(.system(size: 13)).foregroundStyle(.white.opacity(0.6))
                    Spacer()
                }
            }
            .foregroundStyle(.white)
            .padding(18)
            .frame(maxWidth: 480, maxHeight: .infinity, alignment: .topLeading)
            .background(Palette.panel, in: .rect(cornerRadius: 28, style: .continuous))
            .padding(.bottom, PocketView.beltSpace)
        }
    }

    // MARK: - 4. Interactive JWT Workbench

    private var jwtWorkbenchView: some View {
        VStack(spacing: 10) {
            HStack(spacing: 6) {
                Field(hint: "Paste JWT to decode, edit and re-sign", text: $jwtOutput, isCode: true)
                Button("Decode") {
                    if let d = JWTWorkbench.decode(jwtOutput) {
                        (jwtHeader, jwtPayload, jwtAlg) = (d.headerJSON, d.payloadJSON, d.algorithm)
                        jwtVerified = JWTWorkbench.verify(token: jwtOutput, secret: jwtSecret)
                    }
                }
                .buttonStyle(Pill())

                Menu(jwtAlg) {
                    ForEach(["HS256", "HS384", "HS512", "none"], id: \.self) { a in
                        Button(a) { jwtAlg = a }
                    }
                }
                .menuStyle(.button).buttonStyle(Pill()).fixedSize()

                Field(hint: "HMAC secret", text: $jwtSecret, isCode: true).frame(width: 180)

                Button("Sign") {
                    if let signed = JWTWorkbench.sign(headerJSON: jwtHeader, payloadJSON: jwtPayload, algorithm: jwtAlg, secret: jwtSecret) {
                        jwtOutput = signed
                        jwtVerified = jwtAlg.lowercased() == "none" ? nil : true
                    }
                }
                .buttonStyle(Pill(tone: .hot))

                Button("Use in Web") {
                    if !jwtOutput.isEmpty { withAnimation(.liquid) { hunt.useBearerToken(jwtOutput) } }
                }
                .buttonStyle(Pill(tone: .dark))
                .disabled(jwtOutput.isEmpty)
            }

            if let jwtVerified {
                HStack(spacing: 6) {
                    Circle().fill(jwtVerified ? Palette.run : Palette.bad).frame(width: 8, height: 8)
                    Text(jwtVerified ? "Signature verified with current HMAC secret" : "Signature does NOT match current HMAC secret")
                        .font(.system(size: 12, weight: .semibold))
                    Spacer()
                    Button("Copy token") { PocketView.copy(jwtOutput) }.buttonStyle(Pill())
                }
                .padding(.horizontal, 14).padding(.vertical, 6)
                .background(Palette.mist, in: .capsule)
            }

            HStack(spacing: 12) {
                VStack(alignment: .leading, spacing: 6) {
                    Text("Header JSON").font(.wide(12, .bold))
                    CodeText($jwtHeader)
                }
                .padding(16)
                .background(Palette.mist, in: .rect(cornerRadius: 26, style: .continuous))

                VStack(alignment: .leading, spacing: 6) {
                    Text("Payload Claims JSON").font(.wide(12, .bold))
                    CodeText($jwtPayload)
                }
                .padding(16)
                .background(Palette.mist, in: .rect(cornerRadius: 26, style: .continuous))
            }
            .padding(.bottom, PocketView.beltSpace)
        }
    }

    // MARK: - 5. Generator & 6. Saved Project Audits

    private var generatorView: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 6) {
                ForEach([16, 20, 24, 32, 48], id: \.self) { len in
                    Button("\(len) chars") { genLength = len; generated = Passwords.generate(length: genLength, includeSymbols: genSymbols) }
                        .buttonStyle(Pill(tone: genLength == len ? .dark : .mist))
                }
                Button(genSymbols ? "Symbols: On" : "Symbols: Off") {
                    genSymbols.toggle()
                    generated = Passwords.generate(length: genLength, includeSymbols: genSymbols)
                }
                .buttonStyle(Pill(tone: genSymbols ? .dark : .mist))
                Spacer()
                Button { generated = Passwords.generate(length: genLength, includeSymbols: genSymbols) } label: { Label("Generate new set", systemImage: "arrow.clockwise") }
                    .buttonStyle(Pill(tone: .hot))
            }
            ScrollView {
                LazyVGrid(columns: [GridItem(.adaptive(minimum: 340), spacing: 12)], spacing: 12) {
                    ForEach(generated) { item in
                        VStack(alignment: .leading, spacing: 8) {
                            HStack {
                                Text(item.name).font(.system(size: 13, weight: .bold))
                                Spacer()
                                Text("~\(item.entropyBits) bits").font(.system(size: 11, weight: .bold)).monospacedDigit().foregroundStyle(Palette.run)
                            }
                            Text(item.value).font(.system(size: 13, weight: .semibold, design: .monospaced)).textSelection(.enabled).lineLimit(2)
                                .padding(12).frame(maxWidth: .infinity, alignment: .leading).background(Palette.back, in: .rect(cornerRadius: 16))
                            HStack {
                                Text(item.note).font(.system(size: 12)).foregroundStyle(Palette.soft)
                                Spacer()
                                Button { PocketView.copy(item.value) } label: { Image(systemName: "doc.on.doc.fill") }.buttonStyle(Pill(tone: .back, isRound: true))
                            }
                        }
                        .padding(16).background(Palette.mist, in: .rect(cornerRadius: 26, style: .continuous))
                    }
                }
                .padding(.bottom, PocketView.beltSpace)
            }
            .scrollIndicators(.never)
        }
    }

    @ViewBuilder private var projectAuditsView: some View {
        if hunt.passwordRecords.isEmpty {
            Empty(title: "No saved auth audits yet", text: "Keep results from Crack, Audit, Sequencer or Scan Web traffic.")
        } else {
            HStack(alignment: .top, spacing: 12) {
                ScrollView {
                    VStack(spacing: 8) {
                        ForEach(hunt.passwordRecords) { savedRow($0) }
                    }
                    .padding(.bottom, PocketView.beltSpace)
                }
                .scrollIndicators(.never)
                .frame(width: 340)

                if let active = hunt.passwordRecords.first(where: { $0.id == hunt.passwordRecord }) ?? hunt.passwordRecords.first {
                    PasswordRecordInspector(hunt: hunt, record: active) {
                        withAnimation(.liquid) {
                            if !active.sample.isEmpty {
                                if active.kind == .tokens { seqInput = active.sample; tab = .sequencer }
                                else if active.kind == .jwt { jwtOutput = active.sample; tab = .jwt }
                                else { hunt.passwordInput = active.sample; tab = .crack }
                            }
                        }
                    }
                    .id(active.id)
                    .padding(.bottom, PocketView.beltSpace)
                }
            }
        }
    }

    private func savedRow(_ record: PasswordRecord) -> some View {
        let isOn = record.id == (hunt.passwordRecord ?? hunt.passwordRecords.first?.id)
        let isProof = hunt.findings.contains { $0.proofs.contains(record.id) }
        return Button { withAnimation(.liquid) { hunt.passwordRecord = record.id } } label: {
            HStack(spacing: 12) {
                Image(systemName: record.verdict == .weak ? "exclamationmark.lock.fill" : (record.verdict == .strong ? "checkmark.shield.fill" : "key.fill"))
                    .font(.system(size: 13, weight: .heavy)).frame(width: 36, height: 36)
                    .foregroundStyle(record.verdict == .weak ? Palette.onHot : Palette.ink)
                    .background(record.verdict == .weak ? Palette.hot : Palette.mistHover, in: .circle)
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 6) {
                        Text(record.title).font(.system(size: 14, weight: .bold)).lineLimit(1)
                        if isProof { Image(systemName: "bookmark.fill").font(.system(size: 11)).foregroundStyle(Palette.hot) }
                    }
                    Text("\(record.kind.label) · \(record.verdict.label)").font(.system(size: 12)).opacity(0.65)
                }
                Spacer(minLength: 0)
            }
            .padding(12)
            .foregroundStyle(isOn ? Palette.onInk : Palette.ink)
            .background(isOn ? Palette.ink : Palette.mist, in: .rect(cornerRadius: 24, style: .continuous))
            .contentShape(.rect)
        }
        .buttonStyle(.plain)
    }
}

private struct PasswordRecordInspector: View {
    let hunt: Hunt
    let record: PasswordRecord
    let onOpen: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(record.title).font(.wide(18, .heavy)).lineLimit(2)
            Text("\(record.kind.label) · \(record.verdict.label) · \(record.date.formatted(date: .abbreviated, time: .shortened))")
                .font(.system(size: 12, weight: .semibold)).foregroundStyle(.white.opacity(0.65))
            CodeText(record.reportText, color: Palette.onPanel)
            HStack(spacing: 6) {
                Menu("Keep as proof") {
                    Button("New finding") { withAnimation(.liquid) { hunt.addFinding(proof: record.id) } }
                    if !hunt.findings.isEmpty { Divider() }
                    ForEach(hunt.findings) { finding in
                        Toggle(finding.name, isOn: Binding { finding.proofs.contains(record.id) } set: { _ in hunt.toggle(record.id, in: finding.id) })
                    }
                }
                .menuStyle(.button).buttonStyle(Pill(tone: .hot)).fixedSize()

                if !record.sample.isEmpty {
                    Button("Open in workbench", action: onOpen).buttonStyle(Pill(tone: .ghost))
                }
                Button("Copy") { PocketView.copy(record.reportText) }.buttonStyle(Pill(tone: .ghost))
                Spacer()
                Button { withAnimation(.liquid) { hunt.deletePasswordRecord(record.id) } } label: { Image(systemName: "trash.fill") }
                    .buttonStyle(Pill(tone: .ghost, isRound: true))
            }
        }
        .foregroundStyle(.white)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .padding(20)
        .background(Palette.panel, in: .rect(cornerRadius: 30, style: .continuous))
    }
}

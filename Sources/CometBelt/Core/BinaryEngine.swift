import Foundation

// MARK: - Reverse Engineering Models

nonisolated struct DisasmInstruction: Identifiable, Equatable, Sendable {
    let address: UInt64
    let fileOffset: Int
    let bytesHex: String
    let mnemonic: String
    let operands: String
    let branchTarget: UInt64?
    let isCall: Bool
    let isReturn: Bool
    let isConditionalBranch: Bool
    let isUnconditionalBranch: Bool
    let comment: String

    var id: UInt64 { address }
    var text: String { operands.isEmpty ? mnemonic : "\(mnemonic) \(operands)" }
}

nonisolated struct BinaryFunction: Identifiable, Equatable, Sendable {
    let address: UInt64
    let fileOffset: Int
    let size: Int
    let rawName: String
    let demangledName: String
    let architecture: String
    var id: UInt64 { address }

    var addressHex: String { String(format: "0x%llx", address) }
    func displayName(renames: [UInt64: String]) -> String {
        renames[address] ?? (demangledName.isEmpty ? rawName : demangledName)
    }
}

nonisolated struct BasicBlock: Identifiable, Equatable, Sendable {
    let id: Int
    let startAddress: UInt64
    let instructions: [DisasmInstruction]
    var layer: Int = 0
    var column: Int = 0
}

nonisolated struct CFGEdge: Identifiable, Equatable, Sendable {
    enum Kind: String, Sendable { case trueBranch, falseBranch, unconditional, backEdge }
    let from: Int
    let to: Int
    let kind: Kind
    var id: String { "\(from)->\(to):\(kind.rawValue)" }
}

nonisolated struct ControlFlowGraph: Equatable, Sendable {
    let blocks: [BasicBlock]
    let edges: [CFGEdge]
}

nonisolated struct XrefHit: Identifiable, Equatable, Sendable {
    enum Kind: String, Sendable { case call = "CALL", branch = "JMP", string = "STR" }
    let kind: Kind
    let fromAddress: UInt64
    let fromFunction: String
    let toAddress: UInt64
    let detail: String
    var id: String { "\(kind.rawValue):\(fromAddress)->\(toAddress):\(detail)" }
}

nonisolated struct BinaryPatch: Codable, Identifiable, Equatable, Sendable {
    var id = UUID()
    var offset: Int
    var originalHex: String
    var patchedHex: String
    var note: String = ""
}

nonisolated struct HexSearchHit: Identifiable, Equatable, Sendable {
    let offset: Int
    let preview: String
    var id: Int { offset }
    var offsetHex: String { String(format: "0x%x", offset) }
}

nonisolated struct BinaryDiffReport: Equatable, Sendable {
    let leftName: String
    let rightName: String
    let sizeDelta: Int
    let entropyDelta: Double
    let mitigationChanges: [String]
    let addedLibraries: [String]
    let removedLibraries: [String]
    let addedSymbols: [String]
    let removedSymbols: [String]
    let addedURLs: [String]
    let removedURLs: [String]
    let addedNotes: [String]

    var text: String {
        var lines = [
            "Diff: \(leftName) → \(rightName)",
            "Size delta: \(sizeDelta >= 0 ? "+" : "")\(sizeDelta) bytes  |  Entropy delta: \(String(format: "%+.2f", entropyDelta))"
        ]
        func section(_ title: String, _ items: [String], prefix: String = "  ") {
            guard !items.isEmpty else { return }
            lines.append("")
            lines.append("\(title) (\(items.count)):")
            lines += items.prefix(60).map { "\(prefix)\($0)" }
        }
        section("Mitigation changes", mitigationChanges, prefix: "  ~ ")
        section("New security observations", addedNotes, prefix: "  ! ")
        section("Added libraries", addedLibraries, prefix: "  + ")
        section("Removed libraries", removedLibraries, prefix: "  - ")
        section("Added URLs / endpoints", addedURLs, prefix: "  + ")
        section("Removed URLs / endpoints", removedURLs, prefix: "  - ")
        section("Added symbols", addedSymbols, prefix: "  + ")
        section("Removed symbols", removedSymbols, prefix: "  - ")
        return lines.joined(separator: "\n")
    }
}

nonisolated struct ContainerFileEntry: Identifiable, Equatable, Sendable {
    let path: String
    let size: Int
    let compressedSize: Int
    var id: String { path }
}

// MARK: - Loaded Binary Workspace (Full Disassembly, Decompiler, CFG, Xrefs, Hex Patcher)

nonisolated struct BinaryWorkspace: Sendable {
    let name: String
    let data: Data
    let architecture: String
    let functions: [BinaryFunction]
    let stringMap: [UInt64: String] // virtual address -> C string
    let symbolMap: [UInt64: String] // virtual address -> symbol/function name
    let entropyBuckets: [Double]
    let containerFiles: [ContainerFileEntry]
    let availableEngines: [String]

    func disassemble(_ function: BinaryFunction, maxInstructions: Int = 220) -> [DisasmInstruction] {
        guard function.fileOffset >= 0, function.fileOffset < data.count else { return [] }
        let sliceLen = min(max(function.size, 64), min(maxInstructions * 4, data.count - function.fileOffset))
        let slice = data.subdata(in: function.fileOffset..<(function.fileOffset + sliceLen))
        if architecture.hasPrefix("arm64") || architecture == "aarch64" {
            return ARM64Disassembler.disassemble(slice, baseAddress: function.address, fileOffset: function.fileOffset, symbols: symbolMap, strings: stringMap, maxInstructions: maxInstructions)
        } else if architecture == "x86_64" || architecture == "x86" {
            return X86Disassembler.disassemble(slice, baseAddress: function.address, fileOffset: function.fileOffset, symbols: symbolMap, strings: stringMap, maxInstructions: maxInstructions)
        } else if architecture == "dalvik/dex" {
            return DalvikDisassembler.disassemble(slice, baseAddress: function.address, fileOffset: function.fileOffset, maxInstructions: maxInstructions)
        }
        return []
    }

    func decompile(_ function: BinaryFunction, renames: [UInt64: String] = [:], comments: [UInt64: String] = [:]) -> String {
        let insns = disassemble(function)
        return PseudoCDecompiler.decompile(
            function: function,
            instructions: insns,
            symbols: symbolMap.merging(renames) { _, new in new },
            strings: stringMap,
            comments: comments
        )
    }

    func cfg(for function: BinaryFunction) -> ControlFlowGraph {
        CFGBuilder.build(from: disassemble(function))
    }

    func xrefs(for function: BinaryFunction) -> (callers: [XrefHit], callees: [XrefHit], strings: [XrefHit]) {
        var callers: [XrefHit] = []
        var callees: [XrefHit] = []
        var strRefs: [XrefHit] = []

        // Callees and string refs of the selected function
        let ownInsns = disassemble(function, maxInstructions: 250)
        for insn in ownInsns {
            if insn.isCall, let target = insn.branchTarget {
                let targetName = symbolMap[target] ?? String(format: "sub_%llx", target)
                callees.append(XrefHit(kind: .call, fromAddress: insn.address, fromFunction: function.demangledName, toAddress: target, detail: targetName))
            }
            if insn.comment.hasPrefix("\"") {
                strRefs.append(XrefHit(kind: .string, fromAddress: insn.address, fromFunction: function.demangledName, toAddress: insn.branchTarget ?? insn.address, detail: insn.comment))
            }
        }

        // Callers across up to 250 functions
        for other in functions.prefix(250) where other.address != function.address {
            let otherInsns = disassemble(other, maxInstructions: 120)
            for insn in otherInsns where (insn.isCall || insn.isUnconditionalBranch || insn.isConditionalBranch) && insn.branchTarget == function.address {
                callers.append(XrefHit(
                    kind: insn.isCall ? .call : .branch,
                    fromAddress: insn.address,
                    fromFunction: other.demangledName,
                    toAddress: function.address,
                    detail: "\(other.demangledName) @ \(String(format: "0x%llx", insn.address))"
                ))
            }
        }
        return (callers, callees, strRefs)
    }

    func previewContainerFile(_ path: String) -> String {
        let entries = ZipReader.list(data)
        guard let entry = entries.first(where: { $0.path == path }),
              let extracted = ZipReader.extract(entry, from: data, maxBytes: 2_000_000) else {
            return "Could not extract \(path)"
        }
        if path.lowercased().hasSuffix(".plist"),
           let plist = try? PropertyListSerialization.propertyList(from: extracted, format: nil),
           let xmlData = try? PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0),
           let xml = String(data: xmlData, encoding: .utf8) {
            return String(xml.prefix(32_000))
        }
        if let text = String(data: extracted, encoding: .utf8),
           !text.unicodeScalars.contains(where: { $0.properties.generalCategory == .control && !"\r\n\t".unicodeScalars.contains($0) }) {
            return String(text.prefix(32_000))
        }
        return Net.hexDump(extracted, limit: 1024)
    }

    func applyPatches(_ patches: [BinaryPatch]) -> Data {
        var copy = data
        for patch in patches {
            guard let bytes = HexSearcher.parseHex(patch.patchedHex), patch.offset >= 0, patch.offset + bytes.count <= copy.count else { continue }
            copy.replaceSubrange(patch.offset..<(patch.offset + bytes.count), with: bytes)
        }
        return copy
    }
}

// MARK: - Workspace Builder (Mach-O, ELF, PE, DEX, ZIP + Native/External Tools)

nonisolated enum BinaryEngine {
    static func detectEngines() -> [String] {
        var found = ["Native ARM64/x86_64/Pseudo-C"]
        let candidates = [
            ("/usr/bin/objdump", "LLVM objdump"),
            ("/usr/bin/nm", "nm"),
            ("/opt/homebrew/bin/r2", "radare2"),
            ("/opt/homebrew/bin/jadx", "jadx"),
            ("/opt/homebrew/bin/analyzeHeadless", "Ghidra")
        ]
        for (path, label) in candidates where FileManager.default.isExecutableFile(atPath: path) {
            found.append(label)
        }
        return found
    }

    static func open(name: String, data: Data) -> BinaryWorkspace {
        let entropy = entropyProfile(data, buckets: 96)
        let engines = detectEngines()
        let isZip = data.count >= 4 && data[0] == 0x50 && data[1] == 0x4B
        var containerFiles: [ContainerFileEntry] = []
        var targetBytes = data

        if isZip {
            let entries = ZipReader.list(data)
            containerFiles = entries.prefix(500).map { ContainerFileEntry(path: $0.path, size: $0.uncompressedSize, compressedSize: $0.compressedSize) }
            // If IPA, unwrap the inner Mach-O executable for full function/CFG/decompilation!
            if let plistEntry = entries.first(where: { $0.path.range(of: #"^Payload/[^/]+\.app/Info\.plist$"#, options: .regularExpression) != nil }),
               let plistData = ZipReader.extract(plistEntry, from: data, maxBytes: 2_000_000),
               let plist = (try? PropertyListSerialization.propertyList(from: plistData, format: nil)) as? [String: Any],
               let exeName = plist["CFBundleExecutable"] as? String {
                let appDir = (plistEntry.path as NSString).deletingLastPathComponent
                if let exeEntry = entries.first(where: { $0.path == "\(appDir)/\(exeName)" }),
                   let extracted = ZipReader.extract(exeEntry, from: data, maxBytes: 40_000_000) {
                    targetBytes = extracted
                }
            } else if let dexEntry = entries.first(where: { $0.path == "classes.dex" }),
                      let dexData = ZipReader.extract(dexEntry, from: data, maxBytes: 25_000_000) {
                targetBytes = dexData
            }
        }

        // Unwrap Universal Mach-O fat slice (prefer arm64)
        let magicBE = u32BE(targetBytes, 0) ?? 0
        if [0xCAFE_BABE, 0xBEBA_FECA, 0xCAFE_BFBF, 0xBFBF_CAFE].contains(magicBE) {
            if let slice = extractPreferredFatSlice(targetBytes) {
                targetBytes = slice
            }
        }

        let magicLE = u32LE(targetBytes, 0) ?? 0
        if magicLE == 0xFEED_FACF || magicLE == 0xFEED_FACE {
            let parsed = indexMachO(targetBytes)
            return BinaryWorkspace(
                name: name, data: isZip ? data : targetBytes, architecture: parsed.arch,
                functions: parsed.functions, stringMap: parsed.strings, symbolMap: parsed.symbols,
                entropyBuckets: entropy, containerFiles: containerFiles, availableEngines: engines
            )
        } else if targetBytes.count >= 16, targetBytes[0] == 0x7F, targetBytes[1] == 0x45, targetBytes[2] == 0x4C, targetBytes[3] == 0x46 {
            let parsed = indexELF(targetBytes)
            return BinaryWorkspace(
                name: name, data: isZip ? data : targetBytes, architecture: parsed.arch,
                functions: parsed.functions, stringMap: parsed.strings, symbolMap: parsed.symbols,
                entropyBuckets: entropy, containerFiles: containerFiles, availableEngines: engines
            )
        } else if targetBytes.count >= 64, targetBytes[0] == 0x4D, targetBytes[1] == 0x5A,
                  let peOff = u32LE(targetBytes, 0x3C), Int(peOff) + 4 <= targetBytes.count,
                  targetBytes[Int(peOff)] == 0x50, targetBytes[Int(peOff) + 1] == 0x45 {
            let parsed = indexPE(targetBytes, peOffset: Int(peOff))
            return BinaryWorkspace(
                name: name, data: isZip ? data : targetBytes, architecture: parsed.arch,
                functions: parsed.functions, stringMap: parsed.strings, symbolMap: parsed.symbols,
                entropyBuckets: entropy, containerFiles: containerFiles, availableEngines: engines
            )
        } else if targetBytes.count >= 112, targetBytes.starts(with: [0x64, 0x65, 0x78, 0x0A]) {
            let parsed = indexDEX(targetBytes)
            return BinaryWorkspace(
                name: name, data: isZip ? data : targetBytes, architecture: "dalvik/dex",
                functions: parsed.functions, stringMap: parsed.strings, symbolMap: parsed.symbols,
                entropyBuckets: entropy, containerFiles: containerFiles, availableEngines: engines
            )
        }

        return BinaryWorkspace(
            name: name, data: data, architecture: "raw",
            functions: [], stringMap: [:], symbolMap: [:],
            entropyBuckets: entropy, containerFiles: containerFiles, availableEngines: engines
        )
    }

    static func entropyProfile(_ data: Data, buckets: Int = 96) -> [Double] {
        guard !data.isEmpty, buckets > 0 else { return [] }
        let actualBuckets = min(buckets, max(1, data.count / 16))
        let step = max(1, data.count / actualBuckets)
        var out: [Double] = []
        out.reserveCapacity(actualBuckets)
        for i in 0..<actualBuckets {
            let start = i * step
            let end = min(data.count, start + min(step, 8192))
            if start < end {
                out.append(BinaryAnalyzer.shannonEntropy(data.subdata(in: start..<end)))
            }
        }
        return out
    }

    // MARK: Mach-O Function / String / Symbol Indexer

    private static func extractPreferredFatSlice(_ data: Data) -> Data? {
        let magic = u32BE(data, 0) ?? 0
        let big = (magic == 0xCAFE_BABE || magic == 0xCAFE_BFBF)
        let is64 = (magic == 0xCAFE_BFBF || magic == 0xBFBF_CAFE)
        let count = Int((big ? u32BE(data, 4) : u32LE(data, 4)) ?? 0)
        guard (1...32).contains(count) else { return nil }
        let strideSize = is64 ? 32 : 20
        var chosen: (offset: Int, size: Int)?
        for i in 0..<count {
            let pos = 8 + i * strideSize
            guard pos + strideSize <= data.count else { break }
            let cpu = Int32(bitPattern: (big ? u32BE(data, pos) : u32LE(data, pos)) ?? 0)
            let off = Int(is64 ? ((big ? u64BE(data, pos + 8) : u64LE(data, pos + 8)) ?? 0) : UInt64((big ? u32BE(data, pos + 8) : u32LE(data, pos + 8)) ?? 0))
            let sz = Int(is64 ? ((big ? u64BE(data, pos + 16) : u64LE(data, pos + 16)) ?? 0) : UInt64((big ? u32BE(data, pos + 12) : u32LE(data, pos + 12)) ?? 0))
            guard off >= 0, sz > 0, off + sz <= data.count else { continue }
            if chosen == nil || cpu == 0x0100_000C { chosen = (off, sz) }
        }
        return chosen.map { data.subdata(in: $0.offset..<($0.offset + $0.size)) }
    }

    private static func indexMachO(_ data: Data) -> (arch: String, functions: [BinaryFunction], strings: [UInt64: String], symbols: [UInt64: String]) {
        let is64 = (u32LE(data, 0) == 0xFEED_FACF)
        let cpu = Int32(bitPattern: u32LE(data, 4) ?? 0)
        let arch = cpu == 0x0100_000C ? "arm64" : (cpu == 0x0100_0007 ? "x86_64" : "macho")
        let ncmds = Int(u32LE(data, 16) ?? 0)

        var pos = is64 ? 32 : 28
        var textBase: UInt64 = 0
        var textOff = 0, textSize = 0, textVM: UInt64 = 0
        var cstringSec: (vm: UInt64, off: Int, size: Int)?
        var symOff = 0, nsyms = 0, strOff = 0, strSize = 0
        var funcStartsOff = 0, funcStartsSize = 0
        var entryOff: Int?

        for _ in 0..<min(ncmds, 512) {
            guard let cmd = u32LE(data, pos), let cmdSize = u32LE(data, pos + 4), cmdSize >= 8, pos + Int(cmdSize) <= data.count else { break }
            if cmd == 0x19, is64, cmdSize >= 72 {
                let segName = fixedStr(data, pos + 8, 16)
                let vmaddr = u64LE(data, pos + 24) ?? 0
                let nsects = Int(u32LE(data, pos + 64) ?? 0)
                if segName == "__TEXT" { textBase = vmaddr }
                var sPos = pos + 72
                for _ in 0..<min(nsects, 128) where sPos + 80 <= pos + Int(cmdSize) {
                    let sName = fixedStr(data, sPos, 16)
                    let addr = u64LE(data, sPos + 32) ?? 0
                    let sz = Int(u64LE(data, sPos + 40) ?? 0)
                    let off = Int(u32LE(data, sPos + 48) ?? 0)
                    if sName == "__text", textSize == 0, off > 0, sz > 0, off + sz <= data.count {
                        (textVM, textOff, textSize) = (addr, off, sz)
                    } else if sName == "__cstring", off > 0, sz > 0, off + sz <= data.count {
                        cstringSec = (addr, off, sz)
                    }
                    sPos += 80
                }
            } else if cmd == 0x02, cmdSize >= 24 { // LC_SYMTAB
                symOff = Int(u32LE(data, pos + 8) ?? 0)
                nsyms = Int(u32LE(data, pos + 12) ?? 0)
                strOff = Int(u32LE(data, pos + 16) ?? 0)
                strSize = Int(u32LE(data, pos + 20) ?? 0)
            } else if cmd == 0x26, cmdSize >= 16 { // LC_FUNCTION_STARTS
                funcStartsOff = Int(u32LE(data, pos + 8) ?? 0)
                funcStartsSize = Int(u32LE(data, pos + 12) ?? 0)
            } else if cmd == 0x8000_0028, cmdSize >= 24 { // LC_MAIN
                entryOff = Int(u64LE(data, pos + 8) ?? 0)
            }
            pos += Int(cmdSize)
        }

        // Index __cstring virtual addresses -> string literals
        var strings: [UInt64: String] = [:]
        if let cs = cstringSec {
            var cur = cs.off
            let end = min(data.count, cs.off + min(cs.size, 512_000))
            while cur < end, strings.count < 4000 {
                let start = cur
                while cur < end && data[cur] != 0 { cur += 1 }
                if cur - start >= 2 {
                    let s = String(decoding: data.subdata(in: start..<min(cur, start + 180)), as: UTF8.self)
                    strings[cs.vm &+ UInt64(start - cs.off)] = s
                }
                cur += 1
            }
        }

        // Index symbols from LC_SYMTAB
        var symbols: [UInt64: String] = [:]
        var funcAddrs = Set<UInt64>()
        if symOff > 0, nsyms > 0, strOff > 0, strOff + strSize <= data.count {
            let step = is64 ? 16 : 12
            for i in 0..<min(nsyms, 12_000) {
                let p = symOff + i * step
                guard p + step <= data.count, let strIdx = u32LE(data, p) else { break }
                let nType = data[p + 4]
                let nValue = is64 ? (u64LE(data, p + 8) ?? 0) : UInt64(u32LE(data, p + 8) ?? 0)
                guard (nType & 0xE0) == 0, nValue >= textVM, nValue < textVM &+ UInt64(textSize) else { continue }
                let absStr = strOff + Int(strIdx)
                guard absStr >= strOff, absStr < strOff + strSize else { continue }
                let name = cStr(data, absStr, min(180, strOff + strSize - absStr))
                guard !name.isEmpty, !name.hasPrefix("ltmp"), !name.hasPrefix("L") else { continue }
                let clean = cleanSymbol(name)
                symbols[nValue] = clean
                funcAddrs.insert(nValue)
            }
        }

        // Decode LC_FUNCTION_STARTS (ULEB128 delta-encoded offsets from __TEXT vmaddr)
        if funcStartsOff > 0, funcStartsSize > 0, funcStartsOff + funcStartsSize <= data.count {
            var cur = funcStartsOff
            let end = funcStartsOff + funcStartsSize
            var runningOff: UInt64 = 0
            while cur < end, funcAddrs.count < 1500 {
                var delta: UInt64 = 0, shift: UInt64 = 0
                while cur < end && shift < 64 {
                    let b = data[cur]; cur += 1
                    delta |= UInt64(b & 0x7F) << shift
                    if (b & 0x80) == 0 { break }
                    shift += 7
                }
                if delta == 0 { break }
                runningOff &+= delta
                let vm = textBase &+ runningOff
                if vm >= textVM && vm < textVM &+ UInt64(textSize) {
                    funcAddrs.insert(vm)
                }
            }
        }

        if let entryOff {
            let entryVM = textBase &+ UInt64(entryOff)
            if entryVM >= textVM && entryVM < textVM &+ UInt64(textSize) {
                funcAddrs.insert(entryVM)
                if symbols[entryVM] == nil { symbols[entryVM] = "entry_main" }
            }
        }
        if funcAddrs.isEmpty, textSize > 0 {
            funcAddrs.insert(textVM)
            symbols[textVM] = "entry"
        }

        let sorted = funcAddrs.sorted()
        var functions: [BinaryFunction] = []
        functions.reserveCapacity(min(sorted.count, 1000))
        for (i, addr) in sorted.prefix(1000).enumerated() {
            let nextAddr = (i + 1 < sorted.count) ? sorted[i + 1] : (textVM &+ UInt64(textSize))
            let fnSize = max(4, min(8192, Int(nextAddr &- addr)))
            let fOff = textOff + Int(addr &- textVM)
            let raw = symbols[addr] ?? String(format: "sub_%llx", addr)
            functions.append(BinaryFunction(address: addr, fileOffset: fOff, size: fnSize, rawName: raw, demangledName: raw, architecture: arch))
        }
        return (arch, functions, strings, symbols)
    }

    // MARK: ELF Function / String / Symbol Indexer

    private static func indexELF(_ data: Data) -> (arch: String, functions: [BinaryFunction], strings: [UInt64: String], symbols: [UInt64: String]) {
        let is64 = (data[4] == 2)
        let little = (data[5] == 1)
        func u16(_ a: Int) -> UInt16? { little ? u16LE(data, a) : u16BE(data, a) }
        func u32(_ a: Int) -> UInt32? { little ? u32LE(data, a) : u32BE(data, a) }
        func u64(_ a: Int) -> UInt64? { little ? u64LE(data, a) : u64BE(data, a) }

        let machine = u16(18) ?? 0
        let arch = machine == 0x3E ? "x86_64" : (machine == 0xB7 ? "aarch64" : "elf")
        let entry = is64 ? (u64(24) ?? 0) : UInt64(u32(24) ?? 0)
        let shoff = Int(is64 ? (u64(40) ?? 0) : UInt64(u32(32) ?? 0))
        let shentsize = Int(u16(is64 ? 58 : 46) ?? 0)
        let shnum = Int(u16(is64 ? 60 : 48) ?? 0)
        let shstrndx = Int(u16(is64 ? 62 : 50) ?? 0)

        var shStrData: Data?
        if shoff > 0, shentsize >= (is64 ? 64 : 40), shstrndx < shnum {
            let p = shoff + shstrndx * shentsize
            if p + shentsize <= data.count {
                let o = Int(is64 ? (u64(p + 24) ?? 0) : UInt64(u32(p + 16) ?? 0))
                let s = Int(is64 ? (u64(p + 32) ?? 0) : UInt64(u32(p + 20) ?? 0))
                if o >= 0, s > 0, o + s <= data.count { shStrData = data.subdata(in: o..<(o + s)) }
            }
        }

        struct Sec { let name: String; let type: UInt32; let addr: UInt64; let off: Int; let size: Int; let link: Int; let ent: Int }
        var secs: [Sec] = []
        var textSec: Sec?, rodataSec: Sec?
        if shoff > 0, shentsize >= (is64 ? 64 : 40) {
            for i in 0..<min(shnum, 256) {
                let p = shoff + i * shentsize
                guard p + shentsize <= data.count else { break }
                let nIdx = Int(u32(p) ?? 0)
                let type = u32(p + 4) ?? 0
                let addr = is64 ? (u64(p + 16) ?? 0) : UInt64(u32(p + 12) ?? 0)
                let off = Int(is64 ? (u64(p + 24) ?? 0) : UInt64(u32(p + 16) ?? 0))
                let sz = Int(is64 ? (u64(p + 32) ?? 0) : UInt64(u32(p + 20) ?? 0))
                let link = Int(u32(p + (is64 ? 40 : 24)) ?? 0)
                let ent = Int(is64 ? (u64(p + 56) ?? 0) : UInt64(u32(p + 36) ?? 0))
                let name = shStrData.map { cStr($0, nIdx, 64) } ?? ""
                let sec = Sec(name: name, type: type, addr: addr, off: off, size: sz, link: link, ent: ent)
                secs.append(sec)
                if name == ".text" { textSec = sec }
                if name == ".rodata" { rodataSec = sec }
            }
        }

        var strings: [UInt64: String] = [:]
        if let ro = rodataSec, ro.off >= 0, ro.off + ro.size <= data.count {
            var cur = ro.off
            let end = min(data.count, ro.off + min(ro.size, 262_144))
            while cur < end, strings.count < 3000 {
                let st = cur
                while cur < end && data[cur] != 0 { cur += 1 }
                if cur - st >= 3 {
                    let s = String(decoding: data.subdata(in: st..<min(cur, st + 160)), as: UTF8.self)
                    if s.allSatisfy({ $0.isASCII && ($0 >= " " || $0 == "\t" || $0 == "\n") }) {
                        strings[ro.addr &+ UInt64(st - ro.off)] = s
                    }
                }
                cur += 1
            }
        }

        var symbols: [UInt64: String] = [:]
        var functions: [BinaryFunction] = []
        for sec in secs where (sec.type == 2 || sec.type == 11) && sec.link < secs.count {
            let strSec = secs[sec.link]
            guard sec.off >= 0, sec.off + sec.size <= data.count, strSec.off >= 0, strSec.off + strSec.size <= data.count else { continue }
            let entSize = max(is64 ? 24 : 16, sec.ent)
            for i in 0..<min(sec.size / entSize, 5000) {
                let p = sec.off + i * entSize
                guard let nameOff = u32(p), nameOff > 0 else { continue }
                let info = data[p + (is64 ? 4 : 12)]
                let stType = info & 0x0F
                let val = is64 ? (u64(p + 8) ?? 0) : UInt64(u32(p + 4) ?? 0)
                let sz = Int(is64 ? (u64(p + 16) ?? 0) : UInt64(u32(p + 8) ?? 0))
                guard stType == 2, val > 0 else { continue } // STT_FUNC
                let name = cleanSymbol(cStr(data, strSec.off + Int(nameOff), 160))
                guard !name.isEmpty else { continue }
                symbols[val] = name
                if let text = textSec, val >= text.addr, val < text.addr &+ UInt64(text.size), !functions.contains(where: { $0.address == val }) {
                    let fOff = text.off + Int(val &- text.addr)
                    functions.append(BinaryFunction(address: val, fileOffset: fOff, size: max(16, min(sz == 0 ? 128 : sz, 8192)), rawName: name, demangledName: name, architecture: arch))
                }
            }
        }

        if functions.isEmpty, let text = textSec, text.off >= 0, text.off < data.count {
            let startVM = entry >= text.addr && entry < text.addr &+ UInt64(text.size) ? entry : text.addr
            let fOff = text.off + Int(startVM &- text.addr)
            functions.append(BinaryFunction(address: startVM, fileOffset: fOff, size: min(text.size, 512), rawName: "_start", demangledName: "_start", architecture: arch))
        }
        return (arch, functions.sorted { $0.address < $1.address }, strings, symbols)
    }

    // MARK: PE Function Indexer

    private static func indexPE(_ data: Data, peOffset: Int) -> (arch: String, functions: [BinaryFunction], strings: [UInt64: String], symbols: [UInt64: String]) {
        let coff = peOffset + 4
        let machine = u16LE(data, coff) ?? 0
        let numSecs = Int(u16LE(data, coff + 2) ?? 0)
        let optSize = Int(u16LE(data, coff + 16) ?? 0)
        let arch = machine == 0x8664 ? "x86_64" : (machine == 0xAA64 ? "arm64" : "x86")
        let opt = coff + 20
        let isPE64 = (u16LE(data, opt) == 0x20B)
        let entryRVA = u32LE(data, opt + 16) ?? 0
        let imageBase = isPE64 ? (u64LE(data, opt + 24) ?? 0) : UInt64(u32LE(data, opt + 28) ?? 0)

        var functions: [BinaryFunction] = []
        let secBase = opt + optSize
        for i in 0..<min(numSecs, 64) {
            let p = secBase + i * 40
            guard p + 40 <= data.count else { break }
            let name = fixedStr(data, p, 8)
            let vAddr = u32LE(data, p + 12) ?? 0
            let rawSz = Int(u32LE(data, p + 16) ?? 0)
            let rawPtr = Int(u32LE(data, p + 20) ?? 0)
            let chars = u32LE(data, p + 36) ?? 0
            if (name == ".text" || (chars & 0x2000_0000) != 0), rawPtr > 0, rawSz > 0, rawPtr + rawSz <= data.count {
                let entryOff = (entryRVA >= vAddr && entryRVA < vAddr + UInt32(rawSz)) ? rawPtr + Int(entryRVA - vAddr) : rawPtr
                let entryVM = imageBase &+ UInt64(entryRVA >= vAddr ? entryRVA : vAddr)
                functions.append(BinaryFunction(address: entryVM, fileOffset: entryOff, size: min(rawSz, 512), rawName: "entry_point", demangledName: "entry_point", architecture: arch))
                // Scan common x86_64 function prologues (`55 48 89 e5` = push rbp; mov rbp, rsp)
                if arch == "x86_64" {
                    let scanEnd = min(rawPtr + rawSz - 4, rawPtr + 131_072)
                    var cursor = rawPtr
                    while cursor < scanEnd, functions.count < 200 {
                        if data[cursor] == 0x55 && data[cursor + 1] == 0x48 && data[cursor + 2] == 0x89 && data[cursor + 3] == 0xE5 {
                            let vm = imageBase &+ UInt64(vAddr) &+ UInt64(cursor - rawPtr)
                            if !functions.contains(where: { $0.address == vm }) {
                                functions.append(BinaryFunction(address: vm, fileOffset: cursor, size: 128, rawName: String(format: "sub_%llx", vm), demangledName: String(format: "sub_%llx", vm), architecture: arch))
                            }
                            cursor += 16
                        } else {
                            cursor += 1
                        }
                    }
                }
                break
            }
        }
        return (arch, functions, [:], Dictionary(uniqueKeysWithValues: functions.map { ($0.address, $0.demangledName) }))
    }

    // MARK: Android DEX Class / Method Indexer

    private static func indexDEX(_ data: Data) -> (functions: [BinaryFunction], strings: [UInt64: String], symbols: [UInt64: String]) {
        guard data.count >= 112 else { return ([], [:], [:]) }
        let strCount = Int(u32LE(data, 56) ?? 0), strOff = Int(u32LE(data, 60) ?? 0)
        let typeCount = Int(u32LE(data, 64) ?? 0), typeOff = Int(u32LE(data, 68) ?? 0)
        let methodCount = Int(u32LE(data, 88) ?? 0), methodOff = Int(u32LE(data, 92) ?? 0)

        var strPool: [String] = []
        strPool.reserveCapacity(min(strCount, 10_000))
        for i in 0..<min(strCount, 10_000) {
            guard let off = u32LE(data, strOff + i * 4), Int(off) < data.count else { strPool.append(""); continue }
            var p = Int(off), shift = 0
            while p < data.count && shift < 28 {
                let b = data[p]; p += 1
                if (b & 0x80) == 0 { break }
                shift += 7
            }
            strPool.append(cStr(data, p, 240))
        }

        func typeName(_ idx: Int) -> String {
            guard idx >= 0, idx < typeCount, let sIdx = u32LE(data, typeOff + idx * 4), Int(sIdx) < strPool.count else { return "" }
            return strPool[Int(sIdx)]
        }

        var functions: [BinaryFunction] = []
        var symbols: [UInt64: String] = [:]
        for i in 0..<min(methodCount, 400) {
            let p = methodOff + i * 8
            guard p + 8 <= data.count else { break }
            let classIdx = Int(u16LE(data, p) ?? 0)
            let nameIdx = Int(u32LE(data, p + 4) ?? 0)
            let cls = typeName(classIdx).replacingOccurrences(of: "/", with: ".").trimmingCharacters(in: CharacterSet(charactersIn: "L;"))
            let mName = nameIdx < strPool.count ? strPool[nameIdx] : "method_\(i)"
            let full = cls.isEmpty ? mName : "\(cls).\(mName)()"
            let addr = UInt64(p)
            symbols[addr] = full
            functions.append(BinaryFunction(address: addr, fileOffset: p, size: 8, rawName: full, demangledName: full, architecture: "dalvik/dex"))
        }
        return (functions, [:], symbols)
    }

    private static func cleanSymbol(_ raw: String) -> String {
        var s = raw
        if s.hasPrefix("_") { s.removeFirst() }
        if s.hasPrefix("$s") || s.hasPrefix("_$s") || s.hasPrefix("_T") {
            return simplifySwiftMangled(s)
        }
        return s
    }

    private static func simplifySwiftMangled(_ s: String) -> String {
        // Extract readable identifier chunks from Swift mangled symbols without blocking on a subprocess per symbol
        let parts = s.matches(of: /\d+([A-Za-z_][A-Za-z0-9_]*)/).map { String($0.1) }
        return parts.isEmpty ? s : parts.joined(separator: ".")
    }

    private static func u16LE(_ d: Data, _ o: Int) -> UInt16? { guard o >= 0, o + 2 <= d.count else { return nil }; return UInt16(d[o]) | (UInt16(d[o + 1]) << 8) }
    private static func u16BE(_ d: Data, _ o: Int) -> UInt16? { guard o >= 0, o + 2 <= d.count else { return nil }; return (UInt16(d[o]) << 8) | UInt16(d[o + 1]) }
    private static func u32LE(_ d: Data, _ o: Int) -> UInt32? { guard o >= 0, o + 4 <= d.count else { return nil }; return UInt32(d[o]) | (UInt32(d[o + 1]) << 8) | (UInt32(d[o + 2]) << 16) | (UInt32(d[o + 3]) << 24) }
    private static func u32BE(_ d: Data, _ o: Int) -> UInt32? { guard o >= 0, o + 4 <= d.count else { return nil }; return (UInt32(d[o]) << 24) | (UInt32(d[o + 1]) << 16) | (UInt32(d[o + 2]) << 8) | UInt32(d[o + 3]) }
    private static func u64LE(_ d: Data, _ o: Int) -> UInt64? { guard let lo = u32LE(d, o), let hi = u32LE(d, o + 4) else { return nil }; return UInt64(lo) | (UInt64(hi) << 32) }
    private static func u64BE(_ d: Data, _ o: Int) -> UInt64? { guard let hi = u32BE(d, o), let lo = u32BE(d, o + 4) else { return nil }; return (UInt64(hi) << 32) | UInt64(lo) }
    private static func fixedStr(_ d: Data, _ o: Int, _ len: Int) -> String {
        guard o >= 0, o + len <= d.count else { return "" }
        return String(decoding: d.subdata(in: o..<(o + len)).prefix { $0 != 0 }, as: UTF8.self)
    }
    private static func cStr(_ d: Data, _ o: Int, _ maxLen: Int) -> String {
        guard o >= 0, o < d.count else { return "" }
        var cur = o; let end = min(d.count, o + maxLen)
        while cur < end && d[cur] != 0 { cur += 1 }
        return String(decoding: d.subdata(in: o..<cur), as: UTF8.self)
    }
}

// MARK: - Rich ARM64 Disassembler (with ADRP+ADD string resolution & symbol annotations)

nonisolated enum ARM64Disassembler {
    static func disassemble(
        _ data: Data,
        baseAddress: UInt64,
        fileOffset: Int,
        symbols: [UInt64: String],
        strings: [UInt64: String],
        maxInstructions: Int = 200
    ) -> [DisasmInstruction] {
        var out: [DisasmInstruction] = []
        var adrpPages: [UInt32: UInt64] = [:]
        let count = min(maxInstructions, data.count / 4)

        for i in 0..<count {
            let off = i * 4
            let insn = UInt32(data[off]) | (UInt32(data[off + 1]) << 8) | (UInt32(data[off + 2]) << 16) | (UInt32(data[off + 3]) << 24)
            let pc = baseAddress &+ UInt64(off)
            let hex = String(format: "%02x %02x %02x %02x", data[off], data[off + 1], data[off + 2], data[off + 3])
            let decoded = decode(insn, pc: pc, adrpPages: &adrpPages, symbols: symbols, strings: strings)
            out.append(DisasmInstruction(
                address: pc, fileOffset: fileOffset + off, bytesHex: hex,
                mnemonic: decoded.mnem, operands: decoded.ops,
                branchTarget: decoded.target, isCall: decoded.isCall,
                isReturn: decoded.isRet, isConditionalBranch: decoded.isCond,
                isUnconditionalBranch: decoded.isUncond, comment: decoded.comment
            ))
            if decoded.isRet && i > 0 && count > 8 && i + 1 < count {
                // Keep reading a bit if there are branch targets after ret, else stop at end of function
                let nextInsn = UInt32(data[off + 4]) | (UInt32(data[off + 5]) << 8) | (UInt32(data[off + 6]) << 16) | (UInt32(data[off + 7]) << 24)
                if nextInsn == 0xD503_237F || nextInsn == 0xD503_233F { break } // next function PAC prologue
            }
        }
        return out
    }

    private struct Decoded {
        var mnem: String, ops = "", comment = ""
        var target: UInt64?
        var isCall = false, isRet = false, isCond = false, isUncond = false
    }

    private static func reg(_ n: UInt32, is64: Bool = true, sp: Bool = false) -> String {
        if n == 31 { return sp ? (is64 ? "sp" : "wsp") : (is64 ? "xzr" : "wzr") }
        return "\(is64 ? "x" : "w")\(n)"
    }

    private static func decode(
        _ insn: UInt32,
        pc: UInt64,
        adrpPages: inout [UInt32: UInt64],
        symbols: [UInt64: String],
        strings: [UInt64: String]
    ) -> Decoded {
        if insn == 0xD503_201F { return Decoded(mnem: "nop") }
        if insn == 0xD503_233F { return Decoded(mnem: "pacibsp") }
        if insn == 0xD503_23BF { return Decoded(mnem: "autibsp") }
        if insn == 0xD503_237F { return Decoded(mnem: "paciasp") }
        if insn == 0xD503_23FF { return Decoded(mnem: "autiasp") }
        if insn == 0xD65F_0FFF { return Decoded(mnem: "retab", isRet: true) }
        if (insn & 0xFFFF_FC1F) == 0xD65F_0000 {
            let rn = (insn >> 5) & 0x1F
            return Decoded(mnem: "ret", ops: rn == 30 ? "" : reg(rn), isRet: true)
        }
        if (insn & 0xFFFF_FC1F) == 0xD63F_0000 { return Decoded(mnem: "blr", ops: reg((insn >> 5) & 0x1F), isCall: true) }
        if (insn & 0xFFFF_FC1F) == 0xD61F_0000 { return Decoded(mnem: "br", ops: reg((insn >> 5) & 0x1F), isUncond: true) }
        if (insn & 0xFFE0_001F) == 0xD400_0001 { return Decoded(mnem: "svc", ops: String(format: "#0x%x", (insn >> 5) & 0xFFFF)) }
        if (insn & 0xFFE0_001F) == 0xD420_0000 { return Decoded(mnem: "brk", ops: String(format: "#0x%x", (insn >> 5) & 0xFFFF)) }

        // B / BL
        if (insn & 0x7C00_0000) == 0x1400_0000 {
            let isLink = (insn & 0x8000_0000) != 0
            let raw = Int32(insn & 0x03FF_FFFF)
            let signed = (raw << 6) >> 4
            let target = UInt64(bitPattern: Int64(bitPattern: pc) &+ Int64(signed))
            let sym = symbols[target] ?? ""
            return Decoded(mnem: isLink ? "bl" : "b", ops: sym.isEmpty ? String(format: "0x%llx", target) : sym, comment: sym.isEmpty ? "" : String(format: "0x%llx", target), target: target, isCall: isLink, isUncond: !isLink)
        }

        // B.cond
        if (insn & 0xFF00_0010) == 0x5400_0000 {
            let conds = ["eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "al", "nv"]
            let raw = Int32((insn >> 5) & 0x7FFFF)
            let signed = (raw << 13) >> 11
            let target = UInt64(bitPattern: Int64(bitPattern: pc) &+ Int64(signed))
            return Decoded(mnem: "b.\(conds[Int(insn & 0xF)])", ops: String(format: "0x%llx", target), target: target, isCond: true)
        }

        // CBZ / CBNZ
        if (insn & 0x7E00_0000) == 0x3400_0000 {
            let is64 = (insn & 0x8000_0000) != 0
            let isNZ = (insn & 0x0100_0000) != 0
            let raw = Int32((insn >> 5) & 0x7FFFF)
            let signed = (raw << 13) >> 11
            let target = UInt64(bitPattern: Int64(bitPattern: pc) &+ Int64(signed))
            return Decoded(mnem: isNZ ? "cbnz" : "cbz", ops: "\(reg(insn & 0x1F, is64: is64)), \(String(format: "0x%llx", target))", target: target, isCond: true)
        }

        // ADR / ADRP
        if (insn & 0x1F00_0000) == 0x1000_0000 {
            let isPage = (insn & 0x8000_0000) != 0
            let rd = insn & 0x1F
            let immlo = Int64((insn >> 29) & 0x3)
            let immhi = Int64((Int32((insn >> 5) & 0x7FFFF) << 13) >> 13)
            let imm = (immhi << 2) | immlo
            let target = isPage ? UInt64(bitPattern: Int64(bitPattern: pc & ~0xFFF) &+ (imm << 12)) : UInt64(bitPattern: Int64(bitPattern: pc) &+ imm)
            if isPage { adrpPages[rd] = target }
            let strComment = strings[target].map { "\"\($0)\"" } ?? ""
            return Decoded(mnem: isPage ? "adrp" : "adr", ops: "\(reg(rd)), \(String(format: "0x%llx", target))", comment: strComment, target: strings[target] != nil ? target : nil)
        }

        // ADD / SUB / CMP (immediate)
        if (insn & 0x1F00_0000) == 0x1100_0000 {
            let is64 = (insn & 0x8000_0000) != 0
            let isSub = (insn & 0x4000_0000) != 0
            let setFlags = (insn & 0x2000_0000) != 0
            let shift = ((insn >> 22) & 0x1) == 1 ? 12 : 0
            let imm = UInt64((insn >> 10) & 0xFFF) << shift
            let rn = (insn >> 5) & 0x1F, rd = insn & 0x1F

            if isSub && setFlags && rd == 31 {
                return Decoded(mnem: "cmp", ops: "\(reg(rn, is64: is64, sp: true)), #0x\(String(imm, radix: 16))")
            }
            if !isSub && !setFlags && imm == 0 && (rd == 31 || rn == 31) {
                return Decoded(mnem: "mov", ops: "\(reg(rd, is64: is64, sp: true)), \(reg(rn, is64: is64, sp: true))")
            }
            var comment = ""
            var strTarget: UInt64?
            if !isSub && !setFlags, let page = adrpPages[rn] {
                let resolved = page &+ imm
                if let str = strings[resolved] {
                    comment = "\"\(str)\""
                    strTarget = resolved
                }
            }
            let op = isSub ? (setFlags ? "subs" : "sub") : (setFlags ? "adds" : "add")
            return Decoded(mnem: op, ops: "\(reg(rd, is64: is64, sp: !setFlags)), \(reg(rn, is64: is64, sp: true)), #0x\(String(imm, radix: 16))", comment: comment, target: strTarget)
        }

        // ADD / SUB / CMP (shifted register)
        if (insn & 0x1F20_0000) == 0x0B00_0000 {
            let is64 = (insn & 0x8000_0000) != 0
            let isSub = (insn & 0x4000_0000) != 0
            let setFlags = (insn & 0x2000_0000) != 0
            let rm = (insn >> 16) & 0x1F, rn = (insn >> 5) & 0x1F, rd = insn & 0x1F
            if isSub && setFlags && rd == 31 {
                return Decoded(mnem: "cmp", ops: "\(reg(rn, is64: is64)), \(reg(rm, is64: is64))")
            }
            let op = isSub ? (setFlags ? "subs" : "sub") : (setFlags ? "adds" : "add")
            return Decoded(mnem: op, ops: "\(reg(rd, is64: is64)), \(reg(rn, is64: is64)), \(reg(rm, is64: is64))")
        }

        // MOVZ / MOVN / MOVK
        if (insn & 0x1F80_0000) == 0x1280_0000 {
            let is64 = (insn & 0x8000_0000) != 0
            let opc = (insn >> 29) & 0x3
            let hw = ((insn >> 21) & 0x3) * 16
            let imm = UInt64((insn >> 5) & 0xFFFF)
            let rd = insn & 0x1F
            if opc == 2 { return Decoded(mnem: "mov", ops: "\(reg(rd, is64: is64)), #0x\(String(imm << hw, radix: 16))") }
            if opc == 0 { return Decoded(mnem: "movn", ops: "\(reg(rd, is64: is64)), #0x\(String(imm, radix: 16)), lsl #\(hw)") }
            if opc == 3 { return Decoded(mnem: "movk", ops: "\(reg(rd, is64: is64)), #0x\(String(imm, radix: 16)), lsl #\(hw)") }
        }

        // MOV register (ORR Rd, XZR, Rm)
        if (insn & 0x7FE0_FFE0) == 0x2A00_03E0 {
            let is64 = (insn & 0x8000_0000) != 0
            return Decoded(mnem: "mov", ops: "\(reg(insn & 0x1F, is64: is64)), \(reg((insn >> 16) & 0x1F, is64: is64))")
        }

        // STP / LDP
        if (insn & 0x3E00_0000) == 0x2800_0000, ((insn >> 23) & 0x3) != 0 {
            let is64 = (insn & 0x8000_0000) != 0
            let isLoad = ((insn >> 22) & 0x1) != 0
            let mode = (insn >> 23) & 0x3
            let rawImm = Int32((insn >> 15) & 0x7F)
            let signed = ((rawImm << 25) >> 25) * (is64 ? 8 : 4)
            let rt2 = (insn >> 10) & 0x1F, rn = (insn >> 5) & 0x1F, rt = insn & 0x1F
            let base = reg(rn, is64: true, sp: true)
            let pair = "\(reg(rt, is64: is64)), \(reg(rt2, is64: is64))"
            let ops = switch mode {
            case 1: "\(pair), [\(base)], #\(signed)"
            case 3: "\(pair), [\(base), #\(signed)]!"
            default: signed == 0 ? "\(pair), [\(base)]" : "\(pair), [\(base), #\(signed)]"
            }
            return Decoded(mnem: isLoad ? "ldp" : "stp", ops: ops)
        }

        // LDR / STR unsigned immediate
        if (insn & 0x3B80_0000) == 0x3900_0000 {
            let sizeLog = Int((insn >> 30) & 0x3)
            let opc = (insn >> 22) & 0x3
            let imm12 = Int((insn >> 10) & 0xFFF) << sizeLog
            let rn = (insn >> 5) & 0x1F, rt = insn & 0x1F
            let is64 = (sizeLog == 3)
            let op = opc == 0 ? (sizeLog == 0 ? "strb" : sizeLog == 1 ? "strh" : "str") : (sizeLog == 0 ? "ldrb" : sizeLog == 1 ? "ldrh" : "ldr")
            let base = reg(rn, is64: true, sp: true)
            let ops = imm12 == 0 ? "\(reg(rt, is64: is64)), [\(base)]" : "\(reg(rt, is64: is64)), [\(base), #0x\(String(imm12, radix: 16))]"
            return Decoded(mnem: op, ops: ops)
        }

        return Decoded(mnem: ".inst", ops: String(format: "0x%08x", insn))
    }
}

// MARK: - Native x86_64 Disassembler

nonisolated enum X86Disassembler {
    private static let regs64 = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"]

    static func disassemble(
        _ data: Data,
        baseAddress: UInt64,
        fileOffset: Int,
        symbols: [UInt64: String],
        strings: [UInt64: String],
        maxInstructions: Int = 180
    ) -> [DisasmInstruction] {
        var out: [DisasmInstruction] = []
        var pos = 0

        while pos < data.count && out.count < maxInstructions {
            let start = pos
            let pc = baseAddress &+ UInt64(start)
            var rex: UInt8 = 0
            if data[pos] >= 0x40 && data[pos] <= 0x4F {
                rex = data[pos]; pos += 1
                guard pos < data.count else { break }
            }
            let op = data[pos]; pos += 1
            let rexB = Int((rex & 0x1) << 3)
            let rexR = Int((rex & 0x4) << 1)
            var mnem = "db", ops = "", comment = ""
            var target: UInt64?, isCall = false, isRet = false, isCond = false, isUncond = false

            switch op {
            case 0x90: mnem = "nop"
            case 0xC3: mnem = "ret"; isRet = true
            case 0xCC: mnem = "int3"
            case 0xC9: mnem = "leave"
            case 0x50...0x57: mnem = "push"; ops = regs64[Int(op - 0x50) + rexB]
            case 0x58...0x5F: mnem = "pop"; ops = regs64[Int(op - 0x58) + rexB]
            case 0xE8 where pos + 4 <= data.count: // call rel32
                let rel = Int32(bitPattern: u32LE(data, pos)); pos += 4
                let t = UInt64(bitPattern: Int64(bitPattern: pc &+ UInt64(pos - start)) &+ Int64(rel))
                let sym = symbols[t] ?? ""
                (mnem, ops, comment, target, isCall) = ("call", sym.isEmpty ? String(format: "0x%llx", t) : sym, sym.isEmpty ? "" : String(format: "0x%llx", t), t, true)
            case 0xE9 where pos + 4 <= data.count: // jmp rel32
                let rel = Int32(bitPattern: u32LE(data, pos)); pos += 4
                let t = UInt64(bitPattern: Int64(bitPattern: pc &+ UInt64(pos - start)) &+ Int64(rel))
                (mnem, ops, target, isUncond) = ("jmp", String(format: "0x%llx", t), t, true)
            case 0xEB where pos + 1 <= data.count: // jmp rel8
                let rel = Int8(bitPattern: data[pos]); pos += 1
                let t = UInt64(bitPattern: Int64(bitPattern: pc &+ UInt64(pos - start)) &+ Int64(rel))
                (mnem, ops, target, isUncond) = ("jmp", String(format: "0x%llx", t), t, true)
            case 0x70...0x7F where pos + 1 <= data.count: // jcc rel8
                let cc = ["jo", "jno", "jb", "jae", "je", "jne", "jbe", "ja", "js", "jns", "jp", "jnp", "jl", "jge", "jle", "jg"]
                let rel = Int8(bitPattern: data[pos]); pos += 1
                let t = UInt64(bitPattern: Int64(bitPattern: pc &+ UInt64(pos - start)) &+ Int64(rel))
                (mnem, ops, target, isCond) = (cc[Int(op - 0x70)], String(format: "0x%llx", t), t, true)
            case let x where [0x89, 0x8B, 0x8D, 0x31, 0x39, 0x85, 0x01, 0x29].contains(x) && pos + 1 <= data.count:
                let modrm = data[pos]; pos += 1
                let mod = (modrm >> 6) & 3, r = Int((modrm >> 3) & 7) + rexR, rm = Int(modrm & 7) + rexB
                let opName = switch op {
                case 0x89, 0x8B: "mov"
                case 0x8D: "lea"
                case 0x31: "xor"
                case 0x39: "cmp"
                case 0x85: "test"
                case 0x01: "add"
                default: "sub"
                }
                mnem = opName
                if mod == 3 {
                    ops = (op == 0x8B || op == 0x8D) ? "\(regs64[r]), \(regs64[rm])" : "\(regs64[rm]), \(regs64[r])"
                } else if mod == 0 && (modrm & 7) == 5 && pos + 4 <= data.count { // RIP-relative
                    let disp = Int32(bitPattern: u32LE(data, pos)); pos += 4
                    let addr = UInt64(bitPattern: Int64(bitPattern: pc &+ UInt64(pos - start)) &+ Int64(disp))
                    ops = "\(regs64[r]), [rip + \(String(format: "0x%llx", addr))]"
                    if let s = strings[addr] { comment = "\"\(s)\""; target = addr }
                } else if mod == 1 && pos + 1 <= data.count {
                    let disp = Int8(bitPattern: data[pos]); pos += 1
                    let mem = disp >= 0 ? "[\(regs64[rm])+0x\(String(disp, radix: 16))]" : "[\(regs64[rm])-0x\(String(-Int(disp), radix: 16))]"
                    ops = (op == 0x8B || op == 0x8D) ? "\(regs64[r]), \(mem)" : "\(mem), \(regs64[r])"
                } else {
                    ops = "\(regs64[r]), [\(regs64[rm])]"
                }
            case 0x83 where pos + 2 <= data.count: // add/sub/cmp r/m, imm8
                let modrm = data[pos]; pos += 1
                let ext = (modrm >> 3) & 7, rm = Int(modrm & 7) + rexB
                let imm = Int8(bitPattern: data[pos]); pos += 1
                mnem = ext == 0 ? "add" : (ext == 5 ? "sub" : (ext == 7 ? "cmp" : "alu"))
                ops = "\(regs64[rm]), #0x\(String(Int(imm), radix: 16))"
            case 0xB8...0xBF where pos + 4 <= data.count:
                let imm = u32LE(data, pos); pos += 4
                (mnem, ops) = ("mov", "\(regs64[Int(op - 0xB8) + rexB]), #0x\(String(imm, radix: 16))")
            case 0x0F where pos + 1 <= data.count:
                let op2 = data[pos]; pos += 1
                if op2 == 0x05 { mnem = "syscall" }
                else if (0x80...0x8F).contains(op2) && pos + 4 <= data.count {
                    let cc = ["jo", "jno", "jb", "jae", "je", "jne", "jbe", "ja", "js", "jns", "jp", "jnp", "jl", "jge", "jle", "jg"]
                    let rel = Int32(bitPattern: u32LE(data, pos)); pos += 4
                    let t = UInt64(bitPattern: Int64(bitPattern: pc &+ UInt64(pos - start)) &+ Int64(rel))
                    (mnem, ops, target, isCond) = (cc[Int(op2 - 0x80)], String(format: "0x%llx", t), t, true)
                } else {
                    ops = String(format: "0x0f 0x%02x", op2)
                }
            default:
                ops = String(format: "0x%02x", op)
            }

            let hex = data.subdata(in: start..<pos).map { String(format: "%02x", $0) }.joined(separator: " ")
            out.append(DisasmInstruction(
                address: pc, fileOffset: fileOffset + start, bytesHex: hex,
                mnemonic: mnem, operands: ops, branchTarget: target,
                isCall: isCall, isReturn: isRet, isConditionalBranch: isCond,
                isUnconditionalBranch: isUncond, comment: comment
            ))
            if isRet && out.count > 2 { break }
        }
        return out
    }

    private static func u32LE(_ d: Data, _ o: Int) -> UInt32 {
        UInt32(d[o]) | (UInt32(d[o + 1]) << 8) | (UInt32(d[o + 2]) << 16) | (UInt32(d[o + 3]) << 24)
    }
}

nonisolated enum DalvikDisassembler {
    static func disassemble(_ data: Data, baseAddress: UInt64, fileOffset: Int, maxInstructions: Int) -> [DisasmInstruction] {
        // Lightweight Dalvik metadata preview row
        [DisasmInstruction(
            address: baseAddress, fileOffset: fileOffset,
            bytesHex: data.prefix(8).map { String(format: "%02x", $0) }.joined(separator: " "),
            mnemonic: "dex.method", operands: String(format: "@ 0x%llx", baseAddress),
            branchTarget: nil, isCall: false, isReturn: false, isConditionalBranch: false, isUnconditionalBranch: false,
            comment: "DEX method descriptor"
        )]
    }
}

// MARK: - Structural Pseudo-C Decompiler

nonisolated enum PseudoCDecompiler {
    static func decompile(
        function: BinaryFunction,
        instructions: [DisasmInstruction],
        symbols: [UInt64: String],
        strings: [UInt64: String],
        comments: [UInt64: String]
    ) -> String {
        let fnName = symbols[function.address] ?? function.demangledName
        guard !instructions.isEmpty else {
            return "// No instructions decoded for \(fnName)"
        }

        // Infer argument count from x0..x3 / rdi,rsi,rdx,rcx usage before write
        let argRegs = ["x0", "x1", "x2", "x3", "w0", "w1", "w2", "w3", "rdi", "rsi", "rdx", "rcx"]
        var usedArgs = Set<Int>()
        for insn in instructions.prefix(18) {
            for (idx, r) in argRegs.enumerated() where insn.operands.contains(r) {
                usedArgs.insert(idx % 4)
            }
        }
        let paramList = usedArgs.sorted().map { "int64_t arg\($0)" }.joined(separator: ", ")

        var lines = [
            "// Structural Pseudo-C reconstructed from \(function.architecture) (\(instructions.count) instructions)",
            "int64_t \(fnName)(\(paramList)) {"
        ]

        var regValues: [String: String] = ["x0": "arg0", "x1": "arg1", "x2": "arg2", "x3": "arg3", "rdi": "arg0", "rsi": "arg1", "rdx": "arg2", "rcx": "arg3"]
        var tempCount = 0
        var lastCompare = "cond"
        var indent = "    "
        var openBlocks = 0

        for insn in instructions {
            if let userNote = comments[insn.address] {
                lines.append("\(indent)// \(userNote)")
            }
            let ops = insn.operands.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }

            switch insn.mnemonic {
            case "paciasp", "pacibsp", "autiasp", "autibsp", "nop", "push", "pop", "stp", "ldp", "leave":
                continue

            case "sub" where ops.count >= 3 && (ops[0] == "sp" || ops[0] == "rsp"):
                lines.append("\(indent)// stack frame: \(ops[2]) bytes")

            case "add" where !insn.comment.isEmpty && ops.count >= 1:
                regValues[ops[0]] = insn.comment
                lines.append("\(indent)const char *\(ops[0]) = \(insn.comment);")

            case "adr", "adrp":
                if !insn.comment.isEmpty && ops.count >= 1 {
                    regValues[ops[0]] = insn.comment
                    lines.append("\(indent)const char *\(ops[0]) = \(insn.comment);")
                }

            case "lea":
                if !insn.comment.isEmpty && ops.count >= 1 {
                    regValues[ops[0]] = insn.comment
                    lines.append("\(indent)const char *\(ops[0]) = \(insn.comment);")
                }

            case "mov":
                if ops.count >= 2 {
                    let rhs = regValues[ops[1]] ?? ops[1]
                    regValues[ops[0]] = rhs
                    if ops[0] != "x29" && ops[0] != "rbp" {
                        lines.append("\(indent)\(ops[0]) = \(rhs);")
                    }
                }

            case "add", "adds", "sub", "subs":
                if ops.count >= 3 {
                    let sym = insn.mnemonic.hasPrefix("add") ? "+" : "-"
                    let lhs = regValues[ops[1]] ?? ops[1]
                    let rhs = regValues[ops[2]] ?? ops[2]
                    if ops[0] != "sp" && ops[0] != "rsp" {
                        regValues[ops[0]] = "(\(lhs) \(sym) \(rhs))"
                        lines.append("\(indent)\(ops[0]) = \(lhs) \(sym) \(rhs);")
                    }
                }

            case "xor":
                if ops.count >= 2 && ops[0] == ops[1] {
                    regValues[ops[0]] = "0"
                    lines.append("\(indent)\(ops[0]) = 0;")
                }

            case "cmp", "test":
                if ops.count >= 2 {
                    let lhs = regValues[ops[0]] ?? ops[0]
                    let rhs = regValues[ops[1]] ?? ops[1]
                    lastCompare = insn.mnemonic == "test" ? "(\(lhs) & \(rhs))" : "\(lhs), \(rhs)"
                }

            case "bl", "call", "blr":
                let callee = insn.branchTarget.flatMap { symbols[$0] } ?? insn.operands
                let a0 = regValues["x0"] ?? regValues["rdi"]
                let a1 = regValues["x1"] ?? regValues["rsi"]
                let args = [a0, a1].compactMap { $0 }.joined(separator: ", ")
                tempCount += 1
                let v = "v\(tempCount)"
                regValues["x0"] = v
                regValues["rax"] = v
                lines.append("\(indent)int64_t \(v) = \(callee)(\(args));")

            case let m where m.hasPrefix("b.") || m == "cbz" || m == "cbnz" || (m.hasPrefix("j") && m != "jmp"):
                let condText: String
                if m == "cbz" { condText = "\(regValues[ops.first ?? "x0"] ?? (ops.first ?? "x0")) == 0" }
                else if m == "cbnz" { condText = "\(regValues[ops.first ?? "x0"] ?? (ops.first ?? "x0")) != 0" }
                else { condText = "\(m)(\(lastCompare))" }
                if let target = insn.branchTarget, target <= insn.address {
                    lines.append("\(indent)if (\(condText)) goto \(String(format: "loc_%llx", target)); // loop back-edge")
                } else {
                    lines.append("\(indent)if (\(condText)) { // → \(insn.operands)")
                    if openBlocks < 3 { openBlocks += 1; indent += "    " }
                }

            case "ldr", "ldrb", "ldrh":
                if ops.count >= 2 {
                    lines.append("\(indent)\(ops[0]) = *(\(ops[1]));")
                    regValues[ops[0]] = ops[0]
                }

            case "str", "strb", "strh":
                if ops.count >= 2 {
                    lines.append("\(indent)*(\(ops[1])) = \(regValues[ops[0]] ?? ops[0]);")
                }

            case "svc", "syscall":
                lines.append("\(indent)syscall(\(insn.operands));")

            case "ret", "retab":
                let retVal = regValues["x0"] ?? regValues["rax"] ?? "0"
                lines.append("\(indent)return \(retVal);")
                while openBlocks > 0 {
                    openBlocks -= 1
                    indent = String(indent.dropLast(4))
                    lines.append("\(indent)}")
                }

            default:
                break
            }
        }

        while openBlocks > 0 {
            openBlocks -= 1
            indent = String(indent.dropLast(4))
            lines.append("\(indent)}")
        }
        lines.append("}")
        return lines.joined(separator: "\n")
    }
}

// MARK: - Control Flow Graph Builder

nonisolated enum CFGBuilder {
    static func build(from instructions: [DisasmInstruction]) -> ControlFlowGraph {
        guard !instructions.isEmpty else { return ControlFlowGraph(blocks: [], edges: []) }
        let addrToIdx = Dictionary(uniqueKeysWithValues: instructions.enumerated().map { ($0.element.address, $0.offset) })

        var leaders = Set<Int>([0])
        for (idx, insn) in instructions.enumerated() {
            if insn.isConditionalBranch || insn.isUnconditionalBranch || insn.isReturn {
                if let target = insn.branchTarget, let tIdx = addrToIdx[target] {
                    leaders.insert(tIdx)
                }
                if idx + 1 < instructions.count {
                    leaders.insert(idx + 1)
                }
            }
        }

        let sortedLeaders = leaders.sorted()
        var startIdxToBlock: [Int: Int] = [:]
        var blocks: [BasicBlock] = []
        for (blockID, startIdx) in sortedLeaders.enumerated() {
            let endIdx = (blockID + 1 < sortedLeaders.count) ? sortedLeaders[blockID + 1] : instructions.count
            let slice = Array(instructions[startIdx..<endIdx])
            startIdxToBlock[startIdx] = blockID
            blocks.append(BasicBlock(id: blockID, startAddress: slice[0].address, instructions: slice))
        }

        var edges: [CFGEdge] = []
        for block in blocks {
            guard let last = block.instructions.last else { continue }
            let nextBlockID = block.id + 1 < blocks.count ? block.id + 1 : nil
            if last.isReturn { continue }

            if last.isConditionalBranch {
                if let target = last.branchTarget, let tIdx = addrToIdx[target], let targetBlock = startIdxToBlock[tIdx] {
                    edges.append(CFGEdge(from: block.id, to: targetBlock, kind: targetBlock <= block.id ? .backEdge : .trueBranch))
                }
                if let nextBlockID {
                    edges.append(CFGEdge(from: block.id, to: nextBlockID, kind: .falseBranch))
                }
            } else if last.isUnconditionalBranch {
                if let target = last.branchTarget, let tIdx = addrToIdx[target], let targetBlock = startIdxToBlock[tIdx] {
                    edges.append(CFGEdge(from: block.id, to: targetBlock, kind: targetBlock <= block.id ? .backEdge : .unconditional))
                }
            } else if let nextBlockID {
                edges.append(CFGEdge(from: block.id, to: nextBlockID, kind: .unconditional))
            }
        }

        // BFS topological layering for clean vertical graph layout
        var visited = Set<Int>([0])
        var queue = [0]
        var layerCounts: [Int: Int] = [0: 1]
        while !queue.isEmpty {
            let cur = queue.removeFirst()
            let curLayer = blocks[cur].layer
            for edge in edges where edge.from == cur && edge.kind != .backEdge {
                if visited.insert(edge.to).inserted {
                    let nextLayer = curLayer + 1
                    blocks[edge.to].layer = nextLayer
                    blocks[edge.to].column = layerCounts[nextLayer, default: 0]
                    layerCounts[nextLayer, default: 0] += 1
                    queue.append(edge.to)
                }
            }
        }

        return ControlFlowGraph(blocks: blocks, edges: edges)
    }
}

// MARK: - Hex Wildcard Search, De Bruijn Cyclic Patterns & Binary Diff

nonisolated enum HexSearcher {
    /// Searches bytes for hex with `??` wildcards (e.g. `"fd 7b ?? a9"`) or plain UTF-8 text.
    static func search(in data: Data, query raw: String, maxHits: Int = 60) -> [HexSearchHit] {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !data.isEmpty else { return [] }

        let pattern: [UInt8?]
        if let hexPattern = parseWildcardHex(trimmed) {
            pattern = hexPattern
        } else {
            pattern = Array(trimmed.utf8).map { Optional($0) }
        }
        guard !pattern.isEmpty, pattern.count <= data.count else { return [] }

        var hits: [HexSearchHit] = []
        let scanLimit = min(data.count - pattern.count, 16_000_000)
        data.withUnsafeBytes { buf in
            let bytes = buf.bindMemory(to: UInt8.self)
            for offset in 0...scanLimit {
                var ok = true
                for j in 0..<pattern.count {
                    if let expected = pattern[j], bytes[offset + j] != expected { ok = false; break }
                }
                if ok {
                    let sliceEnd = min(data.count, offset + 24)
                    let slice = data.subdata(in: offset..<sliceEnd)
                    let hex = slice.prefix(12).map { String(format: "%02x", $0) }.joined(separator: " ")
                    let ascii = String(slice.map { (0x20...0x7E).contains($0) ? Character(UnicodeScalar($0)) : "." })
                    hits.append(HexSearchHit(offset: offset, preview: "\(hex)  |\(ascii)|"))
                    if hits.count >= maxHits { break }
                }
            }
        }
        return hits
    }

    static func parseHex(_ text: String) -> [UInt8]? {
        let tokens = text.split(whereSeparator: { $0.isWhitespace || $0 == ":" })
        if tokens.count > 1 {
            var bytes: [UInt8] = []
            for t in tokens {
                guard t.count == 2, let b = UInt8(t, radix: 16) else { return nil }
                bytes.append(b)
            }
            return bytes
        }
        let clean = Array(text.filter { !$0.isWhitespace })
        guard clean.count >= 2, clean.count % 2 == 0, clean.allSatisfy({ $0.isASCII && $0.isHexDigit }) else { return nil }
        return stride(from: 0, to: clean.count, by: 2).compactMap { UInt8(String(clean[$0...$0 + 1]), radix: 16) }
    }

    private static func parseWildcardHex(_ text: String) -> [UInt8?]? {
        let tokens = text.split(whereSeparator: \.isWhitespace)
        guard tokens.count >= 2 else { return nil }
        var out: [UInt8?] = []
        for tok in tokens {
            if tok == "??" || tok == "?" {
                out.append(nil)
            } else if tok.count == 2, let b = UInt8(tok, radix: 16) {
                out.append(b)
            } else {
                return nil
            }
        }
        return out.contains(where: { $0 != nil }) ? out : nil
    }
}

nonisolated enum CyclicPattern {
    private static let upper = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ")
    private static let lower = Array("abcdefghijklmnopqrstuvwxyz")
    private static let digits = Array("0123456789")

    static func generate(length: Int) -> String {
        let clamped = min(20_280, max(4, length))
        var out = ""
        out.reserveCapacity(clamped)
        outer: for u in upper {
            for l in lower {
                for d in digits {
                    out.append(u); if out.count >= clamped { break outer }
                    out.append(l); if out.count >= clamped { break outer }
                    out.append(d); if out.count >= clamped { break outer }
                }
            }
        }
        return out
    }

    /// Finds the exact byte offset of an ASCII 4-byte chunk (e.g. `"Aa4A"`) or hex register (`"0x41346141"`).
    static func offset(of needle: String, inLength length: Int = 20_280) -> Int? {
        let trimmed = needle.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let full = generate(length: length)

        if trimmed.lowercased().hasPrefix("0x") || (trimmed.count == 8 && trimmed.allSatisfy(\.isHexDigit)) {
            let hex = trimmed.lowercased().hasPrefix("0x") ? String(trimmed.dropFirst(2)) : trimmed
            if let value = UInt32(hex, radix: 16) {
                let le = Data([UInt8(value & 0xFF), UInt8((value >> 8) & 0xFF), UInt8((value >> 16) & 0xFF), UInt8(value >> 24)])
                let be = Data([UInt8(value >> 24), UInt8((value >> 16) & 0xFF), UInt8((value >> 8) & 0xFF), UInt8(value & 0xFF)])
                for candidate in [String(decoding: le, as: UTF8.self), String(decoding: be, as: UTF8.self)] {
                    if let r = full.range(of: candidate) { return full.distance(from: full.startIndex, to: r.lowerBound) }
                }
            }
        }
        if let r = full.range(of: trimmed) {
            return full.distance(from: full.startIndex, to: r.lowerBound)
        }
        return nil
    }
}

nonisolated enum BinaryDiff {
    static func compare(_ a: BinaryRecord, _ b: BinaryRecord) -> BinaryDiffReport {
        let aMits = Dictionary(uniqueKeysWithValues: a.mitigations.map { ($0.name, $0.status.rawValue) })
        let bMits = Dictionary(uniqueKeysWithValues: b.mitigations.map { ($0.name, $0.status.rawValue) })
        var mitChanges: [String] = []
        for name in Set(aMits.keys).union(bMits.keys).sorted() {
            let l = aMits[name] ?? "absent", r = bMits[name] ?? "absent"
            if l != r { mitChanges.append("\(name): \(l) → \(r)") }
        }
        let aLibs = Set(a.libraries), bLibs = Set(b.libraries)
        let aSyms = Set(a.symbols), bSyms = Set(b.symbols)
        let aURLs = Set(a.strings.filter { $0.kind == .url }.map(\.value))
        let bURLs = Set(b.strings.filter { $0.kind == .url }.map(\.value))
        let aNotes = Set(a.notes), bNotes = Set(b.notes)

        return BinaryDiffReport(
            leftName: a.name, rightName: b.name,
            sizeDelta: b.size - a.size, entropyDelta: b.entropy - a.entropy,
            mitigationChanges: mitChanges,
            addedLibraries: bLibs.subtracting(aLibs).sorted(),
            removedLibraries: aLibs.subtracting(bLibs).sorted(),
            addedSymbols: bSyms.subtracting(aSyms).sorted(),
            removedSymbols: aSyms.subtracting(bSyms).sorted(),
            addedURLs: bURLs.subtracting(aURLs).sorted(),
            removedURLs: aURLs.subtracting(bURLs).sorted(),
            addedNotes: bNotes.subtracting(aNotes).sorted()
        )
    }
}

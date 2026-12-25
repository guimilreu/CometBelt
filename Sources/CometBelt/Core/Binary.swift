import Compression
import CryptoKit
import Foundation

nonisolated enum BinaryFormat: String, Codable, CaseIterable, Sendable {
    case machO = "Mach-O"
    case universalMachO = "Universal Mach-O"
    case elf = "ELF"
    case pe = "PE"
    case ipa = "iOS App (IPA)"
    case appBundle = "App Bundle"
    case apk = "Android APK"
    case dex = "Android DEX"
    case zip = "ZIP Archive"
    case raw = "Binary File"

    var isApp: Bool {
        switch self {
        case .ipa, .appBundle, .apk: true
        default: false
        }
    }
}

nonisolated struct Mitigation: Codable, Equatable, Sendable, Identifiable {
    enum Status: String, Codable, Sendable {
        case enabled, partial, disabled, info
    }

    var name: String
    var status: Status
    var detail: String
    var id: String { name }
}

nonisolated struct BinarySection: Codable, Equatable, Sendable, Identifiable {
    var name: String
    var address: String
    var size: Int
    var permissions: String
    var entropy: Double
    var id: String { "\(name)@\(address)" }
}

nonisolated struct ExtractedString: Codable, Equatable, Sendable, Identifiable {
    enum Kind: String, Codable, CaseIterable, Sendable {
        case url = "URL"
        case secret = "Secret"
        case path = "Path"
        case text = "Text"
    }

    var kind: Kind
    var offset: String
    var value: String
    var id: String { "\(offset):\(value.prefix(80))" }
}

/// Static triage of an executable, library or mobile package.
nonisolated struct BinaryRecord: Codable, Identifiable, Equatable, Sendable {
    var id = UUID()
    var date = Date()
    var name: String
    var format: BinaryFormat
    var architectures: [String] = []
    var size: Int
    var sha256: String
    var sha1: String
    var md5: String
    var entropy: Double
    var entryPoint = ""
    var identifier = ""
    var mitigations: [Mitigation] = []
    var notes: [String] = []
    var libraries: [String] = []
    var symbols: [String] = []
    var sections: [BinarySection] = []
    var strings: [ExtractedString] = []
    var manifest = ""
    var preview = ""
    var inScopeURLs: [String] = []
    var filePath: String? = nil

    var subtitle: String {
        let arch = architectures.isEmpty ? "" : " · " + architectures.joined(separator: ", ")
        return "\(format.rawValue)\(arch)"
    }

    var warningCount: Int {
        notes.count + mitigations.count { $0.status == .disabled }
    }

    var reportText: String {
        var lines = [
            "\(name) (\(subtitle))",
            "Size: \(size.formatted(.byteCount(style: .file))), Entropy: \(String(format: "%.2f", entropy)) / 8.00",
            "SHA-256: \(sha256)"
        ]
        if !identifier.isEmpty { lines.append("Identifier: \(identifier)") }
        if !entryPoint.isEmpty { lines.append("Entry point: \(entryPoint)") }
        if !mitigations.isEmpty {
            lines.append("")
            lines.append("Mitigations:")
            for item in mitigations {
                lines.append("- \(item.name): \(item.status.rawValue.capitalized) (\(item.detail))")
            }
        }
        if !notes.isEmpty {
            lines.append("")
            lines.append("Observations:")
            for note in notes { lines.append("- \(note)") }
        }
        if !inScopeURLs.isEmpty {
            lines.append("")
            lines.append("In-scope endpoints:")
            for url in inScopeURLs { lines.append("- \(url)") }
        }
        return lines.joined(separator: "\n")
    }
}

nonisolated enum BinaryError: LocalizedError, Equatable {
    case unreadable, emptyFile, tooLarge

    var errorDescription: String? {
        switch self {
        case .unreadable: "That file could not be read"
        case .emptyFile: "That file is empty"
        case .tooLarge: "Files larger than 250 MB are skipped to keep the Mac responsive"
        }
    }
}

// MARK: - Binary Analyzer

nonisolated enum BinaryAnalyzer {
    static let maxFileBytes = 250_000_000
    private static let riskyAPIs: Set<String> = [
        "strcpy", "strcat", "sprintf", "vsprintf", "gets", "scanf", "sscanf",
        "system", "popen", "execl", "execve", "dlopen", "dlsym", "ptrace",
        "CC_MD5", "CC_SHA1", "MD5", "SHA1", "SecTrustSetExceptions", "rand", "srand"
    ]

    @concurrent static func inspect(at url: URL, scope: Scope) async throws -> BinaryRecord {
        var isDir: ObjCBool = false
        guard FileManager.default.fileExists(atPath: url.path, isDirectory: &isDir) else { throw BinaryError.unreadable }
        if isDir.boolValue {
            return try inspectBundleDirectory(at: url, scope: scope)
        }
        let values = try url.resourceValues(forKeys: [.fileSizeKey])
        if let size = values.fileSize, size > maxFileBytes { throw BinaryError.tooLarge }
        let data = try Data(contentsOf: url, options: .mappedIfSafe)
        var record = try inspect(name: url.lastPathComponent, data: data, scope: scope)
        record.filePath = url.path
        return record
    }

    static func inspect(name: String, data: Data, scope: Scope) throws -> BinaryRecord {
        guard !data.isEmpty else { throw BinaryError.emptyFile }
        guard data.count <= maxFileBytes else { throw BinaryError.tooLarge }

        let sha256 = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
        let sha1 = Insecure.SHA1.hash(data: data).map { String(format: "%02x", $0) }.joined()
        let md5 = Insecure.MD5.hash(data: data).map { String(format: "%02x", $0) }.joined()
        let overallEntropy = shannonEntropy(data)

        var record = BinaryRecord(
            name: name, format: .raw, size: data.count,
            sha256: sha256, sha1: sha1, md5: md5, entropy: overallEntropy
        )

        let magic32BE = ByteReader(data).u32BE(0) ?? 0
        let magic32LE = ByteReader(data).u32LE(0) ?? 0

        if data.count >= 4, data[0] == 0x50, data[1] == 0x4B, data[2] == 0x03 || data[2] == 0x05 {
            analyzeZipContainer(data: data, fileName: name, into: &record, scope: scope)
        } else if [0xCAFEBABE, 0xBEBAFECA, 0xCAFEBFBF, 0xBFBFCAFE].contains(magic32BE) {
            // 0xCAFEBABE is shared by Java .class and Fat Mach-O; Fat Mach-O nfat_arch is small (<= 32).
            let count = magic32BE == 0xCAFEBABE || magic32BE == 0xCAFEBFBF ? (ByteReader(data).u32BE(4) ?? 99) : (ByteReader(data).u32LE(4) ?? 99)
            if (1...32).contains(count) {
                analyzeUniversalMachO(data: data, into: &record, scope: scope)
            } else {
                analyzeRaw(data: data, into: &record, scope: scope)
            }
        } else if [0xFEEDFACF, 0xCFFAEDFE, 0xFEEDFACE, 0xCEFAEDFE].contains(magic32BE) || [0xFEEDFACF, 0xFEEDFACE].contains(magic32LE) {
            record.format = .machO
            analyzeThinMachO(data: data, sliceOffset: 0, into: &record, scope: scope)
        } else if data.count >= 16, data[0] == 0x7F, data[1] == 0x45, data[2] == 0x4C, data[3] == 0x46 {
            record.format = .elf
            analyzeELF(data: data, into: &record, scope: scope)
        } else if data.count >= 64, data[0] == 0x4D, data[1] == 0x5A {
            if let peOff = ByteReader(data).u32LE(0x3C), Int(peOff) + 4 <= data.count,
               data[Int(peOff)] == 0x50, data[Int(peOff) + 1] == 0x45, data[Int(peOff) + 2] == 0, data[Int(peOff) + 3] == 0 {
                record.format = .pe
                analyzePE(data: data, peOffset: Int(peOff), into: &record, scope: scope)
            } else {
                analyzeRaw(data: data, into: &record, scope: scope)
            }
        } else if data.count >= 40, data.starts(with: [0x64, 0x65, 0x78, 0x0A]) {
            record.format = .dex
            analyzeDEX(data: data, into: &record, scope: scope)
        } else {
            analyzeRaw(data: data, into: &record, scope: scope)
        }

        if overallEntropy >= 7.35, !record.format.isApp, record.format != .zip {
            appendUnique("High overall entropy (\(String(format: "%.2f", overallEntropy))) suggests compressed, packed or encrypted content", to: &record.notes)
        }
        if record.preview.isEmpty {
            record.preview = Net.hexDump(data, limit: 384)
        }
        return record
    }

    // MARK: - App Bundle Directory (.app)

    private static func inspectBundleDirectory(at url: URL, scope: Scope) throws -> BinaryRecord {
        let macPlist = url.appending(path: "Contents/Info.plist")
        let iosPlist = url.appending(path: "Info.plist")
        let plistURL = FileManager.default.fileExists(atPath: macPlist.path) ? macPlist : iosPlist
        let plistData = (try? Data(contentsOf: plistURL)) ?? Data()
        let plist = (try? PropertyListSerialization.propertyList(from: plistData, format: nil)) as? [String: Any] ?? [:]
        let exeName = (plist["CFBundleExecutable"] as? String) ?? url.deletingPathExtension().lastPathComponent

        let macExe = url.appending(path: "Contents/MacOS/\(exeName)")
        let iosExe = url.appending(path: exeName)
        let exeURL = FileManager.default.fileExists(atPath: macExe.path) ? macExe : iosExe

        if FileManager.default.fileExists(atPath: exeURL.path),
           let exeData = try? Data(contentsOf: exeURL, options: .mappedIfSafe), !exeData.isEmpty {
            var record = try inspect(name: url.lastPathComponent, data: exeData, scope: scope)
            record.format = .appBundle
            applyInfoPlist(plist, into: &record, scope: scope)
            return record
        }

        guard !plistData.isEmpty else { throw BinaryError.unreadable }
        var record = try inspect(name: url.lastPathComponent, data: plistData, scope: scope)
        record.format = .appBundle
        applyInfoPlist(plist, into: &record, scope: scope)
        return record
    }

    // MARK: - Mach-O (Universal & Thin)

    private static func analyzeUniversalMachO(data: Data, into record: inout BinaryRecord, scope: Scope) {
        let r = ByteReader(data)
        let magic = r.u32BE(0) ?? 0
        let big = (magic == 0xCAFEBABE || magic == 0xCAFEBFBF)
        let is64 = (magic == 0xCAFEBFBF || magic == 0xBFBFCAFE)
        let count = Int((big ? r.u32BE(4) : r.u32LE(4)) ?? 0)
        record.format = .universalMachO

        var slices: [(arch: String, offset: Int, size: Int)] = []
        var pos = 8
        let strideSize = is64 ? 32 : 20
        for _ in 0..<min(32, count) {
            guard pos + strideSize <= data.count else { break }
            let cpu = Int32(bitPattern: (big ? r.u32BE(pos) : r.u32LE(pos)) ?? 0)
            let sub = Int32(bitPattern: (big ? r.u32BE(pos + 4) : r.u32LE(pos + 4)) ?? 0)
            let off: Int
            let sz: Int
            if is64 {
                off = Int((big ? r.u64BE(pos + 8) : r.u64LE(pos + 8)) ?? 0)
                sz = Int((big ? r.u64BE(pos + 16) : r.u64LE(pos + 16)) ?? 0)
            } else {
                off = Int((big ? r.u32BE(pos + 8) : r.u32LE(pos + 8)) ?? 0)
                sz = Int((big ? r.u32BE(pos + 12) : r.u32LE(pos + 12)) ?? 0)
            }
            let arch = machArchName(cpu: cpu, subtype: sub)
            if off >= 0, sz > 0, off + sz <= data.count {
                slices.append((arch, off, sz))
            }
            pos += strideSize
        }

        record.architectures = slices.map(\.arch)
        if let chosen = slices.first(where: { $0.arch.hasPrefix("arm64") }) ?? slices.first {
            let sliceData = data.subdata(in: chosen.offset..<(chosen.offset + chosen.size))
            var subRecord = record
            analyzeThinMachO(data: sliceData, sliceOffset: chosen.offset, into: &subRecord, scope: scope)
            subRecord.format = .universalMachO
            subRecord.architectures = slices.map(\.arch)
            record = subRecord
        }
    }

    private static func analyzeThinMachO(data: Data, sliceOffset: Int, into record: inout BinaryRecord, scope: Scope) {
        let r = ByteReader(data)
        guard let rawMagic = r.u32LE(0) else { return }
        let is64: Bool
        let little: Bool
        switch rawMagic {
        case 0xFEEDFACF: (is64, little) = (true, true)
        case 0xCFFAEDFE: (is64, little) = (true, false)
        case 0xFEEDFACE: (is64, little) = (false, true)
        case 0xCEFAEDFE: (is64, little) = (false, false)
        default: return
        }

        func u32(_ at: Int) -> UInt32? { little ? r.u32LE(at) : r.u32BE(at) }
        func u64(_ at: Int) -> UInt64? { little ? r.u64LE(at) : r.u64BE(at) }

        let cpu = Int32(bitPattern: u32(4) ?? 0)
        let sub = Int32(bitPattern: u32(8) ?? 0)
        let fileType = u32(12) ?? 0
        let ncmds = Int(u32(16) ?? 0)
        let flags = u32(24) ?? 0
        let arch = machArchName(cpu: cpu, subtype: sub)
        if !record.architectures.contains(arch) { record.architectures.append(arch) }

        let isExecutable = (fileType == 2) // MH_EXECUTE
        let hasPIE = (flags & 0x0020_0000) != 0
        let allowStackExec = (flags & 0x0002_0000) != 0
        let noHeapExec = (flags & 0x0100_0000) != 0

        if isExecutable {
            record.mitigations.append(Mitigation(
                name: "PIE", status: hasPIE ? .enabled : .disabled,
                detail: hasPIE ? "Position-independent executable (ASLR active)" : "Fixed load address weakens ASLR"
            ))
            if !hasPIE { appendUnique("Missing PIE: executable loads at a predictable address", to: &record.notes) }
        }
        record.mitigations.append(Mitigation(
            name: "NX", status: allowStackExec ? .disabled : .enabled,
            detail: allowStackExec ? "MH_ALLOW_STACK_EXECUTION permits executable stack" : (noHeapExec ? "Non-executable stack and heap" : "Non-executable stack")
        ))
        if allowStackExec { appendUnique("Stack execution is explicitly enabled (MH_ALLOW_STACK_EXECUTION)", to: &record.notes) }

        var cmdPos = is64 ? 32 : 28
        var textVMBase: UInt64 = 0
        var entryOff: Int?
        var textSectionSlice: (offset: Int, size: Int, vmaddr: UInt64)?
        var symOff = 0, nsyms = 0, strOff = 0, strSize = 0
        var sigOff = 0, sigSize = 0
        var hasRestrict = false
        var isEncrypted = false
        var rpaths: [String] = []

        for _ in 0..<min(ncmds, 512) {
            guard let cmd = u32(cmdPos), let cmdSize = u32(cmdPos + 4), cmdSize >= 8, cmdPos + Int(cmdSize) <= data.count else { break }
            let base = cmd & ~0x8000_0000

            if cmd == 0x19, is64, cmdSize >= 72 { // LC_SEGMENT_64
                let segName = r.fixedString(cmdPos + 8, length: 16)
                let vmaddr = u64(cmdPos + 24) ?? 0
                let fileoff = Int(u64(cmdPos + 40) ?? 0)
                let filesize = Int(u64(cmdPos + 48) ?? 0)
                let initprot = Int(u32(cmdPos + 60) ?? 0)
                let nsects = Int(u32(cmdPos + 64) ?? 0)
                if segName == "__TEXT" { textVMBase = vmaddr }
                if segName == "__RESTRICT" { hasRestrict = true }
                let perm = machPerm(initprot)
                if nsects == 0, filesize > 0, fileoff >= 0, fileoff + filesize <= data.count {
                    let ent = shannonEntropy(data.subdata(in: fileoff..<(fileoff + min(filesize, 262_144))))
                    record.sections.append(BinarySection(name: segName, address: String(format: "0x%llx", vmaddr), size: filesize, permissions: perm, entropy: ent))
                }
                if (initprot & 0x06) == 0x06 { // W + X
                    appendUnique("Segment \(segName) is simultaneously writable and executable (RWX)", to: &record.notes)
                }
                var secPos = cmdPos + 72
                for _ in 0..<min(nsects, 128) where secPos + 80 <= cmdPos + Int(cmdSize) {
                    let secName = r.fixedString(secPos, length: 16)
                    let seg = r.fixedString(secPos + 16, length: 16)
                    let addr = u64(secPos + 32) ?? 0
                    let sz = Int(u64(secPos + 40) ?? 0)
                    let off = Int(u32(secPos + 48) ?? 0)
                    let ent = (off > 0 && sz > 0 && off + sz <= data.count) ? shannonEntropy(data.subdata(in: off..<(off + min(sz, 262_144)))) : 0
                    record.sections.append(BinarySection(name: "\(seg).\(secName)", address: String(format: "0x%llx", addr), size: sz, permissions: perm, entropy: ent))
                    if secName == "__text", textSectionSlice == nil, off > 0, sz > 0, off + sz <= data.count {
                        textSectionSlice = (off, sz, addr)
                    }
                    if secName == "__restrict" { hasRestrict = true }
                    secPos += 80
                }
            } else if cmd == 0x01, !is64, cmdSize >= 56 { // LC_SEGMENT (32-bit)
                let segName = r.fixedString(cmdPos + 8, length: 16)
                let vmaddr = UInt64(u32(cmdPos + 24) ?? 0)
                let initprot = Int(u32(cmdPos + 44) ?? 0)
                let nsects = Int(u32(cmdPos + 48) ?? 0)
                if segName == "__TEXT" { textVMBase = vmaddr }
                let perm = machPerm(initprot)
                var secPos = cmdPos + 56
                for _ in 0..<min(nsects, 128) where secPos + 68 <= cmdPos + Int(cmdSize) {
                    let secName = r.fixedString(secPos, length: 16)
                    let seg = r.fixedString(secPos + 16, length: 16)
                    let addr = UInt64(u32(secPos + 32) ?? 0)
                    let sz = Int(u32(secPos + 36) ?? 0)
                    let off = Int(u32(secPos + 40) ?? 0)
                    let ent = (off > 0 && sz > 0 && off + sz <= data.count) ? shannonEntropy(data.subdata(in: off..<(off + min(sz, 262_144)))) : 0
                    record.sections.append(BinarySection(name: "\(seg).\(secName)", address: String(format: "0x%llx", addr), size: sz, permissions: perm, entropy: ent))
                    if secName == "__text", textSectionSlice == nil, off > 0, sz > 0, off + sz <= data.count {
                        textSectionSlice = (off, sz, addr)
                    }
                    secPos += 68
                }
            } else if cmd == 0x8000_0028, cmdSize >= 24 { // LC_MAIN
                let eoff = Int(u64(cmdPos + 8) ?? 0)
                entryOff = eoff
                record.entryPoint = String(format: "0x%llx", textVMBase &+ UInt64(max(0, eoff)))
            } else if [0x0C, 0x18, 0x1F].contains(base), cmdSize >= 24 { // LC_LOAD_DYLIB / WEAK / REEXPORT
                let strOffset = Int(u32(cmdPos + 8) ?? 0)
                if strOffset >= 12, strOffset < Int(cmdSize) {
                    let dylib = r.cString(cmdPos + strOffset, maxLength: Int(cmdSize) - strOffset)
                    if !dylib.isEmpty, !record.libraries.contains(dylib) {
                        record.libraries.append(dylib)
                        if cmd == 0x8000_0018, !dylib.hasPrefix("/usr/lib/"), !dylib.hasPrefix("/System/") {
                            appendUnique("Weakly linked non-system library \(dylib) could be hijacked if missing", to: &record.notes)
                        }
                    }
                }
            } else if cmd == 0x8000_001C, cmdSize >= 16 { // LC_RPATH
                let strOffset = Int(u32(cmdPos + 8) ?? 0)
                if strOffset >= 12, strOffset < Int(cmdSize) {
                    let path = r.cString(cmdPos + strOffset, maxLength: Int(cmdSize) - strOffset)
                    if !path.isEmpty { rpaths.append(path) }
                }
            } else if cmd == 0x02, cmdSize >= 24 { // LC_SYMTAB
                symOff = Int(u32(cmdPos + 8) ?? 0)
                nsyms = Int(u32(cmdPos + 12) ?? 0)
                strOff = Int(u32(cmdPos + 16) ?? 0)
                strSize = Int(u32(cmdPos + 20) ?? 0)
            } else if cmd == 0x1D, cmdSize >= 16 { // LC_CODE_SIGNATURE
                sigOff = Int(u32(cmdPos + 8) ?? 0)
                sigSize = Int(u32(cmdPos + 12) ?? 0)
            } else if (cmd == 0x2C || cmd == 0x21), cmdSize >= 20 { // LC_ENCRYPTION_INFO(_64)
                if (u32(cmdPos + 16) ?? 0) != 0 { isEncrypted = true }
            }

            cmdPos += Int(cmdSize)
        }

        for rpath in rpaths {
            if rpath.hasPrefix("/tmp") || rpath.hasPrefix("/var/tmp") || rpath == "." || (!rpath.hasPrefix("/") && !rpath.hasPrefix("@")) {
                appendUnique("Unsafe RPATH '\(rpath)' allows library injection from a writable or relative folder", to: &record.notes)
            }
        }

        // Symbols & Mitigations from symtab
        var hasCanary = false, hasARC = false
        var riskyFound: [String] = []
        if symOff > 0, nsyms > 0, strOff > 0, strOff + strSize <= data.count {
            let entrySize = is64 ? 16 : 12
            for idx in 0..<min(nsyms, 8000) {
                let pos = symOff + idx * entrySize
                guard pos + entrySize <= data.count, let strIdx = u32(pos) else { break }
                let absStr = strOff + Int(strIdx)
                guard absStr >= strOff, absStr < strOff + strSize else { continue }
                let rawSym = r.cString(absStr, maxLength: min(200, strOff + strSize - absStr))
                guard !rawSym.isEmpty else { continue }
                let trimmed = rawSym.hasPrefix("_") ? String(rawSym.dropFirst()) : rawSym
                if rawSym.contains("stack_chk_fail") || rawSym.contains("stack_chk_guard") { hasCanary = true }
                if rawSym.contains("objc_release") || rawSym.contains("objc_retain") || rawSym.contains("swift_retain") { hasARC = true }
                if riskyAPIs.contains(trimmed), !riskyFound.contains(trimmed) { riskyFound.append(trimmed) }
                if record.symbols.count < 160, !trimmed.hasPrefix("ltmp"), trimmed.count >= 2, !record.symbols.contains(trimmed) {
                    record.symbols.append(trimmed)
                }
            }
        }

        record.mitigations.append(Mitigation(
            name: "Stack Canary", status: hasCanary ? .enabled : .disabled,
            detail: hasCanary ? "Stack buffer overflow canary present" : "No __stack_chk_fail symbol found"
        ))
        record.mitigations.append(Mitigation(
            name: "ARC", status: hasARC ? .enabled : .info,
            detail: hasARC ? "Automatic Reference Counting / Swift runtime active" : "Pure C/C++ or stripped Objective-C"
        ))
        if hasRestrict {
            record.mitigations.append(Mitigation(name: "RESTRICT", status: .enabled, detail: "__RESTRICT segment blocks DYLD injection"))
        }
        if isEncrypted {
            record.mitigations.append(Mitigation(name: "FairPlay", status: .info, detail: "Binary payload is encrypted (cryptid != 0)"))
        }
        if !riskyFound.isEmpty {
            appendUnique("Imports higher-risk APIs worth reviewing: \(riskyFound.sorted().joined(separator: ", "))", to: &record.notes)
        }

        // Code Signature & Entitlements
        if sigOff > 0, sigSize >= 12, sigOff + sigSize <= data.count {
            parseMachOCodeSignature(data.subdata(in: sigOff..<(sigOff + sigSize)), into: &record)
        } else {
            record.mitigations.append(Mitigation(name: "Code Signature", status: .disabled, detail: "Unsigned Mach-O binary"))
        }

        // Strings & Preview (Hex + ARM64 disassembly)
        extractStrings(from: data, into: &record, scope: scope)
        if let code = textSectionSlice {
            let startOff = (entryOff != nil && entryOff! >= code.offset && entryOff! < code.offset + code.size) ? entryOff! : code.offset
            let startVM = code.vmaddr &+ UInt64(startOff - code.offset)
            let codeBytes = data.subdata(in: startOff..<min(data.count, startOff + 128))
            if arch.hasPrefix("arm64") {
                let disasm = disassembleARM64(codeBytes, baseAddress: startVM, maxInstructions: 24)
                record.preview = "ARM64 @ \(String(format: "0x%llx", startVM))\n\(disasm)\n\nHex @ +0x\(String(format: "%x", sliceOffset + startOff))\n\(Net.hexDump(codeBytes, baseOffset: sliceOffset + startOff, limit: 128))"
            } else {
                record.preview = Net.hexDump(codeBytes, baseOffset: sliceOffset + startOff, limit: 192)
            }
        }
    }

    private static func parseMachOCodeSignature(_ blob: Data, into record: inout BinaryRecord) {
        let r = ByteReader(blob)
        guard r.u32BE(0) == 0xFADE_0CC0, let count = r.u32BE(8) else { return } // CSMAGIC_EMBEDDED_SIGNATURE
        var signID = ""
        var flags: UInt32 = 0
        var entitlementsXML = ""

        for idx in 0..<min(Int(count), 16) {
            let entryPos = 12 + idx * 8
            guard let offset = r.u32BE(entryPos + 4), Int(offset) + 8 <= blob.count,
                  let magic = r.u32BE(Int(offset)), let length = r.u32BE(Int(offset) + 4) else { continue }
            let start = Int(offset), len = Int(length)
            guard len >= 8, start + len <= blob.count else { continue }

            if magic == 0xFADE_0C02, len >= 44 { // CSMAGIC_CODEDIRECTORY
                flags = r.u32BE(start + 12) ?? 0
                let idOff = Int(r.u32BE(start + 20) ?? 0)
                if idOff >= 20, start + idOff < start + len {
                    signID = r.cString(start + idOff, maxLength: len - idOff)
                }
            } else if magic == 0xFADE_7171, len > 8 { // CSMAGIC_EMBEDDED_ENTITLEMENTS
                entitlementsXML = String(decoding: blob.subdata(in: (start + 8)..<(start + len)), as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
            }
        }

        if !signID.isEmpty, record.identifier.isEmpty { record.identifier = signID }
        let isAdhoc = (flags & 0x0000_0002) != 0
        let isHardened = (flags & 0x0001_0000) != 0
        record.mitigations.append(Mitigation(
            name: "Code Signature", status: isAdhoc ? .partial : .enabled,
            detail: isAdhoc ? "Ad-hoc signature (\(signID.isEmpty ? "local" : signID))" : "Signed (\(signID.isEmpty ? "embedded CMS" : signID))"
        ))
        record.mitigations.append(Mitigation(
            name: "Hardened Runtime", status: isHardened ? .enabled : .disabled,
            detail: isHardened ? "Hardened Runtime flag (0x10000) enabled" : "Hardened Runtime not enabled"
        ))

        if !entitlementsXML.isEmpty {
            record.manifest = record.manifest.isEmpty ? entitlementsXML : record.manifest + "\n\n--- Entitlements ---\n" + entitlementsXML
            let sensitive = [
                ("get-task-allow", "Allows debugger attachment to the signed process"),
                ("com.apple.security.cs.allow-unsigned-executable-memory", "Permits JIT / unsigned executable memory"),
                ("com.apple.security.cs.disable-library-validation", "Disables Team ID validation on loaded dylibs"),
                ("com.apple.security.cs.allow-dyld-environment-variables", "Honors DYLD_* environment variables")
            ]
            for (key, explanation) in sensitive {
                if entitlementsXML.range(of: "<key>\(NSRegularExpression.escapedPattern(for: key))</key>\\s*<true\\s*/>", options: .regularExpression) != nil {
                    appendUnique("Entitlement \(key): \(explanation)", to: &record.notes)
                }
            }
        }
    }

    // MARK: - ELF

    private static func analyzeELF(data: Data, into record: inout BinaryRecord, scope: Scope) {
        let r = ByteReader(data)
        let is64 = (data[4] == 2)
        let little = (data[5] == 1)
        func u16(_ at: Int) -> UInt16? { little ? r.u16LE(at) : r.u16BE(at) }
        func u32(_ at: Int) -> UInt32? { little ? r.u32LE(at) : r.u32BE(at) }
        func u64(_ at: Int) -> UInt64? { little ? r.u64LE(at) : r.u64BE(at) }

        let elfType = u16(16) ?? 0
        let machine = u16(18) ?? 0
        let arch = elfArchName(machine)
        record.architectures = [arch]

        let entry = is64 ? (u64(24) ?? 0) : UInt64(u32(24) ?? 0)
        record.entryPoint = String(format: "0x%llx", entry)

        let phoff = Int(is64 ? (u64(32) ?? 0) : UInt64(u32(28) ?? 0))
        let shoff = Int(is64 ? (u64(40) ?? 0) : UInt64(u32(32) ?? 0))
        let phentsize = Int(u16(is64 ? 54 : 42) ?? 0)
        let phnum = Int(u16(is64 ? 56 : 44) ?? 0)
        let shentsize = Int(u16(is64 ? 58 : 46) ?? 0)
        let shnum = Int(u16(is64 ? 60 : 48) ?? 0)
        let shstrndx = Int(u16(is64 ? 62 : 50) ?? 0)

        var hasGNUStack = false, stackExec = false
        var hasRELRO = false, hasInterp = false
        var loadRanges: [(vaddr: UInt64, offset: Int, size: Int)] = []
        var dynOffset = 0, dynSize = 0

        if phoff > 0, phentsize >= (is64 ? 56 : 32) {
            for idx in 0..<min(phnum, 128) {
                let pos = phoff + idx * phentsize
                guard pos + phentsize <= data.count, let pType = u32(pos) else { break }
                let pFlags = is64 ? (u32(pos + 4) ?? 0) : (u32(pos + 24) ?? 0)
                let pOffset = Int(is64 ? (u64(pos + 8) ?? 0) : UInt64(u32(pos + 4) ?? 0))
                let pVaddr = is64 ? (u64(pos + 16) ?? 0) : UInt64(u32(pos + 8) ?? 0)
                let pFilesz = Int(is64 ? (u64(pos + 32) ?? 0) : UInt64(u32(pos + 16) ?? 0))

                if pType == 1, pFilesz > 0 { loadRanges.append((pVaddr, pOffset, pFilesz)) } // PT_LOAD
                if pType == 2 { (dynOffset, dynSize) = (pOffset, pFilesz) } // PT_DYNAMIC
                if pType == 3 { hasInterp = true } // PT_INTERP
                if pType == 0x6474_E551 { // PT_GNU_STACK
                    hasGNUStack = true
                    stackExec = (pFlags & 0x1) != 0
                }
                if pType == 0x6474_E552 { hasRELRO = true } // PT_GNU_RELRO
                if (pFlags & 0x3) == 0x3 { // PF_X | PF_W
                    appendUnique("ELF program segment #\(idx) is writable and executable (RWX)", to: &record.notes)
                }
            }
        }

        // Section headers
        var shStrTab: Data?
        if shoff > 0, shentsize >= (is64 ? 64 : 40), shstrndx < shnum {
            let strPos = shoff + shstrndx * shentsize
            if strPos + shentsize <= data.count {
                let off = Int(is64 ? (u64(strPos + 24) ?? 0) : UInt64(u32(strPos + 16) ?? 0))
                let sz = Int(is64 ? (u64(strPos + 32) ?? 0) : UInt64(u32(strPos + 20) ?? 0))
                if off >= 0, sz > 0, off + sz <= data.count {
                    shStrTab = data.subdata(in: off..<(off + sz))
                }
            }
        }

        struct RawSection {
            let name: String
            let type: UInt32
            let flags: UInt64
            let addr: UInt64
            let offset: Int
            let size: Int
            let link: Int
            let entsize: Int
        }
        var rawSections: [RawSection] = []
        var textSlice: (offset: Int, size: Int, addr: UInt64)?

        if shoff > 0, shentsize >= (is64 ? 64 : 40) {
            for idx in 0..<min(shnum, 256) {
                let pos = shoff + idx * shentsize
                guard pos + shentsize <= data.count else { break }
                let nameIdx = Int(u32(pos) ?? 0)
                let sType = u32(pos + 4) ?? 0
                let sFlags = is64 ? (u64(pos + 8) ?? 0) : UInt64(u32(pos + 8) ?? 0)
                let sAddr = is64 ? (u64(pos + 16) ?? 0) : UInt64(u32(pos + 12) ?? 0)
                let sOff = Int(is64 ? (u64(pos + 24) ?? 0) : UInt64(u32(pos + 16) ?? 0))
                let sSize = Int(is64 ? (u64(pos + 32) ?? 0) : UInt64(u32(pos + 20) ?? 0))
                let sLink = Int(u32(pos + (is64 ? 40 : 24)) ?? 0)
                let sEnt = Int(is64 ? (u64(pos + 56) ?? 0) : UInt64(u32(pos + 36) ?? 0))
                let name = shStrTab.map { ByteReader($0).cString(nameIdx, maxLength: 64) } ?? ""
                rawSections.append(RawSection(name: name, type: sType, flags: sFlags, addr: sAddr, offset: sOff, size: sSize, link: sLink, entsize: sEnt))

                if !name.isEmpty, sSize > 0 {
                    let rPerm = (sFlags & 0x2) != 0 ? "r" : "-"
                    let wPerm = (sFlags & 0x1) != 0 ? "w" : "-"
                    let xPerm = (sFlags & 0x4) != 0 ? "x" : "-"
                    let ent = (sType != 8 && sOff >= 0 && sOff + sSize <= data.count)
                        ? shannonEntropy(data.subdata(in: sOff..<(sOff + min(sSize, 262_144)))) : 0
                    record.sections.append(BinarySection(name: name, address: String(format: "0x%llx", sAddr), size: sSize, permissions: "\(rPerm)\(wPerm)\(xPerm)", entropy: ent))
                    if name == ".text", textSlice == nil, sOff >= 0, sOff + sSize <= data.count {
                        textSlice = (sOff, sSize, sAddr)
                    }
                }
            }
        }

        // Dynamic section (DT_NEEDED, BIND_NOW, RPATH/RUNPATH)
        var bindNow = false
        var dynStrSlice: Data?
        if let dynSec = rawSections.first(where: { $0.type == 6 }), dynSec.link < rawSections.count {
            let strSec = rawSections[dynSec.link]
            if strSec.offset >= 0, strSec.offset + strSec.size <= data.count {
                dynStrSlice = data.subdata(in: strSec.offset..<(strSec.offset + strSec.size))
            }
            if dynOffset == 0 { (dynOffset, dynSize) = (dynSec.offset, dynSec.size) }
        }

        var neededOffsets: [Int] = []
        var rpathOffsets: [Int] = []
        var dynStrAddr: UInt64 = 0, dynStrLen = 0
        if dynOffset > 0, dynSize > 0, dynOffset + dynSize <= data.count {
            let step = is64 ? 16 : 8
            for off in stride(from: dynOffset, to: min(data.count, dynOffset + dynSize), by: step) where off + step <= data.count {
                let tag = is64 ? Int64(bitPattern: u64(off) ?? 0) : Int64(Int32(bitPattern: u32(off) ?? 0))
                let val = is64 ? (u64(off + 8) ?? 0) : UInt64(u32(off + 4) ?? 0)
                if tag == 0 { break }
                if tag == 1 { neededOffsets.append(Int(val)) } // DT_NEEDED
                if tag == 5 { dynStrAddr = val } // DT_STRTAB
                if tag == 10 { dynStrLen = Int(val) } // DT_STRSZ
                if tag == 15 || tag == 29 { rpathOffsets.append(Int(val)) } // DT_RPATH / DT_RUNPATH
                if tag == 24 { bindNow = true } // DT_BIND_NOW
                if tag == 30 && (val & 0x8) != 0 { bindNow = true } // DT_FLAGS DF_BIND_NOW
                if tag == 0x6FFF_FFFB && (val & 0x1) != 0 { bindNow = true } // DT_FLAGS_1 DF_1_NOW
            }
        }
        if dynStrSlice == nil, dynStrAddr > 0, dynStrLen > 0 {
            for seg in loadRanges where dynStrAddr >= seg.vaddr && dynStrAddr < seg.vaddr + UInt64(seg.size) {
                let fOff = seg.offset + Int(dynStrAddr - seg.vaddr)
                if fOff >= 0, fOff + dynStrLen <= data.count {
                    dynStrSlice = data.subdata(in: fOff..<(fOff + dynStrLen))
                }
            }
        }
        if let dstr = dynStrSlice {
            let sr = ByteReader(dstr)
            for off in neededOffsets {
                let lib = sr.cString(off, maxLength: 128)
                if !lib.isEmpty, !record.libraries.contains(lib) { record.libraries.append(lib) }
            }
            for off in rpathOffsets {
                let rp = sr.cString(off, maxLength: 200)
                if rp.contains("$ORIGIN") || rp.hasPrefix(".") || rp.hasPrefix("/tmp") {
                    appendUnique("ELF RPATH/RUNPATH '\(rp)' includes a relative or writable search path", to: &record.notes)
                }
            }
        }

        // Symbols (.dynsym and .symtab)
        var hasCanary = false, hasFortify = false
        var riskyFound: [String] = []
        for sec in rawSections where (sec.type == 11 || sec.type == 2) && sec.link < rawSections.count {
            let strSec = rawSections[sec.link]
            guard sec.offset >= 0, sec.offset + sec.size <= data.count,
                  strSec.offset >= 0, strSec.offset + strSec.size <= data.count else { continue }
            let strReader = ByteReader(data.subdata(in: strSec.offset..<(strSec.offset + strSec.size)))
            let entSize = max(is64 ? 24 : 16, sec.entsize)
            for idx in 0..<min(sec.size / entSize, 6000) {
                let pos = sec.offset + idx * entSize
                guard let nameOff = u32(pos), nameOff > 0 else { continue }
                let rawSym = strReader.cString(Int(nameOff), maxLength: 180)
                guard !rawSym.isEmpty else { continue }
                let clean = rawSym.split(separator: "@", maxSplits: 1).first.map(String.init) ?? rawSym
                if clean.contains("__stack_chk_fail") { hasCanary = true }
                if clean.hasPrefix("__") && clean.hasSuffix("_chk") { hasFortify = true }
                if riskyAPIs.contains(clean), !riskyFound.contains(clean) { riskyFound.append(clean) }
                if record.symbols.count < 160, clean.count >= 2, !record.symbols.contains(clean) {
                    record.symbols.append(clean)
                }
            }
        }

        let isPIE = (elfType == 3) // ET_DYN (shared object or PIE executable)
        record.mitigations.append(Mitigation(
            name: "PIE", status: isPIE ? .enabled : .disabled,
            detail: isPIE ? (hasInterp ? "Position-independent executable (ET_DYN)" : "Position-independent shared library") : "Fixed-address executable (ET_EXEC)"
        ))
        if !isPIE && elfType == 2 { appendUnique("Missing PIE: ELF executable uses fixed virtual addresses (ET_EXEC)", to: &record.notes) }

        let nxEnabled = hasGNUStack && !stackExec
        record.mitigations.append(Mitigation(
            name: "NX", status: nxEnabled ? .enabled : .disabled,
            detail: nxEnabled ? "PT_GNU_STACK marks stack non-executable" : (stackExec ? "Executable stack flag set on PT_GNU_STACK" : "Missing PT_GNU_STACK header")
        ))
        if !nxEnabled { appendUnique("Stack is executable or missing PT_GNU_STACK protection", to: &record.notes) }

        let relroStatus: Mitigation.Status = hasRELRO ? (bindNow ? .enabled : .partial) : .disabled
        let relroDetail = hasRELRO ? (bindNow ? "Full RELRO (GOT is read-only)" : "Partial RELRO (PLT GOT remains writable)") : "No RELRO segment"
        record.mitigations.append(Mitigation(name: "RELRO", status: relroStatus, detail: relroDetail))
        if relroStatus == .disabled { appendUnique("No RELRO protection: Global Offset Table is writable", to: &record.notes) }

        record.mitigations.append(Mitigation(
            name: "Stack Canary", status: hasCanary ? .enabled : .disabled,
            detail: hasCanary ? "__stack_chk_fail present" : "No stack canary symbol detected"
        ))
        record.mitigations.append(Mitigation(
            name: "FORTIFY", status: hasFortify ? .enabled : .info,
            detail: hasFortify ? "Fortified *_chk libc calls detected" : "No fortified *_chk calls seen"
        ))
        if !riskyFound.isEmpty {
            appendUnique("Imports higher-risk functions: \(riskyFound.sorted().joined(separator: ", "))", to: &record.notes)
        }

        extractStrings(from: data, into: &record, scope: scope)
        if let code = textSlice {
            let slice = data.subdata(in: code.offset..<min(data.count, code.offset + 128))
            if arch == "aarch64" {
                let disasm = disassembleARM64(slice, baseAddress: code.addr, maxInstructions: 24)
                record.preview = "ARM64 @ \(String(format: "0x%llx", code.addr))\n\(disasm)\n\nHex @ +0x\(String(format: "%x", code.offset))\n\(Net.hexDump(slice, baseOffset: code.offset, limit: 128))"
            } else {
                record.preview = Net.hexDump(slice, baseOffset: code.offset, limit: 192)
            }
        }
    }

    // MARK: - PE / COFF (Windows)

    private static func analyzePE(data: Data, peOffset: Int, into record: inout BinaryRecord, scope: Scope) {
        let r = ByteReader(data)
        let coff = peOffset + 4
        guard coff + 20 <= data.count else { return }
        let machine = r.u16LE(coff) ?? 0
        let numSections = Int(r.u16LE(coff + 2) ?? 0)
        let optSize = Int(r.u16LE(coff + 16) ?? 0)
        let arch = switch machine {
        case 0x8664: "x86_64"
        case 0xAA64: "arm64"
        case 0x014C: "x86"
        case 0x01C4: "armv7"
        default: String(format: "0x%04x", machine)
        }
        record.architectures = [arch]

        let opt = coff + 20
        guard opt + optSize <= data.count, optSize >= 24, let optMagic = r.u16LE(opt) else { return }
        let isPE64 = (optMagic == 0x20B)
        let entryRVA = r.u32LE(opt + 16) ?? 0
        let imageBase = isPE64 ? (r.u64LE(opt + 24) ?? 0) : UInt64(r.u32LE(opt + 28) ?? 0)
        let dllChars = r.u16LE(opt + 70) ?? 0
        record.entryPoint = String(format: "0x%llx", imageBase &+ UInt64(entryRVA))

        let hasASLR = (dllChars & 0x0040) != 0
        let highEntropy = (dllChars & 0x0020) != 0
        let hasDEP = (dllChars & 0x0100) != 0
        let hasCFG = (dllChars & 0x4000) != 0

        record.mitigations.append(Mitigation(
            name: "ASLR", status: hasASLR ? (isPE64 && !highEntropy ? .partial : .enabled) : .disabled,
            detail: hasASLR ? (highEntropy ? "Dynamic base + High-Entropy 64-bit ASLR" : "Dynamic base enabled") : "Fixed ImageBase (DYNAMIC_BASE disabled)"
        ))
        record.mitigations.append(Mitigation(
            name: "DEP / NX", status: hasDEP ? .enabled : .disabled,
            detail: hasDEP ? "NX_COMPAT enabled" : "Data Execution Prevention disabled"
        ))
        record.mitigations.append(Mitigation(
            name: "CFG", status: hasCFG ? .enabled : .disabled,
            detail: hasCFG ? "Control Flow Guard enabled" : "Control Flow Guard not enabled"
        ))
        if !hasASLR { appendUnique("Missing ASLR (IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE is off)", to: &record.notes) }
        if !hasDEP { appendUnique("Missing DEP/NX (IMAGE_DLLCHARACTERISTICS_NX_COMPAT is off)", to: &record.notes) }

        let dataDirOffset = opt + (isPE64 ? 112 : 96)
        let numRva = Int(r.u32LE(opt + (isPE64 ? 108 : 92)) ?? 0)
        var importRVA: UInt32 = 0
        var hasAuthenticode = false
        if numRva >= 2, dataDirOffset + 16 <= opt + optSize {
            importRVA = r.u32LE(dataDirOffset + 8) ?? 0
        }
        if numRva >= 5, dataDirOffset + 40 <= opt + optSize {
            let certOff = r.u32LE(dataDirOffset + 32) ?? 0
            let certSize = r.u32LE(dataDirOffset + 36) ?? 0
            hasAuthenticode = certOff > 0 && certSize > 0
        }
        record.mitigations.append(Mitigation(
            name: "Authenticode", status: hasAuthenticode ? .enabled : .disabled,
            detail: hasAuthenticode ? "Embedded Authenticode signature table present" : "No Authenticode certificate table"
        ))

        let secBase = opt + optSize
        var secMap: [(vaddr: UInt32, vsize: UInt32, rawOff: Int, rawSize: Int)] = []
        var textRaw: (offset: Int, size: Int)?
        for idx in 0..<min(numSections, 96) {
            let pos = secBase + idx * 40
            guard pos + 40 <= data.count else { break }
            let sName = r.fixedString(pos, length: 8)
            let vSize = r.u32LE(pos + 8) ?? 0
            let vAddr = r.u32LE(pos + 12) ?? 0
            let rawSize = Int(r.u32LE(pos + 16) ?? 0)
            let rawPtr = Int(r.u32LE(pos + 20) ?? 0)
            let chars = r.u32LE(pos + 36) ?? 0
            secMap.append((vAddr, max(vSize, UInt32(rawSize)), rawPtr, rawSize))

            let rP = (chars & 0x4000_0000) != 0 ? "r" : "-"
            let wP = (chars & 0x8000_0000) != 0 ? "w" : "-"
            let xP = (chars & 0x2000_0000) != 0 ? "x" : "-"
            if wP == "w" && xP == "x" {
                appendUnique("PE section \(sName) is writable and executable (RWX)", to: &record.notes)
            }
            let ent = (rawPtr > 0 && rawSize > 0 && rawPtr + rawSize <= data.count)
                ? shannonEntropy(data.subdata(in: rawPtr..<(rawPtr + min(rawSize, 262_144)))) : 0
            record.sections.append(BinarySection(name: sName, address: String(format: "0x%llx", imageBase &+ UInt64(vAddr)), size: rawSize, permissions: "\(rP)\(wP)\(xP)", entropy: ent))
            if (sName == ".text" || xP == "x"), textRaw == nil, rawPtr > 0, rawSize > 0, rawPtr + rawSize <= data.count {
                textRaw = (rawPtr, rawSize)
            }
        }

        func rvaToFile(_ rva: UInt32) -> Int? {
            for s in secMap where rva >= s.vaddr && rva < s.vaddr &+ s.vsize {
                let off = s.rawOff + Int(rva - s.vaddr)
                return (off >= 0 && off < data.count) ? off : nil
            }
            return nil
        }

        // Import Directory Table
        if importRVA > 0, let impStart = rvaToFile(importRVA) {
            for idx in 0..<64 {
                let desc = impStart + idx * 20
                guard desc + 20 <= data.count else { break }
                let iltRVA = r.u32LE(desc) ?? 0
                let nameRVA = r.u32LE(desc + 12) ?? 0
                let iatRVA = r.u32LE(desc + 16) ?? 0
                if nameRVA == 0 && iatRVA == 0 { break }
                if let nameOff = rvaToFile(nameRVA) {
                    let dll = r.cString(nameOff, maxLength: 120)
                    if !dll.isEmpty, !record.libraries.contains(dll) { record.libraries.append(dll) }
                }
                let thunkRVA = iltRVA != 0 ? iltRVA : iatRVA
                if thunkRVA != 0, let thunkStart = rvaToFile(thunkRVA) {
                    let step = isPE64 ? 8 : 4
                    for t in 0..<128 {
                        let tPos = thunkStart + t * step
                        guard tPos + step <= data.count else { break }
                        let entry = isPE64 ? (r.u64LE(tPos) ?? 0) : UInt64(r.u32LE(tPos) ?? 0)
                        if entry == 0 { break }
                        let isOrdinal = isPE64 ? ((entry & (1 << 63)) != 0) : ((entry & (1 << 31)) != 0)
                        if !isOrdinal, let hintOff = rvaToFile(UInt32(entry & 0x7FFF_FFFF)), hintOff + 2 < data.count {
                            let fn = r.cString(hintOff + 2, maxLength: 120)
                            if !fn.isEmpty, record.symbols.count < 160, !record.symbols.contains(fn) {
                                record.symbols.append(fn)
                            }
                        }
                    }
                }
            }
        }

        extractStrings(from: data, into: &record, scope: scope)
        if let code = textRaw {
            let slice = data.subdata(in: code.offset..<min(data.count, code.offset + 192))
            record.preview = Net.hexDump(slice, baseOffset: code.offset, limit: 192)
        }
    }

    // MARK: - ZIP, IPA & APK Containers

    private static func analyzeZipContainer(data: Data, fileName: String, into record: inout BinaryRecord, scope: Scope) {
        let entries = ZipReader.list(data)
        let lowerName = fileName.lowercased()
        let paths = entries.map(\.path)

        let isAPK = lowerName.hasSuffix(".apk") || paths.contains("AndroidManifest.xml") || paths.contains("classes.dex")
        let isIPA = lowerName.hasSuffix(".ipa") || paths.contains { $0.hasPrefix("Payload/") && $0.contains(".app/") }

        record.format = isAPK ? .apk : (isIPA ? .ipa : .zip)
        let listing = entries.prefix(120).map { "\($0.path) (\($0.uncompressedSize.formatted(.byteCount(style: .file))))" }.joined(separator: "\n")

        if isIPA {
            if let plistEntry = entries.first(where: { $0.path.range(of: #"^Payload/[^/]+\.app/Info\.plist$"#, options: .regularExpression) != nil }),
               let plistData = ZipReader.extract(plistEntry, from: data, maxBytes: 2_000_000),
               let plist = (try? PropertyListSerialization.propertyList(from: plistData, format: nil)) as? [String: Any] {
                let exeName = (plist["CFBundleExecutable"] as? String) ?? ""
                let appFolder = (plistEntry.path as NSString).deletingLastPathComponent
                let exePath = "\(appFolder)/\(exeName)"
                if !exeName.isEmpty,
                   let exeEntry = entries.first(where: { $0.path == exePath }),
                   let exeData = ZipReader.extract(exeEntry, from: data, maxBytes: 40_000_000) {
                    analyzeUniversalOrThinMachOInContainer(exeData, into: &record, scope: scope)
                }
                applyInfoPlist(plist, into: &record, scope: scope)
            }
            record.manifest = (record.manifest.isEmpty ? "" : record.manifest + "\n\n") + "--- Package Files (\(entries.count)) ---\n" + listing
        } else if isAPK {
            record.architectures = ["dalvik/dex"]
            if let manifestEntry = entries.first(where: { $0.path == "AndroidManifest.xml" }),
               let manifestData = ZipReader.extract(manifestEntry, from: data, maxBytes: 4_000_000) {
                analyzeAndroidManifest(manifestData, into: &record)
            }
            // Native .so architectures inside lib/<abi>/*.so
            for entry in entries where entry.path.hasPrefix("lib/") && entry.path.hasSuffix(".so") {
                let parts = entry.path.split(separator: "/")
                if parts.count >= 3 {
                    let abi = String(parts[1])
                    if !record.architectures.contains(abi) { record.architectures.append(abi) }
                }
                let libName = (entry.path as NSString).lastPathComponent
                if !record.libraries.contains(libName) { record.libraries.append(libName) }
            }
            // Signing certificate check
            let isSigned = entries.contains { $0.path.hasPrefix("META-INF/") && ($0.path.hasSuffix(".RSA") || $0.path.hasSuffix(".DSA") || $0.path.hasSuffix(".EC")) }
            record.mitigations.append(Mitigation(
                name: "APK Signature", status: isSigned ? .enabled : .info,
                detail: isSigned ? "META-INF signing certificate block present" : "No v1 META-INF signature block (may use v2/v3 APK Signing Block)"
            ))
            // DEX string inspection
            for dexEntry in entries.filter({ $0.path.hasSuffix(".dex") }).prefix(3) {
                if let dexData = ZipReader.extract(dexEntry, from: data, maxBytes: 25_000_000) {
                    analyzeDEX(data: dexData, into: &record, scope: scope)
                }
            }
            record.manifest = (record.manifest.isEmpty ? "" : record.manifest + "\n\n") + "--- APK Entries (\(entries.count)) ---\n" + listing
        } else {
            record.manifest = "--- Archive Entries (\(entries.count)) ---\n" + listing
            for entry in entries.prefix(20) where entry.uncompressedSize > 0 && entry.uncompressedSize <= 2_000_000 {
                if let inner = ZipReader.extract(entry, from: data, maxBytes: 2_000_000) {
                    extractStrings(from: inner, into: &record, scope: scope)
                }
            }
        }
    }

    private static func analyzeUniversalOrThinMachOInContainer(_ exeData: Data, into record: inout BinaryRecord, scope: Scope) {
        let savedFormat = record.format
        let magic = ByteReader(exeData).u32BE(0) ?? 0
        if [0xCAFEBABE, 0xBEBAFECA, 0xCAFEBFBF, 0xBFBFCAFE].contains(magic) {
            analyzeUniversalMachO(data: exeData, into: &record, scope: scope)
        } else {
            analyzeThinMachO(data: exeData, sliceOffset: 0, into: &record, scope: scope)
        }
        record.format = savedFormat
    }

    private static func applyInfoPlist(_ plist: [String: Any], into record: inout BinaryRecord, scope: Scope) {
        let bundleID = (plist["CFBundleIdentifier"] as? String) ?? ""
        let version = (plist["CFBundleShortVersionString"] as? String) ?? (plist["CFBundleVersion"] as? String) ?? ""
        if !bundleID.isEmpty { record.identifier = version.isEmpty ? bundleID : "\(bundleID) (\(version))" }

        var summary: [String] = []
        if !bundleID.isEmpty { summary.append("Bundle ID: \(bundleID)") }
        if !version.isEmpty { summary.append("Version: \(version)") }
        if let minOS = (plist["MinimumOSVersion"] as? String) ?? (plist["LSMinimumSystemVersion"] as? String) {
            summary.append("Minimum OS: \(minOS)")
        }

        // App Transport Security
        if let ats = plist["NSAppTransportSecurity"] as? [String: Any] {
            let arbitrary = (ats["NSAllowsArbitraryLoads"] as? Bool) ?? false
            let webArbitrary = (ats["NSAllowsArbitraryLoadsInWebContent"] as? Bool) ?? false
            let localNet = (ats["NSAllowsLocalNetworking"] as? Bool) ?? false
            let exceptions = (ats["NSExceptionDomains"] as? [String: Any]) ?? [:]

            record.mitigations.append(Mitigation(
                name: "ATS", status: arbitrary ? .disabled : (exceptions.isEmpty && !webArbitrary ? .enabled : .partial),
                detail: arbitrary ? "NSAllowsArbitraryLoads allows cleartext HTTP globally" : (exceptions.isEmpty ? "Strict App Transport Security" : "\(exceptions.count) ATS domain exception(s)")
            ))
            if arbitrary {
                appendUnique("Info.plist sets NSAllowsArbitraryLoads = true, permitting unencrypted HTTP traffic", to: &record.notes)
            }
            if webArbitrary {
                appendUnique("Info.plist sets NSAllowsArbitraryLoadsInWebContent = true", to: &record.notes)
            }
            if localNet { summary.append("ATS Local Networking: allowed") }
            for host in exceptions.keys.sorted() {
                summary.append("ATS Exception Domain: \(host)")
                if scope.contains(host), !record.inScopeURLs.contains("http://\(host)/") {
                    record.inScopeURLs.append("http://\(host)/")
                }
            }
        } else {
            record.mitigations.append(Mitigation(name: "ATS", status: .enabled, detail: "Default App Transport Security active"))
        }

        // URL Schemes (Deep links)
        if let urlTypes = plist["CFBundleURLTypes"] as? [[String: Any]] {
            let schemes = urlTypes.flatMap { ($0["CFBundleURLSchemes"] as? [String]) ?? [] }
            if !schemes.isEmpty {
                summary.append("URL Schemes: \(schemes.map { "\($0)://" }.joined(separator: ", "))")
                appendUnique("Registers custom URL schemes (\(schemes.joined(separator: ", "))) — review deep-link input validation", to: &record.notes)
            }
        }

        // Privacy usage descriptions
        let permissions = plist.keys.filter { $0.hasPrefix("NS") && $0.hasSuffix("UsageDescription") }.sorted()
        if !permissions.isEmpty {
            summary.append("Permissions: \(permissions.map { $0.replacingOccurrences(of: "UsageDescription", with: "").dropFirst(2) }.joined(separator: ", "))")
        }

        let headerBlock = "--- Info.plist ---\n" + summary.joined(separator: "\n")
        record.manifest = record.manifest.isEmpty ? headerBlock : headerBlock + "\n\n" + record.manifest
    }

    // MARK: - Android DEX & Binary XML (AXML)

    private static func analyzeDEX(data: Data, into record: inout BinaryRecord, scope: Scope) {
        let r = ByteReader(data)
        guard data.count >= 112, let strCount = r.u32LE(56), let strIdsOff = r.u32LE(60) else {
            extractStrings(from: data, into: &record, scope: scope)
            return
        }
        if record.architectures.isEmpty { record.architectures = ["dalvik/dex"] }

        let count = min(Int(strCount), 20_000)
        let tableOff = Int(strIdsOff)
        for idx in 0..<count {
            let idPos = tableOff + idx * 4
            guard let rawDataOff = r.u32LE(idPos) else { break }
            var pos = Int(rawDataOff)
            guard pos > 0, pos < data.count else { continue }
            // ULEB128 UTF-16 length prefix
            var shift = 0, utf16Len = 0
            while pos < data.count, shift < 28 {
                let byte = Int(data[pos])
                pos += 1
                utf16Len |= (byte & 0x7F) << shift
                if (byte & 0x80) == 0 { break }
                shift += 7
            }
            guard utf16Len >= 5, pos < data.count else { continue }
            let text = r.cString(pos, maxLength: min(300, utf16Len * 3 + 4))
            guard text.count >= 5 else { continue }
            if text.hasPrefix("L") && text.hasSuffix(";") && text.contains("/") && record.symbols.count < 160 {
                record.symbols.append(text)
            }
            recordClassifiedString(text, offset: String(format: "dex:0x%x", Int(rawDataOff)), into: &record, scope: scope)
        }
    }

    private static func analyzeAndroidManifest(_ data: Data, into record: inout BinaryRecord) {
        let r = ByteReader(data)
        // Plain XML fallback (source archives or decoded manifests)
        if data.starts(with: [0x3C]) {
            let xml = String(decoding: data.prefix(32_000), as: UTF8.self)
            record.manifest = "--- AndroidManifest.xml ---\n" + xml
            return
        }
        // Binary AXML: 0x00080003
        guard r.u16LE(0) == 0x0003, let totalSize = r.u32LE(4), totalSize >= 8 else { return }

        var pool: [String] = []
        var pos = 8
        var pkg = "", versionName = ""
        var debuggable = false, allowBackup = true, cleartext = false
        var permissions: [String] = []
        var exportedComponents: [String] = []

        while pos + 8 <= data.count {
            guard let chunkType = r.u16LE(pos), let headerSize = r.u16LE(pos + 2), let chunkSize = r.u32LE(pos + 4),
                  chunkSize >= 8, pos + Int(chunkSize) <= data.count else { break }

            if chunkType == 0x0001, chunkSize >= 28 { // RES_STRING_POOL_TYPE
                let stringCount = Int(r.u32LE(pos + 8) ?? 0)
                let flags = r.u32LE(pos + 16) ?? 0
                let stringsStart = pos + Int(r.u32LE(pos + 20) ?? 0)
                let isUTF8 = (flags & (1 << 8)) != 0
                let offsetsBase = pos + Int(headerSize)

                for i in 0..<min(stringCount, 10_000) {
                    guard let rel = r.u32LE(offsetsBase + i * 4) else { break }
                    var sPos = stringsStart + Int(rel)
                    guard sPos >= 0, sPos < pos + Int(chunkSize) else { pool.append(""); continue }
                    if isUTF8 {
                        // UTF-8 length encoded in 1 or 2 bytes twice (char len, byte len)
                        if sPos < data.count, (data[sPos] & 0x80) != 0 { sPos += 2 } else { sPos += 1 }
                        var byteLen = 0
                        if sPos < data.count {
                            let first = Int(data[sPos])
                            if (first & 0x80) != 0, sPos + 1 < data.count {
                                byteLen = ((first & 0x7F) << 8) | Int(data[sPos + 1])
                                sPos += 2
                            } else {
                                byteLen = first
                                sPos += 1
                            }
                        }
                        if sPos + byteLen <= data.count {
                            pool.append(String(decoding: data.subdata(in: sPos..<(sPos + byteLen)), as: UTF8.self))
                        } else {
                            pool.append("")
                        }
                    } else {
                        guard let u16Len = r.u16LE(sPos) else { pool.append(""); continue }
                        var charCount = Int(u16Len)
                        sPos += 2
                        if (charCount & 0x8000) != 0, let low = r.u16LE(sPos) {
                            charCount = ((charCount & 0x7FFF) << 16) | Int(low)
                            sPos += 2
                        }
                        let byteCount = min(charCount * 2, 1024)
                        if sPos + byteCount <= data.count {
                            let units = stride(from: 0, to: byteCount, by: 2).compactMap { r.u16LE(sPos + $0) }
                            pool.append(String(decoding: units, as: UTF16.self))
                        } else {
                            pool.append("")
                        }
                    }
                }
            } else if chunkType == 0x0102, chunkSize >= 36 { // RES_XML_START_ELEMENT_TYPE
                let nameIdx = Int(Int32(bitPattern: r.u32LE(pos + 20) ?? 0xFFFF_FFFF))
                let attrStart = Int(r.u16LE(pos + 24) ?? 20)
                let attrSize = max(20, Int(r.u16LE(pos + 26) ?? 20))
                let attrCount = Int(r.u16LE(pos + 28) ?? 0)
                let tag = (nameIdx >= 0 && nameIdx < pool.count) ? pool[nameIdx] : ""

                var attrs: [String: String] = [:]
                let attrBase = pos + 16 + attrStart
                for a in 0..<min(attrCount, 64) {
                    let aPos = attrBase + a * attrSize
                    guard aPos + 20 <= pos + Int(chunkSize) else { break }
                    let aNameIdx = Int(Int32(bitPattern: r.u32LE(aPos + 4) ?? 0xFFFF_FFFF))
                    let rawValIdx = Int(Int32(bitPattern: r.u32LE(aPos + 8) ?? 0xFFFF_FFFF))
                    let dataType = data[aPos + 15]
                    let dataVal = r.u32LE(aPos + 16) ?? 0
                    let aName = (aNameIdx >= 0 && aNameIdx < pool.count) ? pool[aNameIdx] : ""
                    guard !aName.isEmpty else { continue }

                    let rendered: String
                    if rawValIdx >= 0, rawValIdx < pool.count {
                        rendered = pool[rawValIdx]
                    } else if dataType == 0x03, Int(dataVal) < pool.count { // TYPE_STRING
                        rendered = pool[Int(dataVal)]
                    } else if dataType == 0x12 { // TYPE_INT_BOOLEAN
                        rendered = (dataVal != 0) ? "true" : "false"
                    } else {
                        rendered = "\(dataVal)"
                    }
                    attrs[aName] = rendered
                }

                if tag == "manifest" {
                    pkg = attrs["package"] ?? pkg
                    versionName = attrs["versionName"] ?? versionName
                } else if tag == "uses-permission", let perm = attrs["name"], !perm.isEmpty {
                    if !permissions.contains(perm) { permissions.append(perm) }
                } else if tag == "application" {
                    if attrs["debuggable"] == "true" { debuggable = true }
                    if attrs["allowBackup"] == "false" { allowBackup = false }
                    if attrs["usesCleartextTraffic"] == "true" { cleartext = true }
                } else if ["activity", "service", "receiver", "provider"].contains(tag) {
                    if attrs["exported"] == "true", let comp = attrs["name"] {
                        exportedComponents.append("\(tag): \(comp)")
                    }
                }
            }

            pos += Int(chunkSize)
        }

        if !pkg.isEmpty { record.identifier = versionName.isEmpty ? pkg : "\(pkg) (\(versionName))" }
        record.mitigations.append(Mitigation(
            name: "Debuggable", status: debuggable ? .disabled : .enabled,
            detail: debuggable ? "android:debuggable=\"true\" allows JDWP attachment" : "Release build (not debuggable)"
        ))
        record.mitigations.append(Mitigation(
            name: "Cleartext Traffic", status: cleartext ? .disabled : .enabled,
            detail: cleartext ? "android:usesCleartextTraffic=\"true\" permits plain HTTP" : "Cleartext HTTP not explicitly enabled"
        ))
        record.mitigations.append(Mitigation(
            name: "Backup", status: allowBackup ? .partial : .enabled,
            detail: allowBackup ? "android:allowBackup allows adb backup extraction unless restricted" : "android:allowBackup=\"false\""
        ))

        if debuggable { appendUnique("AndroidManifest marks application android:debuggable=\"true\"", to: &record.notes) }
        if cleartext { appendUnique("AndroidManifest enables android:usesCleartextTraffic=\"true\"", to: &record.notes) }
        if !exportedComponents.isEmpty {
            appendUnique("\(exportedComponents.count) exported Android component(s) exposed to other apps", to: &record.notes)
        }

        var lines = ["--- AndroidManifest.xml ---"]
        if !pkg.isEmpty { lines.append("Package: \(pkg)") }
        if !versionName.isEmpty { lines.append("Version: \(versionName)") }
        lines.append("Debuggable: \(debuggable), Cleartext HTTP: \(cleartext), AllowBackup: \(allowBackup)")
        if !permissions.isEmpty {
            lines.append("")
            lines.append("Permissions (\(permissions.count)):")
            lines += permissions.map { "- \($0)" }
        }
        if !exportedComponents.isEmpty {
            lines.append("")
            lines.append("Exported Components (\(exportedComponents.count)):")
            lines += exportedComponents.map { "- \($0)" }
        }
        record.manifest = lines.joined(separator: "\n")
    }

    // MARK: - Raw Fallback, Strings & Secrets, Entropy & ARM64 Disassembler

    private static func analyzeRaw(data: Data, into record: inout BinaryRecord, scope: Scope) {
        extractStrings(from: data, into: &record, scope: scope)
        record.preview = Net.hexDump(data, limit: 384)
    }

    private static func extractStrings(from data: Data, into record: inout BinaryRecord, scope: Scope) {
        let scanLimit = min(data.count, 8_000_000)
        var runStart = 0
        var buffer: [UInt8] = []
        var plainCandidates: [(offset: Int, text: String)] = []

        func flush(at offset: Int) {
            guard buffer.count >= 5 else { buffer.removeAll(keepingCapacity: true); return }
            let text = String(decoding: buffer.prefix(320), as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
            buffer.removeAll(keepingCapacity: true)
            guard text.count >= 5 else { return }
            if !recordClassifiedString(text, offset: String(format: "0x%x", offset), into: &record, scope: scope),
               plainCandidates.count < 260 {
                plainCandidates.append((offset, text))
            }
        }

        data.withUnsafeBytes { raw in
            let bytes = raw.bindMemory(to: UInt8.self)
            for i in 0..<scanLimit {
                let b = bytes[i]
                if (0x20...0x7E).contains(b) || b == 0x09 {
                    if buffer.isEmpty { runStart = i }
                    if buffer.count < 320 { buffer.append(b) }
                } else {
                    if !buffer.isEmpty { flush(at: runStart) }
                }
            }
            if !buffer.isEmpty { flush(at: runStart) }

            // Lightweight UTF-16LE pass for Windows PE / mobile resources
            var u16Chars: [UInt8] = []
            var u16Start = 0
            var j = 0
            while j + 1 < min(scanLimit, 2_000_000) {
                let lo = bytes[j], hi = bytes[j + 1]
                if hi == 0 && (0x20...0x7E).contains(lo) {
                    if u16Chars.isEmpty { u16Start = j }
                    if u16Chars.count < 240 { u16Chars.append(lo) }
                    j += 2
                } else {
                    if u16Chars.count >= 7 {
                        let text = String(decoding: u16Chars, as: UTF8.self).trimmingCharacters(in: .whitespaces)
                        if text.count >= 7 {
                            _ = recordClassifiedString(text, offset: String(format: "u16:0x%x", u16Start), into: &record, scope: scope)
                        }
                    }
                    u16Chars.removeAll(keepingCapacity: true)
                    j += 2
                }
            }
        }

        for item in plainCandidates where record.strings.count < 320 {
            if !record.strings.contains(where: { $0.value == item.text }) {
                record.strings.append(ExtractedString(kind: .text, offset: String(format: "0x%x", item.offset), value: item.text))
            }
        }
    }

    @discardableResult
    private static func recordClassifiedString(_ text: String, offset: String, into record: inout BinaryRecord, scope: Scope) -> Bool {
        var matchedImportant = false

        // 1. URLs
        for match in text.matches(of: /(?i)\b(?:https?|wss?):\/\/[^\s"'<>\\`\)\]]{4,}/) {
            let urlText = String(match.output).trimmingCharacters(in: CharacterSet(charactersIn: ".,;:"))
            matchedImportant = true
            if !record.strings.contains(where: { $0.kind == .url && $0.value == urlText }), record.strings.count < 360 {
                record.strings.insert(ExtractedString(kind: .url, offset: offset, value: urlText), at: min(record.strings.count, record.strings.prefix { $0.kind == .secret }.count))
            }
            if let url = URL(string: urlText) {
                if url.scheme?.lowercased() == "http", let host = url.host()?.lowercased(), host != "localhost", host != "127.0.0.1", !host.hasSuffix("schemas.android.com"), !host.hasSuffix("apple.com"), !host.hasSuffix("w3.org") {
                    appendUnique("Cleartext HTTP URL embedded in binary: \(urlText)", to: &record.notes)
                }
                if scope.contains(url) {
                    let clean = Links.clean(url.absoluteString)
                    if !record.inScopeURLs.contains(clean) { record.inScopeURLs.append(clean) }
                }
            }
        }

        // 2. Potential Secrets
        let isSecret = text.contains("-----BEGIN ") && text.contains("PRIVATE KEY")
            || text.range(of: #"\b(?:AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|gh[pousr]_[A-Za-z0-9]{24,}|sk-[A-Za-z0-9]{24,}|xox[baprs]-[A-Za-z0-9-]{16,})\b"#, options: .regularExpression) != nil
            || text.range(of: #"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"#, options: .regularExpression) != nil
            || text.range(of: #"(?i)\b(?:api[_-]?key|client[_-]?secret|private[_-]?key|access[_-]?token|jwt[_-]?secret|db[_-]?password)\s*[:=]\s*["']?[A-Za-z0-9/+_.-]{8,}"#, options: .regularExpression) != nil

        if isSecret {
            matchedImportant = true
            if !record.strings.contains(where: { $0.kind == .secret && $0.value == text }), record.strings.count < 360 {
                record.strings.insert(ExtractedString(kind: .secret, offset: offset, value: text), at: 0)
                appendUnique("Potential hardcoded secret or credential found in binary strings", to: &record.notes)
            }
        }

        // 3. Notable API / Filesystem Paths
        if !matchedImportant,
           text.range(of: #"^(?:/api/v\d+/\S+|/v\d+/[a-z0-9/_-]{3,}|@rpath/\S+|/etc/\S+|/Library/\S+|/system/bin/\S+)$"#, options: [.regularExpression, .caseInsensitive]) != nil {
            matchedImportant = true
            if !record.strings.contains(where: { $0.value == text }), record.strings.count < 360 {
                record.strings.append(ExtractedString(kind: .path, offset: offset, value: text))
            }
        }

        return matchedImportant
    }

    static func shannonEntropy(_ data: Data) -> Double {
        guard !data.isEmpty else { return 0 }
        var counts = [Int](repeating: 0, count: 256)
        let sampleLimit = min(data.count, 1_048_576)
        data.withUnsafeBytes { raw in
            let bytes = raw.bindMemory(to: UInt8.self)
            for i in 0..<sampleLimit { counts[Int(bytes[i])] += 1 }
        }
        let total = Double(sampleLimit)
        var sum = 0.0
        for count in counts where count > 0 {
            let p = Double(count) / total
            sum -= p * log2(p)
        }
        return sum
    }

    // MARK: - Lightweight AArch64 Disassembler

    static func disassembleARM64(_ data: Data, baseAddress: UInt64, maxInstructions: Int = 24) -> String {
        let r = ByteReader(data)
        var lines: [String] = []
        let count = min(maxInstructions, data.count / 4)
        for i in 0..<count {
            guard let insn = r.u32LE(i * 4) else { break }
            let pc = baseAddress &+ UInt64(i * 4)
            let asm = decodeA64(insn, pc: pc)
            lines.append(String(format: "0x%llx:  %08x  %@", pc, insn, asm))
        }
        return lines.joined(separator: "\n")
    }

    private static func decodeA64(_ insn: UInt32, pc: UInt64) -> String {
        func reg(_ n: UInt32, is64: Bool = true, sp: Bool = false) -> String {
            if n == 31 { return sp ? (is64 ? "sp" : "wsp") : (is64 ? "xzr" : "wzr") }
            if is64 && n == 29 { return "x29" }
            if is64 && n == 30 { return "x30" }
            return "\(is64 ? "x" : "w")\(n)"
        }

        if insn == 0xD503_201F { return "nop" }
        if insn == 0xD503_233F { return "pacibsp" }
        if insn == 0xD503_23BF { return "autibsp" }
        if insn == 0xD503_237F { return "paciasp" }
        if insn == 0xD503_23FF { return "autiasp" }
        if (insn & 0xFFFF_FC1F) == 0xD65F_0000 {
            let rn = (insn >> 5) & 0x1F
            return rn == 30 ? "ret" : "ret \(reg(rn))"
        }
        if insn == 0xD65F_0FFF { return "retab" }
        if (insn & 0xFFFF_FC1F) == 0xD63F_0000 { return "blr \(reg((insn >> 5) & 0x1F))" }
        if (insn & 0xFFFF_FC1F) == 0xD61F_0000 { return "br \(reg((insn >> 5) & 0x1F))" }
        if (insn & 0xFFE0_001F) == 0xD400_0001 { return String(format: "svc #0x%x", (insn >> 5) & 0xFFFF) }
        if (insn & 0xFFE0_001F) == 0xD420_0000 { return String(format: "brk #0x%x", (insn >> 5) & 0xFFFF) }

        // B / BL (unconditional immediate)
        if (insn & 0x7C00_0000) == 0x1400_0000 {
            let isLink = (insn & 0x8000_0000) != 0
            let raw = Int32(insn & 0x03FF_FFFF)
            let signed = (raw << 6) >> 4
            let target = UInt64(bitPattern: Int64(bitPattern: pc) &+ Int64(signed))
            return String(format: "%@ 0x%llx", isLink ? "bl" : "b", target)
        }
        // B.cond
        if (insn & 0xFF00_0010) == 0x5400_0000 {
            let conds = ["eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "al", "nv"]
            let raw = Int32((insn >> 5) & 0x7FFFF)
            let signed = (raw << 13) >> 11
            let target = UInt64(bitPattern: Int64(bitPattern: pc) &+ Int64(signed))
            return String(format: "b.%@ 0x%llx", conds[Int(insn & 0xF)], target)
        }
        // CBZ / CBNZ
        if (insn & 0x7E00_0000) == 0x3400_0000 {
            let is64 = (insn & 0x8000_0000) != 0
            let isNZ = (insn & 0x0100_0000) != 0
            let raw = Int32((insn >> 5) & 0x7FFFF)
            let signed = (raw << 13) >> 11
            let target = UInt64(bitPattern: Int64(bitPattern: pc) &+ Int64(signed))
            return String(format: "%@ %@, 0x%llx", isNZ ? "cbnz" : "cbz", reg(insn & 0x1F, is64: is64), target)
        }
        // ADR / ADRP
        if (insn & 0x1F00_0000) == 0x1000_0000 {
            let isPage = (insn & 0x8000_0000) != 0
            let immlo = Int64((insn >> 29) & 0x3)
            let immhi = Int64((Int32((insn >> 5) & 0x7FFFF) << 13) >> 13)
            let imm = (immhi << 2) | immlo
            let target = isPage ? UInt64(bitPattern: Int64(bitPattern: pc & ~0xFFF) &+ (imm << 12)) : UInt64(bitPattern: Int64(bitPattern: pc) &+ imm)
            return String(format: "%@ %@, 0x%llx", isPage ? "adrp" : "adr", reg(insn & 0x1F), target)
        }
        // ADD / SUB (immediate)
        if (insn & 0x1F00_0000) == 0x1100_0000 {
            let is64 = (insn & 0x8000_0000) != 0
            let isSub = (insn & 0x4000_0000) != 0
            let setFlags = (insn & 0x2000_0000) != 0
            let shift = ((insn >> 22) & 0x1) == 1 ? 12 : 0
            let imm = ((insn >> 10) & 0xFFF) << shift
            let rn = (insn >> 5) & 0x1F, rd = insn & 0x1F
            let op = isSub ? (setFlags ? "subs" : "sub") : (setFlags ? "adds" : "add")
            if !isSub && !setFlags && imm == 0 && (rd == 31 || rn == 31) {
                return "mov \(reg(rd, is64: is64, sp: true)), \(reg(rn, is64: is64, sp: true))"
            }
            return String(format: "%@ %@, %@, #0x%x", op, reg(rd, is64: is64, sp: !setFlags), reg(rn, is64: is64, sp: true), imm)
        }
        // MOVZ / MOVN / MOVK
        if (insn & 0x1F80_0000) == 0x1280_0000 {
            let is64 = (insn & 0x8000_0000) != 0
            let opc = (insn >> 29) & 0x3
            let hw = ((insn >> 21) & 0x3) * 16
            let imm = UInt64((insn >> 5) & 0xFFFF)
            let rd = insn & 0x1F
            if opc == 2 {
                return String(format: "mov %@, #0x%llx", reg(rd, is64: is64), imm << hw)
            } else if opc == 0 {
                return String(format: "movn %@, #0x%llx, lsl #%d", reg(rd, is64: is64), imm, hw)
            } else if opc == 3 {
                return String(format: "movk %@, #0x%llx, lsl #%d", reg(rd, is64: is64), imm, hw)
            }
        }
        // ORR register (MOV alias when Rn == XZR)
        if (insn & 0x7FE0_FFE0) == 0x2A00_03E0 {
            let is64 = (insn & 0x8000_0000) != 0
            return "mov \(reg(insn & 0x1F, is64: is64)), \(reg((insn >> 16) & 0x1F, is64: is64))"
        }
        // STP / LDP (64-bit & 32-bit signed offset / pre / post)
        if (insn & 0x3E00_0000) == 0x2800_0000, ((insn >> 23) & 0x3) != 0 {
            let is64 = (insn & 0x8000_0000) != 0
            let isLoad = ((insn >> 22) & 0x1) != 0
            let mode = (insn >> 23) & 0x3 // 1=post, 2=offset, 3=pre
            let rawImm = Int32((insn >> 15) & 0x7F)
            let signed = ((rawImm << 25) >> 25) * (is64 ? 8 : 4)
            let rt2 = (insn >> 10) & 0x1F, rn = (insn >> 5) & 0x1F, rt = insn & 0x1F
            let op = isLoad ? "ldp" : "stp"
            let base = reg(rn, is64: true, sp: true)
            let pair = "\(reg(rt, is64: is64)), \(reg(rt2, is64: is64))"
            return switch mode {
            case 1: "\(op) \(pair), [\(base)], #\(signed)"
            case 3: "\(op) \(pair), [\(base), #\(signed)]!"
            default: signed == 0 ? "\(op) \(pair), [\(base)]" : "\(op) \(pair), [\(base), #\(signed)]"
            }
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
            return imm12 == 0 ? "\(op) \(reg(rt, is64: is64)), [\(base)]" : String(format: "%@ %@, [%@, #0x%x]", op, reg(rt, is64: is64), base, imm12)
        }
        return String(format: ".inst 0x%08x", insn)
    }

    // MARK: - Helpers

    private static func machArchName(cpu: Int32, subtype: Int32) -> String {
        switch cpu {
        case 0x0100_000C: (subtype & 0xFF) == 2 ? "arm64e" : "arm64"
        case 0x0100_0007: "x86_64"
        case 7: "i386"
        case 12: "armv7"
        case 0x0100_0012: "ppc64"
        default: "cpu-\(cpu)"
        }
    }

    private static func elfArchName(_ machine: UInt16) -> String {
        switch machine {
        case 0x3E: "x86_64"
        case 0xB7: "aarch64"
        case 0x28: "arm"
        case 0x03: "i386"
        case 0xF3: "riscv"
        case 0x08: "mips"
        case 0x15: "ppc64"
        default: String(format: "0x%x", machine)
        }
    }

    private static func machPerm(_ prot: Int) -> String {
        "\((prot & 1) != 0 ? "r" : "-")\((prot & 2) != 0 ? "w" : "-")\((prot & 4) != 0 ? "x" : "-")"
    }

    private static func appendUnique(_ item: String, to list: inout [String]) {
        if !list.contains(item) { list.append(item) }
    }
}

// MARK: - Safe ByteReader & Pure-Swift ZIP Reader

private nonisolated struct ByteReader {
    let data: Data
    init(_ data: Data) { self.data = data }

    func u16LE(_ at: Int) -> UInt16? {
        guard at >= 0, at + 2 <= data.count else { return nil }
        return UInt16(data[at]) | (UInt16(data[at + 1]) << 8)
    }
    func u16BE(_ at: Int) -> UInt16? {
        guard at >= 0, at + 2 <= data.count else { return nil }
        return (UInt16(data[at]) << 8) | UInt16(data[at + 1])
    }
    func u32LE(_ at: Int) -> UInt32? {
        guard at >= 0, at + 4 <= data.count else { return nil }
        return UInt32(data[at]) | (UInt32(data[at + 1]) << 8) | (UInt32(data[at + 2]) << 16) | (UInt32(data[at + 3]) << 24)
    }
    func u32BE(_ at: Int) -> UInt32? {
        guard at >= 0, at + 4 <= data.count else { return nil }
        return (UInt32(data[at]) << 24) | (UInt32(data[at + 1]) << 16) | (UInt32(data[at + 2]) << 8) | UInt32(data[at + 3])
    }
    func u64LE(_ at: Int) -> UInt64? {
        guard let lo = u32LE(at), let hi = u32LE(at + 4) else { return nil }
        return UInt64(lo) | (UInt64(hi) << 32)
    }
    func u64BE(_ at: Int) -> UInt64? {
        guard let hi = u32BE(at), let lo = u32BE(at + 4) else { return nil }
        return (UInt64(hi) << 32) | UInt64(lo)
    }
    func fixedString(_ at: Int, length: Int) -> String {
        guard at >= 0, length > 0, at + length <= data.count else { return "" }
        let slice = data.subdata(in: at..<(at + length)).prefix { $0 != 0 }
        return String(decoding: slice, as: UTF8.self)
    }
    func cString(_ at: Int, maxLength: Int) -> String {
        guard at >= 0, at < data.count, maxLength > 0 else { return "" }
        let end = min(data.count, at + maxLength)
        var cursor = at
        while cursor < end, data[cursor] != 0 { cursor += 1 }
        return String(decoding: data.subdata(in: at..<cursor), as: UTF8.self)
    }
}

nonisolated enum ZipReader {
    struct Entry: Equatable, Sendable {
        let path: String
        let method: UInt16
        let compressedSize: Int
        let uncompressedSize: Int
        let localHeaderOffset: Int
    }

    static func list(_ data: Data) -> [Entry] {
        let r = ByteReader(data)
        guard data.count >= 22 else { return [] }
        let searchFloor = max(0, data.count - 65_558)
        var eocd: Int?
        for pos in stride(from: data.count - 22, through: searchFloor, by: -1) {
            if r.u32LE(pos) == 0x0605_4B50 { eocd = pos; break }
        }
        guard let eocd,
              let totalEntries = r.u16LE(eocd + 10),
              let cdOffset = r.u32LE(eocd + 16) else { return [] }

        var entries: [Entry] = []
        var pos = Int(cdOffset)
        for _ in 0..<min(Int(totalEntries), 5000) {
            guard pos + 46 <= data.count, r.u32LE(pos) == 0x0201_4B50 else { break }
            let method = r.u16LE(pos + 10) ?? 0
            let comp = Int(r.u32LE(pos + 20) ?? 0)
            let uncomp = Int(r.u32LE(pos + 24) ?? 0)
            let nameLen = Int(r.u16LE(pos + 28) ?? 0)
            let extraLen = Int(r.u16LE(pos + 30) ?? 0)
            let commentLen = Int(r.u16LE(pos + 32) ?? 0)
            let localOff = Int(r.u32LE(pos + 42) ?? 0)
            guard pos + 46 + nameLen <= data.count else { break }
            let path = String(decoding: data.subdata(in: (pos + 46)..<(pos + 46 + nameLen)), as: UTF8.self)
            if !path.hasSuffix("/") {
                entries.append(Entry(path: path, method: method, compressedSize: comp, uncompressedSize: uncomp, localHeaderOffset: localOff))
            }
            pos += 46 + nameLen + extraLen + commentLen
        }
        return entries
    }

    static func extract(_ entry: Entry, from archive: Data, maxBytes: Int) -> Data? {
        guard entry.uncompressedSize >= 0, entry.uncompressedSize <= maxBytes, entry.compressedSize >= 0 else { return nil }
        let r = ByteReader(archive)
        let loc = entry.localHeaderOffset
        guard loc >= 0, loc + 30 <= archive.count, r.u32LE(loc) == 0x0403_4B50 else { return nil }
        let nameLen = Int(r.u16LE(loc + 26) ?? 0)
        let extraLen = Int(r.u16LE(loc + 28) ?? 0)
        let payloadStart = loc + 30 + nameLen + extraLen
        let payloadEnd = payloadStart + entry.compressedSize
        guard payloadStart >= 0, payloadEnd <= archive.count else { return nil }
        let compressed = archive.subdata(in: payloadStart..<payloadEnd)

        if entry.method == 0 { return compressed } // STORE
        if entry.method == 8 { // DEFLATE
            if entry.uncompressedSize == 0 { return Data() }
            let capacity = max(entry.uncompressedSize, 64)
            var output = Data(count: capacity)
            let decodedCount = output.withUnsafeMutableBytes { dst in
                compressed.withUnsafeBytes { src in
                    guard let dstBase = dst.bindMemory(to: UInt8.self).baseAddress,
                          let srcBase = src.bindMemory(to: UInt8.self).baseAddress else { return 0 }
                    return compression_decode_buffer(dstBase, capacity, srcBase, compressed.count, nil, COMPRESSION_ZLIB)
                }
            }
            guard decodedCount > 0 else { return nil }
            output.count = decodedCount
            return output
        }
        return nil
    }
}

import CommonCrypto
import CryptoKit
import Foundation

/// A saved authentication, hash, token or password audit inside a project.
nonisolated struct PasswordRecord: Codable, Identifiable, Equatable, Sendable {
    enum Kind: String, Codable, CaseIterable, Sendable {
        case hash, jwt, strength, tokens, cookie

        var label: String {
            switch self {
            case .hash: "Hash"
            case .jwt: "JWT"
            case .strength: "Password"
            case .tokens: "Tokens"
            case .cookie: "Cookie"
            }
        }
    }

    enum Verdict: String, Codable, CaseIterable, Sendable {
        case weak, warning, strong, info

        var label: String {
            switch self {
            case .weak: "Weak"
            case .warning: "Needs review"
            case .strong: "Strong"
            case .info: "Info"
            }
        }
    }

    var id = UUID()
    var date = Date()
    var kind: Kind
    var verdict: Verdict
    var title: String
    var summary: String
    var details: [Header] = []
    var notes: [String] = []
    var sample = ""

    var reportText: String {
        var lines = ["\(kind.label): \(title) — \(verdict.label)", summary]
        if !details.isEmpty {
            lines.append("")
            lines.append(details.text)
        }
        if !notes.isEmpty {
            lines.append("")
            lines += notes.map { "- \($0)" }
        }
        return lines.joined(separator: "\n")
    }
}

nonisolated struct HashMatch: Identifiable, Equatable, Sendable {
    let name: String
    let verdict: PasswordRecord.Verdict
    let detail: String
    var id: String { name }
}

nonisolated struct AuditReport: Equatable, Sendable {
    var kind: PasswordRecord.Kind
    var verdict: PasswordRecord.Verdict
    var headline: String
    var summary: String
    var entropyBits: Double
    var matches: [HashMatch] = []
    var metrics: [Header] = []
    var notes: [String] = []

    func toRecord(sample: String) -> PasswordRecord {
        PasswordRecord(
            kind: kind, verdict: verdict, title: headline,
            summary: summary, details: metrics, notes: notes,
            sample: String(sample.prefix(1200))
        )
    }
}

nonisolated struct VerifyResult: Equatable, Sendable {
    let matched: Bool
    let algorithm: String
    let candidate: String?
    let checked: Int
    let milliseconds: Int
    let explanation: String
}

nonisolated struct GeneratedSecret: Identifiable, Equatable, Sendable {
    let name: String
    let value: String
    let entropyBits: Int
    let note: String
    var id: String { name }
}

// MARK: - Passwords Engine

nonisolated enum Passwords {
    static let defaultCandidates: [String] = [
        "secret", "password", "123456", "12345678", "admin", "root", "test", "guest",
        "changeme", "welcome", "letmein", "qwerty", "password1", "Password123", "admin123",
        "jwt-secret", "jwt_secret", "supersecret", "mysecret", "development", "staging",
        "production", "default", "secretkey", "secret_key", "apikey", "northwind",
        "postgres", "redis", "mysql", "oracle", "docker", "kubernetes", "vagrant",
        "tomcat", "manager", "service", "support", "security", "backup", "deploy",
        "000000", "111111", "123123", "123456789", "1234567890", "iloveyou", "dragon",
        "monkey", "shadow", "master", "sunshine", "princess", "football", "baseball",
        "trustno1", "passw0rd", "P@ssw0rd", "Admin@123", "Qwerty123!"
    ]

    private static let wordBank: [String] = [
        "amber", "anchor", "applet", "arctic", "atlas", "aurora", "badger", "basalt",
        "beacon", "bison", "breeze", "bridge", "bronze", "canyon", "carbon", "cedar",
        "cipher", "circuit", "cobalt", "comet", "compass", "coral", "cosmos", "crater",
        "crystal", "cypress", "dagger", "delta", "desert", "dynamo", "eclipse", "ember",
        "falcon", "fathom", "fjord", "flint", "forest", "fossil", "galaxy", "garnet",
        "glacier", "granite", "harbor", "harvest", "helium", "horizon", "indigo", "island",
        "jasper", "jungle", "juniper", "kernel", "lagoon", "lantern", "laurel", "legend",
        "magnet", "mantle", "marble", "matrix", "meadow", "meteor", "mirage", "monsoon",
        "nebula", "nectar", "nickel", "nomad", "obsidian", "octave", "olive", "onyx",
        "orbit", "orchid", "osprey", "oxygen", "palace", "panther", "paradox", "pebble",
        "photon", "pioneer", "planet", "plasma", "polaris", "prairie", "prism", "pulsar",
        "quartz", "quasar", "quiver", "radium", "ranger", "raven", "redwood", "ripple",
        "rocket", "saffron", "saturn", "scarlet", "scepter", "sequoia", "shadow", "shield",
        "sierra", "signal", "silver", "solstice", "sonnet", "spark", "spectra", "spruce",
        "summit", "tempest", "thistle", "thunder", "timber", "titanium", "topaz", "torrent",
        "trident", "tundra", "tunnel", "velvet", "vertex", "voyage", "walnut", "whisper",
        "willow", "winter", "zenith", "zephyr", "zircon"
    ]

    // MARK: Hash & Credential Identification

    static func identify(_ raw: String) -> [HashMatch] {
        let text = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty, !text.contains("\n") else { return [] }
        var out: [HashMatch] = []

        // bcrypt: $2a$, $2b$, $2x$, $2y$
        if let m = text.firstMatch(of: #/^\$2([abxy])\$(\d{2})\$[./A-Za-z0-9]{53}$/#) {
            let variant = String(m.1), cost = Int(m.2) ?? 0
            let verdict: PasswordRecord.Verdict = cost >= 12 ? .strong : (cost >= 10 ? .warning : .weak)
            let detail = cost >= 12 ? "Cost factor \(cost) (2^\(cost) rounds), salted 128-bit" : "Cost factor \(cost) is below current recommendation (12+)"
            out.append(HashMatch(name: "bcrypt ($2\(variant)$)", verdict: verdict, detail: detail))
        }

        // Argon2: $argon2id$v=19$m=65536,t=3,p=4$...
        if let m = text.firstMatch(of: /^\$(argon2(?:id|i|d))\$v=(\d+)\$m=(\d+),t=(\d+),p=(\d+)\$/) {
            let mode = String(m.1), mem = Int(m.3) ?? 0, time = Int(m.4) ?? 0, lanes = Int(m.5) ?? 0
            let isID = (mode == "argon2id")
            let strongParams = isID && mem >= 19_456 && time >= 2
            let verdict: PasswordRecord.Verdict = strongParams ? .strong : .warning
            let mb = String(format: "%.1f MB", Double(mem) / 1024.0)
            out.append(HashMatch(
                name: mode.uppercased(), verdict: verdict,
                detail: "Memory \(mb), iterations \(time), parallelism \(lanes)" + (isID ? "" : " (prefer argon2id)")
            ))
        }

        // scrypt / yescrypt
        if text.hasPrefix("$scrypt$") || text.hasPrefix("$s0$") {
            out.append(HashMatch(name: "scrypt", verdict: .strong, detail: "Memory-hard key derivation"))
        }
        if text.hasPrefix("$y$") {
            out.append(HashMatch(name: "yescrypt ($y$)", verdict: .strong, detail: "Modern Linux memory-hard password hash"))
        }

        // Django PBKDF2: pbkdf2_sha256$600000$salt$hash
        if let m = text.firstMatch(of: #/^pbkdf2_(sha256|sha512|sha1)\$(\d+)\$([^$]+)\$([A-Za-z0-9+/=]+)$/#) {
            let alg = String(m.1).uppercased(), iter = Int(m.2) ?? 0
            let verdict: PasswordRecord.Verdict = alg == "SHA1" ? .weak : (iter >= 600_000 || (alg == "SHA512" && iter >= 210_000) ? .strong : .warning)
            out.append(HashMatch(name: "Django PBKDF2-\(alg)", verdict: verdict, detail: "\(iter.formatted()) iterations, salted"))
        }

        // Werkzeug PBKDF2: pbkdf2:sha256:600000$salt$hash
        if let m = text.firstMatch(of: /^pbkdf2:(sha256|sha512|sha1):(\d+)\$([^$]+)\$([0-9a-fA-F]+)$/) {
            let alg = String(m.1).uppercased(), iter = Int(m.2) ?? 0
            let verdict: PasswordRecord.Verdict = alg == "SHA1" ? .weak : (iter >= 600_000 ? .strong : .warning)
            out.append(HashMatch(name: "Werkzeug PBKDF2-\(alg)", verdict: verdict, detail: "\(iter.formatted()) iterations, salted"))
        }

        // Passlib PBKDF2: $pbkdf2-sha256$29000$salt$hash
        if let m = text.firstMatch(of: #/^\$pbkdf2-(sha256|sha512)\$(\d+)\$([^$]+)\$([./A-Za-z0-9+=]+)$/#) {
            let alg = String(m.1).uppercased(), iter = Int(m.2) ?? 0
            let verdict: PasswordRecord.Verdict = iter >= 600_000 ? .strong : .warning
            out.append(HashMatch(name: "Passlib PBKDF2-\(alg)", verdict: verdict, detail: "\(iter.formatted()) iterations"))
        }

        // Unix crypt ($6$, $5$, $1$, $apr1$)
        if text.hasPrefix("$6$") {
            out.append(HashMatch(name: "SHA-512 crypt ($6$)", verdict: .warning, detail: "Salted SHA-512 crypt (default 5,000 rounds; Argon2id/bcrypt preferred)"))
        } else if text.hasPrefix("$5$") {
            out.append(HashMatch(name: "SHA-256 crypt ($5$)", verdict: .warning, detail: "Salted SHA-256 crypt (default 5,000 rounds; Argon2id/bcrypt preferred)"))
        } else if text.hasPrefix("$1$") || text.hasPrefix("$apr1$") {
            out.append(HashMatch(name: text.hasPrefix("$apr1$") ? "Apache APR1-MD5" : "MD5 crypt ($1$)", verdict: .weak, detail: "Legacy 1,000-round MD5 construction — fast on GPUs"))
        }

        // JWT
        let jwtParts = text.split(separator: ".", omittingEmptySubsequences: false)
        if jwtParts.count == 3, jwtParts[0].hasPrefix("eyJ"),
           let headerData = base64URLDecode(String(jwtParts[0])),
           let header = (try? JSONSerialization.jsonObject(with: headerData)) as? [String: Any] {
            let alg = (header["alg"] as? String) ?? "unknown"
            let verdict: PasswordRecord.Verdict
            let detail: String
            if alg.lowercased() == "none" {
                verdict = .weak
                detail = "Unsigned token (alg=none) — trivial signature bypass if accepted"
            } else if alg.hasPrefix("HS") {
                verdict = .warning
                detail = "Symmetric HMAC (\(alg)) — verify offline that the signing secret is high-entropy"
            } else {
                verdict = .info
                detail = "Asymmetric or structured token (\(alg))"
            }
            out.append(HashMatch(name: "JSON Web Token (\(alg))", verdict: verdict, detail: detail))
        }

        // HTTP Basic Auth
        if text.lowercased().hasPrefix("basic ") {
            let b64 = String(text.dropFirst(6)).trimmingCharacters(in: .whitespaces)
            if let decoded = Data(base64Encoded: b64).flatMap({ String(data: $0, encoding: .utf8) }), decoded.contains(":") {
                out.append(HashMatch(name: "HTTP Basic Authorization", verdict: .warning, detail: "Reversible Base64 credential header (not encrypted or hashed)"))
            }
        }

        // MySQL 4.1+: * + 40 hex
        if text.count == 41, text.hasPrefix("*"), text.dropFirst().allSatisfy(\.isHexDigit) {
            out.append(HashMatch(name: "MySQL 4.1+ (*SHA1)", verdict: .weak, detail: "Unsalted double SHA-1 — fast to crack offline"))
        }

        // pwdump user:rid:lm:ntlm:::
        let colons = text.split(separator: ":", omittingEmptySubsequences: false)
        if colons.count >= 4, colons[2].count == 32, colons[3].count == 32,
           colons[2].allSatisfy(\.isHexDigit), colons[3].allSatisfy(\.isHexDigit) {
            out.append(HashMatch(name: "Windows SAM / NTLM dump", verdict: .weak, detail: "Unsalted NTLM (MD4 over UTF-16LE) — directly usable in pass-the-hash"))
        }

        // Raw hex digests
        if text.allSatisfy({ $0.isASCII && $0.isHexDigit }) {
            switch text.count {
            case 32:
                out.append(HashMatch(name: "MD5 (128-bit)", verdict: .weak, detail: "Fast unsalted 128-bit digest — unsuitable for passwords"))
                out.append(HashMatch(name: "NTLM (MD4 UTF-16LE)", verdict: .weak, detail: "Windows NTLM 128-bit unsalted digest"))
            case 40:
                out.append(HashMatch(name: "SHA-1 (160-bit)", verdict: .weak, detail: "Fast unsalted 160-bit digest — collision-broken and GPU-fast"))
            case 64:
                out.append(HashMatch(name: "SHA-256 (256-bit)", verdict: .warning, detail: "Single-round SHA-256 — strong for files/tokens, weak for unsalted passwords"))
            case 96:
                out.append(HashMatch(name: "SHA-384 (384-bit)", verdict: .warning, detail: "Single-round SHA-384 — lacks salt and key-stretching for passwords"))
            case 128:
                out.append(HashMatch(name: "SHA-512 (512-bit)", verdict: .warning, detail: "Single-round SHA-512 — lacks salt and key-stretching for passwords"))
            default:
                break
            }
        }

        return out
    }

    // MARK: Comprehensive Audit (Password, Hash, JWT, or Multi-Token Sequence)

    static func audit(_ raw: String) -> AuditReport {
        let lines = raw.split(whereSeparator: \.isNewline).map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        guard !lines.isEmpty else {
            return AuditReport(kind: .strength, verdict: .info, headline: "Nothing to audit yet", summary: "Paste a password, hash, JWT or list of session tokens.", entropyBits: 0)
        }
        if lines.count >= 3 {
            return auditTokenSequence(lines)
        }

        let single = lines[0]
        let matches = identify(single)

        // 1. JWT deep audit
        if single.hasPrefix("eyJ"), single.split(separator: ".", omittingEmptySubsequences: false).count == 3,
           let jwtAudit = auditJWT(single, matches: matches) {
            return jwtAudit
        }

        // 2. HTTP Basic Auth audit
        if single.lowercased().hasPrefix("basic "),
           let b64 = Data(base64Encoded: String(single.dropFirst(6)).trimmingCharacters(in: .whitespaces)),
           let cred = String(data: b64, encoding: .utf8),
           let colon = cred.firstIndex(of: ":") {
            let user = String(cred[..<colon])
            let pass = String(cred[cred.index(after: colon)...])
            var inner = auditPasswordStrength(pass)
            inner.headline = "Basic Auth (\(user))"
            inner.matches = matches
            inner.notes.insert("HTTP Basic sends credentials on every request as reversible Base64; require TLS and short-lived tokens where possible", at: 0)
            if inner.verdict == .strong { inner.verdict = .warning }
            return inner
        }

        // 3. Recognized password hash format
        if !matches.isEmpty {
            let primary = matches[0]
            var notes: [String] = []
            switch primary.verdict {
            case .weak:
                notes.append("\(primary.name) can be tested at billions of guesses per second on consumer GPUs")
                notes.append("Migrate password storage to Argon2id (m >= 19 MiB, t >= 2) or bcrypt (cost >= 12)")
            case .warning:
                notes.append("\(primary.detail)")
                notes.append("Test against candidate passwords below if auditing a default or lab credential")
            case .strong:
                notes.append("Uses salted key stretching with modern work factors")
            case .info:
                break
            }
            return AuditReport(
                kind: .hash, verdict: primary.verdict,
                headline: primary.name, summary: primary.detail,
                entropyBits: Double(single.count * 4), matches: matches,
                metrics: [
                    Header(name: "Detected format", value: matches.map(\.name).joined(separator: " / ")),
                    Header(name: "Length", value: "\(single.count) characters")
                ],
                notes: notes
            )
        }

        // 4. Plain password / secret strength audit
        return auditPasswordStrength(single)
    }

    private static func auditJWT(_ token: String, matches: [HashMatch]) -> AuditReport? {
        let parts = token.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3,
              let headData = base64URLDecode(String(parts[0])),
              let claimData = base64URLDecode(String(parts[1])),
              let header = (try? JSONSerialization.jsonObject(with: headData)) as? [String: Any],
              let claims = (try? JSONSerialization.jsonObject(with: claimData)) as? [String: Any] else { return nil }

        let alg = (header["alg"] as? String) ?? "unknown"
        var verdict: PasswordRecord.Verdict = alg.hasPrefix("HS") ? .warning : .info
        var notes: [String] = []
        var metrics = [Header(name: "Algorithm", value: alg)]

        if alg.lowercased() == "none" || parts[2].isEmpty {
            verdict = .weak
            notes.append("Token uses alg=\"\(alg)\" or has an empty signature — test whether the server accepts unsigned claims")
        } else if ["HS256", "HS384", "HS512"].contains(alg) {
            notes.append("HMAC-signed token (\(alg)) can be tested offline against candidate signing secrets below")
        }

        for headerKey in ["jku", "x5u", "jwk"] where header[headerKey] != nil {
            verdict = .weak
            notes.append("Header contains '\(headerKey)' — verify server does not trust attacker-supplied key URLs or inline keys")
        }
        if let kid = header["kid"] as? String {
            metrics.append(Header(name: "Key ID (kid)", value: kid))
            if kid.contains("../") || kid.contains("/") || kid.contains("'") {
                verdict = .weak
                notes.append("kid parameter shows path or injection characters: \(kid)")
            }
        }
        if let sub = claims["sub"] { metrics.append(Header(name: "Subject (sub)", value: "\(sub)")) }
        if let iss = claims["iss"] { metrics.append(Header(name: "Issuer (iss)", value: "\(iss)")) }

        let now = Date()
        if let expNum = (claims["exp"] as? Double) ?? (claims["exp"] as? Int).map(Double.init) {
            let expDate = Date(timeIntervalSince1970: expNum)
            metrics.append(Header(name: "Expires (exp)", value: expDate.formatted(.iso8601)))
            if expDate < now {
                notes.append("Token expired on \(expDate.formatted(date: .abbreviated, time: .shortened)) — check if the API still accepts expired tokens")
            } else if let iatNum = (claims["iat"] as? Double) ?? (claims["iat"] as? Int).map(Double.init) {
                let lifetimeDays = (expNum - iatNum) / 86_400
                if lifetimeDays > 30 {
                    if verdict == .info { verdict = .warning }
                    notes.append("Long token lifetime (\(Int(lifetimeDays)) days) widens replay window if leaked")
                }
            }
        } else {
            if verdict == .info { verdict = .warning }
            notes.append("No 'exp' expiration claim — token remains valid indefinitely unless revoked server-side")
        }

        for sensitive in ["password", "secret", "ssn", "credit_card", "api_key", "private_key"] {
            if claims.keys.contains(where: { $0.lowercased().contains(sensitive) }) {
                verdict = .weak
                notes.append("JWT payload exposes sensitive claim matching '\(sensitive)' in readable Base64")
            }
        }

        return AuditReport(
            kind: .jwt, verdict: verdict,
            headline: "JWT (\(alg))",
            summary: notes.first ?? "Structured JSON Web Token with \(claims.count) claim(s)",
            entropyBits: Double(parts[2].count) * 6.0,
            matches: matches, metrics: metrics, notes: notes
        )
    }

    private static func auditPasswordStrength(_ value: String) -> AuditReport {
        let chars = Array(value)
        let byteCount = value.utf8.count
        let hasLower = chars.contains { $0.isASCII && $0.isLowercase }
        let hasUpper = chars.contains { $0.isASCII && $0.isUppercase }
        let hasDigit = chars.contains { $0.isASCII && $0.isNumber }
        let hasSymbol = chars.contains { $0.isASCII && !$0.isLetter && !$0.isNumber }
        let hasUnicode = chars.contains { !$0.isASCII }

        var pool = 0
        if hasLower { pool += 26 }
        if hasUpper { pool += 26 }
        if hasDigit { pool += 10 }
        if hasSymbol { pool += 33 }
        if hasUnicode { pool += 100 }
        pool = max(pool, 10)

        let rawBits = Double(chars.count) * log2(Double(pool))
        var effectiveBits = rawBits
        var notes: [String] = []

        let lower = value.lowercased()
        let unleet = lower
            .replacingOccurrences(of: "@", with: "a")
            .replacingOccurrences(of: "4", with: "a")
            .replacingOccurrences(of: "0", with: "o")
            .replacingOccurrences(of: "1", with: "i")
            .replacingOccurrences(of: "!", with: "i")
            .replacingOccurrences(of: "3", with: "e")
            .replacingOccurrences(of: "$", with: "s")
            .replacingOccurrences(of: "5", with: "s")
            .replacingOccurrences(of: "7", with: "t")
        let strippedEdgeDigits = lower.trimmingCharacters(in: CharacterSet.decimalDigits.union(.punctuationCharacters).union(.symbols))
            .replacingOccurrences(of: "@", with: "a")
            .replacingOccurrences(of: "4", with: "a")
            .replacingOccurrences(of: "0", with: "o")
            .replacingOccurrences(of: "1", with: "i")
            .replacingOccurrences(of: "!", with: "i")
            .replacingOccurrences(of: "3", with: "e")
            .replacingOccurrences(of: "$", with: "s")
            .replacingOccurrences(of: "5", with: "s")
            .replacingOccurrences(of: "7", with: "t")

        let knownWeak = defaultCandidates.map { $0.lowercased() }
        if knownWeak.contains(lower) || knownWeak.contains(unleet) || (strippedEdgeDigits.count >= 5 && knownWeak.contains(strippedEdgeDigits)) {
            effectiveBits = min(effectiveBits, 22)
            notes.append("Matches a top breached or default password (including common l33t or numeric suffixes)")
        } else if let root = knownWeak.first(where: { $0.count >= 5 && (lower.contains($0) || unleet.contains($0)) }) {
            effectiveBits = max(14, effectiveBits - Double(root.count) * 4.5)
            notes.append("Built around common dictionary word '\(root)'")
        }

        let walks = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890", "0987654321", "abcdefghijklmnopqrstuvwxyz"]
        for walk in walks {
            let rev = String(walk.reversed())
            for len in stride(from: min(6, lower.count), through: 4, by: -1) {
                var matchedWalk = false
                let lowerArr = Array(lower)
                for idx in 0...(lowerArr.count - len) {
                    let sub = String(lowerArr[idx..<(idx + len)])
                    if walk.contains(sub) || rev.contains(sub) {
                        effectiveBits = max(10, effectiveBits - Double(len) * 3.5)
                        notes.append("Contains keyboard or sequential pattern '\(sub)'")
                        matchedWalk = true
                        break
                    }
                }
                if matchedWalk { break }
            }
        }

        if value.range(of: #"(.)\1{2,}"#, options: .regularExpression) != nil {
            effectiveBits = max(8, effectiveBits - 12)
            notes.append("Repeated identical characters reduce search space")
        }
        if value.range(of: #"\b(?:19[7-9]\d|20[0-3]\d)\b"#, options: .regularExpression) != nil {
            effectiveBits = max(12, effectiveBits - 8)
            notes.append("Includes a four-digit calendar year")
        }
        if byteCount > 72 {
            notes.append("UTF-8 length is \(byteCount) bytes — bcrypt silently truncates inputs after 72 bytes unless pre-hashed")
        }
        if chars.count < 12 {
            notes.append("Shorter than 12 characters; passphrases or 16+ random characters resist offline cracking")
        }

        let uniqueRatio = Double(Set(chars).count) / Double(max(1, chars.count))
        if chars.count >= 8 && uniqueRatio < 0.45 {
            effectiveBits *= max(0.4, uniqueRatio + 0.2)
            notes.append("Low character variety (\(Set(chars).count) unique of \(chars.count))")
        }

        let verdict: PasswordRecord.Verdict = effectiveBits < 36 ? .weak : (effectiveBits < 60 ? .warning : .strong)
        let fastCrack = formatCrackDuration(bits: effectiveBits, guessesPerSecond: 10_000_000_000) // 10B/s fast hash
        let slowCrack = formatCrackDuration(bits: effectiveBits, guessesPerSecond: 100_000) // 100k/s bcrypt-12

        let classes = [
            hasLower ? "lower" : nil,
            hasUpper ? "upper" : nil,
            hasDigit ? "digits" : nil,
            hasSymbol ? "symbols" : nil,
            hasUnicode ? "unicode" : nil
        ].compactMap { $0 }.joined(separator: ", ")

        return AuditReport(
            kind: .strength, verdict: verdict,
            headline: "\(Int(effectiveBits.rounded())) bits effective entropy",
            summary: "\(chars.count) chars (\(byteCount) B) · Offline SHA-256: \(fastCrack) · bcrypt-12: \(slowCrack)",
            entropyBits: effectiveBits,
            metrics: [
                Header(name: "Length", value: "\(chars.count) characters (\(byteCount) UTF-8 bytes)"),
                Header(name: "Character sets", value: classes.isEmpty ? "none" : classes),
                Header(name: "Effective entropy", value: String(format: "%.1f bits (raw %.1f bits)", effectiveBits, rawBits)),
                Header(name: "Unsalted fast hash (10B/s)", value: fastCrack),
                Header(name: "Stretched hash (100k/s)", value: slowCrack)
            ],
            notes: notes
        )
    }

    private static func auditTokenSequence(_ tokens: [String]) -> AuditReport {
        let unique = Set(tokens)
        let duplicates = tokens.count - unique.count
        let lengths = tokens.map(\.count)
        let minLen = lengths.min() ?? 0, maxLen = lengths.max() ?? 0

        let commonPrefix = sharedPrefix(tokens)
        let commonSuffix = sharedSuffix(tokens, droppingPrefix: commonPrefix.count)
        let cores = tokens.map { token -> String in
            let start = token.index(token.startIndex, offsetBy: min(token.count, commonPrefix.count))
            let end = token.index(token.endIndex, offsetBy: -min(max(0, token.count - commonPrefix.count), commonSuffix.count))
            return start <= end ? String(token[start..<end]) : ""
        }

        let joinedCores = cores.joined()
        let shannonPerChar = BinaryAnalyzer.shannonEntropy(Data(joinedCores.utf8))
        let avgCoreLen = Double(joinedCores.count) / Double(max(1, cores.count))
        var estimatedBits = shannonPerChar * avgCoreLen
        var notes: [String] = []
        var verdict: PasswordRecord.Verdict = .strong

        if duplicates > 0 {
            verdict = .weak
            notes.append("\(duplicates) duplicate token(s) observed in \(tokens.count) samples — collision or static token reuse")
        }
        if !commonPrefix.isEmpty || !commonSuffix.isEmpty {
            notes.append("Fixed wrapper stripped before scoring (\(commonPrefix.count) prefix, \(commonSuffix.count) suffix chars never vary)")
        }

        // UUID version check
        let uuidMatches = tokens.compactMap { $0.firstMatch(of: /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-([0-9a-fA-F])[0-9a-fA-F]{3}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/) }
        if uuidMatches.count == tokens.count, let ver = uuidMatches.first.map({ String($0.1) }) {
            if ver == "1" || ver == "6" {
                verdict = .weak
                estimatedBits = min(estimatedBits, 20)
                notes.append("Tokens are UUIDv\(ver) (timestamp + node ID) — predictable across nearby creation times")
            } else if ver == "7" {
                verdict = .warning
                notes.append("Tokens are UUIDv7 — leading 48 bits encode millisecond timestamp; verify remaining bits are CSPRNG")
            } else if ver == "4" {
                notes.append("UUIDv4 format detected (122 random bits if generated by a CSPRNG)")
            }
        }

        // Sequential / monotonic numeric or hex delta check
        let numericValues: [UInt64] = cores.compactMap { core in
            if core.allSatisfy(\.isNumber), let n = UInt64(core) { return n }
            if core.count <= 16, core.allSatisfy({ $0.isASCII && $0.isHexDigit }), let n = UInt64(core, radix: 16) { return n }
            return nil
        }
        if numericValues.count == tokens.count, numericValues.count >= 3 {
            var deltas: [Int64] = []
            for i in 1..<numericValues.count {
                deltas.append(Int64(bitPattern: numericValues[i] &- numericValues[i - 1]))
            }
            let maxAbsDelta = deltas.map { abs($0) }.max() ?? Int64.max
            if maxAbsDelta <= 10_000 {
                verdict = .weak
                estimatedBits = min(estimatedBits, log2(Double(max(2, maxAbsDelta * 2))))
                notes.append("Tokens advance sequentially or by small timestamp steps (max delta \(maxAbsDelta))")
            }
        }

        if estimatedBits < 64 && verdict == .strong {
            verdict = estimatedBits < 36 ? .weak : .warning
            notes.append("Session and password-reset tokens should carry at least 128 bits (64+ bits minimum) of unpredictable entropy")
        }

        let alphabet: String
        if joinedCores.allSatisfy(\.isNumber) { alphabet = "Numeric (10)" }
        else if joinedCores.allSatisfy({ $0.isASCII && $0.isHexDigit }) { alphabet = "Hexadecimal (16)" }
        else if joinedCores.allSatisfy({ $0.isLetter || $0.isNumber || $0 == "-" || $0 == "_" }) { alphabet = "Base64URL / Alphanumeric" }
        else { alphabet = "Mixed ASCII" }

        return AuditReport(
            kind: .tokens, verdict: verdict,
            headline: "\(tokens.count) tokens · ~\(Int(estimatedBits.rounded())) varying bits",
            summary: "\(unique.count) unique, \(minLen == maxLen ? "\(minLen)" : "\(minLen)–\(maxLen)") chars, \(String(format: "%.2f", shannonPerChar)) bits/char",
            entropyBits: estimatedBits,
            metrics: [
                Header(name: "Samples", value: "\(tokens.count) (\(unique.count) unique)"),
                Header(name: "Length", value: minLen == maxLen ? "\(minLen) chars" : "\(minLen)–\(maxLen) chars"),
                Header(name: "Varying core", value: String(format: "%.1f chars (%@)", avgCoreLen, alphabet)),
                Header(name: "Shannon density", value: String(format: "%.2f bits/byte", shannonPerChar)),
                Header(name: "Estimated entropy", value: String(format: "%.1f bits", estimatedBits))
            ],
            notes: notes
        )
    }

    // MARK: Offline Candidate & Wordlist Verification (100% Local)

    static func verify(target rawTarget: String, salt rawSalt: String = "", candidates rawCandidates: String = "") -> VerifyResult {
        let target = rawTarget.trimmingCharacters(in: .whitespacesAndNewlines)
        let salt = rawSalt.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !target.isEmpty else {
            return VerifyResult(matched: false, algorithm: "None", candidate: nil, checked: 0, milliseconds: 0, explanation: "Paste a hash or JWT first.")
        }

        var list: [String] = []
        var seen = Set<String>()
        for line in rawCandidates.split(whereSeparator: \.isNewline) {
            let item = String(line).trimmingCharacters(in: .init(charactersIn: "\r"))
            if seen.insert(item).inserted { list.append(item) }
        }
        for item in ["", " "] + defaultCandidates where seen.insert(item).inserted {
            list.append(item)
        }
        let candidates = Array(list.prefix(50_000))
        let clock = ContinuousClock.now

        // 1. JWT HMAC (HS256 / HS384 / HS512)
        let jwtParts = target.split(separator: ".", omittingEmptySubsequences: false)
        if jwtParts.count == 3, jwtParts[0].hasPrefix("eyJ"),
           let headData = base64URLDecode(String(jwtParts[0])),
           let header = (try? JSONSerialization.jsonObject(with: headData)) as? [String: Any],
           let alg = header["alg"] as? String {
            if alg.lowercased() == "none" {
                return VerifyResult(matched: true, algorithm: "JWT (alg=none)", candidate: "(no secret)", checked: 0, milliseconds: 0, explanation: "Token specifies alg=none and requires no signing secret.")
            }
            guard ["HS256", "HS384", "HS512"].contains(alg),
                  let expectedSig = base64URLDecode(String(jwtParts[2])) else {
                return VerifyResult(matched: false, algorithm: "JWT (\(alg))", candidate: nil, checked: 0, milliseconds: 0, explanation: "\(alg) uses asymmetric public-key signatures rather than a shared HMAC secret.")
            }
            let signingInput = Data("\(jwtParts[0]).\(jwtParts[1])".utf8)
            for (idx, secret) in candidates.enumerated() {
                let key = SymmetricKey(data: Data(secret.utf8))
                let computed: Data = switch alg {
                case "HS256": Data(HMAC<SHA256>.authenticationCode(for: signingInput, using: key))
                case "HS384": Data(HMAC<SHA384>.authenticationCode(for: signingInput, using: key))
                default: Data(HMAC<SHA512>.authenticationCode(for: signingInput, using: key))
                }
                if computed == expectedSig {
                    let ms = Int(clock.duration(to: .now) / .milliseconds(1))
                    return VerifyResult(matched: true, algorithm: "JWT \(alg)", candidate: secret, checked: idx + 1, milliseconds: ms, explanation: "JWT signature verified with weak HMAC secret.")
                }
            }
            let ms = Int(clock.duration(to: .now) / .milliseconds(1))
            return VerifyResult(matched: false, algorithm: "JWT \(alg)", candidate: nil, checked: candidates.count, milliseconds: ms, explanation: "No match in \(candidates.count) local candidates.")
        }

        // 1b. bcrypt ($2a$/$2b$/$2y$)
        if target.hasPrefix("$2a$") || target.hasPrefix("$2b$") || target.hasPrefix("$2y$"), target.count >= 59 {
            let capped = Array(candidates.prefix(300))
            for (idx, cand) in capped.enumerated() {
                if Bcrypt.verify(password: cand, hash: target) {
                    let ms = Int(clock.duration(to: .now) / .milliseconds(1))
                    return VerifyResult(matched: true, algorithm: "bcrypt", candidate: cand, checked: idx + 1, milliseconds: ms, explanation: "Matched bcrypt Eksblowfish digest locally.")
                }
            }
            let ms = Int(clock.duration(to: .now) / .milliseconds(1))
            return VerifyResult(matched: false, algorithm: "bcrypt", candidate: nil, checked: capped.count, milliseconds: ms, explanation: "No match in \(capped.count) local candidates (use Multi-core Audit for larger wordlists).")
        }

        // 2. Django PBKDF2-SHA256: pbkdf2_sha256$iter$salt$b64
        if let m = target.firstMatch(of: #/^pbkdf2_sha256\$(\d+)\$([^$]+)\$([A-Za-z0-9+/=]+)$/#),
           let iter = Int(m.1), iter > 0, iter <= 2_000_000,
           let expected = Data(base64Encoded: String(m.3)) {
            let saltBytes = Data(String(m.2).utf8)
            let capped = Array(candidates.prefix(iter > 100_000 ? 150 : 2_000))
            for (idx, cand) in capped.enumerated() {
                if pbkdf2SHA256(password: cand, salt: saltBytes, iterations: iter, keyCount: expected.count) == expected {
                    let ms = Int(clock.duration(to: .now) / .milliseconds(1))
                    return VerifyResult(matched: true, algorithm: "Django PBKDF2-SHA256", candidate: cand, checked: idx + 1, milliseconds: ms, explanation: "Matched PBKDF2-SHA256 (\(iter) iterations).")
                }
            }
            let ms = Int(clock.duration(to: .now) / .milliseconds(1))
            return VerifyResult(matched: false, algorithm: "Django PBKDF2-SHA256", candidate: nil, checked: capped.count, milliseconds: ms, explanation: "No match in \(capped.count) local candidates.")
        }

        // 3. Werkzeug PBKDF2-SHA256: pbkdf2:sha256:iter$salt$hex
        if let m = target.firstMatch(of: /^pbkdf2:sha256:(\d+)\$([^$]+)\$([0-9a-fA-F]+)$/),
           let iter = Int(m.1), iter > 0, iter <= 2_000_000,
           let expected = hexToData(String(m.3)) {
            let saltBytes = Data(String(m.2).utf8)
            let capped = Array(candidates.prefix(iter > 100_000 ? 150 : 2_000))
            for (idx, cand) in capped.enumerated() {
                if pbkdf2SHA256(password: cand, salt: saltBytes, iterations: iter, keyCount: expected.count) == expected {
                    let ms = Int(clock.duration(to: .now) / .milliseconds(1))
                    return VerifyResult(matched: true, algorithm: "Werkzeug PBKDF2-SHA256", candidate: cand, checked: idx + 1, milliseconds: ms, explanation: "Matched Werkzeug PBKDF2-SHA256 (\(iter) iterations).")
                }
            }
            let ms = Int(clock.duration(to: .now) / .milliseconds(1))
            return VerifyResult(matched: false, algorithm: "Werkzeug PBKDF2-SHA256", candidate: nil, checked: capped.count, milliseconds: ms, explanation: "No match in \(capped.count) local candidates.")
        }

        // 4. MySQL 4.1+ (*40HEX)
        if target.count == 41, target.hasPrefix("*"), let expected = hexToData(String(target.dropFirst())) {
            for (idx, cand) in candidates.enumerated() {
                let first = Data(Insecure.SHA1.hash(data: Data(cand.utf8)))
                let second = Data(Insecure.SHA1.hash(data: first))
                if second == expected {
                    let ms = Int(clock.duration(to: .now) / .milliseconds(1))
                    return VerifyResult(matched: true, algorithm: "MySQL 4.1+ (*SHA1)", candidate: cand, checked: idx + 1, milliseconds: ms, explanation: "Matched unsalted double SHA-1 MySQL digest.")
                }
            }
            let ms = Int(clock.duration(to: .now) / .milliseconds(1))
            return VerifyResult(matched: false, algorithm: "MySQL 4.1+", candidate: nil, checked: candidates.count, milliseconds: ms, explanation: "No match in \(candidates.count) local candidates.")
        }

        // 5. pwdump user:rid:lm:ntlm::: -> extract NTLM field
        var hexTarget = target
        let parts = target.split(separator: ":", omittingEmptySubsequences: false)
        if parts.count >= 4, parts[3].count == 32, parts[3].allSatisfy(\.isHexDigit) {
            hexTarget = String(parts[3])
        }

        // 6. Raw / Salted Hex Digests (128, 160, 256, 384, 512 bits)
        guard let expected = hexToData(hexTarget), [16, 20, 32, 48, 64].contains(expected.count) else {
            return VerifyResult(
                matched: false, algorithm: "Unsupported offline verifier",
                candidate: nil, checked: 0, milliseconds: 0,
                explanation: "Offline candidate verification supports bcrypt ($2a/$2b/$2y), JWT (HS256/384/512), MD5, NTLM, SHA-1, MySQL 4.1+, SHA-256/384/512 (raw, salted or HMAC) and PBKDF2-SHA256."
            )
        }

        let saltData = Data(salt.utf8)
        for (idx, cand) in candidates.enumerated() {
            let candData = Data(cand.utf8)
            switch expected.count {
            case 16: // MD5 or NTLM
                if Data(Insecure.MD5.hash(data: candData)) == expected {
                    return VerifyResult(matched: true, algorithm: "MD5", candidate: cand, checked: idx + 1, milliseconds: Int(clock.duration(to: .now) / .milliseconds(1)), explanation: "Matched unsalted MD5 digest.")
                }
                if MD4.ntlm(cand) == expected {
                    return VerifyResult(matched: true, algorithm: "NTLM", candidate: cand, checked: idx + 1, milliseconds: Int(clock.duration(to: .now) / .milliseconds(1)), explanation: "Matched unsalted Windows NTLM (MD4 UTF-16LE) digest.")
                }
                if !saltData.isEmpty {
                    if Data(Insecure.MD5.hash(data: candData + saltData)) == expected {
                        return VerifyResult(matched: true, algorithm: "MD5(pass + salt)", candidate: cand, checked: idx + 1, milliseconds: Int(clock.duration(to: .now) / .milliseconds(1)), explanation: "Matched salted MD5(password + salt).")
                    }
                    if Data(Insecure.MD5.hash(data: saltData + candData)) == expected {
                        return VerifyResult(matched: true, algorithm: "MD5(salt + pass)", candidate: cand, checked: idx + 1, milliseconds: Int(clock.duration(to: .now) / .milliseconds(1)), explanation: "Matched salted MD5(salt + password).")
                    }
                }
            case 20: // SHA-1
                if Data(Insecure.SHA1.hash(data: candData)) == expected {
                    return VerifyResult(matched: true, algorithm: "SHA-1", candidate: cand, checked: idx + 1, milliseconds: Int(clock.duration(to: .now) / .milliseconds(1)), explanation: "Matched unsalted SHA-1 digest.")
                }
                if !saltData.isEmpty {
                    if Data(Insecure.SHA1.hash(data: candData + saltData)) == expected {
                        return VerifyResult(matched: true, algorithm: "SHA-1(pass + salt)", candidate: cand, checked: idx + 1, milliseconds: Int(clock.duration(to: .now) / .milliseconds(1)), explanation: "Matched SHA-1(password + salt).")
                    }
                    if Data(Insecure.SHA1.hash(data: saltData + candData)) == expected {
                        return VerifyResult(matched: true, algorithm: "SHA-1(salt + pass)", candidate: cand, checked: idx + 1, milliseconds: Int(clock.duration(to: .now) / .milliseconds(1)), explanation: "Matched SHA-1(salt + password).")
                    }
                }
            case 32: // SHA-256
                if Data(SHA256.hash(data: candData)) == expected {
                    return VerifyResult(matched: true, algorithm: "SHA-256", candidate: cand, checked: idx + 1, milliseconds: Int(clock.duration(to: .now) / .milliseconds(1)), explanation: "Matched unsalted SHA-256 digest.")
                }
                if !saltData.isEmpty {
                    if Data(SHA256.hash(data: candData + saltData)) == expected {
                        return VerifyResult(matched: true, algorithm: "SHA-256(pass + salt)", candidate: cand, checked: idx + 1, milliseconds: Int(clock.duration(to: .now) / .milliseconds(1)), explanation: "Matched SHA-256(password + salt).")
                    }
                    if Data(SHA256.hash(data: saltData + candData)) == expected {
                        return VerifyResult(matched: true, algorithm: "SHA-256(salt + pass)", candidate: cand, checked: idx + 1, milliseconds: Int(clock.duration(to: .now) / .milliseconds(1)), explanation: "Matched SHA-256(salt + password).")
                    }
                    if Data(HMAC<SHA256>.authenticationCode(for: candData, using: SymmetricKey(data: saltData))) == expected {
                        return VerifyResult(matched: true, algorithm: "HMAC-SHA256", candidate: cand, checked: idx + 1, milliseconds: Int(clock.duration(to: .now) / .milliseconds(1)), explanation: "Matched HMAC-SHA256 with the supplied key/salt.")
                    }
                }
            case 48: // SHA-384
                if Data(SHA384.hash(data: candData)) == expected {
                    return VerifyResult(matched: true, algorithm: "SHA-384", candidate: cand, checked: idx + 1, milliseconds: Int(clock.duration(to: .now) / .milliseconds(1)), explanation: "Matched unsalted SHA-384 digest.")
                }
            case 64: // SHA-512
                if Data(SHA512.hash(data: candData)) == expected {
                    return VerifyResult(matched: true, algorithm: "SHA-512", candidate: cand, checked: idx + 1, milliseconds: Int(clock.duration(to: .now) / .milliseconds(1)), explanation: "Matched unsalted SHA-512 digest.")
                }
                if !saltData.isEmpty {
                    if Data(SHA512.hash(data: candData + saltData)) == expected {
                        return VerifyResult(matched: true, algorithm: "SHA-512(pass + salt)", candidate: cand, checked: idx + 1, milliseconds: Int(clock.duration(to: .now) / .milliseconds(1)), explanation: "Matched SHA-512(password + salt).")
                    }
                    if Data(SHA512.hash(data: saltData + candData)) == expected {
                        return VerifyResult(matched: true, algorithm: "SHA-512(salt + pass)", candidate: cand, checked: idx + 1, milliseconds: Int(clock.duration(to: .now) / .milliseconds(1)), explanation: "Matched SHA-512(salt + password).")
                    }
                }
            default:
                break
            }
        }

        let ms = Int(clock.duration(to: .now) / .milliseconds(1))
        return VerifyResult(matched: false, algorithm: "\(expected.count * 8)-bit hex digest", candidate: nil, checked: candidates.count, milliseconds: ms, explanation: "No match in \(candidates.count) local candidates.")
    }

    // MARK: Compute Digests

    static func digests(of text: String, salt: String = "") -> [Decoder.Result] {
        guard !text.isEmpty, !text.contains("\n") else { return [] }
        let data = Data(text.utf8)
        let sha1First = Data(Insecure.SHA1.hash(data: data))
        let mysql = "*" + Insecure.SHA1.hash(data: sha1First).map { String(format: "%02X", $0) }.joined()
        var out = [
            Decoder.Result(name: "SHA-256", text: SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()),
            Decoder.Result(name: "SHA-512", text: SHA512.hash(data: data).map { String(format: "%02x", $0) }.joined()),
            Decoder.Result(name: "SHA-1", text: sha1First.map { String(format: "%02x", $0) }.joined()),
            Decoder.Result(name: "MD5", text: Insecure.MD5.hash(data: data).map { String(format: "%02x", $0) }.joined()),
            Decoder.Result(name: "NTLM (MD4 UTF-16LE)", text: MD4.ntlm(text).map { String(format: "%02x", $0) }.joined()),
            Decoder.Result(name: "MySQL 4.1+", text: mysql)
        ]
        if !salt.isEmpty {
            let saltData = Data(salt.utf8)
            let hmac = HMAC<SHA256>.authenticationCode(for: data, using: SymmetricKey(data: saltData)).map { String(format: "%02x", $0) }.joined()
            let salted = SHA256.hash(data: data + saltData).map { String(format: "%02x", $0) }.joined()
            let pbkdf2 = pbkdf2SHA256(password: text, salt: saltData, iterations: 600_000, keyCount: 32).base64EncodedString()
            out.insert(Decoder.Result(name: "PBKDF2-SHA256 (600k)", text: "pbkdf2_sha256$600000$\(salt)$\(pbkdf2)"), at: 0)
            out.insert(Decoder.Result(name: "HMAC-SHA256", text: hmac), at: 1)
            out.insert(Decoder.Result(name: "SHA-256(input + salt)", text: salted), at: 2)
        }
        return out
    }

    // MARK: Cryptographic Generator

    static func generate(length: Int = 20, includeSymbols: Bool = true) -> [GeneratedSecret] {
        let clamped = min(128, max(12, length))
        var rng = SystemRandomNumberGenerator()

        let lowers = Array("abcdefghijklmnopqrstuvwxyz")
        let uppers = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ")
        let digits = Array("0123456789")
        let symbols = Array("!@#$%^&*()-_=+[]{}:,.?")
        let pool = lowers + uppers + digits + (includeSymbols ? symbols : [])

        func pick<T>(_ array: [T]) -> T { array[Int.random(in: 0..<array.count, using: &rng)] }

        var passChars = [pick(lowers), pick(uppers), pick(digits)] + (includeSymbols ? [pick(symbols)] : [])
        while passChars.count < clamped { passChars.append(pick(pool)) }
        passChars.shuffle(using: &rng)
        let password = String(passChars)
        let passBits = Int((Double(clamped) * log2(Double(pool.count))).rounded())

        let cleanPool = Array("abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789")
        let unambiguous = String((0..<clamped).map { _ in pick(cleanPool) })
        let cleanBits = Int((Double(clamped) * log2(Double(cleanPool.count))).rounded())

        let words = (0..<5).map { _ in pick(wordBank) }
        let phrase = words.joined(separator: "-") + "-\(Int.random(in: 10...99, using: &rng))"
        let phraseBits = Int((5.0 * log2(Double(wordBank.count)) + log2(90.0)).rounded())

        var raw32 = [UInt8](repeating: 0, count: 32)
        for i in 0..<32 { raw32[i] = UInt8.random(in: 0...255, using: &rng) }
        let apiToken = Data(raw32).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
        let hexKey = raw32.map { String(format: "%02x", $0) }.joined()

        let prefix72 = String((0..<72).map { _ in pick(cleanPool) })
        let bcryptProbe = prefix72 + "!A_ vs _?B"

        return [
            GeneratedSecret(name: "Random password (\(clamped) chars)", value: password, entropyBits: passBits, note: "CSPRNG with guaranteed character classes"),
            GeneratedSecret(name: "Passphrase (5 words + digits)", value: phrase, entropyBits: phraseBits, note: "Easy to type while resisting GPU guessing"),
            GeneratedSecret(name: "Unambiguous (\(clamped) chars)", value: unambiguous, entropyBits: cleanBits, note: "Omits look-alike characters (0/O, 1/l/I)"),
            GeneratedSecret(name: "API token (Base64URL)", value: apiToken, entropyBits: 256, note: "256-bit cryptographic bearer secret"),
            GeneratedSecret(name: "Signing key (Hex)", value: hexKey, entropyBits: 256, note: "256-bit HMAC / AES-256 key"),
            GeneratedSecret(name: "72-byte bcrypt boundary prefix", value: prefix72 + "!extra", entropyBits: 410, note: "Test if changing characters past byte 72 still logs in")
        ]
        .filter { !$0.value.isEmpty || !bcryptProbe.isEmpty }
    }

    // MARK: Extract Auth Artifacts from Web Exchanges

    static func fromExchanges(_ exchanges: [Exchange]) -> [PasswordRecord] {
        var records: [PasswordRecord] = []
        var seenKeys = Set<String>()

        for ex in exchanges {
            let isHTTPS = ex.url.lowercased().hasPrefix("https://")

            // 1. Set-Cookie headers
            for header in ex.responseHeaders where header.name.caseInsensitiveCompare("Set-Cookie") == .orderedSame {
                let parts = header.value.split(separator: ";").map { $0.trimmingCharacters(in: .whitespaces) }
                guard let first = parts.first, let eq = first.firstIndex(of: "=") else { continue }
                let cookieName = String(first[..<eq])
                let cookieVal = String(first[first.index(after: eq)...])
                let key = "cookie:\(ex.host):\(cookieName)"
                guard seenKeys.insert(key).inserted else { continue }

                let attrs = parts.dropFirst().map { $0.lowercased() }
                let hasHttpOnly = attrs.contains("httponly")
                let hasSecure = attrs.contains("secure")
                let sameSite = attrs.first { $0.hasPrefix("samesite=") }?.split(separator: "=").last.map(String.init) ?? "unspecified"

                var notes: [String] = []
                if !hasHttpOnly { notes.append("Missing HttpOnly — JavaScript can read cookie '\(cookieName)' during XSS") }
                if !hasSecure { notes.append("Missing Secure — cookie '\(cookieName)' can leak over plain HTTP") }
                if sameSite == "none" && !hasSecure { notes.append("SameSite=None without Secure is rejected or unsafe") }
                if sameSite == "unspecified" { notes.append("SameSite attribute not specified (consider Lax or Strict)") }

                let valEntropy = BinaryAnalyzer.shannonEntropy(Data(cookieVal.utf8)) * Double(cookieVal.count)
                let looksLikeSession = cookieName.range(of: #"(?i)(?:sess|sid|token|auth|jwt|id)"#, options: .regularExpression) != nil
                if looksLikeSession && valEntropy < 64 {
                    notes.append("Session-like cookie value has low apparent entropy (~\(Int(valEntropy)) bits across \(cookieVal.count) chars)")
                }

                let verdict: PasswordRecord.Verdict = (!hasSecure || (!hasHttpOnly && looksLikeSession) || (looksLikeSession && valEntropy < 48)) ? .weak : (notes.isEmpty ? .strong : .warning)
                records.append(PasswordRecord(
                    date: ex.date, kind: .cookie, verdict: verdict,
                    title: "Cookie \(cookieName) on \(ex.host)",
                    summary: "HttpOnly: \(hasHttpOnly ? "yes" : "no"), Secure: \(hasSecure ? "yes" : "no"), SameSite: \(sameSite)",
                    details: [
                        Header(name: "Host", value: ex.host),
                        Header(name: "Cookie", value: cookieName),
                        Header(name: "Value length", value: "\(cookieVal.count) chars"),
                        Header(name: "HttpOnly", value: hasHttpOnly ? "Yes" : "Missing"),
                        Header(name: "Secure", value: hasSecure ? "Yes" : "Missing"),
                        Header(name: "SameSite", value: sameSite)
                    ],
                    notes: notes, sample: cookieVal
                ))
            }

            // 2. Authorization headers (Bearer JWT / Basic)
            for header in ex.requestHeaders where header.name.caseInsensitiveCompare("Authorization") == .orderedSame {
                let val = header.value.trimmingCharacters(in: .whitespaces)
                if val.lowercased().hasPrefix("bearer ") {
                    let token = String(val.dropFirst(7)).trimmingCharacters(in: .whitespaces)
                    let key = "bearer:\(ex.host):\(token.prefix(32))"
                    guard seenKeys.insert(key).inserted else { continue }
                    if token.hasPrefix("eyJ"), let jwtReport = auditJWT(token, matches: identify(token)) {
                        var rec = jwtReport.toRecord(sample: token)
                        rec.date = ex.date
                        rec.title = "\(rec.title) on \(ex.host)"
                        if !isHTTPS {
                            rec.verdict = .weak
                            rec.notes.insert("Bearer token sent over unencrypted HTTP to \(ex.host)", at: 0)
                        }
                        records.append(rec)
                    }
                } else if val.lowercased().hasPrefix("basic ") {
                    let key = "basic:\(ex.host)"
                    guard seenKeys.insert(key).inserted else { continue }
                    var notes = ["HTTP Basic sends static credentials on every request"]
                    if !isHTTPS { notes.insert("HTTP Basic credentials transmitted over cleartext HTTP!", at: 0) }
                    records.append(PasswordRecord(
                        date: ex.date, kind: .strength, verdict: isHTTPS ? .warning : .weak,
                        title: "HTTP Basic Auth on \(ex.host)",
                        summary: isHTTPS ? "Base64 credentials over HTTPS" : "Cleartext Base64 credentials over HTTP",
                        details: [Header(name: "Host", value: ex.host), Header(name: "Transport", value: isHTTPS ? "HTTPS" : "HTTP (cleartext)")],
                        notes: notes, sample: val
                    ))
                }
            }
        }
        return records
    }

    // MARK: Internal Crypto & Formatting Helpers

    static func pbkdf2SHA256(password: String, salt: Data, iterations: Int, keyCount: Int) -> Data {
        guard keyCount > 0, iterations > 0 else { return Data() }
        let passBytes = Array(password.utf8)
        let saltBytes = Array(salt)
        var derived = [UInt8](repeating: 0, count: keyCount)
        let status = CCKeyDerivationPBKDF(
            CCPBKDFAlgorithm(kCCPBKDF2),
            passBytes, passBytes.count,
            saltBytes, saltBytes.count,
            CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
            UInt32(iterations),
            &derived, derived.count
        )
        return status == kCCSuccess ? Data(derived) : Data()
    }

    private static func base64URLDecode(_ text: String) -> Data? {
        var clean = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/").filter { !$0.isWhitespace && $0 != "=" }
        clean += String(repeating: "=", count: (4 - clean.count % 4) % 4)
        return Data(base64Encoded: clean)
    }

    private static func hexToData(_ text: String) -> Data? {
        let chars = Array(text.filter { !$0.isWhitespace })
        guard chars.count >= 2, chars.count % 2 == 0, chars.allSatisfy({ $0.isASCII && $0.isHexDigit }) else { return nil }
        return Data(stride(from: 0, to: chars.count, by: 2).compactMap { UInt8(String(chars[$0...$0 + 1]), radix: 16) })
    }

    private static func sharedPrefix(_ items: [String]) -> String {
        guard var prefix = items.first else { return "" }
        for item in items.dropFirst() {
            prefix = String(zip(prefix, item).prefix { $0 == $1 }.map(\.0))
            if prefix.isEmpty { break }
        }
        return prefix
    }

    private static func sharedSuffix(_ items: [String], droppingPrefix: Int) -> String {
        let trimmed = items.map { String($0.dropFirst(min($0.count, droppingPrefix)).reversed()) }
        return String(sharedPrefix(trimmed).reversed())
    }

    private static func formatCrackDuration(bits: Double, guessesPerSecond: Double) -> String {
        // Expected guesses is half the keyspace = 2^(bits - 1)
        let seconds = pow(2.0, max(0, bits - 1)) / guessesPerSecond
        if seconds < 1 { return "instant (< 1 s)" }
        if seconds < 60 { return "\(Int(seconds.rounded())) s" }
        if seconds < 3600 { return "\(Int((seconds / 60).rounded())) min" }
        if seconds < 86_400 { return "\(Int((seconds / 3600).rounded())) hours" }
        if seconds < 86_400 * 365 { return "\(Int((seconds / 86_400).rounded())) days" }
        let years = seconds / (86_400 * 365.25)
        if years < 1_000_000 { return "\(Int(years.rounded()).formatted()) years" }
        return "centuries+"
    }
}

// MARK: - Pure-Swift RFC 1320 MD4 (for Windows NTLM without deprecated C APIs)

nonisolated enum MD4 {
    static func ntlm(_ password: String) -> Data {
        var utf16LE: [UInt8] = []
        utf16LE.reserveCapacity(password.utf16.count * 2)
        for unit in password.utf16 {
            utf16LE.append(UInt8(truncatingIfNeeded: unit))
            utf16LE.append(UInt8(truncatingIfNeeded: unit >> 8))
        }
        return hash(Data(utf16LE))
    }

    static func hash(_ input: Data) -> Data {
        var msg = Array(input)
        let bitLen = UInt64(msg.count) * 8
        msg.append(0x80)
        while (msg.count % 64) != 56 { msg.append(0x00) }
        for shift in stride(from: 0, to: 64, by: 8) {
            msg.append(UInt8(truncatingIfNeeded: bitLen >> shift))
        }

        var a0: UInt32 = 0x6745_2301
        var b0: UInt32 = 0xEFCD_AB89
        var c0: UInt32 = 0x98BA_DCFE
        var d0: UInt32 = 0x1032_5476

        func rotl(_ x: UInt32, _ s: UInt32) -> UInt32 { (x << s) | (x >> (32 - s)) }

        for chunk in stride(from: 0, to: msg.count, by: 64) {
            var x = [UInt32](repeating: 0, count: 16)
            for i in 0..<16 {
                let base = chunk + i * 4
                x[i] = UInt32(msg[base]) | (UInt32(msg[base + 1]) << 8) | (UInt32(msg[base + 2]) << 16) | (UInt32(msg[base + 3]) << 24)
            }

            var a = a0, b = b0, c = c0, d = d0

            // Round 1
            let r1: [(Int, UInt32)] = [(0, 3), (1, 7), (2, 11), (3, 19), (4, 3), (5, 7), (6, 11), (7, 19), (8, 3), (9, 7), (10, 11), (11, 19), (12, 3), (13, 7), (14, 11), (15, 19)]
            for (k, s) in r1 {
                let f = (b & c) | (~b & d)
                a = rotl(a &+ f &+ x[k], s)
                (a, b, c, d) = (d, a, b, c)
            }

            // Round 2
            let r2Order = [0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15]
            let r2Shift: [UInt32] = [3, 5, 9, 13]
            for (step, k) in r2Order.enumerated() {
                let g = (b & c) | (b & d) | (c & d)
                let t = rotl(a &+ g &+ x[k] &+ 0x5A82_7999, r2Shift[step % 4])
                a = t
                (a, b, c, d) = (d, a, b, c)
            }

            // Round 3
            let r3Order = [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15]
            let r3Shift: [UInt32] = [3, 9, 11, 15]
            for (step, k) in r3Order.enumerated() {
                let h = b ^ c ^ d
                let t = rotl(a &+ h &+ x[k] &+ 0x6ED9_EBA1, r3Shift[step % 4])
                a = t
                (a, b, c, d) = (d, a, b, c)
            }

            a0 &+= a; b0 &+= b; c0 &+= c; d0 &+= d
        }

        var out = Data(capacity: 16)
        for word in [a0, b0, c0, d0] {
            out.append(UInt8(truncatingIfNeeded: word))
            out.append(UInt8(truncatingIfNeeded: word >> 8))
            out.append(UInt8(truncatingIfNeeded: word >> 16))
            out.append(UInt8(truncatingIfNeeded: word >> 24))
        }
        return out
    }
}

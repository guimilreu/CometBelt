import CryptoKit
import Darwin
import Foundation
import Network
import Security
import Synchronization

nonisolated enum NetKind: String, Codable, CaseIterable, Sendable {
    case tls, tcp, dns, capture

    var label: String {
        switch self {
        case .tls: "TLS"
        case .tcp: "TCP"
        case .dns: "DNS"
        case .capture: "PCAP"
        }
    }
}

nonisolated struct CertificateInfo: Codable, Equatable, Sendable {
    var subject: String
    var issuer: String
    var altNames: [String] = []
    var validFrom: Date?
    var validUntil: Date?
    var sha256: String
    var keyAlgorithm: String
    var isTrusted: Bool
}

/// One network check or one captured conversation, kept inside the project scope.
nonisolated struct NetRecord: Codable, Identifiable, Equatable, Sendable {
    var id = UUID()
    var date = Date()
    var kind: NetKind
    var host: String
    var port: Int = 0
    var transport: String
    var status: String
    var isOpen: Bool
    var milliseconds: Int = 0
    var addresses: [String] = []
    var summary: String
    var details: [Header] = []
    var payload = ""
    var notes: [String] = []
    var certificate: CertificateInfo?
    var discoveredHosts: [String] = []

    var title: String { port > 0 ? "\(host):\(port)" : host }

    var reportText: String {
        var lines = ["\(kind.label) \(title) — \(status)"]
        if !transport.isEmpty { lines.append("Transport: \(transport)") }
        if !addresses.isEmpty { lines.append("Addresses: \(addresses.joined(separator: ", "))") }
        if !details.isEmpty { lines.append(details.text) }
        if !notes.isEmpty {
            lines.append("")
            lines += notes.map { "Note: \($0)" }
        }
        if !payload.isEmpty {
            lines.append("")
            lines.append(payload)
        }
        return lines.joined(separator: "\n")
    }
}

nonisolated enum NetError: LocalizedError, Equatable {
    case badTarget, badPort, badCapture, emptyInScope

    var errorDescription: String? {
        switch self {
        case .badTarget: "That is not a valid host or address"
        case .badPort: "Ports must be between 1 and 65535"
        case .badCapture: "That is not a PCAP or PCAPNG capture"
        case .emptyInScope: "Nothing in that capture is in scope"
        }
    }
}

/// DNS lookups, TCP service checks, TLS certificate inspection and PCAP/PCAPNG captures — strictly inside the scope.
nonisolated enum Net {
    static let maxPorts = 32, bannerLimit = 16_384

    struct Target: Equatable, Sendable {
        let host: String
        let ports: [Int]
    }

    static func parseTarget(_ raw: String, defaultPort: Int, extraPorts: String = "", scope: Scope) throws -> Target {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { throw NetError.badTarget }
        let host: String
        var primaryPort: Int?

        if trimmed.contains("://") {
            guard let parts = URLComponents(string: trimmed), parts.user == nil, parts.password == nil, let parsedHost = parts.host?.lowercased(), !parsedHost.isEmpty else {
                throw NetError.badTarget
            }
            host = parsedHost.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
            if let port = parts.port {
                guard (1...65535).contains(port) else { throw NetError.badPort }
                primaryPort = port
            } else if parts.scheme?.lowercased() == "https" {
                primaryPort = 443
            } else if parts.scheme?.lowercased() == "http" {
                primaryPort = 80
            }
        } else {
            guard !trimmed.contains("@") else { throw NetError.badTarget }
            let core = String(trimmed.prefix { !"/?#".contains($0) })
            if core.hasPrefix("[") {
                guard let close = core.firstIndex(of: "]") else { throw NetError.badTarget }
                host = String(core[core.index(after: core.startIndex)..<close]).lowercased()
                let rest = core[core.index(after: close)...]
                if rest.hasPrefix(":") {
                    guard let port = Int(rest.dropFirst()), (1...65535).contains(port) else { throw NetError.badPort }
                    primaryPort = port
                } else if !rest.isEmpty {
                    throw NetError.badTarget
                }
            } else if let colon = core.lastIndex(of: ":"), core.filter({ $0 == ":" }).count == 1 {
                host = String(core[..<colon]).lowercased()
                let portText = core[core.index(after: colon)...]
                guard let port = Int(portText), (1...65535).contains(port) else { throw NetError.badPort }
                primaryPort = port
            } else {
                host = core.lowercased()
            }
        }

        guard !host.isEmpty, !host.contains(where: \.isWhitespace) else { throw NetError.badTarget }
        guard scope.contains(host) else { throw SendError.outOfScope(host) }

        var ports: [Int] = []
        if defaultPort > 0 { ports.append(primaryPort ?? defaultPort) }
        if !extraPorts.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            ports = try parsePorts(extraPorts)
        }
        return Target(host: host, ports: ports)
    }

    static func parsePorts(_ text: String) throws -> [Int] {
        var seen = Set<Int>(), list: [Int] = []
        for token in text.split(whereSeparator: { $0 == "," || $0.isWhitespace }) {
            if let dash = token.firstIndex(of: "-"), dash != token.startIndex {
                guard let low = Int(token[..<dash]), let high = Int(token[token.index(after: dash)...]),
                      (1...65535).contains(low), (1...65535).contains(high), low <= high else { throw NetError.badPort }
                for port in low...min(high, low + maxPorts) where seen.insert(port).inserted {
                    list.append(port)
                    if list.count >= maxPorts { return list }
                }
            } else {
                guard let port = Int(token), (1...65535).contains(port) else { throw NetError.badPort }
                if seen.insert(port).inserted { list.append(port) }
                if list.count >= maxPorts { return list }
            }
        }
        guard !list.isEmpty else { throw NetError.badPort }
        return list
    }

    // MARK: DNS

    @concurrent static func lookupDNS(host: String, scope: Scope) async throws -> NetRecord {
        let target = try parseTarget(host, defaultPort: 0, scope: scope)
        let started = Date(), clock = ContinuousClock.now
        var hints = addrinfo()
        hints.ai_socktype = SOCK_STREAM
        hints.ai_family = AF_UNSPEC
        hints.ai_flags = AI_CANONNAME

        var pointer: UnsafeMutablePointer<addrinfo>?
        let status = getaddrinfo(target.host, nil, &hints, &pointer)
        let elapsed = Int(clock.duration(to: .now) / .milliseconds(1))
        defer { if let pointer { freeaddrinfo(pointer) } }

        guard status == 0, let first = pointer else {
            let reason = String(cString: gai_strerror(status))
            return NetRecord(
                date: started, kind: .dns, host: target.host, port: 0, transport: "DNS",
                status: "Not resolved", isOpen: false, milliseconds: elapsed,
                summary: reason, details: [Header(name: "Lookup", value: reason)]
            )
        }

        var v4: [String] = [], v6: [String] = [], canonical = ""
        if let cname = first.pointee.ai_canonname {
            let text = String(cString: cname).lowercased()
            if !text.isEmpty, text != target.host { canonical = text }
        }

        var cursor: UnsafeMutablePointer<addrinfo>? = first
        while let info = cursor {
            if let addr = info.pointee.ai_addr {
                if info.pointee.ai_family == AF_INET {
                    var sin = addr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
                    var buffer = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                    if inet_ntop(AF_INET, &sin.sin_addr, &buffer, socklen_t(INET_ADDRSTRLEN)) != nil {
                        let ip = String(decoding: buffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
                        if !v4.contains(ip) { v4.append(ip) }
                    }
                } else if info.pointee.ai_family == AF_INET6 {
                    var sin6 = addr.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { $0.pointee }
                    var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
                    if inet_ntop(AF_INET6, &sin6.sin6_addr, &buffer, socklen_t(INET6_ADDRSTRLEN)) != nil {
                        let ip = String(decoding: buffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
                        if !v6.contains(ip) { v6.append(ip) }
                    }
                }
            }
            cursor = info.pointee.ai_next
        }

        var reverse = ""
        if let addr = first.pointee.ai_addr {
            var hostBuffer = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            if getnameinfo(addr, first.pointee.ai_addrlen, &hostBuffer, socklen_t(NI_MAXHOST), nil, 0, NI_NAMEREQD) == 0 {
                reverse = String(decoding: hostBuffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self).lowercased()
            }
        }

        let all = v4 + v6
        var details: [Header] = []
        if !canonical.isEmpty { details.append(Header(name: "Canonical name", value: canonical)) }
        v4.forEach { details.append(Header(name: "A (IPv4)", value: $0)) }
        v6.forEach { details.append(Header(name: "AAAA (IPv6)", value: $0)) }
        if !reverse.isEmpty { details.append(Header(name: "Reverse PTR", value: reverse)) }

        var discovered: [String] = []
        for candidate in [canonical, reverse] where !candidate.isEmpty && candidate != target.host && scope.contains(candidate) {
            if !discovered.contains(candidate) { discovered.append(candidate) }
        }

        var notes: [String] = []
        if all.contains(where: { isPrivateIP($0) }) {
            notes.append("Resolves to a loopback or private network address")
        }

        let countLabel = all.count == 1 ? "1 address" : "\(all.count) addresses"
        return NetRecord(
            date: started, kind: .dns, host: target.host, port: 0, transport: "DNS",
            status: countLabel, isOpen: !all.isEmpty, milliseconds: elapsed, addresses: all,
            summary: all.isEmpty ? "No A or AAAA addresses" : all.joined(separator: ", "),
            details: details, notes: notes, discoveredHosts: discovered
        )
    }

    // MARK: TCP

    @concurrent static func probeTCP(host: String, port: Int = 80, extraPorts: String = "", send payload: String = "", timeout: Double = 4.0, scope: Scope) async throws -> [NetRecord] {
        let target = try parseTarget(host, defaultPort: port, extraPorts: extraPorts, scope: scope)
        var records: [NetRecord] = []
        for targetPort in target.ports {
            records.append(await probeOneTCP(host: target.host, port: targetPort, payload: payload, timeout: timeout))
        }
        return records
    }

    private static func probeOneTCP(host: String, port: Int, payload: String, timeout: Double) async -> NetRecord {
        let started = Date(), clock = ContinuousClock.now
        let tcp = NWProtocolTCP.Options()
        tcp.connectionTimeout = max(1, Int(timeout.rounded(.up)))
        let parameters = NWParameters(tls: nil, tcp: tcp)
        guard let nwPort = NWEndpoint.Port(rawValue: UInt16(port)) else {
            return NetRecord(date: started, kind: .tcp, host: host, port: port, transport: "TCP", status: "Invalid port", isOpen: false, summary: "Invalid port")
        }
        let connection = NWConnection(host: NWEndpoint.Host(host), port: nwPort, using: parameters)
        let queue = DispatchQueue(label: "CometBelt.tcp.\(UUID().uuidString)")

        let connectResult = await waitConnection(connection, queue: queue, timeout: timeout)
        let elapsed = Int(clock.duration(to: .now) / .milliseconds(1))

        switch connectResult {
        case .failed(let message):
            connection.cancel()
            return NetRecord(
                date: started, kind: .tcp, host: host, port: port, transport: "TCP",
                status: message.lowercased().contains("timed out") ? "Timed out" : "Closed",
                isOpen: false, milliseconds: elapsed, summary: message,
                details: [Header(name: "Port", value: "\(port)"), Header(name: "State", value: message)]
            )
        case .ready:
            break
        }

        let remote = remoteAddress(of: connection)
        if !payload.isEmpty {
            let wire = wirePayload(payload, host: host)
            await sendBytes(wire, on: connection)
        }
        let bannerData = await readBanner(from: connection, timeout: min(1.2, max(0.35, timeout * 0.4)))
        connection.cancel()

        let service = serviceName(port: port, banner: bannerData)
        let formatted = formatPayload(bannerData)
        var details = [
            Header(name: "Port", value: "\(port)"),
            Header(name: "Service", value: service),
            Header(name: "Handshake", value: "\(elapsed) ms")
        ]
        if !remote.isEmpty { details.append(Header(name: "Remote", value: remote)) }
        if !bannerData.isEmpty { details.append(Header(name: "Received", value: "\(bannerData.count) B")) }

        var notes: [String] = []
        let firstLine = firstBannerLine(bannerData)
        if [21, 23, 80, 110, 143, 6379, 8080].contains(port) || firstLine.hasPrefix("HTTP/") || firstLine.hasPrefix("220 ") {
            notes.append("Service speaks cleartext TCP without TLS on port \(port)")
        }
        if formatted.range(of: #"(?i)(server:\s*\S+/\d|openssh[_/]\d|apache/\d|nginx/\d|werkzeug/\d|python/\d|redis_version)"#, options: .regularExpression) != nil {
            notes.append("Banner discloses software version details")
        }

        return NetRecord(
            date: started, kind: .tcp, host: host, port: port, transport: "TCP",
            status: "Open", isOpen: true, milliseconds: elapsed,
            addresses: remote.isEmpty ? [] : [remote],
            summary: firstLine.isEmpty ? "\(service) open" : firstLine,
            details: details, payload: formatted, notes: notes
        )
    }

    // MARK: TLS

    @concurrent static func inspectTLS(host: String, port: Int = 443, timeout: Double = 6.0, scope: Scope) async throws -> NetRecord {
        let target = try parseTarget(host, defaultPort: port, scope: scope)
        let targetPort = target.ports.first ?? 443
        let started = Date(), clock = ContinuousClock.now

        struct CapturedTrust: @unchecked Sendable {
            var trust: SecTrust?
            var isTrusted = false
            var trustError: String?
        }
        let captured = Mutex(CapturedTrust())
        let queue = DispatchQueue(label: "CometBelt.tls.\(UUID().uuidString)")

        let tcp = NWProtocolTCP.Options()
        tcp.connectionTimeout = max(1, Int(timeout.rounded(.up)))
        let tls = NWProtocolTLS.Options()
        sec_protocol_options_set_tls_server_name(tls.securityProtocolOptions, target.host)
        sec_protocol_options_set_verify_block(tls.securityProtocolOptions, { _, trustRef, complete in
            let trust = sec_trust_copy_ref(trustRef).takeRetainedValue()
            var cfError: CFError?
            let trusted = SecTrustEvaluateWithError(trust, &cfError)
            let message = (cfError as Error?)?.localizedDescription
            captured.withLock { state in
                state.trust = trust
                state.isTrusted = trusted
                state.trustError = message
            }
            // Complete the handshake so untrusted or expired lab certificates can still be inspected.
            complete(true)
        }, queue)

        let parameters = NWParameters(tls: tls, tcp: tcp)
        guard let nwPort = NWEndpoint.Port(rawValue: UInt16(targetPort)) else { throw NetError.badPort }
        let connection = NWConnection(host: NWEndpoint.Host(target.host), port: nwPort, using: parameters)

        let result = await waitConnection(connection, queue: queue, timeout: timeout)
        let elapsed = Int(clock.duration(to: .now) / .milliseconds(1))

        switch result {
        case .failed(let message):
            connection.cancel()
            return NetRecord(
                date: started, kind: .tls, host: target.host, port: targetPort, transport: "TLS",
                status: "Handshake failed", isOpen: false, milliseconds: elapsed,
                summary: message, details: [Header(name: "Error", value: message)]
            )
        case .ready:
            break
        }

        let remote = remoteAddress(of: connection)
        var tlsVersion = "TLS"
        var cipherName = "Unknown"
        var alpn = ""

        if let meta = connection.metadata(definition: NWProtocolTLS.definition) as? NWProtocolTLS.Metadata {
            let sec = meta.securityProtocolMetadata
            tlsVersion = formatTLSVersion(sec_protocol_metadata_get_negotiated_tls_protocol_version(sec))
            cipherName = formatCipher(sec_protocol_metadata_get_negotiated_tls_ciphersuite(sec))
            if let proto = sec_protocol_metadata_get_negotiated_protocol(sec) {
                alpn = String(cString: proto)
            }
        }
        connection.cancel()

        let trustSnapshot = captured.withLock { $0 }
        var certInfo: CertificateInfo?
        var details = [
            Header(name: "Protocol", value: tlsVersion),
            Header(name: "Cipher", value: cipherName)
        ]
        if !alpn.isEmpty { details.append(Header(name: "ALPN", value: alpn)) }
        if !remote.isEmpty { details.append(Header(name: "Remote", value: remote)) }

        var notes: [String] = []
        var discovered: [String] = []
        var payloadLines: [String] = []

        if tlsVersion == "TLS 1.0" || tlsVersion == "TLS 1.1" {
            notes.append("\(tlsVersion) is deprecated and should be disabled")
        }

        if let trust = trustSnapshot.trust,
           let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate],
           let leaf = chain.first {
            let der = SecCertificateCopyData(leaf) as Data
            let sha256 = SHA256.hash(data: der).map { String(format: "%02x", $0) }.joined()
            let parsed = CertDER.parse(der)
            let subject = parsed.subject.isEmpty ? ((SecCertificateCopySubjectSummary(leaf) as String?) ?? target.host) : parsed.subject
            let issuer = parsed.issuer.isEmpty ? "Unknown issuer" : parsed.issuer
            let keyText = describeKey(of: leaf)

            let info = CertificateInfo(
                subject: subject, issuer: issuer, altNames: parsed.altNames,
                validFrom: parsed.notBefore, validUntil: parsed.notAfter,
                sha256: sha256, keyAlgorithm: keyText, isTrusted: trustSnapshot.isTrusted
            )
            certInfo = info

            details.append(Header(name: "Subject", value: subject))
            details.append(Header(name: "Issuer", value: issuer))
            if !keyText.isEmpty { details.append(Header(name: "Public key", value: keyText)) }
            if let from = parsed.notBefore { details.append(Header(name: "Valid from", value: from.formatted(.iso8601))) }
            if let until = parsed.notAfter {
                details.append(Header(name: "Valid until", value: until.formatted(.iso8601)))
                let days = Int(until.timeIntervalSince(started) / 86_400)
                if until < started {
                    notes.append("Certificate expired on \(until.formatted(date: .abbreviated, time: .omitted))")
                } else if days <= 14 {
                    notes.append("Certificate expires in \(days) \(days == 1 ? "day" : "days")")
                }
            }
            if !parsed.altNames.isEmpty {
                details.append(Header(name: "Alt names", value: parsed.altNames.joined(separator: ", ")))
            }
            details.append(Header(name: "Chain length", value: "\(chain.count)"))
            details.append(Header(name: "SHA-256", value: sha256))

            if !trustSnapshot.isTrusted {
                notes.append(trustSnapshot.trustError ?? "Certificate chain is not trusted by macOS")
            }
            if !parsed.altNames.isEmpty, !matchesHostname(target.host, altNames: parsed.altNames) {
                notes.append("Host \(target.host) does not match certificate Subject Alternative Names")
            }

            for san in parsed.altNames {
                let clean = san.hasPrefix("*.") ? String(san.dropFirst(2)) : san
                if clean != target.host, scope.contains(clean), !discovered.contains(clean) {
                    discovered.append(clean)
                }
            }
            if !discovered.isEmpty {
                notes.append("Certificate lists \(discovered.count) other in-scope \(discovered.count == 1 ? "host" : "hosts")")
            }

            for (index, cert) in chain.enumerated() {
                let itemDER = SecCertificateCopyData(cert) as Data
                let itemParsed = CertDER.parse(itemDER)
                let title = itemParsed.subject.isEmpty ? ((SecCertificateCopySubjectSummary(cert) as String?) ?? "Certificate \(index + 1)") : itemParsed.subject
                payloadLines.append("[\(index)] \(title)")
                if !itemParsed.issuer.isEmpty { payloadLines.append("    Issuer: \(itemParsed.issuer)") }
                if let until = itemParsed.notAfter { payloadLines.append("    Expires: \(until.formatted(.iso8601))") }
            }
        }

        let status = trustSnapshot.isTrusted ? "Trusted" : "Untrusted"
        let summarySubject = certInfo?.subject ?? target.host
        return NetRecord(
            date: started, kind: .tls, host: target.host, port: targetPort, transport: tlsVersion,
            status: status, isOpen: true, milliseconds: elapsed,
            addresses: remote.isEmpty ? [] : [remote],
            summary: "\(tlsVersion) · \(summarySubject)",
            details: details, payload: payloadLines.joined(separator: "\n"),
            notes: notes, certificate: certInfo, discoveredHosts: discovered
        )
    }

    // MARK: Connection Helpers

    private enum ConnectOutcome: Sendable {
        case ready
        case failed(String)
    }

    private static func waitConnection(_ connection: NWConnection, queue: DispatchQueue, timeout: Double) async -> ConnectOutcome {
        let finished = Mutex(false)
        return await withCheckedContinuation { continuation in
            @Sendable func finish(_ outcome: ConnectOutcome) {
                let shouldResume = finished.withLock { done -> Bool in
                    if done { return false }
                    done = true
                    return true
                }
                if shouldResume { continuation.resume(returning: outcome) }
            }

            connection.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    finish(.ready)
                case .failed(let error):
                    finish(.failed(error.localizedDescription))
                case .waiting(let error):
                    finish(.failed(error.localizedDescription))
                case .cancelled:
                    finish(.failed("Connection cancelled"))
                default:
                    break
                }
            }
            connection.start(queue: queue)
            queue.asyncAfter(deadline: .now() + timeout) {
                finish(.failed("Connection timed out"))
            }
        }
    }

    private static func sendBytes(_ data: Data, on connection: NWConnection) async {
        await withCheckedContinuation { (done: CheckedContinuation<Void, Never>) in
            connection.send(content: data, completion: .contentProcessed { _ in done.resume() })
        }
    }

    private static func readBanner(from connection: NWConnection, timeout: Double) async -> Data {
        let finished = Mutex(false)
        return await withCheckedContinuation { continuation in
            @Sendable func finish(_ data: Data) {
                let shouldResume = finished.withLock { done -> Bool in
                    if done { return false }
                    done = true
                    return true
                }
                if shouldResume { continuation.resume(returning: data) }
            }

            connection.receive(minimumIncompleteLength: 1, maximumLength: bannerLimit) { data, _, _, _ in
                finish(data ?? Data())
            }
            DispatchQueue.global().asyncAfter(deadline: .now() + timeout) {
                finish(Data())
            }
        }
    }

    private static func remoteAddress(of connection: NWConnection) -> String {
        guard case .hostPort(let host, let port) = connection.currentPath?.remoteEndpoint else { return "" }
        let text = "\(host)"
        let clean = text.split(separator: "%", maxSplits: 1).first.map(String.init) ?? text
        return clean.contains(":") ? "[\(clean)]:\(port.rawValue)" : "\(clean):\(port.rawValue)"
    }

    private static func wirePayload(_ text: String, host: String) -> Data {
        let expanded = text.replacingOccurrences(of: "\\r\\n", with: "\r\n").replacingOccurrences(of: "\\n", with: "\n")
        let normalized = expanded.replacingOccurrences(of: "\r\n", with: "\n")
        let verbs = ["GET ", "HEAD ", "POST ", "PUT ", "OPTIONS ", "DELETE ", "PATCH "]
        if verbs.contains(where: { normalized.uppercased().hasPrefix($0) }) {
            var lines = normalized.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
            if !lines.contains(where: { $0.lowercased().hasPrefix("host:") }) {
                lines.insert("Host: \(host)", at: min(1, lines.count))
            }
            while lines.last?.isEmpty == true { lines.removeLast() }
            return Data((lines.joined(separator: "\r\n") + "\r\n\r\n").utf8)
        }
        return Data(expanded.utf8)
    }

    static func formatPayload(_ data: Data) -> String {
        guard !data.isEmpty else { return "" }
        if let text = String(data: data, encoding: .utf8),
           !text.unicodeScalars.contains(where: { $0.properties.generalCategory == .control && !"\r\n\t".unicodeScalars.contains($0) }) {
            return String(text.prefix(4000)).trimmingCharacters(in: .newlines)
        }
        return hexDump(data, limit: 512)
    }

    static func hexDump(_ data: Data, baseOffset: Int = 0, limit: Int = 512) -> String {
        let slice = Array(data.prefix(limit))
        return stride(from: 0, to: slice.count, by: 16).map { row in
            let chunk = slice[row..<min(row + 16, slice.count)]
            let hex = chunk.map { String(format: "%02x", $0) }.joined(separator: " ").padding(toLength: 47, withPad: " ", startingAt: 0)
            let ascii = String(chunk.map { (0x20...0x7E).contains($0) ? Character(UnicodeScalar($0)) : "." })
            return String(format: "%04x  %@  |%@|", baseOffset + row, hex, ascii)
        }.joined(separator: "\n")
    }

    private static func firstBannerLine(_ data: Data) -> String {
        guard !data.isEmpty else { return "" }
        let text = String(decoding: data.prefix(240), as: UTF8.self)
        let first = text.split(whereSeparator: \.isNewline).first.map(String.init) ?? ""
        let printable = String(first.filter { $0 >= " " && $0 <= "~" }).trimmingCharacters(in: .whitespaces)
        return String(printable.prefix(120))
    }

    private static func serviceName(port: Int, banner: Data) -> String {
        let line = firstBannerLine(banner)
        if line.hasPrefix("SSH-") { return "SSH" }
        if line.hasPrefix("HTTP/") { return "HTTP" }
        if line.hasPrefix("220 ") { return port == 21 ? "FTP" : "SMTP" }
        if line.hasPrefix("+OK") { return "POP3" }
        if line.hasPrefix("* OK") { return "IMAP" }
        if line.hasPrefix("RFB ") { return "VNC" }
        return switch port {
        case 21: "FTP"
        case 22: "SSH"
        case 23: "Telnet"
        case 25, 587: "SMTP"
        case 53: "DNS"
        case 80, 8000, 8080, 8888: "HTTP"
        case 110: "POP3"
        case 143: "IMAP"
        case 443, 8443: "HTTPS"
        case 3306: "MySQL"
        case 5432: "PostgreSQL"
        case 6379: "Redis"
        case 27017: "MongoDB"
        default: "TCP/\(port)"
        }
    }

    private static func isPrivateIP(_ ip: String) -> Bool {
        ip == "127.0.0.1" || ip == "::1" || ip.hasPrefix("10.") || ip.hasPrefix("192.168.") || ip.hasPrefix("169.254.") || ip.hasPrefix("fe80:") || ip.hasPrefix("fc") || ip.hasPrefix("fd")
            || (ip.hasPrefix("172.") && ip.split(separator: ".").dropFirst().first.flatMap { Int($0) }.map { (16...31).contains($0) } == true)
    }

    private static func matchesHostname(_ host: String, altNames: [String]) -> Bool {
        let host = host.lowercased()
        return altNames.contains { entry in
            let pattern = entry.lowercased()
            if pattern.hasPrefix("*.") {
                let suffix = pattern.dropFirst(1) // ".example.com"
                guard host.hasSuffix(suffix), host.count > suffix.count else { return false }
                let label = host.dropLast(suffix.count)
                return !label.contains(".")
            }
            return host == pattern
        }
    }

    private static func describeKey(of certificate: SecCertificate) -> String {
        guard let key = SecCertificateCopyKey(certificate),
              let attrs = SecKeyCopyAttributes(key) as? [CFString: Any] else { return "" }
        let type = (attrs[kSecAttrKeyType] as? String) ?? ""
        let bits = (attrs[kSecAttrKeySizeInBits] as? Int) ?? 0
        let algo: String
        if type == (kSecAttrKeyTypeRSA as String) {
            algo = "RSA"
        } else if type == (kSecAttrKeyTypeECSECPrimeRandom as String) || type == (kSecAttrKeyTypeEC as String) {
            algo = "ECDSA"
        } else {
            algo = "Key"
        }
        return bits > 0 ? "\(algo) \(bits)-bit" : algo
    }

    private static func formatTLSVersion(_ version: tls_protocol_version_t) -> String {
        switch version {
        case .TLSv10: "TLS 1.0"
        case .TLSv11: "TLS 1.1"
        case .TLSv12: "TLS 1.2"
        case .TLSv13: "TLS 1.3"
        case .DTLSv10: "DTLS 1.0"
        case .DTLSv12: "DTLS 1.2"
        default: "TLS"
        }
    }

    private static func formatCipher(_ suite: tls_ciphersuite_t) -> String {
        switch suite {
        case .AES_128_GCM_SHA256: "TLS_AES_128_GCM_SHA256"
        case .AES_256_GCM_SHA384: "TLS_AES_256_GCM_SHA384"
        case .CHACHA20_POLY1305_SHA256: "TLS_CHACHA20_POLY1305_SHA256"
        case .ECDHE_ECDSA_WITH_AES_128_GCM_SHA256: "ECDHE_ECDSA_AES_128_GCM_SHA256"
        case .ECDHE_ECDSA_WITH_AES_256_GCM_SHA384: "ECDHE_ECDSA_AES_256_GCM_SHA384"
        case .ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256: "ECDHE_ECDSA_CHACHA20_POLY1305"
        case .ECDHE_RSA_WITH_AES_128_GCM_SHA256: "ECDHE_RSA_AES_128_GCM_SHA256"
        case .ECDHE_RSA_WITH_AES_256_GCM_SHA384: "ECDHE_RSA_AES_256_GCM_SHA384"
        case .ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256: "ECDHE_RSA_CHACHA20_POLY1305"
        case .RSA_WITH_AES_128_GCM_SHA256: "RSA_AES_128_GCM_SHA256"
        case .RSA_WITH_AES_256_GCM_SHA384: "RSA_AES_256_GCM_SHA384"
        default: String(format: "0x%04X", suite.rawValue)
        }
    }
}

// MARK: - Pure-Swift X.509 DER Reader

nonisolated enum CertDER {
    struct Parsed: Equatable, Sendable {
        var subject = ""
        var issuer = ""
        var notBefore: Date?
        var notAfter: Date?
        var altNames: [String] = []
    }

    private struct TLV {
        let tag: UInt8
        let value: ArraySlice<UInt8>
    }

    static func parse(_ data: Data) -> Parsed {
        let bytes = Array(data)[...]
        guard let cert = readTLV(bytes)?.value,
              let tbs = readTLV(cert)?.value else { return Parsed() }

        var items = children(of: tbs)
        guard !items.isEmpty else { return Parsed() }
        // Optional [0] EXPLICIT Version
        if items[0].tag == 0xA0 { items.removeFirst() }
        // serialNumber (0), signature (1), issuer (2), validity (3), subject (4), spki (5), extensions...
        guard items.count >= 5 else { return Parsed() }

        var out = Parsed()
        out.issuer = parseName(items[2].value)
        let validity = children(of: items[3].value)
        if validity.count >= 2 {
            out.notBefore = parseTime(validity[0])
            out.notAfter = parseTime(validity[1])
        }
        out.subject = parseName(items[4].value)

        for item in items.dropFirst(5) where item.tag == 0xA3 {
            guard let extSeq = readTLV(item.value)?.value else { continue }
            for ext in children(of: extSeq) {
                let parts = children(of: ext.value)
                guard parts.count >= 2, parts[0].tag == 0x06 else { continue }
                let oid = Array(parts[0].value)
                // 2.5.29.17 SubjectAltName = [0x55, 0x1D, 0x11]
                if oid == [0x55, 0x1D, 0x11], let octet = parts.last, octet.tag == 0x04,
                   let namesSeq = readTLV(octet.value)?.value {
                    for general in children(of: namesSeq) {
                        if general.tag == 0x82 { // dNSName
                            let dns = String(decoding: general.value, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
                            if !dns.isEmpty, !out.altNames.contains(dns) { out.altNames.append(dns) }
                        } else if general.tag == 0x87 { // iPAddress
                            let raw = Array(general.value)
                            if raw.count == 4 {
                                let ip = raw.map(String.init).joined(separator: ".")
                                if !out.altNames.contains(ip) { out.altNames.append(ip) }
                            } else if raw.count == 16 {
                                let ip = stride(from: 0, to: 16, by: 2).map { String(format: "%x", UInt16(raw[$0]) << 8 | UInt16(raw[$0 + 1])) }.joined(separator: ":")
                                if !out.altNames.contains(ip) { out.altNames.append(ip) }
                            }
                        }
                    }
                }
            }
        }
        return out
    }

    private static func parseName(_ bytes: ArraySlice<UInt8>) -> String {
        var cn = "", org = ""
        for rdn in children(of: bytes) {
            for attr in children(of: rdn.value) {
                let kv = children(of: attr.value)
                guard kv.count >= 2, kv[0].tag == 0x06 else { continue }
                let oid = Array(kv[0].value)
                let val = String(decoding: kv[1].value, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
                if oid == [0x55, 0x04, 0x03], !val.isEmpty { cn = val }
                if oid == [0x55, 0x04, 0x0A], !val.isEmpty { org = val }
            }
        }
        if !cn.isEmpty && !org.isEmpty && cn != org { return "\(cn) (\(org))" }
        return !cn.isEmpty ? cn : org
    }

    private static func parseTime(_ tlv: TLV) -> Date? {
        let raw = String(decoding: tlv.value, as: UTF8.self)
        let digits: String
        if tlv.tag == 0x17, raw.count >= 12 { // UTCTime YYMMDDHHMMSSZ
            let yy = Int(raw.prefix(2)) ?? 0
            digits = (yy >= 50 ? "19" : "20") + String(raw.prefix(12))
        } else if tlv.tag == 0x18, raw.count >= 14 { // GeneralizedTime YYYYMMDDHHMMSSZ
            digits = String(raw.prefix(14))
        } else {
            return nil
        }
        guard digits.count == 14,
              let year = Int(digits.prefix(4)),
              let month = Int(digits.dropFirst(4).prefix(2)),
              let day = Int(digits.dropFirst(6).prefix(2)),
              let hour = Int(digits.dropFirst(8).prefix(2)),
              let minute = Int(digits.dropFirst(10).prefix(2)),
              let second = Int(digits.dropFirst(12).prefix(2)) else { return nil }
        var comps = DateComponents()
        comps.calendar = Calendar(identifier: .gregorian)
        comps.timeZone = TimeZone(secondsFromGMT: 0)
        (comps.year, comps.month, comps.day, comps.hour, comps.minute, comps.second) = (year, month, day, hour, minute, second)
        return comps.date
    }

    private static func children(of bytes: ArraySlice<UInt8>) -> [TLV] {
        var list: [TLV] = [], cursor = bytes
        while !cursor.isEmpty, let (tlv, rest) = nextTLV(cursor) {
            list.append(tlv)
            cursor = rest
        }
        return list
    }

    private static func readTLV(_ bytes: ArraySlice<UInt8>) -> TLV? { nextTLV(bytes)?.0 }

    private static func nextTLV(_ bytes: ArraySlice<UInt8>) -> (TLV, ArraySlice<UInt8>)? {
        guard bytes.count >= 2 else { return nil }
        var idx = bytes.startIndex
        let tag = bytes[idx]
        idx += 1
        let firstLen = Int(bytes[idx])
        idx += 1
        let length: Int
        if firstLen & 0x80 == 0 {
            length = firstLen
        } else {
            let count = firstLen & 0x7F
            guard count > 0, count <= 4, idx + count <= bytes.endIndex else { return nil }
            var acc = 0
            for _ in 0..<count {
                acc = (acc << 8) | Int(bytes[idx])
                idx += 1
            }
            length = acc
        }
        guard length >= 0, idx + length <= bytes.endIndex else { return nil }
        let value = bytes[idx..<(idx + length)]
        let rest = bytes[(idx + length)...]
        return (TLV(tag: tag, value: value), rest)
    }
}

// MARK: - Pure-Swift PCAP & PCAPNG Reader

nonisolated enum Pcap {
    private struct RawPacket {
        let date: Date
        let linkType: UInt32
        let bytes: Data
    }

    private struct DecodedPacket {
        let date: Date
        let srcIP: String
        let dstIP: String
        let srcPort: Int
        let dstPort: Int
        let proto: String
        let tcpFlags: UInt8
        let payload: Data
        let dns: DNSMessage?
        let sni: String?
        let httpHost: String?
    }

    private struct DNSMessage {
        let isResponse: Bool
        let queries: [(name: String, type: String)]
        let answers: [(name: String, type: String, value: String)]
    }

    /// Reads PCAP and PCAPNG captures and returns only conversations and DNS lookups that belong to `scope`.
    static func read(_ data: Data, scope: Scope) throws -> [NetRecord] {
        guard data.count >= 24 else { throw NetError.badCapture }
        let magic = readU32LE(data, 0) ?? 0
        let rawPackets: [RawPacket]
        if magic == 0x0A0D0D0A {
            rawPackets = try readPCAPNG(data)
        } else if [0xA1B2C3D4, 0xA1B23C4D, 0xD4C3B2A1, 0x4D3CB2A1].contains(magic) {
            rawPackets = try readClassicPCAP(data, magic: magic)
        } else {
            throw NetError.badCapture
        }

        let decoded = rawPackets.prefix(25_000).compactMap(decodePacket)
        var ipToHost: [String: String] = [:]
        var endpointToHost: [String: String] = [:]

        for pkt in decoded {
            if let dns = pkt.dns {
                for ans in dns.answers where (ans.type == "A" || ans.type == "AAAA") && !ans.name.isEmpty {
                    ipToHost[ans.value.lowercased()] = ans.name.lowercased()
                }
            }
            if let sni = pkt.sni?.lowercased(), !sni.isEmpty {
                endpointToHost["\(pkt.dstIP):\(pkt.dstPort)"] = sni
                ipToHost[pkt.dstIP.lowercased()] = sni
            }
            if let host = pkt.httpHost?.lowercased(), !host.isEmpty {
                endpointToHost["\(pkt.dstIP):\(pkt.dstPort)"] = host
                ipToHost[pkt.dstIP.lowercased()] = host
            }
        }

        struct FlowKey: Hashable {
            let kind: String
            let host: String
            let port: Int
            let peer: String
        }
        struct FlowBucket {
            var first: Date
            var packets = 0
            var bytes = 0
            var proto: String
            var endpoints: [String] = []
            var payloads = Data()
            var dnsAnswers: [String] = []
            var dnsQueries: [String] = []
            var hasSYN = false, hasFIN = false, hasRST = false
            var sni: String?
        }

        var buckets: [FlowKey: FlowBucket] = [:]
        var order: [FlowKey] = []

        for pkt in decoded {
            if let dns = pkt.dns {
                let names = (dns.queries.map(\.name) + dns.answers.map(\.name)).map { $0.lowercased() }.filter { !$0.isEmpty }
                guard let inScopeName = names.first(where: { scope.contains($0) })
                        ?? (scope.contains(pkt.dstIP) ? pkt.dstIP : (scope.contains(pkt.srcIP) ? pkt.srcIP : nil)) else { continue }

                let key = FlowKey(kind: "DNS", host: inScopeName, port: 53, peer: "")
                if buckets[key] == nil {
                    order.append(key)
                    buckets[key] = FlowBucket(first: pkt.date, proto: "DNS")
                }
                buckets[key]!.packets += 1
                buckets[key]!.bytes += pkt.payload.count
                let endpoint = "\(pkt.srcIP) → \(pkt.dstIP)"
                if !buckets[key]!.endpoints.contains(endpoint) { buckets[key]!.endpoints.append(endpoint) }
                for q in dns.queries {
                    let item = "\(q.type) \(q.name)"
                    if !buckets[key]!.dnsQueries.contains(item) { buckets[key]!.dnsQueries.append(item) }
                }
                for a in dns.answers {
                    let item = "\(a.type) \(a.name) → \(a.value)"
                    if !buckets[key]!.dnsAnswers.contains(item) { buckets[key]!.dnsAnswers.append(item) }
                }
                continue
            }

            let candidateHosts = [
                pkt.sni?.lowercased(),
                pkt.httpHost?.lowercased(),
                endpointToHost["\(pkt.dstIP):\(pkt.dstPort)"],
                endpointToHost["\(pkt.srcIP):\(pkt.srcPort)"],
                ipToHost[pkt.dstIP.lowercased()],
                ipToHost[pkt.srcIP.lowercased()],
                pkt.dstIP.lowercased(),
                pkt.srcIP.lowercased()
            ].compactMap { $0 }

            guard let matchedHost = candidateHosts.first(where: { scope.contains($0) }) else { continue }

            let serverPort: Int
            let peerIP: String
            if pkt.srcPort > 0 && pkt.dstPort > 0 {
                if pkt.dstPort <= pkt.srcPort || pkt.sni != nil || pkt.httpHost != nil || endpointToHost["\(pkt.dstIP):\(pkt.dstPort)"] != nil {
                    serverPort = pkt.dstPort
                    peerIP = "\(pkt.srcIP) → \(pkt.dstIP):\(pkt.dstPort)"
                } else {
                    serverPort = pkt.srcPort
                    peerIP = "\(pkt.dstIP) → \(pkt.srcIP):\(pkt.srcPort)"
                }
            } else {
                serverPort = max(pkt.dstPort, pkt.srcPort)
                peerIP = "\(pkt.srcIP) → \(pkt.dstIP)"
            }

            let key = FlowKey(kind: pkt.proto, host: matchedHost, port: serverPort, peer: peerIP)
            if buckets[key] == nil {
                order.append(key)
                buckets[key] = FlowBucket(first: pkt.date, proto: pkt.proto)
            }
            buckets[key]!.packets += 1
            buckets[key]!.bytes += pkt.payload.count
            if !buckets[key]!.endpoints.contains(peerIP) { buckets[key]!.endpoints.append(peerIP) }
            if pkt.tcpFlags & 0x02 != 0 { buckets[key]!.hasSYN = true }
            if pkt.tcpFlags & 0x01 != 0 { buckets[key]!.hasFIN = true }
            if pkt.tcpFlags & 0x04 != 0 { buckets[key]!.hasRST = true }
            if let sni = pkt.sni, buckets[key]!.sni == nil { buckets[key]!.sni = sni }
            if buckets[key]!.payloads.count < 4096, !pkt.payload.isEmpty {
                let room = 4096 - buckets[key]!.payloads.count
                buckets[key]!.payloads.append(pkt.payload.prefix(room))
            }
        }

        let records: [NetRecord] = order.compactMap { key in
            guard let bucket = buckets[key] else { return nil }
            var details: [Header] = [
                Header(name: "Protocol", value: bucket.proto),
                Header(name: "Packets", value: "\(bucket.packets)"),
                Header(name: "Payload bytes", value: "\(bucket.bytes)")
            ]
            if let sni = bucket.sni { details.append(Header(name: "TLS SNI", value: sni)) }
            if bucket.proto == "TCP" {
                let flags = [bucket.hasSYN ? "SYN" : nil, bucket.hasFIN ? "FIN" : nil, bucket.hasRST ? "RST" : nil].compactMap { $0 }
                if !flags.isEmpty { details.append(Header(name: "TCP flags", value: flags.joined(separator: ", "))) }
            }
            for q in bucket.dnsQueries { details.append(Header(name: "DNS query", value: q)) }
            for a in bucket.dnsAnswers { details.append(Header(name: "DNS answer", value: a)) }

            var notes: [String] = []
            let asciiPayload = String(decoding: bucket.payloads, as: UTF8.self)
            if asciiPayload.range(of: #"(?im)^(authorization:\s*(?:basic|bearer)\s+\S+)"#, options: .regularExpression) != nil {
                notes.append("Cleartext HTTP Authorization header captured on the wire")
            }
            if asciiPayload.range(of: #"(?i)(?:password|passwd|api_?key|secret|token)\s*[=:]\s*\S+"#, options: .regularExpression) != nil,
               bucket.sni == nil {
                notes.append("Sensitive credential or token field transmitted without TLS")
            }
            if asciiPayload.hasPrefix("USER ") || asciiPayload.contains("\nPASS ") {
                notes.append("Cleartext FTP/POP3 login commands captured")
            }

            let summary: String
            let payloadText: String
            if bucket.proto == "DNS" {
                summary = bucket.dnsAnswers.first ?? bucket.dnsQueries.first ?? "DNS traffic"
                payloadText = (bucket.dnsQueries + bucket.dnsAnswers).joined(separator: "\n")
            } else if let sni = bucket.sni {
                summary = "TLS session (SNI \(sni)) · \(bucket.packets) \(bucket.packets == 1 ? "packet" : "packets")"
                payloadText = Net.hexDump(bucket.payloads, limit: 512)
            } else {
                let preview = asciiPayload.split(whereSeparator: \.isNewline).first.map { String($0.filter { $0 >= " " && $0 <= "~" }.prefix(90)) } ?? ""
                summary = preview.isEmpty ? "\(bucket.proto) · \(bucket.packets) \(bucket.packets == 1 ? "packet" : "packets"), \(bucket.bytes) B" : preview
                payloadText = Net.formatPayload(bucket.payloads)
            }

            return NetRecord(
                date: bucket.first, kind: .capture, host: key.host, port: key.port,
                transport: bucket.sni != nil ? "TLS/TCP" : bucket.proto,
                status: "\(bucket.packets) \(bucket.packets == 1 ? "pkt" : "pkts")",
                isOpen: true, milliseconds: 0, addresses: bucket.endpoints,
                summary: summary, details: details, payload: payloadText, notes: notes
            )
        }

        guard !records.isEmpty else { throw NetError.emptyInScope }
        return records
    }

    // MARK: PCAP File Formats

    private static func readClassicPCAP(_ data: Data, magic: UInt32) throws -> [RawPacket] {
        let little = (magic == 0xA1B2C3D4 || magic == 0xA1B23C4D)
        let nanos = (magic == 0xA1B23C4D || magic == 0x4D3CB2A1)
        func u32(_ offset: Int) -> UInt32? { little ? readU32LE(data, offset) : readU32BE(data, offset) }
        guard let linkType = u32(20) else { throw NetError.badCapture }
        var offset = 24, out: [RawPacket] = []
        while offset + 16 <= data.count {
            guard let sec = u32(offset), let sub = u32(offset + 4), let incl = u32(offset + 8) else { break }
            let length = Int(incl)
            offset += 16
            guard length >= 0, offset + length <= data.count else { break }
            let timestamp = Double(sec) + Double(sub) / (nanos ? 1_000_000_000 : 1_000_000)
            out.append(RawPacket(date: Date(timeIntervalSince1970: timestamp), linkType: linkType & 0xFFFF, bytes: data.subdata(in: offset..<(offset + length))))
            offset += length
        }
        return out
    }

    private static func readPCAPNG(_ data: Data) throws -> [RawPacket] {
        var offset = 0
        var little = true
        var interfaces: [(linkType: UInt32, unit: Double)] = []
        var out: [RawPacket] = []

        func u16(_ at: Int) -> UInt16? { little ? readU16LE(data, at) : readU16BE(data, at) }
        func u32(_ at: Int) -> UInt32? { little ? readU32LE(data, at) : readU32BE(data, at) }

        while offset + 12 <= data.count {
            guard let rawType = readU32LE(data, offset) else { break }
            if rawType == 0x0A0D0D0A {
                guard offset + 16 <= data.count, let bom = readU32LE(data, offset + 8) else { throw NetError.badCapture }
                if bom == 0x1A2B3C4D { little = true }
                else if bom == 0x4D3C2B1A { little = false }
                else { throw NetError.badCapture }
                interfaces.removeAll()
            }
            guard let blockType = u32(offset), let totalLen = u32(offset + 4) else { break }
            let blockLen = Int(totalLen)
            guard blockLen >= 12, offset + blockLen <= data.count else { break }

            if blockType == 0x00000001, blockLen >= 16 { // Interface Description Block
                let link = UInt32(u16(offset + 8) ?? 1)
                var unit = 1_000_000.0
                var opt = offset + 16
                while opt + 4 <= offset + blockLen - 4 {
                    guard let code = u16(opt), let len = u16(opt + 2) else { break }
                    if code == 0 { break }
                    if code == 9, len >= 1, opt + 4 < data.count { // if_tsresol
                        let resol = data[opt + 4]
                        if resol & 0x80 != 0 {
                            unit = pow(2.0, Double(resol & 0x7F))
                        } else {
                            unit = pow(10.0, Double(resol))
                        }
                    }
                    let padded = (Int(len) + 3) & ~3
                    opt += 4 + padded
                }
                interfaces.append((link, unit))
            } else if blockType == 0x00000006, blockLen >= 32 { // Enhanced Packet Block
                let iface = Int(u32(offset + 8) ?? 0)
                let tsHigh = UInt64(u32(offset + 12) ?? 0)
                let tsLow = UInt64(u32(offset + 16) ?? 0)
                let capLen = Int(u32(offset + 20) ?? 0)
                if capLen >= 0, offset + 28 + capLen <= offset + blockLen - 4 {
                    let meta = interfaces.indices.contains(iface) ? interfaces[iface] : (linkType: UInt32(1), unit: 1_000_000.0)
                    let ticks = (tsHigh << 32) | tsLow
                    let date = Date(timeIntervalSince1970: Double(ticks) / meta.unit)
                    out.append(RawPacket(date: date, linkType: meta.linkType, bytes: data.subdata(in: (offset + 28)..<(offset + 28 + capLen))))
                }
            } else if blockType == 0x00000003, blockLen >= 16 { // Simple Packet Block
                let capLen = blockLen - 16
                if capLen > 0 {
                    let link = interfaces.first?.linkType ?? 1
                    out.append(RawPacket(date: Date(), linkType: link, bytes: data.subdata(in: (offset + 12)..<(offset + 12 + capLen))))
                }
            }

            offset += (blockLen + 3) & ~3
        }
        return out
    }

    // MARK: Packet Decoders

    private static func decodePacket(_ raw: RawPacket) -> DecodedPacket? {
        let bytes = raw.bytes
        var ipStart = 0
        var ipVersion = 0

        switch raw.linkType {
        case 1: // Ethernet
            guard bytes.count >= 14, var etherType = readU16BE(bytes, 12) else { return nil }
            ipStart = 14
            if etherType == 0x8100 || etherType == 0x88A8 {
                guard bytes.count >= 18, let inner = readU16BE(bytes, 16) else { return nil }
                etherType = inner
                ipStart = 18
            }
            if etherType == 0x0800 { ipVersion = 4 }
            else if etherType == 0x86DD { ipVersion = 6 }
            else { return nil }
        case 0: // BSD Loopback (lo0)
            guard bytes.count > 4 else { return nil }
            let family = readU32LE(bytes, 0) ?? 0
            let familyBE = readU32BE(bytes, 0) ?? 0
            ipStart = 4
            if family == 2 || familyBE == 2 { ipVersion = 4 }
            else if [24, 28, 30].contains(family) || [24, 28, 30].contains(familyBE) { ipVersion = 6 }
            else { return nil }
        case 12, 101: // Raw IP
            guard !bytes.isEmpty else { return nil }
            ipStart = 0
            ipVersion = Int(bytes[0] >> 4)
        case 113: // Linux SLL
            guard bytes.count >= 16, let proto = readU16BE(bytes, 14) else { return nil }
            ipStart = 16
            ipVersion = proto == 0x0800 ? 4 : (proto == 0x86DD ? 6 : 0)
        default:
            return nil
        }

        var l4Start = 0
        var nextProto: UInt8 = 0
        let srcIP: String
        let dstIP: String

        if ipVersion == 4 {
            guard bytes.count >= ipStart + 20 else { return nil }
            let ihl = Int(bytes[ipStart] & 0x0F) * 4
            guard ihl >= 20, bytes.count >= ipStart + ihl else { return nil }
            let totalLen = Int(readU16BE(bytes, ipStart + 2) ?? 0)
            nextProto = bytes[ipStart + 9]
            srcIP = "\(bytes[ipStart + 12]).\(bytes[ipStart + 13]).\(bytes[ipStart + 14]).\(bytes[ipStart + 15])"
            dstIP = "\(bytes[ipStart + 16]).\(bytes[ipStart + 17]).\(bytes[ipStart + 18]).\(bytes[ipStart + 19])"
            l4Start = ipStart + ihl
            let ipEnd = totalLen >= ihl ? min(bytes.count, ipStart + totalLen) : bytes.count
            return decodeTransport(bytes: bytes.prefix(ipEnd), l4Start: l4Start, proto: nextProto, srcIP: srcIP, dstIP: dstIP, date: raw.date)
        } else if ipVersion == 6 {
            guard bytes.count >= ipStart + 40 else { return nil }
            nextProto = bytes[ipStart + 6]
            let payloadLen = Int(readU16BE(bytes, ipStart + 4) ?? 0)
            srcIP = formatIPv6(bytes, ipStart + 8)
            dstIP = formatIPv6(bytes, ipStart + 24)
            l4Start = ipStart + 40
            let ipEnd = min(bytes.count, l4Start + payloadLen)
            return decodeTransport(bytes: bytes.prefix(ipEnd), l4Start: l4Start, proto: nextProto, srcIP: srcIP, dstIP: dstIP, date: raw.date)
        }
        return nil
    }

    private static func decodeTransport(bytes: Data, l4Start: Int, proto: UInt8, srcIP: String, dstIP: String, date: Date) -> DecodedPacket? {
        switch proto {
        case 6: // TCP
            guard bytes.count >= l4Start + 20 else { return nil }
            let srcPort = Int(readU16BE(bytes, l4Start) ?? 0)
            let dstPort = Int(readU16BE(bytes, l4Start + 2) ?? 0)
            let dataOffset = Int(bytes[l4Start + 12] >> 4) * 4
            let flags = bytes[l4Start + 13]
            guard dataOffset >= 20, bytes.count >= l4Start + dataOffset else { return nil }
            let payload = bytes.subdata(in: (l4Start + dataOffset)..<bytes.count)
            let sni = parseClientHelloSNI(payload)
            let httpHost = parseHTTPHost(payload)
            var dns: DNSMessage?
            if (srcPort == 53 || dstPort == 53), payload.count > 14, let dnsLen = readU16BE(payload, 0), Int(dnsLen) <= payload.count - 2 {
                dns = parseDNS(payload.subdata(in: 2..<(2 + Int(dnsLen))))
            }
            return DecodedPacket(date: date, srcIP: srcIP, dstIP: dstIP, srcPort: srcPort, dstPort: dstPort, proto: "TCP", tcpFlags: flags, payload: payload, dns: dns, sni: sni, httpHost: httpHost)
        case 17: // UDP
            guard bytes.count >= l4Start + 8 else { return nil }
            let srcPort = Int(readU16BE(bytes, l4Start) ?? 0)
            let dstPort = Int(readU16BE(bytes, l4Start + 2) ?? 0)
            let payload = bytes.subdata(in: (l4Start + 8)..<bytes.count)
            let dns = (srcPort == 53 || dstPort == 53) ? parseDNS(payload) : nil
            return DecodedPacket(date: date, srcIP: srcIP, dstIP: dstIP, srcPort: srcPort, dstPort: dstPort, proto: "UDP", tcpFlags: 0, payload: payload, dns: dns, sni: nil, httpHost: nil)
        case 1, 58: // ICMP / ICMPv6
            guard bytes.count >= l4Start + 4 else { return nil }
            let payload = bytes.subdata(in: l4Start..<bytes.count)
            return DecodedPacket(date: date, srcIP: srcIP, dstIP: dstIP, srcPort: 0, dstPort: 0, proto: proto == 1 ? "ICMP" : "ICMPv6", tcpFlags: 0, payload: payload, dns: nil, sni: nil, httpHost: nil)
        default:
            return nil
        }
    }

    private static func parseClientHelloSNI(_ data: Data) -> String? {
        // TLS Record: ContentType 0x16 (Handshake), Version 2B, Length 2B, HandshakeType 0x01 (ClientHello)
        guard data.count > 43, data[0] == 0x16, data[5] == 0x01 else { return nil }
        var pos = 43 // 5 record + 4 handshake + 2 client_version + 32 random
        guard pos < data.count else { return nil }
        let sessionIDLen = Int(data[pos])
        pos += 1 + sessionIDLen
        guard pos + 2 <= data.count, let suitesLen = readU16BE(data, pos) else { return nil }
        pos += 2 + Int(suitesLen)
        guard pos + 1 <= data.count else { return nil }
        let compLen = Int(data[pos])
        pos += 1 + compLen
        guard pos + 2 <= data.count, let extTotal = readU16BE(data, pos) else { return nil }
        pos += 2
        let end = min(data.count, pos + Int(extTotal))
        while pos + 4 <= end {
            guard let extType = readU16BE(data, pos), let extLen = readU16BE(data, pos + 2) else { return nil }
            pos += 4
            guard pos + Int(extLen) <= end else { return nil }
            if extType == 0x0000, extLen >= 5 { // server_name
                var inner = pos + 2
                let innerEnd = pos + Int(extLen)
                while inner + 3 <= innerEnd {
                    let nameType = data[inner]
                    guard let nameLen = readU16BE(data, inner + 1) else { break }
                    inner += 3
                    guard inner + Int(nameLen) <= innerEnd else { break }
                    if nameType == 0 {
                        return String(data: data.subdata(in: inner..<(inner + Int(nameLen))), encoding: .utf8)
                    }
                    inner += Int(nameLen)
                }
            }
            pos += Int(extLen)
        }
        return nil
    }

    private static func parseHTTPHost(_ data: Data) -> String? {
        guard data.count >= 16 else { return nil }
        let head = String(decoding: data.prefix(1024), as: UTF8.self)
        let verbs = ["GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH "]
        guard verbs.contains(where: { head.hasPrefix($0) }) else { return nil }
        guard let match = head.firstMatch(of: /(?im)^host:\s*([^\r\n:\s]+)/) else { return nil }
        return String(match.1).lowercased()
    }

    private static func parseDNS(_ data: Data) -> DNSMessage? {
        guard data.count >= 12,
              let flags = readU16BE(data, 2),
              let qCount = readU16BE(data, 4),
              let aCount = readU16BE(data, 6) else { return nil }
        guard qCount <= 32, aCount <= 64, qCount > 0 || aCount > 0 else { return nil }

        var pos = 12
        var queries: [(String, String)] = []
        for _ in 0..<qCount {
            guard let (name, next) = readDNSName(data, at: pos), next + 4 <= data.count,
                  let qtype = readU16BE(data, next) else { return nil }
            pos = next + 4
            if !name.isEmpty { queries.append((name, dnsTypeName(qtype))) }
        }

        var answers: [(String, String, String)] = []
        for _ in 0..<aCount {
            guard let (name, next) = readDNSName(data, at: pos), next + 10 <= data.count,
                  let rtype = readU16BE(data, next),
                  let rdlen = readU16BE(data, next + 8) else { break }
            let rdataStart = next + 10, rdataEnd = rdataStart + Int(rdlen)
            guard rdataEnd <= data.count else { break }
            pos = rdataEnd
            let typeName = dnsTypeName(rtype)
            if rtype == 1, rdlen == 4 {
                let ip = "\(data[rdataStart]).\(data[rdataStart + 1]).\(data[rdataStart + 2]).\(data[rdataStart + 3])"
                answers.append((name, typeName, ip))
            } else if rtype == 28, rdlen == 16 {
                answers.append((name, typeName, formatIPv6(data, rdataStart)))
            } else if [2, 5, 12].contains(rtype), let (target, _) = readDNSName(data, at: rdataStart) {
                answers.append((name, typeName, target))
            } else if rtype == 15, rdlen > 2, let (exchange, _) = readDNSName(data, at: rdataStart + 2) {
                answers.append((name, typeName, exchange))
            } else if rtype == 16, rdlen >= 1 {
                let txtLen = min(Int(rdlen) - 1, Int(data[rdataStart]))
                let txt = String(decoding: data.subdata(in: (rdataStart + 1)..<(rdataStart + 1 + max(0, txtLen))), as: UTF8.self)
                answers.append((name, typeName, txt))
            }
        }
        guard !queries.isEmpty || !answers.isEmpty else { return nil }
        return DNSMessage(isResponse: (flags & 0x8000) != 0, queries: queries, answers: answers)
    }

    private static func readDNSName(_ data: Data, at start: Int) -> (String, Int)? {
        var labels: [String] = [], pos = start, endPos: Int?, hops = 0
        while pos < data.count, hops < 32 {
            hops += 1
            let len = Int(data[pos])
            if len == 0 {
                return (labels.joined(separator: "."), endPos ?? (pos + 1))
            } else if (len & 0xC0) == 0xC0 {
                guard pos + 1 < data.count else { return nil }
                if endPos == nil { endPos = pos + 2 }
                pos = ((len & 0x3F) << 8) | Int(data[pos + 1])
            } else if (len & 0xC0) == 0 {
                guard pos + 1 + len <= data.count else { return nil }
                let label = String(decoding: data.subdata(in: (pos + 1)..<(pos + 1 + len)), as: UTF8.self)
                labels.append(label)
                pos += 1 + len
            } else {
                return nil
            }
        }
        return nil
    }

    private static func dnsTypeName(_ code: UInt16) -> String {
        switch code {
        case 1: "A"
        case 2: "NS"
        case 5: "CNAME"
        case 6: "SOA"
        case 12: "PTR"
        case 15: "MX"
        case 16: "TXT"
        case 28: "AAAA"
        case 33: "SRV"
        case 65: "HTTPS"
        default: "TYPE\(code)"
        }
    }

    private static func formatIPv6(_ data: Data, _ start: Int) -> String {
        guard start + 16 <= data.count else { return "::" }
        var addr = in6_addr()
        withUnsafeMutableBytes(of: &addr) { dest in
            data.copyBytes(to: dest.bindMemory(to: UInt8.self), from: start..<(start + 16))
        }
        var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        if inet_ntop(AF_INET6, &addr, &buffer, socklen_t(INET6_ADDRSTRLEN)) != nil {
            return String(decoding: buffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
        }
        return stride(from: 0, to: 16, by: 2).map { String(format: "%x", UInt16(data[start + $0]) << 8 | UInt16(data[start + $0 + 1])) }.joined(separator: ":")
    }

    private static func readU16BE(_ data: Data, _ at: Int) -> UInt16? {
        guard at >= 0, at + 2 <= data.count else { return nil }
        return (UInt16(data[at]) << 8) | UInt16(data[at + 1])
    }
    private static func readU16LE(_ data: Data, _ at: Int) -> UInt16? {
        guard at >= 0, at + 2 <= data.count else { return nil }
        return UInt16(data[at]) | (UInt16(data[at + 1]) << 8)
    }
    private static func readU32BE(_ data: Data, _ at: Int) -> UInt32? {
        guard at >= 0, at + 4 <= data.count else { return nil }
        return (UInt32(data[at]) << 24) | (UInt32(data[at + 1]) << 16) | (UInt32(data[at + 2]) << 8) | UInt32(data[at + 3])
    }
    private static func readU32LE(_ data: Data, _ at: Int) -> UInt32? {
        guard at >= 0, at + 4 <= data.count else { return nil }
        return UInt32(data[at]) | (UInt32(data[at + 1]) << 8) | (UInt32(data[at + 2]) << 16) | (UInt32(data[at + 3]) << 24)
    }
}

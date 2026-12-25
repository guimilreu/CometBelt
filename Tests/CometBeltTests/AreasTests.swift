import AppKit
import Compression
import CryptoKit
import Foundation
import Network
import os
import SwiftUI
import Testing
@testable import CometBelt

// MARK: - Network Tests

@Suite(.serialized) struct NetworkTests {
    @Test func targetParsingNeverLeavesScope() throws {
        let scope = Scope(allowed: ["example.com", "*.example.com", "127.0.0.1"], denied: ["admin.example.com"])
        let tlsTarget = try Net.parseTarget("https://api.example.com:8443/v1", defaultPort: 443, scope: scope)
        #expect(tlsTarget.host == "api.example.com" && tlsTarget.ports == [8443])

        let multiPorts = try Net.parseTarget("example.com", defaultPort: 80, extraPorts: "80, 443, 8080-8082", scope: scope)
        #expect(multiPorts.ports == [80, 443, 8080, 8081, 8082])

        #expect(throws: SendError.outOfScope("other.test")) {
            try Net.parseTarget("other.test:443", defaultPort: 443, scope: scope)
        }
        #expect(throws: SendError.outOfScope("admin.example.com")) {
            try Net.parseTarget("admin.example.com", defaultPort: 443, scope: scope)
        }
        #expect(throws: NetError.badTarget) {
            try Net.parseTarget("https://example.com@other.test/", defaultPort: 443, scope: scope)
        }
        #expect(throws: NetError.badTarget) {
            try Net.parseTarget("example.com@other.test:80", defaultPort: 80, scope: scope)
        }
        #expect(throws: NetError.badPort) {
            try Net.parseTarget("example.com:70000", defaultPort: 80, scope: scope)
        }
    }

    @Test func dnsAndTCPBannerStayInScope() async throws {
        let scope = Scope(allowed: ["127.0.0.1"])
        let dns = try await Net.lookupDNS(host: "127.0.0.1", scope: scope)
        #expect(dns.kind == .dns && dns.isOpen && dns.addresses.contains("127.0.0.1"))

        await #expect(throws: SendError.outOfScope("other.test")) {
            _ = try await Net.lookupDNS(host: "other.test", scope: scope)
        }

        let banner = "HTTP/1.0 200 OK\r\nServer: Werkzeug/0.15.2 Python/3.7.3\r\n\r\nReady"
        let server = try await ClientTests.Server(banner)
        defer { server.listener.cancel() }
        let port = Int(server.listener.port!.rawValue)

        let records = try await Net.probeTCP(host: "127.0.0.1:\(port)", send: "HEAD / HTTP/1.0", scope: scope)
        let check = try #require(records.first)
        #expect(check.isOpen && check.status == "Open" && check.port == port)
        #expect(check.payload.contains("Werkzeug/0.15.2"))
        #expect(check.notes.contains { $0.contains("version") })
        #expect(server.requests.first?.contains("Host: 127.0.0.1") == true)

        await #expect(throws: SendError.outOfScope("127.0.0.1")) {
            _ = try await Net.probeTCP(host: "127.0.0.1:\(port)", scope: Scope(allowed: ["example.com"]))
        }
    }

    @Test func x509ReadsSubjectIssuerValidityAndSANs() {
        func der(_ tag: UInt8, _ body: [UInt8]) -> [UInt8] {
            if body.count < 128 { return [tag, UInt8(body.count)] + body }
            return [tag, 0x81, UInt8(body.count)] + body
        }
        func rdn(_ oid: [UInt8], _ text: String) -> [UInt8] {
            der(0x31, der(0x30, der(0x06, oid) + der(0x0C, Array(text.utf8))))
        }

        let issuer = der(0x30, rdn([0x55, 0x04, 0x03], "Northwind Root CA"))
        let subject = der(0x30, rdn([0x55, 0x04, 0x03], "api.northwind.example") + rdn([0x55, 0x04, 0x0A], "Northwind"))
        let validity = der(0x30, der(0x17, Array("250101000000Z".utf8)) + der(0x17, Array("271231235959Z".utf8)))
        let sanNames = der(0x30, der(0x82, Array("api.northwind.example".utf8)) + der(0x82, Array("*.northwind.example".utf8)) + der(0x87, [127, 0, 0, 1]))
        let sanExt = der(0x30, der(0x06, [0x55, 0x1D, 0x11]) + der(0x04, sanNames))
        let extensions = der(0xA3, der(0x30, sanExt))

        let tbs = der(0x30,
            der(0xA0, der(0x02, [0x02])) + // v3
            der(0x02, [0x01]) + // serial
            der(0x30, der(0x06, [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02])) + // alg
            issuer +
            validity +
            subject +
            der(0x30, der(0x30, []) + der(0x03, [0x00])) + // spki
            extensions
        )
        let cert = Data(der(0x30, tbs + der(0x30, []) + der(0x03, [0x00])))

        let parsed = CertDER.parse(cert)
        #expect(parsed.subject == "api.northwind.example (Northwind)")
        #expect(parsed.issuer == "Northwind Root CA")
        #expect(parsed.altNames == ["api.northwind.example", "*.northwind.example", "127.0.0.1"])
        #expect(parsed.notBefore != nil && parsed.notAfter != nil && parsed.notBefore! < parsed.notAfter!)
    }

    @Test func pcapAndPcapngImportOnlyInScopeConversations() throws {
        let dnsAnswerPacket = Self.makeEthernetIPv4UDP(
            srcIP: [8, 8, 8, 8], dstIP: [192, 168, 1, 5], srcPort: 53, dstPort: 51234,
            payload: Self.makeDNSAnswer(domain: "shop.example.com", ip: [93, 184, 216, 34])
        )
        let httpPacket = Self.makeEthernetIPv4TCP(
            srcIP: [192, 168, 1, 5], dstIP: [93, 184, 216, 34], srcPort: 51235, dstPort: 80,
            payload: Data("GET /orders HTTP/1.1\r\nHost: shop.example.com\r\nAuthorization: Basic YWRtaW46c2VjcmV0\r\n\r\n".utf8)
        )
        let sniPacket = Self.makeEthernetIPv4TCP(
            srcIP: [192, 168, 1, 5], dstIP: [93, 184, 216, 35], srcPort: 51236, dstPort: 443,
            payload: Self.makeClientHello(sni: "api.example.com")
        )
        let outOfScopePacket = Self.makeEthernetIPv4TCP(
            srcIP: [192, 168, 1, 5], dstIP: [198, 51, 100, 99], srcPort: 51237, dstPort: 80,
            payload: Data("GET / HTTP/1.1\r\nHost: other.test\r\n\r\n".utf8)
        )

        let pcap = Self.makeClassicPCAP([dnsAnswerPacket, httpPacket, sniPacket, outOfScopePacket])
        let scope = Scope(allowed: ["example.com", "*.example.com"])
        let records = try Pcap.read(pcap, scope: scope)
        #expect(records.count == 3)
        #expect(records.map(\.host).sorted() == ["api.example.com", "shop.example.com", "shop.example.com"])
        #expect(records.contains { $0.notes.contains { note in note.contains("Cleartext HTTP Authorization") } })
        #expect(records.contains { $0.transport == "TLS/TCP" && $0.summary.contains("api.example.com") })
        #expect(!records.contains { $0.host == "other.test" })

        let pcapng = Self.makePCAPNG([sniPacket, outOfScopePacket])
        let ngRecords = try Pcap.read(pcapng, scope: scope)
        #expect(ngRecords.count == 1 && ngRecords.first?.host == "api.example.com")
        #expect(throws: NetError.emptyInScope) {
            _ = try Pcap.read(pcapng, scope: Scope(allowed: ["unmatched.example"]))
        }
    }

    @Test func liveDissectorFiltersStreamsConversationsAndPcapRoundTrip() throws {
        let interfaces = NetInterface.all()
        #expect(interfaces.contains { $0.name == "lo0" || $0.addresses.contains("127.0.0.1") })

        let dnsAnswerPacket = Self.makeEthernetIPv4UDP(
            srcIP: [8, 8, 8, 8], dstIP: [192, 168, 1, 5], srcPort: 53, dstPort: 51234,
            payload: Self.makeDNSAnswer(domain: "shop.example.com", ip: [93, 184, 216, 34])
        )
        let httpReq = Self.makeEthernetIPv4TCP(
            srcIP: [192, 168, 1, 5], dstIP: [93, 184, 216, 34], srcPort: 51235, dstPort: 80,
            payload: Data("GET /orders HTTP/1.1\r\nHost: shop.example.com\r\nAuthorization: Basic YWRtaW46c2VjcmV0\r\n\r\n".utf8)
        )
        let httpResp = Self.makeEthernetIPv4TCP(
            srcIP: [93, 184, 216, 34], dstIP: [192, 168, 1, 5], srcPort: 80, dstPort: 51235,
            payload: Data("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"ok\":true}".utf8)
        )
        let sniPacket = Self.makeEthernetIPv4TCP(
            srcIP: [192, 168, 1, 5], dstIP: [93, 184, 216, 35], srcPort: 51236, dstPort: 443,
            payload: Self.makeClientHello(sni: "api.example.com")
        )

        let rawPcap = Self.makeClassicPCAP([dnsAnswerPacket, httpReq, httpResp, sniPacket])
        let packets = PacketDissector.dissectPCAP(rawPcap)
        #expect(packets.count == 4)
        #expect(packets[0].proto == "DNS" && packets[0].layers.contains { $0.name.contains("Domain Name System") })
        #expect(packets[1].proto == "HTTP" && packets[1].hasAlert)
        #expect(packets[3].proto == "TLS" && packets[3].host == "api.example.com")

        // Wireshark display filters (boolean operators, field comparisons, substring matching)
        #expect(PacketFilter.matches(packets[1], query: "http && port == 80"))
        #expect(PacketFilter.matches(packets[1], query: "host contains \"shop\" && contains \"Basic\""))
        #expect(PacketFilter.matches(packets[1], query: "ip == 93.184.216.34 && length > 50"))
        #expect(!PacketFilter.matches(packets[1], query: "dns || tls"))
        #expect(PacketFilter.matches(packets[3], query: "tls && !dns && port == 443"))

        // Follow TCP Stream reassembles both directions of the HTTP exchange
        let stream = PacketDissector.followStream(for: packets[1], in: packets)
        #expect(stream.count == 2)
        #expect(stream[0].fromClient && stream[0].text.contains("GET /orders"))
        #expect(!stream[1].fromClient && stream[1].text.contains("{\"ok\":true}"))

        // Conversation statistics
        let convs = PacketDissector.conversations(in: packets)
        #expect(convs.count == 3)
        #expect(convs.first { $0.proto == "HTTP" }?.packets == 2)

        // Export PCAP with PcapWriter and stream live through LiveCaptureEngine.streamPCAP via Pipe
        let exported = PcapWriter.write(packets)
        let roundTripped = PacketDissector.dissectPCAP(exported)
        #expect(roundTripped.count == 4 && roundTripped[3].host == "api.example.com")

        let pipe = Pipe()
        pipe.fileHandleForWriting.write(exported)
        try pipe.fileHandleForWriting.close()
        let collected = OSAllocatedUnfairLock(initialState: [DissectedPacket]())
        LiveCaptureEngine.streamPCAP(from: pipe.fileHandleForReading) { pkt in
            collected.withLock { $0.append(pkt) }
        }
        let streamed = collected.withLock { $0 }
        #expect(streamed.count == 4 && streamed[1].proto == "HTTP")
    }

    @Test func dnsWireAndConcurrentPortScannerEnforceScope() async throws {
        // 1. Verify RFC 1035 DNS query builder & parser on A, MX, TXT, CAA answers
        let query = DNSWire.buildQuery(domain: "example.com", qtype: 1, txid: 0x4242)
        #expect(query.count > 12 && query[0] == 0x42 && query[1] == 0x42)

        let localDNS = try await Self.LocalUDPServer { req in
            // Echo txid + standard response flags, 1 question, 1 answer depending on qtype
            guard req.count >= 16 else { return Data() }
            let qtype = (UInt16(req[req.count - 4]) << 8) | UInt16(req[req.count - 3])
            var resp = Data([req[0], req[1], 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00])
            resp.append(req.subdata(in: 12..<req.count)) // Question section
            let rdata: [UInt8]
            switch qtype {
            case 1: rdata = [93, 184, 216, 34] // A
            case 15: rdata = [0x00, 0x0A, 0x04] + Array("mail".utf8) + [0x07] + Array("example".utf8) + [0x03] + Array("com".utf8) + [0x00] // MX 10 mail.example.com
            case 16:
                let txt = Array("v=spf1 ~all".utf8)
                rdata = [UInt8(txt.count)] + txt
            case 257:
                rdata = [0x00, 0x05] + Array("issue".utf8) + Array("letsencrypt.org".utf8) // CAA
            default:
                // Return 0 answers for AAAA/CNAME/NS/SOA
                resp[7] = 0
                return resp
            }
            resp.append(contentsOf: [0xC0, 0x0C] + Self.u16BE(qtype) + [0x00, 0x01, 0x00, 0x00, 0x00, 0x3C] + Self.u16BE(UInt16(rdata.count)) + rdata)
            return resp
        }
        defer { localDNS.cancel() }

        let scope = Scope(allowed: ["example.com", "127.0.0.1"])
        let dnsRecord = try await DNSWire.queryAll(host: "example.com", resolver: "127.0.0.1", port: localDNS.port, scope: scope)
        #expect(dnsRecord.kind == NetKind.dns && dnsRecord.isOpen)
        #expect(dnsRecord.addresses.contains("93.184.216.34"))
        #expect(dnsRecord.payload.contains("MX") && dnsRecord.payload.contains("mail.example.com"))
        #expect(dnsRecord.payload.contains("TXT") && dnsRecord.payload.contains("v=spf1 ~all"))
        #expect(dnsRecord.payload.contains("CAA") && dnsRecord.payload.contains("letsencrypt.org"))
        #expect(dnsRecord.notes.contains { $0.contains("softfail") })

        await #expect(throws: SendError.outOfScope("other.test")) {
            _ = try await DNSWire.queryAll(host: "other.test", resolver: "127.0.0.1", port: localDNS.port, scope: scope)
        }

        // 2. Concurrent in-scope port scanner against a local TCP listener
        let tcpServer = try await ClientTests.Server("SSH-2.0-OpenSSH_8.9\r\n")
        defer { tcpServer.listener.cancel() }
        let openPort = Int(tcpServer.listener.port!.rawValue)
        let closedPort = 1 // privileged port 1 is guaranteed closed on localhost during tests

        let scanResults = try await NetScanner.scanPorts(host: "127.0.0.1", ports: [openPort, closedPort], scope: scope)
        #expect(scanResults.count == 1)
        #expect(scanResults.first?.port == openPort && scanResults.first?.isOpen == true)
        #expect(!scanResults.contains { $0.port == closedPort })

        await #expect(throws: SendError.outOfScope("other.test")) {
            _ = try await NetScanner.scanPorts(host: "other.test", ports: [80], scope: scope)
        }
    }

    private final class LocalUDPServer: @unchecked Sendable {
        let listener: NWListener
        let port: Int
        init(_ respond: @escaping @Sendable (Data) -> Data) async throws {
            let l = try NWListener(using: .udp, on: .any)
            listener = l
            let queue = DispatchQueue(label: "CometBelt.test.udp.\(UUID().uuidString)")
            l.newConnectionHandler = { conn in
                conn.start(queue: queue)
                conn.receiveMessage { data, _, _, _ in
                    if let data, !data.isEmpty {
                        let out = respond(data)
                        if !out.isEmpty {
                            conn.send(content: out, completion: .contentProcessed { _ in conn.cancel() })
                            return
                        }
                    }
                    conn.cancel()
                }
            }
            port = try await withCheckedThrowingContinuation { cont in
                let done = OSAllocatedUnfairLock(initialState: false)
                l.stateUpdateHandler = { state in
                    switch state {
                    case .ready:
                        if done.withLock({ let o = $0; $0 = true; return !o }), let p = l.port {
                            cont.resume(returning: Int(p.rawValue))
                        }
                    case .failed(let err):
                        if done.withLock({ let o = $0; $0 = true; return !o }) {
                            cont.resume(throwing: err)
                        }
                    default: break
                    }
                }
                l.start(queue: queue)
            }
        }
        func cancel() { listener.cancel() }
    }

    // Packet builders for deterministic PCAP & PCAPNG unit tests
    private nonisolated static func u16BE(_ v: UInt16) -> [UInt8] { [UInt8(v >> 8), UInt8(v & 0xFF)] }
    private static func u16LE(_ v: UInt16) -> [UInt8] { [UInt8(v & 0xFF), UInt8(v >> 8)] }
    private static func u32LE(_ v: UInt32) -> [UInt8] { [UInt8(v & 0xFF), UInt8((v >> 8) & 0xFF), UInt8((v >> 16) & 0xFF), UInt8(v >> 24)] }

    private static func makeEthernetIPv4UDP(srcIP: [UInt8], dstIP: [UInt8], srcPort: UInt16, dstPort: UInt16, payload: Data) -> Data {
        let udpLen = UInt16(8 + payload.count)
        let ipLen = UInt16(20 + Int(udpLen))
        let eth: [UInt8] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x08, 0x00]
        let ip: [UInt8] = [0x45, 0x00] + u16BE(ipLen) + [0, 1, 0, 0, 64, 17, 0, 0] + srcIP + dstIP
        let udp: [UInt8] = u16BE(srcPort) + u16BE(dstPort) + u16BE(udpLen) + [0, 0]
        return Data(eth + ip + udp) + payload
    }

    private static func makeEthernetIPv4TCP(srcIP: [UInt8], dstIP: [UInt8], srcPort: UInt16, dstPort: UInt16, payload: Data) -> Data {
        let ipLen = UInt16(40 + payload.count)
        let eth: [UInt8] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x08, 0x00]
        let ip: [UInt8] = [0x45, 0x00] + u16BE(ipLen) + [0, 1, 0, 0, 64, 6, 0, 0] + srcIP + dstIP
        let tcp: [UInt8] = u16BE(srcPort) + u16BE(dstPort) + [0, 0, 0, 1, 0, 0, 0, 1, 0x50, 0x18, 0xFF, 0xFF, 0, 0, 0, 0]
        return Data(eth + ip + tcp) + payload
    }

    private static func makeDNSAnswer(domain: String, ip: [UInt8]) -> Data {
        var encodedName: [UInt8] = []
        for label in domain.split(separator: ".") {
            encodedName.append(UInt8(label.utf8.count))
            encodedName += Array(label.utf8)
        }
        encodedName.append(0)
        let header: [UInt8] = [0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]
        let question = encodedName + [0x00, 0x01, 0x00, 0x01]
        let answer: [UInt8] = [0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04] + ip
        return Data(header + question + answer)
    }

    private static func makeClientHello(sni: String) -> Data {
        let host = Array(sni.utf8)
        let sniEntry = [UInt8(0x00)] + u16BE(UInt16(host.count)) + host
        let sniList = u16BE(UInt16(sniEntry.count)) + sniEntry
        let ext = [UInt8(0x00), 0x00] + u16BE(UInt16(sniList.count)) + sniList
        let helloBody = [UInt8(0x03), 0x03] + [UInt8](repeating: 0xAA, count: 32)
            + [0x00] // session id len
            + [0x00, 0x02, 0x13, 0x01] // cipher suites
            + [0x01, 0x00] // compression
            + u16BE(UInt16(ext.count)) + ext
        let hs = [UInt8(0x01), 0x00] + u16BE(UInt16(helloBody.count)) + helloBody
        let record = [UInt8(0x16), 0x03, 0x01] + u16BE(UInt16(hs.count)) + hs
        return Data(record)
    }

    private static func makeClassicPCAP(_ packets: [Data]) -> Data {
        var out = Data(u32LE(0xA1B2_C3D4) + u16LE(2) + u16LE(4) + u32LE(0) + u32LE(0) + u32LE(65535) + u32LE(1))
        for (idx, pkt) in packets.enumerated() {
            out += Data(u32LE(UInt32(1_760_000_000 + idx)) + u32LE(0) + u32LE(UInt32(pkt.count)) + u32LE(UInt32(pkt.count))) + pkt
        }
        return out
    }

    private static func makePCAPNG(_ packets: [Data]) -> Data {
        var out = Data()
        // Section Header Block (28 B)
        out += Data(u32LE(0x0A0D_0D0A) + u32LE(28) + u32LE(0x1A2B_3C4D) + u16LE(1) + u16LE(0) + [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF] + u32LE(28))
        // Interface Description Block (20 B, linkType = 1 Ethernet)
        out += Data(u32LE(0x0000_0001) + u32LE(20) + u16LE(1) + u16LE(0) + u32LE(65535) + u32LE(20))
        for pkt in packets {
            let padded = (pkt.count + 3) & ~3
            let blockLen = UInt32(32 + padded)
            out += Data(u32LE(0x0000_0006) + u32LE(blockLen) + u32LE(0) + u32LE(0x0006_4000) + u32LE(0) + u32LE(UInt32(pkt.count)) + u32LE(UInt32(pkt.count)))
            out += pkt
            if padded > pkt.count { out += Data(repeating: 0, count: padded - pkt.count) }
            out += Data(u32LE(blockLen))
        }
        return out
    }
}

// MARK: - Binaries Tests

struct BinariesTests {
    @Test func inspectsMachOWithEntitlementsSecretsAndARM64Disassembly() throws {
        let machO = Self.makeTestMachO64()
        let scope = Scope(allowed: ["example.com", "*.example.com"])
        let record = try BinaryAnalyzer.inspect(name: "helper-agent", data: machO, scope: scope)

        #expect(record.format == .machO && record.architectures == ["arm64"])
        #expect(record.mitigations.first { $0.name == "PIE" }?.status == .disabled)
        #expect(record.mitigations.first { $0.name == "NX" }?.status == .disabled)
        #expect(record.mitigations.first { $0.name == "Stack Canary" }?.status == .disabled)
        #expect(record.mitigations.first { $0.name == "Hardened Runtime" }?.status == .enabled)
        #expect(record.identifier == "io.northwind.helper")
        #expect(record.notes.contains { $0.contains("get-task-allow") })
        #expect(record.notes.contains { $0.contains("/tmp/plugins") })
        #expect(record.notes.contains { $0.contains("strcpy") && $0.contains("system") })
        #expect(record.notes.contains { $0.contains("secret") })
        #expect(record.inScopeURLs.contains("https://api.example.com/v2/debug"))
        #expect(record.preview.contains("paciasp") && record.preview.contains("ret"))
    }

    @Test func inspectsELFAndPEProtections() throws {
        let elf = Self.makeTestELF64()
        let elfRecord = try BinaryAnalyzer.inspect(name: "worker.elf", data: elf, scope: Scope(allowed: ["example.com"]))
        #expect(elfRecord.format == .elf && elfRecord.architectures == ["x86_64"])
        #expect(elfRecord.mitigations.first { $0.name == "PIE" }?.status == .enabled)
        #expect(elfRecord.mitigations.first { $0.name == "NX" }?.status == .enabled)
        #expect(elfRecord.mitigations.first { $0.name == "RELRO" }?.status == .partial)

        let pe = Self.makeTestPE64()
        let peRecord = try BinaryAnalyzer.inspect(name: "updater.exe", data: pe, scope: Scope(allowed: ["example.com"]))
        #expect(peRecord.format == .pe && peRecord.architectures == ["x86_64"])
        #expect(peRecord.mitigations.first { $0.name == "ASLR" }?.status == .enabled)
        #expect(peRecord.mitigations.first { $0.name == "DEP / NX" }?.status == .enabled)
        #expect(peRecord.mitigations.first { $0.name == "CFG" }?.status == .enabled)
    }

    @Test func inspectsIPAAndAPKArchivesWithDeflate() throws {
        let plistDict: [String: Any] = [
            "CFBundleIdentifier": "com.example.shop",
            "CFBundleShortVersionString": "3.1.0",
            "CFBundleExecutable": "ShopApp",
            "NSAppTransportSecurity": ["NSAllowsArbitraryLoads": true],
            "CFBundleURLTypes": [["CFBundleURLSchemes": ["shopapp"]]]
        ]
        let plistData = try PropertyListSerialization.data(fromPropertyList: plistDict, format: .binary, options: 0)
        let ipaData = Self.makeZip([
            ("Payload/ShopApp.app/Info.plist", plistData, true),
            ("Payload/ShopApp.app/ShopApp", Self.makeTestMachO64(), true)
        ])

        let scope = Scope(allowed: ["example.com", "*.example.com"])
        let ipa = try BinaryAnalyzer.inspect(name: "ShopApp.ipa", data: ipaData, scope: scope)
        #expect(ipa.format == .ipa && ipa.identifier == "com.example.shop (3.1.0)")
        #expect(ipa.mitigations.first { $0.name == "ATS" }?.status == .disabled)
        #expect(ipa.notes.contains { $0.contains("NSAllowsArbitraryLoads") })
        #expect(ipa.notes.contains { $0.contains("shopapp") })
        #expect(ipa.inScopeURLs.contains("https://api.example.com/v2/debug"))

        let apkData = Self.makeZip([
            ("AndroidManifest.xml", Self.makeTestAXML(), true),
            ("classes.dex", Self.makeTestDEX(strings: ["https://mobile.example.com/v1/config", "Lcom/example/MainActivity;"]), false),
            ("lib/arm64-v8a/libcrypto.so", Self.makeTestELF64(), false)
        ])
        let apk = try BinaryAnalyzer.inspect(name: "northwind.apk", data: apkData, scope: scope)
        #expect(apk.format == .apk && apk.identifier == "com.example.mobile")
        #expect(apk.architectures.contains("arm64-v8a"))
        #expect(apk.libraries.contains("libcrypto.so"))
        #expect(apk.mitigations.first { $0.name == "Debuggable" }?.status == .disabled)
        #expect(apk.mitigations.first { $0.name == "Cleartext Traffic" }?.status == .disabled)
        #expect(apk.inScopeURLs == ["https://mobile.example.com/v1/config"])

        // Container file previewer decodes binary Info.plist inside IPA to XML
        let ipaWS = BinaryEngine.open(name: "ShopApp.ipa", data: ipaData)
        #expect(ipaWS.containerFiles.count == 2)
        let plistPreview = ipaWS.previewContainerFile("Payload/ShopApp.app/Info.plist")
        #expect(plistPreview.contains("com.example.shop") && plistPreview.contains("NSAllowsArbitraryLoads"))
    }

    @Test func binaryEngineDecompilesCFGsXrefsEntropyHexPatchCyclicAndDiff() throws {
        let machO = Self.makeRichARM64MachO()
        let ws = BinaryEngine.open(name: "auth-daemon", data: machO)

        #expect(ws.architecture == "arm64")
        #expect(!ws.entropyBuckets.isEmpty && ws.entropyBuckets.allSatisfy { (0...8).contains($0) })
        #expect(ws.functions.contains { $0.demangledName == "check_auth" })
        #expect(ws.functions.contains { $0.demangledName == "verify_token" })

        let checkAuth = try #require(ws.functions.first { $0.demangledName == "check_auth" })
        let verifyToken = try #require(ws.functions.first { $0.demangledName == "verify_token" })

        // Disassembly resolves ADRP+ADD string literal and BL symbol target
        let insns = ws.disassemble(checkAuth)
        #expect(insns.contains { $0.comment.contains("auth_token_header") })
        #expect(insns.contains { $0.isCall && $0.branchTarget == verifyToken.address })

        // Pseudo-C decompiler lifts string, call, conditional branch, and applies user rename & comment
        let pseudo = ws.decompile(
            checkAuth,
            renames: [verifyToken.address: "validate_jwt"],
            comments: [checkAuth.address: "entry point checked"]
        )
        #expect(pseudo.contains("auth_token_header"))
        #expect(pseudo.contains("validate_jwt("))
        #expect(pseudo.contains("if ("))
        #expect(pseudo.contains("entry point checked"))

        // Control Flow Graph splits into multiple blocks with true/false branch edges
        let cfg = ws.cfg(for: checkAuth)
        #expect(cfg.blocks.count >= 2)
        #expect(cfg.edges.contains { $0.kind == .trueBranch })
        #expect(cfg.edges.contains { $0.kind == .falseBranch })

        // Bidirectional Xrefs (callers, callees, string literals)
        let authXrefs = ws.xrefs(for: checkAuth)
        #expect(authXrefs.callees.contains { $0.toAddress == verifyToken.address })
        #expect(authXrefs.strings.contains { $0.detail.contains("auth_token_header") })

        let verifyXrefs = ws.xrefs(for: verifyToken)
        #expect(verifyXrefs.callers.contains { $0.fromFunction == "check_auth" })

        // Hex wildcard search + live byte patching
        let hexHits = HexSearcher.search(in: ws.data, query: "fd 7b ?? a9")
        #expect(!hexHits.isEmpty)
        let textHits = HexSearcher.search(in: ws.data, query: "auth_token_header")
        #expect(textHits.count == 1)

        let patchOffset = checkAuth.fileOffset
        let patched = ws.applyPatches([BinaryPatch(offset: patchOffset, originalHex: "fd 7b bf a9", patchedHex: "1f 20 03 d5", note: "NOP prologue")])
        #expect(patched.count == ws.data.count)
        #expect(Array(patched[patchOffset..<(patchOffset + 4)]) == [0x1F, 0x20, 0x03, 0xD5])

        // Cyclic De Bruijn pattern generator & ASCII/hex offset finder
        let pattern = CyclicPattern.generate(length: 400)
        #expect(pattern.count == 400)
        let slice = String(pattern.dropFirst(137).prefix(4))
        #expect(CyclicPattern.offset(of: slice) == 137)
        let leHex = slice.utf8.reversed().map { String(format: "%02x", $0) }.joined()
        #expect(CyclicPattern.offset(of: "0x\(leHex)") == 137)

        // Binary Diff between two versions
        let recA = try BinaryAnalyzer.inspect(name: "app-v1", data: Self.makeTestMachO64(), scope: Scope(allowed: ["example.com"]))
        let recB = try BinaryAnalyzer.inspect(name: "app-v2", data: machO, scope: Scope(allowed: ["example.com"]))
        let diff = BinaryDiff.compare(recA, recB)
        #expect(diff.addedSymbols.contains { $0.contains("check_auth") })
        #expect(!diff.text.isEmpty)
    }

    @Test func binaryEngineDisassemblesX86ELFAndRealSystemMachO() throws {
        // 1. x86_64 code disassembly + Pseudo-C lifting
        let x86Code: [UInt8] = [
            0x55,                   // push rbp
            0x48, 0x89, 0xE5,       // mov rbp, rsp
            0x31, 0xC0,             // xor eax, eax
            0xE8, 0x02, 0x00, 0x00, 0x00, // call +2
            0x5D,                   // pop rbp
            0xC3                    // ret
        ]
        let x86Insns = X86Disassembler.disassemble(Data(x86Code), baseAddress: 0x1000, fileOffset: 0, symbols: [0x100D: "helper_fn"], strings: [:])
        #expect(x86Insns.contains { $0.mnemonic == "push" && $0.operands == "rbp" })
        #expect(x86Insns.contains { $0.mnemonic == "call" && $0.branchTarget == 0x100D })
        #expect(x86Insns.contains { $0.mnemonic == "ret" })
        let x86C = PseudoCDecompiler.decompile(
            function: BinaryFunction(address: 0x1000, fileOffset: 0, size: x86Code.count, rawName: "_entry", demangledName: "entry", architecture: "x86_64"),
            instructions: x86Insns, symbols: [0x100D: "helper_fn"], strings: [:], comments: [:]
        )
        #expect(x86C.contains("helper_fn(") && x86C.contains("return "))

        // 2. Real macOS system binary (/usr/bin/true) end-to-end unwrap & analysis
        let trueURL = URL(fileURLWithPath: "/usr/bin/true")
        if let trueData = try? Data(contentsOf: trueURL) {
            let ws = BinaryEngine.open(name: "true", data: trueData)
            #expect(!ws.functions.isEmpty)
            let firstFn = try #require(ws.functions.first)
            let insns = ws.disassemble(firstFn)
            #expect(!insns.isEmpty)
            #expect(!ws.cfg(for: firstFn).blocks.isEmpty)
        }
    }

    private static func makeRichARM64MachO() -> Data {
        // 2 sections in __TEXT: __text @ off 0x200 (va 0x100000200, size 48) and __cstring @ off 0x240 (va 0x100000240, size 64)
        // Symtab @ off 0x280 (2 nlist_64 entries = 32B), Strtab @ off 0x2A0 (40B)
        var header = u32LE(0xFEED_FACF) + u32LE(0x0100_000C) + u32LE(0) + u32LE(2)
        header += u32LE(2) + u32LE(256) + u32LE(0x0020_0000) + u32LE(0) // MH_PIE

        // LC_SEGMENT_64 (72 + 2*80 = 232 B) + LC_SYMTAB (24 B) = 256 B -> ends at 288 (0x120)
        var seg = u32LE(0x19) + u32LE(232) + pad("__TEXT", 16)
        seg += u64LE(0x1_0000_0000) + u64LE(0x1000) + u64LE(0) + u64LE(0x2C8)
        seg += u32LE(7) + u32LE(5) + u32LE(2) + u32LE(0)
        // Section 1: __text @ 0x200, va 0x100000200, size 48
        seg += pad("__text", 16) + pad("__TEXT", 16) + u64LE(0x1_0000_0200) + u64LE(48)
        seg += u32LE(0x200) + u32LE(2) + u32LE(0) + u32LE(0) + u32LE(0x8000_0400) + u32LE(0) + u32LE(0) + u32LE(0)
        // Section 2: __cstring @ 0x240, va 0x100000240, size 64
        seg += pad("__cstring", 16) + pad("__TEXT", 16) + u64LE(0x1_0000_0240) + u64LE(64)
        seg += u32LE(0x240) + u32LE(0) + u32LE(0) + u32LE(0) + u32LE(0x0000_0002) + u32LE(0) + u32LE(0) + u32LE(0)

        let symtabCmd = u32LE(0x02) + u32LE(24) + u32LE(0x280) + u32LE(2) + u32LE(0x2A0) + u32LE(40)
        let padToCode = [UInt8](repeating: 0, count: 0x200 - (header.count + seg.count + symtabCmd.count))

        // Function 1: _check_auth @ 0x100000200 (8 instructions = 32 bytes):
        // +0x00: stp x29, x30, [sp, #-16]! -> 0xA9BF7BFD
        // +0x04: adrp x0, #0 (page 0x100000000) -> 0x90000000
        // +0x08: add x0, x0, #0x240 ("auth_token_header") -> 0x91090000
        // +0x0C: bl +0x14 (target 0x100000220 = _verify_token) -> 0x94000005
        // +0x10: cmp x0, #0 -> 0xF100001F
        // +0x14: b.ne +0x08 (target 0x10000021C) -> 0x54000041
        // +0x18: mov x0, x1 -> 0xAA0103E0
        // +0x1C: ret -> 0xD65F03C0
        // Function 2: _verify_token @ 0x100000220 (4 instructions = 16 bytes):
        // +0x20: stp x29, x30, [sp, #-16]! -> 0xA9BF7BFD
        // +0x24: mov x29, sp -> 0x910003FD
        // +0x28: nop -> 0xD503201F
        // +0x2C: ret -> 0xD65F03C0
        let code: [UInt8] =
            u32LE(0xA9BF_7BFD) + u32LE(0x9000_0000) + u32LE(0x9109_0000) + u32LE(0x9400_0005) +
            u32LE(0xF100_001F) + u32LE(0x5400_0041) + u32LE(0xAA01_03E0) + u32LE(0xD65F_03C0) +
            u32LE(0xA9BF_7BFD) + u32LE(0x9100_03FD) + u32LE(0xD503_201F) + u32LE(0xD65F_03C0)
        let padToStrings = [UInt8](repeating: 0, count: 0x240 - (0x200 + code.count))
        let cstrings = pad("auth_token_header\0https://api.example.com/v2/auth\0", 64)

        // nlist_64: n_strx(4) n_type(1) n_sect(1) n_desc(2) n_value(8)
        let sym1 = u32LE(1) + [0x0F, 0x01, 0x00, 0x00] + u64LE(0x1_0000_0200) // _check_auth
        let sym2 = u32LE(13) + [0x0F, 0x01, 0x00, 0x00] + u64LE(0x1_0000_0220) // _verify_token
        let strtab = pad("\0_check_auth\0_verify_token\0", 40)

        return Data(header + seg + symtabCmd + padToCode + code + padToStrings + cstrings + sym1 + sym2 + strtab)
    }

    // Binary fixture builders
    private static func u16LE(_ v: UInt16) -> [UInt8] { [UInt8(v & 0xFF), UInt8(v >> 8)] }
    private static func u32LE(_ v: UInt32) -> [UInt8] { [UInt8(v & 0xFF), UInt8((v >> 8) & 0xFF), UInt8((v >> 16) & 0xFF), UInt8(v >> 24)] }
    private static func u32BE(_ v: UInt32) -> [UInt8] { [UInt8(v >> 24), UInt8((v >> 16) & 0xFF), UInt8((v >> 8) & 0xFF), UInt8(v & 0xFF)] }
    private static func u64LE(_ v: UInt64) -> [UInt8] { u32LE(UInt32(truncatingIfNeeded: v)) + u32LE(UInt32(truncatingIfNeeded: v >> 32)) }
    private static func pad(_ text: String, _ count: Int) -> [UInt8] {
        let raw = Array(text.utf8.prefix(count))
        return raw + [UInt8](repeating: 0, count: max(0, count - raw.count))
    }

    private static func makeTestMachO64() -> Data {
        // Layout: Header (32) + Commands: LC_SEGMENT_64 (152) + LC_RPATH (32) + LC_SYMTAB (24) + LC_CODE_SIGNATURE (16) = 256 B
        // Code @ 256 (16 B), Strings @ 272 (128 B), Symtab @ 400 (32 B), Strtab @ 432 (32 B), CodeSig @ 464
        let entitlements = Array("<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict><key>get-task-allow</key><true/></dict></plist>".utf8)
        let entBlob = u32BE(0xFADE_7171) + u32BE(UInt32(8 + entitlements.count)) + entitlements
        let ident = Array("io.northwind.helper\0".utf8)
        var codeDir = u32BE(0xFADE_0C02) + u32BE(UInt32(44 + ident.count)) + u32BE(0x0002_0400) + u32BE(0x0001_0002) // Hardened + adhoc
        codeDir += u32BE(0) + u32BE(44) + [UInt8](repeating: 0, count: 20) + ident
        let superLen = 12 + 16 + codeDir.count + entBlob.count
        let superBlob = u32BE(0xFADE_0CC0) + u32BE(UInt32(superLen)) + u32BE(2)
            + u32BE(0) + u32BE(28)
            + u32BE(5) + u32BE(UInt32(28 + codeDir.count))
            + codeDir + entBlob

        var header = u32LE(0xFEED_FACF) + u32LE(0x0100_000C) + u32LE(0) + u32LE(2) // MH_EXECUTE, arm64
        header += u32LE(4) + u32LE(224) + u32LE(0x0002_0000) + u32LE(0) // no MH_PIE, MH_ALLOW_STACK_EXECUTION

        var seg = u32LE(0x19) + u32LE(152) + pad("__TEXT", 16)
        seg += u64LE(0x1_0000_0000) + u64LE(0x1000) + u64LE(0) + u64LE(464)
        seg += u32LE(7) + u32LE(5) + u32LE(1) + u32LE(0)
        // Section __text @ offset 256, size 16
        seg += pad("__text", 16) + pad("__TEXT", 16) + u64LE(0x1_0000_0100) + u64LE(16)
        seg += u32LE(256) + u32LE(2) + u32LE(0) + u32LE(0) + u32LE(0x8000_0400) + u32LE(0) + u32LE(0) + u32LE(0)

        let rpathPayload = pad("/tmp/plugins", 20)
        let rpath = u32LE(0x8000_001C) + u32LE(32) + u32LE(12) + rpathPayload
        let symtabCmd = u32LE(0x02) + u32LE(24) + u32LE(400) + u32LE(2) + u32LE(432) + u32LE(32)
        let sigCmd = u32LE(0x1D) + u32LE(16) + u32LE(464) + u32LE(UInt32(superBlob.count))

        // 4 ARM64 instructions: paciasp, stp x29, x30, [sp, #-16]!, mov x29, sp, ret
        let code = u32LE(0xD503_237F) + u32LE(0xA9BF_7BFD) + u32LE(0x9100_03FD) + u32LE(0xD65F_03C0)
        let embeddedStrings = pad("https://api.example.com/v2/debug\0AKIAIOSFODNN7EXAMPLE\0", 128)
        let nlists = u32LE(1) + [UInt8](repeating: 0, count: 12) + u32LE(9) + [UInt8](repeating: 0, count: 12)
        let strtab = pad("\0_strcpy\0_system\0", 32)

        return Data(header + seg + rpath + symtabCmd + sigCmd + code + embeddedStrings + nlists + strtab + superBlob)
    }

    private static func makeTestELF64() -> Data {
        // Minimal 64-bit little-endian ET_DYN ELF with 2 program headers (PT_GNU_STACK non-exec + PT_GNU_RELRO)
        var elf = [UInt8](repeating: 0, count: 64)
        elf[0...3] = [0x7F, 0x45, 0x4C, 0x46]
        elf[4] = 2; elf[5] = 1; elf[6] = 1
        elf[16...17] = u16LE(3)[...] // ET_DYN (PIE)
        elf[18...19] = u16LE(0x3E)[...] // x86_64
        elf[20...23] = u32LE(1)[...]
        elf[24...31] = u64LE(0x1040)[...]
        elf[32...39] = u64LE(64)[...] // e_phoff
        elf[54...55] = u16LE(56)[...] // e_phentsize
        elf[56...57] = u16LE(2)[...] // e_phnum

        // PH 0: PT_GNU_STACK (0x6474e551), flags = PF_R | PF_W (6, no PF_X -> NX enabled)
        let ph0 = u32LE(0x6474_E551) + u32LE(6) + [UInt8](repeating: 0, count: 48)
        // PH 1: PT_GNU_RELRO (0x6474e552), flags = PF_R (4)
        let ph1 = u32LE(0x6474_E552) + u32LE(4) + [UInt8](repeating: 0, count: 48)
        return Data(elf + ph0 + ph1)
    }

    private static func makeTestPE64() -> Data {
        var mz = [UInt8](repeating: 0, count: 0x80)
        mz[0] = 0x4D; mz[1] = 0x5A
        mz[0x3C...0x3F] = u32LE(0x80)[...]

        let peSig: [UInt8] = [0x50, 0x45, 0x00, 0x00]
        var coff = [UInt8](repeating: 0, count: 20)
        coff[0...1] = u16LE(0x8664)[...] // x86_64
        coff[2...3] = u16LE(1)[...] // 1 section
        coff[16...17] = u16LE(240)[...] // PE32+ optional header size

        var opt = [UInt8](repeating: 0, count: 240)
        opt[0...1] = u16LE(0x20B)[...] // PE32+
        opt[16...19] = u32LE(0x1000)[...]
        opt[24...31] = u64LE(0x1_4000_0000)[...]
        // HIGH_ENTROPY_VA (0x20) | DYNAMIC_BASE (0x40) | NX_COMPAT (0x100) | GUARD_CF (0x4000)
        opt[70...71] = u16LE(0x4160)[...]
        opt[108...111] = u32LE(16)[...]

        var sec = [UInt8](repeating: 0, count: 40)
        sec[0...7] = pad(".text", 8)[...]
        sec[8...11] = u32LE(64)[...]
        sec[12...15] = u32LE(0x1000)[...]
        sec[16...19] = u32LE(64)[...]
        sec[20...23] = u32LE(0x200)[...]
        sec[36...39] = u32LE(0x6000_0020)[...] // R + X

        let head = mz + peSig + coff + opt + sec
        let padToCode = [UInt8](repeating: 0, count: max(0, 0x200 - head.count))
        let code = [UInt8](repeating: 0x90, count: 64)
        return Data(head + padToCode + code)
    }

    private static func makeTestAXML() -> Data {
        let strings = ["manifest", "package", "com.example.mobile", "application", "debuggable", "usesCleartextTraffic"]
        var poolBody: [UInt8] = []
        var offsets: [UInt32] = []
        for s in strings {
            offsets.append(UInt32(poolBody.count))
            poolBody += u16LE(UInt16(s.utf16.count))
            for ch in s.utf16 { poolBody += u16LE(ch) }
            poolBody += [0, 0]
        }
        while poolBody.count % 4 != 0 { poolBody.append(0) }
        let stringsStart = 28 + offsets.count * 4
        let poolSize = stringsStart + poolBody.count
        var poolChunk = u16LE(0x0001) + u16LE(28) + u32LE(UInt32(poolSize))
        poolChunk += u32LE(UInt32(strings.count)) + u32LE(0) + u32LE(0) + u32LE(UInt32(stringsStart)) + u32LE(0)
        for off in offsets { poolChunk += u32LE(off) }
        poolChunk += poolBody

        func attr(nameIdx: UInt32, rawIdx: UInt32 = 0xFFFF_FFFF, type: UInt8, data: UInt32) -> [UInt8] {
            u32LE(0xFFFF_FFFF) + u32LE(nameIdx) + u32LE(rawIdx) + u16LE(8) + [0, type] + u32LE(data)
        }
        func startElem(nameIdx: UInt32, attrs: [[UInt8]]) -> [UInt8] {
            let body = attrs.flatMap { $0 }
            let size = UInt32(36 + body.count)
            return u16LE(0x0102) + u16LE(16) + u32LE(size) + u32LE(1) + u32LE(0xFFFF_FFFF)
                + u32LE(0xFFFF_FFFF) + u32LE(nameIdx) + u16LE(20) + u16LE(20) + u16LE(UInt16(attrs.count))
                + u16LE(0) + u16LE(0) + u16LE(0) + body
        }

        let manifestElem = startElem(nameIdx: 0, attrs: [attr(nameIdx: 1, rawIdx: 2, type: 0x03, data: 2)])
        let appElem = startElem(nameIdx: 3, attrs: [
            attr(nameIdx: 4, type: 0x12, data: 0xFFFF_FFFF), // debuggable = true
            attr(nameIdx: 5, type: 0x12, data: 0xFFFF_FFFF)  // usesCleartextTraffic = true
        ])
        let total = 8 + poolChunk.count + manifestElem.count + appElem.count
        return Data(u16LE(0x0003) + u16LE(8) + u32LE(UInt32(total)) + poolChunk + manifestElem + appElem)
    }

    private static func makeTestDEX(strings: [String]) -> Data {
        var header = [UInt8](repeating: 0, count: 112)
        header[0...7] = Array("dex\n035\0".utf8)[...]
        let idsStart = 112
        var dataStart = idsStart + strings.count * 4
        var ids: [UInt8] = []
        var strData: [UInt8] = []
        for s in strings {
            ids += u32LE(UInt32(dataStart))
            let bytes = [UInt8(s.utf16.count)] + Array(s.utf8) + [0]
            strData += bytes
            dataStart += bytes.count
        }
        header[56...59] = u32LE(UInt32(strings.count))[...]
        header[60...63] = u32LE(UInt32(idsStart))[...]
        return Data(header + ids + strData)
    }

    private static func makeZip(_ files: [(path: String, data: Data, deflate: Bool)]) -> Data {
        var localBlob = Data()
        var centralBlob = Data()

        for file in files {
            let localOffset = UInt32(localBlob.count)
            let nameBytes = Data(file.path.utf8)
            let compressed: Data
            let method: UInt16

            if file.deflate, !file.data.isEmpty {
                var dst = Data(count: file.data.count + 256)
                let dstCapacity = dst.count
                let written = dst.withUnsafeMutableBytes { dstPtr in
                    file.data.withUnsafeBytes { srcPtr in
                        compression_encode_buffer(
                            dstPtr.bindMemory(to: UInt8.self).baseAddress!, dstCapacity,
                            srcPtr.bindMemory(to: UInt8.self).baseAddress!, file.data.count,
                            nil, COMPRESSION_ZLIB
                        )
                    }
                }
                if written > 0 {
                    dst.count = written
                    compressed = dst
                    method = 8
                } else {
                    compressed = file.data
                    method = 0
                }
            } else {
                compressed = file.data
                method = 0
            }

            localBlob += Data(
                u32LE(0x0403_4B50) + u16LE(20) + u16LE(0) + u16LE(method) + u16LE(0) + u16LE(0)
                    + u32LE(0) + u32LE(UInt32(compressed.count)) + u32LE(UInt32(file.data.count))
                    + u16LE(UInt16(nameBytes.count)) + u16LE(0)
            ) + nameBytes + compressed

            centralBlob += Data(
                u32LE(0x0201_4B50) + u16LE(20) + u16LE(20) + u16LE(0) + u16LE(method) + u16LE(0) + u16LE(0)
                    + u32LE(0) + u32LE(UInt32(compressed.count)) + u32LE(UInt32(file.data.count))
                    + u16LE(UInt16(nameBytes.count)) + u16LE(0) + u16LE(0) + u16LE(0) + u16LE(0) + u32LE(0)
                    + u32LE(localOffset)
            ) + nameBytes
        }

        let cdOffset = UInt32(localBlob.count)
        let eocd = Data(
            u32LE(0x0605_4B50) + u16LE(0) + u16LE(0)
                + u16LE(UInt16(files.count)) + u16LE(UInt16(files.count))
                + u32LE(UInt32(centralBlob.count)) + u32LE(cdOffset) + u16LE(0)
        )
        return localBlob + centralBlob + eocd
    }
}

// MARK: - Passwords Tests

struct PasswordsTests {
    @Test func identifiesHashesAndAuditsJWTs() {
        let weakBcrypt = "$2b$08$123456789012345678901u1234567890123456789012345678901"
        #expect(Passwords.identify(weakBcrypt).first?.verdict == .weak)

        let strongBcrypt = "$2b$12$123456789012345678901u1234567890123456789012345678901"
        #expect(Passwords.identify(strongBcrypt).first?.verdict == .strong)

        let argon = "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$RdescudvJCsgt3ub+b+dWRWJTmaaJObG"
        #expect(Passwords.identify(argon).first?.verdict == .strong)

        let md5Crypt = "$1$saltsalt$1234567890123456789012"
        #expect(Passwords.identify(md5Crypt).first?.verdict == .weak)

        // Unsigned JWT (alg=none)
        let headNone = Data(#"{"alg":"none","typ":"JWT"}"#.utf8).base64EncodedString().replacingOccurrences(of: "=", with: "")
        let bodyNone = Data(#"{"sub":"admin"}"#.utf8).base64EncodedString().replacingOccurrences(of: "=", with: "")
        let jwtAudit = Passwords.audit("\(headNone).\(bodyNone).")
        #expect(jwtAudit.kind == .jwt && jwtAudit.verdict == .weak)
        #expect(jwtAudit.notes.contains { $0.contains("alg=") })
    }

    @Test func verifiesNTLMJWTMySQLAndPBKDF2Locally() {
        // Official NTLM (MD4 over UTF-16LE) vector for "Password" -> a4f49c406510bdcab6824ee7c30fd852
        #expect(MD4.ntlm("Password").map { String(format: "%02x", $0) }.joined() == "a4f49c406510bdcab6824ee7c30fd852")
        #expect(MD4.ntlm("").map { String(format: "%02x", $0) }.joined() == "31d6cfe0d16ae931b73c59d7e0c089c0")

        let ntlmHit = Passwords.verify(target: "a4f49c406510bdcab6824ee7c30fd852", candidates: "wrong\nPassword\nother")
        #expect(ntlmHit.matched && ntlmHit.algorithm == "NTLM" && ntlmHit.candidate == "Password")

        // JWT HS256 signed with "supersecret"
        func b64url(_ data: Data) -> String {
            data.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
        }
        let h = b64url(Data(#"{"alg":"HS256","typ":"JWT"}"#.utf8))
        let p = b64url(Data(#"{"sub":"42"}"#.utf8))
        let sig = b64url(Data(HMAC<SHA256>.authenticationCode(for: Data("\(h).\(p)".utf8), using: SymmetricKey(data: Data("supersecret".utf8)))))
        let jwtHit = Passwords.verify(target: "\(h).\(p).\(sig)")
        #expect(jwtHit.matched && jwtHit.algorithm == "JWT HS256" && jwtHit.candidate == "supersecret")

        // Django PBKDF2-SHA256
        let derived = Passwords.pbkdf2SHA256(password: "correct-horse", salt: Data("saltsalt".utf8), iterations: 1000, keyCount: 32).base64EncodedString()
        let django = "pbkdf2_sha256$1000$saltsalt$\(derived)"
        let pbkdf2Hit = Passwords.verify(target: django, candidates: "alpha\ncorrect-horse")
        #expect(pbkdf2Hit.matched && pbkdf2Hit.candidate == "correct-horse")

        // MySQL 4.1+ (*SHA1(SHA1("admin")))
        let mysqlDigest = Passwords.digests(of: "admin").first { $0.name == "MySQL 4.1+" }!.text
        let mysqlHit = Passwords.verify(target: mysqlDigest)
        #expect(mysqlHit.matched && mysqlHit.candidate == "admin")
    }

    @Test func auditsPasswordStrengthTokenSequencesAndGenerators() {
        #expect(Passwords.audit("P@ssw0rd2025").verdict == .weak)
        #expect(Passwords.audit("qwerty12345").verdict == .weak)

        let generated = Passwords.generate(length: 24, includeSymbols: true)
        #expect(generated.count == 6)
        let randomPass = generated[0].value
        #expect(randomPass.count == 24 && Passwords.audit(randomPass).verdict == .strong)

        let sequentialTokens = (1...6).map { String(format: "sess-000010%02x", $0 * 3) }.joined(separator: "\n")
        let seqAudit = Passwords.audit(sequentialTokens)
        #expect(seqAudit.kind == .tokens && seqAudit.verdict == .weak)

        let uuidV1Tokens = [
            "6ba7b810-9dad-11d1-80b4-00c04fd430c8",
            "6ba7b811-9dad-11d1-80b4-00c04fd430c8",
            "6ba7b812-9dad-11d1-80b4-00c04fd430c8"
        ].joined(separator: "\n")
        #expect(Passwords.audit(uuidV1Tokens).verdict == .weak)
    }

    @Test func bcryptVectorsRulesMasksAndMultiCoreBatchCrackEngine() async throws {
        // 1. Official OpenBSD & Apache htpasswd C reference bcrypt vectors
        #expect(Bcrypt.verify(password: "", hash: "$2a$06$DCq7YPn5Rq63x1Lad4cll.TV4S6ytwfsfvkgY8jIucDrjc8deX1s."))
        #expect(!Bcrypt.verify(password: "wrong", hash: "$2a$06$DCq7YPn5Rq63x1Lad4cll.TV4S6ytwfsfvkgY8jIucDrjc8deX1s."))
        #expect(Bcrypt.verify(password: "a", hash: "$2y$05$PkgbFd7vGfacPkahbs.BN.oCNo/8RJXmkV5xpEgYI/amfWFPv6g2K"))
        #expect(Bcrypt.verify(password: "Password123!", hash: "$2y$05$1pNN0tBWHoL5/k8QReeoV.XFRRVNTFpkae5hO5KBUZDV35FZmGJli"))
        #expect(Bcrypt.verify(password: "CorrectHorseBatteryStaple!", hash: "$2y$05$sOPDenHaS1EaEsh/ycc3wOI6wU7M51UDWmGBbe1VlYXax1UedHfeO"))

        // Round-trip Bcrypt.hash + Passwords.verify integration
        let hashed = Bcrypt.hash(password: "Northwind!26", cost: 4)
        #expect(hashed.hasPrefix("$2b$04$"))
        #expect(Bcrypt.verify(password: "Northwind!26", hash: hashed))
        let directHit = Passwords.verify(target: hashed, candidates: "nope\nNorthwind!26")
        #expect(directHit.matched && directHit.algorithm == "bcrypt" && directHit.candidate == "Northwind!26")

        // 2. Hashcat-style MutationRuleSet & MaskSpec
        let rules = MutationRuleSet(capitalize: true, uppercase: false, appendDigits: false, appendYears: true, appendSymbols: true, leet: true, reverse: false, duplicate: false)
        let expanded = rules.expand(["summer"])
        #expect(expanded.contains("Summer2025") && expanded.contains("Summer!") && expanded.contains("$umm3r"))

        let mask = try #require(MaskSpec.parse("Test?d?d"))
        #expect(mask.keyspace == 100 && mask.candidate(at: 42) == "Test42")

        // 3. Multi-core parallel batch cracking across MD5, NTLM, bcrypt, JWT HS256 + reuse detection
        let md5Summer = Passwords.digests(of: "Summer2025").first { $0.name == "MD5" }!.text
        let ntlmSummer = Passwords.digests(of: "Summer!").first { $0.name.hasPrefix("NTLM") }!.text
        let bcryptHash = Bcrypt.hash(password: "Summer2025", cost: 4)
        let jwt = try #require(JWTWorkbench.sign(headerJSON: #"{"alg":"HS256","typ":"JWT"}"#, payloadJSON: #"{"sub":"1"}"#, algorithm: "HS256", secret: "Summer2025"))

        let batchInput = """
        alice:\(md5Summer)
        bob:\(ntlmSummer)
        carol:\(bcryptHash)
        dave:\(md5Summer)
        jwt_app:\(jwt)
        """
        let batchResult = await CrackEngine.run(
            targets: batchInput,
            salt: "",
            mode: .rules,
            wordlistText: "summer",
            rules: rules
        ) { _ in }
        #expect(batchResult.isFinished)
        #expect(batchResult.matches.count == 5)
        #expect(batchResult.matches.first { $0.label == "carol" }?.candidate == "Summer2025")
        #expect(batchResult.matches.first { $0.label == "jwt_app" }?.candidate == "Summer2025")
        #expect(batchResult.policySummary.contains("reused"))

        // 4. Multi-core Mask mode cracking
        let shaTarget = Passwords.digests(of: "Test42").first { $0.name == "SHA-256" }!.text
        let maskResult = await CrackEngine.run(
            targets: "mask_user:\(shaTarget)",
            salt: "",
            mode: .mask,
            wordlistText: "",
            mask: "Test?d?d"
        ) { _ in }
        #expect(maskResult.matches.count == 1 && maskResult.matches.first?.candidate == "Test42")

        #expect(CrackEngine.hashcatCommand(for: hashed).contains("-m 3200"))
        #expect(CrackEngine.hashcatCommand(for: jwt).contains("-m 16500"))
    }

    @Test func tokenSequencerAndJWTWorkbench() throws {
        // Weak sequential tokens
        let weakTokens = (1...24).map { String(format: "tok_2026_%04d_aaaa", $0) }.joined(separator: "\n")
        let weakReport = TokenSequencer.analyze(weakTokens)
        #expect(weakReport.sampleCount == 24)
        #expect(weakReport.positionEntropy.count == 18)
        #expect(weakReport.verdict == .weak)

        // Strong random 32-byte hex tokens
        let strongTokens = (0..<24).map { _ in
            var bytes = [UInt8](repeating: 0, count: 16)
            _ = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
            return bytes.map { String(format: "%02x", $0) }.joined()
        }.joined(separator: "\n")
        let strongReport = TokenSequencer.analyze(strongTokens)
        #expect(strongReport.sampleCount == 24 && strongReport.totalEffectiveBits >= 100 && strongReport.verdict == .strong)

        // JWT Workbench: sign, decode, verify (HS256, HS512, none)
        let signed = try #require(JWTWorkbench.sign(
            headerJSON: #"{"alg":"HS256","typ":"JWT"}"#,
            payloadJSON: #"{"sub":"admin","scope":"read"}"#,
            algorithm: "HS256",
            secret: "signing-key-99"
        ))
        let decoded = try #require(JWTWorkbench.decode(signed))
        #expect(decoded.algorithm == "HS256" && decoded.payloadJSON.contains("admin"))
        #expect(JWTWorkbench.verify(token: signed, secret: "signing-key-99"))
        #expect(!JWTWorkbench.verify(token: signed, secret: "wrong-key"))

        let signed512 = try #require(JWTWorkbench.sign(headerJSON: "{}", payloadJSON: #"{"role":"root"}"#, algorithm: "HS512", secret: "k512"))
        #expect(JWTWorkbench.verify(token: signed512, secret: "k512"))

        let unsigned = try #require(JWTWorkbench.sign(headerJSON: "{}", payloadJSON: #"{"role":"admin"}"#, algorithm: "none", secret: ""))
        #expect(unsigned.hasSuffix(".") && JWTWorkbench.decode(unsigned)?.algorithm == "none")
    }

    @Test func scansWebExchangesAndIntegratesWithTimelineAndReports() throws {
        let store = Store(folder: FileManager.default.temporaryDirectory.appending(path: UUID().uuidString))
        defer { try? FileManager.default.removeItem(at: store.folder) }
        let hunt = Hunt(store: store, settings: UserDefaults(suiteName: UUID().uuidString)!)
        hunt.create(name: "Audit", allowed: "example.com", denied: "")

        // 1. Add a Binary proof
        let binData = Data("ELF-like raw sample with https://example.com/internal and AKIAIOSFODNN7EXAMPLE".utf8)
        hunt.inspectBinary(name: "sample.bin", data: binData)
        let binID = try #require(hunt.binaries.first?.id)

        // 2. Add a Network capture proof
        let netRec = NetRecord(kind: .tcp, host: "example.com", port: 8080, transport: "TCP", status: "Open", isOpen: true, milliseconds: 11, summary: "Werkzeug debug")
        let authRec = PasswordRecord(kind: .cookie, verdict: .weak, title: "Cookie sid on example.com", summary: "Missing HttpOnly and Secure")
        hunt.savePasswordAudit(authRec)
        let authID = try #require(hunt.passwordRecords.first?.id)

        // 3. Attach proofs from Binaries and Passwords to a ready Finding
        hunt.addFinding(proof: binID)
        let findingID = try #require(hunt.finding)
        hunt.toggle(authID, in: findingID)
        hunt.update(findingID) {
            $0.title = "Hardcoded endpoint and weak cookie"
            $0.notes = "Found key AKIAIOSFODNN7EXAMPLE in binary."
            $0.readyAt = Date()
        }

        // Verify navigation across pockets
        hunt.openProof(binID)
        #expect(hunt.pocket == .binaries && hunt.binary == binID)
        hunt.openProof(authID)
        #expect(hunt.pocket == .passwords && hunt.passwordRecord == authID)

        // Verify Markdown report includes all proofs and hides AWS key
        let md = Report.markdown(try #require(hunt.project))
        #expect(md.contains("### Proof 1: Binary sample.bin"))
        #expect(md.contains("### Proof 2: Cookie audit — Cookie sid on example.com"))
        #expect(!md.contains("AKIAIOSFODNN7EXAMPLE"))
        #expect(md.contains("[hidden]"))
        #expect(netRec.title == "example.com:8080")

        // Verify persistence on disk
        hunt.flush()
        let reloaded = try #require(store.load().first)
        #expect(reloaded.binaries.count == 1 && reloaded.passwordRecords.count == 1)

        // Render all 3 new pockets in NSHostingView to exercise SwiftUI view trees
        hunt.openExample()
        let hosting = NSHostingView(rootView: HuntView(hunt: hunt))
        hosting.frame = CGRect(x: 0, y: 0, width: 1160, height: 840)
        for pocket in [Pocket.network, .binaries, .passwords, .report] {
            hunt.pocket = pocket
            hosting.layoutSubtreeIfNeeded()
        }
        #expect(!hunt.netRecords.isEmpty && !hunt.binaries.isEmpty && !hunt.passwordRecords.isEmpty)
    }
}

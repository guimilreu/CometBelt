import Darwin
import Foundation
import Network
import Security
import Synchronization

// MARK: - Network Interfaces

nonisolated struct NetInterface: Identifiable, Equatable, Sendable {
    let name: String
    let addresses: [String]
    let isUp: Bool
    let isLoopback: Bool
    var id: String { name }

    var label: String {
        let addr = addresses.first.map { " (\($0))" } ?? ""
        return "\(name)\(addr)"
    }

    static func all() -> [NetInterface] {
        var list: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&list) == 0, let first = list else { return [] }
        defer { freeifaddrs(first) }

        var byName: [String: (addrs: [String], up: Bool, loopback: Bool)] = [:]
        var cursor: UnsafeMutablePointer<ifaddrs>? = first
        while let ifa = cursor {
            let name = String(cString: ifa.pointee.ifa_name)
            let flags = Int32(ifa.pointee.ifa_flags)
            let isUp = (flags & IFF_UP) != 0 && (flags & IFF_RUNNING) != 0
            let isLoop = (flags & IFF_LOOPBACK) != 0
            var entry = byName[name] ?? ([], isUp, isLoop)
            entry.up = entry.up || isUp
            entry.loopback = entry.loopback || isLoop

            if let sa = ifa.pointee.ifa_addr {
                let family = Int32(sa.pointee.sa_family)
                if family == AF_INET {
                    var sin = sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
                    var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                    if inet_ntop(AF_INET, &sin.sin_addr, &buf, socklen_t(INET_ADDRSTRLEN)) != nil {
                        let ip = String(decoding: buf.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
                        if !entry.addrs.contains(ip) { entry.addrs.append(ip) }
                    }
                } else if family == AF_INET6 {
                    var sin6 = sa.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { $0.pointee }
                    var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
                    if inet_ntop(AF_INET6, &sin6.sin6_addr, &buf, socklen_t(INET6_ADDRSTRLEN)) != nil {
                        let ip = String(decoding: buf.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
                        if !entry.addrs.contains(ip) { entry.addrs.append(ip) }
                    }
                }
            }
            byName[name] = entry
            cursor = ifa.pointee.ifa_next
        }

        return byName.map { NetInterface(name: $0.key, addresses: $0.value.addrs, isUp: $0.value.up, isLoopback: $0.value.loopback) }
            .filter { $0.isUp || !$0.addresses.isEmpty }
            .sorted { a, b in
                let aRank = a.name == "en0" ? 0 : (a.isLoopback ? 1 : (a.addresses.isEmpty ? 3 : 2))
                let bRank = b.name == "en0" ? 0 : (b.isLoopback ? 1 : (b.addresses.isEmpty ? 3 : 2))
                return (aRank, a.name) < (bRank, b.name)
            }
    }
}

// MARK: - Wireshark-Grade Packet Dissector & Layer Tree

nonisolated struct PacketLayer: Identifiable, Equatable, Sendable {
    let name: String
    let fields: [Header]
    var id: String { name }
}

nonisolated struct DissectedPacket: Identifiable, Equatable, Sendable {
    let number: Int
    let date: Date
    let linkType: UInt32
    let length: Int
    let srcIP: String
    let dstIP: String
    let srcPort: Int
    let dstPort: Int
    let proto: String
    let host: String
    let tcpFlags: String
    let info: String
    let layers: [PacketLayer]
    let payload: Data
    let rawFrame: Data
    let hasAlert: Bool

    var id: Int { number }
    var streamKey: String {
        let a = "\(srcIP):\(srcPort)", b = "\(dstIP):\(dstPort)"
        return a <= b ? "\(proto)|\(a)|\(b)" : "\(proto)|\(b)|\(a)"
    }
}

nonisolated struct StreamSegment: Identifiable, Equatable, Sendable {
    let id = UUID()
    let fromClient: Bool
    let endpoint: String
    let bytes: Data

    var text: String {
        String(decoding: bytes, as: UTF8.self)
    }
}

nonisolated struct ConversationStat: Identifiable, Equatable, Sendable {
    let endpointA: String
    let endpointB: String
    let proto: String
    let host: String
    let packets: Int
    let bytes: Int
    var id: String { "\(proto):\(endpointA)-\(endpointB)" }
}

nonisolated enum PacketDissector {
    static func dissect(number: Int, date: Date, linkType: UInt32, frame: Data, knownHosts: [String: String] = [:]) -> DissectedPacket {
        var layers: [PacketLayer] = [
            PacketLayer(name: "Frame \(number)", fields: [
                Header(name: "Timestamp", value: date.formatted(.iso8601)),
                Header(name: "Captured length", value: "\(frame.count) bytes"),
                Header(name: "Link type", value: linkTypeName(linkType))
            ])
        ]

        var ipStart = 0
        var ipVersion = 0

        switch linkType {
        case 1: // Ethernet II
            if frame.count >= 14 {
                let dstMAC = (0..<6).map { String(format: "%02x", frame[$0]) }.joined(separator: ":")
                let srcMAC = (6..<12).map { String(format: "%02x", frame[$0]) }.joined(separator: ":")
                var etherType = u16BE(frame, 12) ?? 0
                ipStart = 14
                var fields = [Header(name: "Source MAC", value: srcMAC), Header(name: "Destination MAC", value: dstMAC)]
                if (etherType == 0x8100 || etherType == 0x88A8), frame.count >= 18 {
                    let vlan = (u16BE(frame, 14) ?? 0) & 0x0FFF
                    fields.append(Header(name: "VLAN ID", value: "\(vlan)"))
                    etherType = u16BE(frame, 16) ?? 0
                    ipStart = 18
                }
                fields.append(Header(name: "EtherType", value: String(format: "0x%04x", etherType)))
                layers.append(PacketLayer(name: "Ethernet II", fields: fields))
                if etherType == 0x0800 { ipVersion = 4 }
                else if etherType == 0x86DD { ipVersion = 6 }
                else if etherType == 0x0806 {
                    layers.append(PacketLayer(name: "ARP", fields: [Header(name: "Info", value: "Address Resolution Protocol")]))
                    return DissectedPacket(
                        number: number, date: date, linkType: linkType, length: frame.count,
                        srcIP: srcMAC, dstIP: dstMAC, srcPort: 0, dstPort: 0, proto: "ARP",
                        host: "", tcpFlags: "", info: "ARP \(srcMAC) → \(dstMAC)",
                        layers: layers, payload: Data(), rawFrame: frame, hasAlert: false
                    )
                }
            }
        case 0: // BSD Loopback
            if frame.count > 4 {
                let fam = u32LE(frame, 0) ?? 0
                let famBE = u32BE(frame, 0) ?? 0
                ipStart = 4
                if fam == 2 || famBE == 2 { ipVersion = 4 }
                else if [24, 28, 30].contains(fam) || [24, 28, 30].contains(famBE) { ipVersion = 6 }
                layers.append(PacketLayer(name: "BSD Loopback", fields: [Header(name: "Family", value: ipVersion == 6 ? "IPv6" : "IPv4")]))
            }
        case 12, 101:
            if !frame.isEmpty { ipVersion = Int(frame[0] >> 4) }
        case 113:
            if frame.count >= 16, let proto = u16BE(frame, 14) {
                ipStart = 16
                ipVersion = proto == 0x0800 ? 4 : (proto == 0x86DD ? 6 : 0)
            }
        default:
            break
        }

        var srcIP = "", dstIP = "", l4Start = 0, ipEnd = frame.count, nextProto: UInt8 = 0
        if ipVersion == 4, frame.count >= ipStart + 20 {
            let ihl = Int(frame[ipStart] & 0x0F) * 4
            let totalLen = Int(u16BE(frame, ipStart + 2) ?? 0)
            let ident = u16BE(frame, ipStart + 4) ?? 0
            let ttl = frame[ipStart + 8]
            nextProto = frame[ipStart + 9]
            srcIP = "\(frame[ipStart + 12]).\(frame[ipStart + 13]).\(frame[ipStart + 14]).\(frame[ipStart + 15])"
            dstIP = "\(frame[ipStart + 16]).\(frame[ipStart + 17]).\(frame[ipStart + 18]).\(frame[ipStart + 19])"
            l4Start = ipStart + max(20, ihl)
            ipEnd = totalLen >= 20 ? min(frame.count, ipStart + totalLen) : frame.count
            layers.append(PacketLayer(name: "Internet Protocol v4", fields: [
                Header(name: "Source", value: srcIP),
                Header(name: "Destination", value: dstIP),
                Header(name: "TTL", value: "\(ttl)"),
                Header(name: "Identification", value: String(format: "0x%04x", ident)),
                Header(name: "Header length", value: "\(ihl) bytes"),
                Header(name: "Total length", value: "\(totalLen) bytes")
            ]))
        } else if ipVersion == 6, frame.count >= ipStart + 40 {
            let payloadLen = Int(u16BE(frame, ipStart + 4) ?? 0)
            nextProto = frame[ipStart + 6]
            let hopLimit = frame[ipStart + 7]
            srcIP = formatIPv6(frame, ipStart + 8)
            dstIP = formatIPv6(frame, ipStart + 24)
            l4Start = ipStart + 40
            ipEnd = min(frame.count, l4Start + payloadLen)
            layers.append(PacketLayer(name: "Internet Protocol v6", fields: [
                Header(name: "Source", value: srcIP),
                Header(name: "Destination", value: dstIP),
                Header(name: "Hop limit", value: "\(hopLimit)"),
                Header(name: "Payload length", value: "\(payloadLen) bytes")
            ]))
        } else {
            return DissectedPacket(
                number: number, date: date, linkType: linkType, length: frame.count,
                srcIP: "", dstIP: "", srcPort: 0, dstPort: 0, proto: "RAW",
                host: "", tcpFlags: "", info: "Unparsed frame (\(frame.count) B)",
                layers: layers, payload: frame, rawFrame: frame, hasAlert: false
            )
        }

        var srcPort = 0, dstPort = 0, proto = "IP/\(nextProto)", flagsStr = "", info = ""
        var appPayload = Data()
        var host = knownHosts[dstIP.lowercased()] ?? knownHosts[srcIP.lowercased()] ?? ""
        var hasAlert = false

        if nextProto == 6, ipEnd >= l4Start + 20 { // TCP
            proto = "TCP"
            srcPort = Int(u16BE(frame, l4Start) ?? 0)
            dstPort = Int(u16BE(frame, l4Start + 2) ?? 0)
            let seq = u32BE(frame, l4Start + 4) ?? 0
            let ack = u32BE(frame, l4Start + 8) ?? 0
            let dataOff = max(20, Int(frame[l4Start + 12] >> 4) * 4)
            let flags = frame[l4Start + 13]
            let win = u16BE(frame, l4Start + 14) ?? 0
            flagsStr = formatTCPFlags(flags)
            if l4Start + dataOff <= ipEnd {
                appPayload = frame.subdata(in: (l4Start + dataOff)..<ipEnd)
            }
            layers.append(PacketLayer(name: "Transmission Control Protocol", fields: [
                Header(name: "Source port", value: "\(srcPort)"),
                Header(name: "Destination port", value: "\(dstPort)"),
                Header(name: "Flags", value: flagsStr.isEmpty ? "None" : flagsStr),
                Header(name: "Sequence", value: "\(seq)"),
                Header(name: "Acknowledgment", value: "\(ack)"),
                Header(name: "Window", value: "\(win)"),
                Header(name: "Payload", value: "\(appPayload.count) bytes")
            ]))
            info = "\(srcPort) → \(dstPort) [\(flagsStr)] Len=\(appPayload.count)"

            // Inspect application layer on TCP
            if !appPayload.isEmpty {
                if let tlsLayer = dissectTLS(appPayload) {
                    proto = "TLS"
                    layers.append(tlsLayer.layer)
                    info = tlsLayer.info
                    if let sni = tlsLayer.sni { host = sni }
                } else if let httpLayer = dissectHTTP(appPayload) {
                    proto = "HTTP"
                    layers.append(httpLayer.layer)
                    info = httpLayer.info
                    if let h = httpLayer.host { host = h }
                    if httpLayer.cleartextSecret { hasAlert = true }
                } else if let dnsLayer = (srcPort == 53 || dstPort == 53) && appPayload.count > 14 ? dissectDNS(appPayload.dropFirst(2)) : nil {
                    proto = "DNS"
                    layers.append(dnsLayer.layer)
                    info = dnsLayer.info
                    if let q = dnsLayer.host { host = q }
                } else {
                    let head = String(decoding: appPayload.prefix(80), as: UTF8.self)
                    if head.hasPrefix("SSH-") { proto = "SSH"; info = head.trimmingCharacters(in: .whitespacesAndNewlines) }
                    else if head.hasPrefix("USER ") || head.hasPrefix("PASS ") {
                        proto = "FTP"
                        info = head.trimmingCharacters(in: .whitespacesAndNewlines)
                        hasAlert = true
                    }
                }
            }
        } else if nextProto == 17, ipEnd >= l4Start + 8 { // UDP
            proto = "UDP"
            srcPort = Int(u16BE(frame, l4Start) ?? 0)
            dstPort = Int(u16BE(frame, l4Start + 2) ?? 0)
            let udpLen = Int(u16BE(frame, l4Start + 4) ?? 0)
            if l4Start + 8 <= ipEnd {
                appPayload = frame.subdata(in: (l4Start + 8)..<ipEnd)
            }
            layers.append(PacketLayer(name: "User Datagram Protocol", fields: [
                Header(name: "Source port", value: "\(srcPort)"),
                Header(name: "Destination port", value: "\(dstPort)"),
                Header(name: "Length", value: "\(udpLen) bytes")
            ]))
            info = "\(srcPort) → \(dstPort) Len=\(appPayload.count)"
            if (srcPort == 53 || dstPort == 53 || srcPort == 5353 || dstPort == 5353),
               let dnsLayer = dissectDNS(appPayload) {
                proto = (srcPort == 5353 || dstPort == 5353) ? "mDNS" : "DNS"
                layers.append(dnsLayer.layer)
                info = dnsLayer.info
                if let q = dnsLayer.host { host = q }
            }
        } else if nextProto == 1 || nextProto == 58, ipEnd >= l4Start + 4 { // ICMP / ICMPv6
            proto = nextProto == 1 ? "ICMP" : "ICMPv6"
            let icmpType = frame[l4Start], icmpCode = frame[l4Start + 1]
            let typeLabel = nextProto == 1
                ? (icmpType == 8 ? "Echo Request" : icmpType == 0 ? "Echo Reply" : icmpType == 3 ? "Destination Unreachable" : icmpType == 11 ? "Time Exceeded" : "Type \(icmpType)")
                : (icmpType == 128 ? "Echo Request" : icmpType == 129 ? "Echo Reply" : "Type \(icmpType)")
            layers.append(PacketLayer(name: proto, fields: [
                Header(name: "Type", value: "\(icmpType) (\(typeLabel))"),
                Header(name: "Code", value: "\(icmpCode)")
            ]))
            info = "\(typeLabel) (code \(icmpCode))"
            appPayload = frame.subdata(in: l4Start..<ipEnd)
        }

        if host.isEmpty { host = dstIP }

        return DissectedPacket(
            number: number, date: date, linkType: linkType, length: frame.count,
            srcIP: srcIP, dstIP: dstIP, srcPort: srcPort, dstPort: dstPort,
            proto: proto, host: host.lowercased(), tcpFlags: flagsStr, info: info,
            layers: layers, payload: appPayload, rawFrame: frame, hasAlert: hasAlert
        )
    }

    static func dissectPCAP(_ data: Data) -> [DissectedPacket] {
        guard data.count >= 24 else { return [] }
        let magic = u32LE(data, 0) ?? 0
        let rawFrames: [(Date, UInt32, Data)]
        if magic == 0x0A0D_0D0A {
            rawFrames = readPCAPNGFrames(data)
        } else if [0xA1B2_C3D4, 0xA1B2_3C4D, 0xD4C3_B2A1, 0x4D3C_B2A1].contains(magic) {
            rawFrames = readClassicPCAPFrames(data, magic: magic)
        } else {
            return []
        }

        var knownHosts: [String: String] = [:]
        var packets: [DissectedPacket] = []
        packets.reserveCapacity(min(rawFrames.count, 5000))
        for (idx, item) in rawFrames.prefix(5000).enumerated() {
            let pkt = dissect(number: idx + 1, date: item.0, linkType: item.1, frame: item.2, knownHosts: knownHosts)
            if pkt.proto == "DNS" {
                for layer in pkt.layers where layer.name == "Domain Name System" {
                    for field in layer.fields where field.name.hasPrefix("Answer A") {
                        let parts = field.value.components(separatedBy: " → ")
                        if parts.count == 2 { knownHosts[parts[1].lowercased()] = parts[0].lowercased() }
                    }
                }
            } else if !pkt.host.isEmpty && pkt.host != pkt.dstIP {
                knownHosts[pkt.dstIP.lowercased()] = pkt.host
            }
            packets.append(pkt)
        }
        return packets
    }

    static func followStream(for packet: DissectedPacket, in packets: [DissectedPacket]) -> [StreamSegment] {
        let key = packet.streamKey
        let matching = packets.filter { $0.streamKey == key && !$0.payload.isEmpty }
        guard let first = matching.first else { return [] }
        let clientSide = "\(first.srcIP):\(first.srcPort)"
        var segments: [StreamSegment] = []
        for pkt in matching {
            let fromClient = "\(pkt.srcIP):\(pkt.srcPort)" == clientSide
            let ep = "\(pkt.srcIP):\(pkt.srcPort) → \(pkt.dstIP):\(pkt.dstPort)"
            if let last = segments.last, last.fromClient == fromClient {
                segments[segments.count - 1] = StreamSegment(fromClient: fromClient, endpoint: last.endpoint, bytes: last.bytes + pkt.payload)
            } else {
                segments.append(StreamSegment(fromClient: fromClient, endpoint: ep, bytes: pkt.payload))
            }
        }
        return segments
    }

    static func conversations(in packets: [DissectedPacket]) -> [ConversationStat] {
        var map: [String: (a: String, b: String, proto: String, host: String, count: Int, bytes: Int)] = [:]
        for pkt in packets {
            let key = pkt.streamKey
            if var cur = map[key] {
                cur.count += 1
                cur.bytes += pkt.length
                if !pkt.host.isEmpty && pkt.host != pkt.dstIP { cur.host = pkt.host }
                if pkt.proto != "TCP" && pkt.proto != "UDP" { cur.proto = pkt.proto }
                map[key] = cur
            } else {
                let a = pkt.srcPort > 0 ? "\(pkt.srcIP):\(pkt.srcPort)" : pkt.srcIP
                let b = pkt.dstPort > 0 ? "\(pkt.dstIP):\(pkt.dstPort)" : pkt.dstIP
                map[key] = (a, b, pkt.proto, pkt.host, 1, pkt.length)
            }
        }
        return map.values
            .map { ConversationStat(endpointA: $0.a, endpointB: $0.b, proto: $0.proto, host: $0.host, packets: $0.count, bytes: $0.bytes) }
            .sorted { ($0.bytes, $0.packets) > ($1.bytes, $1.packets) }
    }

    // MARK: App Dissectors

    private static func dissectTLS(_ data: Data) -> (layer: PacketLayer, info: String, sni: String?)? {
        guard data.count >= 6, [0x14, 0x15, 0x16, 0x17].contains(data[0]), data[1] == 0x03 else { return nil }
        let recType = switch data[0] {
        case 0x14: "ChangeCipherSpec"
        case 0x15: "Alert"
        case 0x16: "Handshake"
        default: "Application Data"
        }
        let ver = switch data[2] {
        case 0x00: "SSL 3.0"
        case 0x01: "TLS 1.0"
        case 0x02: "TLS 1.1"
        case 0x03: "TLS 1.2/1.3"
        default: "TLS"
        }
        var fields = [Header(name: "Record", value: recType), Header(name: "Record version", value: ver)]
        var info = "\(ver) \(recType)"
        var sni: String?
        if data[0] == 0x16, data.count > 43, data[5] == 0x01 {
            info = "Client Hello"
            fields.append(Header(name: "Handshake", value: "Client Hello"))
            if let extracted = extractSNI(data) {
                sni = extracted
                fields.append(Header(name: "SNI", value: extracted))
                info = "Client Hello (SNI=\(extracted))"
            }
        } else if data[0] == 0x16, data.count > 9, data[5] == 0x02 {
            info = "Server Hello"
            fields.append(Header(name: "Handshake", value: "Server Hello"))
        }
        return (PacketLayer(name: "Transport Layer Security", fields: fields), info, sni)
    }

    private static func dissectHTTP(_ data: Data) -> (layer: PacketLayer, info: String, host: String?, cleartextSecret: Bool)? {
        let headText = String(decoding: data.prefix(2048), as: UTF8.self)
        let verbs = ["GET ", "POST ", "PUT ", "DELETE ", "PATCH ", "HEAD ", "OPTIONS ", "HTTP/1."]
        guard verbs.contains(where: { headText.hasPrefix($0) }) else { return nil }
        let headEnd = headText.range(of: "\r\n\r\n")?.lowerBound ?? headText.endIndex
        let lines = headText[..<headEnd].components(separatedBy: "\r\n").filter { !$0.isEmpty }
        guard let first = lines.first else { return nil }
        var fields = [Header(name: "Start line", value: first)]
        var host: String?
        var alert = false
        for line in lines.dropFirst().prefix(20) {
            if let colon = line.firstIndex(of: ":") {
                let k = String(line[..<colon]).trimmingCharacters(in: .whitespaces)
                let v = String(line[line.index(after: colon)...]).trimmingCharacters(in: .whitespaces)
                fields.append(Header(name: k, value: v))
                if k.caseInsensitiveCompare("Host") == .orderedSame {
                    host = v.split(separator: ":").first.map(String.init)
                }
                if k.caseInsensitiveCompare("Authorization") == .orderedSame || k.caseInsensitiveCompare("Cookie") == .orderedSame {
                    alert = true
                }
            }
        }
        return (PacketLayer(name: "Hypertext Transfer Protocol", fields: fields), first, host, alert)
    }

    private static func dissectDNS(_ raw: Data) -> (layer: PacketLayer, info: String, host: String?)? {
        let data = Data(raw)
        guard data.count >= 12,
              let txid = u16BE(data, 0),
              let flags = u16BE(data, 2),
              let qCount = u16BE(data, 4),
              let aCount = u16BE(data, 6),
              qCount <= 16, aCount <= 64, qCount > 0 || aCount > 0 else { return nil }
        let isResp = (flags & 0x8000) != 0
        var fields = [
            Header(name: "Transaction ID", value: String(format: "0x%04x", txid)),
            Header(name: "Kind", value: isResp ? "Response" : "Query")
        ]
        var pos = 12, primaryHost: String?, summaryParts: [String] = []
        for _ in 0..<qCount {
            guard let (name, next) = readDNSName(data, at: pos), next + 4 <= data.count, let qt = u16BE(data, next) else { return nil }
            pos = next + 4
            if primaryHost == nil && !name.isEmpty { primaryHost = name }
            let tn = dnsTypeName(qt)
            fields.append(Header(name: "Question", value: "\(tn) \(name)"))
            summaryParts.append("\(tn) \(name)")
        }
        for _ in 0..<aCount {
            guard let (name, next) = readDNSName(data, at: pos), next + 10 <= data.count,
                  let rt = u16BE(data, next), let rdlen = u16BE(data, next + 8) else { break }
            let rStart = next + 10, rEnd = rStart + Int(rdlen)
            guard rEnd <= data.count else { break }
            pos = rEnd
            let tn = dnsTypeName(rt)
            let val = parseDNSRData(data, type: rt, start: rStart, length: Int(rdlen))
            fields.append(Header(name: "Answer \(tn)", value: "\(name) → \(val)"))
            if summaryParts.count < 3 { summaryParts.append(val) }
        }
        let prefix = isResp ? "Response: " : "Query: "
        return (PacketLayer(name: "Domain Name System", fields: fields), prefix + summaryParts.joined(separator: ", "), primaryHost)
    }

    private static func extractSNI(_ data: Data) -> String? {
        guard data.count > 43, data[0] == 0x16, data[5] == 0x01 else { return nil }
        var pos = 43
        guard pos < data.count else { return nil }
        pos += 1 + Int(data[pos])
        guard pos + 2 <= data.count, let suitesLen = u16BE(data, pos) else { return nil }
        pos += 2 + Int(suitesLen)
        guard pos + 1 <= data.count else { return nil }
        pos += 1 + Int(data[pos])
        guard pos + 2 <= data.count, let extLenTotal = u16BE(data, pos) else { return nil }
        pos += 2
        let end = min(data.count, pos + Int(extLenTotal))
        while pos + 4 <= end {
            guard let extType = u16BE(data, pos), let extLen = u16BE(data, pos + 2) else { return nil }
            pos += 4
            guard pos + Int(extLen) <= end else { return nil }
            if extType == 0x0000, extLen >= 5 {
                var inner = pos + 2
                let innerEnd = pos + Int(extLen)
                while inner + 3 <= innerEnd {
                    let nt = data[inner]
                    guard let nl = u16BE(data, inner + 1) else { break }
                    inner += 3
                    guard inner + Int(nl) <= innerEnd else { break }
                    if nt == 0 { return String(data: data.subdata(in: inner..<(inner + Int(nl))), encoding: .utf8) }
                    inner += Int(nl)
                }
            }
            pos += Int(extLen)
        }
        return nil
    }

    private static func readClassicPCAPFrames(_ data: Data, magic: UInt32) -> [(Date, UInt32, Data)] {
        let little = (magic == 0xA1B2_C3D4 || magic == 0xA1B2_3C4D)
        let nanos = (magic == 0xA1B2_3C4D || magic == 0x4D3C_B2A1)
        func u32(_ o: Int) -> UInt32? { little ? u32LE(data, o) : u32BE(data, o) }
        guard let link = u32(20) else { return [] }
        var off = 24, out: [(Date, UInt32, Data)] = []
        while off + 16 <= data.count {
            guard let s = u32(off), let sub = u32(off + 4), let len = u32(off + 8) else { break }
            off += 16
            guard off + Int(len) <= data.count else { break }
            let d = Date(timeIntervalSince1970: Double(s) + Double(sub) / (nanos ? 1e9 : 1e6))
            out.append((d, link & 0xFFFF, data.subdata(in: off..<(off + Int(len)))))
            off += Int(len)
        }
        return out
    }

    private static func readPCAPNGFrames(_ data: Data) -> [(Date, UInt32, Data)] {
        var off = 0, little = true
        var ifaces: [(UInt32, Double)] = []
        var out: [(Date, UInt32, Data)] = []
        func u16(_ a: Int) -> UInt16? { little ? u16LE(data, a) : u16BE(data, a) }
        func u32(_ a: Int) -> UInt32? { little ? u32LE(data, a) : u32BE(data, a) }
        while off + 12 <= data.count {
            if u32LE(data, off) == 0x0A0D_0D0A, off + 16 <= data.count, let bom = u32LE(data, off + 8) {
                little = (bom == 0x1A2B_3C4D)
                ifaces.removeAll()
            }
            guard let bt = u32(off), let bl = u32(off + 4), bl >= 12, off + Int(bl) <= data.count else { break }
            if bt == 1, bl >= 16 {
                ifaces.append((UInt32(u16(off + 8) ?? 1), 1_000_000))
            } else if bt == 6, bl >= 32 {
                let idx = Int(u32(off + 8) ?? 0)
                let hi = UInt64(u32(off + 12) ?? 0), lo = UInt64(u32(off + 16) ?? 0)
                let cap = Int(u32(off + 20) ?? 0)
                if cap >= 0, off + 28 + cap <= off + Int(bl) - 4 {
                    let meta = ifaces.indices.contains(idx) ? ifaces[idx] : (UInt32(1), 1_000_000.0)
                    out.append((Date(timeIntervalSince1970: Double((hi << 32) | lo) / meta.1), meta.0, data.subdata(in: (off + 28)..<(off + 28 + cap))))
                }
            }
            off += (Int(bl) + 3) & ~3
        }
        return out
    }

    static func readDNSName(_ data: Data, at start: Int) -> (String, Int)? {
        var labels: [String] = [], pos = start, endPos: Int?, hops = 0
        while pos < data.count, hops < 32 {
            hops += 1
            let len = Int(data[pos])
            if len == 0 { return (labels.joined(separator: "."), endPos ?? (pos + 1)) }
            if (len & 0xC0) == 0xC0 {
                guard pos + 1 < data.count else { return nil }
                if endPos == nil { endPos = pos + 2 }
                pos = ((len & 0x3F) << 8) | Int(data[pos + 1])
            } else if (len & 0xC0) == 0 {
                guard pos + 1 + len <= data.count else { return nil }
                labels.append(String(decoding: data.subdata(in: (pos + 1)..<(pos + 1 + len)), as: UTF8.self))
                pos += 1 + len
            } else { return nil }
        }
        return nil
    }

    static func parseDNSRData(_ data: Data, type: UInt16, start: Int, length: Int) -> String {
        guard start + length <= data.count else { return "" }
        switch type {
        case 1 where length == 4:
            return "\(data[start]).\(data[start + 1]).\(data[start + 2]).\(data[start + 3])"
        case 28 where length == 16:
            return formatIPv6(data, start)
        case 2, 5, 12:
            return readDNSName(data, at: start)?.0 ?? ""
        case 15 where length > 2:
            let pref = u16BE(data, start) ?? 0
            let ex = readDNSName(data, at: start + 2)?.0 ?? ""
            return "\(pref) \(ex)"
        case 16 where length >= 1:
            var pos = start, parts: [String] = []
            while pos < start + length {
                let l = Int(data[pos]); pos += 1
                guard pos + l <= start + length else { break }
                parts.append(String(decoding: data.subdata(in: pos..<(pos + l)), as: UTF8.self))
                pos += l
            }
            return parts.joined()
        case 6: // SOA
            guard let (mname, p1) = readDNSName(data, at: start),
                  let (rname, p2) = readDNSName(data, at: p1),
                  p2 + 4 <= start + length, let serial = u32BE(data, p2) else { return "SOA" }
            return "\(mname) \(rname) serial=\(serial)"
        case 257 where length >= 3: // CAA
            let flags = data[start]
            let tagLen = Int(data[start + 1])
            guard start + 2 + tagLen <= start + length else { return "CAA" }
            let tag = String(decoding: data.subdata(in: (start + 2)..<(start + 2 + tagLen)), as: UTF8.self)
            let val = String(decoding: data.subdata(in: (start + 2 + tagLen)..<(start + length)), as: UTF8.self)
            return "\(flags) \(tag) \"\(val)\""
        case 33 where length > 6: // SRV
            let prio = u16BE(data, start) ?? 0, weight = u16BE(data, start + 2) ?? 0, port = u16BE(data, start + 4) ?? 0
            let target = readDNSName(data, at: start + 6)?.0 ?? ""
            return "\(prio) \(weight) \(port) \(target)"
        default:
            return data.subdata(in: start..<(start + min(length, 32))).map { String(format: "%02x", $0) }.joined()
        }
    }

    static func dnsTypeName(_ code: UInt16) -> String {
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
        case 257: "CAA"
        default: "TYPE\(code)"
        }
    }

    private static func formatTCPFlags(_ f: UInt8) -> String {
        var out: [String] = []
        if (f & 0x02) != 0 { out.append("SYN") }
        if (f & 0x10) != 0 { out.append("ACK") }
        if (f & 0x08) != 0 { out.append("PSH") }
        if (f & 0x01) != 0 { out.append("FIN") }
        if (f & 0x04) != 0 { out.append("RST") }
        if (f & 0x20) != 0 { out.append("URG") }
        return out.joined(separator: ",")
    }

    private static func linkTypeName(_ link: UInt32) -> String {
        switch link {
        case 0: "BSD Loopback (0)"
        case 1: "Ethernet (1)"
        case 12, 101: "Raw IP (\(link))"
        case 113: "Linux SLL (113)"
        default: "LinkType \(link)"
        }
    }

    private static func formatIPv6(_ data: Data, _ start: Int) -> String {
        guard start + 16 <= data.count else { return "::" }
        var addr = in6_addr()
        withUnsafeMutableBytes(of: &addr) { dest in
            data.copyBytes(to: dest.bindMemory(to: UInt8.self), from: start..<(start + 16))
        }
        var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        if inet_ntop(AF_INET6, &addr, &buf, socklen_t(INET6_ADDRSTRLEN)) != nil {
            return String(decoding: buf.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
        }
        return "::"
    }

    private static func u16BE(_ d: Data, _ o: Int) -> UInt16? { guard o + 2 <= d.count else { return nil }; return (UInt16(d[o]) << 8) | UInt16(d[o + 1]) }
    private static func u16LE(_ d: Data, _ o: Int) -> UInt16? { guard o + 2 <= d.count else { return nil }; return UInt16(d[o]) | (UInt16(d[o + 1]) << 8) }
    private static func u32BE(_ d: Data, _ o: Int) -> UInt32? { guard o + 4 <= d.count else { return nil }; return (UInt32(d[o]) << 24) | (UInt32(d[o + 1]) << 16) | (UInt32(d[o + 2]) << 8) | UInt32(d[o + 3]) }
    private static func u32LE(_ d: Data, _ o: Int) -> UInt32? { guard o + 4 <= d.count else { return nil }; return UInt32(d[o]) | (UInt32(d[o + 1]) << 8) | (UInt32(d[o + 2]) << 16) | (UInt32(d[o + 3]) << 24) }
}

// MARK: - Wireshark-Style Display Filter Engine

nonisolated enum PacketFilter {
    /// Supports expressions like `tcp && port == 443`, `dns || tls`, `!icmp`, `host contains "api"`, `contains "Bearer"`.
    static func matches(_ packet: DissectedPacket, query raw: String) -> Bool {
        let query = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !query.isEmpty else { return true }

        // OR groups (`||`)
        let orParts = query.components(separatedBy: "||")
        return orParts.contains { orBranch in
            // AND terms (`&&`)
            let andParts = orBranch.components(separatedBy: "&&")
            return andParts.allSatisfy { rawTerm in
                var term = rawTerm.trimmingCharacters(in: .whitespaces)
                guard !term.isEmpty else { return true }
                var negated = false
                if term.hasPrefix("!") {
                    negated = true
                    term = String(term.dropFirst()).trimmingCharacters(in: .whitespaces)
                }
                let ok = evalAtom(packet, term: term)
                return negated ? !ok : ok
            }
        }
    }

    private static func evalAtom(_ pkt: DissectedPacket, term: String) -> Bool {
        let lower = term.lowercased()
        // Bare protocol tokens
        if ["tcp", "udp", "dns", "mdns", "tls", "http", "icmp", "icmpv6", "ssh", "ftp", "arp"].contains(lower) {
            return pkt.proto.lowercased() == lower || pkt.layers.contains { $0.name.lowercased().contains(lower) }
        }
        if lower == "alert" || lower == "alerts" { return pkt.hasAlert }

        // `contains "value"`
        if lower.hasPrefix("contains ") {
            let needle = unquote(String(term.dropFirst(9)))
            let payloadStr = String(decoding: pkt.payload, as: UTF8.self).lowercased()
            return pkt.info.lowercased().contains(needle) || pkt.host.contains(needle) || payloadStr.contains(needle)
        }

        // `field op value`
        for op in ["==", "!=", ">=", "<=", ">", "<", " contains "] {
            if let range = lower.range(of: op) {
                let field = String(lower[..<range.lowerBound]).trimmingCharacters(in: .whitespaces)
                let rawVal = String(term[range.upperBound...]).trimmingCharacters(in: .whitespaces)
                let val = unquote(rawVal)
                let result = compare(pkt, field: field, op: op.trimmingCharacters(in: .whitespaces), val: val)
                return result
            }
        }

        // Fallback free-text search across packet fields
        return pkt.proto.lowercased().contains(lower)
            || pkt.host.contains(lower)
            || pkt.srcIP.lowercased().contains(lower)
            || pkt.dstIP.lowercased().contains(lower)
            || pkt.info.lowercased().contains(lower)
            || "\(pkt.srcPort)" == lower
            || "\(pkt.dstPort)" == lower
            || String(decoding: pkt.payload.prefix(2048), as: UTF8.self).lowercased().contains(lower)
    }

    private static func compare(_ pkt: DissectedPacket, field: String, op: String, val: String) -> Bool {
        func strMatch(_ actual: String) -> Bool {
            let a = actual.lowercased()
            return switch op {
            case "==": a == val
            case "!=": a != val
            case "contains": a.contains(val)
            default: false
            }
        }
        func intMatch(_ actual: Int) -> Bool {
            guard let target = Int(val) else { return false }
            return switch op {
            case "==": actual == target
            case "!=": actual != target
            case ">": actual > target
            case "<": actual < target
            case ">=": actual >= target
            case "<=": actual <= target
            default: false
            }
        }

        switch field {
        case "port": return intMatch(pkt.srcPort) || intMatch(pkt.dstPort)
        case "src.port", "tcp.srcport", "udp.srcport": return intMatch(pkt.srcPort)
        case "dst.port", "tcp.dstport", "udp.dstport": return intMatch(pkt.dstPort)
        case "length", "len", "frame.len": return intMatch(pkt.length)
        case "ip", "ip.addr": return strMatch(pkt.srcIP) || strMatch(pkt.dstIP)
        case "src", "ip.src": return strMatch(pkt.srcIP)
        case "dst", "ip.dst": return strMatch(pkt.dstIP)
        case "host", "http.host", "tls.sni", "dns.name": return strMatch(pkt.host)
        case "proto": return strMatch(pkt.proto)
        case "tcp.flags", "flags": return strMatch(pkt.tcpFlags)
        case "info": return strMatch(pkt.info)
        default: return strMatch(pkt.info)
        }
    }

    private static func unquote(_ text: String) -> String {
        text.trimmingCharacters(in: CharacterSet(charactersIn: " \"'")).lowercased()
    }
}

// MARK: - PCAP Exporter

nonisolated enum PcapWriter {
    static func write(_ packets: [DissectedPacket]) -> Data {
        let linkType = packets.first?.linkType ?? 1
        var out = Data()
        func appendU16(_ v: UInt16) { out.append(contentsOf: [UInt8(v & 0xFF), UInt8(v >> 8)]) }
        func appendU32(_ v: UInt32) { out.append(contentsOf: [UInt8(v & 0xFF), UInt8((v >> 8) & 0xFF), UInt8((v >> 16) & 0xFF), UInt8(v >> 24)]) }

        appendU32(0xA1B2_C3D4) // magic (little endian microseconds)
        appendU16(2); appendU16(4)
        appendU32(0); appendU32(0)
        appendU32(65_535)
        appendU32(linkType)

        for pkt in packets {
            let ts = pkt.date.timeIntervalSince1970
            let sec = UInt32(max(0, floor(ts)))
            let usec = UInt32(max(0, (ts - floor(ts)) * 1_000_000))
            appendU32(sec); appendU32(usec)
            appendU32(UInt32(pkt.rawFrame.count)); appendU32(UInt32(pkt.rawFrame.count))
            out.append(pkt.rawFrame)
        }
        return out
    }
}

// MARK: - Live Packet Capture Session (macOS tcpdump / BPF)

nonisolated final class LiveCaptureEngine: Sendable {
    private struct State: @unchecked Sendable {
        var process: Process?
        var readTask: Task<Void, Never>?
        var fifoURL: URL?
        var pidFile: URL?
        var isRunning = false
    }

    private let state = Mutex(State())

    static var hasDirectBPFAccess: Bool {
        access("/dev/bpf0", R_OK) == 0
    }

    func start(
        interface: String,
        bpfFilter: String,
        onPacket: @escaping @Sendable (DissectedPacket) -> Void,
        onError: @escaping @Sendable (String) -> Void
    ) {
        stop()
        let cleanIface = interface.filter { $0.isLetter || $0.isNumber || $0 == "_" || $0 == "-" }
        guard !cleanIface.isEmpty else {
            onError("Choose a valid network interface")
            return
        }
        let cleanBPF = bpfFilter.trimmingCharacters(in: .whitespacesAndNewlines)

        if Self.hasDirectBPFAccess {
            startDirect(interface: cleanIface, bpf: cleanBPF, onPacket: onPacket, onError: onError)
        } else {
            startPrivilegedViaFIFO(interface: cleanIface, bpf: cleanBPF, onPacket: onPacket, onError: onError)
        }
    }

    func stop() {
        let (proc, task, fifo, pidFile) = state.withLock { st -> (Process?, Task<Void, Never>?, URL?, URL?) in
            st.isRunning = false
            let res = (st.process, st.readTask, st.fifoURL, st.pidFile)
            st.process = nil; st.readTask = nil; st.fifoURL = nil; st.pidFile = nil
            return res
        }
        task?.cancel()
        if let proc, proc.isRunning { proc.terminate() }
        if let pidFile, let pidText = try? String(contentsOf: pidFile, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines),
           let pid = Int32(pidText), pid > 1 {
            kill(pid, SIGTERM)
        }
        if let fifo { try? FileManager.default.removeItem(at: fifo) }
        if let pidFile { try? FileManager.default.removeItem(at: pidFile) }
    }

    private func startDirect(
        interface: String,
        bpf: String,
        onPacket: @escaping @Sendable (DissectedPacket) -> Void,
        onError: @escaping @Sendable (String) -> Void
    ) {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/sbin/tcpdump")
        var args = ["-i", interface, "-U", "-n", "-s", "65535", "-w", "-"]
        if !bpf.isEmpty { args += bpf.split(separator: " ").map(String.init) }
        proc.arguments = args

        let stdout = Pipe()
        let stderr = Pipe()
        proc.standardOutput = stdout
        proc.standardError = stderr

        do {
            try proc.run()
        } catch {
            onError("Could not start tcpdump: \(error.localizedDescription)")
            return
        }

        let readerTask = Task.detached { [weak self] in
            Self.streamPCAP(from: stdout.fileHandleForReading, onPacket: onPacket)
            proc.waitUntilExit()
            if proc.terminationStatus != 0, self?.state.withLock({ $0.isRunning }) == true {
                let errText = String(decoding: stderr.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
                if !errText.isEmpty { onError(errText) }
            }
        }

        state.withLock { st in
            st.process = proc
            st.readTask = readerTask
            st.isRunning = true
        }
    }

    private func startPrivilegedViaFIFO(
        interface: String,
        bpf: String,
        onPacket: @escaping @Sendable (DissectedPacket) -> Void,
        onError: @escaping @Sendable (String) -> Void
    ) {
        let base = FileManager.default.temporaryDirectory
        let token = UUID().uuidString
        let fifo = base.appending(path: "cometbelt-cap-\(token).pcap")
        let pidFile = base.appending(path: "cometbelt-cap-\(token).pid")
        guard mkfifo(fifo.path, 0o600) == 0 else {
            onError("Could not create live capture pipe")
            return
        }

        // Escape single quotes safely for shell
        func sq(_ s: String) -> String { "'" + s.replacingOccurrences(of: "'", with: #"'\''"#) + "'" }
        let bpfArg = bpf.isEmpty ? "" : " " + bpf.split(separator: " ").map { sq(String($0)) }.joined(separator: " ")
        let shellCmd = "(/usr/sbin/tcpdump -i \(sq(interface)) -U -n -s 65535 -w \(sq(fifo.path))\(bpfArg) >/dev/null 2>&1 & echo $! > \(sq(pidFile.path)))"
        let escapedAppleScript = shellCmd.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")

        let authProc = Process()
        authProc.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
        authProc.arguments = ["-e", "do shell script \"\(escapedAppleScript)\" with administrator privileges"]
        let errPipe = Pipe()
        authProc.standardError = errPipe

        let readerTask = Task.detached { [weak self] in
            do {
                try authProc.run()
            } catch {
                onError("Could not request capture authorization: \(error.localizedDescription)")
                return
            }
            // Open FIFO for reading in parallel so writer doesn't block
            let openTask = Task.detached { () -> FileHandle? in
                let fd = open(fifo.path, O_RDONLY)
                guard fd >= 0 else { return nil }
                return FileHandle(fileDescriptor: fd, closeOnDealloc: true)
            }
            authProc.waitUntilExit()
            if authProc.terminationStatus != 0 {
                openTask.cancel()
                let msg = String(decoding: errPipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
                onError(msg.isEmpty ? "Live capture authorization was cancelled" : msg)
                self?.stop()
                return
            }
            if let handle = await openTask.value {
                Self.streamPCAP(from: handle, onPacket: onPacket)
            }
        }

        state.withLock { st in
            st.process = authProc
            st.readTask = readerTask
            st.fifoURL = fifo
            st.pidFile = pidFile
            st.isRunning = true
        }
    }

    /// Streams raw PCAP packets incrementally from any `FileHandle` (live `tcpdump` pipe or test pipe).
    static func streamPCAP(from handle: FileHandle, onPacket: @Sendable (DissectedPacket) -> Void) {
        func readExact(_ count: Int) -> Data? {
            var acc = Data()
            acc.reserveCapacity(count)
            while acc.count < count {
                let chunk = handle.readData(ofLength: count - acc.count)
                if chunk.isEmpty { return nil }
                acc.append(chunk)
            }
            return acc
        }

        guard let globalHeader = readExact(24) else { return }
        let magic = UInt32(globalHeader[0]) | (UInt32(globalHeader[1]) << 8) | (UInt32(globalHeader[2]) << 16) | (UInt32(globalHeader[3]) << 24)
        let little = (magic == 0xA1B2_C3D4 || magic == 0xA1B2_3C4D)
        let nanos = (magic == 0xA1B2_3C4D || magic == 0x4D3C_B2A1)
        func u32(_ d: Data, _ o: Int) -> UInt32 {
            little
                ? (UInt32(d[o]) | (UInt32(d[o + 1]) << 8) | (UInt32(d[o + 2]) << 16) | (UInt32(d[o + 3]) << 24))
                : ((UInt32(d[o]) << 24) | (UInt32(d[o + 1]) << 16) | (UInt32(d[o + 2]) << 8) | UInt32(d[o + 3]))
        }
        let linkType = u32(globalHeader, 20) & 0xFFFF
        var count = 0
        var knownHosts: [String: String] = [:]

        while !Task.isCancelled, let pktHead = readExact(16) {
            let sec = u32(pktHead, 0), sub = u32(pktHead, 4), incl = Int(u32(pktHead, 8))
            guard incl > 0, incl <= 262_144, let frame = readExact(incl) else { break }
            count += 1
            let date = Date(timeIntervalSince1970: Double(sec) + Double(sub) / (nanos ? 1e9 : 1e6))
            let dissected = PacketDissector.dissect(number: count, date: date, linkType: linkType, frame: frame, knownHosts: knownHosts)
            if !dissected.host.isEmpty && dissected.host != dissected.dstIP {
                knownHosts[dissected.dstIP.lowercased()] = dissected.host
            }
            onPacket(dissected)
        }
    }
}

// MARK: - Real DNS Wire Protocol Client (A, AAAA, CNAME, MX, TXT, NS, SOA, CAA)

nonisolated enum DNSWire {
    static let allTypes: [(code: UInt16, name: String)] = [
        (1, "A"), (28, "AAAA"), (5, "CNAME"), (15, "MX"), (16, "TXT"), (2, "NS"), (6, "SOA"), (257, "CAA")
    ]

    static func systemResolver() -> String {
        if let text = try? String(contentsOfFile: "/etc/resolv.conf", encoding: .utf8) {
            for line in text.split(whereSeparator: \.isNewline) {
                let parts = line.split(whereSeparator: \.isWhitespace)
                if parts.count >= 2 && parts[0] == "nameserver" {
                    let ip = String(parts[1])
                    if !ip.contains(":") { return ip }
                }
            }
        }
        return "1.1.1.1"
    }

    static func buildQuery(domain: String, qtype: UInt16, txid: UInt16) -> Data {
        var out = Data([
            UInt8(txid >> 8), UInt8(txid & 0xFF),
            0x01, 0x00, // RD = 1
            0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
        ])
        for label in domain.split(separator: ".") {
            let bytes = Array(label.utf8.prefix(63))
            out.append(UInt8(bytes.count))
            out.append(contentsOf: bytes)
        }
        out.append(0)
        out.append(contentsOf: [UInt8(qtype >> 8), UInt8(qtype & 0xFF), 0x00, 0x01]) // QTYPE, IN
        return out
    }

    static func parseAnswers(_ data: Data) -> [(type: String, name: String, value: String)] {
        guard data.count >= 12 else { return [] }
        let qCount = (UInt16(data[4]) << 8) | UInt16(data[5])
        let aCount = (UInt16(data[6]) << 8) | UInt16(data[7])
        var pos = 12
        for _ in 0..<min(qCount, 16) {
            guard let (_, next) = PacketDissector.readDNSName(data, at: pos), next + 4 <= data.count else { return [] }
            pos = next + 4
        }
        var answers: [(String, String, String)] = []
        for _ in 0..<min(aCount, 64) {
            guard let (name, next) = PacketDissector.readDNSName(data, at: pos), next + 10 <= data.count else { break }
            let rtype = (UInt16(data[next]) << 8) | UInt16(data[next + 1])
            let rdlen = Int((UInt16(data[next + 8]) << 8) | UInt16(data[next + 9]))
            let rStart = next + 10
            guard rStart + rdlen <= data.count else { break }
            pos = rStart + rdlen
            let val = PacketDissector.parseDNSRData(data, type: rtype, start: rStart, length: rdlen)
            if !val.isEmpty {
                answers.append((PacketDissector.dnsTypeName(rtype), name, val))
            }
        }
        return answers
    }

    @concurrent static func queryAll(host rawHost: String, resolver: String? = nil, port: Int = 53, scope: Scope) async throws -> NetRecord {
        let target = try Net.parseTarget(rawHost, defaultPort: 0, scope: scope)
        let started = Date(), clock = ContinuousClock.now
        let serverIP = resolver ?? systemResolver()

        var details: [Header] = [Header(name: "Resolver", value: "\(serverIP):\(port)")]
        var addresses: [String] = []
        var discovered: [String] = []
        var txtValues: [String] = []
        var hasCAA = false

        await withTaskGroup(of: [(type: String, name: String, value: String)].self) { group in
            for (idx, item) in allTypes.enumerated() {
                group.addTask {
                    let txid = UInt16(0x4200 + idx)
                    let packet = buildQuery(domain: target.host, qtype: item.code, txid: txid)
                    guard let resp = await sendUDP(packet, to: serverIP, port: port, timeout: 2.0) else { return [] }
                    return parseAnswers(resp)
                }
            }
            for await batch in group {
                for ans in batch {
                    details.append(Header(name: ans.type, value: ans.value))
                    if ans.type == "A" || ans.type == "AAAA" {
                        if !addresses.contains(ans.value) { addresses.append(ans.value) }
                    } else if ans.type == "CNAME" || ans.type == "NS" {
                        let clean = ans.value.lowercased()
                        if clean != target.host, scope.contains(clean), !discovered.contains(clean) { discovered.append(clean) }
                    } else if ans.type == "TXT" {
                        txtValues.append(ans.value)
                    } else if ans.type == "CAA" {
                        hasCAA = true
                    }
                }
            }
        }

        // Fall back to system getaddrinfo if UDP port 53 is firewalled (e.g. corporate VPN or loopback IP)
        if details.count == 1 {
            return try await Net.lookupDNS(host: target.host, scope: scope)
        }

        let elapsed = Int(clock.duration(to: .now) / .milliseconds(1))
        var notes: [String] = []
        if let spf = txtValues.first(where: { $0.lowercased().hasPrefix("v=spf1") }) {
            let lower = spf.lowercased()
            if lower.contains("+all") {
                notes.append("SPF record ends with +all (allows any sender to spoof mail)")
            } else if lower.contains("~all") {
                notes.append("SPF record uses softfail (~all) rather than strict reject (-all)")
            }
        } else if details.contains(where: { $0.name == "MX" }) {
            notes.append("Domain has MX records but no SPF (v=spf1) TXT policy")
        }
        if !hasCAA && !addresses.isEmpty {
            notes.append("No CAA record restricts which Certificate Authorities may issue TLS certs")
        }

        let recordCount = details.count - 1
        return NetRecord(
            date: started, kind: .dns, host: target.host, port: 0, transport: "DNS/UDP",
            status: "\(recordCount) \(recordCount == 1 ? "record" : "records")",
            isOpen: recordCount > 0, milliseconds: elapsed, addresses: addresses,
            summary: addresses.isEmpty ? (details.dropFirst().first.map { "\($0.name): \($0.value)" } ?? "No records") : addresses.joined(separator: ", "),
            details: details, payload: details.dropFirst().map { "\($0.name.padding(toLength: 6, withPad: " ", startingAt: 0)) \($0.value)" }.joined(separator: "\n"),
            notes: notes, discoveredHosts: discovered
        )
    }

    private static func sendUDP(_ payload: Data, to host: String, port: Int, timeout: Double) async -> Data? {
        guard let nwPort = NWEndpoint.Port(rawValue: UInt16(exactly: port) ?? 53) else { return nil }
        let conn = NWConnection(host: NWEndpoint.Host(host), port: nwPort, using: .udp)
        let q = DispatchQueue(label: "CometBelt.dns.\(UUID().uuidString)")
        defer { conn.cancel() }

        let ready: Bool = await withCheckedContinuation { cont in
            let done = Mutex(false)
            @Sendable func finish(_ ok: Bool) { if done.withLock({ let f = !$0; $0 = true; return f }) { cont.resume(returning: ok) } }
            conn.stateUpdateHandler = { st in
                switch st {
                case .ready: finish(true)
                case .failed, .cancelled: finish(false)
                default: break
                }
            }
            conn.start(queue: q)
            q.asyncAfter(deadline: .now() + timeout) { finish(false) }
        }
        guard ready else { return nil }

        return await withCheckedContinuation { cont in
            let done = Mutex(false)
            @Sendable func finish(_ data: Data?) { if done.withLock({ let f = !$0; $0 = true; return f }) { cont.resume(returning: data) } }
            conn.send(content: payload, completion: .contentProcessed { err in
                guard err == nil else { finish(nil); return }
                conn.receiveMessage { data, _, _, _ in finish(data) }
            })
            q.asyncAfter(deadline: .now() + timeout) { finish(nil) }
        }
    }
}

// MARK: - Concurrent Port Scanner & Multi-Version TLS Audit (Strictly In-Scope)

nonisolated enum NetScanner {
    static let webProfile = [80, 443, 3000, 5000, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 9090]
    static let commonProfile = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 587, 993, 995, 1433, 2375, 3000, 3306, 3389, 5000, 5432, 5672, 6379, 8000, 8080, 8443, 8888, 9000, 9200, 27017]

    @concurrent static func scanPorts(
        host rawHost: String,
        ports: [Int],
        timeout: Double = 1.5,
        scope: Scope
    ) async throws -> [NetRecord] {
        let target = try Net.parseTarget(rawHost, defaultPort: 80, scope: scope)
        let uniquePorts = Array(NSOrderedSet(array: ports.filter { (1...65535).contains($0) }).array as? [Int] ?? []).prefix(128)
        guard !uniquePorts.isEmpty else { throw NetError.badPort }

        var openRecords: [NetRecord] = []
        let batchSize = 16
        for start in stride(from: 0, to: uniquePorts.count, by: batchSize) {
            let chunk = Array(uniquePorts[start..<min(start + batchSize, uniquePorts.count)])
            await withTaskGroup(of: NetRecord?.self) { group in
                for port in chunk {
                    group.addTask {
                        let res = try? await Net.probeTCP(host: "\(target.host):\(port)", timeout: timeout, scope: scope)
                        return res?.first?.isOpen == true ? res?.first : nil
                    }
                }
                for await rec in group {
                    if let rec { openRecords.append(rec) }
                }
            }
        }
        return openRecords.sorted { $0.port < $1.port }
    }

    /// Tests TLS 1.3, 1.2, 1.1 and 1.0 individually on a host in scope and merges results with the certificate check.
    @concurrent static func auditTLSVersions(host rawHost: String, port: Int = 443, scope: Scope) async throws -> NetRecord {
        let target = try Net.parseTarget(rawHost, defaultPort: port, scope: scope)
        let targetPort = target.ports.first ?? port
        var base = try await Net.inspectTLS(host: "\(target.host):\(targetPort)", scope: scope)
        guard base.isOpen else { return base }

        var versions: [(tls_protocol_version_t, String)] = [
            (.TLSv13, "TLS 1.3"),
            (.TLSv12, "TLS 1.2")
        ]
        if let v11 = tls_protocol_version_t(rawValue: 0x0302) { versions.append((v11, "TLS 1.1")) }
        if let v10 = tls_protocol_version_t(rawValue: 0x0301) { versions.append((v10, "TLS 1.0")) }
        var supported: [String] = []
        for (ver, label) in versions {
            if await supportsTLSVersion(host: target.host, port: targetPort, version: ver) {
                supported.append(label)
            }
        }
        if !supported.isEmpty {
            base.details.insert(Header(name: "Supported TLS", value: supported.joined(separator: ", ")), at: 1)
            if supported.contains("TLS 1.0") || supported.contains("TLS 1.1") {
                let weak = supported.filter { $0 == "TLS 1.0" || $0 == "TLS 1.1" }.joined(separator: ", ")
                let note = "Server still accepts deprecated protocol(s): \(weak)"
                if !base.notes.contains(note) { base.notes.insert(note, at: 0) }
            }
        }
        return base
    }

    private static func supportsTLSVersion(host: String, port: Int, version: tls_protocol_version_t) async -> Bool {
        guard let nwPort = NWEndpoint.Port(rawValue: UInt16(exactly: port) ?? 443) else { return false }
        let q = DispatchQueue(label: "CometBelt.tlsver.\(UUID().uuidString)")
        let tls = NWProtocolTLS.Options()
        sec_protocol_options_set_tls_server_name(tls.securityProtocolOptions, host)
        sec_protocol_options_set_min_tls_protocol_version(tls.securityProtocolOptions, version)
        sec_protocol_options_set_max_tls_protocol_version(tls.securityProtocolOptions, version)
        sec_protocol_options_set_verify_block(tls.securityProtocolOptions, { _, _, complete in complete(true) }, q)

        let tcp = NWProtocolTCP.Options()
        tcp.connectionTimeout = 3
        let conn = NWConnection(host: NWEndpoint.Host(host), port: nwPort, using: NWParameters(tls: tls, tcp: tcp))
        defer { conn.cancel() }

        return await withCheckedContinuation { cont in
            let done = Mutex(false)
            @Sendable func finish(_ ok: Bool) { if done.withLock({ let f = !$0; $0 = true; return f }) { cont.resume(returning: ok) } }
            conn.stateUpdateHandler = { st in
                switch st {
                case .ready: finish(true)
                case .failed, .waiting, .cancelled: finish(false)
                default: break
                }
            }
            conn.start(queue: q)
            q.asyncAfter(deadline: .now() + 3.0) { finish(false) }
        }
    }
}

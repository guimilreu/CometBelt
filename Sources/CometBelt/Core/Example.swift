import Foundation

/// A made-up project to look around in. Names that end in .example never exist on the internet.
nonisolated extension Project {
    static func example(now: Date = Date()) -> Project {
        let shop = "shop.northwind.example", api = "api.northwind.example", old = "old.northwind.example", main = "northwind.example"
        let help = "help.northwind.example", status = "status.northwind.example", partners = "partners.northwind.example"
        let html = [Header(name: "Content-Type", value: "text/html; charset=utf-8")], json = [Header(name: "Content-Type", value: "application/json")]
        let pages: [(from: Int, host: String, method: String, path: String, status: Int, type: [Header], body: String)] = [
            (0, main, "GET", "/", 200, html, "<h1>Northwind</h1>"), (0, main, "GET", "/about", 200, html, "<h1>About us</h1>"),
            (2, shop, "GET", "/", 200, html, "<h1>Store</h1>"), (2, shop, "GET", "/products/linen-shirt", 200, html, "<h1>Linen shirt</h1>"),
            (3, api, "GET", "/v2/products", 200, json, #"{"products": [{"id": 12, "name": "Linen shirt", "price": 48}]}"#),
            (4, help, "GET", "/articles", 200, html, "<h1>How can we help?</h1>"), (5, status, "GET", "/", 200, html, "<h1>All systems running</h1>"),
            (7, shop, "GET", "/cart", 200, html, "<h1>Your cart</h1>"), (8, api, "POST", "/v2/cart", 201, json, #"{"items": 1}"#),
            (10, old, "GET", "/", 200, html, "<h1>Northwind 2019</h1>"), (11, old, "GET", "/catalog", 500, html, "<h1>Something went wrong</h1>"),
            (20, api, "GET", "/v2/profile", 200, json, #"{"name": "Test account"}"#), (22, api, "GET", "/v2/orders", 200, json, #"{"orders": [{"id": 981, "address": "12 Sample Street"}]}"#),
            (26, shop, "GET", "/search?q=shirt", 200, html, "<h1>3 shirts</h1>"), (30, partners, "GET", "/", 302, html, ""), (31, partners, "GET", "/sign-in", 200, html, "<h1>Sign in</h1>")
        ]
        let work = [1, 2, 4, 7, 9, 7, 5, 3, 2, 3, 5, 4, 2, 1, 1, 0, 0, 1, 2, 4, 6, 8, 10, 9, 6, 4, 3, 4, 5, 7, 6, 4, 2, 2, 3, 5, 7, 5, 4, 5, 6]
        let start = (now.timeIntervalSince1970 / 600).rounded(.down) * 600 - Double(work.count - 1) * 600
        func date(_ slot: Int, _ part: Double = 0.2) -> Date { min(now, Date(timeIntervalSince1970: start + (Double(slot) + part) * 600)) }
        var exchanges: [Exchange] = [], turn = 0
        for (slot, count) in work.enumerated() {
            let known = pages.filter { $0.from <= slot }, fresh = known.filter { $0.from == slot }
            for index in 0..<count {
                let page = index < fresh.count ? fresh[index] : known[turn * 7 % known.count]
                turn += 1
                exchanges.append(Exchange(
                    date: date(slot, Double(index) / Double(count)), method: page.method, url: "https://\(page.host)\(page.path)", requestHeaders: [Header(name: "User-Agent", value: "CometBelt")],
                    status: page.status, responseHeaders: page.type, responseBody: page.body, milliseconds: 18 + turn * 37 % 140,
                    links: page.type == html ? ["returns", "gift-cards", "terms"].prefix(turn % 4).map { "https://\(page.host)/\($0)" } : []
                ))
            }
        }
        func proof(_ host: String, _ path: String, _ slot: Int) -> [UUID] { exchanges.first { $0.host == host && $0.path == path && $0.date >= date(slot, 0) }.map { [$0.id] } ?? [] }
        let netRecords = [
            NetRecord(
                date: date(3, 0.5), kind: .tls, host: api, port: 443, transport: "TLS 1.3", status: "Trusted", isOpen: true, milliseconds: 34,
                addresses: ["198.51.100.12:443"], summary: "TLS 1.3 · *.northwind.example",
                details: [
                    Header(name: "Protocol", value: "TLS 1.3"), Header(name: "Cipher", value: "TLS_AES_256_GCM_SHA384"),
                    Header(name: "Subject", value: "*.northwind.example (Northwind)"), Header(name: "Issuer", value: "Example Trust G3"),
                    Header(name: "Alt names", value: "\(main), *.\(main)")
                ],
                discoveredHosts: [main]
            ),
            NetRecord(
                date: date(6, 0.4), kind: .dns, host: partners, port: 0, transport: "DNS", status: "2 addresses", isOpen: true, milliseconds: 14,
                addresses: ["198.51.100.24", "2001:db8::24"], summary: "198.51.100.24, 2001:db8::24",
                details: [
                    Header(name: "Canonical name", value: "edge.northwind.example"),
                    Header(name: "A (IPv4)", value: "198.51.100.24"), Header(name: "AAAA (IPv6)", value: "2001:db8::24")
                ]
            ),
            NetRecord(
                date: date(10, 0.6), kind: .tls, host: old, port: 443, transport: "TLS 1.2", status: "Untrusted", isOpen: true, milliseconds: 51,
                addresses: ["198.51.100.9:443"], summary: "TLS 1.2 · old.northwind.example",
                details: [
                    Header(name: "Protocol", value: "TLS 1.2"), Header(name: "Cipher", value: "ECDHE_RSA_AES_128_GCM_SHA256"),
                    Header(name: "Subject", value: "old.northwind.example"), Header(name: "Issuer", value: "Northwind Legacy CA")
                ],
                notes: ["Certificate expired", "Certificate chain is not trusted by macOS"]
            ),
            NetRecord(
                date: date(11, 0.4), kind: .tcp, host: old, port: 8080, transport: "TCP", status: "Open", isOpen: true, milliseconds: 22,
                addresses: ["198.51.100.9:8080"], summary: "HTTP/1.0 200 OK · Werkzeug/0.15.2 Python/3.7.3",
                details: [Header(name: "Port", value: "8080"), Header(name: "Service", value: "HTTP")],
                payload: "HTTP/1.0 200 OK\r\nServer: Werkzeug/0.15.2 Python/3.7.3\r\nContent-Type: text/html; charset=utf-8",
                notes: ["Service speaks cleartext TCP without TLS on port 8080", "Banner discloses software version details"]
            )
        ]
        let binaries = [
            BinaryRecord(
                date: date(18), name: "NorthwindShop.ipa", format: .ipa, architectures: ["arm64"], size: 14_820_352,
                sha256: "8f4e2b91c0d73e6a194b820c7f5a3d11e29b6401c87a3f50d92e1b4c6a78f012",
                sha1: "3a71f0e28c94b16d520e7f8a1c39d4b6e025a81c", md5: "91d4f20a8c7e13b56a09d2c4f817e3b0",
                entropy: 6.18, entryPoint: "0x100004120", identifier: "example.northwind.shop (2.4.1)",
                mitigations: [
                    Mitigation(name: "PIE", status: .enabled, detail: "Position-independent executable (ASLR active)"),
                    Mitigation(name: "NX", status: .enabled, detail: "Non-executable stack and heap"),
                    Mitigation(name: "Stack Canary", status: .enabled, detail: "Stack buffer overflow canary present"),
                    Mitigation(name: "ARC", status: .enabled, detail: "Automatic Reference Counting / Swift runtime active"),
                    Mitigation(name: "ATS", status: .disabled, detail: "NSAllowsArbitraryLoads allows cleartext HTTP globally")
                ],
                notes: [
                    "Info.plist sets NSAllowsArbitraryLoads = true, permitting unencrypted HTTP traffic",
                    "Cleartext HTTP URL embedded in binary: http://\(old)/catalog"
                ],
                libraries: ["/usr/lib/libSystem.B.dylib", "/System/Library/Frameworks/Foundation.framework/Foundation", "@rpath/libNorthwindCore.dylib"],
                symbols: ["URLSession.dataTask", "KeychainStore.readToken", "OrderService.fetchOrders"],
                sections: [
                    BinarySection(name: "__TEXT.__text", address: "0x100004000", size: 412_672, permissions: "r-x", entropy: 6.24),
                    BinarySection(name: "__TEXT.__cstring", address: "0x100068c00", size: 58_112, permissions: "r-x", entropy: 4.91),
                    BinarySection(name: "__DATA.__data", address: "0x100080000", size: 24_576, permissions: "rw-", entropy: 3.42)
                ],
                strings: [
                    ExtractedString(kind: .url, offset: "0x69104", value: "https://\(api)/v2/orders"),
                    ExtractedString(kind: .url, offset: "0x69140", value: "http://\(old)/catalog"),
                    ExtractedString(kind: .path, offset: "0x69210", value: "@rpath/libNorthwindCore.dylib")
                ],
                manifest: "--- Info.plist ---\nBundle ID: example.northwind.shop\nVersion: 2.4.1\nMinimum OS: 16.0\nURL Schemes: northwind://",
                preview: "ARM64 @ 0x100004120\n0x100004120:  d503237f  paciasp\n0x100004124:  a9bf7bfd  stp x29, x30, [sp, #-16]!\n0x100004128:  910003fd  mov x29, sp\n0x10000412c:  d65f03c0  ret",
                inScopeURLs: ["https://\(api)/v2/orders", "http://\(old)/catalog"]
            ),
            BinaryRecord(
                date: date(25), name: "catalog-sync", format: .elf, architectures: ["x86_64"], size: 184_320,
                sha256: "4c19a7e03f82b5d1609e4a2c7b8f10d35e92a6c41f70b8d32e5c9a14f60b7d8e",
                sha1: "72c09e14a6b83d5f190c2e4a7b8d60f13e5a92c4", md5: "5e18c3a90f2b74d61a8e3c5b90d2f471",
                entropy: 5.74, entryPoint: "0x401080",
                mitigations: [
                    Mitigation(name: "PIE", status: .disabled, detail: "Fixed-address executable (ET_EXEC)"),
                    Mitigation(name: "NX", status: .enabled, detail: "PT_GNU_STACK marks stack non-executable"),
                    Mitigation(name: "RELRO", status: .disabled, detail: "No RELRO segment"),
                    Mitigation(name: "Stack Canary", status: .disabled, detail: "No stack canary symbol detected")
                ],
                notes: [
                    "Missing PIE: ELF executable uses fixed virtual addresses (ET_EXEC)",
                    "No RELRO protection: Global Offset Table is writable",
                    "Imports higher-risk functions: strcpy, system"
                ],
                libraries: ["libc.so.6", "libcurl.so.4"],
                symbols: ["main", "sync_catalog", "strcpy", "system", "curl_easy_perform"],
                sections: [
                    BinarySection(name: ".text", address: "0x401000", size: 96_256, permissions: "r-x", entropy: 6.08),
                    BinarySection(name: ".rodata", address: "0x419000", size: 18_432, permissions: "r--", entropy: 4.85),
                    BinarySection(name: ".got.plt", address: "0x61e000", size: 512, permissions: "rw-", entropy: 2.10)
                ],
                strings: [ExtractedString(kind: .url, offset: "0x19120", value: "https://\(old)/catalog")],
                preview: "0000  7f 45 4c 46 02 01 01 00 00 00 00 00 00 00 00 00  |.ELF............|",
                inScopeURLs: ["https://\(old)/catalog"]
            )
        ]
        let passwordRecords = [
            PasswordRecord(
                date: date(12), kind: .cookie, verdict: .weak,
                title: "Cookie legacy_sid on \(old)",
                summary: "HttpOnly: no, Secure: no, SameSite: unspecified",
                details: [
                    Header(name: "Host", value: old), Header(name: "Cookie", value: "legacy_sid"),
                    Header(name: "HttpOnly", value: "Missing"), Header(name: "Secure", value: "Missing")
                ],
                notes: [
                    "Missing HttpOnly — JavaScript can read cookie 'legacy_sid' during XSS",
                    "Missing Secure — cookie 'legacy_sid' can leak over plain HTTP"
                ]
            ),
            PasswordRecord(
                date: date(31, 0.6), kind: .tokens, verdict: .weak,
                title: "6 reset tokens · ~12 varying bits",
                summary: "6 unique, 16 chars, sequential hexadecimal increment detected",
                details: [
                    Header(name: "Samples", value: "6 (6 unique)"),
                    Header(name: "Varying core", value: "4.0 chars (Hexadecimal)"),
                    Header(name: "Estimated entropy", value: "12.0 bits")
                ],
                notes: ["Tokens advance sequentially or by small timestamp steps (max delta 14)"],
                sample: "nw-reset-000a1f01\nnw-reset-000a1f04\nnw-reset-000a1f09\nnw-reset-000a1f10\nnw-reset-000a1f18\nnw-reset-000a1f26"
            )
        ]
        return Project(
            created: date(0, 0), name: "Northwind", scope: Scope(allowed: [main, "*.\(main)"], denied: ["billing.\(main)"]),
            exchanges: exchanges, netRecords: netRecords, binaries: binaries, passwordRecords: passwordRecords,
            findings: [
                Finding(date: date(11), title: "The old store is still online", severity: .low, notes: "The store from 2019 still answers, and its catalog page fails.", fix: "Turn it off, or send people to the new store.", proofs: proof(old, "/catalog", 11), readyAt: date(14)),
                Finding(date: date(23), title: "Orders show more than they should", severity: .high, notes: "The list of orders brings the full address of the customer, which the page never shows.", fix: "Send only what the page needs.", proofs: proof(api, "/v2/orders", 22), readyAt: date(32)),
                Finding(date: date(36), title: "Help center has no contact for security", severity: .low, notes: "There is no page that says where to report a problem.", proofs: [])
            ],
            isExample: true
        )
    }
}

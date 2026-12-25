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
        return Project(
            created: date(0, 0), name: "Northwind", scope: Scope(allowed: [main, "*.\(main)"], denied: ["billing.\(main)"]), exchanges: exchanges,
            findings: [
                Finding(date: date(11), title: "The old store is still online", severity: .low, notes: "The store from 2019 still answers, and its catalog page fails.\n\n**What to do:** turn it off, or send people to the new store.", proofs: proof(old, "/catalog", 11), readyAt: date(14)),
                Finding(date: date(23), title: "Orders show more than they should", severity: .high, notes: "The list of orders brings the full address of the customer, which the page never shows.\n\n**What to do:** send only what the page needs.", proofs: proof(api, "/v2/orders", 22), readyAt: date(32)),
                Finding(date: date(36), title: "Help center has no contact for security", severity: .low, notes: "There is no page that says where to report a problem.", proofs: [])
            ],
            isExample: true
        )
    }
}

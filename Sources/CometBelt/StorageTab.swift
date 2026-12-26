import SwiftUI

/// A cookie as the browser keeps it.
nonisolated struct Cookie: Identifiable, Equatable, Sendable {
    var name = "", value = ""
    /// With a dot at the start, the subdomains get it too.
    var domain = ""
    var path = "/"
    /// Nothing for one that ends with the browser.
    var expires: Date?
    var isHTTPOnly = false, isSecure = false
    /// Strict, Lax, None, or empty when the site didn't say.
    var sameSite = ""
    /// The site it is bound to, when it is kept apart for each one.
    var partition = JSON.null

    var id: String { JSON.list([.text(name), .text(domain), .text(path), partition]).written }

    func reaches(_ host: String) -> Bool {
        let domain = domain.lowercased(), host = host.lowercased()
        return domain == host || domain.hasPrefix(".") && (host.hasSuffix(domain) || host == domain.dropFirst())
    }
}

nonisolated extension Cookie {
    init(_ json: JSON) {
        self.init(
            name: json["name"].string ?? "", value: json["value"].string ?? "", domain: json["domain"].string ?? "", path: json["path"].string ?? "/",
            expires: json["session"].bool == true ? nil : json["expires"].number.flatMap { $0 > 0 ? Date(timeIntervalSince1970: $0) : nil },
            isHTTPOnly: json["httpOnly"].bool ?? false, isSecure: json["secure"].bool ?? false, sameSite: json["sameSite"].string ?? "", partition: json["partitionKey"]
        )
    }
}

/// A key and its value, in one of the two storages of a page.
nonisolated struct StoredItem: Identifiable, Equatable, Sendable {
    var key = "", value = ""
    /// Some values are not real text, and writing them back would break them.
    var isWhole = true
    var id: String { key }
}

/// An IndexedDB database, or why it could not be read.
nonisolated struct StoredDatabase: Identifiable, Equatable, Sendable {
    struct Store: Identifiable, Equatable, Sendable {
        let name: String, count: Int
        var id: String { name }
    }
    let name: String, version: Int, stores: [Store], problem: String?
    var id: String { name }
}

/// Some of the records of a store, and how many there are.
nonisolated struct StoredRecords: Equatable, Sendable {
    static let size = 50
    let count: Int, items: [StoredItem]
}

/// A service worker registered by the site.
nonisolated struct StoredWorker: Identifiable, Equatable, Sendable {
    let scope: String, address: String, state: String
    var id: String { scope }
}

/// One cache of the Cache Storage.
nonisolated struct StoredCache: Identifiable, Equatable, Sendable {
    /// No more than the first 500 addresses.
    let name: String, count: Int, addresses: [String]
    var id: String { name }
}

/// What the site of one page keeps in the browser. Each step looks again at where the page is, and stops when it left the site or the scope.
struct PageStorage {
    enum Area: String { case local = "localStorage", session = "sessionStorage" }

    let window: BrowserWindow, tab: BrowserTab, host: String
    private let origin: String

    init?(_ window: BrowserWindow, _ tab: BrowserTab, scope: Scope) {
        guard let url = URL(string: tab.address), scope.contains(url), let parts = URLComponents(string: tab.address), let scheme = parts.scheme, let host = parts.percentEncodedHost?.lowercased() else { return nil }
        (self.window, self.tab, self.host) = (window, tab, host)
        origin = "\(scheme)://\(host)" + (parts.port.map { ":\($0)" } ?? "")
    }

    /// Names that often hold what signs someone in.
    static func isPrivate(_ name: String) -> Bool { name.contains(/(?i)sess|\bsid|sid\b|_sid|token|auth|jwt|csrf|xsrf|secret|pass|cred|key/) }

    private static func quoted(_ text: String) -> String { JSON.text(text).written }

    @discardableResult private func run(_ body: String) async throws -> JSON {
        do {
            return try await window.evaluate("""
            (async () => {
              if (location.origin !== \(Self.quoted(origin))) throw new Error("the page went to another site");
              \(body)
            })()
            """, in: tab)
        } catch CDP.Failure.refused(let text) {
            // The rest is where in the script it happened, which says nothing to a person.
            throw CDP.Failure.refused(text.split(whereSeparator: \.isNewline).first.map(String.init) ?? text)
        }
    }

    // MARK: Cookies

    /// Every cookie the browser would send to this host, for any path.
    func cookies() async throws -> [Cookie] {
        try await run("")
        return try await window.cdp.call("Storage.getCookies")["cookies"].list.map { Cookie($0) }.filter { $0.reaches(host) }.sorted { ($0.name, $0.domain, $0.path) < ($1.name, $1.domain, $1.path) }
    }
    func save(_ cookie: Cookie, replacing old: Cookie? = nil) async throws {
        guard cookie.reaches(host) else { throw SendError.outOfScope(cookie.domain) }
        try await run("")
        var params: [String: JSON] = [
            "name": .text(cookie.name), "value": .text(cookie.value), "path": .text(cookie.path), "httpOnly": .bool(cookie.isHTTPOnly), "secure": .bool(cookie.isSecure),
            "url": .text(cookie.isSecure ? "https://\(host)/" : origin + "/")
        ]
        // Without a domain, only this host gets it.
        if cookie.domain.hasPrefix(".") { params["domain"] = .text(cookie.domain) }
        if !cookie.sameSite.isEmpty { params["sameSite"] = .text(cookie.sameSite) }
        if let expires = cookie.expires { params["expires"] = .number(expires.timeIntervalSince1970) }
        if !cookie.partition.isNull { params["partitionKey"] = cookie.partition }
        guard try await window.cdp.call("Network.setCookie", .object(params), session: tab.session)["success"].bool != false else { throw CDP.Failure.refused("this cookie breaks one of its rules") }
        if let old, old.id != cookie.id { try await delete(old) }
    }
    func delete(_ cookie: Cookie) async throws {
        guard cookie.reaches(host) else { throw SendError.outOfScope(cookie.domain) }
        try await run("")
        var params: [String: JSON] = ["name": .text(cookie.name), "domain": .text(cookie.domain), "path": .text(cookie.path)]
        if !cookie.partition.isNull { params["partitionKey"] = cookie.partition }
        try await window.cdp.call("Network.deleteCookies", .object(params), session: tab.session)
    }

    // MARK: Local and session storage

    func items(_ area: Area) async throws -> [StoredItem] {
        try await run("""
        const area = \(area.rawValue), items = [];
        for (let index = 0; index < area.length; index++) {
          const key = area.key(index), value = area.getItem(key);
          items.push([key.toWellFormed(), value.toWellFormed(), key.isWellFormed() && value.isWellFormed()]);
        }
        return items;
        """).list.compactMap { $0.list.count == 3 ? StoredItem(key: $0.list[0].string ?? "", value: $0.list[1].string ?? "", isWhole: $0.list[2].bool ?? false) : nil }.sorted { $0.key < $1.key }
    }
    func save(_ item: StoredItem, replacing old: String? = nil, in area: Area) async throws {
        try await run("\(area.rawValue).setItem(\(Self.quoted(item.key)), \(Self.quoted(item.value)));")
        if let old, old != item.key { try await delete(old, in: area) }
    }
    func delete(_ key: String, in area: Area) async throws { try await run("\(area.rawValue).removeItem(\(Self.quoted(key)));") }
    func clear(_ area: Area) async throws { try await run("\(area.rawValue).clear();") }

    // MARK: Databases

    private static let database = """
    const pack = JSON.stringify;
    \(PageMessages.writer)
    const wait = (ask) => new Promise((done, fail) => { ask.onsuccess = () => done(ask.result); ask.onerror = () => fail(ask.error); });
    const open = (name) => new Promise((done, fail) => {
      let isLate = false;
      const ask = indexedDB.open(name), timer = setTimeout(() => { isLate = true; fail(new Error("the page is using this database")); }, 2000);
      // It was deleted a moment ago, and looking must not make it again.
      ask.onupgradeneeded = () => ask.transaction.abort();
      ask.onerror = () => { clearTimeout(timer); fail(ask.error); };
      ask.onsuccess = () => {
        clearTimeout(timer);
        if (isLate) return ask.result.close();
        ask.result.onversionchange = () => ask.result.close();
        done(ask.result);
      };
    });
    """
    func databases() async throws -> [StoredDatabase] {
        try await run("""
        \(Self.database)
        return Promise.all((await indexedDB.databases()).slice(0, 50).map(async ({ name, version }) => {
          const found = { name: name.toWellFormed(), version, stores: [] };
          let database;
          try {
            database = await open(name);
            const names = [...database.objectStoreNames].slice(0, 200);
            if (!names.length) return found;
            const all = database.transaction(names, "readonly");
            found.stores = await Promise.all(names.map(async (one) => ({ name: one.toWellFormed(), count: await wait(all.objectStore(one).count()) })));
          } catch (error) { found.problem = String(error?.message ?? error).toWellFormed(); } finally { database?.close(); }
          return found;
        }));
        """).list.map { one in
            StoredDatabase(name: one["name"].string ?? "", version: one["version"].int ?? 0, stores: one["stores"].list.map { .init(name: $0["name"].string ?? "", count: $0["count"].int ?? 0) }, problem: one["problem"].string)
        }.sorted { $0.name < $1.name }
    }
    func records(of store: String, in database: String, from start: Int) async throws -> StoredRecords {
        let found = try await run("""
        \(Self.database)
        const database = await open(\(Self.quoted(database)));
        try {
          const store = database.transaction(\(Self.quoted(store)), "readonly").objectStore(\(Self.quoted(store))), items = [];
          let skip = \(start);
          const count = wait(store.count()), ask = store.openCursor();
          await new Promise((done, fail) => {
            ask.onerror = () => fail(ask.error);
            ask.onsuccess = () => {
              const cursor = ask.result;
              if (!cursor) return done();
              if (skip) { cursor.advance(skip); skip = 0; return; }
              items.push([show(cursor.primaryKey, 500), show(cursor.value, 10000)]);
              if (items.length < \(StoredRecords.size)) cursor.continue(); else done();
            };
          });
          return { count: await count, items };
        } finally { database.close(); }
        """)
        return StoredRecords(count: found["count"].int ?? 0, items: found["items"].list.compactMap { $0.list.count == 2 ? StoredItem(key: $0.list[0].string ?? "", value: $0.list[1].string ?? "") : nil })
    }

    // MARK: Workers and caches

    /// A page without a safe connection has neither.
    func workers() async throws -> [StoredWorker] {
        try await run("""
        if (!navigator.serviceWorker) return [];
        return (await navigator.serviceWorker.getRegistrations()).map((one) => {
          const worker = one.active ?? one.waiting ?? one.installing;
          return { scope: one.scope, address: worker?.scriptURL ?? "", state: worker?.state ?? "" };
        });
        """).list.map { StoredWorker(scope: $0["scope"].string ?? "", address: $0["address"].string ?? "", state: $0["state"].string ?? "") }
    }
    func unregister(_ worker: StoredWorker) async throws {
        try await run("""
        const one = (await navigator.serviceWorker.getRegistrations()).find((one) => one.scope === \(Self.quoted(worker.scope)));
        if (one && !(await one.unregister())) throw new Error("the service worker is still registered");
        """)
    }
    func caches() async throws -> [StoredCache] {
        try await run("""
        if (!self.caches) return [];
        return Promise.all((await caches.keys()).slice(0, 100).map(async (name) => {
          const kept = await (await caches.open(name)).keys();
          return { name: name.toWellFormed(), count: kept.length, addresses: kept.slice(0, 500).map((one) => `${one.method} ${one.url}`) };
        }));
        """).list.map { one in StoredCache(name: one["name"].string ?? "", count: one["count"].int ?? 0, addresses: one["addresses"].list.compactMap(\.string)) }
    }
}

/// What the page on the screen of the browser keeps, to read and to change.
struct StorageTab: View {
    let hunt: Hunt
    @State private var section = Section.cookies
    @State private var found: Found?
    @State private var problem: String?
    @State private var version = 0
    @State private var revealed: Set<String> = []
    @State private var editing: Editing?
    @State private var store: StoreName?
    @State private var isClearing = false

    private enum Section: String, CaseIterable {
        case cookies, local, session, databases, workers, cache

        var area: PageStorage.Area? { switch self { case .local: .local; case .session: .session; default: nil } }
        var canChange: Bool { self == .cookies || area != nil }
        var nothing: String {
            switch self {
            case .cookies: "The browser has no cookies for this site."
            case .local, .session: "This site kept nothing in its \(rawValue) storage."
            case .databases: "This site has no databases."
            case .workers: "This site has no service workers."
            case .cache: "This site has nothing in its cache storage."
            }
        }
    }
    private enum Found {
        case cookies([Cookie]), items([StoredItem]), databases([StoredDatabase]), workers([StoredWorker]), caches([StoredCache])

        var isEmpty: Bool {
            switch self {
            case .cookies(let list): list.isEmpty
            case .items(let list): list.isEmpty
            case .databases(let list): list.isEmpty
            case .workers(let list): list.isEmpty
            case .caches(let list): list.isEmpty
            }
        }
    }
    private enum Editing: Identifiable {
        case cookie(Cookie?), item(StoredItem?)
        var id: String { switch self { case .cookie(let one): "cookie" + (one?.id ?? ""); case .item(let one): "item" + (one?.id ?? "") } }
    }
    private struct Place: Equatable { let window: UUID?, tab: String?, address: String?, section: Section, scope: Scope? }
    private struct Visit: Equatable { let place: Place, version: Int }
    fileprivate struct StoreName: Hashable { let database: String, name: String }

    private var tab: BrowserTab? { hunt.chrome.window?.tab }
    private var storage: PageStorage? {
        guard let window = hunt.chrome.window, let tab = window.tab else { return nil }
        return PageStorage(window, tab, scope: hunt.chrome.scope(of: window.project))
    }
    private var place: Place { Place(window: hunt.chrome.window?.id, tab: tab?.id, address: tab?.address, section: section, scope: hunt.project?.scope) }

    var body: some View {
        VStack(spacing: 10) {
            if let storage {
                header(storage)
                if let problem { Text(problem).font(.system(size: 13, weight: .semibold)).foregroundStyle(Palette.bad).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading).padding(.horizontal, 18) }
                content(storage)
            } else if let host = tab.flatMap({ URL(string: $0.address)?.host() }) {
                Empty(title: "This page is out of scope", text: "Nothing that \(host) keeps is read or shown.")
            } else { Empty(title: "No page open yet", text: "Open a page in scope in Live, and what it keeps shows here.") }
        }
        .onChange(of: place) { (found, problem, store, editing, isClearing, revealed) = (nil, nil, nil, nil, false, []) }
        .task(id: Visit(place: place, version: version)) { await load() }
        .sheet(item: $editing) { one in
            if let storage {
                switch one {
                case .cookie(let old): CookieForm(old: old, host: storage.host) { try await storage.save($0, replacing: old); version += 1 }
                case .item(let old): ItemForm(old: old) { if let area = section.area { try await storage.save($0, replacing: old?.key, in: area); version += 1 } }
                }
            }
        }
        .confirmationDialog(section == .cookies ? "Delete every cookie listed here?" : "Clear the \(section.rawValue) storage of this site?", isPresented: $isClearing) {
            Button("Delete everything", role: .destructive) { clear() }
        } message: { Text("The site may sign you out. This can't be undone.") }
    }

    // MARK: Work

    private func load() async {
        guard let storage else { return }
        do {
            let new: Found = switch section {
            case .cookies: .cookies(try await storage.cookies())
            case .local: .items(try await storage.items(.local))
            case .session: .items(try await storage.items(.session))
            case .databases: .databases(try await storage.databases())
            case .workers: .workers(try await storage.workers())
            case .cache: .caches(try await storage.caches())
            }
            if !Task.isCancelled { found = new }
        } catch { if !Task.isCancelled { (found, problem) = (nil, error.localizedDescription) } }
    }
    private func reload() { problem = nil; version += 1 }
    private func act(_ work: @escaping () async throws -> Void) {
        problem = nil
        Task {
            do { try await work() } catch { problem = error.localizedDescription }
            version += 1
        }
    }
    private func clear() {
        guard let storage else { return }
        if let area = section.area { act { try await storage.clear(area) } } else if case .cookies(let cookies) = found {
            act { for cookie in cookies { try await storage.delete(cookie) } }
        }
    }

    // MARK: Pieces

    private func header(_ storage: PageStorage) -> some View {
        HStack(spacing: 6) {
            HStack(spacing: 16) {
                ForEach(Section.allCases, id: \.self) { one in
                    Button(one.rawValue.capitalized) { section = one }
                        .buttonStyle(.plain).font(.wide(12, .bold)).foregroundStyle(section == one ? Palette.ink : Palette.soft).fixedSize()
                        .accessibilityAddTraits(section == one ? .isSelected : [])
                }
                Spacer(minLength: 0)
                Text(storage.host).font(.system(size: 12, weight: .semibold)).foregroundStyle(Palette.soft).lineLimit(1).truncationMode(.middle).help(storage.tab.address)
            }
            .padding(.horizontal, 18)
            .frame(height: 36)
            .background(Palette.mist, in: .capsule)
            if section.canChange {
                Button { editing = section == .cookies ? .cookie(nil) : .item(nil) } label: { Image(systemName: "plus") }
                    .buttonStyle(Pill(isRound: true)).help(section == .cookies ? "Add a cookie" : "Add a value").accessibilityLabel(section == .cookies ? "Add a cookie" : "Add a value")
                Button { isClearing = true } label: { Image(systemName: "trash.fill") }
                    .buttonStyle(Pill(isRound: true)).help("Delete everything listed here").accessibilityLabel("Delete everything listed here").disabled(found?.isEmpty != false)
            }
            Button(action: reload) { Image(systemName: "arrow.clockwise") }.buttonStyle(Pill(isRound: true)).help("Read it again").accessibilityLabel("Read it again")
        }
    }

    @ViewBuilder private func content(_ storage: PageStorage) -> some View {
        if let found, found.isEmpty { Empty(title: "Nothing here", text: section.nothing) } else if let found {
            HStack(alignment: .top, spacing: 12) {
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 2) {
                        switch found {
                        case .cookies(let list): ForEach(list) { row($0, storage) }
                        case .items(let list): ForEach(list) { row($0, storage) }
                        case .databases(let list): ForEach(list) { rows($0) }
                        case .workers(let list): ForEach(list) { row($0, storage) }
                        case .caches(let list): ForEach(list) { rows($0) }
                        }
                    }
                    .padding(.bottom, PocketView.beltSpace)
                }
                if let store {
                    RecordList(storage: storage, store: store, version: version).id(store).frame(maxWidth: 480).padding(.bottom, PocketView.beltSpace)
                        .transition(.move(edge: .trailing).combined(with: .opacity))
                }
            }
        } else if problem == nil { ProgressView().controlSize(.small).frame(maxWidth: .infinity, maxHeight: .infinity).padding(.bottom, PocketView.beltSpace) } else { Spacer() }
    }

    private func row(_ cookie: Cookie, _ storage: PageStorage) -> some View {
        line {
            Text(cookie.name).fontWeight(.bold).lineLimit(1).truncationMode(.middle).frame(width: 140, alignment: .leading).help(cookie.name)
            SecretText(name: cookie.name, value: cookie.value, id: cookie.id, revealed: $revealed)
            Text(cookie.domain + cookie.path).foregroundStyle(Palette.soft).lineLimit(1).truncationMode(.middle).frame(width: 130, alignment: .leading).help(cookie.domain + cookie.path)
            Text(cookie.expires?.formatted(date: .numeric, time: .omitted) ?? "Session").foregroundStyle(Palette.soft).lineLimit(1).frame(width: 78, alignment: .leading)
                .help(cookie.expires.map { "Ends \($0.formatted(date: .abbreviated, time: .standard))" } ?? "Ends with the browser")
            Text([cookie.isHTTPOnly ? "HttpOnly" : nil, cookie.isSecure ? "Secure" : nil, cookie.sameSite.isEmpty ? nil : cookie.sameSite].compactMap { $0 }.joined(separator: " ")).lineLimit(1).frame(width: 148, alignment: .leading)
                .help(cookie.sameSite.isEmpty ? "SameSite was not set" : "SameSite is \(cookie.sameSite)")
            small("pencil", "Edit \(cookie.name)") { editing = .cookie(cookie) }
            small("xmark", "Delete \(cookie.name)") { act { try await storage.delete(cookie) } }
        }
    }
    private func row(_ item: StoredItem, _ storage: PageStorage) -> some View {
        line {
            Text(item.key).fontWeight(.bold).lineLimit(1).truncationMode(.middle).frame(width: 240, alignment: .leading).help(item.key)
            SecretText(name: item.key, value: item.value, id: item.id, revealed: $revealed)
            small("pencil", item.isWhole ? "Edit \(item.key)" : "This value is not plain text, so it can't be edited") { editing = .item(item) }.disabled(!item.isWhole)
            small("xmark", "Delete \(item.key)") { if let area = section.area { act { try await storage.delete(item.key, in: area) } } }
        }
    }
    @ViewBuilder private func rows(_ database: StoredDatabase) -> some View {
        title(database.name, database.problem ?? "Version \(database.version)")
        ForEach(database.stores) { one in
            let name = StoreName(database: database.name, name: one.name), isOn = name == store
            Button { withAnimation(.liquid) { store = isOn ? nil : name } } label: {
                line {
                    Text(one.name).lineLimit(1).truncationMode(.middle).frame(maxWidth: .infinity, alignment: .leading)
                    Text("\(one.count) \(one.count == 1 ? "record" : "records")").opacity(0.65).fixedSize()
                }
                .foregroundStyle(isOn ? Palette.onInk : Palette.ink)
                .background(isOn ? Palette.ink : .clear, in: .capsule)
                .contentShape(.capsule)
            }
            .buttonStyle(.plain)
            .accessibilityAddTraits(isOn ? .isSelected : [])
        }
    }
    private func row(_ worker: StoredWorker, _ storage: PageStorage) -> some View {
        line {
            Text(worker.address).fontWeight(.bold).lineLimit(1).truncationMode(.middle).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading)
            Text("For \(worker.scope)").foregroundStyle(Palette.soft).lineLimit(1).truncationMode(.middle).frame(width: 240, alignment: .leading).help(worker.scope)
            Text(worker.state.capitalized).foregroundStyle(Palette.soft).fixedSize()
            Button("Unregister") { act { try await storage.unregister(worker) } }.buttonStyle(.plain).fontWeight(.semibold).foregroundStyle(Palette.mark).fixedSize()
        }
    }
    @ViewBuilder private func rows(_ cache: StoredCache) -> some View {
        title(cache.name, cache.count > cache.addresses.count ? "The first \(cache.addresses.count) of \(cache.count)" : "\(cache.count) \(cache.count == 1 ? "address" : "addresses")")
        ForEach(Array(cache.addresses.enumerated()), id: \.offset) { _, address in
            line { Text(address).lineLimit(1).truncationMode(.middle).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading) }
        }
    }

    private func title(_ name: String, _ detail: String) -> some View {
        HStack(spacing: 8) {
            Text(name).lineLimit(1).truncationMode(.middle)
            Text(detail).foregroundStyle(Palette.soft).lineLimit(1)
        }
        .font(.system(size: 12, weight: .bold)).padding(.horizontal, 18).padding(.top, 10).padding(.bottom, 2)
    }
    private func line(@ViewBuilder content: () -> some View) -> some View {
        HStack(spacing: 10, content: content).font(.system(size: 13, weight: .medium)).monospacedDigit().padding(.horizontal, 18).frame(height: 32)
    }
    private func small(_ symbol: String, _ label: String, action: @escaping () -> Void) -> some View {
        Button(action: action) { Image(systemName: symbol).font(.system(size: 10, weight: .heavy)).frame(width: 22, height: 22).contentShape(.circle) }
            .buttonStyle(.plain).foregroundStyle(Palette.soft).help(label).accessibilityLabel(label)
    }
}

/// A value that stays covered until it is clicked, when its name looks like something private.
private struct SecretText: View {
    let name: String, value: String, id: String
    @Binding var revealed: Set<String>

    var body: some View {
        if PageStorage.isPrivate(name), !revealed.contains(id) {
            Button { revealed.insert(id) } label: { Text("••••••••").frame(maxWidth: .infinity, alignment: .leading).contentShape(.rect) }
                .buttonStyle(.plain).foregroundStyle(Palette.soft).help("Show the value").accessibilityLabel("Show the value of \(name)")
        } else {
            Text(value.prefix(300)).font(.system(size: 12, weight: .medium, design: .monospaced)).lineLimit(1).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}

/// The records of one store of a database, a page at a time.
private struct RecordList: View {
    let storage: PageStorage, store: StorageTab.StoreName, version: Int
    @State private var start = 0
    @State private var found: StoredRecords?
    @State private var problem: String?
    @State private var revealed: Set<String> = []

    private struct Step: Equatable { let start: Int, version: Int }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(store.name).font(.wide(16, .heavy)).lineLimit(1).truncationMode(.middle)
            if let problem { Text(problem).font(.system(size: 13, weight: .semibold)).textSelection(.enabled) }
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 10) {
                    ForEach(Array((found?.items ?? []).enumerated()), id: \.offset) { index, item in record(item, id: "\(start + index)") }
                }
            }
            HStack(spacing: 6) {
                Text(range).font(.system(size: 12, weight: .semibold)).monospacedDigit().foregroundStyle(.white.opacity(0.65))
                Spacer()
                Button { start = max(0, start - StoredRecords.size) } label: { Image(systemName: "chevron.left") }
                    .buttonStyle(Pill(tone: .ghost, isRound: true)).help("Records before these").accessibilityLabel("Records before these").disabled(start == 0)
                Button { start += StoredRecords.size } label: { Image(systemName: "chevron.right") }
                    .buttonStyle(Pill(tone: .ghost, isRound: true)).help("Records after these").accessibilityLabel("Records after these").disabled(start + StoredRecords.size >= found?.count ?? 0)
            }
        }
        .foregroundStyle(.white)
        .padding(20)
        .background(Palette.panel, in: .rect(cornerRadius: 30, style: .continuous))
        .task(id: Step(start: start, version: version)) {
            do {
                let new = try await storage.records(of: store.name, in: store.database, from: start)
                if !Task.isCancelled { (found, problem, revealed) = (new, nil, []) }
            } catch { if !Task.isCancelled { (found, problem) = (nil, error.localizedDescription) } }
        }
    }

    private var range: String {
        guard let found else { return problem == nil ? "Reading…" : "" }
        return found.items.isEmpty ? "No records" : "\(start + 1) to \(start + found.items.count) of \(found.count)"
    }
    private func record(_ item: StoredItem, id: String) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(item.key).font(.system(size: 12, weight: .bold)).lineLimit(1).truncationMode(.middle)
            if PageStorage.isPrivate(store.name) || PageStorage.isPrivate(item.key), !revealed.contains(id) {
                Button("••••••••") { revealed.insert(id) }.buttonStyle(.plain).help("Show the value").accessibilityLabel("Show the value of \(item.key)")
            } else {
                Text(item.value).font(.system(size: 12, weight: .medium, design: .monospaced)).foregroundStyle(Color(nsColor: Palette.onPanel)).lineLimit(12).textSelection(.enabled)
            }
        }
    }
}

/// Saves something to the browser, and stays open with the reason when it refuses.
private struct StorageForm<Content: View>: View {
    let title: String, isComplete: Bool, onSave: () async throws -> Void
    @ViewBuilder let content: Content
    @SwiftUI.Environment(\.dismiss) private var dismiss
    @State private var problem: String?
    @State private var isSaving = false

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(title).font(.wide(26, .black)).tracking(-0.5)
            content
            if let problem { Text(problem).font(.system(size: 13, weight: .semibold)).foregroundStyle(Palette.bad).fixedSize(horizontal: false, vertical: true) }
            HStack(spacing: 8) {
                Spacer()
                Button("Cancel") { dismiss() }.buttonStyle(Pill()).keyboardShortcut(.cancelAction)
                Button("Save", action: save).buttonStyle(Pill(tone: .hot)).keyboardShortcut(.defaultAction).disabled(!isComplete || isSaving).opacity(isComplete ? 1 : 0.45)
            }
        }
        .padding(28)
        .frame(width: 520)
        .background(Palette.back)
        .foregroundStyle(Palette.ink)
    }

    private func save() {
        (isSaving, problem) = (true, nil)
        Task {
            do { try await onSave(); dismiss() } catch { problem = error.localizedDescription }
            isSaving = false
        }
    }
}

/// Room for a long value.
private struct ValueArea: View {
    @Binding var text: String

    var body: some View {
        CodeText($text)
            .overlay(alignment: .topLeading) { if text.isEmpty { Text("Value").font(.system(size: 13, weight: .medium, design: .monospaced)).foregroundStyle(Palette.soft).allowsHitTesting(false) } }
            .padding(.horizontal, 16)
            .padding(.vertical, 12)
            .background(Palette.mist, in: .rect(cornerRadius: 20, style: .continuous))
            .accessibilityLabel("Value")
    }
}

/// Every part of a cookie.
private struct CookieForm: View {
    let isNew: Bool, onSave: (Cookie) async throws -> Void
    @State private var cookie: Cookie
    @State private var ends: Date

    init(old: Cookie?, host: String, onSave: @escaping (Cookie) async throws -> Void) {
        (isNew, self.onSave) = (old == nil, onSave)
        _cookie = State(initialValue: old ?? Cookie(domain: host))
        _ends = State(initialValue: old?.expires ?? Date().addingTimeInterval(30 * 86400))
    }

    var body: some View {
        StorageForm(title: isNew ? "New cookie" : "Edit cookie", isComplete: !cookie.name.isEmpty && !cookie.domain.isEmpty && cookie.path.hasPrefix("/")) { try await onSave(cookie) } content: {
            Field(hint: "Name", text: $cookie.name, isCode: true)
            ValueArea(text: $cookie.value).frame(height: 90)
            HStack(spacing: 8) {
                Field(hint: "Domain", text: $cookie.domain, isCode: true)
                Field(hint: "Path", text: $cookie.path, isCode: true)
            }
            Text("Start the domain with a dot to include its subdomains.").font(.system(size: 12, weight: .medium)).foregroundStyle(Palette.soft)
            HStack(spacing: 8) {
                Toggle("Ends on", isOn: Binding { cookie.expires != nil } set: { cookie.expires = $0 ? ends : nil })
                if cookie.expires != nil {
                    DatePicker("Ends on", selection: Binding { cookie.expires ?? ends } set: { (cookie.expires, ends) = ($0, $0) }).labelsHidden()
                } else { Text("Not set, so it ends with the browser").foregroundStyle(Palette.soft) }
            }
            HStack(spacing: 16) {
                Toggle("HttpOnly", isOn: $cookie.isHTTPOnly).help("Scripts of the page can't read it")
                Toggle("Secure", isOn: $cookie.isSecure).help("Only goes over HTTPS")
                Spacer()
                Menu(cookie.sameSite.isEmpty ? "SameSite not set" : "SameSite \(cookie.sameSite)") {
                    ForEach(["", "Strict", "Lax", "None"], id: \.self) { one in Button(one.isEmpty ? "Not set" : one) { cookie.sameSite = one } }
                }
                .menuStyle(.button).buttonStyle(Pill()).fixedSize().help("When other sites can make the browser send it")
            }
        }
        .font(.system(size: 13, weight: .medium))
    }
}

/// A key and its value.
private struct ItemForm: View {
    let isNew: Bool, onSave: (StoredItem) async throws -> Void
    @State private var item: StoredItem

    init(old: StoredItem?, onSave: @escaping (StoredItem) async throws -> Void) {
        (isNew, self.onSave) = (old == nil, onSave)
        _item = State(initialValue: old ?? StoredItem())
    }

    var body: some View {
        StorageForm(title: isNew ? "New value" : "Edit value", isComplete: isNew ? !item.key.isEmpty : true) { try await onSave(item) } content: {
            Field(hint: "Key", text: $item.key, isCode: true)
            ValueArea(text: $item.value).frame(height: 240)
        }
    }
}

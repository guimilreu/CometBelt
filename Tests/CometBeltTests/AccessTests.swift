import Foundation
import Network
import Testing
@testable import CometBelt

@Suite(.serialized) struct AccessTests {
    private func makeHunt(_ allowed: String = "127.0.0.1") -> Hunt {
        let hunt = Hunt(
            store: Store(folder: FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)),
            settings: UserDefaults(suiteName: UUID().uuidString)!
        )
        hunt.create(name: "Mine", allowed: allowed, denied: "")
        return hunt
    }

    @Test func stripsAndSwapsAuthHeaders() {
        for auth in ["Cookie", "cookie", "Authorization", "Proxy-Authorization", "X-API-Key", "X-Auth-Token", "X-Session-Id", "X-CSRF-Token", "X-XSRF-Token", "Api-Key"] {
            #expect(Access.isAuthHeader(auth), "\(auth)")
        }
        for plain in ["Accept", "Content-Type", "User-Agent", "Origin", "X-Requested-With", "X-Forwarded-For", "X-Correlation-Id"] {
            #expect(!Access.isAuthHeader(plain), "\(plain)")
        }

        let headers = [
            Header(name: "Accept", value: "application/json"),
            Header(name: "Cookie", value: "sid=alice"),
            Header(name: "Authorization", value: "Bearer alice-jwt"),
            Header(name: "X-CSRF-Token", value: "csrf-a"),
            Header(name: "X-Requested-With", value: "XMLHttpRequest")
        ]
        #expect(Access.stripAuth(headers) == [
            Header(name: "Accept", value: "application/json"),
            Header(name: "X-Requested-With", value: "XMLHttpRequest")
        ])

        let swapped = Access.swap(headers, with: [
            Header(name: "Authorization", value: "Bearer bob-jwt"),
            Header(name: "X-Requested-With", value: "Custom")
        ])
        #expect(swapped == [
            Header(name: "Accept", value: "application/json"),
            Header(name: "Authorization", value: "Bearer bob-jwt"),
            Header(name: "X-Requested-With", value: "Custom")
        ])
    }

    @Test func gathersLiveBrowserCookiesAndPastAuthHeaders() {
        let alice = UUID(), bob = UUID(), now = Date()
        let exchanges = [
            Exchange(date: now.addingTimeInterval(-60), url: "https://api.example.com/old", requestHeaders: [Header(name: "Authorization", value: "Bearer old"), Header(name: "Cookie", value: "sid=old")], account: bob),
            Exchange(date: now.addingTimeInterval(-10), url: "https://api.example.com/me", requestHeaders: [Header(name: "Authorization", value: "Bearer fresh"), Header(name: "X-API-Key", value: "k1"), Header(name: "Accept", value: "*/*")], account: bob),
            Exchange(date: now, url: "https://other.example.com/me", requestHeaders: [Header(name: "Authorization", value: "Bearer wrong-host")], account: bob),
            Exchange(date: now, url: "https://api.example.com/alice", requestHeaders: [Header(name: "Authorization", value: "Bearer alice")], account: alice)
        ]

        // History only: newest auth header per name on the same host, never leaking another host or account.
        let fromHistory = Access.credentials(for: bob, url: "https://api.example.com/orders/1", liveCookies: nil, in: exchanges)
        #expect(fromHistory.source == .history)
        #expect(fromHistory.headers.value("Authorization") == "Bearer fresh")
        #expect(fromHistory.headers.value("X-API-Key") == "k1")
        #expect(fromHistory.headers.value("Cookie") == "sid=old")
        #expect(fromHistory.headers.value("Accept") == nil)

        // Live browser cookies override stale Cookie while keeping Authorization from history.
        let fromBrowser = Access.credentials(for: bob, url: "https://api.example.com/orders/1", liveCookies: "sid=live-bob", in: exchanges)
        #expect(fromBrowser.source == .browser)
        #expect(fromBrowser.headers.value("Cookie") == "sid=live-bob")
        #expect(fromBrowser.headers.value("Authorization") == "Bearer fresh")

        // Account with no sign-in on that host returns nil source.
        let empty = Access.credentials(for: UUID(), url: "https://api.example.com/orders/1", liveCookies: nil, in: exchanges)
        #expect(empty.source == nil && empty.headers.isEmpty)
    }

    @Test func classifiesSameDifferentAndBlocked() {
        let date = Date(timeIntervalSince1970: 1_766_700_000)
        func ex(_ body: String, status: Int = 200, headers: [Header] = [], after: Double = 0) -> Exchange {
            Exchange(date: date.addingTimeInterval(after), url: "https://api.example.com/orders/981", status: status, responseHeaders: headers, responseBody: body)
        }

        let order = ex(#"{"id":981,"email":"alice@example.com","total":48,"request_id":"r1"}"#, headers: [Header(name: "Date", value: "Thu, 25 Dec 2025 22:00:00 GMT")])
        let sameWithNoise = ex(#"{"id":981,"email":"alice@example.com","total":48,"request_id":"r2"}"#, headers: [Header(name: "Date", value: "Thu, 25 Dec 2025 22:00:05 GMT")], after: 5)
        let sameAttempt = Access.evaluate(original: order, replay: sameWithNoise, who: "Account B", source: .browser)
        #expect(sameAttempt.verdict == .same && sameAttempt.percent == 100 && sameAttempt.changes == 0)

        let bobOwn = ex(#"{"id":999,"email":"bob@example.com","total":12,"request_id":"r3"}"#, after: 5)
        let diffAttempt = Access.evaluate(original: order, replay: bobOwn, who: "Account B", source: .browser)
        #expect(diffAttempt.verdict == .different && diffAttempt.percent < 90)

        for status in [302, 401, 403, 404] {
            let blocked = Access.evaluate(original: order, replay: ex("denied", status: status), who: "Signed out", source: .signedOut)
            #expect(blocked.verdict == .blocked, "status \(status)")
        }

        // 204 No Content matching 204 No Content counts as same access.
        let noContent = Access.evaluate(original: ex("", status: 204), replay: ex("", status: 204), who: "Account B", source: .custom)
        #expect(noContent.verdict == .same)

        // 403 baseline vs 403 replay stays blocked (not flagged as same/let-in).
        let bothDenied = Access.evaluate(original: ex("no", status: 403), replay: ex("no", status: 403), who: "Signed out", source: .signedOut)
        #expect(bothDenied.verdict == .blocked)

        // 500 server error is different, not blocked or same.
        let serverError = Access.evaluate(original: order, replay: ex("error", status: 500), who: "Signed out", source: .signedOut)
        #expect(serverError.verdict == .different)
    }

    @Test func picksUniqueSafeExchangesInScope() {
        let alice = UUID(), bob = UUID(), now = Date()
        let scope = Scope(allowed: ["api.example.com"])
        let exchanges = [
            Exchange(date: now.addingTimeInterval(-30), method: "GET", url: "https://api.example.com/a#one", status: 200, account: alice),
            Exchange(date: now.addingTimeInterval(-10), method: "GET", url: "https://api.example.com/a#two", status: 200, account: alice),
            Exchange(date: now.addingTimeInterval(-5), method: "POST", url: "https://api.example.com/a", status: 201, account: alice),
            Exchange(date: now, method: "GET", url: "https://api.example.com/ws", status: 101, account: alice, frames: []),
            Exchange(date: now, method: "GET", url: "https://other.test/secret", status: 200, account: alice),
            Exchange(date: now, method: "GET", url: "https://api.example.com/bob", status: 200, account: bob)
        ]

        let safe = Access.uniqueExchanges(in: exchanges, account: alice, scope: scope, includeMutations: false)
        #expect(safe.count == 1 && safe[0].id == exchanges[1].id)

        let all = Access.uniqueExchanges(in: exchanges, account: alice, scope: scope, includeMutations: true)
        #expect(all.map(\.method) == ["POST", "GET"])

        // Capped at Access.limit (100) unique requests.
        let many = (0..<120).map { i in
            Exchange(date: now.addingTimeInterval(Double(i)), method: "GET", url: "https://api.example.com/item/\(i)", status: 200, account: alice)
        }
        #expect(Access.uniqueExchanges(in: many, account: alice, scope: scope).count == Access.limit)
    }

    @Test func replaysDraftAndCapturedRequests() async throws {
        let site = try await Site { request, path in
            let lower = request.lowercased()
            if path == "/orders/981" {
                if lower.contains("bearer admin") || lower.contains("bearer leaked") {
                    return Site.page(#"{"id":981,"owner":"alice","secret":"order-data"}"#, type: "application/json")
                }
                if lower.contains("bearer member") {
                    return Site.page(#"{"id":402,"owner":"bob","secret":"bob-only"}"#, type: "application/json")
                }
                return Site.page(#"{"error":"sign in"}"#, type: "application/json", status: "401 Unauthorized")
            }
            return Site.page("ok")
        }
        let hunt = makeHunt()
        defer { site.listener.cancel(); hunt.delete() }

        let adminEnv = Environment(name: "Admin", variables: [Variable(name: "token", value: "admin", isSecret: true)])
        let memberEnv = Environment(name: "Member", variables: [Variable(name: "token", value: "member", isSecret: true)])
        hunt.setEnvironments([adminEnv, memberEnv])
        hunt.use(adminEnv.id)
        hunt.draft = Draft(method: "GET", address: site.address + "/orders/981", headers: "Authorization: Bearer {{token}}\nAccept: application/json", body: "")

        let runner = AccessRunner()
        runner.speed = 10
        runner.includesSignedOut = true
        runner.selectedEnvironments = [memberEnv.id]
        runner.usesCustom = true
        runner.customName = "Leaked key"
        runner.customHeaders = "Authorization: Bearer leaked"

        runner.start(hunt)
        await Bench.wait { !runner.isRunning }

        let check = try #require(hunt.accessChecks.first)
        #expect(check.originalStatus == 200 && check.originalWho == "Admin" && check.hasSame)
        #expect(check.attempts.count == 3)
        let byWho = Dictionary(uniqueKeysWithValues: check.attempts.map { ($0.who, $0) })
        #expect(byWho["Signed out"]?.verdict == .blocked && byWho["Signed out"]?.status == 401)
        #expect(byWho["Member"]?.verdict == .different && byWho["Member"]?.status == 200)
        #expect(byWho["Leaked key"]?.verdict == .same && byWho["Leaked key"]?.status == 200 && byWho["Leaked key"]?.percent == 100)
        // Signed out sent no Authorization header on the wire.
        #expect(site.requests.contains { !$0.lowercased().contains("authorization:") })

        // Now test captured-exchange mode with browser Accounts (history + missing sign-in account).
        let alice = hunt.addAccount(), bob = hunt.addAccount(), carol = hunt.addAccount()
        let baseExchange = Exchange(
            method: "GET", url: site.address + "/orders/981",
            requestHeaders: [Header(name: "Authorization", value: "Bearer admin")],
            status: 200, responseHeaders: [Header(name: "Content-Type", value: "application/json")],
            responseBody: #"{"id":981,"owner":"alice","secret":"order-data"}"#, account: alice.id
        )
        let bobPast = Exchange(
            method: "GET", url: site.address + "/ping",
            requestHeaders: [Header(name: "Authorization", value: "Bearer leaked")],
            status: 200, account: bob.id
        )
        hunt.add { $0.exchanges += [baseExchange, bobPast] }

        let capturedRunner = AccessRunner()
        capturedRunner.speed = 10
        capturedRunner.includesSignedOut = true
        capturedRunner.pick(baseExchange)
        capturedRunner.start(hunt)
        await Bench.wait { !capturedRunner.isRunning }

        let secondCheck = try #require(hunt.accessChecks.first)
        // Alice (the owner) is excluded; Signed out, Bob (from history), and Carol (no sign-in) are checked.
        #expect(secondCheck.attempts.map(\.who) == ["Signed out", bob.name, carol.name])
        #expect(secondCheck.attempts[0].verdict == .blocked)
        #expect(secondCheck.attempts[1].verdict == .same && secondCheck.attempts[1].source == .history)
        #expect(secondCheck.attempts[2].verdict == .failed && secondCheck.attempts[2].problem?.contains("No sign-in") == true)
    }

    @Test func batchChecksSafeAccountRequestsAndStopsWhenNeeded() async throws {
        let site = try await Site { _, path in
            if path == "/busy" { return Site.page("", status: "429 Too Many Requests") }
            return Site.page("data for \(path)")
        }
        let hunt = makeHunt()
        defer { site.listener.cancel(); hunt.delete() }

        let alice = hunt.addAccount()
        let now = Date()
        hunt.add {
            $0.exchanges = [
                Exchange(date: now.addingTimeInterval(-3), method: "GET", url: site.address + "/one", requestHeaders: [Header(name: "Cookie", value: "sid=a")], status: 200, responseBody: "data for /one", account: alice.id),
                Exchange(date: now.addingTimeInterval(-2), method: "POST", url: site.address + "/mutate", requestHeaders: [Header(name: "Cookie", value: "sid=a")], status: 200, responseBody: "changed", account: alice.id),
                Exchange(date: now.addingTimeInterval(-1), method: "GET", url: site.address + "/busy", requestHeaders: [Header(name: "Cookie", value: "sid=a")], status: 200, responseBody: "ok", account: alice.id)
            ]
        }

        // Batch mode (read-only): /busy runs first (newest), returns 429, and stops before /one; /mutate is skipped.
        let runner = AccessRunner()
        runner.speed = 10
        runner.target = .account(alice.id)
        runner.start(hunt)
        await Bench.wait { !runner.isRunning }
        #expect(hunt.problem == "Stopped, because the site asked to slow down")
        #expect(site.requests.count == 1 && site.requests[0].hasPrefix("GET /busy"))
        #expect(!site.requests.contains { $0.contains("/mutate") })

        // Out-of-scope baseline is rejected before sending anything.
        let countBefore = site.requests.count
        hunt.edit(name: "Mine", allowed: "example.com", denied: "")
        runner.target = .exchange(hunt.project!.exchanges[0].id)
        runner.start(hunt)
        await Bench.wait { !runner.isRunning }
        #expect(site.requests.count == countBefore)
        #expect(hunt.problem == "127.0.0.1 is out of scope, so nothing was sent")
    }

    @Test func stopDoesNotWaitForSilentServer() async throws {
        let silent = try NWListener(using: .tcp)
        nonisolated(unsafe) var connections: [NWConnection] = []
        silent.newConnectionHandler = { connection in connections.append(connection); connection.start(queue: .main) }
        await withCheckedContinuation { done in
            silent.stateUpdateHandler = { if case .ready = $0 { done.resume() } }
            silent.start(queue: .main)
        }
        let hunt = makeHunt()
        defer { silent.cancel(); hunt.delete() }

        let base = Exchange(method: "GET", url: "http://127.0.0.1:\(silent.port!.rawValue)/slow", status: 200, responseBody: "ok")
        hunt.add { $0.exchanges.append(base) }
        let runner = AccessRunner()
        runner.pick(base)
        runner.start(hunt)
        await Bench.wait { !connections.isEmpty }
        runner.stop()
        await Bench.wait(2) { !runner.isRunning }
        let check = try #require(hunt.accessChecks.first)
        #expect(!runner.isRunning && check.attempts.count == 1 && check.attempts[0].verdict == .failed && check.attempts[0].problem?.hasPrefix("Stopped") == true)
    }

    @Test func stopAndProjectSwitchCancelInFlightAndSendNothingAfter() async throws {
        // 1. Stop mid-batch sends nothing afterwards.
        let site = try await Site { _, _ in Site.page("ok") }
        let hunt = makeHunt()
        defer { site.listener.cancel(); hunt.delete() }

        let alice = hunt.addAccount()
        let now = Date()
        hunt.add {
            $0.exchanges = (1...20).map { i in
                Exchange(date: now.addingTimeInterval(Double(i)), method: "GET", url: site.address + "/p/\(i)", status: 200, responseBody: "ok", account: alice.id)
            }
        }
        let batchRunner = AccessRunner()
        batchRunner.speed = 10
        batchRunner.target = .account(alice.id)
        batchRunner.start(hunt)
        await Bench.wait { site.requests.count >= 2 }
        batchRunner.stop()
        await Bench.wait(1) { !batchRunner.isRunning }
        let countAfterStop = site.requests.count
        try await Task.sleep(for: .milliseconds(400))
        #expect(!batchRunner.isRunning && site.requests.count == countAfterStop && countAfterStop <= 4)

        // 2. Switching projects cancels an in-flight request against a silent server immediately.
        let silent = try NWListener(using: .tcp)
        nonisolated(unsafe) var connections: [NWConnection] = []
        silent.newConnectionHandler = { connection in connections.append(connection); connection.start(queue: .main) }
        await withCheckedContinuation { done in
            silent.stateUpdateHandler = { if case .ready = $0 { done.resume() } }
            silent.start(queue: .main)
        }
        defer { silent.cancel() }

        let base = Exchange(method: "GET", url: "http://127.0.0.1:\(silent.port!.rawValue)/hang", status: 200, responseBody: "ok")
        hunt.add { $0.exchanges.append(base) }
        let hangRunner = AccessRunner()
        hangRunner.pick(base)
        hangRunner.start(hunt)
        await Bench.wait { !connections.isEmpty }

        hunt.create(name: "Other", allowed: "example.com", denied: "")
        await Bench.wait(2) { !hangRunner.isRunning }
        #expect(!hangRunner.isRunning && hunt.problem == nil)
        let connsAfterSwitch = connections.count
        try await Task.sleep(for: .milliseconds(300))
        #expect(connections.count == connsAfterSwitch)
    }

    @Test func enforcesScopeMidRunRateLimitRetryAfterAndThreeFailures() async throws {
        // 1. Rate limit clamps speed > 10 down to 10/s, including pacing after draft baseline.
        let fastSite = try await Site { _, _ in Site.page("ok") }
        let hunt = makeHunt()
        defer { fastSite.listener.cancel(); hunt.delete() }

        let envA = Environment(name: "A", variables: [Variable(name: "k", value: "a")])
        let envB = Environment(name: "B", variables: [Variable(name: "k", value: "b")])
        hunt.setEnvironments([envA, envB])
        hunt.use(envA.id)
        hunt.draft = Draft(method: "GET", address: fastSite.address + "/rate", headers: "X-Key: {{k}}", body: "")

        let paced = AccessRunner()
        paced.speed = 100 // Must clamp to 10/s
        paced.includesSignedOut = true
        paced.selectedEnvironments = [envB.id]
        paced.usesCustom = true
        paced.customHeaders = "X-Key: c"

        let clock = ContinuousClock(), start = clock.now
        paced.start(hunt)
        await Bench.wait { !paced.isRunning }
        // 4 requests (baseline + 3 identities) at max 10/s take at least 300 ms.
        #expect(fastSite.requests.count == 4 && clock.now - start >= .milliseconds(300))

        // 2. Scope change mid-run stops immediately.
        let alice = hunt.addAccount()
        let now = Date()
        hunt.add {
            $0.exchanges = (1...20).map { i in
                Exchange(date: now.addingTimeInterval(Double(i)), method: "GET", url: fastSite.address + "/s/\(i)", status: 200, responseBody: "ok", account: alice.id)
            }
        }
        let midRun = AccessRunner()
        midRun.speed = 10
        midRun.target = .account(alice.id)
        let beforeMidRun = fastSite.requests.count
        midRun.start(hunt)
        await Bench.wait { fastSite.requests.count > beforeMidRun }
        hunt.edit(name: "Mine", allowed: "example.com", denied: "")
        await Bench.wait { !midRun.isRunning }
        #expect(hunt.problem == "127.0.0.1 is out of scope, so nothing was sent")
        #expect(fastSite.requests.count - beforeMidRun <= 4)

        // 3. 503 with Retry-After stops the run.
        hunt.edit(name: "Mine", allowed: "127.0.0.1", denied: "")
        let retrySite = try await Site { _, _ in Site.page("", status: "503 Service Unavailable", headers: ["Retry-After: 5"]) }
        defer { retrySite.listener.cancel() }
        let retryBase1 = Exchange(date: now.addingTimeInterval(1), method: "GET", url: retrySite.address + "/r1", status: 200, responseBody: "ok", account: alice.id)
        let retryBase2 = Exchange(date: now.addingTimeInterval(2), method: "GET", url: retrySite.address + "/r2", status: 200, responseBody: "ok", account: alice.id)
        hunt.add { $0.exchanges = [retryBase1, retryBase2] }
        let retryRunner = AccessRunner()
        retryRunner.speed = 10
        retryRunner.target = .account(alice.id)
        retryRunner.start(hunt)
        await Bench.wait { !retryRunner.isRunning }
        #expect(retrySite.requests.count == 1 && hunt.problem == "Stopped, because the site asked to slow down")

        // 4. Three consecutive network failures stop the run (out of 5 queued requests).
        let dropListener = try NWListener(using: .tcp)
        dropListener.newConnectionHandler = { connection in
            connection.start(queue: .main)
            connection.cancel()
        }
        await withCheckedContinuation { done in
            dropListener.stateUpdateHandler = { if case .ready = $0 { done.resume() } }
            dropListener.start(queue: .main)
        }
        defer { dropListener.cancel() }
        let failPort = dropListener.port!.rawValue
        hunt.add {
            $0.accessChecks = []
            $0.exchanges = (1...5).map { i in
                Exchange(date: now.addingTimeInterval(Double(i)), method: "GET", url: "http://127.0.0.1:\(failPort)/f/\(i)", status: 200, responseBody: "ok", account: alice.id)
            }
        }
        let failRunner = AccessRunner()
        failRunner.speed = 10
        failRunner.target = .account(alice.id)
        failRunner.start(hunt)
        await Bench.wait { !failRunner.isRunning }
        #expect(hunt.accessChecks.count == 3 && hunt.accessChecks.allSatisfy { $0.attempts.first?.verdict == .failed })
        #expect(hunt.problem == "Stopped, because the site stopped answering")
    }

    @Test func reportHidesSecretsAndProofOpensAccess() throws {
        let hunt = makeHunt("api.example.com")
        defer { hunt.delete() }

        let env = Environment(name: "Prod", variables: [Variable(name: "custom", value: "env-hush-9876", isSecret: true)])
        hunt.setEnvironments([env])

        let base = Exchange(
            method: "GET", url: "https://api.example.com/v2/orders/981?api_key=query-secret-1",
            requestHeaders: [
                Header(name: "Cookie", value: "sid=secret-alice-cookie"),
                Header(name: "X-Session-Id", value: "sess-alice-999"),
                Header(name: "CSRF-Token", value: "csrf-alice-888"),
                Header(name: "X-Custom", value: "env-hush-9876")
            ],
            status: 200,
            responseHeaders: [Header(name: "Set-Cookie", value: "sid=resp-cookie-777")],
            responseBody: #"{"id":981,"token":"supersecret123","jwt":"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig999"}"#
        )
        let replay = Exchange(
            method: "GET", url: "https://api.example.com/v2/orders/981?api_key=query-secret-1",
            requestHeaders: [
                Header(name: "Cookie", value: "sid=secret-bob-cookie"),
                Header(name: "Authorization", value: "Bearer bob-bearer-token")
            ],
            status: 200, responseBody: #"{"id":981,"token":"supersecret123"}"#
        )
        let attempt = Access.evaluate(original: base, replay: replay, who: "Account B", source: .browser)
        let check = AccessCheck(
            method: base.method, url: base.url, original: base.id,
            originalWho: "Account A", originalStatus: 200, originalSize: base.responseBody.utf8.count,
            attempts: [attempt]
        )
        hunt.add {
            $0.exchanges += [base, replay]
            $0.accessChecks.append(check)
        }

        // Proof item & navigation to Web -> Access
        let proofItem = try #require(hunt.proofItem(check.id))
        #expect(proofItem.title.contains("GET api.example.com/v2/orders/981"))
        hunt.addFinding(proof: check.id)
        let finding = try #require(hunt.findings.first)
        hunt.openProof(check.id)
        #expect(hunt.pocket == .web && hunt.accessCheck == check.id)

        // Report Markdown includes Where, table, and redacts cookies, tokens, session/CSRF headers, JWTs, and secret env values.
        let md = Report.markdown(finding, in: try #require(hunt.project))
        #expect(md.contains("- **Where:** api.example.com"))
        #expect(md.contains("| Account B | Open browser | 200 |"))
        for secret in ["secret-alice-cookie", "secret-bob-cookie", "sess-alice-999", "csrf-alice-888", "env-hush-9876", "resp-cookie-777", "supersecret123", "bob-bearer-token", "query-secret-1", "eyJhbGciOiJIUzI1NiJ9"] {
            #expect(!md.contains(secret), "leaked \(secret)")
        }

        // Codable round-trip & backward compatibility with legacy projects (v1 without accessChecks, and stub AccessCheck).
        #expect(try JSONDecoder().decode(AccessCheck.self, from: JSONEncoder().encode(check)) == check)
        let store = Store(folder: FileManager.default.temporaryDirectory.appending(path: UUID().uuidString))
        defer { try? FileManager.default.removeItem(at: store.folder) }
        try FileManager.default.createDirectory(at: store.folder, withIntermediateDirectories: true)
        let v1JSON = #"{"id":"00000000-0000-0000-0000-000000000010","created":1,"name":"V1","scope":{"allowed":["example.com"],"denied":[]}}"#
        let stubJSON = #"{"id":"00000000-0000-0000-0000-000000000020","created":2,"name":"Stub","scope":{"allowed":["example.com"],"denied":[]},"accessChecks":[{"id":"00000000-0000-0000-0000-000000000001","date":0}]}"#
        try Data(v1JSON.utf8).write(to: store.folder.appending(path: "v1.json"))
        try Data(stubJSON.utf8).write(to: store.folder.appending(path: "stub.json"))
        let loaded = store.load()
        #expect(loaded.map(\.name) == ["V1", "Stub"])
        #expect(loaded[0].accessChecks.isEmpty)
        #expect(loaded[1].accessChecks.count == 1 && loaded[1].accessChecks[0].method == "GET" && loaded[1].accessChecks[0].attempts.isEmpty)
    }

    @Test func errorMessagesDoNotLeakSecrets() async throws {
        let hunt = makeHunt("example.com")
        defer { hunt.delete() }
        let env = Environment(name: "Secret", variables: [Variable(name: "secret", value: "top-secret-token-77", isSecret: true)])
        hunt.setEnvironments([env])
        hunt.use(env.id)

        // Malformed baseline URL with embedded secret must not leak into hunt.problem.
        let badBase = Exchange(method: "GET", url: "not a url?token=top-secret-token-77", status: 200, responseBody: "ok")
        hunt.add { $0.exchanges.append(badBase) }
        let runner = AccessRunner()
        runner.pick(badBase)
        runner.start(hunt)
        await Bench.wait { !runner.isRunning }
        let problem = try #require(hunt.problem)
        #expect(!problem.contains("top-secret-token-77"))
    }

    @Test(.enabled(if: Engine.installed != nil)) func usesLiveCookiesFromOpenBrowserAccount() async throws {
        let site = try await Site { request, path in
            let lower = request.lowercased()
            switch path {
            case "/login/alice":
                return Site.page("<p>hi alice</p>", headers: ["Set-Cookie: sid=alice-http-only; Path=/; HttpOnly"])
            case "/login/bob":
                return Site.page("<p>hi bob</p>", headers: ["Set-Cookie: sid=bob-http-only; Path=/; HttpOnly"])
            case "/orders/981":
                // Intentional IDOR: accepts both alice and bob cookies, blocks signed out.
                if lower.contains("sid=alice-http-only") || lower.contains("sid=bob-http-only") {
                    return Site.page(#"{"id":981,"customer":"Alice","total":120}"#, type: "application/json")
                }
                return Site.page(#"{"error":"unauthorized"}"#, type: "application/json", status: "401 Unauthorized")
            default:
                return Site.page("ok")
            }
        }
        let bench = Bench(), hunt = bench.hunt
        defer { site.listener.cancel() }

        let alice = hunt.addAccount(), bob = hunt.addAccount()
        let aliceWindow = try await hunt.chrome.open(alice, at: site.address + "/login/alice")
        _ = try await hunt.chrome.open(bob, at: site.address + "/login/bob")
        try await aliceWindow.go(to: site.address + "/orders/981")
        await Bench.wait { hunt.exchanges.contains { $0.path == "/orders/981" && $0.account == alice.id } }

        let aliceOrder = try #require(hunt.exchanges.first { $0.path == "/orders/981" && $0.account == alice.id })
        let runner = AccessRunner()
        runner.speed = 10
        runner.includesSignedOut = true
        runner.pick(aliceOrder)
        runner.start(hunt)
        await Bench.wait { !runner.isRunning }

        let check = try #require(hunt.accessChecks.first)
        let byWho = Dictionary(uniqueKeysWithValues: check.attempts.map { ($0.who, $0) })
        #expect(byWho["Signed out"]?.verdict == .blocked && byWho["Signed out"]?.status == 401)
        #expect(byWho[bob.name]?.verdict == .same && byWho[bob.name]?.source == .browser && byWho[bob.name]?.status == 200)
        await bench.close()
    }
}

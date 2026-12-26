import Foundation
import Observation

/// A page open in the browser of an account.
struct BrowserTab: Identifiable, Equatable {
    /// The target, and the conversation with it.
    let id: String, session: String
    var title = "", address = ""
}

/// A script that a page in scope loaded, by a file or inside of the page.
struct PageScript: Identifiable, Equatable {
    let id: String, session: String, tab: String
    /// The address of the page for a script written inside of it, and empty for one made while the page runs.
    let address: String, sourceMap: String, hash: String
    let length: Int, line: Int
}

struct ConsoleLine: Identifiable, Equatable {
    enum Kind { case log, warning, error, input, output }
    let id = UUID(), date = Date()
    let kind: Kind, text: String
}

/// One browser with its own cookies, for one account. Pages out of scope open too, but nothing about them is read, changed or kept.
@Observable final class BrowserWindow: Identifiable {
    let account: Account, project: UUID
    var id: UUID { account.id }
    private(set) var tabs: [BrowserTab] = []
    /// The page that tools act on.
    var chosen: String?
    var tab: BrowserTab? { tabs.first { $0.id == chosen } ?? tabs.last }
    private(set) var scripts: [PageScript] = []
    private(set) var console: [ConsoleLine] = []

    @ObservationIgnored let cdp: CDP
    @ObservationIgnored private let chrome: Chrome
    @ObservationIgnored private var traffic: [String: Traffic] = [:]
    /// The one conversation kept with each page or worker.
    @ObservationIgnored private var targets: [String: String] = [:]
    /// The page each conversation belongs to, and what it is with.
    @ObservationIgnored private var places: [String: String] = [:]
    @ObservationIgnored private var kinds: [String: String] = [:]
    /// Where each piece of running code comes from, by conversation.
    @ObservationIgnored private var origins: [String: [Int: String]] = [:]
    @ObservationIgnored private var sockets: [String: Exchange] = [:]
    @ObservationIgnored private var changed: Set<String> = []
    @ObservationIgnored private var installed: [String: [String: String]] = [:]
    /// How many times the scripts were installed in each conversation.
    @ObservationIgnored private var turns: [String: Int] = [:]

    init(_ account: Account, project: UUID, engine: Engine, profile: URL, isHeadless: Bool, chrome: Chrome) throws {
        (self.account, self.project, self.chrome) = (account, project, chrome)
        cdp = try CDP(engine, profile: profile, isHeadless: isHeadless)
        Task { [weak self, events = cdp.events] in
            for await event in events { self?.take(event) }
            self?.closed()
        }
        Task { [weak self] in
            while true {
                try? await Task.sleep(for: .milliseconds(400))
                guard let self else { return }
                saveSockets()
            }
        }
        cdp.post("Target.setAutoAttach", ["autoAttach": true, "waitForDebuggerOnStart": true, "flatten": true])
    }

    private var scope: Scope { chrome.scope(of: project) }
    private func isInScope(_ address: String) -> Bool { URL(string: address).map(scope.contains) ?? false }
    private func isInScope(_ session: String, context: Int?) -> Bool { context.flatMap { origins[session]?[$0] }.map(isInScope) ?? false }

    // MARK: What tools ask

    func go(to address: String) async throws {
        let address = address.contains("://") ? address : "https://" + address
        guard URL(string: address)?.host() != nil else { throw SendError.badAddress }
        for _ in 0..<100 where tab == nil { try await Task.sleep(for: .milliseconds(50)) }
        guard let tab else { throw CDP.Failure.closed }
        let result = try await cdp.call("Page.navigate", ["url": .text(address)], session: tab.session, timeout: 60)
        if let problem = result["errorText"].string { throw CDP.Failure.refused(problem) }
    }
    func reload() { if let tab { cdp.post("Page.reload", session: tab.session) } }

    /// Runs a script in the page that is chosen, waits for a promise, and gives back what it returns. Only in scope.
    /// As in a console, names can be declared again and await is free, but a promise is not waited for.
    func evaluate(_ source: String, in given: BrowserTab? = nil, asConsole: Bool = false) async throws -> JSON {
        guard let tab = given ?? tab else { throw CDP.Failure.closed }
        // The page may have moved since the last thing it told, so it is asked again.
        let address = try await cdp.call("Page.getFrameTree", session: tab.session)["frameTree"]["frame"]["url"].string ?? ""
        guard isInScope(address) else { throw SendError.outOfScope(URL(string: address)?.host() ?? address) }
        let result = try await cdp.call("Runtime.evaluate", ["expression": .text(source + CDP.mark), "returnByValue": true, "awaitPromise": true, "userGesture": true, "replMode": .bool(asConsole), "allowUnsafeEvalBlockedByCSP": true], session: tab.session)
        if !result["exceptionDetails"].isNull {
            throw CDP.Failure.refused(result["exceptionDetails"]["exception"]["description"].string ?? result["exceptionDetails"]["text"].string ?? "the script failed")
        }
        return result["result"]["value"].isNull ? result["result"]["description"] : result["result"]["value"]
    }
    /// The console: what was written, and what came back.
    func run(_ source: String) async {
        write(.input, source)
        do {
            let value = try await evaluate(source, asConsole: true)
            write(.output, value.string ?? value.written)
        } catch { write(.error, error.localizedDescription) }
    }
    func clearConsole() { console = [] }
    func source(of script: PageScript) async throws -> String { try await cdp.call("Debugger.getScriptSource", ["scriptId": .text(script.id)], session: script.session)["scriptSource"].string ?? "" }

    /// The cookies the browser would send to an address in scope.
    func cookies(for address: String) async throws -> String {
        guard isInScope(address) else { throw SendError.outOfScope(URL(string: address)?.host() ?? address) }
        guard let tab else { throw CDP.Failure.closed }
        return try await cdp.call("Network.getCookies", ["urls": [.text(address)]], session: tab.session)["cookies"].list
            .map { "\($0["name"].string ?? "")=\($0["value"].string ?? "")" }.joined(separator: "; ")
    }

    // MARK: Conversations

    private func attach(_ params: JSON, from parent: String?) {
        guard let session = params["sessionId"].string, let target = params["targetInfo"]["targetId"].string, let kind = params["targetInfo"]["type"].string else { return }
        // The browser and each page tell about the same worker. The extra conversation ends where it began, or the worker would wait for it.
        guard targets[target] == nil else { return cdp.post("Target.detachFromTarget", ["sessionId": .text(session)], session: parent) }
        targets[target] = session
        kinds[session] = kind
        guard ["page", "iframe", "worker", "shared_worker", "service_worker"].contains(kind) else { return cdp.post("Runtime.runIfWaitingForDebugger", session: session) }
        places[session] = kind == "page" ? target : parent.flatMap { places[$0] } ?? ""
        if kind == "page" {
            tabs.append(BrowserTab(id: target, session: session, address: params["targetInfo"]["url"].string ?? ""))
            chosen = target
        }
        if kind == "page" || kind == "iframe" {
            cdp.post("Page.enable", session: session)
            install(in: session)
            cdp.post("Page.setBypassCSP", ["enabled": .bool(chrome.ignoresPolicy)], session: session)
        }
        cdp.post("Network.enable", ["maxTotalBufferSize": 100_000_000, "maxResourceBufferSize": 20_000_000, "maxPostDataSize": 1_000_000], session: session)
        cdp.post("Network.setCacheDisabled", ["cacheDisabled": true], session: session)
        intercept(session)
        cdp.post("Runtime.enable", session: session)
        cdp.post("Debugger.enable", session: session)
        // A page can't freeze itself with a "debugger" statement.
        cdp.post("Debugger.setSkipAllPauses", ["skip": true], session: session)
        cdp.post("Target.setAutoAttach", ["autoAttach": true, "waitForDebuggerOnStart": true, "flatten": true], session: session)
        cdp.post("Runtime.runIfWaitingForDebugger", session: session)
    }
    private func detach(_ session: String) {
        // The end of an extra conversation says nothing about the one that was kept.
        guard let target = targets.first(where: { $0.value == session })?.key else { return }
        targets[target] = nil
        if kinds[session] == "page" { let tab = places[session]; tabs.removeAll { $0.id == tab }; scripts.removeAll { $0.tab == tab } }
        scripts.removeAll { $0.session == session }
        (traffic[session], places[session], kinds[session], origins[session], installed[session], turns[session]) = (nil, nil, nil, nil, nil, nil)
    }

    private func intercept(_ session: String) {
        let patterns = scope.patterns.flatMap { pattern in ["Request", "Response"].map { stage -> JSON in ["urlPattern": .text(pattern), "requestStage": .text(stage)] } }
        if patterns.isEmpty { cdp.post("Fetch.disable", session: session) } else { cdp.post("Fetch.enable", ["patterns": .list(patterns)], session: session) }
    }
    /// The scripts of the person testing and of the tools, for the pages that open from now on.
    private func install(in session: String) {
        installed[session, default: [:]].values.forEach { cdp.post("Page.removeScriptToEvaluateOnNewDocument", ["identifier": .text($0)], session: session) }
        installed[session] = [:]
        turns[session, default: 0] += 1
        for (key, probe) in chrome.probes { put(key, probe, in: session) }
        for snippet in chrome.snippets(of: project) where snippet.isOn { put(snippet.id.uuidString, scope.guarding(snippet.source), in: session) }
    }
    private func put(_ key: String, _ source: String, in session: String) {
        let turn = turns[session]
        Task {
            guard let id = try? await cdp.call("Page.addScriptToEvaluateOnNewDocument", ["source": .text(source + CDP.mark)], session: session)["identifier"].string else { return }
            // Another installation may have begun before this answer, and it could not remove what had no name yet.
            if turns[session] == turn { installed[session]?[key] = id } else { cdp.post("Page.removeScriptToEvaluateOnNewDocument", ["identifier": .text(id)], session: session) }
        }
    }
    private func put(_ key: String, _ probe: Chrome.Probe, in session: String) {
        cdp.post("Runtime.addBinding", ["name": .text(Chrome.binding(key))], session: session)
        put(key, scope.guarding(probe.wrapped(key)), in: session)
    }
    /// After the scope, the scripts or the options change.
    func refresh() {
        for (session, kind) in kinds where places[session] != nil {
            intercept(session)
            guard kind == "page" || kind == "iframe" else { continue }
            install(in: session)
            cdp.post("Page.setBypassCSP", ["enabled": .bool(chrome.ignoresPolicy)], session: session)
        }
    }

    // MARK: What the browser tells

    private func take(_ event: CDP.Event) {
        let params = event.params, session = event.session ?? ""
        chrome.tell(event, self)
        switch event.method {
        case "Target.attachedToTarget": attach(params, from: event.session)
        case "Target.detachedFromTarget": if let gone = params["sessionId"].string { detach(gone) }
        case "Page.domContentEventFired", "Page.loadEventFired": Task { await name(session) }
        case "Page.frameNavigated":
            let frame = params["frame"]
            if frame["parentId"].isNull, kinds[session] == "page", let index = tabs.firstIndex(where: { $0.session == session }) { (tabs[index].title, tabs[index].address) = ("", frame["url"].string ?? "") }
        case "Fetch.requestPaused": Task { await decide(params, session) }
        case "Network.requestWillBeSent": traffic[session, default: Traffic()].willSend(params)
        case "Network.requestWillBeSentExtraInfo": traffic[session, default: Traffic()].sent(params)
        case "Network.responseReceivedExtraInfo": traffic[session, default: Traffic()].answered(params)
        case "Network.responseReceived": traffic[session]?.received(params)
        case "Network.loadingFinished", "Network.loadingFailed": Task { await finish(params, session, hasBody: event.method.hasSuffix("Finished")) }
        case "Runtime.executionContextCreated":
            if let id = params["context"]["id"].int { origins[session, default: [:]][id] = params["context"]["origin"].string.flatMap { $0.isEmpty ? nil : $0 } }
        case "Runtime.executionContextsCleared":
            origins[session] = [:]
            scripts.removeAll { $0.session == session }
        case "Runtime.bindingCalled":
            guard isInScope(session, context: params["executionContextId"].int), let name = params["name"].string, let value = params["payload"].string.flatMap({ JSON(data: Data($0.utf8)) }) else { return }
            chrome.probes.first { Chrome.binding($0.key) == name }?.value.receive(value, tabs.first { $0.id == places[session] }, self)
        case "Runtime.consoleAPICalled":
            guard isInScope(session, context: params["executionContextId"].int) else { return }
            let kind: ConsoleLine.Kind = switch params["type"].string { case "error", "assert": .error; case "warning": .warning; default: .log }
            write(kind, params["args"].list.map { $0["value"].string ?? ($0["value"].isNull ? $0["description"].string ?? $0["type"].string ?? "" : $0["value"].written) }.joined(separator: " "))
        case "Runtime.exceptionThrown":
            let details = params["exceptionDetails"]
            guard isInScope(session, context: details["executionContextId"].int) else { return }
            write(.error, details["exception"]["description"].string ?? details["text"].string ?? "")
        case "Debugger.scriptParsed": keep(script: params, session)
        case _ where event.method.hasPrefix("Network.webSocket"): socket(event.method, params, session)
        default: break
        }
    }
    /// The name of a page is only read in scope. The others show their address.
    private func name(_ session: String) async {
        guard let tab = tabs.first(where: { $0.session == session }), let title = try? await evaluate("document.title", in: tab).string else { return }
        if let index = tabs.firstIndex(where: { $0.session == session }) { tabs[index].title = title }
    }
    private func write(_ kind: ConsoleLine.Kind, _ text: String) {
        if console.count >= 500 { console.removeFirst(100) }
        console.append(ConsoleLine(kind: kind, text: String(text.prefix(4000))))
    }

    private func keep(script params: JSON, _ session: String) {
        let address = params["url"].string ?? ""
        guard let id = params["scriptId"].string, params["scriptLanguage"].string != "WebAssembly",
              address.isEmpty ? isInScope(session, context: params["executionContextId"].int) : isInScope(address) else { return }
        if scripts.count >= 2000 { scripts.removeFirst(200) }
        scripts.append(PageScript(
            id: id, session: session, tab: places[session] ?? "", address: address, sourceMap: params["sourceMapURL"].string ?? "", hash: params["hash"].string ?? "",
            length: params["length"].int ?? 0, line: params["startLine"].int ?? 0
        ))
    }

    private func finish(_ params: JSON, _ session: String, hasBody: Bool) async {
        guard let id = params["requestId"].string, sockets[session + id] == nil else { return }
        var text = ""
        if hasBody, traffic[session]?.wantsBody(id) == true, let answer = try? await cdp.call("Network.getResponseBody", ["requestId": .text(id)], session: session) {
            let body = answer["body"].string ?? ""
            text = answer["base64Encoded"].bool == true ? Client.text(Data(base64Encoded: body) ?? Data(), type: "") : body
        }
        // The headers as they went over the network may come last.
        try? await Task.sleep(for: .milliseconds(80))
        let new = traffic[session]?.finish(id, at: params["timestamp"].number, body: text, account: account.id, scope: scope) ?? []
        // Without an answer, only what the person changed or dropped says something.
        chrome.keep(new.filter { $0.status > 0 }, in: project)
    }

    // MARK: Changing what goes and what comes

    private func decide(_ params: JSON, _ session: String) async {
        guard let id = params["requestId"].string, let address = params["request"]["url"].string else { return }
        let isAnswer = params["responseStatusCode"].int != nil
        let pass = { [cdp] in cdp.post(isAnswer ? "Fetch.continueResponse" : "Fetch.continueRequest", ["requestId": .text(id)], session: session) }
        guard isInScope(address), params["responseErrorReason"].isNull else { return pass() }
        let network = params["networkId"].string, type = params["resourceType"].string ?? ""
        if isAnswer { await decideAnswer(params, session, id, address, network, type, pass) } else { await decideRequest(params, session, id, address, network, type, pass) }
    }

    private func decideRequest(_ params: JSON, _ session: String, _ id: String, _ address: String, _ network: String?, _ type: String, _ pass: () -> Void) async {
        let rules = chrome.rules(of: project).filter { $0.matches(address, .request) }, isHeld = chrome.holdsRequests && Self.isWorthHolding(address, type)
        guard !rules.isEmpty || isHeld else { return pass() }
        var body = Data((params["request"]["postData"].string ?? "").utf8)
        let pieces = params["request"]["postDataEntries"].list.compactMap { $0["bytes"].string.flatMap { Data(base64Encoded: $0) } }
        if !pieces.isEmpty { body = pieces.reduce(Data(), +) }
        let original = Parcel(address: address, method: params["request"]["method"].string ?? "GET", headers: params["request"]["headers"].headers, body: body)
        var parcel = original
        // The browser adds its cookies later. They show here so they can be changed too.
        if parcel.headers.value("Cookie") == nil, let cookies = try? await cookies(for: address), !cookies.isEmpty { parcel.headers.append(Header(name: "Cookie", value: cookies)) }
        let whole = parcel
        rules.forEach { $0.apply(to: &parcel) }
        if isHeld, !parcel.isBlocked { parcel = await chrome.hold(parcel, account) ?? Self.dropped(parcel) }
        let url = URL(string: parcel.address)
        if let url, !scope.contains(url) { chrome.report(SendError.outOfScope(url.host() ?? parcel.address).localizedDescription) }
        guard !parcel.isBlocked, let url, scope.contains(url) else { return cdp.post("Fetch.failRequest", ["requestId": .text(id), "errorReason": "BlockedByClient"], session: session) }
        guard parcel != whole else { return pass() }
        if let network { traffic[session, default: Traffic()].note(network, address) { $0.sent = parcel } }
        var message: [String: JSON] = ["requestId": .text(id), "url": .text(parcel.address), "method": .text(parcel.method), "headers": JSON(headers: parcel.headers.filter { $0.name.lowercased() != "content-length" })]
        if parcel.body != original.body { message["postData"] = .text(parcel.body.base64EncodedString()) }
        do { try await cdp.call("Fetch.continueRequest", .object(message), session: session) } catch { chrome.report(error.localizedDescription); pass() }
    }
    private static func isWorthHolding(_ address: String, _ type: String) -> Bool { !Traffic.skipped.contains(type) && URL(string: address)?.path() != "/favicon.ico" }
    private static func dropped(_ parcel: Parcel) -> Parcel { var parcel = parcel; parcel.isBlocked = true; return parcel }

    private func decideAnswer(_ params: JSON, _ session: String, _ id: String, _ address: String, _ network: String?, _ type: String, _ pass: () -> Void) async {
        let rules = chrome.rules(of: project).filter { $0.matches(address, .answer) }
        let isHeld = chrome.holdsAnswers && Self.isWorthHolding(address, type)
        let headers = params["responseHeaders"].headers, status = params["responseStatusCode"].int ?? 200
        // An answer that never ends can't be read first.
        let isEndless = headers.value("Content-Type")?.lowercased().hasPrefix("text/event-stream") == true
        guard !rules.isEmpty || isHeld, !isEndless else { return pass() }
        var original = Parcel(address: address, method: params["request"]["method"].string ?? "GET", headers: headers, status: status)
        if !(300...399).contains(status), let answer = try? await cdp.call("Fetch.getResponseBody", ["requestId": .text(id)], session: session, timeout: 60) {
            let text = answer["body"].string ?? ""
            original.body = answer["base64Encoded"].bool == true ? Data(base64Encoded: text) ?? Data() : Data(text.utf8)
        }
        var parcel = original
        rules.forEach { $0.apply(to: &parcel) }
        if isHeld { parcel = await chrome.hold(parcel, account) ?? Self.dropped(parcel) }
        if let network, parcel != original { traffic[session, default: Traffic()].note(network, address) { $0.answer = original } }
        guard !parcel.isBlocked else { return cdp.post("Fetch.failRequest", ["requestId": .text(id), "errorReason": "BlockedByClient"], session: session) }
        guard parcel != original else { return pass() }
        // The body is already open, so what described its packing is no longer true.
        let kept = parcel.headers.filter { !["content-encoding", "content-length", "transfer-encoding"].contains($0.name.lowercased()) }
        do {
            try await cdp.call("Fetch.fulfillRequest", ["requestId": .text(id), "responseCode": .number(Double(parcel.status ?? 200)), "responseHeaders": JSON(headers: kept), "body": .text(parcel.body.base64EncodedString())], session: session)
        } catch { chrome.report(error.localizedDescription); pass() }
    }

    // MARK: WebSockets

    private func socket(_ method: String, _ params: JSON, _ session: String) {
        guard let id = params["requestId"].string.map({ session + $0 }) else { return }
        func add(_ isSent: Bool) {
            guard let count = sockets[id]?.frames?.count, count < Traffic.frameLimit else { return }
            let isText = params["response"]["opcode"].int == 1, data = params["response"]["payloadData"].string ?? ""
            sockets[id]?.frames?.append(SocketFrame(isSent: isSent, text: isText ? String(data.prefix(4000)) : "(binary) \(data.prefix(4000))"))
            changed.insert(id)
        }
        switch method {
        case "Network.webSocketCreated":
            // The scope is written for web pages, so a socket counts as the page it would be.
            let address = params["url"].string ?? "", page = address.replacing(/^ws/, with: "http")
            if isInScope(page) { sockets[id] = Exchange(url: page, account: account.id, frames: []) }
        case "Network.webSocketHandshakeResponseReceived":
            sockets[id]?.status = params["response"]["status"].int ?? 101
            sockets[id]?.requestHeaders = params["response"]["requestHeaders"].headers.filter { $0.name.lowercased() != "host" }
            sockets[id]?.responseHeaders = params["response"]["headers"].headers
            changed.insert(id)
        case "Network.webSocketFrameSent": add(true)
        case "Network.webSocketFrameReceived": add(false)
        case "Network.webSocketClosed": saveSockets(); sockets[id] = nil
        default: break
        }
    }
    private func saveSockets() {
        let new = changed.compactMap { sockets[$0] }
        changed = []
        if !new.isEmpty { chrome.keep(new, in: project) }
    }

    // MARK: The end

    func quit() { cdp.quit() }
    private func closed() {
        saveSockets()
        (tabs, scripts) = ([], [])
        chrome.closed(self)
    }
}

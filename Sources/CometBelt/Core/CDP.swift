import AppKit
import Synchronization

/// A browser of the Chromium family that is already on this Mac.
nonisolated struct Engine: Equatable, Sendable {
    let name: String, program: URL

    private static let known = [("Google Chrome", "com.google.Chrome"), ("Chrome for Testing", "com.google.chrome.for.testing"), ("Chromium", "org.chromium.Chromium"), ("Microsoft Edge", "com.microsoft.edgemac"), ("Brave", "com.brave.Browser")]

    static var installed: Engine? {
        known.lazy.compactMap { name, id in
            NSWorkspace.shared.urlForApplication(withBundleIdentifier: id).flatMap { Bundle(url: $0)?.executableURL }.map { Engine(name: name, program: $0) }
        }.first
    }
}

/// The DevTools protocol with a browser this app opened. It goes through a pipe, so nothing else on the Mac can listen or take part.
nonisolated final class CDP: Sendable {
    /// Goes at the end of each script of this app, so it isn't listed with those of the page.
    static let mark = "\n//# sourceURL=cometbelt\n"
    struct Event: Sendable { let method: String, params: JSON, session: String? }
    enum Failure: LocalizedError, Equatable {
        case notOpened(Int32), closed, refused(String), late(String)

        var errorDescription: String? {
            switch self {
            case .notOpened(let code): "The browser did not open: \(String(cString: strerror(code)))"
            case .closed: "The browser was closed"
            case .refused(let text): "The browser refused: \(text)"
            case .late(let method): "The browser took too long to answer \(method)"
            }
        }
    }
    private struct State { var last = 0, isClosed = false, waiting: [Int: CheckedContinuation<JSON, any Error>] = [:] }

    /// Ends when the browser closes.
    let events: AsyncStream<Event>
    private let feed: AsyncStream<Event>.Continuation
    private let process: pid_t, input: Int32, output: Int32
    private let state = Mutex(State())
    private let writing = DispatchQueue(label: "CometBelt.CDP")

    init(_ engine: Engine, profile: URL, isHeadless: Bool = false) throws {
        try FileManager.default.createDirectory(at: profile, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        var toBrowser: [Int32] = [0, 0], fromBrowser: [Int32] = [0, 0]
        guard pipe(&toBrowser) == 0 else { throw Failure.notOpened(errno) }
        guard pipe(&fromBrowser) == 0 else { toBrowser.forEach { close($0) }; throw Failure.notOpened(errno) }
        // Far from 3 and 4, where the browser looks for its side of the pipes.
        func away(_ file: Int32) -> Int32 { defer { close(file) }; return fcntl(file, F_DUPFD_CLOEXEC, 64) }
        let ends = (read: away(toBrowser[0]), write: away(toBrowser[1])), answers = (read: away(fromBrowser[0]), write: away(fromBrowser[1]))
        _ = fcntl(ends.write, F_SETNOSIGPIPE, 1)

        var actions: posix_spawn_file_actions_t?, settings: posix_spawnattr_t?
        posix_spawn_file_actions_init(&actions)
        posix_spawnattr_init(&settings)
        defer { posix_spawn_file_actions_destroy(&actions); posix_spawnattr_destroy(&settings) }
        posix_spawnattr_setflags(&settings, Int16(POSIX_SPAWN_CLOEXEC_DEFAULT))
        for file: Int32 in 0...2 { posix_spawn_file_actions_addopen(&actions, file, "/dev/null", file == 0 ? O_RDONLY : O_WRONLY, 0) }
        posix_spawn_file_actions_adddup2(&actions, ends.read, 3)
        posix_spawn_file_actions_adddup2(&actions, answers.write, 4)
        let words = [engine.program.path, "--remote-debugging-pipe", "--user-data-dir=\(profile.path)", "--no-first-run", "--no-default-browser-check", "--disable-sync"]
            + (isHeadless ? ["--headless=new", "--use-mock-keychain"] : []) + ["about:blank"]
        var arguments: [UnsafeMutablePointer<CChar>?] = words.map { strdup($0) } + [nil]
        defer { arguments.forEach { free($0) } }
        var id: pid_t = 0
        let code = posix_spawn(&id, engine.program.path, &actions, &settings, &arguments, environ)
        close(ends.read)
        close(answers.write)
        guard code == 0 else { close(ends.write); close(answers.read); throw Failure.notOpened(code) }
        (process, input, output) = (id, ends.write, answers.read)
        (events, feed) = AsyncStream.makeStream()
        Thread.detachNewThread { [self] in listen() }
    }

    /// Messages leave in the order of the calls.
    func post(_ method: String, _ params: JSON = [:], session: String? = nil) { enqueue(method, params, session, nil) }

    @discardableResult func call(_ method: String, _ params: JSON = [:], session: String? = nil, timeout: Double = 20) async throws -> JSON {
        try await withCheckedThrowingContinuation { answer in
            guard let id = enqueue(method, params, session, answer) else { return }
            DispatchQueue.global().asyncAfter(deadline: .now() + timeout) { [weak self] in
                self?.state.withLock { $0.waiting.removeValue(forKey: id) }?.resume(throwing: Failure.late(method))
            }
        }
    }

    @discardableResult private func enqueue(_ method: String, _ params: JSON, _ session: String?, _ answer: CheckedContinuation<JSON, any Error>?) -> Int? {
        let id: Int? = state.withLock { state in
            guard !state.isClosed else { return nil }
            state.last += 1
            state.waiting[state.last] = answer
            var message: [String: JSON] = ["id": .number(Double(state.last)), "method": .text(method), "params": params]
            if let session { message["sessionId"] = .text(session) }
            let ready = message
            writing.async { [input] in
                let data = JSON.object(ready).data + [0]
                data.withUnsafeBytes { bytes in
                    var sent = 0
                    while sent < bytes.count {
                        let count = write(input, bytes.baseAddress! + sent, bytes.count - sent)
                        if count < 0, errno == EINTR { continue }
                        guard count > 0 else { return }
                        sent += count
                    }
                }
            }
            return state.last
        }
        if id == nil { answer?.resume(throwing: Failure.closed) }
        return id
    }

    private func listen() {
        var kept = Data(), buffer = [UInt8](repeating: 0, count: 1 << 18)
        while true {
            let count = read(output, &buffer, buffer.count)
            if count < 0, errno == EINTR { continue }
            guard count > 0 else { break }
            // Only the new part can have the end of a message, so a big one is not read again for each piece.
            var start = 0
            for index in 0..<count where buffer[index] == 0 {
                kept.append(contentsOf: buffer[start..<index])
                take(kept)
                kept = Data()
                start = index + 1
            }
            kept.append(contentsOf: buffer[start..<count])
        }
        let waiting = state.withLock { state in
            state.isClosed = true
            defer { state.waiting = [:] }
            return state.waiting
        }
        waiting.values.forEach { $0.resume(throwing: Failure.closed) }
        feed.finish()
        writing.async { [input] in close(input) }
        close(output)
        waitpid(process, nil, 0)
    }

    private func take(_ data: Data) {
        guard let message = JSON(data: data) else { return }
        if let id = message["id"].int {
            guard let answer = state.withLock({ $0.waiting.removeValue(forKey: id) }) else { return }
            if message["error"].isNull { answer.resume(returning: message["result"]) } else { answer.resume(throwing: Failure.refused(message["error"]["message"].string ?? "no reason given")) }
        } else if let method = message["method"].string {
            feed.yield(Event(method: method, params: message["params"], session: message["sessionId"].string))
        }
    }

    /// Asks first, so the browser writes its cookies, and insists after a while.
    func quit() {
        post("Browser.close")
        DispatchQueue.global().asyncAfter(deadline: .now() + 4) { [self] in if !state.withLock({ $0.isClosed }) { kill(process, SIGKILL) } }
    }
}

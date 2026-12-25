import Foundation
import Network

/// One connection, read and written in order. One task reads it at a time, and that task alone touches what is left over.
nonisolated final class Wire: @unchecked Sendable {
    enum Failure: Error { case closed, tooLong }

    private let connection: NWConnection
    private var left = Data()
    private static let queue = DispatchQueue(label: "CometBelt.Wire", attributes: .concurrent)

    init(_ connection: NWConnection) { self.connection = connection }

    func open() async throws {
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (done: CheckedContinuation<Void, any Error>) in
                connection.stateUpdateHandler = { [connection] state in
                    let result: Result<Void, any Error>
                    switch state {
                    case .ready: result = .success(())
                    // Waiting means nobody answered, and a browser prefers to know.
                    case .waiting(let error), .failed(let error): result = .failure(error)
                    case .cancelled: result = .failure(Failure.closed)
                    default: return
                    }
                    connection.stateUpdateHandler = nil
                    done.resume(with: result)
                }
                connection.start(queue: DispatchQueue(label: "CometBelt.Wire.one", target: Self.queue))
            }
        } onCancel: { connection.cancel() }
    }
    func close() { connection.cancel() }

    func send(_ data: Data) async throws {
        guard !data.isEmpty else { return }
        try await withCheckedThrowingContinuation { (done: CheckedContinuation<Void, any Error>) in
            connection.send(content: data, completion: .contentProcessed { error in error.map { done.resume(throwing: $0) } ?? done.resume() })
        }
    }
    /// Says that nothing more is coming, and lets what was sent arrive.
    func finish() async {
        await withCheckedContinuation { done in connection.send(content: nil, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { _ in done.resume() }) }
    }

    /// What is there, or nothing at the end.
    func read() async throws -> Data? {
        if !left.isEmpty { defer { left = Data() }; return left }
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (done: CheckedContinuation<Data?, any Error>) in
                connection.receive(minimumIncompleteLength: 1, maximumLength: 65536) { data, _, _, error in
                    if let data, !data.isEmpty { done.resume(returning: data) } else if let error { done.resume(throwing: error) } else { done.resume(returning: nil) }
                }
            }
        } onCancel: { connection.cancel() }
    }
    func giveBack(_ data: Data) { left = data + left }

    /// Everything up to the empty line, or nothing when the other side is done.
    func readHead() async throws -> Head? {
        var data = Data()
        while true {
            guard let more = try await read() else { if data.isEmpty { return nil }; throw Failure.closed }
            data += more
            if let end = data.range(of: Data("\r\n\r\n".utf8)) {
                giveBack(Data(data[end.upperBound...]))
                return Head(String(decoding: data[..<end.lowerBound], as: UTF8.self))
            }
            if data.count > 262_144 { throw Failure.tooLong }
        }
    }

    /// Carries bytes both ways until one side ends. Nothing is looked at.
    static func join(_ one: Wire, _ other: Wire) async {
        await withTaskGroup(of: Void.self) { group in
            for (from, to) in [(one, other), (other, one)] {
                group.addTask {
                    while let data = try? await from.read() { guard (try? await to.send(data)) != nil else { break } }
                    await to.finish()
                }
            }
            await group.waitForAll()
        }
        one.close()
        other.close()
    }
}

/// The first line of a message, and its headers.
nonisolated struct Head: Equatable, Sendable {
    var first: [String], headers: [Header]

    init(_ text: String) {
        let lines = text.split(maxSplits: 1, omittingEmptySubsequences: true, whereSeparator: \.isNewline)
        first = (lines.first ?? "").split(separator: " ", maxSplits: 2).map(String.init)
        headers = lines.count > 1 ? Header.parse(String(lines[1])) : []
    }
    var isChunked: Bool { headers.value("Transfer-Encoding")?.lowercased().contains("chunked") == true }
    var length: Int? { headers.value("Content-Length").flatMap(Int.init).flatMap { $0 >= 0 ? $0 : nil } }
}

/// Finds the content, and the end, of a body that comes in pieces.
nonisolated struct Chunks {
    private(set) var content = Data(), isDone = false
    /// Content past this is counted out, not kept.
    var limit = Int.max
    private var line = Data(), missing = 0
    private enum Place { case size, content, afterContent, trailer }
    private var place = Place.size

    init(limit: Int = .max) { self.limit = limit }

    mutating func take(_ data: Data) throws {
        var rest = data[...]
        while let byte = rest.first, !isDone {
            if place == .content {
                let part = rest.prefix(missing)
                content += part.prefix(max(0, limit - content.count))
                missing -= part.count
                rest = rest.dropFirst(part.count)
                if missing == 0 { place = .afterContent }
                continue
            }
            rest = rest.dropFirst()
            guard byte == 10 else { line.append(byte); if line.count > 8192 { throw Wire.Failure.tooLong }; continue }
            let text = String(decoding: line, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
            line = Data()
            switch place {
            case .size:
                guard let size = Int(text.prefix { $0 != ";" }.trimmingCharacters(in: .whitespaces), radix: 16), size >= 0 else { throw Wire.Failure.closed }
                (missing, place) = (size, size == 0 ? .trailer : .content)
            case .afterContent: place = .size
            case .trailer: isDone = text.isEmpty
            case .content: break
            }
        }
    }
}

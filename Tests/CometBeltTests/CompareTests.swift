import Foundation
import Testing
@testable import CometBelt

struct CompareTests {
    private let date = Date(timeIntervalSince1970: 1_766_700_000)

    private func answer(_ body: String, status: Int = 200, headers: [Header] = [], after seconds: Double = 0) -> Exchange {
        Exchange(date: date.addingTimeInterval(seconds), url: "https://example.com/", status: status, responseHeaders: headers, responseBody: body)
    }
    private func told(_ result: Compare) -> [String] { result.changes.map { "\($0.path): \($0.old ?? "none") > \($0.new ?? "none")" } }

    @Test func jsonIsComparedByPath() {
        let old = #"{"user":{"name":"Ana","roles":["a","b","c"],"old":null},"items":[{"id":1,"n":1},{"id":2,"n":1}],"big":12345678901234567890,"a.b":1}"#
        let new = #"{"a.b":2,"big":12345678901234567891,"items":[{"id":0},{"id":1,"n":1},{"id":2,"n":"1"}],"user":{"name":"Bia","roles":["a","c"],"email":"b@example.com"}}"#
        #expect(told(Compare(answer(old), answer(new))) == [
            #"["a.b"]: 1 > 2"#, "big: 12345678901234567890 > 12345678901234567891",
            #"items[0]: none > {"id":0}"#, #"items[2].n: 1 > "1""#,
            #"user.email: none > "b@example.com""#, #"user.name: "Ana" > "Bia""#, "user.old: null > none", #"user.roles[1]: "b" > none"#
        ])
        #expect(told(Compare(answer("[1]"), answer(#"{"a":1}"#))) == [#": [1] > {"a":1}"#])
    }

    @Test func noiseIsLeftOutUnlessAsked() {
        func one(_ seconds: Double, _ id: String) -> Exchange {
            let now = date.addingTimeInterval(seconds), clock = now.formatted(.iso8601)
            return answer(
                #"{"request_id":"\#(id)","at":"\#(clock)","local":"\#(clock.replacingOccurrences(of: "Z", with: ".25+00:00"))","unix":\#(Int(now.timeIntervalSince1970)),"created":"2020-01-0\#(id)T00:00:00Z"}"#,
                headers: [Header(name: "Date", value: "x\(id)"), Header(name: "ETag", value: id), Header(name: "X-Request-Id", value: id), Header(name: "Last-Seen", value: seconds == 0 ? "Thu, 25 Dec 2025 22:00:00 GMT" : "Thu, 25 Dec 2025 22:01:00 GMT")], after: seconds
            )
        }
        let quiet = Compare(one(0, "1"), one(60, "2"))
        // A date of long ago is data, not the clock.
        #expect(quiet.changes.map(\.path) == ["created"])
        #expect(quiet.hidden == 8)
        let all = Compare(one(0, "1"), one(60, "2"), showsNoise: true)
        #expect(all.changes.count == 9)
        #expect(all.hidden == 0)
        #expect(all.likeness < quiet.likeness)

        let page = Compare(answer("<p>\n<script nonce=\"abc\">\n<i>\(date.formatted(.iso8601))</i>"), answer("<p>\n<script nonce=\"xyz\">\n<i>\(date.addingTimeInterval(9).formatted(.iso8601))</i>", after: 9))
        #expect(page.changes.isEmpty && page.hidden == 2 && page.likeness == 1)
    }

    @Test func ordinaryIdsAreNotNoise() {
        let result = Compare(answer(#"{"id":"7c9e6679-7425-40de-944b-e07fc1f90ae7","age":30}"#), answer(#"{"id":"550e8400-e29b-41d4-a716-446655440000","age":31}"#))
        #expect(result.changes.map(\.path) == ["age", "id"])
    }

    @Test func textIsComparedByLine() {
        let result = Compare(answer("one\ntwo\nthree\nfour\nfive"), answer("one\n2\nthree\nfive\nsix\nseven"))
        #expect(told(result) == ["Line 2: two > 2", "Line 4: four > none", "Lines 5 to 6: none > six\nseven"])
        #expect(told(Compare(answer(""), answer("a\nb"))) == ["Lines 1 to 2: none > a\nb"])
    }

    @Test func statusAndHeadersAreCompared() {
        let old = answer("", status: 200, headers: [Header(name: "Set-Cookie", value: "a=1"), Header(name: "Set-Cookie", value: "b=2"), Header(name: "Server", value: "x")])
        let new = answer("", status: 403, headers: [Header(name: "server", value: "x"), Header(name: "set-cookie", value: "b=2"), Header(name: "Vary", value: "Cookie")])
        #expect(told(Compare(old, new)) == ["Status: 200 > 403", "Set-Cookie: a=1 > none", "Vary: none > Cookie"])
    }

    @Test func equalAnswersAreTheSame() {
        let one = answer(#"{"a":[1,{"b":null}]}"#, headers: [Header(name: "Server", value: "x")])
        #expect(Compare(one, one) == Compare(one, one))
        for (old, new) in [(one, one), (answer(""), answer("")), (answer("a\n"), answer("a\n"))] {
            let result = Compare(old, new)
            #expect(result.changes.isEmpty && result.hidden == 0 && result.likeness == 1 && result.notes.isEmpty)
        }
        let spaced = Compare(answer(#"{"a":1,"b":2}"#), answer(#"{ "b": 2, "a": 1 }"#))
        #expect(spaced.changes.isEmpty && spaced.notes.count == 1)
    }

    @Test func likenessGrowsWithWhatIsShared() {
        let base = (0..<100).map { "line \($0)" }
        func likeness(_ changed: Int) -> Double { Compare(answer(base.joined(separator: "\n")), answer((base.dropLast(changed) + (0..<changed).map { "\($0) other" }).joined(separator: "\n"))).likeness }
        #expect(likeness(0) == 1)
        #expect(likeness(0) > likeness(10) && likeness(10) > likeness(60) && likeness(60) > likeness(100))
        #expect(Compare(answer("x"), answer("y", status: 500)).likeness == 0)
    }

    /// The shapes that cost the most: short lines without order, many lists, one long line, and many levels.
    @Test func largeBodiesTakeLittleTime() async {
        func random(_ seed: UInt64, _ kinds: UInt64) -> [String] {
            var value = seed
            return (0..<50_000).map { _ in value = value &* 6_364_136_223_846_793_005 &+ 1_442_695_040_888_963_407; return String((value >> 33) % kinds) }
        }
        let clocks = Array(repeating: date.formatted(.iso8601), count: 4_700)
        func nested(_ value: String) -> String { String(repeating: "[", count: 500) + value + String(repeating: "]", count: 500) }
        let long = String(repeating: "a", count: 99_999)
        var pairs: [(String, String)] = []
        pairs.append((random(1, 5).joined(separator: "\n"), random(2, 5).joined(separator: "\n")))
        pairs.append((random(1, 90_000).joined(separator: "\n"), random(2, 90_000).joined(separator: "\n")))
        pairs.append(("[\(random(1, 9).dropLast(10).joined(separator: ","))]", "[\(random(2, 9).dropLast(10).joined(separator: ","))]"))
        pairs.append((long + "a", long + "b"))
        pairs.append((nested("1"), nested("2")))
        pairs.append((clocks.joined(separator: " "), clocks.joined(separator: "\n")))
        for (index, pair) in pairs.enumerated() {
            let old = answer(String(pair.0.prefix(Client.kept))), new = answer(String(pair.1.prefix(Client.kept)))
            let (result, seconds) = await Self.timed(old, new)
            #expect(seconds < 2, "\(index): \(seconds)")
            #expect(!result.changes.isEmpty, "\(index)")
        }
    }
    /// The time of the processor, off the main actor: other tests run at once, and the clock on the wall would count them too.
    @concurrent private static func timed(_ old: Exchange, _ new: Exchange) async -> (Compare, Double) {
        let start = clock_gettime_nsec_np(CLOCK_THREAD_CPUTIME_ID), result = Compare(old, new)
        return (result, Double(clock_gettime_nsec_np(CLOCK_THREAD_CPUTIME_ID) - start) / 1e9)
    }
}

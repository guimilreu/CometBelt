import CryptoKit
import Foundation

/// Everything a piece of text can be turned into. What doesn't apply is left out.
nonisolated enum Decoder {
    struct Result: Identifiable, Equatable {
        let name: String, text: String
        var id: String { name }
    }

    static func read(_ input: String) -> [Result] {
        let text = input.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty else { return [] }
        var results: [Result] = []
        func add(_ name: String, _ value: String?) { if let value, value != text, !value.isEmpty { results.append(Result(name: name, text: value)) } }
        let parts = text.split(separator: ".", omittingEmptySubsequences: false)
        if parts.count == 3, let head = pretty(base64(String(parts[0]))), let claims = pretty(base64(String(parts[1]))) { add("Token (JWT), signature not checked", head + "\n" + claims) }
        add("From URL", text.removingPercentEncoding)
        if text.count >= 4 { add("From Base64", readable(base64(text))) }
        add("From hex", readable(hex(text)))
        add("From HTML", unescaped(text))
        add("Tidy JSON", pretty(Data(text.utf8)))
        if let seconds = Double(text), (1e9..<1e13).contains(seconds) { add("From Unix time", Date(timeIntervalSince1970: seconds > 1e11 ? seconds / 1000 : seconds).formatted(.iso8601)) }
        return results
    }

    static func write(_ text: String) -> [Result] {
        guard !text.isEmpty else { return [] }
        let data = Data(text.utf8)
        return [
            Result(name: "To URL", text: text.addingPercentEncoding(withAllowedCharacters: .alphanumerics.union(CharacterSet(charactersIn: "-._~"))) ?? text),
            Result(name: "To Base64", text: data.base64EncodedString()),
            Result(name: "To Base64 for links", text: data.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")),
            Result(name: "To HTML", text: [("&", "&amp;"), ("<", "&lt;"), (">", "&gt;"), ("\"", "&quot;"), ("'", "&#39;")].reduce(text) { $0.replacingOccurrences(of: $1.0, with: $1.1) }),
            Result(name: "To hex", text: data.map { String(format: "%02x", $0) }.joined()),
            Result(name: "MD5", text: Insecure.MD5.hash(data: data).map { String(format: "%02x", $0) }.joined()),
            Result(name: "SHA-1", text: Insecure.SHA1.hash(data: data).map { String(format: "%02x", $0) }.joined()),
            Result(name: "SHA-256", text: SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined())
        ]
    }

    /// The five names every page uses, and any character by number.
    private static func unescaped(_ text: String) -> String {
        let names = ["amp": "&", "lt": "<", "gt": ">", "quot": "\"", "apos": "'", "nbsp": "\u{A0}"]
        return text.replacing(/&(?:#(\d{1,7})|#[xX]([0-9a-fA-F]{1,6})|(\w+));/) { match in
            if let name = match.3 { return names[String(name)] ?? String(match.0) }
            let number = match.1.flatMap { UInt32($0) } ?? match.2.flatMap { UInt32($0, radix: 16) }
            return number.flatMap(Unicode.Scalar.init).map { String(Character($0)) } ?? String(match.0)
        }
    }
    private static func base64(_ text: String) -> Data? {
        var text = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/").filter { !$0.isWhitespace && $0 != "=" }
        text += String(repeating: "=", count: (4 - text.count % 4) % 4)
        return Data(base64Encoded: text)
    }
    private static func hex(_ text: String) -> Data? {
        let digits = Array(text.filter { !$0.isWhitespace && $0 != ":" })
        guard digits.count >= 2, digits.count % 2 == 0, digits.allSatisfy({ $0.isASCII && $0.isHexDigit }) else { return nil }
        return Data(stride(from: 0, to: digits.count, by: 2).map { UInt8(String(digits[$0...$0 + 1]), radix: 16)! })
    }
    /// Random bytes sometimes pass as text, so control characters rule them out.
    private static func readable(_ data: Data?) -> String? {
        guard let data, let text = String(data: data, encoding: .utf8), !text.unicodeScalars.contains(where: { $0.properties.generalCategory == .control && !"\n\r\t".unicodeScalars.contains($0) }) else { return nil }
        return text
    }
    private static func pretty(_ data: Data?) -> String? {
        guard let data, let value = try? JSONSerialization.jsonObject(with: data), let tidy = try? JSONSerialization.data(withJSONObject: value, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]) else { return nil }
        return String(data: tidy, encoding: .utf8)
    }
}

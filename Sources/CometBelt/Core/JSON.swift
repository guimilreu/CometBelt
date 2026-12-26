import Foundation

/// Any JSON value, for messages whose shape is only known when they arrive.
nonisolated enum JSON: Sendable, Equatable {
    case null, bool(Bool), number(Double), text(String), list([JSON]), object([String: JSON])

    init(_ any: Any?) {
        switch any {
        case let value as String: self = .text(value)
        case let value as NSNumber: self = CFGetTypeID(value) == CFBooleanGetTypeID() ? .bool(value.boolValue) : .number(value.doubleValue)
        case let value as [Any]: self = .list(value.map(JSON.init))
        case let value as [String: Any]: self = .object(value.mapValues(JSON.init))
        default: self = .null
        }
    }
    init?(data: Data) {
        guard let any = try? JSONSerialization.jsonObject(with: data, options: .fragmentsAllowed) else { return nil }
        self.init(any)
    }
    init(headers: [Header]) { self = .list(headers.map { ["name": .text($0.name), "value": .text($0.value)] }) }

    private var any: Any {
        switch self {
        case .null: NSNull()
        case .bool(let value): value
        case .number(let value): value.rounded() == value && abs(value) < 9e15 ? Int(value) : value.isFinite ? value : 0
        case .text(let value): value
        case .list(let value): value.map(\.any)
        case .object(let value): value.mapValues(\.any)
        }
    }
    var data: Data { (try? JSONSerialization.data(withJSONObject: any, options: [.fragmentsAllowed, .withoutEscapingSlashes, .sortedKeys])) ?? Data("null".utf8) }
    /// The value written as JSON, which is also a safe way to put it inside a script.
    var written: String { String(decoding: data, as: UTF8.self).replacingOccurrences(of: "\u{2028}", with: "\\u2028").replacingOccurrences(of: "\u{2029}", with: "\\u2029") }

    subscript(_ key: String) -> JSON { if case .object(let value) = self { value[key] ?? .null } else { .null } }
    var string: String? { if case .text(let value) = self { value } else { nil } }
    var number: Double? { if case .number(let value) = self { value } else { nil } }
    var int: Int? { number.flatMap { Int(exactly: $0.rounded()) } }
    var bool: Bool? { if case .bool(let value) = self { value } else { nil } }
    var list: [JSON] { if case .list(let value) = self { value } else { [] } }
    var object: [String: JSON] { if case .object(let value) = self { value } else { [:] } }
    var isNull: Bool { self == .null }

    /// Headers in either of the two shapes that a browser uses. A value with lines is one header for each line.
    var headers: [Header] {
        let pairs = list.isEmpty ? object.sorted { $0.key < $1.key }.map { ($0.key, $0.value.string ?? "") } : list.map { ($0["name"].string ?? "", $0["value"].string ?? "") }
        return pairs.flatMap { name, value in value.split(separator: "\n", omittingEmptySubsequences: false).map { Header(name: name, value: String($0)) } }
    }
}

nonisolated extension JSON: ExpressibleByStringLiteral, ExpressibleByBooleanLiteral, ExpressibleByIntegerLiteral, ExpressibleByArrayLiteral, ExpressibleByDictionaryLiteral {
    init(stringLiteral value: String) { self = .text(value) }
    init(booleanLiteral value: Bool) { self = .bool(value) }
    init(integerLiteral value: Int) { self = .number(Double(value)) }
    init(arrayLiteral elements: JSON...) { self = .list(elements) }
    init(dictionaryLiteral elements: (String, JSON)...) { self = .object(Dictionary(elements) { $1 }) }
}

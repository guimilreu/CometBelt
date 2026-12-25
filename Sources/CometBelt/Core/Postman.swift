import Foundation

/// Reads the collections and environments that Postman exports.
nonisolated enum Postman {
    struct Collection: Equatable { var saved: [Saved] = [], environment: Environment? }

    private typealias Object = [String: Any]

    /// Nothing when the file is of another kind.
    static func read(_ data: Data) -> Collection? {
        guard let file = try? JSONSerialization.jsonObject(with: data) as? Object else { return nil }
        if let values = file["values"] as? [Object], let name = file["name"] as? String { return Collection(environment: Environment(name: name, variables: variables(values))) }
        guard let items = file["item"] as? [Object], let info = file["info"] as? Object else { return nil }
        let name = info["name"] as? String ?? "Postman", own = variables(file["variable"] as? [Object] ?? [])
        return Collection(saved: requests(items, in: name, auth: file["auth"] as? Object), environment: own.isEmpty ? nil : Environment(name: name, variables: own))
    }

    private static func isOn(_ entry: Object) -> Bool { entry["disabled"] as? Bool != true && entry["enabled"] as? Bool != false }
    private static func text(_ value: Any?) -> String { value.map { $0 is NSNull ? "" : "\($0)" } ?? "" }

    private static func variables(_ entries: [Object]) -> [Variable] {
        entries.filter(isOn).map { Variable(name: text($0["key"]), value: text($0["value"]), isSecret: $0["type"] as? String == "secret") }.filter { !$0.name.isEmpty }
    }

    private static func requests(_ items: [Object], in folder: String, auth: Object?) -> [Saved] {
        items.flatMap { item -> [Saved] in
            let name = text(item["name"]), auth = item["auth"] as? Object ?? auth
            if let inside = item["item"] as? [Object] { return requests(inside, in: "\(folder) / \(name)", auth: auth) }
            if let address = item["request"] as? String { return [Saved(folder: folder, name: name, draft: Draft(address: address, headers: ""))] }
            guard let request = item["request"] as? Object else { return [] }
            var headers = (request["header"] as? [Object] ?? []).filter(isOn).map { Header(name: text($0["key"]), value: text($0["value"])) }
            if headers.value("Authorization") == nil, let line = authorization(request["auth"] as? Object ?? auth) { headers.append(Header(name: "Authorization", value: line)) }
            let body = request["body"] as? Object
            var content = text(body?["raw"])
            if body?["mode"] as? String == "urlencoded" {
                content = (body?["urlencoded"] as? [Object] ?? []).filter(isOn).map { "\(escaped(text($0["key"])))=\(escaped(text($0["value"])))" }.joined(separator: "&")
                if headers.value("Content-Type") == nil { headers.append(Header(name: "Content-Type", value: "application/x-www-form-urlencoded")) }
            }
            let address = request["url"] as? String ?? text((request["url"] as? Object)?["raw"])
            return [Saved(folder: folder, name: name.isEmpty ? address : name, draft: Draft(method: request["method"] as? String ?? "GET", address: address, headers: headers.text, body: content))]
        }
    }

    /// Names in braces are filled in only when the request is sent.
    private static func escaped(_ text: String) -> String {
        text.contains("{{") ? text : text.addingPercentEncoding(withAllowedCharacters: .alphanumerics.union(CharacterSet(charactersIn: "-._~"))) ?? text
    }

    private static func authorization(_ auth: Object?) -> String? {
        guard auth?["type"] as? String == "bearer" else { return nil }
        let token = (auth?["bearer"] as? [Object])?.first { $0["key"] as? String == "token" }
        return token.map { "Bearer \(text($0["value"]))" }
    }
}

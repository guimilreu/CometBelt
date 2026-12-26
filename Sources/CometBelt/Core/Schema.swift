import Foundation

/// Reads the description of an API, OpenAPI or GraphQL, and writes a request for each thing it can do. Nothing is sent.
nonisolated enum Schema {
    /// Far more than a person reads, and a stop for a file made to be endless.
    private static let limit = 2000

    /// Nothing when the file is of another kind. The base is the address to use when the file doesn't say one.
    static func read(_ data: Data, base: String) -> Postman.Collection? {
        guard let file = JSON(data: data) else { return nil }
        if !file["paths"].object.isEmpty, !file["openapi"].isNull || !file["swagger"].isNull { return OpenAPI(file).read(base) }
        let schema = file["__schema"].isNull ? file["data"]["__schema"] : file["__schema"]
        return schema["types"].list.isEmpty ? nil : GraphQL(schema).read(base)
    }

    // MARK: OpenAPI

    private struct OpenAPI {
        let file: JSON
        init(_ file: JSON) { self.file = file }

        func read(_ base: String) -> Postman.Collection {
            let title = file["info"]["title"].string.flatMap { $0.isEmpty ? nil : $0 } ?? "OpenAPI", site = site(base)
            var saved: [Saved] = [], variables: [Variable] = []
            for (path, item) in file["paths"].object.sorted(by: { $0.key < $1.key }) {
                let item = resolved(item)
                for method in ["get", "post", "put", "patch", "delete", "head", "options"] where !item[method].isNull && saved.count < limit {
                    let action = item[method], name = [action["summary"].string, action["operationId"].string].compactMap(\.self).first { !$0.isEmpty }
                    let draft = draft(method, site + path, item, action, &variables)
                    saved.append(Saved(folder: [title, action["tags"].list.first?.string].compactMap(\.self).joined(separator: " / "), name: name ?? "\(method.uppercased()) \(path)", draft: draft))
                }
            }
            return Postman.Collection(saved: saved, environment: variables.isEmpty ? nil : Environment(name: title, variables: variables))
        }

        private func site(_ base: String) -> String {
            var address = file["servers"].list.first?["url"].string ?? ""
            for (name, one) in file["servers"].list.first?["variables"].object ?? [:] { address = address.replacingOccurrences(of: "{\(name)}", with: one["default"].string ?? "") }
            if let host = file["host"].string {
                let schemes = file["schemes"].list.compactMap(\.string)
                address = "\(schemes.isEmpty || schemes.contains("https") ? "https" : schemes[0])://\(host)"
            }
            address += file["basePath"].string ?? ""
            let whole = URL(string: address.isEmpty ? "/" : address, relativeTo: URL(string: base))?.absoluteString ?? base
            return whole.hasSuffix("/") ? String(whole.dropLast()) : whole
        }

        private func draft(_ method: String, _ address: String, _ item: JSON, _ action: JSON, _ variables: inout [Variable]) -> Draft {
            func add(_ name: String, _ value: String, isSecret: Bool = false) { if !variables.contains(where: { $0.name == name }) { variables.append(Variable(name: name, value: value, isSecret: isSecret)) } }
            var given: [JSON] = []
            // What the action says about a parameter wins over what its path says.
            for one in (item["parameters"].list + action["parameters"].list).map(resolved) { given.removeAll { $0["name"] == one["name"] && $0["in"] == one["in"] }; given.append(one) }
            var address = address, query: [String] = [], headers = Header.parse(Draft().headers), cookies: [String] = [], form: [String] = [], body = ""
            for one in given {
                guard let name = one["name"].string else { continue }
                let value = written(sample(of: one)), isNeeded = one["required"].bool == true || !one["example"].isNull
                switch one["in"].string {
                case "path": address = address.replacingOccurrences(of: "{\(name)}", with: "{{\(name)}}"); add(name, value)
                case "query" where isNeeded: query.append("\(escaped(name))=\(escaped(value))")
                case "header" where isNeeded: headers.append(Header(name: name, value: value))
                case "cookie" where isNeeded: cookies.append("\(name)=\(value)")
                case "formData": form.append("\(escaped(name))=\(escaped(value))")
                case "body": body = sample(one["schema"]).written; headers.append(Header(name: "Content-Type", value: "application/json"))
                default: break
                }
            }
            let content = resolved(action["requestBody"])["content"].object
            if let type = content.keys.sorted().first(where: { $0.contains("json") }) ?? content.keys.sorted().first(where: { $0.contains("urlencoded") }) ?? content.keys.min() {
                let one = content[type] ?? .null, value = one["example"].isNull ? one["examples"].object.sorted { $0.key < $1.key }.first.map { resolved($0.value)["value"] } ?? sample(one["schema"]) : one["example"]
                headers.append(Header(name: "Content-Type", value: type))
                if type.contains("urlencoded") { form = value.object.sorted { $0.key < $1.key }.map { "\(escaped($0.key))=\(escaped(written($0.value)))" } } else if !type.contains("multipart") { body = value.string ?? value.written }
            }
            if !form.isEmpty { body = form.joined(separator: "&"); if headers.value("Content-Type") == nil { headers.append(Header(name: "Content-Type", value: "application/x-www-form-urlencoded")) } }
            let ways = action["security"].isNull ? file["security"].list : action["security"].list
            for name in (ways.first?.object.keys ?? [:].keys).sorted() {
                let way = resolved(file["components"]["securitySchemes"][name].isNull ? file["securityDefinitions"][name] : file["components"]["securitySchemes"][name])
                let isBasic = way["type"].string == "basic" || way["scheme"].string?.lowercased() == "basic", field = way["name"].string ?? name
                if way["type"].string == "apiKey" {
                    add(field, "", isSecret: true)
                    switch way["in"].string {
                    case "query": query.append("\(escaped(field))={{\(field)}}")
                    case "cookie": cookies.append("\(field)={{\(field)}}")
                    default: headers.append(Header(name: field, value: "{{\(field)}}"))
                    }
                } else {
                    let field = isBasic ? "basic" : "token"
                    add(field, "", isSecret: true)
                    headers.append(Header(name: "Authorization", value: "\(isBasic ? "Basic" : "Bearer") {{\(field)}}"))
                }
            }
            if !cookies.isEmpty { headers.append(Header(name: "Cookie", value: cookies.joined(separator: "; "))) }
            return Draft(method: method.uppercased(), address: address + (query.isEmpty ? "" : "?" + query.joined(separator: "&")), headers: headers.text, body: body)
        }

        private func written(_ value: JSON) -> String { value.string ?? value.written }
        private func escaped(_ text: String) -> String { text.addingPercentEncoding(withAllowedCharacters: .urlHostAllowed.subtracting(CharacterSet(charactersIn: "&=+;,:[]"))) ?? text }

        /// Follows a reference to another part of the same file.
        private func resolved(_ value: JSON) -> JSON {
            var value = value
            for _ in 0..<10 {
                guard let path = value["$ref"].string, path.hasPrefix("#/") else { break }
                value = path.dropFirst(2).split(separator: "/").reduce(file) { $0[$1.replacingOccurrences(of: "~1", with: "/").replacingOccurrences(of: "~0", with: "~").removingPercentEncoding ?? String($1)] }
            }
            return value
        }

        private func sample(of parameter: JSON) -> JSON { parameter["example"].isNull ? sample(parameter["schema"].isNull ? parameter : parameter["schema"]) : parameter["example"] }
        private func sample(_ schema: JSON) -> JSON {
            var room = 1000
            return sample(schema, 0, &room)
        }
        /// A schema may hold itself, so both the depth and the number of parts have an end.
        private func sample(_ schema: JSON, _ depth: Int, _ room: inout Int) -> JSON {
            let schema = resolved(schema)
            room -= 1
            guard depth < 6, room > 0 else { return .null }
            for one in [schema["example"], schema["default"], schema["const"], schema["examples"].list.first ?? .null, schema["enum"].list.first ?? .null] where !one.isNull { return one }
            if let one = schema["oneOf"].list.first ?? schema["anyOf"].list.first { return sample(one, depth + 1, &room) }
            var fields: [String: JSON] = [:]
            for one in schema["allOf"].list { fields.merge(sample(one, depth + 1, &room).object) { $1 } }
            for (name, one) in schema["properties"].object.sorted(by: { $0.key < $1.key }) where resolved(one)["readOnly"].bool != true { fields[name] = sample(one, depth + 1, &room) }
            if !fields.isEmpty { return .object(fields) }
            switch schema["type"].string ?? schema["type"].list.compactMap(\.string).first(where: { $0 != "null" }) {
            case "integer", "number": return schema["minimum"].isNull ? 1 : schema["minimum"]
            case "boolean": return true
            case "array": return .list([sample(schema["items"], depth + 1, &room)])
            case "string":
                switch schema["format"].string {
                case "date-time": return "2026-01-01T00:00:00Z"
                case "date": return "2026-01-01"
                case "email": return "someone@example.com"
                case "uuid": return "00000000-0000-4000-8000-000000000000"
                case "uri", "url": return "https://example.com/"
                default: return "text"
                }
            default: return .object([:])
            }
        }
    }

    // MARK: GraphQL

    private struct GraphQL {
        let schema: JSON, types: [String: JSON]
        init(_ schema: JSON) {
            self.schema = schema
            types = Dictionary(schema["types"].list.compactMap { one in one["name"].string.map { ($0, one) } }) { $1 }
        }

        func read(_ base: String) -> Postman.Collection {
            var saved: [Saved] = []
            for (kind, folder) in [("query", "Queries"), ("mutation", "Mutations")] {
                for field in types[schema[kind + "Type"]["name"].string ?? ""]?["fields"].list ?? [] where saved.count < limit {
                    guard let name = field["name"].string else { continue }
                    let given = field["args"].list.compactMap { one in one["name"].string.map { ($0, one["type"]) } }
                    let takes = given.isEmpty ? "" : "(\(given.map { "$\($0.0): \(written($0.1))" }.joined(separator: ", ")))", passes = given.isEmpty ? "" : "(\(given.map { "\($0.0): $\($0.0)" }.joined(separator: ", ")))"
                    // What can be left out is in the text of the query, ready to be given a value.
                    let values = Dictionary(given.filter { $0.1["kind"].string == "NON_NULL" }.map { ($0.0, sample($0.1, 0)) }) { $1 }
                    let body: JSON = ["query": .text("\(kind) \(name)\(takes) { \(name)\(passes)\(selection(field["type"], 0)) }"), "variables": .object(values)]
                    saved.append(Saved(folder: "GraphQL / \(folder)", name: name, draft: Draft(method: "POST", address: base, headers: Draft().headers + "\nContent-Type: application/json", body: body.written)))
                }
            }
            return Postman.Collection(saved: saved)
        }

        private func written(_ type: JSON) -> String {
            switch type["kind"].string {
            case "NON_NULL": written(type["ofType"]) + "!"
            case "LIST": "[\(written(type["ofType"]))]"
            default: type["name"].string ?? "String"
            }
        }
        private func bare(_ type: JSON) -> JSON { ["NON_NULL", "LIST"].contains(type["kind"].string) ? bare(type["ofType"]) : type }

        /// The simple fields, and those of the objects right inside.
        private func selection(_ type: JSON, _ depth: Int) -> String {
            let type = bare(type)
            guard ["OBJECT", "INTERFACE", "UNION"].contains(type["kind"].string) else { return "" }
            let fields = (types[type["name"].string ?? ""]?["fields"].list ?? []).filter { !$0["args"].list.contains { $0["type"]["kind"].string == "NON_NULL" } }
            let inside = fields.prefix(60).compactMap { one -> String? in
                guard let name = one["name"].string else { return nil }
                let isSimple = ["SCALAR", "ENUM"].contains(bare(one["type"])["kind"].string)
                return isSimple ? name : depth < 1 ? name + selection(one["type"], depth + 1) : nil
            }
            return " { \(inside.isEmpty ? "__typename" : inside.joined(separator: " ")) }"
        }

        private func sample(_ type: JSON, _ depth: Int) -> JSON {
            switch type["kind"].string {
            case "NON_NULL": return sample(type["ofType"], depth)
            case "LIST": return .list([sample(type["ofType"], depth)])
            case "ENUM": return types[type["name"].string ?? ""]?["enumValues"].list.first?["name"] ?? .null
            case "INPUT_OBJECT":
                guard depth < 5 else { return .null }
                let needed = (types[type["name"].string ?? ""]?["inputFields"].list ?? []).filter { $0["type"]["kind"].string == "NON_NULL" }
                return .object(Dictionary(needed.compactMap { one in one["name"].string.map { ($0, sample(one["type"], depth + 1)) } }) { $1 })
            default:
                switch type["name"].string {
                case "Int", "Float": return 1
                case "Boolean": return true
                case "ID": return "1"
                default: return "text"
                }
            }
        }
    }
}

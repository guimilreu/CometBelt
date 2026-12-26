import Foundation

/// A message that a page in scope received by `postMessage`.
nonisolated struct PageMessage: Identifiable, Equatable, Sendable {
    let id = UUID(), date = Date()
    /// Who sent it, as the browser says, and the address of the page that got it.
    let origin: String, page: String, data: String

    var host: String { URL(string: page)?.host()?.lowercased() ?? "" }
    var text: String { "Received: \(date.formatted(.iso8601))\nSender: \(origin)\nReceiver: \(page)\n\n\(data)" }
}

/// A function that a page in scope registered to receive messages.
nonisolated struct PageListener: Identifiable, Equatable, Sendable {
    let id = UUID(), date = Date()
    let page: String, source: String
    /// Nothing when the browser doesn't show the source.
    let mentionsOrigin: Bool?

    var host: String { URL(string: page)?.host()?.lowercased() ?? "" }
    var hint: String {
        switch mentionsOrigin {
        case true?: "Mentions the origin"
        case false?: "Doesn't mention the origin"
        case nil: "The source can't be read"
        }
    }
    /// A hint is not a verdict: the check may be in another function, or not be needed.
    var advice: String {
        switch mentionsOrigin {
        case true?: "Read it to see if the check is a good one."
        case false?: "Read it: the check may be in a function that it calls, or not be needed."
        case nil: "It was made by the browser itself, for example with bind."
        }
    }
    var text: String { "Page: \(page)\n\(hint). \(advice)\n\n\(source)" }
}

/// What was heard in one project, never more than the limits.
nonisolated struct MessageLog: Equatable, Sendable {
    static let messageLimit = 500, listenerLimit = 200

    private(set) var messages: [PageMessage] = []
    private(set) var listeners: [PageListener] = []
    /// A page sent more than what is listened to in one visit.
    private(set) var isCut = false

    /// The page may lie, so only the expected shapes come in.
    mutating func take(_ value: JSON, scope: Scope) {
        guard let page = value["page"].string.map({ String($0.prefix(2000)) }), let url = URL(string: page), scope.contains(url) else { return }
        switch value["kind"].string {
        case "message":
            guard let origin = value["origin"].string, let data = value["data"].string else { return }
            if messages.count >= Self.messageLimit { messages.removeFirst(messages.count - Self.messageLimit + 1) }
            messages.append(PageMessage(origin: String(origin.prefix(300)), page: page, data: String(data.prefix(PageMessages.dataLimit + 1))))
        case "listener":
            guard let source = value["source"].string.map({ String($0.prefix(PageMessages.sourceLimit + 1)) }), !listeners.contains(where: { $0.page == page && $0.source == source }) else { return }
            if listeners.count >= Self.listenerLimit { listeners.removeFirst(listeners.count - Self.listenerLimit + 1) }
            listeners.append(PageListener(page: page, source: source, mentionsOrigin: value["mentionsOrigin"].bool))
        case "full": isCut = true
        default: break
        }
    }
}

/// The script that listens to messages, and leaves the page working as before.
nonisolated enum PageMessages {
    static let dataLimit = 10_000, sourceLimit = 20_000, visitLimit = 2000

    /// `show(value, limit)` writes any value as text of a limited size. It needs `pack`, which is `JSON.stringify`.
    /// Half of a pair of UTF-16 is replaced, because it would make the whole message unreadable.
    static let writer = """
    const keysOf = Object.keys, kindOf = Object.prototype.toString;
    const cut = (text, limit) => (text.length > limit ? text.slice(0, limit) + "…" : text).toWellFormed();
    const show = (value, limit) => {
      let room = 2000;
      const copy = (one) => {
        if (room-- <= 0) return "…";
        if (typeof one === "string") return cut(one, limit);
        if (typeof one === "bigint") return one + "n";
        if (typeof one !== "object" || one === null) return one;
        const kind = kindOf.call(one).slice(8, -1);
        if (kind === "Array" || kind === "Set" || kind === "Map") {
          const list = [];
          for (const item of one) { if (room <= 0) { list[list.length] = "…"; break; } list[list.length] = copy(item); }
          return kind === "Array" ? list : { ["(" + kind + ")"]: list };
        }
        if (kind === "Date") return isNaN(one) ? "(Invalid date)" : one.toISOString();
        if (kind === "RegExp" || kind === "Error") return String(one);
        if (typeof one.byteLength === "number" && kind !== "Object") return `(${kind}, ${one.byteLength} bytes)`;
        if (kind !== "Object") return `(${kind})`;
        const result = Object.create(null);
        for (const key of keysOf(one)) { if (room <= 0) { result["…"] = "…"; break; } result[cut(key, limit)] = copy(one[key]); }
        return result;
      };
      return typeof value === "string" ? cut(value, limit) : cut(pack(copy(value)) ?? String(value), limit);
    };
    """

    /// Messages are heard by a listener of our own, which comes first and touches nothing. The functions of the page go to the browser as they are,
    /// so removing them, `once` and objects work as always. A Proxy keeps the name of the function, and still reads as native code.
    static let probe = """
    \(writer)
    const { apply } = Reflect, sourceOf = Function.prototype.toString, add = EventTarget.prototype.addEventListener, page = window;
    let count = 0;
    const tell = (value) => {
      if (count > \(visitLimit)) return;
      send(count++ < \(visitLimit) ? { ...value, page: location.href } : { kind: "full", page: location.href });
    };
    const hear = (event) => {
      try { if (event.isTrusted) tell({ kind: "message", origin: event.origin, data: show(event.data, \(dataLimit)) }); } catch {}
    };
    const listen = () => apply(add, page, ["message", hear, true]);
    // Looks for the function of an object without running a getter of the page.
    const handlerOf = (one) => {
      if (typeof one === "function") return one;
      for (let place = one; place; place = Object.getPrototypeOf(place)) {
        const found = Object.getOwnPropertyDescriptor(place, "handleEvent");
        if (found) return found.value;
      }
    };
    const note = (listener) => {
      try {
        const handler = handlerOf(listener);
        if (typeof handler !== "function") return;
        const source = apply(sourceOf, handler, []), isHidden = /\\{\\s*\\[native code\\]\\s*\\}\\s*$/.test(source);
        tell({ kind: "listener", source: cut(source, \(sourceLimit)), mentionsOrigin: isHidden ? null : /origin/i.test(source) });
      } catch {}
    };
    listen();
    EventTarget.prototype.addEventListener = new Proxy(add, {
      apply(target, self, given) {
        const isOurs = given[0] === "message" && (self == null || self === page);
        // document.open() takes every listener away, ours too. Adding it again does nothing when it is still there.
        if (isOurs) listen();
        const result = apply(target, self, given);
        if (isOurs) note(given[1]);
        return result;
      }
    });
    const property = Object.getOwnPropertyDescriptor(page, "onmessage");
    Object.defineProperty(page, "onmessage", { ...property, set: new Proxy(property.set, {
      apply(target, self, given) {
        const result = apply(target, self, given);
        if (self == null || self === page) note(given[0]);
        return result;
      }
    }) });
    """
}

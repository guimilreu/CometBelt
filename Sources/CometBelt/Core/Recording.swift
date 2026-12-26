import Foundation

/// What a person did in the browser, step by step.
nonisolated struct Recording: Codable, Identifiable, Equatable, Sendable {
    struct Step: Codable, Identifiable, Equatable, Sendable {
        enum Kind: String, Codable, Sendable { case open, click, fill, choose, press, submit }
        var id = UUID()
        var date = Date()
        var kind: Kind
        /// The address that was opened, or the name of what was used, as the page shows it.
        var label = ""
        /// What was typed or chosen. Empty when it is hidden.
        var value = "", isHidden = false
        /// The click or the key also sent a form.
        var isSending = false
        /// The words of the person, in place of the sentence.
        var text: String?
        /// The name of the file, without its ending.
        var picture: UUID?
    }

    /// Enough for any report, and a stop for a recording left on.
    static let limit = 200
    /// Requests that come much later have little to do with a step.
    static let reach = 60.0

    var id = UUID()
    var date = Date()
    var title = ""
    var account: UUID?
    var end: Date?
    var steps: [Step] = []

    /// The sites that were opened.
    var hosts: [String] { steps.filter { $0.kind == .open }.compactMap { URL(string: $0.label)?.host()?.lowercased() } }

    static func file(_ picture: UUID) -> String { "\(picture.uuidString).jpg" }

    /// What the account asked for after a step, and before the next one.
    func exchanges(after id: UUID, in all: [Exchange]) -> [Exchange] {
        guard let account, let index = steps.firstIndex(where: { $0.id == id }) else { return [] }
        let start = steps[index].date, next = steps.indices.contains(index + 1) ? steps[index + 1].date : end ?? .distantFuture
        let stop = min(next, start.addingTimeInterval(Self.reach))
        return all.filter { $0.account == account && $0.date >= start && $0.date < stop }
    }

    /// The steps as a numbered list.
    var stepsText: String { steps.enumerated().map { "\($0.offset + 1). \($0.element.markdown)" }.joined(separator: "\n") }
    /// The same, with the pictures, which go in a folder beside the report.
    var reportText: String {
        steps.enumerated().map { index, step in
            let number = "\(index + 1). ", picture = step.picture.map { "\n\n\(String(repeating: " ", count: number.count))![Step \(index + 1)](images/\(Self.file($0)))" }
            return number + step.markdown + (picture ?? "")
        }.joined(separator: "\n\n")
    }
}

nonisolated extension Recording.Step {
    /// What a page tells. It may lie, so only known shapes come in, and never much of anything.
    init?(_ told: JSON, now: Date = Date()) {
        guard let kind = told["kind"].string.flatMap(Kind.init), kind != .open else { return nil }
        let date = told["at"].number.map { Date(timeIntervalSince1970: $0 / 1000) } ?? now, isHidden = told["hidden"].bool == true
        self.init(
            date: min(now, max(now.addingTimeInterval(-5), date)), kind: kind, label: Self.short(told["label"].string ?? "", 80),
            value: isHidden ? "" : Self.short(told["value"].string ?? "", 120), isHidden: isHidden
        )
    }
    private static func short(_ text: String, _ length: Int) -> String {
        let line = Secrets.hide(text.prefix(1000).split(whereSeparator: \.isWhitespace).joined(separator: " "))
        return line.count > length ? line.prefix(length) + "…" : line
    }

    var sentence: String { text ?? sentence { $0 } }
    /// The words of the page can't add links or pictures to a report.
    fileprivate var markdown: String {
        (text ?? sentence { $0.replacing(/[\\`*\[\]<]/) { "\\\($0.output)" } }).split(whereSeparator: \.isNewline).joined(separator: " ")
    }
    private func sentence(_ safe: (String) -> String) -> String {
        let name = label.isEmpty ? nil : "\"\(safe(label))\"", what = isHidden ? "[hidden]" : "\"\(safe(value))\"", sends = isSending ? " to send the form" : ""
        return switch kind {
        case .open: "Open \(safe(label))"
        case .click: "Click \(name ?? "an element without a name")\(sends)"
        case .fill: !isHidden && value.isEmpty ? "Clear \(name ?? "a field")" : "Fill \(name ?? "a field") with \(what)"
        case .choose: "Choose \(what) in \(name ?? "a list")"
        case .press: "Press Enter in \(name ?? "a field")\(sends)"
        case .submit: "Send the form\(name.map { " with \($0)" } ?? "")"
        }
    }
}

nonisolated extension Recording {
    /// Names of fields that hold a password, a secret, a card or a code that works once. Hiding too much is the safe side.
    static let secretNames = #"passw|pass ?(?:phrase|code|key)|\bpass\b|pwd|kennwort|mot de passe|senha|contrase|secret|token|credential|(?:api|access|private|security|recovery) ?key|\bcard|credit|cart[aã]o|tarjeta|\bcc ?(?:number|num|name|exp|csc)|\bcv[vc]\d?\b|\bcsc\b|\bpin\b|otp\b|one ?time|\b2 ?fa\b|\bmfa\b|two ?factor|authenticator|(?<!zip |postal |post |country |area |promo |coupon |discount |product |language |currency )\bcode\b|c[oó]digo(?! postal)|\bsession ?id\b|\bssn\b"#

    static func isSecret(_ name: String) -> Bool {
        name.replacing(/([a-z])([A-Z])/) { "\($0.1) \($0.2)" }.replacing(/[_\-.:\[\]\/]+/, with: " ").range(of: secretNames, options: [.regularExpression, .caseInsensitive]) != nil
    }
    /// An address without the secrets that sites put in it.
    static func clean(_ address: String) -> String {
        guard var parts = URLComponents(string: address) else { return "" }
        (parts.user, parts.password) = (nil, nil)
        if let items = parts.percentEncodedQueryItems { parts.percentEncodedQueryItems = items.map { isSecret($0.name) ? URLQueryItem(name: $0.name, value: "hidden") : $0 } }
        if parts.fragment?.contains("=") == true { parts.fragment = nil }
        return String((parts.string ?? "").prefix(500))
    }

    /// What the scripts below know about fields.
    private static let reading = """
    const mark = Symbol.for("cometbelt.hidden"), names = new RegExp(\(JSON.text(secretNames).written), "i");
    """ + #"""
    const short = (text) => String(text ?? "").slice(0, 4000).replace(/\s+/g, " ").trim().slice(0, 300);
    const inside = (el) => {
      let text = "";
      const walk = el.ownerDocument.createTreeWalker(el, 4);
      while (text.length < 400 && walk.nextNode()) if (!walk.currentNode.parentElement?.closest("select, textarea, script, style")) text += walk.currentNode.data + " ";
      return text;
    };
    const labels = (el) => {
      const root = el.getRootNode(), by = (el.getAttribute("aria-labelledby") ?? "").split(/\s+/).map((id) => id && root.getElementById?.(id)).filter(Boolean);
      return [by.map(inside).join(" "), el.getAttribute("aria-label"), [...(el.labels ?? [])].map(inside).join(" "), ...["placeholder", "title", "name", "id"].map((one) => el.getAttribute(one))].map(short);
    };
    const named = (el) => labels(el).find(Boolean) ?? "";
    const isField = (el) => el.localName === "textarea" || el.localName === "select" || (el.localName === "input" ? !/^(?:submit|button|reset|image|checkbox|radio|file|hidden)$/.test(el.type) : el.isContentEditable === true && !el.parentElement?.isContentEditable);
    const isSecret = (el) => {
      // A password stays one after the page shows it.
      if (el.type === "password") el[mark] = true;
      if (el[mark] || el.maxLength === 1 || /^(?:\d[ -]?){13,19}$/.test(String(el.value ?? "").trim())) return true;
      if ((getComputedStyle(el).webkitTextSecurity ?? "none") !== "none") return true;
      return names.test([...labels(el), el.getAttribute("autocomplete")].join(" ").replace(/([a-z])([A-Z])/g, "$1 $2").replace(/[_\-.:\[\]\/]+/g, " "));
    };
    """#

    /// Listens before the page does, and changes nothing. What is secret never leaves the page.
    static let probe = reading + #"""

    const running = Symbol.for("cometbelt.record");
    if (globalThis[running]) return;
    Object.defineProperty(globalThis, running, { value: true });
    const here = Math.random().toString(36).slice(2), fields = new WeakMap(), later = setTimeout.bind(globalThis);
    let count = 0, entered = -1000;
    const tell = (kind, event, more) => send({ kind, at: performance.timeOrigin + event.timeStamp, ...more });
    const on = (name, action) => addEventListener(name, (event) => { if (event.isTrusted) try { action(event, event.composedPath()[0]); } catch {} }, { capture: true, passive: true });
    const filled = (el, value) => isSecret(el) ? { label: named(el), hidden: true } : { label: named(el), value: short(value) };
    const shown = (el) => el.localName === "input"
      ? (/^(?:submit|button|reset)$/.test(el.type) ? short(el.value) : short(el.alt)) || named(el) || el.type
      : short(el.innerText) || short(el.querySelector("img[alt]")?.alt) || named(el);
    const clickable = "a[href], button, summary, label, input, select, textarea, option, [contenteditable], [onclick], " + ["button", "link", "tab", "menuitem", "option", "checkbox", "radio", "switch"].map((one) => `[role=${one}]`).join();

    // Before a page can turn a password into plain text, it is known as one.
    for (const name of ["focusin", "mousedown"]) on(name, (event, el) => { for (const one of el.getRootNode().querySelectorAll("input[type=password]")) one[mark] = true; });
    on("input", (event, el) => {
      if (!isField(el) || el.localName === "select") return;
      if (!fields.has(el)) fields.set(el, here + ++count);
      tell("fill", event, { field: fields.get(el), ...filled(el, el.value ?? el.innerText) });
    });
    on("change", (event, el) => {
      if (el.localName === "select") tell("choose", event, filled(el, [...el.selectedOptions].map((one) => one.label).join(", ")));
      else if (el.type === "file") tell("choose", event, filled(el, [...el.files].map((one) => one.name).join(", ")));
    });
    on("keydown", (event, el) => {
      if (event.key !== "Enter" || event.isComposing || event.repeat || !isField(el) || el.localName === "select") return;
      const press = () => tell("press", event, { label: named(el) });
      if (el.localName === "input") { entered = event.timeStamp; press(); }
      // Where Enter is a new line, it only counts when the page does something else with it.
      else if (!event.shiftKey) later(() => { if (event.defaultPrevented) press(); });
    });
    on("click", (event, el) => {
      const hit = event.composedPath().find((one) => one.matches?.(clickable)) ?? (getComputedStyle(el).cursor === "pointer" ? el : null);
      // A label clicks its field, which tells it. Enter clicks the button of the form by itself.
      if (!hit || isField(hit) || (hit.localName === "label" && hit.control) || (event.detail === 0 && event.timeStamp - entered < 200)) return;
      tell("click", event, { label: shown(hit) });
    });
    on("submit", (event) => tell("submit", event, { label: event.submitter ? shown(event.submitter) : "" }));
    """#

    /// Covers the secrets of a page for a picture, and frames of other sites whole, since what they show can't be known.
    /// Gives back how to undo it, which tells if everything was covered all the time. The page also undoes it alone, in case nobody asks.
    static func cover(waits: Bool) -> String {
        "(() => {\n" + (waits ? "if (document.readyState !== \"complete\") return null;\n" : "") + reading + #"""

        const find = () => {
          const found = [], look = (root) => {
            for (const el of root.querySelectorAll("*")) {
              if (el.shadowRoot) look(el.shadowRoot);
              if (/^(?:iframe|frame|object|embed|fencedframe)$/.test(el.localName)) {
                let page = null;
                try { page = el.contentDocument; } catch {}
                if (page) look(page); else found.push(el);
              } else if (isField(el) && isSecret(el)) found.push(el);
            }
          };
          look(document);
          return found;
        };
        const covered = new Map();
        let isOn = true;
        const restore = () => {
          if (!isOn) return false;
          isOn = false;
          clearTimeout(timer);
          let isWhole = false;
          try { isWhole = find().every((el) => covered.has(el)); } catch {}
          for (const [el, style] of covered) if (style === null) el.removeAttribute("style"); else el.setAttribute("style", style);
          return isWhole;
        };
        const timer = setTimeout(restore, 8000);
        try {
          for (const el of find()) {
            covered.set(el, el.getAttribute("style"));
            for (const [name, value] of [["transition", "none"], ["background", "black"], ["filter", "brightness(0)"]]) el.style.setProperty(name, value, "important");
          }
        } catch (error) { restore(); throw error; }
        return { restore };
        })()
        """#
    }
}

nonisolated extension Project {
    /// The pictures that a finding shows.
    func pictures(of finding: Finding) -> [UUID] { finding.proofs.flatMap { id in recordings.first { $0.id == id }?.steps.compactMap(\.picture) ?? [] } }

    /// Puts the pictures of the findings that are ready where the report looks for them.
    func savePictures(from files: URL, beside report: URL) throws {
        let pictures = Set(findings.filter { $0.readyAt != nil }.flatMap(pictures)), folder = report.deletingLastPathComponent().appending(path: "images")
        guard !pictures.isEmpty else { return }
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        for name in pictures.map(Recording.file) where !FileManager.default.fileExists(atPath: folder.appending(path: name).path) {
            try FileManager.default.copyItem(at: files.appending(path: name), to: folder.appending(path: name))
        }
    }
}

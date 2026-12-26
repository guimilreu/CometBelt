import AppKit
import SwiftUI

/// Follows the pointer from the press to the release, also outside of its own bounds.
struct MouseArea: NSViewRepresentable {
    var onPress: (_ x: Double, _ width: Double) -> Void = { _, _ in }
    var onDrag: (_ x: Double, _ width: Double, _ distance: Double) -> Void = { _, _, _ in }
    var onRelease: (_ hasMoved: Bool) -> Void = { _ in }

    final class Area: NSView {
        var actions = MouseArea()
        private var start = 0.0, hasMoved = false

        override var mouseDownCanMoveWindow: Bool { false }
        override func acceptsFirstMouse(for event: NSEvent?) -> Bool { true }
        override func mouseDown(with event: NSEvent) {
            (start, hasMoved) = (event.locationInWindow.x, false)
            actions.onPress(convert(event.locationInWindow, from: nil).x, bounds.width)
        }
        override func mouseDragged(with event: NSEvent) {
            let distance = event.locationInWindow.x - start
            if abs(distance) > 5 { hasMoved = true }
            if hasMoved { actions.onDrag(convert(event.locationInWindow, from: nil).x, bounds.width, distance) }
        }
        override func mouseUp(with event: NSEvent) { actions.onRelease(hasMoved) }
    }

    func makeNSView(context: Context) -> Area { Area() }
    func updateNSView(_ view: Area, context: Context) { view.actions = self }
}

/// Text of any length, with letters of the same width.
struct CodeText: NSViewRepresentable {
    @Binding var text: String
    var color = NSColor(Palette.ink)
    var isEditable = true
    var isCode = true

    init(_ text: Binding<String>, isCode: Bool = true) { (_text, self.isCode) = (text, isCode) }
    init(_ text: String, color: NSColor) { (_text, self.color, isEditable) = (.constant(text), color, false) }

    final class Keeper: NSObject, NSTextViewDelegate {
        var text: Binding<String>
        init(_ text: Binding<String>) { self.text = text }
        func textDidChange(_ notification: Notification) { if let view = notification.object as? NSTextView { text.wrappedValue = view.string } }
    }

    func makeCoordinator() -> Keeper { Keeper($text) }

    func makeNSView(context: Context) -> NSScrollView {
        let scroll = NSTextView.scrollableTextView(), view = scroll.documentView as! NSTextView
        scroll.drawsBackground = false
        scroll.scrollerStyle = .overlay
        view.drawsBackground = false
        view.font = isCode ? .monospacedSystemFont(ofSize: 12, weight: .medium) : .systemFont(ofSize: 14, weight: .medium)
        view.isRichText = false
        view.allowsUndo = isEditable
        view.isEditable = isEditable
        view.isAutomaticQuoteSubstitutionEnabled = false
        view.isAutomaticDashSubstitutionEnabled = false
        view.isAutomaticTextReplacementEnabled = false
        view.isAutomaticSpellingCorrectionEnabled = false
        view.textContainer?.lineFragmentPadding = 0
        view.delegate = context.coordinator
        return scroll
    }

    func updateNSView(_ scroll: NSScrollView, context: Context) {
        context.coordinator.text = $text
        let view = scroll.documentView as! NSTextView
        if view.string != text {
            view.string = text
            view.scroll(.zero)
        }
        view.textColor = color
        view.insertionPointColor = NSColor(Palette.hot)
    }
}

/// A text field in a full capsule.
struct Field: View {
    let hint: String
    @Binding var text: String
    var isCode = false
    var onSubmit: () -> Void = {}

    var body: some View {
        TextField(hint, text: $text)
            .textFieldStyle(.plain)
            .font(.system(size: 13, weight: .medium, design: isCode ? .monospaced : .default))
            .padding(.horizontal, 16)
            .frame(height: 36)
            .background(Palette.mist, in: .capsule)
            .onSubmit(onSubmit)
    }
}

/// Keeps something as proof, in a new finding or in those that are already there.
struct KeepMenu: View {
    let hunt: Hunt
    let id: UUID
    /// Puts in the project what is not there yet.
    var onKeep: () -> Void = {}

    var body: some View {
        Menu("Keep as proof") {
            Button("New finding") { withAnimation(.liquid) { onKeep(); hunt.addFinding(proof: id) } }
            if !hunt.findings.isEmpty { Divider() }
            ForEach(hunt.findings) { finding in
                Toggle(finding.name, isOn: Binding { finding.proofs.contains(id) } set: { _ in onKeep(); hunt.toggle(id, in: finding.id) })
            }
        }
        .menuStyle(.button)
        .buttonStyle(Pill(tone: .hot))
        .fixedSize()
    }
}

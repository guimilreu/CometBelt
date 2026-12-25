import SwiftUI

/// The form a program wants for its reports, pasted as it is.
struct TemplateForm: View {
    let hunt: Hunt
    @SwiftUI.Environment(\.dismiss) private var dismiss
    @State private var text = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Report template").font(.wide(26, .black)).tracking(-0.5)
            Text("Paste the template of the program. Each part of a finding goes under the title that asks for it. To choose the places yourself, write {{title}}, {{severity}}, {{sites}}, {{summary}}, {{steps}}, {{impact}}, {{fix}} or {{proof}}.").font(.system(size: 13, weight: .medium)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true)
            CodeText($text).padding(18).background(Palette.mist, in: .rect(cornerRadius: 26, style: .continuous))
            HStack(spacing: 8) {
                if !text.isEmpty { Button("Use the CometBelt form") { text = "" }.buttonStyle(Pill()) }
                Spacer()
                Button("Cancel") { dismiss() }.buttonStyle(Pill()).keyboardShortcut(.cancelAction)
                Button("Save") { hunt.setTemplate(text); dismiss() }.buttonStyle(Pill(tone: .hot))
            }
        }
        .padding(28)
        .frame(width: 620, height: 520)
        .background(Palette.back)
        .foregroundStyle(Palette.ink)
        .onAppear { text = hunt.project?.template ?? "" }
    }
}

import SwiftUI

/// The browser of the app: what its pages load, run, say and keep.
struct BrowserPocket: View {
    let hunt: Hunt
    @State private var tab = Tab.live

    private enum Tab: String, CaseIterable { case live, rules, code, trace, messages, storage, record }

    var body: some View {
        VStack(spacing: 10) {
            HStack(spacing: 16) {
                ForEach(Tab.allCases, id: \.self) { one in
                    Button(one == .live && !hunt.chrome.held.isEmpty ? "Live (\(hunt.chrome.held.count))" : one.rawValue.capitalized) { tab = one }
                        .buttonStyle(.plain).font(.wide(12, .bold)).foregroundStyle(tab == one ? Palette.ink : Palette.soft).fixedSize()
                        .accessibilityAddTraits(tab == one ? .isSelected : [])
                }
                Spacer()
            }
            .padding(.horizontal, 18)
            .frame(height: 38)
            .background(Palette.mist, in: .capsule)
            switch tab {
            case .live: LiveTab(hunt: hunt)
            case .rules: RulesTab(hunt: hunt)
            case .code: CodeTab(hunt: hunt)
            case .trace: TraceTab(hunt: hunt)
            case .messages: MessagesTab(hunt: hunt)
            case .storage: StorageTab(hunt: hunt)
            case .record: RecordTab(hunt: hunt)
            }
        }
        .padding([.horizontal, .top], 14)
        .onChange(of: hunt.recording, initial: true) { if hunt.recording != nil { tab = .record } }
    }
}

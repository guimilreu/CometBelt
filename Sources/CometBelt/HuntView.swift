import SwiftUI
import UniformTypeIdentifiers

struct HuntView: View {
    @Bindable var hunt: Hunt
    /// The form over the window: a new project, or the open one.
    @State private var form: ProjectForm.Kind?

    var body: some View {
        VStack(spacing: 0) {
            Bar(hunt: hunt, form: $form).frame(height: 56)
            if hunt.project == nil {
                Welcome(hunt: hunt, form: $form)
            } else {
                let isTall = hunt.pocket == .map
                Sky(hunt: hunt, isTall: isTall).frame(height: isTall ? 348 : 168).padding(.horizontal, 14)
                PocketView(hunt: hunt).frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .overlay(alignment: .bottom) {
            if hunt.project != nil {
                // What scrolls fades away before it reaches the belt.
                LinearGradient(stops: [.init(color: Palette.back.opacity(0), location: 0), .init(color: Palette.back, location: 0.45)], startPoint: .top, endPoint: .bottom)
                    .frame(height: PocketView.beltSpace)
                    .allowsHitTesting(false)
            }
        }
        .overlay(alignment: .bottom) { if hunt.project != nil { Belt(hunt: hunt).padding(.bottom, 14) } }
        .overlay(alignment: .bottom) {
            if let problem = hunt.problem {
                Button { withAnimation(.liquid) { hunt.problem = nil } } label: { Label(problem, systemImage: "xmark").truncationMode(.middle) }
                    .buttonStyle(Pill(tone: .bad))
                    .padding(.horizontal, 40)
                    .padding(.bottom, hunt.project == nil ? 40 : 118)
                    .transition(.move(edge: .bottom).combined(with: .opacity))
            }
        }
        .background(Palette.back)
        .foregroundStyle(Palette.ink)
        .ignoresSafeArea()
        .frame(minWidth: 860, minHeight: 680)
        .animation(.liquid, value: hunt.problem)
        .sheet(item: $form) { ProjectForm(hunt: hunt, kind: $0) }
    }
}

/// Projects in the middle, the look on the right.
private struct Bar: View {
    let hunt: Hunt
    @Binding var form: ProjectForm.Kind?
    @Namespace private var mark
    @SwiftUI.Environment(\.colorScheme) private var scheme

    var body: some View {
        HStack(spacing: 6) {
            Color.clear.frame(width: 118, height: 1)
            ViewThatFits(in: .horizontal) {
                tabs
                ScrollView(.horizontal) { tabs }.scrollIndicators(.never).clipShape(.capsule)
            }
            .frame(maxWidth: .infinity)
            HStack(spacing: 6) {
                if hunt.project != nil { tool("slider.horizontal.3", "Name and scope") { form = .open } }
                tool(scheme == .dark ? "sun.max.fill" : "moon.fill", "Switch light and dark") { NSApplication.shared.appearance = NSAppearance(named: scheme == .dark ? .aqua : .darkAqua) }
            }
            .frame(width: 118, alignment: .trailing)
        }
        .padding(.horizontal, 12)
    }

    private var tabs: some View {
        HStack(spacing: 6) {
            ForEach(hunt.projects) { project in
                let isOn = project.id == hunt.project?.id
                Button { withAnimation(.liquid) { hunt.select(project.id) } } label: {
                    HStack(spacing: 8) {
                        Image(systemName: project.isExample ? "sparkles" : "scope").font(.system(size: 12, weight: .heavy)).foregroundStyle(isOn ? Palette.hot : Palette.soft)
                        Text(project.isExample ? "\(project.name) (example)" : project.name).font(.system(size: 13, weight: .semibold)).lineLimit(1)
                    }
                    .padding(.horizontal, 15)
                    .frame(height: 36)
                    .foregroundStyle(isOn ? Palette.onInk : Palette.ink)
                    .background {
                        Capsule().fill(Palette.mist)
                        if isOn { Capsule().fill(Palette.ink).matchedGeometryEffect(id: "mark", in: mark) }
                    }
                    .contentShape(.capsule)
                }
                .buttonStyle(.plain)
                .help(project.scope.allowed.joined(separator: ", "))
                .accessibilityAddTraits(isOn ? .isSelected : [])
            }
            if !hunt.projects.isEmpty { tool("plus", "New project") { form = .new } }
        }
    }

    private func tool(_ symbol: String, _ name: String, action: @escaping () -> Void) -> some View {
        Button(action: action) { Image(systemName: symbol) }.buttonStyle(Pill(isRound: true)).help(name).accessibilityLabel(name)
    }
}

/// With no project yet: a comet over the dark panel, and where to begin.
private struct Welcome: View {
    let hunt: Hunt
    @Binding var form: ProjectForm.Kind?

    var body: some View {
        ZStack(alignment: .bottomLeading) {
            Comet()
            VStack(alignment: .leading, spacing: 16) {
                VStack(alignment: .leading, spacing: -6) { Text("What are you"); Text("exploring?") }
                    .font(.wide(50, .black)).tracking(-1.5).fixedSize().accessibilityElement(children: .combine)
                Text("Start with a program you may test, and what is in its scope").font(.system(size: 15, weight: .medium)).foregroundStyle(.white.opacity(0.65))
                HStack(spacing: 8) {
                    Button("New project") { form = .new }.buttonStyle(Pill(tone: .hot))
                    Button("Look around an example") { withAnimation(.liquid) { hunt.openExample() } }.buttonStyle(Pill(tone: .ghost))
                }
            }
            .foregroundStyle(.white)
            .padding(40)
        }
        .background(Palette.panel)
        .clipShape(.rect(cornerRadius: 44, style: .continuous))
        .padding([.horizontal, .bottom], 14)
    }
}

/// The comet of the icon, drawn in the dots.
private struct Comet: View {
    var body: some View {
        Canvas { context, size in
            let step = 25.0, columns = Int((size.width - 30) / step), rows = Int((size.height - 30) / step)
            let left = (size.width - Double(columns - 1) * step) / 2, top = (size.height - Double(rows - 1) * step) / 2
            let head = CGPoint(x: size.width - 230, y: 190), length = min(size.width, 1150) * 0.56
            for row in 0..<max(0, rows) {
                for column in 0..<max(0, columns) {
                    let x = left + Double(column) * step, y = top + Double(row) * step
                    let dx = head.x - x, dy = y - head.y
                    // Along the tail, which falls to the left, and across it.
                    let along = dx * 0.9 + dy * 0.44, across = abs(dy * 0.9 - dx * 0.44 - along * along * 0.00022)
                    let near = max(0, 1 - hypot(dx, dy) / 88)
                    let width = 74 * (1 - along / length), tail = along > 0 && along < length && across < width ? (1 - along / length) * (1 - across / width * 0.55) : 0
                    let heat = min(1, max(near > 0 ? 0.72 + near * 0.4 : 0, tail * 0.86)), radius = heat > 0.04 ? 2.5 + heat * 8 : 1.4
                    context.fill(Path(ellipseIn: CGRect(x: x - radius, y: y - radius, width: radius * 2, height: radius * 2)), with: .color(heat > 0.04 ? Palette.tail(heat) : .white.opacity(0.2)))
                }
            }
        }
        .accessibilityHidden(true)
    }
}

struct ProjectForm: View {
    enum Kind: String, Identifiable {
        case new, open
        var id: Self { self }
    }

    let hunt: Hunt
    let kind: Kind
    @SwiftUI.Environment(\.dismiss) private var dismiss
    @State private var name = ""
    @State private var allowed = ""
    @State private var denied = ""
    @State private var isDeleting = false

    private var isComplete: Bool { !name.trimmingCharacters(in: .whitespaces).isEmpty && !Scope.parse(allowed).isEmpty }

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            Text(kind == .new ? "New project" : "Name and scope").font(.wide(26, .black)).tracking(-0.5)
            part("Name") { Field(hint: "The program or company", text: $name) }
            part("In scope", "One for each line. *.example.com takes every name under example.com, but not example.com itself.") { area($allowed) }
            part("Out of scope", "These win over the ones above.") { area($denied) }
            Text("Requests only go to what is in scope. Only add what you have permission to test.").font(.system(size: 13, weight: .medium)).foregroundStyle(Palette.soft)
            HStack(spacing: 8) {
                if kind == .open { Button("Delete project") { isDeleting = true }.buttonStyle(Pill()) }
                Spacer()
                Button("Cancel") { dismiss() }.buttonStyle(Pill()).keyboardShortcut(.cancelAction)
                Button(kind == .new ? "Create" : "Save") {
                    withAnimation(.liquid) { kind == .new ? hunt.create(name: name, allowed: allowed, denied: denied) : hunt.edit(name: name, allowed: allowed, denied: denied) }
                    dismiss()
                }
                .buttonStyle(Pill(tone: .hot))
                .keyboardShortcut(.defaultAction)
                .disabled(!isComplete)
                .opacity(isComplete ? 1 : 0.45)
            }
        }
        .padding(28)
        .frame(width: 480)
        .background(Palette.back)
        .foregroundStyle(Palette.ink)
        .onAppear {
            guard kind == .open, let project = hunt.project else { return }
            (name, allowed, denied) = (project.name, project.scope.allowed.joined(separator: "\n"), project.scope.denied.joined(separator: "\n"))
        }
        .confirmationDialog("Delete \(hunt.project?.name ?? "")?", isPresented: $isDeleting) {
            Button("Delete project", role: .destructive) { dismiss(); hunt.delete() }
        } message: { Text("Its requests and findings go to the Trash.") }
    }

    private func part(_ title: String, _ help: String? = nil, @ViewBuilder content: () -> some View) -> some View {
        VStack(alignment: .leading, spacing: 7) {
            Text(title).font(.system(size: 13, weight: .bold))
            content()
            if let help { Text(help).font(.system(size: 12, weight: .medium)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true) }
        }
    }
    private func area(_ text: Binding<String>) -> some View {
        CodeText(text).padding(.horizontal, 16).padding(.vertical, 12).frame(height: 78).background(Palette.mist, in: .rect(cornerRadius: 20, style: .continuous))
    }
}

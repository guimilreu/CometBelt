import SwiftUI

/// The requests kept to be used again, by folder.
struct SavedList: View {
    let hunt: Hunt

    var body: some View {
        let saved = hunt.project?.saved ?? [], folders = Dictionary(grouping: saved, by: \.folder)
        if saved.isEmpty { Empty(title: "Nothing saved yet", text: "Save a request with the star, or bring in a collection from Postman, or the OpenAPI or GraphQL schema of an API.") } else {
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 2) {
                    ForEach(folders.keys.sorted(), id: \.self) { folder in
                        if !folder.isEmpty { Text(folder).font(.system(size: 12, weight: .bold)).foregroundStyle(Palette.soft).padding(.horizontal, 18).padding(.top, 10).padding(.bottom, 2) }
                        ForEach(folders[folder] ?? []) { row($0) }
                    }
                }
                .padding(.bottom, PocketView.beltSpace)
            }
        }
    }

    private func row(_ saved: Saved) -> some View {
        HStack(spacing: 12) {
            Button { hunt.draft = saved.draft } label: {
                HStack(spacing: 12) {
                    Text(saved.draft.method).fontWeight(.bold).frame(width: 62, alignment: .leading)
                    Text(saved.name).lineLimit(1)
                    Text(saved.draft.address).foregroundStyle(Palette.soft).lineLimit(1).truncationMode(.middle)
                    Spacer(minLength: 0)
                }
                .contentShape(.rect)
            }
            .buttonStyle(.plain)
            .help("Use this request")
            Button { withAnimation(.liquid) { hunt.deleteSaved(saved.id) } } label: { Image(systemName: "xmark").font(.system(size: 9, weight: .heavy)).frame(width: 22, height: 22).contentShape(.circle) }
                .buttonStyle(.plain).foregroundStyle(Palette.soft).accessibilityLabel("Delete \(saved.name)")
        }
        .font(.system(size: 13, weight: .medium))
        .padding(.horizontal, 18)
        .frame(height: 32)
    }
}

struct SaveForm: View {
    let hunt: Hunt
    let onSave: () -> Void
    @SwiftUI.Environment(\.dismiss) private var dismiss
    @State private var name = ""
    @State private var folder = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Save this request").font(.wide(16, .heavy))
            Field(hint: "Name", text: $name, onSubmit: save)
            Field(hint: "Folder, if you want one", text: $folder, onSubmit: save)
            Button("Save", action: save).buttonStyle(Pill(tone: .hot)).disabled(isEmpty).opacity(isEmpty ? 0.45 : 1)
        }
        .padding(20)
        .frame(width: 300)
    }

    private var isEmpty: Bool { name.trimmingCharacters(in: .whitespaces).isEmpty }
    private func save() {
        guard !isEmpty else { return }
        hunt.saveDraft(name: name, folder: folder)
        onSave()
        dismiss()
    }
}

struct EnvironmentForm: View {
    let hunt: Hunt
    @SwiftUI.Environment(\.dismiss) private var dismiss
    @State private var environments: [Environment] = []
    @State private var open: UUID?

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Environments").font(.wide(26, .black)).tracking(-0.5)
            Text("Write {{name}} in an address, a header or a body, and the value goes in its place. Reports hide the secret ones.").font(.system(size: 13, weight: .medium)).foregroundStyle(Palette.soft).fixedSize(horizontal: false, vertical: true)
            ScrollView(.horizontal) {
                HStack(spacing: 6) {
                    ForEach(environments) { environment in Button(environment.name) { open = environment.id }.buttonStyle(Pill(tone: open == environment.id ? .dark : .mist)) }
                    Button { add() } label: { Image(systemName: "plus") }.buttonStyle(Pill(isRound: true)).accessibilityLabel("New environment")
                }
            }
            .scrollIndicators(.never)
            if let index = environments.firstIndex(where: { $0.id == open }) { editor($environments[index]) } else { Spacer() }
            HStack(spacing: 8) {
                if let open { Button("Delete environment") { environments.removeAll { $0.id == open }; self.open = environments.first?.id }.buttonStyle(Pill()) }
                Spacer()
                Button("Cancel") { dismiss() }.buttonStyle(Pill()).keyboardShortcut(.cancelAction)
                Button("Save") { hunt.setEnvironments(environments); dismiss() }.buttonStyle(Pill(tone: .hot)).keyboardShortcut(.defaultAction)
            }
        }
        .padding(28)
        .frame(width: 620, height: 520)
        .background(Palette.back)
        .foregroundStyle(Palette.ink)
        .onAppear {
            environments = hunt.project?.environments ?? []
            open = hunt.project?.environment ?? environments.first?.id
            if environments.isEmpty { add() }
        }
    }

    private func add() {
        let new = Environment(variables: [Variable()])
        environments.append(new)
        open = new.id
    }

    private func editor(_ environment: Binding<Environment>) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Field(hint: "Name of the environment", text: environment.name)
            ScrollView {
                VStack(spacing: 6) {
                    ForEach(environment.variables) { $variable in
                        HStack(spacing: 6) {
                            Field(hint: "name", text: $variable.name, isCode: true).frame(width: 170)
                            if variable.isSecret {
                                SecureField("value", text: $variable.value).textFieldStyle(.plain).padding(.horizontal, 16).frame(height: 36).background(Palette.mist, in: .capsule)
                            } else { Field(hint: "value", text: $variable.value, isCode: true) }
                            Button { variable.isSecret.toggle() } label: { Image(systemName: variable.isSecret ? "lock.fill" : "lock.open.fill") }
                                .buttonStyle(Pill(tone: variable.isSecret ? .dark : .mist, isRound: true)).help("Secret: hidden here and in reports").accessibilityLabel(variable.isSecret ? "Secret" : "Not secret")
                            Button { environment.wrappedValue.variables.removeAll { $0.id == variable.id } } label: { Image(systemName: "xmark") }.buttonStyle(Pill(isRound: true)).accessibilityLabel("Delete \(variable.name)")
                        }
                    }
                    Button { environment.wrappedValue.variables.append(Variable()) } label: { Label("Add a value", systemImage: "plus") }.buttonStyle(Pill()).frame(maxWidth: .infinity, alignment: .leading)
                }
            }
        }
    }
}

import AppKit
import SwiftUI

struct TrainingPocket: View {
    let training: Training

    private static let places = [("Web Security Academy", "https://portswigger.net/web-security"), ("Hack The Box", "https://www.hackthebox.com"), ("TryHackMe", "https://tryhackme.com")]

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            VStack(spacing: 8) {
                HStack(spacing: 8) {
                    Button { withAnimation(.liquid) { training.add() } } label: { Label("New lab", systemImage: "plus") }.buttonStyle(Pill())
                    Spacer()
                    TimelineView(.periodic(from: .now, by: 30)) { _ in
                        Text("\(training.labs.count { $0.doneAt != nil }) of \(training.labs.count) done, \(Lab.text(training.spent))").font(.system(size: 12, weight: .semibold)).foregroundStyle(Palette.soft)
                    }
                }
                ScrollView {
                    VStack(spacing: 8) { ForEach(training.labs) { row($0) } }.padding(.bottom, PocketView.beltSpace)
                }
                .scrollIndicators(.never)
            }
            .frame(width: 330)
            if let lab = training.labs.first(where: { $0.id == training.selected }) {
                editor(lab).id(lab.id).padding(.bottom, PocketView.beltSpace)
            } else {
                VStack(spacing: 16) {
                    Text(training.labs.isEmpty ? "Where do you want to practice?" : "Pick a lab").font(.wide(20, .heavy))
                    HStack(spacing: 6) {
                        ForEach(Self.places, id: \.0) { name, address in Button(name) { withAnimation(.liquid) { training.add(title: name, address: address) } }.buttonStyle(Pill()) }
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .padding(.bottom, PocketView.beltSpace)
            }
        }
        .padding([.horizontal, .top], 14)
        .overlay(alignment: .top) { if let problem = training.problem { Text(problem).font(.system(size: 13, weight: .semibold)).foregroundStyle(Palette.bad) } }
    }

    private func row(_ lab: Lab) -> some View {
        let isOn = lab.id == training.selected, isDone = lab.doneAt != nil, isRunning = lab.startedAt != nil
        return Button { withAnimation(.liquid) { training.selected = lab.id } } label: {
            HStack(spacing: 12) {
                Image(systemName: isDone ? "checkmark" : isRunning ? "timer" : "graduationcap.fill")
                    .font(.system(size: 13, weight: .heavy))
                    .frame(width: 36, height: 36)
                    .foregroundStyle(isDone || isRunning ? Palette.onHot : Palette.ink)
                    .background(isDone || isRunning ? Palette.hot : Palette.mistHover, in: .circle)
                VStack(alignment: .leading, spacing: 2) {
                    Text(lab.name).font(.system(size: 14, weight: .bold)).lineLimit(2).multilineTextAlignment(.leading)
                    TimelineView(.periodic(from: .now, by: 30)) { time in Text(Lab.text(lab.time(at: time.date))).font(.system(size: 12, weight: .medium)).opacity(0.65) }
                }
                Spacer(minLength: 0)
            }
            .padding(12)
            .foregroundStyle(isOn ? Palette.onInk : Palette.ink)
            .background(isOn ? Palette.ink : Palette.mist, in: .rect(cornerRadius: 24, style: .continuous))
            .contentShape(.rect)
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(isOn ? .isSelected : [])
    }

    private func editor(_ lab: Lab) -> some View {
        func binding(_ path: WritableKeyPath<Lab, String>) -> Binding<String> {
            Binding { lab[keyPath: path] } set: { value in training.update(lab.id) { $0[keyPath: path] = value } }
        }
        return VStack(alignment: .leading, spacing: 12) {
            TextField("What are you learning?", text: binding(\.title)).textFieldStyle(.plain).font(.wide(20, .heavy))
            HStack(spacing: 6) {
                TextField("Address of the lesson or lab", text: binding(\.address)).textFieldStyle(.plain).font(.system(size: 13, weight: .medium)).padding(.horizontal, 16).frame(height: 36).background(Palette.back, in: .capsule)
                Button("Open") { if let url = lab.url { NSWorkspace.shared.open(url) } }.buttonStyle(Pill(tone: .back)).disabled(lab.url == nil).opacity(lab.url == nil ? 0.45 : 1).help("Opens in your browser")
            }
            CodeText(binding(\.notes), isCode: false)
                .overlay(alignment: .topLeading) {
                    if lab.notes.isEmpty { Text("What you learned, in your own words").font(.system(size: 14, weight: .medium)).foregroundStyle(Palette.soft).allowsHitTesting(false) }
                }
                .padding(16)
                .background(Palette.back, in: .rect(cornerRadius: 22, style: .continuous))
            HStack(spacing: 6) {
                if lab.doneAt == nil {
                    Button { withAnimation(.liquid) { training.toggleClock(lab.id) } } label: { Label(lab.startedAt == nil ? "Start studying" : "Pause", systemImage: lab.startedAt == nil ? "play.fill" : "pause.fill") }.buttonStyle(Pill(tone: .hot))
                }
                Button { withAnimation(.liquid) { training.toggleDone(lab.id) } } label: { Label(lab.doneAt == nil ? "Mark as done" : "Done", systemImage: "checkmark") }.buttonStyle(Pill(tone: lab.doneAt == nil ? .back : .dark))
                Spacer()
                Button { withAnimation(.liquid) { training.delete(lab.id) } } label: { Image(systemName: "trash.fill") }.buttonStyle(Pill(tone: .back, isRound: true)).help("Delete this lab").accessibilityLabel("Delete this lab")
            }
        }
        .padding(20)
        .background(Palette.mist, in: .rect(cornerRadius: 30, style: .continuous))
    }
}

import Observation
import SwiftUI

/// Sends a request once for each value of a list, one at a time. Each project has its own.
@Observable final class Repeater {
    private static var all: [UUID: Repeater] = [:]
    static func of(_ project: UUID) -> Repeater {
        if let old = all[project] { return old }
        let new = Repeater()
        all[project] = new
        return new
    }

    var values = ""
    /// Requests in each second, at the most.
    var speed = 2
    /// Writes each value the way its place asks for.
    var isEscaped = true
    /// The run on the screen, and the one that is being sent.
    var chosen: UUID?
    private(set) var running: UUID?
    @ObservationIgnored private var task: Task<Void, Never>?

    func start(_ hunt: Hunt) {
        guard running == nil, let project = hunt.project else { return }
        hunt.problem = nil
        let list = Repeat.values(values), requests: [Draft]
        guard !list.isEmpty, list.count <= Repeat.limit else { return }
        do { requests = try Repeat.requests(hunt.draft, list, isEscaped: isEscaped, variables: project.variables) } catch { return hunt.problem = error.localizedDescription }
        let new = Run(title: "\(hunt.draft.method) \(hunt.draft.address)", total: list.count)
        hunt.add { $0.runs.append(new) }
        (chosen, running) = (new.id, new.id)
        task = Task {
            let end = await send(requests, list, new.id, project.id, hunt)
            if hunt.project?.id == project.id { hunt.update(run: new.id) { $0.end = end } }
            (running, task) = (nil, nil)
        }
    }
    /// Also ends the request that is waiting for its answer.
    func stop() { task?.cancel() }

    private func send(_ requests: [Draft], _ values: [String], _ run: UUID, _ project: UUID, _ hunt: Hunt) async -> Run.End {
        let clock = ContinuousClock()
        var failures = 0
        for (request, value) in zip(requests, values) {
            // The scope may change in the middle, and another project may open.
            guard !Task.isCancelled, let now = hunt.project, now.id == project, now.runs.contains(where: { $0.id == run }) else { return .stopped }
            let start = clock.now
            var result = Run.Result(value: String(value.prefix(1000))), end: Run.End?
            do {
                var new = try await Client.send(method: request.method, address: request.address, headers: Header.parse(request.headers), body: request.body, scope: now.scope)
                (result.status, result.size, result.milliseconds, result.exchange) = (new.status, new.responseBody.utf8.count, new.milliseconds, new.id)
                new.responseBody = String(new.responseBody.prefix(Repeat.kept))
                guard hunt.project?.id == project else { return .stopped }
                hunt.keep(new, in: project)
                failures = 0
                if new.status == 429 || (new.status == 503 && new.responseHeaders.value("Retry-After") != nil) { end = .slowed }
            } catch let error as SendError {
                hunt.problem = error.localizedDescription
                return .stopped
            } catch {
                result.problem = Task.isCancelled ? "Stopped before the answer. The site may have got it" : error.localizedDescription
                failures += 1
                if Task.isCancelled { end = .stopped } else if failures == 3 { end = .failed }
            }
            guard hunt.project?.id == project else { return .stopped }
            hunt.update(run: run) { $0.results.append(result) }
            if let end { return end }
            try? await clock.sleep(until: start + .seconds(1) / speed)
        }
        return .done
    }
}

extension Hunt {
    func update(run id: UUID, _ edit: (inout Run) -> Void) {
        change { project in if let index = project.runs.firstIndex(where: { $0.id == id }) { edit(&project.runs[index]) } }
    }
    /// The requests it sent stay in the project.
    func deleteRun(_ id: UUID) { change { $0.runs.removeAll { $0.id == id } } }
}

/// The list of values, and what the site answered to each one.
struct RunList: View {
    let hunt: Hunt

    var body: some View {
        if let project = hunt.project, !project.isExample { RunBoard(hunt: hunt, repeater: .of(project.id)).id(project.id) } else {
            Empty(title: "Nothing to repeat here", text: "The sites of the example do not exist. Create a project to send requests.")
        }
    }
}

private struct RunBoard: View {
    let hunt: Hunt
    @Bindable var repeater: Repeater
    @State private var onlyOdd = false

    private var runs: [Run] { (hunt.project?.runs.filter { one in hunt.past.map { one.date < $0 } ?? true } ?? []).sorted { $0.date > $1.date } }

    var body: some View {
        let runs = runs
        VStack(spacing: 8) {
            setup
            if let run = runs.first(where: { $0.id == repeater.chosen }) ?? runs.first { results(run, of: runs) } else {
                Empty(title: "One request, many values", text: "Write \(Repeat.mark) in the request above, where the value goes. Then paste the values here, one on each line.")
            }
        }
    }

    private var setup: some View {
        let count = Repeat.values(repeater.values).count, isRunning = repeater.running != nil, canStart = (1...Repeat.limit).contains(count)
        return HStack(alignment: .top, spacing: 12) {
            VStack(alignment: .leading, spacing: 6) {
                Text(count == 0 ? "Values, one on each line" : count > Repeat.limit ? "\(count) values, and the most is \(Repeat.limit)" : "\(count) \(count == 1 ? "value" : "values")")
                    .font(.wide(12, .bold)).monospacedDigit().foregroundStyle(count > Repeat.limit ? Palette.bad : Palette.ink).lineLimit(1)
                CodeText($repeater.values).accessibilityLabel("Values")
            }
            VStack(alignment: .trailing, spacing: 6) {
                if isRunning {
                    Button { repeater.stop() } label: { Label("Stop", systemImage: "stop.fill") }.buttonStyle(Pill(tone: .dark)).help("Nothing more is sent")
                } else {
                    Button { withAnimation(.liquid) { repeater.start(hunt) } } label: { Label("Send all", systemImage: "play.fill") }
                        .buttonStyle(Pill(tone: .hot)).disabled(!canStart).opacity(canStart ? 1 : 0.45).help("Sends them one at a time, only in scope")
                }
                HStack(spacing: 6) {
                    Menu("\(repeater.speed) a second") { ForEach(Repeat.speeds, id: \.self) { speed in Button("\(speed) a second") { repeater.speed = speed } } }
                        .menuStyle(.button).buttonStyle(Pill(tone: .back)).help("The most that is sent in a second. The rules of the program may ask for less").accessibilityLabel("Speed")
                    Button(repeater.isEscaped ? "Escaped" : "As written") { repeater.isEscaped.toggle() }
                        .buttonStyle(Pill(tone: .back)).disabled(isRunning).help(repeater.isEscaped ? "Each value is written the way an address, a form or JSON asks for" : "Each value goes exactly as you wrote it")
                }
            }
            .fixedSize()
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 12)
        .frame(height: 104)
        .background(Palette.mist, in: .rect(cornerRadius: 26, style: .continuous))
    }

    @ViewBuilder private func results(_ run: Run, of runs: [Run]) -> some View {
        let odd = run.odd, shown = run.results.filter { !onlyOdd || odd.contains($0.id) }
        HStack(spacing: 6) {
            Menu { ForEach(runs) { one in Button("\(one.title.prefix(80)), \(one.date.formatted(date: .abbreviated, time: .shortened))") { repeater.chosen = one.id } } } label: { Text(run.title).truncationMode(.middle).frame(maxWidth: 260) }
                .menuStyle(.button).buttonStyle(Pill()).help("Pick another list that was sent").accessibilityLabel("List that was sent")
            Text("\(run.results.count) of \(run.total). \(run.id == repeater.running ? "Sending" : run.end?.name ?? "Interrupted")").font(.system(size: 12, weight: .semibold)).monospacedDigit().foregroundStyle(Palette.soft).lineLimit(1).frame(maxWidth: .infinity, alignment: .leading)
            Button("Different (\(odd.count))") { withAnimation(.liquid) { onlyOdd.toggle() } }
                .buttonStyle(Pill(tone: onlyOdd ? .dark : .mist)).monospacedDigit().fixedSize().help("Another status, or another size than most").accessibilityAddTraits(onlyOdd ? .isSelected : [])
            Button { withAnimation(.liquid) { hunt.deleteRun(run.id) } } label: { Image(systemName: "trash.fill") }
                .buttonStyle(Pill(isRound: true)).disabled(run.id == repeater.running).help("Delete this list. Its requests stay").accessibilityLabel("Delete this list")
        }
        if shown.isEmpty { Empty(title: run.results.isEmpty ? "No answer yet" : "All the same", text: run.results.isEmpty ? "The answers show here as they come." : "Every answer has the status and about the size of the others.") } else {
            ScrollView { LazyVStack(spacing: 2) { ForEach(shown) { row($0, isOdd: odd.contains($0.id)) } }.padding(.bottom, PocketView.beltSpace) }
        }
    }

    private func row(_ one: Run.Result, isOdd: Bool) -> some View {
        let isOn = one.exchange != nil && one.exchange == hunt.exchange
        return Button { if let id = one.exchange { withAnimation(.liquid) { hunt.exchange = isOn ? nil : id } } } label: {
            HStack(spacing: 12) {
                Circle().fill(isOdd ? Palette.hot : .clear).frame(width: 8, height: 8).accessibilityLabel(isOdd ? "Different" : "").accessibilityHidden(!isOdd)
                Text(one.value).font(.system(size: 13, weight: .medium, design: .monospaced)).lineLimit(1).truncationMode(.middle).frame(maxWidth: .infinity, alignment: .leading)
                if let problem = one.problem { Text(problem).foregroundStyle(Palette.bad).lineLimit(1).frame(maxWidth: 260, alignment: .trailing) } else {
                    Text("\(one.size.formatted()) B").opacity(0.65).lineLimit(1).frame(width: 82, alignment: .trailing)
                    Text("\(one.milliseconds) ms").opacity(0.65).lineLimit(1).frame(width: 70, alignment: .trailing)
                    Text("\(one.status)").fontWeight(.bold).frame(width: 34, alignment: .trailing)
                }
            }
            .font(.system(size: 13, weight: .medium))
            .monospacedDigit()
            .padding(.horizontal, 18)
            .frame(height: 32)
            .foregroundStyle(isOn ? Palette.onInk : Palette.ink)
            .background(isOn ? Palette.ink : .clear, in: .capsule)
            .contentShape(.capsule)
        }
        .buttonStyle(.plain)
        .disabled(one.exchange == nil)
        .accessibilityAddTraits(isOn ? .isSelected : [])
    }
}

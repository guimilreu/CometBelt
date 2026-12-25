import SwiftUI

/// The dark panel: what matters now, the moon that fills as the target is explored, and the day as the tail of a comet.
struct Sky: View {
    let hunt: Hunt
    let isTall: Bool

    var body: some View {
        GeometryReader { space in
            ZStack(alignment: .topLeading) {
                Stars(
                    activity: hunt.timeline.activity,
                    findings: hunt.findings.map { Double(hunt.timeline.index(of: $0.date)) / Double(hunt.timeline.last) },
                    position: Double(hunt.moment) / Double(hunt.timeline.last),
                    explored: hunt.explored,
                    isTall: isTall
                )
                words.foregroundStyle(.white).padding(.horizontal, 36).padding(.top, isTall ? 36 : 22)
                timeline(space.size)
            }
        }
        .background(Palette.panel)
        .clipShape(.rect(cornerRadius: 44, style: .continuous))
    }

    private var words: some View {
        let layout = isTall ? AnyLayout(VStackLayout(alignment: .leading, spacing: 10)) : AnyLayout(HStackLayout(alignment: .center, spacing: 16))
        return layout {
            Text(hunt.title).font(.wide(isTall ? 42 : 24, .black)).tracking(isTall ? -1.2 : -0.5).lineLimit(1).fixedSize()
            Text(hunt.detail).font(.system(size: 15, weight: .medium)).foregroundStyle(.white.opacity(0.65)).lineLimit(1)
            if let past = hunt.past {
                HStack(spacing: 12) {
                    Button { withAnimation(.liquid) { hunt.go(to: hunt.timeline.last) } } label: { Label("Back to now", systemImage: "arrow.clockwise") }
                        .buttonStyle(Pill(tone: .hot))
                    Text("As it was \(past.formatted(.relative(presentation: .named))), at \(past.formatted(date: .omitted, time: .shortened))").font(.system(size: 13, weight: .semibold)).lineLimit(1)
                }
                .transition(.scale(scale: 0.8, anchor: .leading).combined(with: .opacity))
            }
        }
        .frame(height: isTall ? nil : 36)
    }

    private func timeline(_ size: CGSize) -> some View {
        func go(_ x: Double) {
            let grid = Stars.Grid(size), place = (x - grid.left) / grid.width
            withAnimation(.liquid) { hunt.go(to: Int((place * Double(hunt.timeline.last)).rounded())) }
        }
        return MouseArea(onPress: { x, _ in go(x) }, onDrag: { x, _, _ in go(x) })
            .frame(height: isTall ? 160 : 90)
            .frame(maxHeight: .infinity, alignment: .bottom)
            .help("Drag to go back in time")
            .accessibilityElement()
            .accessibilityLabel("Timeline")
            .accessibilityValue(hunt.past?.formatted() ?? "Now")
            .accessibilityAdjustableAction { hunt.go(to: hunt.moment + ($0 == .increment ? 1 : -1)) }
    }
}

struct Stars: View, Animatable {
    let activity: [Double]
    let findings: [Double]
    var position: Double
    var explored: Double
    let isTall: Bool

    private var tailRows: Int { isTall ? 5 : 3 }

    var animatableData: AnimatablePair<Double, Double> {
        get { .init(position, explored) }
        set { (position, explored) = (newValue.first, newValue.second) }
    }

    struct Grid {
        let step = 24.0, columns: Int, rows: Int, left: Double, bottom: Double
        var width: Double { Double(columns - 1) * step }

        init(_ size: CGSize) {
            columns = max(2, Int((size.width - 56) / step) + 1)
            rows = Int((size.height - 56) / step) + 1
            left = (size.width - Double(columns - 1) * step) / 2
            bottom = size.height - 30
        }
    }

    private func level(_ place: Double) -> Double {
        let at = min(1, max(0, place)) * Double(activity.count - 1), index = min(activity.count - 2, Int(at))
        return activity[index] + (activity[index + 1] - activity[index]) * (at - Double(index))
    }

    var body: some View {
        Canvas { context, size in
            let grid = Grid(size), moonRow = 9, moonColumn = grid.columns - 6, moonSize = 3.4
            func dot(_ x: Double, _ y: Double, _ radius: Double, _ color: Color) {
                context.fill(Path(ellipseIn: CGRect(x: x - radius, y: y - radius, width: radius * 2, height: radius * 2)), with: .color(color))
            }
            for column in 0..<grid.columns {
                let place = Double(column) / Double(grid.columns - 1), x = grid.left + Double(column) * grid.step
                let isPast = place <= position + 0.001, height = level(place) * Double(tailRows)
                for row in 0..<grid.rows {
                    let y = grid.bottom - Double(row) * grid.step
                    let across = Double(column - moonColumn), up = Double(row - moonRow)
                    if isTall, hypot(across, up) < moonSize {
                        // A waxing moon: the light comes in from the right.
                        let edge = cos(.pi * explored) * (moonSize * moonSize - up * up).squareRoot(), isLit = across >= edge
                        dot(x, y, isLit ? 8 : 3.4, isLit ? Palette.tail[6] : .white.opacity(0.22))
                    } else if row < tailRows, height - Double(row) > 0.15 {
                        let full = min(1, height - Double(row))
                        // Old work cools down behind the comet. What came after the chosen moment goes dark.
                        let age = exp(-(position - place) * 3.2)
                        dot(x, y, isPast ? 3 + 4.5 * full : 1.4 + 1.6 * full, isPast ? Palette.tail(age * 0.86) : .white.opacity(0.28))
                    } else {
                        dot(x, y, 1.4, .white.opacity(0.18))
                    }
                }
            }
            for place in findings {
                let x = grid.left + (place * Double(grid.columns - 1)).rounded() * grid.step
                dot(x, grid.bottom, 10.5, Palette.panel)
                dot(x, grid.bottom, 8.5, .white)
                dot(x, grid.bottom, 3.5, Palette.panel)
            }
            let x = grid.left + position * grid.width, y = grid.bottom - max(0.6, level(position) * Double(tailRows) - 0.4) * grid.step
            for (radius, opacity) in [(30.0, 0.14), (22, 0.3)] { dot(x, y, radius, Palette.tail[4].opacity(opacity)) }
            dot(x, y, 15, Palette.tail[5])
            dot(x + 2, y, 9.5, Palette.tail[6])
        }
        .accessibilityHidden(true)
    }
}

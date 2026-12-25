import SwiftUI

/// The belt at the bottom. The open pocket bulges out of it, and any pocket can be dragged to another place.
struct Belt: View {
    let hunt: Hunt
    @State private var dragged: Pocket?
    @State private var shift = 0.0
    /// Where the dragged pocket was when the drag began.
    @State private var start: Int?

    static let slot = 104.0, height = 68.0, rise = 20.0, side = 16.0

    var body: some View {
        ZStack(alignment: .topLeading) {
            Leather(bump: center(hunt.pocket), rise: Self.rise)
            ForEach(hunt.belt) { pocket in
                button(pocket)
                    .frame(width: Self.slot, height: Self.height + Self.rise)
                    .offset(x: center(pocket) - Self.slot / 2)
                    .zIndex(pocket == dragged ? 1 : 0)
            }
        }
        .frame(width: Self.slot * Double(hunt.belt.count) + Self.side * 2, height: Self.height + Self.rise)
    }

    private func center(_ pocket: Pocket) -> Double {
        let index = hunt.belt.firstIndex(of: pocket) ?? 0
        return Self.side + (Double(index) + 0.5) * Self.slot + (pocket == dragged ? shift : 0)
    }

    private func button(_ pocket: Pocket) -> some View {
        let isOn = pocket == hunt.pocket
        return VStack(spacing: isOn ? 5 : 3) {
            Image(systemName: pocket.symbol)
                .font(.system(size: 17, weight: .semibold))
                .frame(width: 44, height: isOn ? 44 : 26)
                .foregroundStyle(isOn ? Palette.onHot : .white)
                .background { Circle().fill(Palette.hot).frame(width: 44, height: 44).scaleEffect(isOn ? 1 : 0.2).opacity(isOn ? 1 : 0) }
            Text(pocket.name).font(.system(size: 12, weight: .semibold)).foregroundStyle(.white.opacity(isOn ? 1 : 0.65))
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .bottom)
        .padding(.bottom, 11)
        .overlay {
            MouseArea(onDrag: { _, _, distance in move(pocket, distance) }, onRelease: { hasMoved in
                start = nil
                withAnimation(.liquid) { (dragged, shift) = (nil, 0) }
                if !hasMoved { open(pocket) }
            })
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(pocket.name)
        .accessibilityAddTraits(isOn ? [.isButton, .isSelected] : .isButton)
        .accessibilityAction { open(pocket) }
    }

    private func open(_ pocket: Pocket) { withAnimation(.liquid) { hunt.pocket = pocket } }

    private func move(_ pocket: Pocket, _ distance: Double) {
        guard let now = hunt.belt.firstIndex(of: pocket) else { return }
        let origin = start ?? now
        (start, dragged) = (origin, pocket)
        let target = min(hunt.belt.count - 1, max(0, origin + Int((distance / Self.slot).rounded())))
        if target != now { withAnimation(.liquid) { hunt.move(pocket, to: target) } }
        shift = distance - Double(target - origin) * Self.slot
    }
}

/// Blurring and cutting in the middle of the gradient joins the two shapes with a round seam.
private struct Leather: View, Animatable {
    var bump: Double
    let rise: Double

    var animatableData: Double {
        get { bump }
        set { bump = newValue }
    }

    var body: some View {
        Canvas { context, size in
            context.addFilter(.alphaThreshold(min: 0.5, color: Palette.panel))
            context.addFilter(.blur(radius: 7))
            context.drawLayer { layer in
                layer.fill(Path(roundedRect: CGRect(x: 4, y: rise, width: size.width - 8, height: size.height - rise - 4), cornerRadius: 32), with: .color(.black))
                layer.fill(Path(ellipseIn: CGRect(x: bump - 33, y: 3, width: 66, height: 66)), with: .color(.black))
            }
        }
        .accessibilityHidden(true)
    }
}

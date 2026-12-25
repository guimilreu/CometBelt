// Draws the app icon: a comet with a tail that goes around like a belt.
// Usage: swift scripts/make-icon.swift Resources/AppIcon.icns [docs/icon.png]
import AppKit

func draw(_ pixels: Int) -> Data {
    let context = CGContext(data: nil, width: pixels, height: pixels, bitsPerComponent: 8, bytesPerRow: 0, space: CGColorSpace(name: CGColorSpace.sRGB)!, bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)!
    let k = CGFloat(pixels) / 1024
    context.scaleBy(x: k, y: k)
    func color(_ hex: UInt32, _ alpha: CGFloat = 1) -> CGColor {
        CGColor(red: CGFloat(hex >> 16 & 255) / 255, green: CGFloat(hex >> 8 & 255) / 255, blue: CGFloat(hex & 255) / 255, alpha: alpha)
    }
    let shape = CGPath(roundedRect: CGRect(x: 100, y: 100, width: 824, height: 824), cornerWidth: 186, cornerHeight: 186, transform: nil)
    context.saveGState()
    context.setShadow(offset: CGSize(width: 0, height: -12 * k), blur: 28 * k, color: color(0, 0.32))
    context.addPath(shape)
    context.setFillColor(color(0x15181F))
    context.fillPath()
    context.restoreGState()
    context.addPath(shape)
    context.clip()
    let gradient = CGGradient(colorsSpace: nil, colors: [color(0x353E4C), color(0x15181F)] as CFArray, locations: nil)!
    context.drawLinearGradient(gradient, start: CGPoint(x: 512, y: 924), end: CGPoint(x: 512, y: 100), options: [])

    // The tail comes down from the comet and goes around as a belt, cooler as it gets farther.
    // Small sizes get fewer and bigger dots.
    let count = pixels <= 32 ? 9 : pixels <= 64 ? 13 : 19
    let ramp: [UInt32] = [0x4D7CFF, 0x8B5CF6, 0xBE2864, 0xF03E30, 0xFF6A26, 0xFF8A3D, 0xFFD054]
    let middle = CGPoint(x: 490, y: 488), head = CGPoint(x: middle.x + 205, y: middle.y + 185)
    for index in 0..<count {
        let along = CGFloat(index) / CGFloat(count - 1), angle = -CGFloat.pi * (0.03 + 1.72 * along)
        let center = CGPoint(x: middle.x + 290 * cos(angle), y: middle.y + 262 * sin(angle))
        let radius = (13 + 36 * along) * (count == 19 ? 1 : count == 13 ? 1.2 : 1.35), rim = radius + 11
        guard hypot(center.x - head.x, center.y - head.y) > 104 else { continue }
        context.setFillColor(color(0x20262F))
        context.fillEllipse(in: CGRect(x: center.x - rim, y: center.y - rim, width: rim * 2, height: rim * 2))
        context.setFillColor(color(ramp[min(ramp.count - 1, Int(along * CGFloat(ramp.count)))]))
        context.fillEllipse(in: CGRect(x: center.x - radius, y: center.y - radius, width: radius * 2, height: radius * 2))
    }
    for (radius, hex, alpha) in [(CGFloat(172), UInt32(0xFF8A3D), CGFloat(0.16)), (136, 0xFF8A3D, 0.34), (102, 0xFFD054, 1), (66, 0xFFF6D2, 1)] {
        context.setFillColor(color(hex, alpha))
        context.fillEllipse(in: CGRect(x: head.x - radius, y: head.y - radius, width: radius * 2, height: radius * 2))
    }
    return NSBitmapImageRep(cgImage: context.makeImage()!).representation(using: .png, properties: [:])!
}

let output = URL(fileURLWithPath: CommandLine.arguments[1])
if CommandLine.arguments.count > 2 { try draw(256).write(to: URL(fileURLWithPath: CommandLine.arguments[2])) }
let set = FileManager.default.temporaryDirectory.appending(path: "\(UUID().uuidString).iconset")
try FileManager.default.createDirectory(at: set, withIntermediateDirectories: true)
for size in [16, 32, 128, 256, 512] {
    try draw(size).write(to: set.appending(path: "icon_\(size)x\(size).png"))
    try draw(size * 2).write(to: set.appending(path: "icon_\(size)x\(size)@2x.png"))
}
let tool = Process()
tool.executableURL = URL(fileURLWithPath: "/usr/bin/iconutil")
tool.arguments = ["-c", "icns", set.path, "-o", output.path]
try tool.run()
tool.waitUntilExit()
try FileManager.default.removeItem(at: set)
exit(tool.terminationStatus)

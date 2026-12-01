// Generates Resources/AppIcon.icns. Run: swift tools/make-icon.swift
import AppKit

func render(_ px: Int) -> Data {
    let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: px, pixelsHigh: px, bitsPerSample: 8,
                               samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
                               colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
    let ctx = NSGraphicsContext.current!.cgContext
    ctx.scaleBy(x: CGFloat(px) / 1024, y: CGFloat(px) / 1024)

    // Plate
    let plate = NSBezierPath(roundedRect: NSRect(x: 100, y: 100, width: 824, height: 824), xRadius: 185, yRadius: 185)
    NSGradient(starting: NSColor(red: 0.13, green: 0.16, blue: 0.24, alpha: 1),
               ending: NSColor(red: 0.03, green: 0.04, blue: 0.08, alpha: 1))!.draw(in: plate, angle: -90)

    // Three process rows: new (green), running (gray), ended (orange, struck through)
    let rows: [(y: CGFloat, color: NSColor, ended: Bool)] = [
        (662, NSColor(red: 0.20, green: 0.85, blue: 0.40, alpha: 1), false),
        (512, NSColor(red: 0.62, green: 0.66, blue: 0.74, alpha: 1), false),
        (362, NSColor(red: 1.00, green: 0.62, blue: 0.15, alpha: 1), true),
    ]
    for r in rows {
        r.color.setFill()
        NSBezierPath(ovalIn: NSRect(x: 250, y: r.y - 35, width: 70, height: 70)).fill()
        NSBezierPath(roundedRect: NSRect(x: 350, y: r.y - 35, width: 424, height: 70), xRadius: 35, yRadius: 35).fill()
        if r.ended {
            NSColor(red: 0.04, green: 0.05, blue: 0.09, alpha: 1).setFill()
            NSBezierPath(roundedRect: NSRect(x: 230, y: r.y - 6, width: 564, height: 12), xRadius: 6, yRadius: 6).fill()
        }
    }
    NSGraphicsContext.restoreGraphicsState()
    return rep.representation(using: .png, properties: [:])!
}

let set = "AppIcon.iconset"
try? FileManager.default.removeItem(atPath: set)
try! FileManager.default.createDirectory(atPath: set, withIntermediateDirectories: true)
for base in [16, 32, 128, 256, 512] {
    try! render(base).write(to: URL(fileURLWithPath: "\(set)/icon_\(base)x\(base).png"))
    try! render(base * 2).write(to: URL(fileURLWithPath: "\(set)/icon_\(base)x\(base)@2x.png"))
}
let p = Process()
p.executableURL = URL(fileURLWithPath: "/usr/bin/iconutil")
p.arguments = ["-c", "icns", set, "-o", "Resources/AppIcon.icns"]
try! p.run(); p.waitUntilExit()
try? FileManager.default.removeItem(atPath: set)
print("Resources/AppIcon.icns", p.terminationStatus == 0 ? "ok" : "FAILED")

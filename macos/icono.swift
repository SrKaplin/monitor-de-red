// Dibuja el ícono de Monitor de Red (1024×1024) → macos/icono-1024.png
import Cocoa
let S: CGFloat = 1024
let img = NSImage(size: NSSize(width: S, height: S))
img.lockFocus()
let ctx = NSGraphicsContext.current!.cgContext
// fondo redondeado con degradado
let r = CGRect(x: 100, y: 100, width: 824, height: 824)
let path = CGPath(roundedRect: r, cornerWidth: 185, cornerHeight: 185, transform: nil)
ctx.addPath(path); ctx.clip()
let cs = CGColorSpaceCreateDeviceRGB()
let grad = CGGradient(colorsSpace: cs, colors: [NSColor(red: 0.09, green: 0.13, blue: 0.24, alpha: 1).cgColor,
                                                NSColor(red: 0.03, green: 0.04, blue: 0.07, alpha: 1).cgColor] as CFArray, locations: [0, 1])!
ctx.drawLinearGradient(grad, start: CGPoint(x: 200, y: 924), end: CGPoint(x: 824, y: 100), options: [])
// línea de latencia
let colores: [NSColor] = [NSColor(red: 0.13, green: 0.77, blue: 0.37, alpha: 1), NSColor(red: 0.96, green: 0.65, blue: 0.14, alpha: 1),
                          NSColor(red: 0.94, green: 0.27, blue: 0.27, alpha: 1)]
let pts: [CGPoint] = [CGPoint(x: 200, y: 470), CGPoint(x: 320, y: 470), CGPoint(x: 380, y: 600), CGPoint(x: 450, y: 330),
                      CGPoint(x: 520, y: 520), CGPoint(x: 600, y: 470), CGPoint(x: 824, y: 470)]
ctx.setLineWidth(34); ctx.setLineCap(.round); ctx.setLineJoin(.round)
ctx.setStrokeColor(NSColor(red: 0.36, green: 0.55, blue: 1, alpha: 1).cgColor)
ctx.addLines(between: pts); ctx.strokePath()
// tres nodos (semáforo)
let nodos = [CGPoint(x: 300, y: 250), CGPoint(x: 512, y: 250), CGPoint(x: 724, y: 250)]
for (i, p) in nodos.enumerated() {
    ctx.setFillColor(colores[i].withAlphaComponent(0.25).cgColor)
    ctx.fillEllipse(in: CGRect(x: p.x - 70, y: p.y - 70, width: 140, height: 140))
    ctx.setFillColor(colores[i].cgColor)
    ctx.fillEllipse(in: CGRect(x: p.x - 46, y: p.y - 46, width: 92, height: 92))
}
ctx.setStrokeColor(NSColor.white.withAlphaComponent(0.35).cgColor); ctx.setLineWidth(14)
ctx.move(to: CGPoint(x: 370, y: 250)); ctx.addLine(to: CGPoint(x: 442, y: 250))
ctx.move(to: CGPoint(x: 582, y: 250)); ctx.addLine(to: CGPoint(x: 654, y: 250)); ctx.strokePath()
// ondas Wi-Fi arriba
ctx.setStrokeColor(NSColor.white.withAlphaComponent(0.9).cgColor); ctx.setLineWidth(30)
for (k, rad) in [90.0, 160.0].enumerated() {
    ctx.addArc(center: CGPoint(x: 512, y: 640), radius: CGFloat(rad), startAngle: .pi * 0.28, endAngle: .pi * 0.72, clockwise: false)
    ctx.strokePath(); _ = k
}
ctx.setFillColor(NSColor.white.cgColor)
ctx.fillEllipse(in: CGRect(x: 488, y: 650, width: 48, height: 48))
img.unlockFocus()
let rep = NSBitmapImageRep(data: img.tiffRepresentation!)!
let png = rep.representation(using: .png, properties: [:])!
try! png.write(to: URL(fileURLWithPath: CommandLine.arguments[1]))

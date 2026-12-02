import AppKit
import CoreGraphics
import Foundation

let width = 620
let height = 390
let scale = 2
let space = CGColorSpace(name: CGColorSpace.sRGB)!
let cg = CGContext(data: nil, width: width * scale, height: height * scale, bitsPerComponent: 8,
                   bytesPerRow: 0, space: space, bitmapInfo: CGImageAlphaInfo.noneSkipLast.rawValue)!
cg.scaleBy(x: CGFloat(scale), y: CGFloat(scale))

let navy = NSColor(srgbRed: 0.045, green: 0.114, blue: 0.18, alpha: 1)
let teal = NSColor(srgbRed: 0.035, green: 0.30, blue: 0.33, alpha: 1)
let mint = NSColor(srgbRed: 0.55, green: 0.95, blue: 0.83, alpha: 1)
let gradient = CGGradient(colorsSpace: space, colors: [navy.cgColor, teal.cgColor] as CFArray,
                          locations: [0, 1])!
cg.drawLinearGradient(gradient, start: CGPoint(x: 0, y: 0), end: CGPoint(x: 620, y: 390), options: [])

cg.setStrokeColor(mint.withAlphaComponent(0.10).cgColor)
cg.setLineWidth(1)
for inset in stride(from: 0, through: 180, by: 28) {
    let path = CGMutablePath()
    path.move(to: CGPoint(x: 410 + inset, y: 390))
    path.addQuadCurve(to: CGPoint(x: 620, y: 280 - inset), control: CGPoint(x: 550 + inset, y: 350))
    cg.addPath(path)
}
cg.strokePath()

let iconPlate = NSColor(srgbRed: 0.90, green: 0.96, blue: 0.95, alpha: 1)
cg.setFillColor(iconPlate.cgColor)
for x in [80, 380] {
    let card = CGPath(roundedRect: CGRect(x: x, y: 80, width: 160, height: 164),
                      cornerWidth: 18, cornerHeight: 18, transform: nil)
    cg.addPath(card)
    cg.fillPath()
}

NSGraphicsContext.saveGraphicsState()
NSGraphicsContext.current = NSGraphicsContext(cgContext: cg, flipped: false)
func draw(_ text: String, at point: CGPoint, font: NSFont, color: NSColor) {
    (text as NSString).draw(at: point, withAttributes: [.font: font, .foregroundColor: color])
}
draw("SSTP VPN", at: CGPoint(x: 34, y: 303), font: .systemFont(ofSize: 41, weight: .semibold),
     color: .white)
draw("Drag the app to Applications", at: CGPoint(x: 36, y: 277),
     font: .systemFont(ofSize: 16, weight: .medium), color: mint)
NSGraphicsContext.restoreGraphicsState()

let arrow = CGMutablePath()
arrow.move(to: CGPoint(x: 256, y: 176))
arrow.addLine(to: CGPoint(x: 364, y: 176))
arrow.move(to: CGPoint(x: 351, y: 189))
arrow.addLine(to: CGPoint(x: 364, y: 176))
arrow.addLine(to: CGPoint(x: 351, y: 163))
cg.addPath(arrow)
cg.setLineWidth(2.5)
cg.setLineCap(.round)
cg.setLineJoin(.round)
cg.setStrokeColor(mint.cgColor)
cg.strokePath()

let bitmap = NSBitmapImageRep(cgImage: cg.makeImage()!)
bitmap.size = CGSize(width: width, height: height)
try bitmap.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: CommandLine.arguments[1]))

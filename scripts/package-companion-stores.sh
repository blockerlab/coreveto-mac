#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

EXT_DIR="$REPO_ROOT/Extensions/coreguard-companion"
ICON_SRC="$REPO_ROOT/Packaging/AppIcon-1024.png"
OUT_DIR="$REPO_ROOT/dist/stores"

if [[ ! -f "$EXT_DIR/manifest.json" ]]; then
  echo "ERROR: Missing $EXT_DIR/manifest.json" >&2
  exit 1
fi
if [[ ! -f "$ICON_SRC" ]]; then
  echo "ERROR: Missing $ICON_SRC" >&2
  exit 1
fi

PYTHON_BIN="/Library/Developer/CommandLineTools/usr/bin/python3"
if [[ ! -x "$PYTHON_BIN" ]]; then
  PYTHON_BIN="python3"
fi

VERSION="$("$PYTHON_BIN" -c 'import json,sys; print(json.load(open(sys.argv[1]))["version"])' "$EXT_DIR/manifest.json")"
echo "Packaging CoreVeto v${VERSION} for web stores..."

mkdir -p "$OUT_DIR"
rm -rf "$OUT_DIR/coreguard-companion-chromium-"*.zip \
       "$OUT_DIR/coreguard-companion-firefox-"*.zip \
       "$OUT_DIR/coreveto-chromium-v${VERSION}.zip" \
       "$OUT_DIR/coreveto-firefox-v${VERSION}.zip" \
       "$OUT_DIR/store-logo-300x300.png" \
       "$OUT_DIR/store-icon-128x128.png" \
       "$OUT_DIR/screenshot-1280x800.png"

STAGE_ROOT="$(mktemp -d)"
trap 'rm -rf "$STAGE_ROOT"' EXIT

copy_extension_files() {
  local dest="$1"
  mkdir -p "$dest"
  cp "$EXT_DIR/manifest.json" \
     "$EXT_DIR/managed_schema.json" \
     "$EXT_DIR/background.js" \
     "$EXT_DIR/content.js" \
     "$EXT_DIR/picker.js" \
     "$EXT_DIR/popup.html" \
     "$EXT_DIR/popup.css" \
     "$EXT_DIR/popup.js" \
     "$EXT_DIR/options.html" \
     "$EXT_DIR/options.css" \
     "$EXT_DIR/options.js" \
     "$EXT_DIR/blocked.html" \
     "$EXT_DIR/blocked.js" \
     "$dest/"
  cp -R "$EXT_DIR/icons" "$dest/icons"
  cp -R "$EXT_DIR/src" "$dest/src"
  if [[ ! -f "$EXT_DIR/ort/ort.wasm.min.mjs" || ! -f "$EXT_DIR/ort/ort-wasm-simd-threaded.mjs" || ! -f "$EXT_DIR/ort/ort-wasm-simd-threaded.wasm" || ! -f "$EXT_DIR/models/nsfw_vit_tiny_384_int8.onnx" ]]; then
    echo "Bundled visual assets missing; running scripts/fetch-visual-assets.sh..."
    bash "$REPO_ROOT/scripts/fetch-visual-assets.sh"
  fi
  mkdir -p "$dest/ort" "$dest/models"
  cp "$EXT_DIR/ort/ort.wasm.min.mjs" "$EXT_DIR/ort/ort-wasm-simd-threaded.mjs" "$EXT_DIR/ort/ort-wasm-simd-threaded.wasm" "$dest/ort/"
  [[ -f "$EXT_DIR/ort/ORT_LICENSE.txt" ]] && cp "$EXT_DIR/ort/ORT_LICENSE.txt" "$dest/ort/"
  [[ -f "$EXT_DIR/models/PROVENANCE.txt" ]] && cp "$EXT_DIR/models/PROVENANCE.txt" "$dest/models/"
  find "$EXT_DIR/models" -maxdepth 1 -name '*.onnx' -exec cp {} "$dest/models/" \;
  find "$dest" -name '.DS_Store' -delete
}

# 1. Chromium package (Microsoft Edge Add-ons + Chrome Web Store)
CHROME_STAGE="$STAGE_ROOT/chromium"
copy_extension_files "$CHROME_STAGE"
cp "$EXT_DIR/offscreen.html" "$EXT_DIR/offscreen.js" "$CHROME_STAGE/"
"$PYTHON_BIN" - "$CHROME_STAGE/manifest.json" << 'PYEOF'
import json, sys
path = sys.argv[1]
with open(path, "r", encoding="utf-8") as fh:
    m = json.load(fh)
m.pop("browser_specific_settings", None)
m.pop("key", None)
m["background"] = {"service_worker": "background.js", "type": "module"}
with open(path, "w", encoding="utf-8") as fh:
    json.dump(m, fh, indent=2)
    fh.write("\n")
PYEOF
CHROME_ZIP="$OUT_DIR/coreveto-chromium-v${VERSION}.zip"
(cd "$CHROME_STAGE" && zip -q -r -X "$CHROME_ZIP" .)

# 2. Firefox package (Mozilla AMO — Desktop + Android)
FF_STAGE="$STAGE_ROOT/firefox"
copy_extension_files "$FF_STAGE"
rm -f "$FF_STAGE/managed_schema.json"
"$PYTHON_BIN" - "$FF_STAGE/manifest.json" << 'PYEOF'
import json, sys
path = sys.argv[1]
with open(path, "r", encoding="utf-8") as fh:
    m = json.load(fh)
m.pop("key", None)
m.pop("storage", None)
m["permissions"] = [p for p in m.get("permissions", []) if p != "offscreen"]
m["background"] = {"scripts": ["background.js"], "type": "module"}
bss = m.setdefault("browser_specific_settings", {})
gecko = bss.setdefault("gecko", {})
gecko["id"] = "coreveto@blockerlab.com"
gecko["strict_min_version"] = "140.0"
gecko["data_collection_permissions"] = {"required": ["none"]}
bss["gecko_android"] = {"strict_min_version": "142.0"}
with open(path, "w", encoding="utf-8") as fh:
    json.dump(m, fh, indent=2)
    fh.write("\n")
PYEOF
FF_ZIP="$OUT_DIR/coreveto-firefox-v${VERSION}.zip"
(cd "$FF_STAGE" && zip -q -r -X "$FF_ZIP" .)

# 3. Store icon & logo assets
sips -z 300 300 "$ICON_SRC" --out "$OUT_DIR/store-logo-300x300.png" >/dev/null
sips -z 128 128 "$ICON_SRC" --out "$OUT_DIR/store-icon-128x128.png" >/dev/null

# 4. Render 1280x800 24-bit non-alpha RGB PNG screenshot via AppKit/CoreGraphics
SWIFT_SCRIPT="$STAGE_ROOT/render_screenshot.swift"
cat > "$SWIFT_SCRIPT" << 'SWIFTEOF'
import AppKit
import CoreGraphics
import Foundation
import ImageIO
import UniformTypeIdentifiers

let args = CommandLine.arguments
guard args.count >= 3 else {
    fputs("Usage: render_screenshot.swift <icon.png> <out.png>\n", stderr)
    exit(1)
}
let iconURL = URL(fileURLWithPath: args[1])
let outURL = URL(fileURLWithPath: args[2])

let width = 1280
let height = 800
let colorSpace = CGColorSpaceCreateDeviceRGB()
guard let ctx = CGContext(
    data: nil,
    width: width,
    height: height,
    bitsPerComponent: 8,
    bytesPerRow: width * 4,
    space: colorSpace,
    bitmapInfo: CGImageAlphaInfo.noneSkipLast.rawValue
) else {
    fputs("Failed to allocate CGContext\n", stderr)
    exit(1)
}

NSGraphicsContext.saveGraphicsState()
let nsCtx = NSGraphicsContext(cgContext: ctx, flipped: false)
NSGraphicsContext.current = nsCtx

// Background gradient (dark slate -> deep navy)
let gradColors = [
    NSColor(calibratedRed: 0.06, green: 0.09, blue: 0.16, alpha: 1.0).cgColor,
    NSColor(calibratedRed: 0.09, green: 0.14, blue: 0.25, alpha: 1.0).cgColor,
] as CFArray
if let gradient = CGGradient(colorsSpace: colorSpace, colors: gradColors, locations: [0.0, 1.0]) {
    ctx.drawLinearGradient(
        gradient,
        start: CGPoint(x: 0, y: CGFloat(height)),
        end: CGPoint(x: CGFloat(width), y: 0),
        options: []
    )
}

// Subtle accent glow circle behind mockup
ctx.saveGState()
let glowColors = [
    NSColor(calibratedRed: 0.15, green: 0.39, blue: 0.92, alpha: 0.28).cgColor,
    NSColor(calibratedRed: 0.15, green: 0.39, blue: 0.92, alpha: 0.0).cgColor,
] as CFArray
if let glow = CGGradient(colorsSpace: colorSpace, colors: glowColors, locations: [0.0, 1.0]) {
    ctx.drawRadialGradient(
        glow,
        startCenter: CGPoint(x: 960, y: 420),
        startRadius: 20,
        endCenter: CGPoint(x: 960, y: 420),
        endRadius: 340,
        options: []
    )
}
ctx.restoreGState()

// Left column: App icon + title + subtitle + feature pills
if let icon = NSImage(contentsOf: iconURL) {
    let iconRect = NSRect(x: 84, y: 586, width: 92, height: 92)
    let clipPath = NSBezierPath(roundedRect: iconRect, xRadius: 20, yRadius: 20)
    NSGraphicsContext.saveGraphicsState()
    clipPath.addClip()
    icon.draw(in: iconRect)
    NSGraphicsContext.restoreGraphicsState()
}

let brandAttrs: [NSAttributedString.Key: Any] = [
    .font: NSFont.systemFont(ofSize: 48, weight: .bold),
    .foregroundColor: NSColor.white,
]
NSString(string: "CoreVeto").draw(at: NSPoint(x: 84, y: 500), withAttributes: brandAttrs)

let subAttrs: [NSAttributedString.Key: Any] = [
    .font: NSFont.systemFont(ofSize: 22, weight: .medium),
    .foregroundColor: NSColor(calibratedRed: 0.72, green: 0.79, blue: 0.90, alpha: 1.0),
]
NSString(string: "100% local focus, distraction removal & media rules.")
    .draw(at: NSPoint(x: 84, y: 458), withAttributes: subAttrs)

let features = [
    ("Distraction Removal", "Hide YouTube Shorts, Feeds & Social timelines"),
    ("Per-Site Media Rules", "Block images, video, or audio with allow exceptions"),
    ("Element Hiding & Keyword Guard", "Hide CSS elements at load & redirect blocked keywords"),
    ("Zero Telemetry", "Apache 2.0 open source — zero outbound network calls"),
]

var rowY: CGFloat = 368
let titleAttrs: [NSAttributedString.Key: Any] = [
    .font: NSFont.systemFont(ofSize: 19, weight: .semibold),
    .foregroundColor: NSColor.white,
]
let descAttrs: [NSAttributedString.Key: Any] = [
    .font: NSFont.systemFont(ofSize: 15, weight: .regular),
    .foregroundColor: NSColor(calibratedRed: 0.65, green: 0.72, blue: 0.84, alpha: 1.0),
]
for (title, desc) in features {
    let dotRect = NSRect(x: 88, y: rowY + 12, width: 12, height: 12)
    NSColor(calibratedRed: 0.06, green: 0.73, blue: 0.51, alpha: 1.0).setFill()
    NSBezierPath(ovalIn: dotRect).fill()
    NSString(string: title).draw(at: NSPoint(x: 114, y: rowY + 8), withAttributes: titleAttrs)
    NSString(string: desc).draw(at: NSPoint(x: 114, y: rowY - 16), withAttributes: descAttrs)
    rowY -= 72
}

// Right column: stylized extension popup card mockup
let cardRect = NSRect(x: 780, y: 150, width: 416, height: 500)
let cardShadow = NSShadow()
cardShadow.shadowOffset = NSSize(width: 0, height: -18)
cardShadow.shadowBlurRadius = 38
cardShadow.shadowColor = NSColor(calibratedWhite: 0.0, alpha: 0.45)

NSGraphicsContext.saveGraphicsState()
cardShadow.set()
NSColor(calibratedRed: 0.97, green: 0.98, blue: 0.99, alpha: 1.0).setFill()
NSBezierPath(roundedRect: cardRect, xRadius: 20, yRadius: 20).fill()
NSGraphicsContext.restoreGraphicsState()

// Card header bar
let headerRect = NSRect(x: 780, y: 584, width: 416, height: 66)
let headerClip = NSBezierPath(roundedRect: cardRect, xRadius: 20, yRadius: 20)
NSGraphicsContext.saveGraphicsState()
headerClip.addClip()
NSColor(calibratedRed: 0.07, green: 0.09, blue: 0.15, alpha: 1.0).setFill()
headerRect.fill()

// Status dot + header text + badge
NSColor(calibratedRed: 0.06, green: 0.73, blue: 0.51, alpha: 1.0).setFill()
NSBezierPath(ovalIn: NSRect(x: 806, y: 611, width: 12, height: 12)).fill()
NSString(string: "CoreVeto").draw(
    at: NSPoint(x: 828, y: 606),
    withAttributes: [
        .font: NSFont.systemFont(ofSize: 18, weight: .semibold),
        .foregroundColor: NSColor.white,
    ]
)
let badgeRect = NSRect(x: 1084, y: 603, width: 88, height: 26)
NSColor(calibratedRed: 0.02, green: 0.37, blue: 0.27, alpha: 1.0).setFill()
NSBezierPath(roundedRect: badgeRect, xRadius: 13, yRadius: 13).fill()
NSString(string: "Managed").draw(
    at: NSPoint(x: 1101, y: 608),
    withAttributes: [
        .font: NSFont.systemFont(ofSize: 13, weight: .semibold),
        .foregroundColor: NSColor(calibratedRed: 0.82, green: 0.98, blue: 0.90, alpha: 1.0),
    ]
)

// Tabs bar
NSColor.white.setFill()
NSRect(x: 780, y: 534, width: 416, height: 50).fill()
NSColor(calibratedRed: 0.90, green: 0.91, blue: 0.93, alpha: 1.0).setFill()
NSRect(x: 780, y: 534, width: 416, height: 1).fill()
NSColor(calibratedRed: 0.15, green: 0.39, blue: 0.92, alpha: 1.0).setFill()
NSRect(x: 780, y: 534, width: 208, height: 3).fill()
NSString(string: "Status").draw(
    at: NSPoint(x: 860, y: 549),
    withAttributes: [.font: NSFont.systemFont(ofSize: 15, weight: .semibold), .foregroundColor: NSColor.black]
)
NSString(string: "Activity").draw(
    at: NSPoint(x: 1058, y: 549),
    withAttributes: [.font: NSFont.systemFont(ofSize: 15, weight: .semibold), .foregroundColor: NSColor.gray]
)

// 2x2 Stat tiles
let stats: [(String, String, CGFloat, CGFloat)] = [
    ("Block Page", "Standard", 806, 418),
    ("Presets", "9 Active", 996, 418),
    ("Media Rules", "Per-Site", 806, 326),
    ("Activity Log", "Local Only", 996, 326),
]
for (label, value, x, y) in stats {
    let tile = NSRect(x: x, y: y, width: 174, height: 76)
    NSColor.white.setFill()
    let path = NSBezierPath(roundedRect: tile, xRadius: 12, yRadius: 12)
    path.fill()
    NSColor(calibratedRed: 0.89, green: 0.91, blue: 0.93, alpha: 1.0).setStroke()
    path.lineWidth = 1.5
    path.stroke()
    NSString(string: label).draw(
        at: NSPoint(x: x + 14, y: y + 46),
        withAttributes: [.font: NSFont.systemFont(ofSize: 12, weight: .medium), .foregroundColor: NSColor.gray]
    )
    NSString(string: value).draw(
        at: NSPoint(x: x + 14, y: y + 18),
        withAttributes: [.font: NSFont.systemFont(ofSize: 20, weight: .bold), .foregroundColor: NSColor(calibratedRed: 0.07, green: 0.09, blue: 0.15, alpha: 1.0)]
    )
}

// Footer notice inside card
NSString(string: "Rules pushed locally on your device.\nNo analytics, cloud calls, or tracking.").draw(
    in: NSRect(x: 806, y: 248, width: 364, height: 54),
    withAttributes: [
        .font: NSFont.systemFont(ofSize: 14, weight: .regular),
        .foregroundColor: NSColor(calibratedRed: 0.35, green: 0.40, blue: 0.47, alpha: 1.0),
    ]
)

let btnRect = NSRect(x: 806, y: 184, width: 364, height: 44)
NSColor.white.setFill()
let btnPath = NSBezierPath(roundedRect: btnRect, xRadius: 10, yRadius: 10)
btnPath.fill()
NSColor(calibratedRed: 0.82, green: 0.84, blue: 0.87, alpha: 1.0).setStroke()
btnPath.lineWidth = 1.5
btnPath.stroke()
NSString(string: "Resync Policy").draw(
    at: NSPoint(x: 938, y: 196),
    withAttributes: [.font: NSFont.systemFont(ofSize: 15, weight: .semibold), .foregroundColor: NSColor(calibratedRed: 0.07, green: 0.09, blue: 0.15, alpha: 1.0)]
)

NSGraphicsContext.restoreGraphicsState()
NSGraphicsContext.restoreGraphicsState()

guard let cgImage = ctx.makeImage() else {
    fputs("Failed to create CGImage\n", stderr)
    exit(1)
}
guard let dest = CGImageDestinationCreateWithURL(outURL as CFURL, UTType.png.identifier as CFString, 1, nil) else {
    fputs("Failed to create PNG destination\n", stderr)
    exit(1)
}
CGImageDestinationAddImage(dest, cgImage, [kCGImagePropertyHasAlpha: false] as CFDictionary)
guard CGImageDestinationFinalize(dest) else {
    fputs("Failed to finalize PNG\n", stderr)
    exit(1)
}
SWIFTEOF

if [[ -x "/Library/Developer/CommandLineTools/usr/bin/swift" ]]; then
  /Library/Developer/CommandLineTools/usr/bin/swift "$SWIFT_SCRIPT" "$ICON_SRC" "$OUT_DIR/screenshot-1280x800.png"
else
  swift "$SWIFT_SCRIPT" "$ICON_SRC" "$OUT_DIR/screenshot-1280x800.png"
fi

# 5. Verify ZIP archives & image assets
"$PYTHON_BIN" - "$CHROME_ZIP" "$FF_ZIP" << 'PYEOF'
import json, sys, zipfile

for label, zpath, expect_bg_key in [
    ("Chromium", sys.argv[1], "service_worker"),
    ("Firefox", sys.argv[2], "scripts"),
]:
    with zipfile.ZipFile(zpath, "r") as zf:
        names = set(zf.namelist())
        assert "manifest.json" in names, f"{label}: manifest.json missing at ZIP root"
        assert not any(n.endswith(".md") for n in names), f"{label}: unexpected markdown file in ZIP"
        manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
        assert manifest.get("manifest_version") == 3, f"{label}: not MV3"
        assert "key" not in manifest, f"{label}: manifest must not include public key in store ZIP"
        desc = manifest.get("description", "")
        assert 0 < len(desc) <= 132, f"{label}: description length {len(desc)} exceeds 132 chars"
        perms = manifest.get("permissions", [])
        assert "declarativeNetRequestFeedback" not in perms, f"{label}: forbidden declarativeNetRequestFeedback present"
        bg = manifest.get("background", {})
        assert expect_bg_key in bg, f"{label}: missing background.{expect_bg_key}"
        assert bg.get("type") == "module", f"{label}: background.type must be 'module'"
        csp = manifest.get("content_security_policy", {}).get("extension_pages", "")
        assert "'wasm-unsafe-eval'" in csp, f"{label}: CSP missing 'wasm-unsafe-eval'"
        assert not any(n.startswith("tests/") for n in names), f"{label}: tests/ must not be packaged"
        for req_mod in [
            "src/rule-compiler.js",
            "src/cooldown-queue.js",
            "src/native-bridge.js",
            "src/url-utils.js",
            "src/schedule-engine.js",
            "src/keyword-matcher.js",
            "src/platform.js",
            "options.html",
            "options.css",
            "options.js",
            "src/visual/trusted-domains.js",
            "src/visual/lru-cache.js",
            "src/visual/inference-queue.js",
            "src/visual/cascade-engine.js",
            "src/visual/onnx-runtime-adapter.js",
            "src/visual/inference-host.js",
            "ort/ort.wasm.min.mjs",
            "ort/ort-wasm-simd-threaded.mjs",
            "ort/ort-wasm-simd-threaded.wasm",
            "models/nsfw_vit_tiny_384_int8.onnx",
        ]:
            assert req_mod in names, f"{label}: missing module {req_mod}"
        for size, rel in manifest.get("icons", {}).items():
            assert rel in names, f"{label}: icon {size} ({rel}) missing in ZIP"
        for size, rel in manifest.get("action", {}).get("default_icon", {}).items():
            assert rel in names, f"{label}: default_icon {size} ({rel}) missing in ZIP"
        if label == "Firefox":
            assert "storage" not in manifest, "Firefox: storage.managed_schema should be stripped"
            assert "managed_schema.json" not in names, "Firefox: managed_schema.json should be excluded"
            assert "offscreen" not in perms, "Firefox: offscreen permission must be stripped"
            assert "offscreen.html" not in names, "Firefox: offscreen.html must be excluded"
            assert "offscreen.js" not in names, "Firefox: offscreen.js must be excluded"
            gecko = manifest["browser_specific_settings"]["gecko"]
            assert gecko["strict_min_version"] == "140.0", "Firefox: gecko strict_min_version must be 140.0"
            assert manifest["browser_specific_settings"]["gecko_android"]["strict_min_version"] == "142.0", "Firefox: gecko_android strict_min_version must be 142.0"
            assert gecko["data_collection_permissions"]["required"] == ["none"], "Firefox: missing data_collection_permissions"
            assert "gecko_android" in manifest["browser_specific_settings"], "Firefox: missing gecko_android"
        else:
            assert "browser_specific_settings" not in manifest, "Chromium: browser_specific_settings should be stripped"
            assert "offscreen" in perms, "Chromium: offscreen permission required"
            assert "offscreen.html" in names, "Chromium: offscreen.html required"
            assert "offscreen.js" in names, "Chromium: offscreen.js required"
        print(f"  [PASS] {label} ZIP verified: {zpath} ({len(names)} files)")
PYEOF

echo "  Image dimensions:"
for img in "$OUT_DIR/store-logo-300x300.png" "$OUT_DIR/store-icon-128x128.png" "$OUT_DIR/screenshot-1280x800.png"; do
  w="$(sips -g pixelWidth "$img" | awk '/pixelWidth:/{print $2}')"
  h="$(sips -g pixelHeight "$img" | awk '/pixelHeight:/{print $2}')"
  a="$(sips -g hasAlpha "$img" | awk '/hasAlpha:/{print $2}')"
  echo "    • $(basename "$img"): ${w}x${h} (hasAlpha: ${a})"
done

echo ""
echo "Store artifacts ready in $OUT_DIR:"
ls -lh "$OUT_DIR"

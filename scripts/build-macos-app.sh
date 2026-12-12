#!/usr/bin/env bash
set -euo pipefail

VERSION="${VERSION:-0.1.0-dev}"
COMMIT="${COMMIT:-$(git rev-parse --short HEAD 2>/dev/null || echo none)}"
DATE="${DATE:-$(date -u +%Y-%m-%dT%H:%M:%SZ)}"
OUT_DIR="${OUT_DIR:-dist}"
APP_BUNDLE="${OUT_DIR}/pqc-monitor.app"

rm -rf "${APP_BUNDLE}"
mkdir -p "${APP_BUNDLE}/Contents/MacOS" "${APP_BUNDLE}/Contents/Resources"

echo "Building pqc-monitor (macOS desktop app)..."
go build \
  -tags desktop,production \
  -trimpath \
  -ldflags "-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.date=${DATE}" \
  -o "${APP_BUNDLE}/Contents/MacOS/pqc-monitor" \
  ./cmd/pqc-monitor

cat > "${APP_BUNDLE}/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key>
  <string>es</string>
  <key>CFBundleDisplayName</key>
  <string>pqc-monitor</string>
  <key>CFBundleExecutable</key>
  <string>pqc-monitor</string>
  <key>CFBundleIconFile</key>
  <string>AppIcon</string>
  <key>CFBundleIdentifier</key>
  <string>io.pqc-monitor.app</string>
  <key>CFBundleInfoDictionaryVersion</key>
  <string>6.0</string>
  <key>CFBundleName</key>
  <string>pqc-monitor</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>${VERSION}</string>
  <key>CFBundleVersion</key>
  <string>${VERSION}</string>
  <key>LSMinimumSystemVersion</key>
  <string>12.0</string>
  <key>NSHighResolutionCapable</key>
  <true/>
</dict>
</plist>
EOF

# Generate AppIcon.icns from build/appicon.png if available on macOS.
if [[ -f "build/appicon.png" ]] && command -v sips >/dev/null && command -v iconutil >/dev/null; then
  ICONSET="$(mktemp -d)/AppIcon.iconset"
  mkdir -p "${ICONSET}"
  for sz in 16 32 128 256 512; do
    sips -z "${sz}" "${sz}" build/appicon.png --out "${ICONSET}/icon_${sz}x${sz}.png" >/dev/null
    sz2=$((sz * 2))
    sips -z "${sz2}" "${sz2}" build/appicon.png --out "${ICONSET}/icon_${sz}x${sz}@2x.png" >/dev/null
  done
  iconutil -c icns "${ICONSET}" -o "${APP_BUNDLE}/Contents/Resources/AppIcon.icns"
  rm -rf "$(dirname "${ICONSET}")"
fi

# Firma del bundle. Sin identidad de Apple se usa firma ad-hoc (gratis): deja la firma
# del bundle válida y evita el diálogo "pqc-monitor.app está dañado" de Gatekeeper.
# Para notarizar hace falta Developer ID: SIGN_IDENTITY="Developer ID Application: ...".
SIGN_IDENTITY="${SIGN_IDENTITY:--}"
if [[ "${SIGN_IDENTITY}" == "-" ]]; then
  echo "Firmando bundle con firma ad-hoc (sin coste)..."
  codesign --force --deep --sign - --identifier io.pqc-monitor.app "${APP_BUNDLE}"
else
  echo "Firmando bundle con identidad: ${SIGN_IDENTITY}"
  codesign --force --deep --options runtime --timestamp \
    --sign "${SIGN_IDENTITY}" --identifier io.pqc-monitor.app "${APP_BUNDLE}"
fi
codesign -v --deep --strict "${APP_BUNDLE}"

echo "Built ${APP_BUNDLE}"

#!/bin/bash
# Compila "Monitor de Red.app" (una vez, o cuando cambie macos/main.swift).
cd "$(dirname "$0")" || exit 1
ROOT="$PWD"
APP="$ROOT/Monitor de Red.app"

pause() { [ -t 0 ] && { echo ""; read -n 1 -s -r -p "Presiona una tecla para cerrar…"; echo ""; }; }

echo "== Monitor de Red · compilando la app =="

if ! xcode-select -p >/dev/null 2>&1 || ! command -v swiftc >/dev/null 2>&1; then
  echo ""
  echo "Faltan las herramientas de desarrollo de Apple (Command Line Tools)."
  echo "Se abrirá el instalador; cuando termine, vuelve a abrir este archivo."
  xcode-select --install 2>/dev/null
  pause; exit 1
fi

osascript -e 'tell application id "io.github.srkaplin.monitorred" to quit' >/dev/null 2>&1
sleep 1

rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"

echo "→ Compilando…"
if ! swiftc -O -target "$(uname -m)-apple-macos12.0" \
      -o "$APP/Contents/MacOS/MonitorDeRed" macos/main.swift \
      -framework Cocoa -framework WebKit -framework UserNotifications; then
  echo ""; echo "✕ Error al compilar. Copia lo de arriba y pásaselo a Claude."
  pause; exit 1
fi

echo "→ Ícono…"
if [ ! -f macos/icono-1024.png ]; then
  swift macos/icono.swift macos/icono-1024.png || { echo "✕ No se pudo dibujar el ícono"; pause; exit 1; }
fi
SET="$ROOT/macos/AppIcon.iconset"; rm -rf "$SET"; mkdir -p "$SET"
for s in 16 32 128 256 512; do
  sips -z $s $s macos/icono-1024.png --out "$SET/icon_${s}x${s}.png" >/dev/null
  sips -z $((s*2)) $((s*2)) macos/icono-1024.png --out "$SET/icon_${s}x${s}@2x.png" >/dev/null
done
iconutil -c icns "$SET" -o "$APP/Contents/Resources/AppIcon.icns"

echo "→ Info.plist…"
ESC_ROOT=$(printf '%s' "$ROOT/app" | sed -e 's/&/\&amp;/g' -e 's/[|]/\\|/g')
sed "s|__APPDIR__|$ESC_ROOT|" macos/Info.plist > "$APP/Contents/Info.plist"
printf 'APPL????' > "$APP/Contents/PkgInfo"

echo "→ Firmando (local)…"
codesign --force --deep -s - "$APP" >/dev/null 2>&1

touch "$APP"
echo ""
echo "✓ Listo: Monitor de Red.app"
echo "  Arrástrala al Dock para tenerla a mano."
[ -t 0 ] && open -R "$APP"
pause

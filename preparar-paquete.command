#!/bin/bash
# Arma "Monitor de Red - prueba.zip" para compartir con otras personas, SIN datos personales.
#  - Copia sólo el código (lista fija de archivos). app/data/ nunca entra.
#  - Incluye la app ya compilada (Apple Silicon + Intel) para que no tengan que compilar.
#  - Antes de comprimir revisa que no se cuele nada tuyo: lee tus IPs, dominios, servidores,
#    redes y MAC de TU app/data/ y los busca dentro del paquete. Si encuentra algo, se detiene.
# El resultado queda en la carpeta paquete/ (que no se sube a GitHub).
cd "$(dirname "$0")" || exit 1
ROOT="$PWD"
OUT="$ROOT/paquete"
NOMBRE="Monitor de Red"
VERSION=$(python3 -c 'import json;print(json.load(open("app/version.json"))["version"])')
ZIP="$OUT/$NOMBRE $VERSION - prueba.zip"
pause() { [ -t 0 ] && { echo ""; read -n 1 -s -r -p "Presiona una tecla para cerrar…"; echo ""; }; }
falla() { echo ""; echo "✕ $1"; pause; exit 1; }

echo "== Monitor de Red · paquete para compartir (v$VERSION) =="

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
DEST="$TMP/$NOMBRE"
mkdir -p "$DEST/app/static" "$DEST/macos"

echo "→ Copiando sólo el código…"
cp app/*.py app/version.json "$DEST/app/"                       || falla "No pude copiar app/"
cp app/static/*.html app/static/*.css app/static/*.js "$DEST/app/static/" || falla "No pude copiar app/static/"
cp macos/main.swift macos/Info.plist macos/icono.swift macos/icono-1024.png "$DEST/macos/" || falla "No pude copiar macos/"
cp construir-app.command LEEME.md "$DEST/"
cp compartir/LEEME-PRIMERO.txt "$DEST/LÉEME PRIMERO.txt"         || falla "Falta compartir/LEEME-PRIMERO.txt"

echo "→ Compilando la app (Apple Silicon + Intel)…"
command -v swiftc >/dev/null || falla "Faltan las Command Line Tools (xcode-select --install)."
APP="$DEST/$NOMBRE.app"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
for arch in arm64 x86_64; do
  swiftc -O -target "$arch-apple-macos12.0" -o "$TMP/bin-$arch" macos/main.swift \
    -framework Cocoa -framework WebKit -framework UserNotifications || falla "Error al compilar ($arch)."
done
lipo -create "$TMP/bin-arm64" "$TMP/bin-x86_64" -output "$APP/Contents/MacOS/MonitorDeRed"
SET="$TMP/AppIcon.iconset"; mkdir -p "$SET"
for s in 16 32 128 256 512; do
  sips -z $s $s macos/icono-1024.png --out "$SET/icon_${s}x${s}.png" >/dev/null
  sips -z $((s*2)) $((s*2)) macos/icono-1024.png --out "$SET/icon_${s}x${s}@2x.png" >/dev/null
done
iconutil -c icns "$SET" -o "$APP/Contents/Resources/AppIcon.icns"
# Sin ruta de esta Mac: la app busca la carpeta app/ junto a ella.
sed "s|<string>__APPDIR__</string>|<string></string>|" macos/Info.plist > "$APP/Contents/Info.plist"
printf 'APPL????' > "$APP/Contents/PkgInfo"
codesign --force --deep -s - "$APP" >/dev/null 2>&1

echo "→ Revisando que no vaya nada personal…"
# Basura que nunca debe ir
BASURA=$(find "$TMP" \( -name data -o -name "*.db*" -o -name "__pycache__" -o -name "*.pyc" -o -name ".git" \
                       -o -name ".DS_Store" -o -name "servidores.json" -o -name "config.json" -o -name "dominios*.json" \
                       -o -name "routers.json" -o -name "*.bak*" \) -print)
[ -n "$BASURA" ] && falla "Se coló un archivo de datos:\n$BASURA"
# Lo tuyo, leído en este momento de app/data/ (no se guarda en ningún lado)
python3 - "$ROOT/app/data" "$TMP" "$HOME" <<'PY' || falla "El paquete contiene datos personales (arriba). No se generó el zip."
import json, os, re, sys
data, carpeta, home = sys.argv[1], sys.argv[2], sys.argv[3]
claves = {home, os.path.basename(home)}
def cargar(n):
    try: return json.load(open(os.path.join(data, n)))
    except Exception: return None
def recorrer(x, padre=""):
    if isinstance(x, dict):
        for k, v in x.items():
            if padre == "redes": claves.update([k, str(v)])     # MAC del router y nombre de la red
            recorrer(v, k)
    elif isinstance(x, list):
        for v in x: recorrer(v, padre)
    elif isinstance(x, str) and padre in ("host", "url", "dominio", "usuario", "user", "llave", "ruta",
                                          "ruta_destino", "ip", "nombre", "mac", "rutas", "archivos"):
        claves.add(x)
for n in ("config.json", "servidores.json", "dominios.json", "routers.json"):
    recorrer(cargar(n))
for u in list(claves):                                    # de una URL, su dominio
    m = re.match(r"https?://([^/:]+)", u)
    if m: claves.add(m.group(1))
GENERICOS = {"", "Cloudflare", "Google", "1.1.1.1", "8.8.8.8", "https://www.google.com/", "www.google.com",
             "Google (referencia)", "root", "ubuntu", "admin", "Casa", "Oficina", "/", "~"}
claves = {c for c in claves if c not in GENERICOS and len(c) >= 4}
# El dueño del repo de GitHub es público (de ahí se bajan las actualizaciones): no cuenta como dato personal.
m = re.search(r'REPO\s*=\s*"([^/"]+)/', open(os.path.join(os.path.dirname(data), "actualizar.py")).read())
dueno = re.compile(re.escape(m.group(1)), re.I) if m else None
hallados = []
for raiz, _, archivos in os.walk(carpeta):
    for a in archivos:
        p = os.path.join(raiz, a)
        try: txt = open(p, "rb").read().decode("utf-8", "ignore")
        except Exception: continue
        if dueno: txt = dueno.sub("", txt)
        for c in claves:
            if c in txt: hallados.append(f"  {os.path.relpath(p, carpeta)}  ←  «{c}»")
print(f"  revisé {len(claves)} datos tuyos en el paquete")
if hallados:
    print("\n".join(sorted(set(hallados)))); sys.exit(1)
PY

echo "→ Comprimiendo…"
mkdir -p "$OUT"; rm -f "$ZIP"
ditto -c -k --norsrc --keepParent "$DEST" "$ZIP" || falla "No pude crear el zip."

echo ""
echo "✓ Listo: paquete/$(basename "$ZIP")  ($(du -h "$ZIP" | cut -f1))"
echo "  Mándalo por WhatsApp, AirDrop o correo. Dentro de la carpeta va «LÉEME PRIMERO.txt» con los pasos."
[ -t 0 ] && open -R "$ZIP"
pause

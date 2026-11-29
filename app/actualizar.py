"""Monitor de Red — actualizaciones desde GitHub (repo público SrKaplin/monitor-de-red).

- La versión instalada y las novedades viven en app/version.json (fuente única).
- Revisa al arrancar y cada 6 h leyendo app/version.json de la rama master.
- Instalar = bajar el .tar.gz de la etiqueta vX.Y.Z, reemplazar el código y reiniciar el motor.
  NUNCA toca app/data/ (redes, servidores, historial) ni la contraseña del router (Llavero).
- Si la versión nueva cambió la app nativa (carpeta macos/), avisa que hay que correr construir-app.command.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import time

REPO = "SrKaplin/monitor-de-red"
URL_VERSION = f"https://raw.githubusercontent.com/{REPO}/master/app/version.json"
URL_TAR = "https://codeload.github.com/" + REPO + "/tar.gz/refs/tags/v{v}"
CADA_S = 6 * 3600

APP_DIR = os.path.dirname(os.path.abspath(__file__))
RAIZ = os.path.dirname(APP_DIR)
PROTEGIDOS = ("app/data", "Monitor de Red.app", ".git")      # jamás se tocan

log = print
avisar = None
DATA = None
LOCK = threading.Lock()
EST = {"disponible": False, "nueva": None, "novedades": [], "estado": "idle", "error": None,
       "revisado_ts": None, "reconstruir": False}


def leer_local():
    try:
        with open(os.path.join(APP_DIR, "version.json")) as f:
            return json.load(f)
    except Exception:
        return {"version": "0.0.0", "novedades": []}


INFO = leer_local()
VERSION = INFO.get("version", "0.0.0")


def tupla(v):
    return tuple(int(x) for x in re.findall(r"\d+", str(v))[:3]) or (0,)


def curl(args, timeout):
    return subprocess.run(["/usr/bin/curl", "-sSfL", "--max-time", str(timeout), "-A", "MonitorDeRed/" + VERSION] + args,
                          capture_output=True, timeout=timeout + 5)


def _ruta_marca():
    return os.path.join(DATA, "actualizacion.json")


def _marca():
    try:
        with open(_ruta_marca()) as f:
            return json.load(f)
    except Exception:
        return {}


def _marcar(**kw):
    m = _marca()
    m.update(kw)
    try:
        with open(_ruta_marca(), "w") as f:
            json.dump(m, f)
    except Exception:
        pass


def _ya_avisada():
    return _marca().get("avisada")


def _marcar_avisada(v):
    _marcar(avisada=v)


def revisar():
    """Consulta GitHub. Devuelve el estado (también queda en EST)."""
    try:
        r = curl(["-H", "Cache-Control: no-cache", URL_VERSION + f"?t={int(time.time())}"], 15)
        if r.returncode != 0:
            raise RuntimeError(r.stderr.decode("utf-8", "replace").strip()[:160] or "sin respuesta")
        remota = json.loads(r.stdout)
        nueva = str(remota.get("version") or "")
        with LOCK:
            EST["revisado_ts"] = time.time()
            if EST["estado"] == "error":
                EST.update(estado="idle", error=None)
            if nueva and tupla(nueva) > tupla(VERSION):
                EST.update(disponible=True, nueva=nueva,
                           novedades=[n for n in remota.get("novedades", []) if tupla(n.get("version")) > tupla(VERSION)])
            else:
                EST.update(disponible=False, nueva=None, novedades=[])
        if EST["disponible"] and _ya_avisada() != nueva and avisar:
            avisar("Hay una versión nueva del Monitor de Red",
                   f"Versión {nueva} lista para instalar (tienes la {VERSION}). Ábrela y pulsa «Actualizar».")
            _marcar_avisada(nueva)
    except Exception as e:
        log("actualizar: no pude revisar:", e)
        with LOCK:
            EST["revisado_ts"] = time.time()
    return estado()


def estado():
    with LOCK:
        return dict(EST, actual=VERSION)


def _seguro(nombre):
    return not (nombre.startswith("/") or ".." in nombre.split("/"))


def _md5_dir(d):
    import hashlib
    h = hashlib.md5()
    for base, _, files in sorted(os.walk(d)):
        for f in sorted(files):
            if f.endswith(".png") or "iconset" in base:
                continue
            with open(os.path.join(base, f), "rb") as fh:
                h.update(f.encode() + fh.read())
    return h.hexdigest()


def instalar(reiniciar):
    with LOCK:
        if EST["estado"] in ("descargando", "reiniciando"):
            return
        v = EST.get("nueva")
        if not v:
            return
        EST.update(estado="descargando", error=None)
    tmp = tempfile.mkdtemp(prefix="mdr-act-")
    try:
        tgz = os.path.join(tmp, "v.tar.gz")
        r = curl(["-o", tgz, URL_TAR.format(v=v)], 120)
        if r.returncode != 0:
            raise RuntimeError("no pude descargar la versión " + v)
        dest = os.path.join(tmp, "x")
        os.makedirs(dest)
        with tarfile.open(tgz) as t:
            miembros = [m for m in t.getmembers() if _seguro(m.name) and (m.isfile() or m.isdir())]
            t.extractall(dest, members=miembros)
        sub = [d for d in os.listdir(dest) if os.path.isdir(os.path.join(dest, d))]
        if len(sub) != 1:
            raise RuntimeError("el paquete descargado no tiene la forma esperada")
        nuevo = os.path.join(dest, sub[0])
        if not os.path.isfile(os.path.join(nuevo, "app", "server.py")):
            raise RuntimeError("el paquete descargado no trae app/server.py")
        nv = json.load(open(os.path.join(nuevo, "app", "version.json"))).get("version")
        if str(nv) != v:
            raise RuntimeError(f"el paquete dice ser la versión {nv}, esperaba {v}")

        macos_antes = _md5_dir(os.path.join(RAIZ, "macos")) if os.path.isdir(os.path.join(RAIZ, "macos")) else None

        # 1) copiar todo lo nuevo
        nuevos = set()
        for base, dirs, files in os.walk(nuevo):
            rel_base = os.path.relpath(base, nuevo)
            for f in files:
                rel = os.path.normpath(os.path.join(rel_base, f))
                if any(rel == p or rel.startswith(p + "/") for p in PROTEGIDOS):
                    continue
                nuevos.add(rel)
                destino = os.path.join(RAIZ, rel)
                os.makedirs(os.path.dirname(destino), exist_ok=True)
                shutil.copy2(os.path.join(base, f), destino + ".nuevo")
                os.replace(destino + ".nuevo", destino)
        # 2) quitar código viejo de app/ que ya no existe en la versión nueva
        for base, dirs, files in os.walk(APP_DIR):
            rel_base = os.path.relpath(base, RAIZ)
            if rel_base.startswith("app/data") or "__pycache__" in rel_base:
                continue
            for f in files:
                rel = os.path.normpath(os.path.join(rel_base, f))
                if rel not in nuevos and not f.endswith(".pyc"):
                    os.remove(os.path.join(RAIZ, rel))

        reconstruir = macos_antes is not None and _md5_dir(os.path.join(RAIZ, "macos")) != macos_antes
        log(f"actualizar: instalada la versión {v}" + (" (cambió la app nativa)" if reconstruir else ""))
        _marcar(instalada=v, reconstruir=bool(reconstruir or _marca().get("reconstruir")), mostrar=True)
        with LOCK:
            EST.update(estado="reiniciando", reconstruir=reconstruir)
        threading.Timer(1.5, reiniciar).start()
    except Exception as e:
        log("actualizar: falló:", e)
        with LOCK:
            EST.update(estado="error", error=str(e)[:200])
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def reiniciar_proceso(limpiar):
    """Reinicia el motor en el MISMO proceso (la app nativa sigue siendo su dueña)."""
    try:
        limpiar()
    finally:
        subprocess.run(["/usr/bin/pkill", "-P", str(os.getpid())], capture_output=True)   # pings, dns-sd, ssh…
        os.execv(sys.executable, [sys.executable] + sys.argv)


def hilo():
    time.sleep(20)
    while True:
        revisar()
        time.sleep(CADA_S)


def iniciar(data_dir, _log, _avisar, limpiar):
    global DATA, log, avisar, _LIMPIAR
    DATA, log, avisar, _LIMPIAR = data_dir, _log, _avisar, limpiar
    m = _marca()
    EST["reconstruir"] = bool(m.get("reconstruir"))
    if m.get("mostrar") and m.get("instalada") == VERSION:
        EST["recien"] = VERSION                     # la interfaz muestra «Actualizado a vX» una vez
        _marcar(mostrar=False)
    threading.Thread(target=hilo, daemon=True).start()


_LIMPIAR = lambda: None


def api_get(ruta, q):
    if ruta == "/api/actualizacion":
        return 200, estado()
    return None


def api_post(ruta, b):
    if ruta == "/api/actualizacion/revisar":
        return 200, revisar()
    if ruta == "/api/actualizacion/instalar":
        if not EST.get("disponible"):
            return 400, {"error": "No hay una versión nueva que instalar."}
        threading.Thread(target=instalar, args=(lambda: reiniciar_proceso(_LIMPIAR),), daemon=True).start()
        return 200, {"ok": True}
    if ruta == "/api/actualizacion/reconstruir":
        cmd = os.path.join(RAIZ, "construir-app.command")
        if not os.path.isfile(cmd):
            return 400, {"error": "No encontré construir-app.command."}
        subprocess.Popen(["/usr/bin/open", "-a", "Terminal", cmd])
        _marcar(reconstruir=False)
        with LOCK:
            EST["reconstruir"] = False
        return 200, {"ok": True}
    return None

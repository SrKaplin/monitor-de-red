"""Monitor de Red — lectura de la lista de clientes del router.

El router sabe el nombre que cada equipo le manda al pedir conexión (DHCP): los iPhone mandan
"iPhone de Fulano", las computadoras su nombre, etc. Con eso se identifican los equipos con MAC privada.

- Por ahora: routers ASUS (AsusWRT, incluidos ZenWiFi/AiMesh) mediante la misma API que usa la app ASUS Router.
- La contraseña se guarda en el Llavero de macOS (servicio "MonitorDeRed-router"), nunca en archivos.
- Si la contraseña falla, NO se reintenta hasta que el usuario la corrija (los ASUS bloquean tras varios fallos).
- La configuración es por red (clave = MAC del router), así que cada red puede tener su propio router.
"""
import base64
import json
import os
import re
import ssl
import subprocess
import threading
import time
import urllib.error
import urllib.request

DATA = RUTA = None
RED = None
log = None
LOCK = threading.Lock()
CFG = {}            # clave_red → {"tipo", "host", "esquema", "usuario", "modelo", "ok_ts", "error", "bloqueado", "clientes"}
CACHE = {}          # clave_red → {"ts", "clientes": {mac: {...}}}
SERVICIO = "MonitorDeRed-router"
UA = "asusrouter-Android-DUTUtil-1.0.0.245"
CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE


# ─────────────────────────────────────────────────────────────────────────────
# Llavero
# ─────────────────────────────────────────────────────────────────────────────
def llavero_guardar(cuenta, pw):
    r = subprocess.run(["/usr/bin/security", "add-generic-password", "-a", cuenta, "-s", SERVICIO,
                        "-l", "Monitor de Red · router", "-U", "-w", pw], capture_output=True, text=True, timeout=15)
    return r.returncode == 0


def llavero_leer(cuenta):
    r = subprocess.run(["/usr/bin/security", "find-generic-password", "-a", cuenta, "-s", SERVICIO, "-w"],
                       capture_output=True, text=True, timeout=15)
    return r.stdout.rstrip("\n") if r.returncode == 0 else None


def llavero_borrar(cuenta):
    subprocess.run(["/usr/bin/security", "delete-generic-password", "-a", cuenta, "-s", SERVICIO],
                   capture_output=True, text=True, timeout=15)


# ─────────────────────────────────────────────────────────────────────────────
# Configuración
# ─────────────────────────────────────────────────────────────────────────────
def cargar():
    global CFG
    try:
        with open(RUTA) as f:
            CFG = json.load(f)
    except FileNotFoundError:
        CFG = {}
    except Exception as e:
        log("routers.json ilegible:", e)
        CFG = {}


def guardar_cfg():
    limpio = {k: {kk: vv for kk, vv in v.items() if kk != "clientes"} for k, v in CFG.items()}
    tmp = RUTA + ".tmp"
    with open(tmp, "w") as f:
        json.dump(limpio, f, ensure_ascii=False, indent=2)
    os.replace(tmp, RUTA)
    os.chmod(RUTA, 0o600)


# ─────────────────────────────────────────────────────────────────────────────
# HTTP
# ─────────────────────────────────────────────────────────────────────────────
def pedir(url, datos=None, cookie=None, referer=None, timeout=8):
    h = {"User-Agent": UA}
    if referer:
        h["Referer"] = referer
    if cookie:
        h["Cookie"] = cookie
    if datos is not None:
        h["Content-Type"] = "application/x-www-form-urlencoded"
    req = urllib.request.Request(url, data=datos.encode() if datos is not None else None, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=CTX if url.startswith("https") else None) as r:
            return r.status, dict(r.headers), r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers or {}), ""


def detectar(host):
    """¿Qué router es? Devuelve {"tipo", "modelo", "esquema"} o None."""
    for esquema, puerto in (("https", ":8443"), ("https", ""), ("http", "")):   # HTTPS primero: la contraseña no viaja en claro
        try:
            code, hdr, body = pedir(f"{esquema}://{host}{puerto}/Main_Login.asp", timeout=4)
        except Exception:
            continue
        modelo = hdr.get("Model_Name") or hdr.get("model_name")
        if modelo or "asus" in body.lower() or "AiHOMEAPILevel" in hdr:
            return {"tipo": "asus", "modelo": modelo or "ASUS", "esquema": esquema + "://" + host + puerto}
        if code:
            return {"tipo": None, "modelo": None, "esquema": esquema + "://" + host + puerto}
    return None


# ─────────────────────────────────────────────────────────────────────────────
# ASUS
# ─────────────────────────────────────────────────────────────────────────────
class ErrorAcceso(Exception):
    pass


def asus_clientes(base, usuario, pw):
    auth = base64.b64encode(f"{usuario}:{pw}".encode()).decode()
    code, hdr, body = pedir(base + "/login.cgi", "login_authorization=" + auth, referer=base + "/Main_Login.asp")
    cookie = None
    for k, v in hdr.items():
        if k.lower() == "set-cookie":
            m = re.search(r"asus_token=([^;]+)", v)
            if m:
                cookie = "asus_token=" + m.group(1)
    if not cookie:
        m = re.search(r'"asus_token"\s*:\s*"([^"]+)"', body)
        if m:
            cookie = "asus_token=" + m.group(1)
    if not cookie:
        est = re.search(r'"error_status"\s*:\s*"?(\d+)', body)
        n = est.group(1) if est else "?"
        if n in ("7", "10"):
            raise ErrorAcceso("El router bloqueó el acceso por demasiados intentos fallidos. Espera unos minutos.")
        raise ErrorAcceso(f"El router rechazó el usuario o la contraseña (código {n}).")
    try:
        _, _, txt = pedir(base + "/appGet.cgi?hook=get_clientlist()%3Bget_allclientlist()", cookie=cookie,
                          referer=base + "/index.asp", timeout=12)
        try:
            j = json.loads(txt)
        except ValueError:
            j = json.loads(re.sub(r",\s*}", "}", txt))
        cl = (j.get("get_clientlist") or {})
        out = {}
        for mac, c in cl.items():
            if not isinstance(c, dict) or ":" not in mac:
                continue
            m = mac.lower()
            wl = str(c.get("isWL", ""))
            out[m] = {
                "nombre": (c.get("nickName") or "").strip() or (c.get("name") or "").strip() or None,
                "nombre_dhcp": (c.get("name") or "").strip() or None,
                "apodo": (c.get("nickName") or "").strip() or None,
                "fabricante": (c.get("vendor") or "").strip() or None,
                "ip": c.get("ip"),
                "conexion": {"0": "Cable", "1": "Wi-Fi 2.4 GHz", "2": "Wi-Fi 5 GHz", "3": "Wi-Fi 5 GHz-2",
                             "4": "Wi-Fi 6 GHz"}.get(wl, None),
                "rssi": int(c["rssi"]) if str(c.get("rssi", "")).lstrip("-").isdigit() and c.get("rssi") not in ("0", 0) else None,
                "velocidad_tx": c.get("curTx") or None, "velocidad_rx": c.get("curRx") or None,
                "conectado": c.get("wlConnectTime") or None,
                "en_linea": str(c.get("isOnline", "1")) == "1",
                "tipo_asus": c.get("type"),
                "nodo": c.get("amesh_papMac") or None,
            }
        return out
    finally:
        try:
            pedir(base + "/Logout.asp", cookie=cookie, timeout=4)
        except Exception:
            pass


# ─────────────────────────────────────────────────────────────────────────────
# Uso desde el escaneo
# ─────────────────────────────────────────────────────────────────────────────
def clientes_red_actual(maximo_s=240):
    """Clientes del router de la red actual (con caché). Devuelve {} si no está configurado o falla."""
    clave = RED.get("clave")
    c = CFG.get(clave or "")
    if not c or c.get("bloqueado"):
        return {}
    ca = CACHE.get(clave)
    if ca and time.time() - ca["ts"] < maximo_s:
        return ca["clientes"]
    pw = llavero_leer(clave)
    if not pw:
        c["error"] = "No encontré la contraseña en el Llavero."
        return {}
    try:
        cl = asus_clientes(c["esquema"], c["usuario"], pw)
        CACHE[clave] = {"ts": time.time(), "clientes": cl}
        with LOCK:
            c.update(ok_ts=time.time(), error=None, total=len(cl))
            guardar_cfg()
        return cl
    except ErrorAcceso as e:
        with LOCK:
            c.update(error=str(e), bloqueado=True)
            guardar_cfg()
        log("router:", e)
        return {}
    except Exception as e:
        with LOCK:
            c["error"] = f"No pude leer el router: {e}"
        log("router:", e)
        return {}


def iniciar(data_dir, red, _log):
    global DATA, RUTA, RED, log
    DATA, RED, log = data_dir, red, _log
    RUTA = os.path.join(data_dir, "routers.json")
    cargar()


def estado():
    clave = RED.get("clave")
    c = dict(CFG.get(clave or "") or {})
    c.pop("clientes", None)
    return {"configurado": bool(c), "router": c, "gateway": RED.get("gateway"), "red": RED.get("nombre")}


def api_get(ruta, q):
    if ruta == "/api/router":
        e = estado()
        if not e["configurado"] and RED.get("gateway"):
            e["detectado"] = detectar(RED["gateway"])
        return 200, e
    return None


def api_post(ruta, b):
    if ruta == "/api/router/conectar":
        clave = RED.get("clave")
        gw = RED.get("gateway")
        if not clave or not gw:
            return 400, {"error": "No estás conectado a una red."}
        usuario = str(b.get("usuario") or "").strip()
        pw = str(b.get("contrasena") or "")
        if not usuario or not pw:
            return 400, {"error": "Escribe el usuario y la contraseña de administrador del router."}
        d = detectar(gw)
        if not d or d.get("tipo") != "asus":
            return 400, {"error": "Por ahora sólo sé leer routers ASUS, y este no lo parece."}
        try:
            cl = asus_clientes(d["esquema"], usuario, pw)
        except ErrorAcceso as e:
            return 400, {"error": str(e)}
        except Exception as e:
            return 400, {"error": f"No pude conectarme al router: {e}"}
        if not llavero_guardar(clave, pw):
            return 500, {"error": "Entré al router, pero no pude guardar la contraseña en el Llavero."}
        with LOCK:
            CFG[clave] = {"tipo": "asus", "host": gw, "esquema": d["esquema"], "usuario": usuario,
                          "modelo": d.get("modelo"), "ok_ts": time.time(), "error": None, "bloqueado": False,
                          "total": len(cl)}
            CACHE[clave] = {"ts": time.time(), "clientes": cl}
            guardar_cfg()
        nombrados = sum(1 for x in cl.values() if x.get("nombre"))
        return 200, {"ok": True, "clientes": len(cl), "con_nombre": nombrados}
    if ruta == "/api/router/olvidar":
        clave = RED.get("clave")
        llavero_borrar(clave or "")
        with LOCK:
            CFG.pop(clave or "", None)
            CACHE.pop(clave or "", None)
            guardar_cfg()
        return 200, {"ok": True}
    return None

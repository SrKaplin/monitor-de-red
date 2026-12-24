"""Monitor de Red — dominios bloqueados por spam (pestaña Servidores, servidores con cPanel/WHM).

Usa la función de WHM «Filter Incoming Emails by Domain»: el servidor rechaza los correos cuyo remitente (From)
es de un dominio bloqueado, antes que cualquier otro filtro. Se maneja con whmapi1:
  list_blocked_incoming_email_domains · block_incoming_email_from_domain · unblock_incoming_email_from_domain

Es la ÚNICA parte de la pestaña Servidores que CAMBIA algo en el servidor, y sólo cuando el usuario pulsa
«Subir al servidor» después de ver los cambios. Con un usuario que no es root hace falta una regla de sudo
limitada a esos tres comandos (la app la muestra).

Lista deseada (la que editas aquí) vs. lista del servidor: subir = agregar lo que falta y quitar lo que sobra.
Datos en app/data/spam.json (por servidor) con bitácora de cada cambio.

Además muestra (sólo lectura) lo que filtra cada capa del correo, con el resumen que deja en
~/.monitor-spam/resumen.json el script de root servidor/resumen-spam.py (cron cada hora):
WHM (rechazos), lista negra de SpamAssassin y filtros de correo por dominio.

«*.dominio» bloquea los subdominios (Exim usa wildlsearch: el dominio solo NO los cubre).
"""
import json
import os
import re
import shlex
import threading
import time

DATA = RUTA = None
servidores = None
log = print
LOCK = threading.Lock()
LEYENDO = set()   # servidores cuyo resumen se está leyendo en segundo plano
EST = {}          # sid → {"local": [...], "remota": [...] | None, "ts", "error", "bitacora": [...]}

WHM = "/usr/local/cpanel/bin/whmapi1"
RE_DOM = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
# Proveedores de correo masivo: bloquearlos dejaría fuera a clientes y proveedores reales.
PROTEGIDOS = {
    "gmail.com", "googlemail.com", "google.com", "hotmail.com", "hotmail.es", "outlook.com", "outlook.es", "live.com",
    "live.com.mx", "msn.com", "yahoo.com", "yahoo.com.mx", "yahoo.es", "ymail.com", "icloud.com", "me.com", "mac.com",
    "aol.com", "proton.me", "protonmail.com", "zoho.com", "gmx.com", "mail.com", "yandex.com", "prodigy.net.mx",
    "infinitummail.com", "telmex.com", "totalplay.com.mx", "izzi.mx", "megacable.com.mx", "amazon.com", "apple.com",
    "microsoft.com", "facebookmail.com", "linkedin.com",
}


# ─────────────────────────────────────────────────────────────────────────────
# Datos
# ─────────────────────────────────────────────────────────────────────────────
def cargar():
    try:
        with open(RUTA) as f:
            EST.update(json.load(f))
    except (FileNotFoundError, ValueError):
        pass


def guardar():
    tmp = RUTA + ".tmp"
    with open(tmp, "w") as f:
        json.dump(EST, f, ensure_ascii=False, indent=1)
    os.replace(tmp, RUTA)
    os.chmod(RUTA, 0o600)


def est(sid):
    return EST.setdefault(sid, {"local": [], "remota": None, "ts": None, "error": None, "bitacora": []})


def anotar(sid, accion, dominios, resultado):
    e = est(sid)
    e["bitacora"].append({"ts": time.time(), "accion": accion, "dominios": dominios, "resultado": resultado})
    e["bitacora"] = e["bitacora"][-300:]


def srv_de(sid):
    return next((s for s in servidores.SERVIDORES if s["id"] == sid), None)


def propios():
    """Tus dominios (pestaña Dominios): nunca se bloquean."""
    try:
        with open(os.path.join(DATA, "dominios.json")) as f:
            d = json.load(f)
        return {str(x.get("dominio") or "").lower() for x in d.get("dominios", [])}
    except (FileNotFoundError, ValueError, AttributeError):
        return set()


def normalizar(d):
    d = str(d or "").strip().lower()
    d = d.split("@")[-1].strip("<>()[]\"' .;,")
    if d.startswith("*."):                 # comodín: bloquea los subdominios
        return "*." + d[2:].lstrip("*.")
    if d.startswith("www."):
        d = d[4:]
    return d


def validar(d):
    """Devuelve (dominio, motivo_de_rechazo)."""
    d = normalizar(d)
    base = d[2:] if d.startswith("*.") else d
    if not base:
        return d, "vacío"
    if not RE_DOM.match(base):
        return d, "no parece un dominio"
    if base in PROTEGIDOS or any(base.endswith("." + p) for p in PROTEGIDOS):
        return d, "es un proveedor de correo masivo: bloquearía a clientes reales"
    mios = propios()
    if base in mios or any(base.endswith("." + m) for m in mios):
        return d, "es uno de tus dominios"
    return d, None


# ─────────────────────────────────────────────────────────────────────────────
# Servidor (whmapi1 por SSH)
# ─────────────────────────────────────────────────────────────────────────────
def regla_sudo(usuario):
    if not usuario or usuario == "root":
        return ""
    return (f"# En el servidor, como root:  visudo -f /etc/sudoers.d/monitor-de-red-spam\n"
            f"# Sólo permite listar, bloquear y desbloquear dominios en «Filter Incoming Emails by Domain».\n"
            f"{usuario} ALL=(root) NOPASSWD: {WHM} --output=json list_blocked_incoming_email_domains, \\\n"
            f"    {WHM} --output=json block_incoming_email_from_domain *, \\\n"
            f"    {WHM} --output=json unblock_incoming_email_from_domain *\n")


def whm(srv, funcion, dominios=()):
    pre = "" if srv.get("usuario") == "root" else "sudo -n "
    args = " ".join("domain=" + shlex.quote(d) for d in dominios)
    script = (f'if [ ! -x {WHM} ]; then echo "@@SIN_CPANEL"; exit 0; fi\n'
              f'{pre}{WHM} --output=json {funcion} {args} 2>&1; echo; echo "@@RC=$?"\n')
    rc, out, err = servidores.ssh(srv, script, timeout=90)
    if "@@SIN_CPANEL" in out:
        raise RuntimeError("Este servidor no tiene cPanel/WHM.")
    if rc != 0 and "@@RC=" not in out:
        raise RuntimeError(servidores.traducir_error(err, rc))
    if re.search(r"a password is required|not allowed to execute|may not run sudo|no tty present", out + err):
        raise PermissionError("Falta el permiso: agrega la regla de sudo que aparece abajo.")
    m = re.search(r"\{.*\}", out, re.S)
    try:
        j = json.loads(m.group(0)) if m else {}
    except ValueError:
        j = {}
    meta = j.get("metadata") or {}
    if str(meta.get("result")) != "1":
        raise RuntimeError(meta.get("reason") or (out.strip()[:200] or "WHM no respondió."))
    return j.get("data") or {}


def leer_remota(sid):
    srv = srv_de(sid)
    if not srv:
        raise KeyError("No existe ese servidor.")
    e = est(sid)
    try:
        data = whm(srv, "list_blocked_incoming_email_domains")
        lst = sorted({normalizar(x.get("domain") if isinstance(x, dict) else x) for x in data.get("domains") or []} - {""})
        try:
            leer_resumen(srv, e)
        except Exception as x:              # el resumen es opcional: no estorba a la lista
            log(f"spam: resumen de {sid}: {x}")
        with LOCK:
            primera = e["remota"] is None
            if not primera:
                # Lo que cambió en el servidor por fuera de la app (WHM, otra Mac, a mano) se adopta en la
                # lista deseada; si no, «Subir» desharía esos cambios.
                antes, ahora = {normalizar(x) for x in e["remota"]}, set(lst)
                e["local"] = sorted((set(e["local"]) | (ahora - antes)) - (antes - ahora))
            e.update(remota=lst, ts=time.time(), error=None, sin_permiso=False)
            if primera and not e["local"]:
                e["local"] = list(lst)          # la primera vez, la lista deseada = la del servidor
            guardar()
        return lst
    except PermissionError as x:
        with LOCK:
            e.update(error=str(x), sin_permiso=True, ts=time.time())
            guardar()
        raise
    except Exception as x:
        with LOCK:
            e.update(error=str(x), ts=time.time())
            guardar()
        raise


RESUMEN = "~/.monitor-spam/resumen.json"


def leer_resumen(srv, e):
    rc, out, err = servidores.ssh(srv, f'cat {RESUMEN} 2>/dev/null || echo "@@SIN_RESUMEN"\n', timeout=40)
    if "@@SIN_RESUMEN" in out:
        r = None
    else:
        m = re.search(r"\{.*\}", out, re.S)
        r = json.loads(m.group(0)) if m else None
    with LOCK:
        e["resumen"], e["resumen_leido"] = r, time.time()


def refrescar_resumen(sid):
    """Al abrir el detalle: si el resumen tiene más de una hora, se vuelve a leer en segundo plano."""
    e, srv = est(sid), srv_de(sid)
    if not srv or e.get("remota") is None or time.time() - (e.get("resumen_leido") or 0) < 3600 or sid in LEYENDO:
        return
    LEYENDO.add(sid)

    def tarea():
        try:
            leer_resumen(srv, e)
            with LOCK:
                guardar()
        except Exception as x:
            log(f"spam: resumen de {sid}: {x}")
        finally:
            LEYENDO.discard(sid)
    threading.Thread(target=tarea, daemon=True).start()


def a_capa1(patron):
    """Patrón de SpamAssassin («*@dominio», «*@*.dominio») → entrada para WHM, o None si no se puede."""
    p = str(patron or "").lower()
    if not p.startswith("*@") or "?" in p or "*" in p[2:].lstrip("*."):
        return None
    d, motivo = validar(p[2:])
    return None if motivo else d


def resumen_vista(e):
    r = e.get("resumen")
    if not r:
        return None
    loc = set(e.get("local") or [])
    capa2 = []
    for x in r.get("capa2") or []:
        d = a_capa1(x.get("entrada"))
        capa2.append({**x, "a_capa1": d, "en_capa1": bool(d and d in loc)})
    return {**r, "capa2": None if r.get("capa2") is None else capa2}


def instalar_resumen(usuario):
    u = usuario if usuario and usuario != "root" else "TU_USUARIO"
    return ("# En el servidor, como root: copia servidor/resumen-spam.py (del repo del Monitor de Red) a\n"
            "#   /usr/local/sbin/resumen-spam.py  (chmod 700) y crea el cron. Sólo lee; no cambia nada.\n"
            f"echo '17 * * * * root /usr/local/sbin/resumen-spam.py --usuario {u} >/dev/null 2>&1' > /etc/cron.d/resumen-spam\n"
            f"/usr/local/sbin/resumen-spam.py --usuario {u}\n")


def pendientes(e):
    if e.get("remota") is None:
        return {"agregar": [], "quitar": []}
    loc, rem = set(e["local"]), set(e["remota"])
    return {"agregar": sorted(loc - rem), "quitar": sorted(rem - loc)}


def subir(sid):
    srv = srv_de(sid)
    e = est(sid)
    leer_remota(sid)                       # partir de lo que el servidor tiene AHORA
    p = pendientes(e)
    hecho = {"agregados": [], "quitados": []}
    for i in range(0, len(p["agregar"]), 40):
        lote = p["agregar"][i:i + 40]
        try:
            whm(srv, "block_incoming_email_from_domain", lote)
            hecho["agregados"] += lote
            anotar(sid, "bloquear", lote, "ok")
        except Exception as x:
            anotar(sid, "bloquear", lote, "error: " + str(x))
            raise
    for i in range(0, len(p["quitar"]), 40):
        lote = p["quitar"][i:i + 40]
        try:
            whm(srv, "unblock_incoming_email_from_domain", lote)
            hecho["quitados"] += lote
            anotar(sid, "desbloquear", lote, "ok")
        except Exception as x:
            anotar(sid, "desbloquear", lote, "error: " + str(x))
            raise
    leer_remota(sid)
    with LOCK:
        guardar()
    return hecho


# ─────────────────────────────────────────────────────────────────────────────
# Encabezados de un correo de spam
# ─────────────────────────────────────────────────────────────────────────────
def analizar(texto):
    """Del encabezado pegado saca los dominios del remitente y la IP que lo entregó."""
    t = re.sub(r"\r?\n[ \t]+", " ", str(texto or "")[:200000])      # une líneas dobladas
    out, vistos = [], set()

    def agregar(dom, de):
        d, motivo = validar(dom)
        if d and d not in vistos:
            vistos.add(d)
            out.append({"dominio": d, "de": de, "rechazo": motivo})

    for campo in ("From", "Return-Path", "Reply-To", "Sender"):
        for m in re.finditer(rf"^{campo}:\s*(.+)$", t, re.M | re.I):
            for correo in re.findall(r"[\w.+\-]+@([\w.\-]+\.[a-z]{2,})", m.group(1), re.I):
                agregar(correo, campo)
    for m in re.finditer(r"smtp\.mailfrom=([^\s;]+)", t, re.I):
        agregar(m.group(1), "SPF (mailfrom)")
    for m in re.finditer(r"header\.d=([^\s;]+)", t, re.I):
        agregar(m.group(1), "DKIM (firma)")
    ip = None
    for m in re.finditer(r"^Received:\s*from\s.*?\[(\d{1,3}(?:\.\d{1,3}){3})\]", t, re.M | re.I):
        x = m.group(1)
        if not re.match(r"^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)", x):
            ip = x               # la última externa en la lista = la primera que tocó un servidor tuyo
    if not out and "@" not in t and "\n" in t:          # una lista simple, uno por línea
        for linea in t.splitlines():
            if linea.strip():
                agregar(linea, "lista")
    return {"dominios": out, "ip": ip}


# ─────────────────────────────────────────────────────────────────────────────
# API
# ─────────────────────────────────────────────────────────────────────────────
def vista(sid):
    srv = srv_de(sid)
    if not srv:
        return None
    e = est(sid)
    return {"local": sorted(e["local"]), "remota": e.get("remota"), "ts": e.get("ts"), "error": e.get("error"),
            "sin_permiso": e.get("sin_permiso"), "pendientes": pendientes(e), "bitacora": e["bitacora"][-30:][::-1],
            "regla": regla_sudo(srv.get("usuario")), "usuario": srv.get("usuario"),
            "resumen": resumen_vista(e), "resumen_leido": e.get("resumen_leido"),
            "instalar_resumen": instalar_resumen(srv.get("usuario"))}


def api_get(ruta, q):
    if ruta == "/api/spam":
        sid = (q.get("id") or [""])[0]
        refrescar_resumen(sid)
        v = vista(sid)
        return (200, v) if v else (404, {"error": "no existe"})
    return None


def api_post(ruta, b):
    sid = str(b.get("id") or "")
    if ruta == "/api/spam/leer":
        try:
            leer_remota(sid)
        except Exception as x:
            return 400, {"error": str(x), **(vista(sid) or {})}
        return 200, vista(sid)
    if ruta == "/api/spam/analizar":
        return 200, analizar(b.get("texto"))
    if ruta == "/api/spam/editar":
        if not srv_de(sid):
            return 404, {"error": "no existe"}
        rechazados, agregados = [], []
        with LOCK:
            e = est(sid)
            loc = set(e["local"])
            for d in (b.get("agregar") or [])[:500]:
                dom, motivo = validar(d)
                if motivo:
                    rechazados.append({"dominio": dom, "motivo": motivo})
                elif dom not in loc:
                    loc.add(dom)
                    agregados.append(dom)
            for d in b.get("quitar") or []:
                loc.discard(normalizar(d))
            e["local"] = sorted(loc)
            guardar()
        return 200, {**vista(sid), "agregados": agregados, "rechazados": rechazados}
    if ruta == "/api/spam/descartar":           # volver la lista deseada a lo que tiene el servidor
        with LOCK:
            e = est(sid)
            if e.get("remota") is not None:
                e["local"] = list(e["remota"])
                guardar()
        return 200, vista(sid)
    if ruta == "/api/spam/subir":
        if not srv_de(sid):
            return 404, {"error": "no existe"}
        try:
            h = subir(sid)
        except Exception as x:
            return 400, {"error": str(x), **(vista(sid) or {})}
        return 200, {**vista(sid), "hecho": h}
    return None


def iniciar(data_dir, _servidores, _log):
    global DATA, RUTA, servidores, log
    DATA, servidores, log = data_dir, _servidores, _log
    RUTA = os.path.join(data_dir, "spam.json")
    cargar()

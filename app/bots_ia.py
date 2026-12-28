"""Monitor de Red — robots de IA que visitan los sitios de un servidor cPanel (pestaña Servidores, sólo lectura).

Lee por SSH el resumen que deja en ~/.monitor-ia/resumen.json el script de root servidor/bots-ia.py
(cron cada hora): por sitio y por día, las páginas que abrieron los robots de IA (por encargo de una
persona, buscadores de IA, entrenamiento) y Google/Bing como referencia, las personas que llegaron desde
una IA, y una revisión diaria de robots.txt / sitemap / datos estructurados. No cambia nada en el servidor.

Al abrir el detalle del servidor, si el resumen tiene más de una hora, se vuelve a leer en segundo plano.
Se guarda en memoria (no en app/data): son datos del servidor, se piden de nuevo al arrancar.
"""
import json
import re
import threading
import time

servidores = None
log = print
LOCK = threading.Lock()
LEYENDO = set()
EST = {}          # sid → {"resumen": dict | None, "leido": ts, "error": str | None}
RESUMEN = "~/.monitor-ia/resumen.json"
VIGENCIA = 3600


def srv_de(sid):
    return next((s for s in servidores.SERVIDORES if s["id"] == sid), None)


def leer(sid):
    srv = srv_de(sid)
    e = EST.setdefault(sid, {"resumen": None, "leido": 0, "error": None})
    try:
        rc, out, err = servidores.ssh(srv, f'cat {RESUMEN} 2>/dev/null || echo "@@SIN_RESUMEN"\n', timeout=60)
        if "@@SIN_RESUMEN" in out:
            r, error = None, None
        else:
            m = re.search(r"\{.*\}", out, re.S)
            r, error = (json.loads(m.group(0)), None) if m else (None, (err or "respuesta vacía").strip()[:200])
    except Exception as x:
        r, error = e.get("resumen"), str(x)[:200]
    with LOCK:
        e.update(resumen=r, leido=time.time(), error=error)


def refrescar(sid, forzar=False):
    e = EST.get(sid) or {}
    if not srv_de(sid) or sid in LEYENDO or (not forzar and time.time() - (e.get("leido") or 0) < VIGENCIA):
        return
    LEYENDO.add(sid)

    def tarea():
        try:
            leer(sid)
        except Exception as x:
            log(f"bots_ia: {sid}: {x}")
        finally:
            LEYENDO.discard(sid)
    threading.Thread(target=tarea, daemon=True).start()


def instalar(usuario):
    u = usuario if usuario and usuario != "root" else "TU_USUARIO"
    return ("# En el servidor, como root: copia servidor/bots-ia.py (del repo del Monitor de Red) a\n"
            "#   /usr/local/sbin/bots-ia.py  (chmod 700) y crea el cron. Sólo lee los registros; no cambia nada.\n"
            f"echo '23 * * * * root nice -n 15 /usr/local/sbin/bots-ia.py --usuario {u} >/dev/null 2>&1' > /etc/cron.d/bots-ia\n"
            f"/usr/local/sbin/bots-ia.py --usuario {u}\n")


def vista(sid):
    srv = srv_de(sid)
    if not srv:
        return None
    e = EST.get(sid) or {}
    return {"resumen": e.get("resumen"), "leido": e.get("leido"), "error": e.get("error"),
            "leyendo": sid in LEYENDO, "instalar": instalar(srv.get("usuario"))}


def api_get(ruta, q):
    if ruta == "/api/bots_ia":
        sid = (q.get("id") or [""])[0]
        refrescar(sid)
        v = vista(sid)
        return (200, v) if v else (404, {"error": "no existe"})
    return None


def api_post(ruta, b):
    if ruta == "/api/bots_ia/leer":
        sid = str(b.get("id") or "")
        if not srv_de(sid):
            return 404, {"error": "no existe"}
        refrescar(sid, forzar=True)
        return 200, {"ok": True}
    return None


def iniciar(_data_dir, _servidores, _log):
    global servidores, log
    servidores, log = _servidores, _log

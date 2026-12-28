#!/usr/bin/env python3
"""Monitor de Red — motor de mediciones y servidor local.

Sin dependencias: sólo la biblioteca estándar de Python y comandos que trae macOS
(ping, traceroute, dig, curl, route, arp, scutil, system_profiler).

Mide la red en tramos (Wi-Fi → router → proveedor → internet → DNS → destinos) para
decir EN QUÉ TRAMO está la falla, guarda el historial en data/monitor.db y sirve la
interfaz en http://127.0.0.1:8790/.
"""
import ipaddress
import json
import os
import random
import re
import socket
import sqlite3
import string
import subprocess
import sys
import threading
import time
import pty
import signal
from collections import deque, Counter
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import servidores      # noqa: E402  pestaña Servidores
import dispositivos    # noqa: E402  pestaña Dispositivos
import routers         # noqa: E402  lista de clientes del router (ASUS)
import actualizar      # noqa: E402  aviso «Hay versión nueva» + instalación desde GitHub
import dominios        # noqa: E402  pestaña Dominios (vencimientos, SSL, sitio arriba)
import spam            # noqa: E402  dominios bloqueados por spam (WHM, pestaña Servidores)
import bots_ia         # noqa: E402  robots de IA en los sitios del servidor (pestaña Servidores)

VERSION = actualizar.VERSION          # fuente única: app/version.json
APP_DIR = os.path.dirname(os.path.abspath(__file__))
STATIC = os.path.join(APP_DIR, "static")
DATA = os.environ.get("MONITOR_DATA") or os.path.join(APP_DIR, "data")
os.makedirs(DATA, exist_ok=True)
CONFIG_PATH = os.path.join(DATA, "config.json")
DB_PATH = os.path.join(DATA, "monitor.db")
ASN_CACHE_PATH = os.path.join(DATA, "asn_cache.json")
PORT = int(os.environ.get("MONITOR_PORT", "8790"))

ENV = dict(os.environ)
ENV["PATH"] = "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin"
ENV["LC_ALL"] = "C"
ENV["LANG"] = "C"


def log(*a):
    print(time.strftime("%Y-%m-%d %H:%M:%S"), *a, flush=True)


# ─────────────────────────────────────────────────────────────────────────────
# Parámetros de referencia: [excelente, bien, regular] → por encima del 3º = mal.
# Para "higher" (señal, velocidad) los umbrales son mínimos.
# ─────────────────────────────────────────────────────────────────────────────
LEVELS = ["Excelente", "Bien", "Regular", "Mal", "Caído"]

REF = {
    "wifi":     {"titulo": "Señal Wi-Fi", "rssi": [-55, -67, -75], "snr": [40, 25, 15]},
    "router":   {"titulo": "Router (tu red local)", "lat": [5, 15, 40], "loss": [0.5, 2, 5], "jit": [6, 15, 30]},
    "isp":      {"titulo": "Proveedor de internet", "lat": [12, 30, 70], "loss": [0.5, 2, 5], "jit": [5, 15, 30]},
    "internet": {"titulo": "Internet", "lat": [25, 50, 100], "loss": [0.5, 1.5, 4], "jit": [5, 15, 30]},
    "dns":      {"titulo": "DNS (traductor de nombres)", "lat": [30, 80, 200], "loss": [0.5, 2, 5]},
    "destino":  {"titulo": "Servidores / VPS", "lat": [80, 150, 250], "loss": [0.5, 1.5, 4], "jit": [10, 25, 50]},
    "web":      {"titulo": "Páginas web (tiempo de respuesta)", "lat": [400, 1000, 2500], "loss": [1, 5, 15]},
    "bajada":   {"titulo": "Velocidad de bajada", "mbps": [100, 25, 10]},
    "subida":   {"titulo": "Velocidad de subida", "mbps": [20, 5, 2]},
}


def grade(v, th, higher=False):
    if v is None:
        return None
    if higher:
        for i, t in enumerate(th):
            if v >= t:
                return i
        return 3
    for i, t in enumerate(th):
        if v < t:
            return i
    return 3


# ─────────────────────────────────────────────────────────────────────────────
# Configuración
# ─────────────────────────────────────────────────────────────────────────────
DEFAULT_CONFIG = {
    "internet": [
        {"nombre": "Cloudflare", "host": "1.1.1.1"},
        {"nombre": "Google", "host": "8.8.8.8"},
    ],
    # Cada usuario agrega sus propios servidores y páginas en Ajustes (se guardan en data/config.json).
    "destinos": [],
    "webs": [
        {"nombre": "Google (referencia)", "url": "https://www.google.com/"},
    ],
    "ruta_destino": "1.1.1.1",
    "redes": {},
}

CFG_LOCK = threading.Lock()


def load_config():
    cfg = json.loads(json.dumps(DEFAULT_CONFIG))
    try:
        with open(CONFIG_PATH) as f:
            saved = json.load(f)
        for k in cfg:
            if k in saved:
                cfg[k] = saved[k]
    except FileNotFoundError:
        pass
    except Exception as e:
        log("config.json ilegible, uso valores por defecto:", e)
    return cfg


def save_config(cfg):
    tmp = CONFIG_PATH + ".tmp"
    with open(tmp, "w") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)
    os.replace(tmp, CONFIG_PATH)


CONFIG = load_config()
if not os.path.exists(CONFIG_PATH):
    save_config(CONFIG)


# ─────────────────────────────────────────────────────────────────────────────
# Base de datos
# ─────────────────────────────────────────────────────────────────────────────
DB_LOCK = threading.Lock()


def db():
    c = sqlite3.connect(DB_PATH, timeout=10, check_same_thread=False)
    c.row_factory = sqlite3.Row
    return c


DBC = db()
with DB_LOCK:
    DBC.executescript("""
    PRAGMA journal_mode=WAL;
    CREATE TABLE IF NOT EXISTS minutos (ts INTEGER, tid TEXT, red TEXT, n INTEGER, perdidos INTEGER,
        prom REAL, minimo REAL, maximo REAL, jit REAL);
    CREATE INDEX IF NOT EXISTS i_min ON minutos(tid, ts);
    CREATE TABLE IF NOT EXISTS incidentes (id INTEGER PRIMARY KEY, inicio REAL, fin REAL, tramo TEXT,
        etiqueta TEXT, red TEXT, nivel INTEGER, peor_perdida REAL, peor_lat REAL, nota TEXT);
    CREATE TABLE IF NOT EXISTS rutas (ts REAL, destino TEXT, red TEXT, datos TEXT);
    CREATE TABLE IF NOT EXISTS velocidad (ts REAL, red TEXT, bajada REAL, subida REAL, ping REAL);
    CREATE TABLE IF NOT EXISTS eventos (ts REAL, tipo TEXT, texto TEXT);
    """)
    DBC.commit()


def db_exec(sql, args=()):
    with DB_LOCK:
        cur = DBC.execute(sql, args)
        DBC.commit()
        return cur.lastrowid


def db_all(sql, args=()):
    with DB_LOCK:
        return [dict(r) for r in DBC.execute(sql, args).fetchall()]


AVISOS = deque(maxlen=50)
AVISO_ID = [0]


def avisar(titulo, texto):
    """Aviso para la interfaz (toast) y la app nativa (notificación de macOS)."""
    AVISO_ID[0] += 1
    AVISOS.append({"id": AVISO_ID[0], "ts": time.time(), "titulo": titulo, "texto": texto})


def evento(tipo, texto):
    log("evento:", tipo, texto)
    db_exec("INSERT INTO eventos VALUES (?,?,?)", (time.time(), tipo, texto))


# ─────────────────────────────────────────────────────────────────────────────
# Utilidades de comandos
# ─────────────────────────────────────────────────────────────────────────────
def run(cmd, timeout=15):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=ENV)
        return r.stdout + r.stderr
    except Exception:
        return ""


def pty_lines(cmd, on_line, stop_ev=None, proc_holder=None):
    """Ejecuta cmd con una terminal virtual (salida línea por línea, sin búfer)."""
    master, slave = pty.openpty()
    try:
        p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=slave, stderr=slave,
                             close_fds=True, env=ENV)
    except Exception:
        os.close(master)
        os.close(slave)
        return None
    os.close(slave)
    if proc_holder is not None:
        proc_holder.append(p)
    buf = b""
    try:
        while not (stop_ev and stop_ev.is_set()):
            try:
                chunk = os.read(master, 4096)
            except OSError:
                break
            if not chunk:
                break
            buf += chunk
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                if on_line(line.decode("utf-8", "replace").strip()) is False:
                    p.kill()
                    break
    finally:
        try:
            os.close(master)
        except OSError:
            pass
        try:
            p.kill()
        except Exception:
            pass
        try:
            p.wait(timeout=3)
        except Exception:
            pass
    return p.returncode


PRIVATE_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16")]
CGNAT = ipaddress.ip_network("100.64.0.0/10")


def is_private(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in n for n in PRIVATE_NETS)


def is_ip(s):
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


# ─────────────────────────────────────────────────────────────────────────────
# Dueños de IPs (Team Cymru, whois por puerto 43)
# ─────────────────────────────────────────────────────────────────────────────
ASN_LOCK = threading.Lock()
try:
    with open(ASN_CACHE_PATH) as f:
        ASN = json.load(f)
except Exception:
    ASN = {}


def nombre_corto(asname):
    n = asname
    if " - " in n:
        n = n.split(" - ", 1)[1]
    n = re.sub(r",\s*[A-Z]{2}$", "", n).strip()
    n = re.sub(r",?\s*(LLC|Inc\.?|L\.L\.C\.|Ltd\.?|S\.A\.(P\.I\.)?( de C\.V\.)?)$", "", n, flags=re.I).strip(" ,")
    return n or asname


def dueños(ips):
    """Devuelve {ip: {"asn":..., "nombre":...}} consultando lo que falte."""
    out = {}
    faltan = []
    with ASN_LOCK:
        for ip in ips:
            if is_private(ip):
                out[ip] = {"asn": "", "nombre": "Red local"}
            elif is_ip(ip) and ipaddress.ip_address(ip) in CGNAT:
                out[ip] = {"asn": "", "nombre": "Red interna del proveedor"}
            elif ip in ASN:
                out[ip] = {"asn": ASN[ip]["asn"], "nombre": nombre_corto(ASN[ip]["nombre"])}
            elif is_ip(ip):
                faltan.append(ip)
    if faltan:
        try:
            s = socket.create_connection(("whois.cymru.com", 43), timeout=8)
            s.sendall(("begin\nverbose\n" + "\n".join(faltan) + "\nend\n").encode())
            data = b""
            while True:
                ch = s.recv(65536)
                if not ch:
                    break
                data += ch
            s.close()
            for line in data.decode("utf-8", "replace").splitlines():
                parts = [p.strip() for p in line.split("|")]
                if len(parts) >= 7 and parts[0].isdigit():
                    info = {"asn": "AS" + parts[0], "nombre": nombre_corto(parts[6])}
                    with ASN_LOCK:
                        ASN[parts[1]] = info
                    out[parts[1]] = info
            with ASN_LOCK:
                with open(ASN_CACHE_PATH, "w") as f:
                    json.dump(ASN, f)
        except Exception as e:
            log("whois cymru falló:", e)
    return out


# ─────────────────────────────────────────────────────────────────────────────
# Objetivos medidos
# ─────────────────────────────────────────────────────────────────────────────
class Objetivo:
    def __init__(self, tid, tramo, etiqueta, host=None, url=None):
        self.tid = tid
        self.tramo = tramo          # router | isp | internet | dns | destino | web | wifi
        self.etiqueta = etiqueta
        self.host = host
        self.url = url
        self.muestras = deque(maxlen=4000)   # [ts, valor|None]
        self.porseq = {}
        self.lock = threading.Lock()
        self.extra = {}

    def limpiar(self):
        with self.lock:
            self.muestras.clear()
            self.porseq.clear()

    def agregar(self, valor, ts=None):
        with self.lock:
            m = [ts or time.time(), valor]
            self.muestras.append(m)
            return m

    def timeout(self, seq):
        m = self.agregar(None)
        with self.lock:
            self.porseq[seq] = m
            if len(self.porseq) > 120:
                for k in sorted(self.porseq)[:60]:
                    self.porseq.pop(k, None)

    def respuesta(self, seq, rtt):
        with self.lock:
            m = self.porseq.pop(seq, None)
            if m is not None and m[1] is None:
                m[1] = rtt      # llegó tarde: no se perdió, sólo fue lenta
                return
        self.agregar(rtt)

    def rango(self, desde, hasta=None):
        with self.lock:
            return [m for m in self.muestras if m[0] >= desde and (hasta is None or m[0] < hasta)]

    def stats(self, ventana, hasta=None):
        ahora = time.time() if hasta is None else hasta
        return calc_stats(self.rango(ahora - ventana, hasta))

    def serie(self, minutos=15, paso=10):
        ahora = time.time()
        ini = ahora - minutos * 60
        ms = self.rango(ini)
        nb = int(minutos * 60 / paso)
        cubos = [[] for _ in range(nb)]
        for ts, v in ms:
            i = int((ts - ini) / paso)
            if 0 <= i < nb:
                cubos[i].append(v)
        out = []
        for i, c in enumerate(cubos):
            if not c:
                out.append(None)
                continue
            ok = [x for x in c if x is not None]
            out.append([round(sum(ok) / len(ok), 1) if ok else None,
                        round(100 * (len(c) - len(ok)) / len(c), 1)])
        return out


def calc_stats(ms):
    n = len(ms)
    if n == 0:
        return None
    v = [m[1] for m in ms if m[1] is not None]
    perdidos = n - len(v)
    st = {"n": n, "perdidos": perdidos, "perdida": round(100.0 * perdidos / n, 1),
          "prom": None, "min": None, "max": None, "jit": None, "ultimo": ms[-1][1]}
    if v:
        st["prom"] = round(sum(v) / len(v), 1)
        st["min"] = round(min(v), 1)
        st["max"] = round(max(v), 1)
        if len(v) > 1:
            st["jit"] = round(sum(abs(v[i] - v[i - 1]) for i in range(1, len(v))) / (len(v) - 1), 1)
        else:
            st["jit"] = 0.0
    return st


OBJ = {}
OBJ_LOCK = threading.Lock()


def obj(tid):
    with OBJ_LOCK:
        return OBJ.get(tid)


# ─────────────────────────────────────────────────────────────────────────────
# Pinger continuo (ping del sistema en una terminal virtual)
# ─────────────────────────────────────────────────────────────────────────────
RE_REPLY = re.compile(r"icmp_seq=(\d+) ttl=\d+ time=([\d.]+) ms")
RE_TIMEOUT = re.compile(r"Request timeout for icmp_seq (\d+)")


class Pinger(threading.Thread):
    def __init__(self, o, intervalo=1.0):
        super().__init__(daemon=True)
        self.o = o
        self.intervalo = intervalo
        self.stop_ev = threading.Event()
        self.procs = []
        self.ultimo_error = 0

    def detener(self):
        self.stop_ev.set()
        for p in self.procs:
            try:
                p.kill()
            except Exception:
                pass

    def linea(self, line):
        if self.stop_ev.is_set():
            return False
        m = RE_REPLY.search(line)
        if m:
            if "DUP" not in line:
                self.o.respuesta(int(m.group(1)), float(m.group(2)))
            return
        m = RE_TIMEOUT.search(line)
        if m:
            if time.time() - self.ultimo_error > 0.9:
                self.o.timeout(int(m.group(1)))
            return
        if "sendto:" in line or "is down" in line or "No route" in line:
            self.ultimo_error = time.time()
            self.o.agregar(None)

    def run(self):
        while not self.stop_ev.is_set():
            host = self.o.host
            if not host:
                self.stop_ev.wait(1)
                continue
            with self.o.lock:
                self.o.porseq.clear()
            self.procs = []
            inicio = time.time()
            pty_lines(["/sbin/ping", "-n", "-i", str(self.intervalo), host], self.linea,
                      self.stop_ev, self.procs)
            if self.stop_ev.is_set():
                break
            # ping terminó solo (sin red / no resuelve): cuenta como pérdida y reintenta
            self.o.agregar(None)
            self.stop_ev.wait(max(0.5, 2 - (time.time() - inicio)))


PINGERS = {}


def asegurar_pinger(o, intervalo=1.0):
    p = PINGERS.get(o.tid)
    if p and p.is_alive():
        return
    p = Pinger(o, intervalo)
    PINGERS[o.tid] = p
    p.start()


def quitar_pinger(tid):
    p = PINGERS.pop(tid, None)
    if p:
        p.detener()


# ─────────────────────────────────────────────────────────────────────────────
# Estado de la red (interfaz, router, IP pública, Wi-Fi)
# ─────────────────────────────────────────────────────────────────────────────
RED = {"conectado": False, "interfaz": None, "tipo": None, "ip_local": None, "gateway": None,
       "gateway_mac": None, "clave": None, "nombre": None, "ip_publica": None, "isp": None, "asn": None,
       "ciudad": None, "dns": [], "wifi": None, "isp_hop": None, "isp_hop_dueño": None,
       "desde": time.time()}
RED_LOCK = threading.Lock()
PUERTOS = {}


def puertos_hw():
    out = run(["/usr/sbin/networksetup", "-listallhardwareports"])
    m = {}
    puerto = None
    for line in out.splitlines():
        if line.startswith("Hardware Port:"):
            puerto = line.split(":", 1)[1].strip()
        elif line.startswith("Device:") and puerto:
            m[line.split(":", 1)[1].strip()] = puerto
    return m


def ruta_default():
    out = run(["/sbin/route", "-n", "get", "default"], timeout=5)
    gw = re.search(r"gateway:\s*(\S+)", out)
    itf = re.search(r"interface:\s*(\S+)", out)
    return (gw.group(1) if gw else None), (itf.group(1) if itf else None)


def mac_de(ip):
    out = run(["/usr/sbin/arp", "-n", ip], timeout=5)
    m = re.search(r" at ([0-9a-f:]{11,17}) ", out)
    return m.group(1) if m else None


def servidores_dns():
    out = run(["/usr/sbin/scutil", "--dns"], timeout=5)
    vistos = []
    for m in re.finditer(r"nameserver\[\d+\]\s*:\s*(\S+)", out):
        if m.group(1) not in vistos:
            vistos.append(m.group(1))
    return vistos[:4]


def info_publica():
    out = run(["/usr/bin/curl", "-s", "--max-time", "8", "https://ipinfo.io/json"], timeout=10)
    try:
        d = json.loads(out)
    except Exception:
        return None
    org = d.get("org") or ""
    asn, isp = "", org
    m = re.match(r"(AS\d+)\s+(.*)", org)
    if m:
        asn, isp = m.group(1), m.group(2)
    isp = re.sub(r",?\s*S\.?A\.?P?\.?I?\.?\s*de\s*C\.?V\.?", "", isp, flags=re.I).strip(" ,")
    return {"ip_publica": d.get("ip"), "isp": isp.title() if isp.isupper() else isp, "asn": asn,
            "ciudad": ", ".join(x for x in (d.get("city"), d.get("country")) if x)}


def leer_wifi():
    out = run(["/usr/sbin/system_profiler", "SPAirPortDataType"], timeout=25)
    i = out.find("Current Network Information:")
    if i < 0:
        return None
    blk = out[i:i + 1500]
    fin = blk.find("Other Local Wi-Fi Networks")
    if fin > 0:
        blk = blk[:fin]
    w = {}
    m = re.search(r"Signal / Noise:\s*(-?\d+) dBm / (-?\d+) dBm", blk)
    if m:
        w["rssi"] = int(m.group(1))
        w["ruido"] = int(m.group(2))
        w["snr"] = w["rssi"] - w["ruido"]
    m = re.search(r"Channel:\s*(.+)", blk)
    if m:
        w["canal"] = m.group(1).strip()
    m = re.search(r"PHY Mode:\s*(.+)", blk)
    if m:
        w["phy"] = m.group(1).strip()
    m = re.search(r"Transmit Rate:\s*(\d+)", blk)
    if m:
        w["tx"] = int(m.group(1))
    m = re.search(r"Security:\s*(.+)", blk)
    if m:
        w["seguridad"] = m.group(1).strip()
    return w or None


def nombre_red(clave, tipo):
    with CFG_LOCK:
        n = CONFIG.get("redes", {}).get(clave or "")
    if n:
        return n
    return "Red " + ("Wi-Fi" if tipo == "Wi-Fi" else (tipo or "")) + " sin nombre"


def descubrir_isp():
    """Primer equipo del proveedor: el primer salto público después del router."""
    hops = []

    def linea(l):
        m = re.match(r"^\s*(\d+)\s+(.*)$", l)
        if not m:
            return
        ips = re.findall(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", m.group(2))
        hops.append((int(m.group(1)), ips[0] if ips else None))
        if len(hops) >= 8:
            return False

    pty_lines(["/usr/sbin/traceroute", "-I", "-n", "-q", "1", "-w", "1", "-m", "8", "1.1.1.1"], linea)
    gw = RED.get("gateway")
    elegido = None
    for n, ip in hops:
        if not ip or ip == gw or n == 1:
            continue
        if not is_private(ip):
            elegido = ip
            break
    o = obj("isp")
    if o:
        if elegido != o.host:
            o.host = elegido
            o.limpiar()
            quitar_pinger("isp")
            if elegido:
                asegurar_pinger(o)
    d = dueños([elegido]).get(elegido) if elegido else None
    with RED_LOCK:
        RED["isp_hop"] = elegido
        RED["isp_hop_dueño"] = d["nombre"] if d else None


class Vigia(threading.Thread):
    """Detecta cambios de red cada 5 s y refresca datos lentos (IP pública, Wi-Fi)."""

    def __init__(self):
        super().__init__(daemon=True)
        self.ult_publica = 0
        self.ult_wifi = 0
        self.ult_isp = 0

    def run(self):
        global PUERTOS
        PUERTOS = puertos_hw()
        while True:
            try:
                self.ciclo()
            except Exception as e:
                log("vigía:", e)
            time.sleep(5)

    def ciclo(self):
        global PUERTOS
        gw, itf = ruta_default()
        ahora = time.time()
        cambio = False
        with RED_LOCK:
            antes = (RED["gateway"], RED["interfaz"])
        if (gw, itf) != antes:
            cambio = True
            if itf and itf not in PUERTOS:
                PUERTOS = puertos_hw()
            tipo = PUERTOS.get(itf or "", "")
            if "Wi-Fi" in tipo or "AirPort" in tipo:
                tipo = "Wi-Fi"
            elif itf and itf.startswith("utun"):
                tipo = "VPN"
            elif itf:
                tipo = "Ethernet" if ("Ethernet" in tipo or "LAN" in tipo or "Thunderbolt" in tipo) else (tipo or "Red")
            ip_local = run(["/usr/sbin/ipconfig", "getifaddr", itf], timeout=5).strip() if itf else None
            mac = None
            if gw and is_ip(gw):
                run(["/sbin/ping", "-c", "1", "-t", "1", gw], timeout=3)
                mac = mac_de(gw)
            clave = mac or gw
            with RED_LOCK:
                RED.update({"conectado": bool(gw), "interfaz": itf, "tipo": tipo if itf else None,
                            "ip_local": ip_local or None, "gateway": gw, "gateway_mac": mac, "clave": clave,
                            "nombre": nombre_red(clave, tipo), "wifi": None, "isp_hop": None,
                            "isp_hop_dueño": None, "desde": ahora, "ip_publica": None, "isp": None})
            if antes != (None, None) or gw:
                evento("red", ("Conectado a " + RED["nombre"] + f" ({tipo}, router {gw})") if gw
                       else "Sin conexión de red")
            r = obj("router")
            if r:
                r.host = gw if gw and is_ip(gw) else None
                r.limpiar()
                quitar_pinger("router")
                if r.host:
                    asegurar_pinger(r)
            i = obj("isp")
            if i:
                i.host = None
                i.limpiar()
                quitar_pinger("isp")
            for o in list(OBJ.values()):
                if o.tramo in ("internet", "destino", "tcp", "dns", "web", "wifi"):
                    o.limpiar()
            self.ult_publica = self.ult_wifi = self.ult_isp = 0
            RUTA.limpiar()
        if not gw:
            return
        if ahora - self.ult_publica > 600:
            self.ult_publica = ahora
            threading.Thread(target=self.publica, daemon=True).start()
        if ahora - self.ult_isp > 900:
            self.ult_isp = ahora
            threading.Thread(target=descubrir_isp, daemon=True).start()
        if RED.get("tipo") == "Wi-Fi" and ahora - self.ult_wifi > 30:
            self.ult_wifi = ahora
            threading.Thread(target=self.wifi, daemon=True).start()
        if cambio:
            with RED_LOCK:
                RED["dns"] = servidores_dns()
            threading.Thread(target=resolver_webs, daemon=True).start()
            RUTA.pedir()

    def publica(self):
        d = info_publica()
        if d:
            with RED_LOCK:
                RED.update(d)

    def wifi(self):
        w = leer_wifi()
        with RED_LOCK:
            RED["wifi"] = w
        o = obj("wifi")
        if o and w and "rssi" in w:
            o.agregar(w["rssi"])


# ─────────────────────────────────────────────────────────────────────────────
# DNS y páginas web
# ─────────────────────────────────────────────────────────────────────────────
def hilo_dns():
    while True:
        o = obj("dns")
        if o and RED.get("conectado"):
            nombre = "x" + "".join(random.choices(string.ascii_lowercase + string.digits, k=12)) + ".google.com"
            out = run(["/usr/bin/dig", "+tries=1", "+time=3", nombre], timeout=6)
            m = re.search(r"Query time: (\d+) msec", out)
            o.agregar(float(m.group(1)) if m else None)
            sm = re.search(r"SERVER: ([^#\s]+)", out)
            if sm:
                o.extra["servidor"] = sm.group(1)
        time.sleep(5)


def sonda_tcp(o):
    """Abre una conexión TCP real. Si tarda ≥ 900 ms es que el primer paquete se perdió y
    el sistema tuvo que reintentarlo (1 s, 2 s…): eso cuenta como paquete perdido."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(3.5)
    t0 = time.time()
    try:
        s.connect((o.host, getattr(o, "puerto", 443)))
        ms_ = (time.time() - t0) * 1000
        o.extra["reintentos"] = o.extra.get("reintentos", 0) + (1 if ms_ >= 900 else 0)
        o.agregar(None if ms_ >= 900 else ms_)
    except Exception:
        o.agregar(None)
    finally:
        s.close()


def hilo_tcp():
    while True:
        t0 = time.time()
        if RED.get("conectado"):
            hs = []
            for o in [x for x in list(OBJ.values()) if x.tramo == "tcp" and x.host]:
                h = threading.Thread(target=sonda_tcp, args=(o,), daemon=True)
                h.start()
                hs.append(h)
            for h in hs:
                h.join(5)
        time.sleep(max(0.5, 3 - (time.time() - t0)))


WEB_IPS = {}


def resolver_webs():
    for o in list(OBJ.values()):
        if o.tramo == "web" and o.url:
            h = urlparse(o.url).hostname
            try:
                WEB_IPS[o.tid] = socket.gethostbyname(h)
            except Exception:
                WEB_IPS.pop(o.tid, None)


def medir_web(o):
    fmt = "%{http_code} %{time_namelookup} %{time_connect} %{time_appconnect} %{time_starttransfer} %{time_total}"
    out = run(["/usr/bin/curl", "-s", "-o", "/dev/null", "--max-time", "15", "-H", "Cache-Control: no-cache",
               "-A", "MonitorDeRed/" + VERSION, "-w", fmt, o.url], timeout=20).strip()
    p = out.split()
    if len(p) < 6:
        o.agregar(None)
        o.extra["ultimo"] = {"error": "sin respuesta", "ts": time.time()}
        return
    code = int(p[0]) if p[0].isdigit() else 0
    dns, con, tls, ttfb, total = [float(x) * 1000 for x in p[1:6]]
    tls_fin = tls if tls > 0 else con
    det = {"codigo": code, "dns": round(dns), "conexion": round(max(0, con - dns)),
           "tls": round(max(0, tls_fin - con)), "servidor": round(max(0, ttfb - tls_fin)),
           "total": round(total), "ttfb": round(ttfb), "ts": time.time()}
    if code == 0 or code >= 500:
        det["error"] = "error " + (str(code) if code else "de conexión")
        o.agregar(None)
    else:
        o.agregar(ttfb)
    det["reintento"] = (con - dns) >= 900   # conectar tardó ≥1 s: típico de paquetes perdidos
    o.extra["ultimo"] = det


def hilo_webs():
    while True:
        for o in [x for x in list(OBJ.values()) if x.tramo == "web"]:
            if RED.get("conectado"):
                try:
                    medir_web(o)
                except Exception as e:
                    log("web:", e)
        time.sleep(30)


# ─────────────────────────────────────────────────────────────────────────────
# Ruta (traceroute acumulado: % de pérdida por salto)
# ─────────────────────────────────────────────────────────────────────────────
class Ruta(threading.Thread):
    MAX_CORRIDAS = 8

    def __init__(self):
        super().__init__(daemon=True)
        self.ev = threading.Event()
        self.lock = threading.Lock()
        self.corridas = []          # lista de listas de saltos
        self.destino = None
        self.corriendo = False
        self.progreso = None
        self.pendientes = 0
        self.ts = None

    def limpiar(self):
        with self.lock:
            self.corridas = []
            self.ts = None

    def pedir(self, veces=1, destino=None):
        with self.lock:
            if destino and destino != self.destino:
                self.corridas = []
                self.destino = destino
            self.pendientes = max(self.pendientes, veces)
        self.ev.set()

    def run(self):
        ultima = 0
        while True:
            self.ev.wait(timeout=30)
            self.ev.clear()
            with CFG_LOCK:
                dest_cfg = CONFIG.get("ruta_destino")
            with self.lock:
                if not self.destino:
                    self.destino = dest_cfg
                hay = self.pendientes > 0
            if not hay and time.time() - ultima < 300:
                continue
            if not RED.get("conectado") or not self.destino:
                continue
            with self.lock:
                self.pendientes = max(1, self.pendientes)
            while True:
                with self.lock:
                    if self.pendientes <= 0:
                        break
                    self.pendientes -= 1
                try:
                    self.correr()
                except Exception as e:
                    log("ruta:", e)
                ultima = time.time()

    def correr(self):
        dest = self.destino
        saltos = []
        estado = {"vacios": 0}
        self.corriendo = True
        self.progreso = 0

        def linea(l):
            m = re.match(r"^\s*(\d+)\s+(.*)$", l)
            if not m:
                return
            n = int(m.group(1))
            resto = m.group(2)
            tokens = resto.split()
            ips, rtts, perd, cur = [], [], 0, None
            i = 0
            while i < len(tokens):
                t = tokens[i]
                if t == "*":
                    perd += 1
                elif is_ip(t):
                    cur = t
                    if t not in ips:
                        ips.append(t)
                elif i + 1 < len(tokens) and tokens[i + 1] == "ms":
                    try:
                        rtts.append(float(t))
                    except ValueError:
                        pass
                    i += 1
                i += 1
            saltos.append({"n": n, "ips": ips, "rtts": rtts, "enviados": len(rtts) + perd, "recibidos": len(rtts)})
            self.progreso = n
            estado["vacios"] = estado["vacios"] + 1 if not rtts else 0
            if dest in ips or (estado["vacios"] >= 4 and n >= 4):
                return False

        pty_lines(["/usr/sbin/traceroute", "-I", "-n", "-q", "3", "-w", "1", "-m", "30", dest], linea)
        # quitar el bloque final de saltos mudos (firewall del destino)
        while saltos and not saltos[-1]["recibidos"]:
            saltos.pop()
        llego = bool(saltos) and dest in saltos[-1]["ips"]
        with self.lock:
            if dest == self.destino:
                self.corridas.append({"saltos": saltos, "llego": llego, "ts": time.time()})
                self.corridas = self.corridas[-self.MAX_CORRIDAS:]
                self.ts = time.time()
        self.corriendo = False
        self.progreso = None
        dueños([ip for s in saltos for ip in s["ips"]])
        db_exec("INSERT INTO rutas VALUES (?,?,?,?)",
                (time.time(), dest, RED.get("nombre"), json.dumps(saltos)))

    def resumen(self):
        with self.lock:
            corridas = list(self.corridas)
            dest = self.destino
        if not corridas:
            return {"destino": dest, "saltos": [], "corridas": 0, "corriendo": self.corriendo,
                    "progreso": self.progreso, "pendientes": self.pendientes, "ts": None}
        porn = {}
        for c in corridas:
            for s in c["saltos"]:
                a = porn.setdefault(s["n"], {"n": s["n"], "ips": Counter(), "rtts": [], "env": 0, "rec": 0})
                for ip in s["ips"]:
                    a["ips"][ip] += 1
                a["rtts"] += s["rtts"]
                a["env"] += s["enviados"]
                a["rec"] += s["recibidos"]
        saltos = []
        todos_ips = []
        for n in sorted(porn):
            a = porn[n]
            ips = [ip for ip, _ in a["ips"].most_common(3)]
            todos_ips += ips
            perdida = round(100.0 * (a["env"] - a["rec"]) / a["env"], 0) if a["env"] else 100
            saltos.append({"n": n, "ip": ips[0] if ips else None, "otras": ips[1:],
                           "prom": round(sum(a["rtts"]) / len(a["rtts"]), 1) if a["rtts"] else None,
                           "perdida": perdida, "enviados": a["env"]})
        info = dueños(todos_ips)
        gw = RED.get("gateway")
        prov = RED.get("isp") or "tu proveedor"
        for s in saltos:
            d = info.get(s["ip"]) if s["ip"] else None
            s["dueño"] = d["nombre"] if d else ("—" if not s["ip"] else "")
            s["asn"] = d["asn"] if d else ""
            if s["ip"] == gw:
                s["dueño"] = "Tu router"
            elif s["ip"] and is_private(s["ip"]) and s["n"] == 2 and s["ip"].startswith("192.168."):
                s["dueño"] = "Módem de " + prov
            elif s["ip"] and (is_private(s["ip"]) or ipaddress.ip_address(s["ip"]) in CGNAT):
                s["dueño"] = "Red interna de " + prov
            elif s["ip"] and s["ip"] == RED.get("isp_hop"):
                s["dueño"] = prov
        # pérdida real en el destino (su pinger)
        dest_loss = None
        for tramo in ("destino", "tcp"):
            for o in list(OBJ.values()):
                if o.tramo == tramo and o.host == dest:
                    st = o.stats(300)
                    if st and st["n"] >= 5:
                        dest_loss = st["perdida"]
        culpable = None
        for i, s in enumerate(saltos):
            if s["ip"] is None or s["perdida"] < 10:
                continue
            despues = [x for x in saltos[i + 1:] if x["ip"]]
            umbral = max(5, s["perdida"] * 0.4)
            if despues and all(x["perdida"] >= umbral for x in despues):
                if dest_loss is None or dest_loss >= 1:
                    culpable = s["n"]
                    break
            if not despues and dest_loss is not None and dest_loss >= 1:
                culpable = s["n"]
                break
        for s in saltos:
            if s["ip"] is None:
                s["marca"] = "mudo"
            elif culpable is not None and s["n"] >= culpable and s["perdida"] >= 5:
                s["marca"] = "falla" if s["n"] == culpable else "arrastra"
            elif s["perdida"] >= 10:
                s["marca"] = "limita"      # pierde pero lo de adelante va bien: sólo limita ping
            else:
                s["marca"] = "ok"
        return {"destino": dest, "saltos": saltos, "corridas": len(corridas), "llego": corridas[-1]["llego"],
                "culpable": culpable, "perdida_destino": dest_loss, "corriendo": self.corriendo,
                "progreso": self.progreso, "pendientes": self.pendientes, "ts": self.ts}


RUTA = Ruta()


# ─────────────────────────────────────────────────────────────────────────────
# Prueba de velocidad (Cloudflare)
# ─────────────────────────────────────────────────────────────────────────────
VEL = {"corriendo": False, "fase": None, "ultimo": None}


def prueba_velocidad():
    if VEL["corriendo"]:
        return
    VEL.update({"corriendo": True, "fase": "Midiendo bajada…"})
    try:
        out = run(["/usr/bin/curl", "-s", "-o", "/dev/null", "--max-time", "15", "-w", "%{speed_download} %{size_download}",
                   "https://speed.cloudflare.com/__down?bytes=50000000"], timeout=20).split()
        bajada = round(float(out[0]) * 8 / 1e6, 1) if out else None
        VEL["fase"] = "Midiendo subida…"
        archivo = os.path.join(DATA, "subida.bin")
        if not os.path.exists(archivo) or os.path.getsize(archivo) != 15_000_000:
            with open(archivo, "wb") as f:
                f.write(os.urandom(15_000_000))
        out = run(["/usr/bin/curl", "-s", "-o", "/dev/null", "--max-time", "15", "-w", "%{speed_upload}",
                   "-X", "POST", "-H", "Content-Type: application/octet-stream", "--data-binary", "@" + archivo,
                   "https://speed.cloudflare.com/__up"], timeout=20).split()
        subida = round(float(out[0]) * 8 / 1e6, 1) if out else None
        inet = obj("inet:1.1.1.1")
        st = inet.stats(30) if inet else None
        r = {"ts": time.time(), "bajada": bajada, "subida": subida, "ping": st["prom"] if st else None,
             "red": RED.get("nombre")}
        VEL["ultimo"] = r
        db_exec("INSERT INTO velocidad VALUES (?,?,?,?,?)", (r["ts"], r["red"], bajada, subida, r["ping"]))
    except Exception as e:
        log("velocidad:", e)
        VEL["ultimo"] = {"ts": time.time(), "error": str(e)}
    finally:
        VEL.update({"corriendo": False, "fase": None})


# ─────────────────────────────────────────────────────────────────────────────
# Evaluación de tramos y diagnóstico
# ─────────────────────────────────────────────────────────────────────────────
def evaluar(o, ref, ventana_lat=60, ventana_perd=120):
    if o is None:
        return None
    if o.tramo == "wifi":
        w = RED.get("wifi") or {}
        if "rssi" not in w:
            return {"nivel": None}
        g1 = grade(w["rssi"], ref["rssi"], True)
        g2 = grade(w.get("snr"), ref["snr"], True)
        niv = max(g1, g2 if g2 is not None else 0)
        return {"nivel": niv, "rssi": w["rssi"], "snr": w.get("snr"),
                "motivo": "señal" if g1 >= (g2 or 0) else "ruido"}
    sp = o.stats(ventana_perd)
    sl = o.stats(ventana_lat)
    minimo = 2 if o.tramo == "web" else 3
    if not sp or sp["n"] < minimo:
        return {"nivel": None, "host": o.host}
    perdida = sp["perdida"]
    lat = sl["prom"] if sl else None
    jit = sl["jit"] if sl else None
    if perdida >= 99 and sp["n"] >= 5:
        return {"nivel": 4, "perdida": perdida, "prom": None, "jit": None, "motivo": "sin respuesta",
                "host": o.host, "n": sp["n"]}
    gl = grade(perdida, ref["loss"])
    ga = grade(lat, ref["lat"]) if lat is not None else 0
    # en TCP la variación depende del servidor, no de la red: no se califica
    gj = grade(jit, ref["jit"]) if ("jit" in ref and jit is not None and o.tramo != "tcp") else 0
    gj_efectivo = gj if gj >= 3 else min(gj, 1)   # el Wi-Fi de la Mac varía por ahorro de energía
    niv = max(gl, ga, gj_efectivo)
    motivo = "pérdida" if gl == niv and gl > 0 else ("latencia" if ga == niv and ga > 0 else
                                                     ("variación" if gj_efectivo == niv and gj > 0 else ""))
    return {"nivel": niv, "perdida": perdida, "prom": lat, "jit": jit, "max": sl["max"] if sl else None,
            "motivo": motivo, "host": o.host, "n": sp["n"], "g": {"perdida": gl, "prom": ga, "jit": gj}}


def evaluar_todo():
    ev = {}
    ev["wifi"] = evaluar(obj("wifi"), REF["wifi"]) if RED.get("tipo") == "Wi-Fi" else None
    ev["router"] = evaluar(obj("router"), REF["router"])
    ev["isp"] = evaluar(obj("isp"), REF["isp"]) if obj("isp") and obj("isp").host else None
    inets = []
    for o in list(OBJ.values()):
        if o.tramo == "internet":
            e = evaluar(o, REF["internet"])
            if e:
                e["tid"] = o.tid
                e["etiqueta"] = o.etiqueta
                inets.append(e)
    validos = [e for e in inets if e.get("nivel") is not None]
    ev["internet"] = min(validos, key=lambda e: (e["nivel"], e.get("perdida") or 0)) if validos else (
        inets[0] if inets else None)
    ev["internet_todos"] = inets
    ev["dns"] = evaluar(obj("dns"), REF["dns"])
    ev["destinos"] = []
    ev["webs"] = []
    for o in list(OBJ.values()):
        if o.tramo == "destino":
            ep = evaluar(o, REF["destino"], 60, 300) or {}
            et = evaluar(obj("tcp:" + o.host), REF["destino"], 120, 300) or {}
            if et.get("nivel") is not None:
                e = dict(et)
                e["fuente"] = "tcp"
            else:
                e = dict(ep)
                e["fuente"] = "ping"
            e["ping"] = {"nivel": ep.get("nivel"), "perdida": ep.get("perdida"), "prom": ep.get("prom")}
            e["tcp"] = {"nivel": et.get("nivel"), "perdida": et.get("perdida"), "prom": et.get("prom"),
                        "puerto": getattr(obj("tcp:" + o.host), "puerto", 443)}
            e["ping_limitado"] = (ep.get("perdida") is not None and et.get("perdida") is not None
                                  and ep["perdida"] - et["perdida"] >= 15)
            e.update({"tid": o.tid, "etiqueta": o.etiqueta, "host": o.host, "nota": getattr(o, "nota", "")})
            ev["destinos"].append(e)
        elif o.tramo == "web":
            e = evaluar(o, REF["web"], 300, 600) or {}
            e.update({"tid": o.tid, "etiqueta": o.etiqueta, "url": o.url, "ultimo": o.extra.get("ultimo")})
            ev["webs"].append(e)
    return ev


def nv(e):
    return e.get("nivel") if e and e.get("nivel") is not None else None


def fmt_ms(v):
    return "—" if v is None else (f"{v:.0f} ms" if v >= 10 else f"{v:.1f} ms")


def diagnosticar(ev):
    red = dict(RED)
    isp_nombre = red.get("isp") or "tu proveedor de internet"
    wifi = red.get("tipo") == "Wi-Fi"
    d = {"nivel": 0, "culpable": None, "titulo": "", "detalle": "", "accion": "", "notas": []}

    if not red.get("conectado"):
        d.update(nivel=4, culpable="mac", titulo="Sin conexión a ninguna red",
                 detalle="Tu Mac no tiene una ruta de salida: no está conectada a Wi-Fi ni a cable.",
                 accion="Revisa que el Wi-Fi esté encendido y conectado a una red, o conecta el cable.")
        return d

    r, i, it, dn = ev.get("router"), ev.get("isp"), ev.get("internet"), ev.get("dns")
    w = ev.get("wifi")
    nr, ni, nit, nd, nw = nv(r), nv(i), nv(it), nv(dn), nv(w)

    if nr is None and nit is None:
        d.update(nivel=None, titulo="Midiendo…", detalle="Juntando las primeras muestras de la red.")
        return d

    # 1) Red local (Wi-Fi / cable → router)
    if nr is not None and nr >= 2 and (nit is None or nit >= 2):
        if wifi and nw is not None and nw >= 2:
            d.update(nivel=max(nr, nw), culpable="wifi", titulo="Falla tu Wi-Fi: la señal es débil",
                     detalle=f"La señal llega a {w.get('rssi')} dBm y se pierde el {r.get('perdida', 0):g}% de los "
                             f"paquetes desde el router (latencia {fmt_ms(r.get('prom'))}).",
                     accion="Acércate al router o quita obstáculos (paredes, metal). Si puedes, usa cable o un repetidor.")
        else:
            d.update(nivel=nr, culpable="router", titulo="Falla tu red local (entre tu Mac y el router)",
                     detalle=f"Hasta el router ya se pierde el {r.get('perdida', 0):g}% de los paquetes, con "
                             f"{fmt_ms(r.get('prom'))} de latencia y {fmt_ms(r.get('jit'))} de variación. "
                             f"Todo lo demás falla por eso.",
                     accion=("Probablemente es interferencia o el router está saturado. Reinícialo; si sigue, "
                             "cambia a la banda de 5 GHz o a otro canal.") if wifi else
                            "Revisa el cable y el puerto del router; prueba otro cable o reinicia el router.")
        return d
    if nr is not None and nr >= 2:
        d["notas"].append("El router contesta lento al ping, pero internet va bien: es normal en algunos routers.")

    # 2) Salida a internet (proveedor)
    if nit is not None and nit >= 2:
        desde = ""
        if ni is not None and ni >= 2 and i.get("host"):
            desde = f" Ya falla desde el primer equipo de {isp_nombre} ({i['host']})."
        motivo = it.get("motivo") or "pérdida"
        d.update(nivel=nit, culpable="isp",
                 titulo=f"Falla la salida a internet: problema de {isp_nombre}",
                 detalle=f"Tu red local está bien (router {fmt_ms((r or {}).get('prom'))}, "
                         f"{(r or {}).get('perdida', 0):g}% de pérdida), pero hacia internet se pierde el "
                         f"{it.get('perdida', 0):g}% de los paquetes, con {fmt_ms(it.get('prom'))} de latencia "
                         f"(motivo principal: {motivo}).{desde}",
                 accion=f"Apaga y prende el módem 30 segundos. Si sigue, repórtalo a {isp_nombre} con el botón "
                        f"«Reporte para el proveedor».")
        if it.get("nivel") == 4:
            d["titulo"] = f"Sin internet: {isp_nombre} no da salida"
        return d
    if ni is not None and ni >= 2:
        d["notas"].append(f"El primer equipo de {isp_nombre} contesta mal al ping pero internet va bien: "
                          "sólo limita el ping, no es falla.")

    # 3) DNS
    if nd is not None and nd >= 2:
        srv = (obj("dns").extra.get("servidor") if obj("dns") else None) or ", ".join(red.get("dns") or [])
        d.update(nivel=nd, culpable="dns", titulo="Internet funciona, pero el DNS es lento",
                 detalle=f"El DNS ({srv}) tarda {fmt_ms(dn.get('prom'))} en traducir nombres y falla el "
                         f"{dn.get('perdida', 0):g}% de las veces. Las páginas tardan en empezar a cargar.",
                 accion="En Ajustes del Sistema → Red → Detalles → DNS, agrega 1.1.1.1 y 8.8.8.8.")
        return d

    # 4) Destinos (VPS) y páginas
    malos = [e for e in ev.get("destinos", []) if nv(e) is not None and nv(e) >= 2]
    if malos:
        peor = max(malos, key=lambda e: (e["nivel"], e.get("perdida") or 0))
        ruta = RUTA.resumen()
        donde = ""
        prov = "el proveedor del servidor"
        if ruta.get("destino") == peor.get("host") and ruta.get("culpable"):
            s = next((x for x in ruta["saltos"] if x["n"] == ruta["culpable"]), None)
            if s:
                donde = f" La pérdida empieza en el salto {s['n']} ({s['ip']}, {s['dueño']})."
                prov = s["dueño"] or prov
        elif ruta.get("destino") != peor.get("host"):
            d["ruta_sugerida"] = peor.get("host")
        lat = f" (latencia {fmt_ms(peor.get('prom'))})" if peor.get("prom") is not None else " y no responde"
        if peor.get("fuente") == "tcp":
            if (peor.get("perdida") or 0) > 0:
                que = (f"el {peor.get('perdida', 0):g}% de las conexiones pierde su primer paquete y tiene que "
                       f"reintentarse, cada reintento cuesta 1 a 3 segundos{lat}")
            else:
                que = f"las conexiones no se pierden pero tardan demasiado{lat}"
            if peor.get("ping_limitado"):
                que += f". El ping marca {peor['ping']['perdida']:g}% de pérdida, pero exagera porque el servidor lo limita"
        else:
            que = f"se pierde el {peor.get('perdida', 0):g}% de los paquetes{lat}"
        lat = ""
        d.update(nivel=peor["nivel"], culpable="destino:" + peor["tid"],
                 titulo=f"Tu internet va bien; falla el camino a {peor['etiqueta']}",
                 detalle=f"Hacia internet todo está normal ({fmt_ms((it or {}).get('prom'))}, "
                         f"{(it or {}).get('perdida', 0):g}% de pérdida), pero hacia {peor['etiqueta']} "
                         f"({peor['host']}) {que}{lat}.{donde}",
                 accion=f"No es tu red. Usa «Reporte para el proveedor» y mándaselo al soporte del hosting "
                        f"({prov}). Si es urgente, prueba con datos del celular para confirmar.")
        return d

    for e in ev.get("destinos", []):
        if e.get("ping_limitado") and nv(e) is not None and nv(e) <= 1:
            d["notas"].append(f"{e['etiqueta']} limita el ping ({e['ping']['perdida']:g}% de pérdida), pero las "
                              f"conexiones reales van bien ({e['tcp']['perdida']:g}%): no es falla.")
    lentas = [e for e in ev.get("webs", []) if nv(e) is not None and nv(e) >= 2]
    if lentas:
        peor = max(lentas, key=lambda e: (e["nivel"], e.get("prom") or 0))
        u = peor.get("ultimo") or {}
        if u.get("reintento"):
            causa = "La conexión tuvo que reintentarse (señal de paquetes perdidos en el camino)."
        elif (u.get("servidor") or 0) > 800:
            causa = f"El servidor tardó {u.get('servidor')} ms en contestar: la página misma está lenta."
        else:
            causa = ""
        d.update(nivel=peor["nivel"], culpable="web:" + peor["tid"],
                 titulo=f"{peor['etiqueta']} responde lento",
                 detalle=f"Tu conexión está bien, pero {peor['etiqueta']} tarda {fmt_ms(peor.get('prom'))} en "
                         f"empezar a responder y falla el {peor.get('perdida', 0):g}% de las veces. {causa}",
                 accion="Si el resto de páginas va bien, el problema es de ese sitio o de su servidor.")
        return d

    # 5) Todo bien
    niveles = [x for x in (nr, nit, nd, nw) if x is not None]
    peor = max(niveles) if niveles else 0
    if peor <= 0:
        d.update(nivel=0, titulo="Tu conexión está excelente",
                 detalle=f"Router {fmt_ms((r or {}).get('prom'))}, internet {fmt_ms((it or {}).get('prom'))}, "
                         f"sin pérdida de paquetes.", accion="Nada que hacer.")
    else:
        d.update(nivel=1, titulo="Tu conexión está bien",
                 detalle=f"Router {fmt_ms((r or {}).get('prom'))}, internet {fmt_ms((it or {}).get('prom'))}, "
                         f"pérdida {(it or {}).get('perdida', 0):g}%. Hay detalles menores, nada que afecte el uso normal.",
                 accion="Nada urgente.")
    return d


PENAL = {0: 0, 1: 6, 2: 25, 3: 50, 4: 75}


def calificacion(ev, diag):
    if diag.get("nivel") == 4 and diag.get("culpable") in ("mac", "isp", "router"):
        return 0
    cadena = [nv(ev.get(k)) for k in ("wifi", "router", "internet", "dns")]
    cadena = [x for x in cadena if x is not None]
    if not cadena:
        return None
    p = sorted((PENAL[x] for x in cadena), reverse=True)
    score = 100 - p[0] - 0.4 * sum(p[1:])
    dest = [PENAL[nv(e)] for e in ev.get("destinos", []) + ev.get("webs", []) if nv(e) is not None]
    if dest:
        score -= 0.35 * max(dest)
    return max(0, min(100, round(score)))


# ─────────────────────────────────────────────────────────────────────────────
# Incidentes y agregado por minuto
# ─────────────────────────────────────────────────────────────────────────────
INC = {}     # clave → {id, malos, buenos, peor_perdida, peor_lat, nivel}
DIAG = {"d": None, "ev": None, "score": None}


def hilo_evaluador():
    while True:
        try:
            ev = evaluar_todo()
            d = diagnosticar(ev)
            DIAG.update(d=d, ev=ev, score=calificacion(ev, d))
            seguir_incidentes(ev, d)
        except Exception as e:
            log("evaluador:", e)
        time.sleep(5)


def seguir_incidentes(ev, d):
    ahora = time.time()
    activos = {}
    culp = d.get("culpable")
    if culp and (d.get("nivel") or 0) >= 2:
        etiqueta = d.get("titulo")
        e = {}
        if culp == "isp":
            e = ev.get("internet") or {}
        elif culp in ("router", "wifi"):
            e = ev.get("router") or {}
        elif culp == "dns":
            e = ev.get("dns") or {}
        elif culp.startswith("destino:") or culp.startswith("web:"):
            tid = culp.split(":", 1)[1]
            e = next((x for x in ev.get("destinos", []) + ev.get("webs", []) if x.get("tid") == tid), {})
        activos[culp] = (etiqueta, d.get("nivel"), e.get("perdida"), e.get("prom"), d.get("detalle"))
    for clave, (etq, niv, perd, lat, nota) in activos.items():
        s = INC.get(clave)
        if not s:
            INC[clave] = {"malos": 1, "buenos": 0, "id": None, "etq": etq, "nivel": niv,
                          "perd": perd or 0, "lat": lat or 0, "nota": nota}
            continue
        s["malos"] += 1
        s["buenos"] = 0
        s["nivel"] = max(s["nivel"], niv)
        s["perd"] = max(s["perd"], perd or 0)
        s["lat"] = max(s["lat"], lat or 0)
        if s["id"] is None and s["malos"] >= 2:
            s["id"] = db_exec("INSERT INTO incidentes (inicio, fin, tramo, etiqueta, red, nivel, peor_perdida, "
                              "peor_lat, nota) VALUES (?,?,?,?,?,?,?,?,?)",
                              (ahora - 10, None, clave, etq, RED.get("nombre"), s["nivel"], s["perd"], s["lat"], nota))
        elif s["id"]:
            db_exec("UPDATE incidentes SET nivel=?, peor_perdida=?, peor_lat=? WHERE id=?",
                    (s["nivel"], s["perd"], s["lat"], s["id"]))
    for clave in list(INC):
        if clave in activos:
            continue
        s = INC[clave]
        s["buenos"] += 1
        if s["buenos"] >= 6 or s["id"] is None:
            if s["id"]:
                db_exec("UPDATE incidentes SET fin=? WHERE id=?", (ahora - 30, s["id"]))
            INC.pop(clave)


def hilo_minutos():
    ultimo_purgado = 0
    while True:
        ahora = time.time()
        sig = (int(ahora) // 60 + 1) * 60
        time.sleep(max(1, sig - ahora + 1))
        m = sig - 60
        filas = []
        for o in list(OBJ.values()):
            st = calc_stats(o.rango(m, m + 60))
            if st:
                filas.append((m, o.tid, RED.get("nombre"), st["n"], st["perdidos"], st["prom"], st["min"],
                              st["max"], st["jit"]))
        if filas:
            with DB_LOCK:
                DBC.executemany("INSERT INTO minutos VALUES (?,?,?,?,?,?,?,?,?)", filas)
                DBC.commit()
        if ahora - ultimo_purgado > 86400:
            ultimo_purgado = ahora
            lim = ahora - 45 * 86400
            db_exec("DELETE FROM minutos WHERE ts < ?", (lim,))
            db_exec("DELETE FROM rutas WHERE ts < ?", (lim,))


# ─────────────────────────────────────────────────────────────────────────────
# Construcción de objetivos según la configuración
# ─────────────────────────────────────────────────────────────────────────────
def slug(s):
    return re.sub(r"[^a-z0-9.:-]+", "-", s.lower())[:80]


def construir_objetivos():
    with CFG_LOCK:
        cfg = json.loads(json.dumps(CONFIG))
    nuevos = {}

    def add(o):
        nuevos[o.tid] = o

    viejo = dict(OBJ)
    add(viejo.get("wifi") or Objetivo("wifi", "wifi", "Wi-Fi"))
    add(viejo.get("router") or Objetivo("router", "router", "Router"))
    add(viejo.get("isp") or Objetivo("isp", "isp", "Proveedor"))
    add(viejo.get("dns") or Objetivo("dns", "dns", "DNS"))
    for x in cfg["internet"]:
        tid = "inet:" + x["host"]
        o = viejo.get(tid) or Objetivo(tid, "internet", x["nombre"], host=x["host"])
        o.etiqueta = x["nombre"]
        add(o)
    for x in cfg["destinos"]:
        tid = "dest:" + x["host"]
        o = viejo.get(tid) or Objetivo(tid, "destino", x["nombre"], host=x["host"])
        o.etiqueta = x["nombre"]
        o.nota = x.get("nota") or ""
        add(o)
        puerto = int(x.get("puerto") or 443)
        tid = "tcp:" + x["host"]
        o = viejo.get(tid) or Objetivo(tid, "tcp", x["nombre"], host=x["host"])
        o.etiqueta = x["nombre"] + " (conexión real)"
        o.puerto = puerto
        add(o)
    for x in cfg["webs"]:
        tid = "web:" + slug(x["url"])
        o = viejo.get(tid) or Objetivo(tid, "web", x["nombre"], url=x["url"])
        o.etiqueta = x["nombre"]
        add(o)
    with OBJ_LOCK:
        OBJ.clear()
        OBJ.update(nuevos)
    for tid in list(PINGERS):
        if tid not in nuevos:
            quitar_pinger(tid)
    for o in nuevos.values():
        if o.tramo in ("internet", "destino", "router", "isp") and o.host:
            asegurar_pinger(o)
    threading.Thread(target=resolver_webs, daemon=True).start()


# ─────────────────────────────────────────────────────────────────────────────
# Reporte para el proveedor
# ─────────────────────────────────────────────────────────────────────────────
def reporte(horas=24):
    desde = time.time() - horas * 3600
    red = dict(RED)
    L = []
    L.append("REPORTE DE CONEXIÓN — Monitor de Red")
    L.append("Generado: " + time.strftime("%d/%m/%Y %H:%M") + f" (últimas {horas} h)")
    L.append("")
    L.append(f"Red: {red.get('nombre')} ({red.get('tipo')}) · IP pública: {red.get('ip_publica')} · "
             f"Proveedor: {red.get('isp')} {red.get('asn') or ''} · {red.get('ciudad') or ''}")
    L.append("")
    d = DIAG.get("d") or {}
    L.append("DIAGNÓSTICO ACTUAL: " + (d.get("titulo") or ""))
    if d.get("detalle"):
        L.append(d["detalle"])
    L.append("")
    L.append("RESUMEN POR TRAMO (promedios por minuto):")
    filas = db_all("SELECT tid, SUM(n) n, SUM(perdidos) p, AVG(prom) prom, MAX(maximo) mx FROM minutos "
                   "WHERE ts >= ? GROUP BY tid", (desde,))
    nombres = {o.tid: o.etiqueta + (" (ping)" if o.tramo == "destino" else "") for o in OBJ.values()}
    orden = ["router", "isp", "inet:", "dns", "tcp:", "dest:", "web:"]
    filas.sort(key=lambda f: next((i for i, k in enumerate(orden) if f["tid"].startswith(k)), 99))
    for f in filas:
        if f["tid"] == "wifi" or not f["n"]:
            continue
        L.append(f"  - {nombres.get(f['tid'], f['tid'])}: pérdida {100.0 * f['p'] / f['n']:.1f}% · latencia "
                 f"promedio {f['prom'] or 0:.0f} ms · máxima {f['mx'] or 0:.0f} ms · {f['n']} muestras")
    L.append("")
    inc = db_all("SELECT * FROM incidentes WHERE inicio >= ? ORDER BY inicio", (desde,))
    L.append(f"INCIDENTES ({len(inc)}):")
    for x in inc:
        fin = time.strftime("%H:%M", time.localtime(x["fin"])) if x["fin"] else "sigue"
        L.append(f"  - {time.strftime('%d/%m %H:%M', time.localtime(x['inicio']))} → {fin}: {x['etiqueta']} "
                 f"(peor pérdida {x['peor_perdida'] or 0:.0f}%, latencia {x['peor_lat'] or 0:.0f} ms)")
    L.append("")
    r = RUTA.resumen()
    if r.get("saltos"):
        L.append(f"RUTA HASTA {r['destino']} ({r['corridas']} trazas acumuladas"
                 + (f"; pérdida en el destino: {r['perdida_destino']}%" if r.get('perdida_destino') is not None else "")
                 + "):")
        for s in r["saltos"]:
            marca = {"falla": "  ← AQUÍ EMPIEZA LA PÉRDIDA", "arrastra": "  (arrastra pérdida)",
                     "limita": "  (sólo limita ping)", "mudo": "  (no responde)"}.get(s.get("marca"), "")
            L.append(f"  {s['n']:>2}  {s['ip'] or '*':<16} {s.get('asn') or '':<8} {(s.get('dueño') or '')[:34]:<34} "
                     f"{fmt_ms(s['prom']):>8}  pérdida {s['perdida']:.0f}%{marca}")
    L.append("")
    v = db_all("SELECT * FROM velocidad WHERE ts >= ? ORDER BY ts DESC LIMIT 3", (desde,))
    if v:
        L.append("VELOCIDAD:")
        for x in v:
            L.append(f"  - {time.strftime('%d/%m %H:%M', time.localtime(x['ts']))}: bajada {x['bajada']} Mbps · "
                     f"subida {x['subida']} Mbps")
    return "\n".join(L)


# ─────────────────────────────────────────────────────────────────────────────
# Estado completo para la interfaz
# ─────────────────────────────────────────────────────────────────────────────
def estado():
    ev = DIAG.get("ev") or evaluar_todo()
    d = DIAG.get("d") or diagnosticar(ev)
    with RED_LOCK:
        red = dict(RED)
    series = {}
    for o in list(OBJ.values()):
        if o.tramo != "web":
            series[o.tid] = o.serie(15, 10)
    rango = 3600 * 24
    inc = db_all("SELECT * FROM incidentes WHERE inicio >= ? ORDER BY inicio DESC LIMIT 40", (time.time() - rango * 7,))
    eventos = db_all("SELECT * FROM eventos ORDER BY ts DESC LIMIT 15")
    vel_hist = db_all("SELECT * FROM velocidad ORDER BY ts DESC LIMIT 8")
    dns_o = obj("dns")
    return {
        "version": VERSION, "ahora": time.time(), "red": red, "ev": ev, "diag": d, "score": DIAG.get("score"),
        "series": series, "ruta": RUTA.resumen(), "vel": {"corriendo": VEL["corriendo"], "fase": VEL["fase"],
                                                           "ultimo": VEL["ultimo"] or (vel_hist[0] if vel_hist else None),
                                                           "historial": vel_hist},
        "incidentes": inc, "eventos": eventos, "ref": REF, "niveles": LEVELS,
        "dns_servidor": dns_o.extra.get("servidor") if dns_o else None,
        "avisos": list(AVISOS)[-20:],
        "actualizacion": actualizar.estado(),
        "dominios": dominios.resumen(),
        "servidores": [{"id": s["id"], "nombre": s["nombre"], "nivel": s["nivel"],
                        "alerta": (s["alertas"][0]["texto"] if s["alertas"] else s.get("error"))}
                       for s in servidores.resumen()],
    }


def historia(segundos):
    desde = time.time() - segundos
    if segundos <= 1800:
        out = {}
        paso = 10
        for o in list(OBJ.values()):
            if o.tramo == "web":
                continue
            ms = o.rango(desde)
            nb = int(segundos / paso)
            cub = [[] for _ in range(nb)]
            for ts, v in ms:
                i = int((ts - desde) / paso)
                if 0 <= i < nb:
                    cub[i].append(v)
            pts = []
            for i, c in enumerate(cub):
                if c:
                    ok = [x for x in c if x is not None]
                    pts.append([round(desde + i * paso), round(sum(ok) / len(ok), 1) if ok else None,
                                round(100 * (len(c) - len(ok)) / len(c), 1)])
            out[o.tid] = pts
        return {"desde": desde, "paso": paso, "series": out}
    paso = max(60, int(segundos / 360 // 60 * 60))
    filas = db_all("SELECT (ts/?)*? AS b, tid, SUM(n) n, SUM(perdidos) p, "
                   "SUM(prom*(n-perdidos))/NULLIF(SUM(n-perdidos),0) prom FROM minutos "
                   "WHERE ts >= ? GROUP BY b, tid ORDER BY b", (paso, paso, desde))
    out = {}
    for f in filas:
        out.setdefault(f["tid"], []).append([f["b"], round(f["prom"], 1) if f["prom"] is not None else None,
                                             round(100.0 * f["p"] / f["n"], 1) if f["n"] else None])
    return {"desde": desde, "paso": paso, "series": out}


# ─────────────────────────────────────────────────────────────────────────────
# HTTP
# ─────────────────────────────────────────────────────────────────────────────
TIPOS = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8",
         ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml", ".png": "image/png", ".ico": "image/x-icon"}


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def enviar(self, code, body, tipo="application/json; charset=utf-8", extra=None):
        if not isinstance(body, (bytes, bytearray)):
            body = json.dumps(body, ensure_ascii=False, default=str).encode()
        self.send_response(code)
        self.send_header("Content-Type", tipo)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def permitido(self, post):
        """Sólo la propia app (127.0.0.1 / localhost en este puerto) puede usar la API.
        Bloquea que una página web abierta en el navegador mande órdenes (CSRF) o lea datos (DNS rebinding)."""
        hosts = {f"127.0.0.1:{PORT}", f"localhost:{PORT}"}
        if (self.headers.get("Host") or "") not in hosts:
            return False
        origen = self.headers.get("Origin")
        if origen and origen.split("://", 1)[-1] not in hosts:
            return False
        if post and (not (self.headers.get("Content-Type") or "").startswith("application/json")
                     or self.headers.get("X-Monitor") != "1"):
            return False
        return True

    def cuerpo(self):
        n = int(self.headers.get("Content-Length") or 0)
        if not n:
            return {}
        try:
            return json.loads(self.rfile.read(n))
        except Exception:
            return {}

    def do_GET(self):
        if not self.permitido(False):
            return self.enviar(403, {"error": "origen no permitido"})
        u = urlparse(self.path)
        q = parse_qs(u.query)
        try:
            if u.path == "/api/estado":
                return self.enviar(200, estado())
            if u.path == "/api/historia":
                seg = int((q.get("seg") or ["3600"])[0])
                return self.enviar(200, historia(max(300, min(seg, 30 * 86400))))
            if u.path == "/api/config":
                with CFG_LOCK:
                    return self.enviar(200, CONFIG)
            if u.path == "/api/reporte":
                h = int((q.get("horas") or ["24"])[0])
                txt = reporte(h).encode()
                extra = {}
                if (q.get("descargar") or ["0"])[0] == "1":
                    extra["Content-Disposition"] = 'attachment; filename="reporte-red-%s.txt"' % time.strftime("%Y%m%d-%H%M")
                return self.enviar(200, txt, "text/plain; charset=utf-8", extra)
            for mod in (servidores, dispositivos, routers, actualizar, dominios, spam, bots_ia):
                r = mod.api_get(u.path, q)
                if r is not None:
                    return self.enviar(r[0], r[1])
            ruta = "index.html" if u.path in ("/", "") else u.path.lstrip("/")
            p = os.path.normpath(os.path.join(STATIC, ruta))
            if not p.startswith(STATIC) or not os.path.isfile(p):
                return self.enviar(404, {"error": "no existe"})
            with open(p, "rb") as f:
                return self.enviar(200, f.read(), TIPOS.get(os.path.splitext(p)[1], "application/octet-stream"))
        except BrokenPipeError:
            pass
        except Exception as e:
            log("GET", u.path, e)
            try:
                self.enviar(500, {"error": str(e)})
            except Exception:
                pass

    def do_POST(self):
        if not self.permitido(True):
            return self.enviar(403, {"error": "origen no permitido"})
        u = urlparse(self.path)
        b = self.cuerpo()
        try:
            if u.path == "/api/ruta":
                dest = (b.get("destino") or "").strip() or None
                if dest and not re.match(r"^[A-Za-z0-9.\-]+$", dest):
                    return self.enviar(400, {"error": "destino inválido"})
                RUTA.pedir(int(b.get("veces") or 4), dest)
                return self.enviar(200, {"ok": True})
            if u.path == "/api/velocidad":
                threading.Thread(target=prueba_velocidad, daemon=True).start()
                return self.enviar(200, {"ok": True})
            if u.path == "/api/red/nombre":
                nombre = (b.get("nombre") or "").strip()[:60]
                clave = RED.get("clave")
                if not clave:
                    return self.enviar(400, {"error": "sin red"})
                with CFG_LOCK:
                    if nombre:
                        CONFIG.setdefault("redes", {})[clave] = nombre
                    else:
                        CONFIG.setdefault("redes", {}).pop(clave, None)
                    save_config(CONFIG)
                with RED_LOCK:
                    RED["nombre"] = nombre_red(clave, RED.get("tipo"))
                return self.enviar(200, {"ok": True, "nombre": RED["nombre"]})
            if u.path == "/api/config":
                limpio = {}
                for k, campo in (("internet", "host"), ("destinos", "host"), ("webs", "url")):
                    lst = []
                    for x in b.get(k) or []:
                        nombre = str(x.get("nombre") or "").strip()[:60]
                        val = str(x.get(campo) or "").strip()
                        if not val:
                            continue
                        if campo == "host" and not re.match(r"^[A-Za-z0-9.\-:]+$", val):
                            return self.enviar(400, {"error": f"host inválido: {val}"})
                        if campo == "url" and not re.match(r"^https?://", val):
                            return self.enviar(400, {"error": f"la página debe empezar con http:// o https://: {val}"})
                        item = {"nombre": nombre or val, campo: val}
                        if k == "destinos" and str(x.get("nota") or "").strip():
                            item["nota"] = str(x["nota"]).strip()[:120]
                        if k == "destinos" and str(x.get("puerto") or "").isdigit():
                            item["puerto"] = max(1, min(65535, int(x["puerto"])))
                        lst.append(item)
                    limpio[k] = lst[:12]
                if not limpio["internet"]:
                    return self.enviar(400, {"error": "Deja al menos un destino de internet."})
                rd = str(b.get("ruta_destino") or "").strip()
                if rd and not re.match(r"^[A-Za-z0-9.\-]+$", rd):
                    return self.enviar(400, {"error": "destino de ruta inválido"})
                with CFG_LOCK:
                    CONFIG.update(limpio)
                    CONFIG["ruta_destino"] = rd or (limpio["destinos"][0]["host"] if limpio["destinos"] else "1.1.1.1")
                    save_config(CONFIG)
                construir_objetivos()
                RUTA.pedir(1, CONFIG["ruta_destino"])
                return self.enviar(200, {"ok": True})
            for mod in (servidores, dispositivos, routers, actualizar, dominios, spam, bots_ia):
                r = mod.api_post(u.path, b)
                if r is not None:
                    return self.enviar(r[0], r[1])
            if u.path == "/api/incidentes/borrar":
                db_exec("DELETE FROM incidentes WHERE fin IS NOT NULL")
                return self.enviar(200, {"ok": True})
            return self.enviar(404, {"error": "no existe"})
        except Exception as e:
            log("POST", u.path, e)
            self.enviar(500, {"error": str(e)})


def limpiar_hijos():
    """Detiene pings, dns-sd, ssh… del motor. Sin esto, al cerrar la app los ping seguían corriendo huérfanos."""
    for p in list(PINGERS.values()):
        try:
            p.detener()
        except Exception:
            pass
    subprocess.run(["/usr/bin/pkill", "-P", str(os.getpid())], capture_output=True)


def al_terminar(signum, _frame):
    limpiar_hijos()
    os._exit(0)


def main():
    no_browser = "--no-browser" in sys.argv
    signal.signal(signal.SIGTERM, al_terminar)      # ⌘Q en la app nativa manda SIGTERM
    signal.signal(signal.SIGHUP, al_terminar)
    log(f"Monitor de Red {VERSION} — http://127.0.0.1:{PORT}/")
    # cerrar incidentes que quedaron abiertos si la app se cerró
    db_exec("UPDATE incidentes SET fin = inicio WHERE fin IS NULL")
    construir_objetivos()
    servidores.avisar = avisar
    servidores.iniciar(DATA, db_exec, db_all, log)
    routers.iniciar(DATA, RED, log)
    dominios.iniciar(DATA, log, avisar, servidores)
    spam.iniciar(DATA, servidores, log)
    bots_ia.iniciar(DATA, servidores, log)
    servidores.listas_negras.iniciar(DATA, log, avisar, servidores)
    dispositivos.iniciar(DATA, RED, ENV, db_exec, db_all, log, avisar)
    actualizar.iniciar(DATA, log, avisar, limpiar_hijos)
    Vigia().start()
    RUTA.start()
    for f in (hilo_dns, hilo_webs, hilo_tcp, hilo_evaluador, hilo_minutos):
        threading.Thread(target=f, daemon=True).start()
    srv = ThreadingHTTPServer(("127.0.0.1", PORT), H)
    srv.daemon_threads = True
    if not no_browser:
        threading.Timer(1.0, lambda: subprocess.Popen(["open", f"http://127.0.0.1:{PORT}/"])).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        limpiar_hijos()


if __name__ == "__main__":
    main()

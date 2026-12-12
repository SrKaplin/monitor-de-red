"""Monitor de Red — pestaña Dispositivos.

1) En tu red: barrido de la subred (ping + tabla ARP), nombres por Bonjour/mDNS y DNS inverso,
   fabricante por la MAC (base de Wireshark) y, a pedido, puertos abiertos y título de su página web.
2) Conectados a esta Mac: Bluetooth, USB, Thunderbolt, pantallas, audio, cámaras, impresoras y batería
   (system_profiler), con números de serie y firmware cuando el equipo los reporta.
Nada requiere permisos de administrador.
"""
import ipaddress
import json
import os
import pty
import re
import select
import socket
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import routers

DATA = None
db_exec = db_all = log = None
RED = None          # dict compartido con server.py (estado de la red actual)
ENV = None
avisar = None       # función para notificar (titulo, texto)

LOCK = threading.Lock()
ESCANEO = {"corriendo": False, "fase": None, "ts": None, "duracion": None, "red": None, "error": None}
ANALIZANDO = set()
OUI = {}            # prefijo hex (6, 7 o 9 dígitos) → (corto, largo)
EQUIPO_CACHE = {"ts": 0, "datos": None, "corriendo": False}


# ─────────────────────────────────────────────────────────────────────────────
# Fabricantes (OUI)
# ─────────────────────────────────────────────────────────────────────────────
def cargar_oui():
    ruta = os.path.join(DATA, "manuf.txt")
    if not os.path.exists(ruta) or time.time() - os.path.getmtime(ruta) > 60 * 86400:
        try:
            subprocess.run(["/usr/bin/curl", "-s", "-L", "--max-time", "90", "-o", ruta + ".tmp",
                            "https://www.wireshark.org/download/automated/data/manuf"], timeout=100, env=ENV)
            if os.path.getsize(ruta + ".tmp") > 500000:
                os.replace(ruta + ".tmp", ruta)
        except Exception as e:
            log("no pude bajar la base de fabricantes:", e)
    if not os.path.exists(ruta):
        return
    tabla = {}
    with open(ruta, encoding="utf-8", errors="replace") as f:
        for l in f:
            if not l.strip() or l.startswith("#"):
                continue
            p = l.rstrip("\n").split("\t")
            pref = p[0].strip()
            corto = p[1].strip() if len(p) > 1 else ""
            largo = p[2].strip() if len(p) > 2 else corto
            bits = 24
            if "/" in pref:
                pref, b = pref.split("/")
                bits = int(b)
            hexs = pref.replace(":", "").replace("-", "").upper()
            tabla[hexs[: bits // 4]] = (corto, largo)
    global OUI
    OUI = tabla


SUFIJOS = re.compile(r"[,.]?\s*(co\.?,?\s*ltd\.?|corporation|corp\.?|inc\.?|incorporated|limited|ltd\.?|llc|"
                     r"gmbh|s\.?a\.?|technologies|technology|electronics|communications?|computer|"
                     r"international|holdings?|group)\b\.?", re.I)


def legible(largo):
    n = largo or ""
    for _ in range(3):
        n = SUFIJOS.sub("", n).strip(" ,.-")
    n = re.sub(r"\s+", " ", n)
    return n[:30] or largo


def fabricante(mac):
    if not mac:
        return None
    h = mac.replace(":", "").upper()
    for n in (9, 7, 6):
        r = OUI.get(h[:n])
        if r:
            return {"corto": legible(r[1]) or r[0], "largo": r[1]}
    return None


MODELOS_APPLE = {
    "AudioAccessory1,1": "HomePod", "AudioAccessory1,2": "HomePod", "AudioAccessory5,1": "HomePod mini",
    "AudioAccessory6,1": "HomePod (2.ª gen.)", "AppleTV5,3": "Apple TV HD", "AppleTV6,2": "Apple TV 4K",
    "AppleTV11,1": "Apple TV 4K (2.ª gen.)", "AppleTV14,1": "Apple TV 4K (3.ª gen.)",
}


def modelo_amigable(m):
    if not m:
        return None
    if m in MODELOS_APPLE:
        return MODELOS_APPLE[m]
    if re.match(r"^(Mac|MacBookPro|MacBookAir|iMac|Macmini)\d", m):
        return "Mac (" + m + ")"
    return m


def mac_privada(mac):
    try:
        return bool(int(mac.split(":")[0], 16) & 0x02)
    except Exception:
        return False


def norm_mac(m):
    try:
        return ":".join(f"{int(x, 16):02x}" for x in m.split(":"))
    except ValueError:
        return None


# ─────────────────────────────────────────────────────────────────────────────
# Utilidades
# ─────────────────────────────────────────────────────────────────────────────
def run(cmd, timeout=15):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=ENV)
        return r.stdout
    except Exception:
        return ""


def pty_por(cmd, segundos):
    """Corre cmd unos segundos en una terminal virtual (dns-sd no entrega su salida sin ella)."""
    m, s = pty.openpty()
    try:
        p = subprocess.Popen(cmd, stdout=s, stderr=s, stdin=subprocess.DEVNULL, close_fds=True, env=ENV)
    except Exception:
        os.close(m)
        os.close(s)
        return ""
    os.close(s)
    buf = b""
    fin = time.time() + segundos
    try:
        while time.time() < fin:
            r, _, _ = select.select([m], [], [], 0.2)
            if r:
                try:
                    ch = os.read(m, 65536)
                except OSError:
                    break
                if not ch:
                    break
                buf += ch
    finally:
        p.kill()
        p.wait()
        os.close(m)
    return buf.decode("utf-8", "replace")


def subred():
    itf = RED.get("interfaz")
    ip = RED.get("ip_local")
    if not itf or not ip:
        return None
    mask = run(["/usr/sbin/ipconfig", "getoption", itf, "subnet_mask"], 5).strip()
    try:
        net = ipaddress.ip_network(f"{ip}/{mask or '255.255.255.0'}", strict=False)
    except ValueError:
        net = ipaddress.ip_network(f"{ip}/24", strict=False)
    if net.num_addresses > 1024:      # redes enormes: sólo la /24 donde estás
        net = ipaddress.ip_network(f"{ip}/24", strict=False)
    return net


def ping_uno(ip):
    out = run(["/sbin/ping", "-c", "1", "-W", "700", "-n", ip], 3)
    m = re.search(r"time=([\d.]+) ms", out)
    t = re.search(r"ttl=(\d+)", out)
    return ip, (float(m.group(1)) if m else None), (int(t.group(1)) if t else None)


def so_por_ttl(ttl):
    """El TTL con que responde un equipo delata la familia de su sistema operativo."""
    if not ttl:
        return None
    if ttl <= 64:
        return "Apple (iPhone/iPad/Mac/Watch), Android o Linux"
    if ttl <= 128:
        return "Windows"
    return "Casa inteligente (enchufes, focos, chips ESP) o equipo de red"


# ── UPnP / SSDP: televisores, Android TV, consolas, routers, decodificadores ──
def ssdp():
    msg = "\r\n".join(["M-SEARCH * HTTP/1.1", "HOST: 239.255.255.250:1900", 'MAN: "ssdp:discover"', "MX: 2",
                        "ST: ssdp:all", "", ""]).encode()
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
    s.settimeout(0.4)
    por_ip = {}
    try:
        for _ in range(2):
            s.sendto(msg, ("239.255.255.250", 1900))
        fin = time.time() + 3.5
        while time.time() < fin:
            try:
                data, (ip, _) = s.recvfrom(65535)
            except socket.timeout:
                continue
            t = data.decode("utf-8", "replace")
            loc = re.search(r"(?im)^location:\s*(\S+)", t)
            srv = re.search(r"(?im)^server:\s*(.+)$", t)
            d = por_ip.setdefault(ip, {"ubicaciones": set(), "servidor": None})
            if loc:
                d["ubicaciones"].add(loc.group(1))
            if srv and not d["servidor"]:
                d["servidor"] = srv.group(1).strip()[:120]
    finally:
        s.close()

    def describir(par):
        ip, d = par
        info = {"servidor_upnp": d["servidor"]}
        for url in sorted(d["ubicaciones"])[:3]:
            xml = run(["/usr/bin/curl", "-s", "--max-time", "3", url], 5)
            for campo, tag in (("nombre_upnp", "friendlyName"), ("fabricante_upnp", "manufacturer"),
                               ("modelo_upnp", "modelName"), ("modelo_num_upnp", "modelNumber"),
                               ("descripcion_upnp", "modelDescription"), ("serie_upnp", "serialNumber")):
                m = re.search(rf"<{tag}>([^<]{{1,120}})</{tag}>", xml)
                if m and not info.get(campo):
                    info[campo] = m.group(1).strip()
            if info.get("nombre_upnp"):
                break
        return ip, info

    with ThreadPoolExecutor(8) as ex:
        return dict(ex.map(describir, por_ip.items()))


def tabla_arp():
    out = run(["/usr/sbin/arp", "-an"], 10)
    t = {}
    for l in out.splitlines():
        m = re.search(r"\((\d+\.\d+\.\d+\.\d+)\) at ([0-9a-f:]+) on (\S+)", l)
        if m and m.group(2) != "ff:ff:ff:ff:ff:ff":
            mac = norm_mac(m.group(2))
            if mac and not m.group(1).endswith(".255"):
                t[m.group(1)] = mac
    return t


def mi_mac(itf):
    out = run(["/sbin/ifconfig", itf], 5)
    m = re.search(r"ether ([0-9a-f:]+)", out)
    return norm_mac(m.group(1)) if m else None


def dns_inverso(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return None


# ─────────────────────────────────────────────────────────────────────────────
# Bonjour / mDNS
# ─────────────────────────────────────────────────────────────────────────────
NOMBRES_SERVICIO = {
    "_airplay._tcp": "AirPlay", "_raop._tcp": "Audio AirPlay", "_googlecast._tcp": "Chromecast / Google",
    "_spotify-connect._tcp": "Spotify Connect", "_ipp._tcp": "Impresora", "_ipps._tcp": "Impresora",
    "_printer._tcp": "Impresora", "_pdl-datastream._tcp": "Impresora", "_uscan._tcp": "Escáner",
    "_scanner._tcp": "Escáner", "_smb._tcp": "Archivos compartidos", "_afpovertcp._tcp": "Archivos (AFP)",
    "_ssh._tcp": "SSH", "_sftp-ssh._tcp": "SFTP", "_http._tcp": "Página web", "_https._tcp": "Página web",
    "_companion-link._tcp": "Dispositivo Apple", "_homekit._tcp": "HomeKit", "_hap._tcp": "HomeKit",
    "_hap._udp": "HomeKit", "_matter._tcp": "Matter", "_matterc._udp": "Matter",
    "_sleep-proxy._udp": "Centro Apple (sleep proxy)", "_device-info._tcp": "Info de equipo",
    "_rdlink._tcp": "Apple", "_amzn-wplay._tcp": "Amazon Fire / Echo", "_sonos._tcp": "Sonos",
    "_bose._tcp": "Bose", "_bose-ctrl._tcp": "Bose", "_mediaremotetv._tcp": "Apple TV", "_touch-able._tcp": "Apple TV",
    "_androidtvremote2._tcp": "Android TV", "_nvstream._tcp": "NVIDIA", "_rfb._tcp": "Compartir pantalla",
    "_workstation._tcp": "Computadora", "_adisk._tcp": "Time Machine", "_daap._tcp": "Música compartida",
    "_meshcop._udp": "Thread (HomeKit/Matter)", "_trel._udp": "Thread", "_dosvc._tcp": "Windows",
    "_hue._tcp": "Philips Hue", "_esphomelib._tcp": "ESPHome", "_axis-video._tcp": "Cámara",
    "_rtsp._tcp": "Cámara / video", "_nvr._tcp": "Grabador de cámaras", "_ewelink._tcp": "Sonoff",
    "_viziocast._tcp": "Vizio", "_lg-smart-device._tcp": "LG", "_samsungmsf._tcp": "Samsung TV",
    "_xbox._tcp": "Xbox", "_psn._tcp": "PlayStation", "_teamviewer._tcp": "TeamViewer",
}


def limpiar_nombre(n):
    n = re.sub(r"^[0-9A-Fa-f]{12}@", "", n)                                  # AirPlay: MAC@Nombre
    n = re.sub(r"^[0-9a-f]{2}-[0-9a-f]{2}-[0-9a-f]{2}-[0-9a-f]{2}\.\d+\s+", "", n, flags=re.I)   # sleep proxy
    n = n.replace("\\032", " ").strip()
    n = re.sub(r"\s*\(\d+\)$", "", n)   # "(4)", "(5611)": contador que agrega Bonjour cuando el nombre choca
    if re.fullmatch(r"[0-9A-Fa-f-]{36}", n) or not n:
        return None
    return n


def bonjour():
    """Devuelve {ip: {"nombres": set, "servicios": set, "txt": {}, "host": str}}."""
    tipos = set()
    for l in pty_por(["/usr/bin/dns-sd", "-B", "_services._dns-sd._udp", "local."], 3).splitlines():
        m = re.search(r"\bAdd\s+\d+\s+-?\d+\s+\S+\s+(_tcp|_udp)\.local\.\s+(_[\w-]+)", l)
        if m:
            tipos.add(m.group(2) + "." + m.group(1))
    instancias = []

    def browse(t):
        out = pty_por(["/usr/bin/dns-sd", "-B", t, "local."], 2)
        res = []
        for l in out.splitlines():
            if " Add " in l:
                partes = re.split(r"\s{2,}", l.strip())
                nombre = partes[-1] if partes else ""
                if nombre and nombre != t:
                    res.append((t, nombre))
        return res

    with ThreadPoolExecutor(8) as ex:
        for r in ex.map(browse, sorted(tipos)):
            instancias += r
    instancias = list(dict.fromkeys(instancias))[:150]

    def resolver(par):
        t, nombre = par
        out = pty_por(["/usr/bin/dns-sd", "-L", nombre, t, "local."], 1.6)
        m = re.search(r"can be reached at (\S+?)\.?:(\d+)", out)
        if not m:
            return None
        host = m.group(1)
        txt = {}
        i = out.find("can be reached at")
        resto = out[i:].split("\n", 1)[1] if "\n" in out[i:] else ""
        for kv in re.findall(r"(\w[\w\-]*)=((?:\\ |[^\s])*)", resto.split("\n")[0] if resto else ""):
            txt[kv[0]] = kv[1].replace("\\ ", " ")[:120]
        try:
            ips = {ai[4][0] for ai in socket.getaddrinfo(host, None, socket.AF_INET)}
        except Exception:
            ips = set()
        return {"tipo": t, "nombre": nombre, "host": host.rstrip("."), "puerto": int(m.group(2)), "txt": txt, "ips": ips}

    por_ip = {}
    with ThreadPoolExecutor(12) as ex:
        for r in ex.map(resolver, instancias):
            if not r:
                continue
            for ip in r["ips"]:
                d = por_ip.setdefault(ip, {"nombres": set(), "servicios": set(), "txt": {}, "host": None,
                                           "registros": []})
                limpio = limpiar_nombre(r["nombre"])
                if limpio:
                    d["nombres"].add(limpio)
                if r["tipo"] in NOMBRES_SERVICIO:
                    d["servicios"].add(NOMBRES_SERVICIO[r["tipo"]])
                d["host"] = d["host"] or r["host"]
                d["registros"].append({"tipo": r["tipo"], "nombre": r["nombre"], "puerto": r["puerto"]})
                for k, v in r["txt"].items():
                    d["txt"].setdefault(k, v)
    return por_ip


# ─────────────────────────────────────────────────────────────────────────────
# Tipo de dispositivo (heurística)
# ─────────────────────────────────────────────────────────────────────────────
def adivinar_tipo(d):
    fab = " ".join([(d.get("fabricante") or {}).get("corto") or "", (d.get("fabricante") or {}).get("largo") or "",
                    d.get("fabricante_upnp") or "", (d.get("router") or {}).get("fabricante") or ""]).lower()
    upnp = " ".join([d.get("modelo_upnp") or "", d.get("modelo_num_upnp") or "", d.get("descripcion_upnp") or ""]).lower()
    rt = d.get("router") or {}
    hn = " ".join([d.get("hostname") or "", rt.get("nombre_dhcp") or "", rt.get("apodo") or ""]).lower()
    serv = " ".join(d.get("servicios") or []).lower()
    nom = " ".join([d.get("nombre_bonjour") or "", d.get("hostname") or "", d.get("modelo") or ""]).lower()
    puertos = {p["puerto"] for p in (d.get("puertos") or [])}
    if d.get("es_router"):
        return "router"
    if d.get("mesh") or re.search(r"router|access point|zenwifi|repeater|repetidor|mesh|deco|orbi|eero", upnp):
        return "red"
    if re.search(r"soundtouch|speaker|audio device|sonos", upnp):
        return "bocina"
    if re.search(r"tv|television|bravia|roku|chromecast|fire tv|media renderer", upnp):
        return "tv"
    if d.get("es_yo"):
        return "mac"
    modelo = (d.get("modelo") or "").lower()
    if "homepod" in modelo or "soundtouch" in modelo:
        return "bocina"
    if "apple tv" in modelo:
        return "tv"
    if re.search(r"\b(xvr|nvr|dvr|ipcam|camara|camera|cam\d)", hn):
        return "camara"
    if re.search(r"(^|[-_ ])(tab|ipad|galaxy-tab|tablet)", hn):
        return "tablet"
    if re.search(r"(iphone|android|galaxy|pixel|redmi|moto)", hn):
        return "telefono"
    if re.search(r"(watch)", hn):
        return "reloj"
    if re.search(r"^(mac|mbp|macbook|imac|mac-mini|macmini)|desktop-|laptop-|^pc-", hn):
        return "computadora"
    if "impresora" in serv or "escáner" in serv or 9100 in puertos or 631 in puertos or \
            any(x in fab for x in ("epson", "brother", "canon", "hewlett", "hp", "xerox", "kyocera", "ricoh", "lexmark")):
        return "impresora"
    if "apple tv" in serv or "appletv" in nom or "apple tv" in nom:
        return "tv"
    if any(x in nom for x in ("iphone",)):
        return "telefono"
    if any(x in nom for x in ("ipad",)):
        return "tablet"
    if any(x in nom for x in ("macbook", "imac", "mac mini", "mac-mini", "macpro", "mac studio")) or "computadora" in serv:
        return "computadora"
    if "watch" in nom:
        return "reloj"
    if any(x in serv for x in ("bocina", "sonos", "bose", "spotify")) or any(x in fab for x in ("bose", "sonos")) or \
            any(x in nom for x in ("homepod", "speaker", "bocina", "echo", "soundbar")):
        return "bocina"
    if any(x in serv for x in ("chromecast", "android tv", "samsung tv", "lg", "vizio", "fire")) or \
            any(x in fab for x in ("roku", "vizio", "tcl", "hisense")) or any(x in nom for x in (" tv", "tv-", "roku", "bravia")):
        return "tv"
    if "cámara" in serv or 554 in puertos or any(x in fab for x in ("hikvision", "dahua", "ezviz", "reolink", "wyze", "axis")):
        return "camara"
    if any(x in serv for x in ("xbox", "playstation")) or any(x in fab for x in ("nintendo", "sony interactive")):
        return "consola"
    if any(x in serv for x in ("homekit", "matter", "hue", "esphome", "sonoff", "thread")) or \
            any(x in fab for x in ("espressif", "tuya", "shelly", "tp-link", "xiaomi", "signify", "ecobee", "nest", "ring", "electric imp", "electricimp")):
        return "iot"
    if 62078 in puertos:
        return "telefono"
    if (d.get("ttl") or 0) > 128:      # lwIP (ESP8266/ESP32, la mayoría de enchufes y focos) responde con TTL 255
        return "iot"
    if any(x in fab for x in ("samsung", "huawei", "oneplus", "motorola", "oppo", "vivo", "honor")):
        return "telefono"
    if (d.get("ttl") or 0) in range(65, 129) and not d.get("es_router"):
        return "computadora"
    if 3389 in puertos or 445 in puertos or "windows" in serv or any(x in fab for x in ("dell", "lenovo", "intel", "asustek", "micro-star", "gigabyte")):
        return "computadora"
    if any(x in fab for x in ("ubiquiti", "mikrotik", "cisco", "aruba", "netgear", "d-link", "zyxel", "eero")):
        return "red"
    if "apple" in fab or "dispositivo apple" in serv:
        return "apple"
    return "desconocido"


# ─────────────────────────────────────────────────────────────────────────────
# Escaneo de la red
# ─────────────────────────────────────────────────────────────────────────────
def escanear():
    with LOCK:
        if ESCANEO["corriendo"]:
            return
        ESCANEO.update(corriendo=True, fase="Buscando equipos en la red…", error=None)
    t0 = time.time()
    try:
        if not RED.get("conectado"):
            raise RuntimeError("Sin conexión de red.")
        red = RED.get("clave")
        net = subred()
        if not net:
            raise RuntimeError("No pude leer la subred.")
        ips = [str(h) for h in net.hosts()]
        vivos, ttls = {}, {}
        with ThreadPoolExecutor(64) as ex:
            for ip, rtt, ttl in ex.map(ping_uno, ips):
                if rtt is not None:
                    vivos[ip] = rtt
                    ttls[ip] = ttl
        ESCANEO["fase"] = "Preguntando nombres por Bonjour…"
        b = {}
        try:
            b = bonjour()
        except Exception as e:
            log("bonjour:", e)
        ESCANEO["fase"] = "Preguntando por UPnP (TVs, Android, consolas)…"
        up = {}
        try:
            up = ssdp()
        except Exception as e:
            log("ssdp:", e)
        arp = tabla_arp()
        rclientes = {}
        if routers.CFG.get(RED.get("clave") or ""):
            ESCANEO["fase"] = "Preguntando nombres al router…"
            rclientes = routers.clientes_red_actual(maximo_s=60)
            for m, c in rclientes.items():
                if c.get("en_linea") and c.get("ip") and c["ip"] not in arp:
                    try:
                        if ipaddress.ip_address(c["ip"]) in net:
                            arp[c["ip"]] = m
                    except ValueError:
                        pass
        ESCANEO["fase"] = "Identificando fabricantes…"
        gw = RED.get("gateway")
        yo_ip = RED.get("ip_local")
        yo_mac = mi_mac(RED.get("interfaz") or "en0")
        if yo_ip and yo_mac:
            arp[yo_ip] = yo_mac
        candidatos = {ip: mac for ip, mac in arp.items() if ipaddress.ip_address(ip) in net}
        pref_router = (candidatos.get(gw) or "")[:8]   # mismos 3 primeros bytes que el router = nodo mesh/repetidor
        with ThreadPoolExecutor(32) as ex:
            inversos = dict(zip(candidatos, ex.map(dns_inverso, candidatos)))
        ahora = time.time()
        previos = {r["mac"]: r for r in db_all("SELECT * FROM dispositivos WHERE red=?", (red,))}
        primer_escaneo_red = not previos
        nuevos = []
        for ip, mac in candidatos.items():
            info = b.get(ip, {})
            txt = info.get("txt", {})
            modelo_raw = txt.get("model") or txt.get("md") or txt.get("ty") or txt.get("rpMd") or txt.get("am")
            modelo = modelo_amigable(modelo_raw)
            nombres = sorted(info.get("nombres", []), key=len)
            host = inversos.get(ip)
            if host and (host == ip or host.endswith(".in-addr.arpa")):
                host = None
            u = up.get(ip, {})
            rc = rclientes.get(mac)
            d = {"mac": mac, "red": red, "ip": ip, "rtt": vivos.get(ip), "ttl": ttls.get(ip),
                 "so_probable": so_por_ttl(ttls.get(ip)), **{k: v for k, v in u.items() if v},
                 "fabricante": fabricante(mac), "privada": mac_privada(mac),
                 "hostname": host or (info.get("host") or None),
                 "nombre_bonjour": nombres[0] if nombres else None,
                 "otros_nombres": nombres[1:6], "servicios": sorted(info.get("servicios", [])),
                 "modelo": modelo, "modelo_id": modelo_raw if modelo_raw != modelo else None, "txt": txt, "registros": info.get("registros", [])[:20],
                 "es_router": ip == gw, "es_yo": ip == yo_ip, "router": rc,
                 "mesh": bool(pref_router) and ip != gw and mac[:8] == pref_router and not mac_privada(mac)}
            if d["mesh"] and not d["nombre_bonjour"]:
                d["modelo"] = d["modelo"] or "Nodo del router (mesh / repetidor)"
            prev = previos.get(mac)
            extra = json.loads(prev["datos"]) if prev else {}
            if not rc and extra.get("router"):
                d["router"] = extra["router"]          # se conserva lo último que dijo el router
            if not d["fabricante"] and (d.get("router") or {}).get("fabricante") and not d["privada"]:
                d["fabricante"] = {"corto": d["router"]["fabricante"], "largo": d["router"]["fabricante"]}
            if not d.get("ttl") and extra.get("ttl"):
                d["ttl"], d["so_probable"] = extra["ttl"], extra.get("so_probable")
            if not d["modelo"] and (u.get("modelo_upnp") or u.get("descripcion_upnp")):
                d["modelo"] = " ".join(x for x in (u.get("fabricante_upnp"), u.get("modelo_upnp")) if x) or u.get("descripcion_upnp")
            if not d["nombre_bonjour"] and u.get("nombre_upnp"):
                d["nombre_bonjour"] = u["nombre_upnp"]
            for k in ("puertos", "web", "analizado"):
                if k in extra:
                    d[k] = extra[k]
            d["tipo"] = adivinar_tipo(d)
            if prev:
                db_exec("UPDATE dispositivos SET ip=?, ultimo=?, datos=? WHERE mac=? AND red=?",
                        (ip, ahora, json.dumps(d, ensure_ascii=False), mac, red))
            else:
                db_exec("INSERT INTO dispositivos (mac, red, ip, primero, ultimo, nombre, conocido, nota, datos) "
                        "VALUES (?,?,?,?,?,?,?,?,?)",
                        (mac, red, ip, ahora, ahora, None, 1 if (primer_escaneo_red or d["es_yo"] or d["es_router"]) else 0,
                         "", json.dumps(d, ensure_ascii=False)))
                if not primer_escaneo_red:
                    nuevos.append(d)
        for d in nuevos:
            quien = d.get("nombre_bonjour") or d.get("hostname") or \
                ((d.get("fabricante") or {}).get("corto")) or ("MAC privada" if d["privada"] else "desconocido")
            texto = f"Nuevo dispositivo en {RED.get('nombre')}: {quien} ({d['ip']})"
            db_exec("INSERT INTO eventos VALUES (?,?,?)", (ahora, "dispositivo", texto))
            if avisar:
                avisar("Nuevo dispositivo en tu red", texto)
        ESCANEO.update(ts=ahora, duracion=round(time.time() - t0, 1), red=red, nuevos=len(nuevos),
                       encontrados=len(candidatos))
    except Exception as e:
        ESCANEO["error"] = str(e)
        log("escaneo:", e)
    finally:
        ESCANEO.update(corriendo=False, fase=None)


PUERTOS_SONDEO = {
    21: "FTP", 22: "SSH", 23: "Telnet", 53: "DNS", 80: "Web", 139: "NetBIOS", 443: "Web segura", 445: "Archivos Windows (SMB)",
    515: "Impresora (LPD)", 548: "Archivos Apple (AFP)", 554: "Video RTSP (cámara)", 631: "Impresora (IPP)",
    1883: "MQTT (IoT)", 1900: "UPnP", 3389: "Escritorio remoto Windows", 5000: "Web/UPnP", 5353: "mDNS",
    5900: "Compartir pantalla (VNC)", 7000: "AirPlay", 8000: "Web alterno", 8008: "Chromecast", 8009: "Chromecast",
    8080: "Web alterno", 8443: "Web segura alterna", 8888: "Web alterno", 9100: "Impresora (RAW)",
    49152: "UPnP", 62078: "iPhone/iPad (sincronización)", 10001: "Ubiquiti", 32400: "Plex",
}


def sondear_puerto(ip, p):
    s = socket.socket()
    s.settimeout(0.8)
    try:
        s.connect((ip, p))
        return p
    except Exception:
        return None
    finally:
        s.close()


def titulo_web(ip, puerto, https):
    url = f"{'https' if https else 'http'}://{ip}:{puerto}/"
    out = run(["/usr/bin/curl", "-s", "-k", "-L", "--max-time", "4", "-r", "0-20000", "-A", "Mozilla/5.0",
               "-D", "-", url], 6)
    t = re.search(r"<title[^>]*>(.*?)</title>", out, re.I | re.S)
    srv = re.search(r"^server:\s*(.+)$", out, re.I | re.M)
    if not t and not srv:
        return None
    return {"url": url, "titulo": re.sub(r"\s+", " ", t.group(1)).strip()[:120] if t else None,
            "servidor": srv.group(1).strip()[:80] if srv else None}


def analizar(mac):
    red = RED.get("clave")
    fila = (db_all("SELECT * FROM dispositivos WHERE mac=? AND red=?", (mac, red)) or [None])[0]
    if not fila or mac in ANALIZANDO:
        return
    ANALIZANDO.add(mac)
    try:
        d = json.loads(fila["datos"])
        ip = fila["ip"]
        with ThreadPoolExecutor(32) as ex:
            abiertos = [p for p in ex.map(lambda p: sondear_puerto(ip, p), PUERTOS_SONDEO) if p]
        d["puertos"] = [{"puerto": p, "servicio": PUERTOS_SONDEO[p]} for p in sorted(abiertos)]
        for _ in range(4):        # los teléfonos en reposo a veces tardan en despertar
            _, rtt, ttl = ping_uno(ip)
            if ttl:
                d["ttl"], d["so_probable"] = ttl, so_por_ttl(ttl)
                break
        webs = []
        for p, https in ((80, False), (443, True), (8080, False), (8443, True), (8000, False)):
            if p in abiertos:
                w = titulo_web(ip, p, https)
                if w:
                    webs.append(w)
        d["web"] = webs
        d["analizado"] = time.time()
        d["tipo"] = adivinar_tipo(d)
        db_exec("UPDATE dispositivos SET datos=? WHERE mac=? AND red=?", (json.dumps(d, ensure_ascii=False), mac, red))
    except Exception as e:
        log("analizar:", e)
    finally:
        ANALIZANDO.discard(mac)


def lista(todas=False):
    red = RED.get("clave")
    filas = db_all("SELECT * FROM dispositivos" + ("" if todas else " WHERE red=?") + " ORDER BY ultimo DESC",
                   () if todas else (red,))
    ult = ESCANEO.get("ts") if ESCANEO.get("red") == red else None
    out = []
    for f in filas:
        d = json.loads(f["datos"])
        d.update({"primero": f["primero"], "ultimo": f["ultimo"], "nombre": f["nombre"], "conocido": bool(f["conocido"]),
                  "nota": f["nota"] or "", "en_linea": bool(ult and f["ultimo"] >= ult - 1),
                  "analizando": f["mac"] in ANALIZANDO})
        out.append(d)
    return out


def hilo():
    time.sleep(8)
    threading.Thread(target=cargar_oui, daemon=True).start()
    ultima_red = None
    ultimo = 0
    while True:
        try:
            red = RED.get("clave")
            if RED.get("conectado") and red and (red != ultima_red or time.time() - ultimo > 600):
                if not OUI:
                    cargar_oui()
                escanear()
                ultima_red, ultimo = red, time.time()
        except Exception as e:
            log("dispositivos:", e)
        time.sleep(10)


# ─────────────────────────────────────────────────────────────────────────────
# Conectados a esta Mac (system_profiler)
# ─────────────────────────────────────────────────────────────────────────────
ETIQUETAS = {
    "device_address": "Dirección", "device_firmwareVersion": "Firmware", "device_minorType": "Tipo",
    "device_productID": "ID de producto", "device_vendorID": "ID de fabricante", "device_serialNumber": "Número de serie",
    "device_serialNumberLeft": "Serie (izquierdo)", "device_serialNumberRight": "Serie (derecho)",
    "device_caseVersion": "Versión del estuche", "device_rssi": "Señal (dBm)", "device_batteryLevelMain": "Batería",
    "device_batteryLevelLeft": "Batería izq.", "device_batteryLevelRight": "Batería der.",
    "device_batteryLevelCase": "Batería estuche", "device_services": "Servicios", "device_isconnected": "Conectado",
    "USBDeviceKeySerialNumber": "Número de serie", "USBDeviceKeyVendorName": "Fabricante",
    "USBDeviceKeyVendorID": "ID de fabricante", "USBDeviceKeyProductID": "ID de producto",
    "USBDeviceKeyLinkSpeed": "Velocidad", "USBDeviceKeyProductVersion": "Versión", "USBKeyHardwareType": "Tipo",
    "USBDeviceKeyPowerAllocation": "Energía asignada", "USBDeviceKeyManufacturer": "Fabricante",
    "_spdisplays_display-serial-number": "Número de serie", "_spdisplays_resolution": "Resolución",
    "_spdisplays_display-year": "Año de fabricación", "_spdisplays_display-week": "Semana de fabricación",
    "_spdisplays_display-vendor-id": "ID de fabricante", "_spdisplays_display-product-id": "ID de producto",
    "spdisplays_connection_type": "Conexión", "spdisplays_main": "Principal", "spdisplays_mirror": "Espejo",
    "sppci_model": "Modelo", "sppci_cores": "Núcleos de GPU", "spdisplays_vendor": "Fabricante",
    "coreaudio_device_manufacturer": "Fabricante", "coreaudio_device_transport": "Conexión",
    "coreaudio_device_srate": "Frecuencia (Hz)", "coreaudio_device_input": "Entradas", "coreaudio_device_output": "Salidas",
    "coreaudio_default_audio_output_device": "Salida predeterminada", "coreaudio_default_audio_input_device": "Entrada predeterminada",
    "spcamera_model-id": "Modelo", "spcamera_unique-id": "ID único",
    "printerfirmwareversion": "Firmware", "status": "Estado", "uri": "Dirección", "ppd": "Controlador",
    "default": "Predeterminada", "shared": "Compartida", "scanner": "Escáner",
    "vendor_name_key": "Fabricante", "device_name_key": "Nombre", "device_id_key": "ID", "mode_key": "Modo",
    "switch_version_key": "Versión", "link_speed_key": "Velocidad", "receptacle_status_key": "Estado del puerto",
    "sppower_battery_cycle_count": "Ciclos de carga", "sppower_battery_health": "Condición",
    "sppower_battery_health_maximum_capacity": "Capacidad máxima", "sppower_battery_serial_number": "Número de serie",
    "sppower_battery_state_of_charge": "Carga actual (%)", "sppower_battery_fully_charged": "Carga completa",
    "sppower_battery_is_charging": "Cargando", "sppower_battery_at_warn_level": "Batería baja",
}
VALORES = {"spdisplays_yes": "sí", "spdisplays_no": "no", "spdisplays_on": "sí", "spdisplays_off": "no",
           "spdisplays_supported": "sí", "spaudio_yes": "sí", "spaudio_no": "no", "attrib_Yes": "sí", "attrib_No": "no",
           "TRUE": "sí", "FALSE": "no", "Yes": "sí", "No": "no", "yes": "sí", "no": "no",
           "coreaudio_device_type_usb": "USB", "coreaudio_device_type_bluetooth": "Bluetooth",
           "coreaudio_device_type_builtin": "Integrado", "coreaudio_device_type_hdmi": "HDMI",
           "coreaudio_device_type_displayport": "DisplayPort", "coreaudio_device_type_virtual": "Virtual",
           "coreaudio_device_type_airplay": "AirPlay", "coreaudio_device_type_unknown": "Otro (Continuidad)",
           "coreaudio_device_type_thunderbolt": "Thunderbolt", "coreaudio_device_type_aggregate": "Agregado",
           "sppci_vendor_Apple": "Apple", "spdisplays_builtin": "Integrada"}
IGNORAR = {"_items", "spdisplays_ndrvs", "_properties", "coreaudio_input_source", "coreaudio_output_source",
           "domain_uuid_key", "route_string_key", "switch_uid_key", "USBKeyLocationID", "Driver"}


def bonito(k):
    if k in ETIQUETAS:
        return ETIQUETAS[k]
    k = re.sub(r"^(_?spdisplays_|sppower_|device_|coreaudio_|spcamera_|USBDeviceKey|USBKey|sppci_|_)", "", k)
    k = k.replace("_", " ").replace("-", " ")
    return k[:1].upper() + k[1:]


def campos(d):
    out = []
    for k, v in d.items():
        if k in IGNORAR or k == "_name" or isinstance(v, (list, dict)):
            continue
        v = VALORES.get(str(v), str(v)).replace("​", "")
        if v in ("", "Not Provided", "none ", "-"):
            continue
        out.append({"k": bonito(k), "v": v, "serie": "serie" in bonito(k).lower() or "serial" in k.lower()})
    return out


def sp(tipo):
    for intento in range(2):      # en paralelo, a veces system_profiler regresa vacío: se reintenta
        out = run(["/usr/sbin/system_profiler", tipo, "-json", "-detailLevel", "full"], 40)
        try:
            r = json.loads(out).get(tipo, [])
        except Exception:
            r = []
        if r:
            return r
        time.sleep(0.5)
    return []


def equipo():
    with ThreadPoolExecutor(4) as ex:
        tipos = ["SPBluetoothDataType", "SPUSBHostDataType", "SPThunderboltDataType", "SPDisplaysDataType",
                 "SPAudioDataType", "SPCameraDataType", "SPPrintersDataType", "SPPowerDataType"]
        res = dict(zip(tipos, ex.map(sp, tipos)))
    cats = []

    # Bluetooth
    bt = (res["SPBluetoothDataType"] or [{}])[0]
    conectados, emparejados, cerca = [], [], []
    for grupo, destino in (("device_connected", conectados), ("device_not_connected", emparejados)):
        for item in bt.get(grupo, []) or []:
            for nombre, info in item.items():
                c = {"nombre": nombre, "tipo": info.get("device_minorType") or "Bluetooth", "campos": campos(info),
                     "conectado": grupo == "device_connected"}
                if grupo == "device_not_connected" and "device_rssi" in info and "device_firmwareVersion" not in info \
                        and "device_serialNumber" not in info:
                    c["rssi"] = int(info["device_rssi"]) if str(info["device_rssi"]).lstrip("-").isdigit() else None
                    cerca.append(c)
                else:
                    destino.append(c)
    ctrl = bt.get("controller_properties") or {}
    cats.append({"id": "bluetooth", "titulo": "Bluetooth conectados", "items": conectados,
                 "nota": f"Controlador: {ctrl.get('controller_chipset', '')} · {ctrl.get('controller_firmwareVersion', '')}".strip(" ·")})
    cats.append({"id": "bt_emparejados", "titulo": "Bluetooth emparejados (no conectados)", "items": emparejados})
    if cerca:
        cerca.sort(key=lambda c: -(c.get("rssi") or -200))
        cats.append({"id": "bt_cerca", "titulo": "Equipos Bluetooth cerca de ti",
                     "nota": "Otros equipos que la Mac detecta alrededor (señal: más cerca de 0 = más cerca).", "items": cerca})

    # USB
    usb = []

    def walk_usb(nodos):
        for n in nodos or []:
            if n.get("USBKeyHardwareType") != "Built-in" or n.get("_items"):
                if "Bus" not in (n.get("_name") or "") or n.get("USBDeviceKeyProductID"):
                    usb.append({"nombre": n.get("_name") or "USB", "tipo": n.get("USBDeviceKeyVendorName") or "USB",
                                "campos": campos(n), "conectado": True})
            walk_usb(n.get("_items"))
    walk_usb(res["SPUSBHostDataType"])
    usb = [u for u in usb if not u["nombre"].endswith("Bus")]
    cats.append({"id": "usb", "titulo": "USB", "items": usb})

    # Thunderbolt
    tb = []

    def walk_tb(nodos, raiz=True):
        for n in nodos or []:
            if not raiz:
                tb.append({"nombre": n.get("device_name_key") or n.get("_name"), "tipo": n.get("vendor_name_key") or "Thunderbolt",
                           "campos": campos(n), "conectado": True})
            walk_tb(n.get("_items"), False)
    walk_tb(res["SPThunderboltDataType"])
    cats.append({"id": "thunderbolt", "titulo": "Thunderbolt", "items": tb})

    # Pantallas
    pant = []
    for gpu in res["SPDisplaysDataType"] or []:
        for p in gpu.get("spdisplays_ndrvs") or []:
            pant.append({"nombre": p.get("_name"), "tipo": "Pantalla", "campos": campos(p), "conectado": True})
    gpus = [{"nombre": g.get("_name"), "tipo": "GPU", "campos": campos(g), "conectado": True} for g in res["SPDisplaysDataType"] or []]
    cats.append({"id": "pantallas", "titulo": "Pantallas", "items": pant})

    # Audio
    aud = []
    for grp in res["SPAudioDataType"] or []:
        for a in grp.get("_items") or []:
            aud.append({"nombre": a.get("_name"), "tipo": VALORES.get(a.get("coreaudio_device_transport"), "Audio"),
                        "campos": campos(a), "conectado": True})
    cats.append({"id": "audio", "titulo": "Audio", "items": aud})

    cats.append({"id": "camaras", "titulo": "Cámaras", "items": [
        {"nombre": c.get("_name"), "tipo": "Cámara", "campos": campos(c), "conectado": True} for c in res["SPCameraDataType"] or []]})
    impr = []
    for grp in res["SPPrintersDataType"] or []:
        impr.append({"nombre": grp.get("_name"), "tipo": "Impresora", "campos": campos(grp),
                     "conectado": grp.get("status") not in ("offline",)})
    cats.append({"id": "impresoras", "titulo": "Impresoras configuradas", "items": impr})

    mac = []
    for grp in res["SPPowerDataType"] or []:
        if grp.get("_name") == "spbattery_information":
            cs = []
            for sub in ("sppower_battery_charge_info", "sppower_battery_health_info", "sppower_battery_model_info"):
                cs += campos(grp.get(sub) or {})
            mac.append({"nombre": "Batería de la Mac", "tipo": "Batería", "campos": cs, "conectado": True})
    mac += gpus
    cats.append({"id": "esta_mac", "titulo": "Esta Mac", "items": mac})
    return [c for c in cats if c["items"] or c["id"] in ("bluetooth", "usb")]


def equipo_cache(forzar=False):
    if EQUIPO_CACHE["datos"] is None or forzar or time.time() - EQUIPO_CACHE["ts"] > 120:
        if not EQUIPO_CACHE["corriendo"]:
            EQUIPO_CACHE["corriendo"] = True
            try:
                EQUIPO_CACHE["datos"] = equipo()
                EQUIPO_CACHE["ts"] = time.time()
            finally:
                EQUIPO_CACHE["corriendo"] = False
    return {"ts": EQUIPO_CACHE["ts"], "categorias": EQUIPO_CACHE["datos"] or []}


# ─────────────────────────────────────────────────────────────────────────────
def iniciar(data_dir, red, env, _db_exec, _db_all, _log, _avisar=None):
    global DATA, RED, ENV, db_exec, db_all, log, avisar
    DATA, RED, ENV, db_exec, db_all, log, avisar = data_dir, red, env, _db_exec, _db_all, _log, _avisar
    db_exec("CREATE TABLE IF NOT EXISTS dispositivos (mac TEXT, red TEXT, ip TEXT, primero REAL, ultimo REAL, "
            "nombre TEXT, conocido INTEGER, nota TEXT, datos TEXT, PRIMARY KEY (mac, red))")
    threading.Thread(target=hilo, daemon=True).start()


def api_get(ruta, q):
    if ruta == "/api/dispositivos":
        todas = (q.get("todas") or ["0"])[0] == "1"
        return 200, {"red": {"nombre": RED.get("nombre"), "clave": RED.get("clave"),
                             "subred": str(subred() or "")},
                     "escaneo": dict(ESCANEO), "lista": lista(todas), "base_fabricantes": len(OUI)}
    if ruta == "/api/equipo":
        return 200, equipo_cache((q.get("forzar") or ["0"])[0] == "1")
    return None


def api_post(ruta, b):
    if ruta == "/api/dispositivos/escanear":
        threading.Thread(target=escanear, daemon=True).start()
        return 200, {"ok": True}
    if ruta == "/api/dispositivos/analizar":
        threading.Thread(target=analizar, args=(str(b.get("mac") or ""),), daemon=True).start()
        return 200, {"ok": True}
    if ruta == "/api/dispositivos/editar":
        mac = str(b.get("mac") or "")
        red = RED.get("clave")
        campos_ = []
        args = []
        if "nombre" in b:
            campos_.append("nombre=?")
            args.append(str(b["nombre"] or "").strip()[:60] or None)
        if "conocido" in b:
            campos_.append("conocido=?")
            args.append(1 if b["conocido"] else 0)
        if "nota" in b:
            campos_.append("nota=?")
            args.append(str(b["nota"] or "").strip()[:300])
        if campos_:
            db_exec(f"UPDATE dispositivos SET {', '.join(campos_)} WHERE mac=? AND red=?", (*args, mac, red))
        return 200, {"ok": True}
    if ruta == "/api/dispositivos/olvidar":
        db_exec("DELETE FROM dispositivos WHERE mac=? AND red=?", (str(b.get("mac") or ""), RED.get("clave")))
        return 200, {"ok": True}
    return None

"""Monitor de Red — pestaña Dominios.

Cada usuario da de alta SUS dominios (pegando una lista, uno por uno o importándolos de un servidor de la
pestaña Servidores). Todo se revisa desde esta Mac con información pública: no hace falta ninguna cuenta.

- Vencimiento del dominio: RDAP (gTLD: .com, .net, .org…) y WHOIS puerto 43 para lo que no tiene RDAP (.mx).
- Certificado SSL: vencimiento, emisor y si es válido para ese nombre.
- Sitio: responde o no (cada 10 min), a dónde redirige y cuánto tarda.
- DNS: a qué IP apunta; avisa si cambia respecto a la que el usuario aceptó.
- Correo: MX, SPF, DMARC y DKIM (selector «default» de cPanel). Avisa si cambian respecto a lo aceptado,
  si el SPF está mal formado o pasa de 10 consultas, y si NO autoriza la IP que de verdad envía el correo
  (la de un servidor de la pestaña Servidores, cuando el dominio vive ahí).

Configuración (lo que el usuario capturó) en data/dominios.json; resultados en data/dominios_estado.json.
"""
import json
import os
import re
import socket
import ssl
import subprocess
import threading
import time
import ipaddress
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

DATA = RUTA_CFG = RUTA_EST = None
log = print
avisar = None
servidores = None          # módulo servidores (para importar y para nombrar la IP del servidor)

LOCK = threading.Lock()
CFG = {"dominios": []}     # [{"dominio", "nota", "agregado", "dns_base": [ips] | None}]
EST = {}                   # dominio → resultados
REG = {}                   # dominio registrable → resultado de registro (compartido entre subdominios)
REG_SEM = threading.Semaphore(2)   # WHOIS/RDAP de a dos: los servidores WHOIS bloquean a quien pregunta mucho
PEDIDOS = set()            # dominios con revisión completa pedida ("*" = todos)
AVISADOS = {}              # (dominio, clave) → último nivel notificado

CADA = {"web": 600, "ssl": 6 * 3600, "dns": 6 * 3600, "correo": 6 * 3600, "registro": 24 * 3600}
REINTENTO_REGISTRO = 3600
REF = {
    "registro": {"titulo": "Vencimiento del dominio", "dias": [60, 30, 7]},
    "ssl": {"titulo": "Certificado SSL", "dias": [20, 7]},
}
SEGUNDO_NIVEL = {"com", "net", "org", "edu", "gob", "nom", "co", "ac", "gov", "mil", "ne", "or", "go"}
UA = "Mozilla/5.0 (Macintosh) MonitorDeRed"

RDAP_BOOT = {"ts": 0, "tld": {}}
WHOIS_SRV = {}


# ─────────────────────────────────────────────────────────────────────────────
# Utilidades
# ─────────────────────────────────────────────────────────────────────────────
def normalizar(txt):
    """'https://www.Ejemplo.com.mx/contacto' → 'ejemplo.com.mx' (conserva subdominios que no sean www)."""
    t = (txt or "").strip().lower()
    t = re.sub(r"^[a-z]+://", "", t)
    t = t.split("/")[0].split("?")[0].split("#")[0].split(":")[0].strip(".")
    if t.startswith("www."):
        t = t[4:]
    try:
        t = t.encode("idna").decode()
    except Exception:
        return None
    if not re.fullmatch(r"(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}", t):
        return None
    return t


def registrable(dom):
    """www.ejemplo.com → ejemplo.com ; tienda.ejemplo.com.mx → ejemplo.com.mx"""
    p = dom.split(".")
    if len(p) >= 3 and p[-2] in SEGUNDO_NIVEL and len(p[-1]) == 2:
        return ".".join(p[-3:])
    return ".".join(p[-2:])


def limpiar_registrador(t):
    """'AKKY ONLINE SOLUTIONS, S.A. DE C.V.' → 'AKKY ONLINE SOLUTIONS' ; 'GoDaddy.com, LLC' → 'GoDaddy.com'"""
    if not t:
        return t
    t = re.sub(r"(?i)[,\s]+(llc|inc\.?|ltd\.?|limited|s\.?a\.?( de c\.?v\.?)?|s\. de r\.l\.( de c\.v\.)?|gmbh|corp\.?)\s*$", "", t.strip())
    return t.strip(" ,")[:60]


def dias_hasta(fecha_iso):
    if not fecha_iso:
        return None
    try:
        d = datetime.fromisoformat(fecha_iso[:10])
        return (d.date() - datetime.now().date()).days
    except ValueError:
        return None


def run(cmd, timeout):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.returncode, r.stdout, r.stderr
    except subprocess.TimeoutExpired:
        return -9, "", "timeout"
    except Exception as e:
        return -1, "", str(e)


def fecha_iso(txt):
    """Convierte las mil formas de fecha de WHOIS/RDAP a AAAA-MM-DD."""
    if not txt:
        return None
    t = txt.strip()
    m = re.match(r"(\d{4})-(\d{2})-(\d{2})", t)
    if m:
        return "-".join(m.groups())
    for fmt in ("%d-%b-%Y", "%d/%m/%Y", "%Y.%m.%d", "%d.%m.%Y", "%b %d %Y", "%Y/%m/%d"):
        try:
            return datetime.strptime(t.split(" ")[0] if fmt != "%b %d %Y" else t[:11], fmt).strftime("%Y-%m-%d")
        except ValueError:
            continue
    return None


# ─────────────────────────────────────────────────────────────────────────────
# Registro (vencimiento del dominio)
# ─────────────────────────────────────────────────────────────────────────────
def rdap_base(tld):
    if time.time() - RDAP_BOOT["ts"] > 7 * 86400:
        rc, out, _ = run(["/usr/bin/curl", "-sSf", "--max-time", "20", "https://data.iana.org/rdap/dns.json"], 30)
        if rc == 0:
            try:
                d = json.loads(out)
                RDAP_BOOT["tld"] = {t: s[0] for svc in d["services"] for t in svc[0] for s in [svc[1]] if s}
                RDAP_BOOT["ts"] = time.time()
            except Exception:
                pass
    return RDAP_BOOT["tld"].get(tld)


def whois43(servidor, consulta, timeout=15):
    with socket.create_connection((servidor, 43), timeout=timeout) as s:
        s.settimeout(timeout)
        s.sendall((consulta + "\r\n").encode())
        partes = []
        while True:
            b = s.recv(8192)
            if not b:
                break
            partes.append(b)
            if sum(len(x) for x in partes) > 200000:
                break
    return b"".join(partes).decode("utf-8", "replace")


def whois_servidor(tld):
    if tld not in WHOIS_SRV:
        txt = whois43("whois.iana.org", tld)
        m = re.search(r"(?im)^whois:\s*(\S+)", txt)
        WHOIS_SRV[tld] = m.group(1) if m else None
    return WHOIS_SRV[tld]


def consultar_registro(reg):
    tld = reg.rsplit(".", 1)[-1]
    base = rdap_base(tld)
    if base:
        rc, out, err = run(["/usr/bin/curl", "-sSL", "--max-time", "20", "-H", "Accept: application/rdap+json",
                            base.rstrip("/") + "/domain/" + reg], 30)
        if rc == 0 and out.strip().startswith("{"):
            d = json.loads(out)
            if d.get("errorCode") == 404:
                return {"error": "El registro no conoce este dominio (¿está libre o mal escrito?)", "libre": True}
            ev = {e.get("eventAction"): e.get("eventDate") for e in d.get("events", [])}
            registrador = None
            for e in d.get("entities", []):
                if "registrar" in (e.get("roles") or []):
                    for v in (e.get("vcardArray") or [None, []])[1]:
                        if v[0] == "fn":
                            registrador = v[3]
            vence = fecha_iso(ev.get("expiration"))
            if vence:
                return {"vence": vence, "creado": fecha_iso(ev.get("registration")), "registrador": limpiar_registrador(registrador),
                        "estado_registro": ", ".join(d.get("status") or [])[:120] or None, "fuente": "RDAP"}
    srv = whois_servidor(tld)
    if not srv:
        return {"error": f"No encontré a quién preguntar por los dominios .{tld}"}
    txt = whois43(srv, reg)
    if re.search(r"(?i)(no match|not found|no entries found|no data found|status:\s*free|is available)", txt[:600]):
        return {"error": "El registro no conoce este dominio (¿está libre o mal escrito?)", "libre": True}
    vence = None
    for pat in (r"Registry Expiry Date:\s*(.+)", r"Registrar Registration Expiration Date:\s*(.+)",
                r"Expiration Date:\s*(.+)", r"Expiry Date:\s*(.+)", r"paid-till:\s*(.+)", r"expires?:\s*(.+)",
                r"Fecha de vencimiento:\s*(.+)", r"Valid Until:\s*(.+)"):
        m = re.search("(?im)^\\s*" + pat, txt)
        if m and fecha_iso(m.group(1)):
            vence = fecha_iso(m.group(1))
            break
    reg_m = re.search(r"(?im)^\s*(?:Registrar|Sponsoring Registrar|registrar name):\s*(.+)$", txt)
    creado = re.search(r"(?im)^\s*(?:Created On|Creation Date|created):\s*(.+)$", txt)
    if not vence:
        return {"error": "El WHOIS no dice cuándo vence este dominio", "fuente": "WHOIS " + srv}
    return {"vence": vence, "creado": fecha_iso(creado.group(1)) if creado else None,
            "registrador": limpiar_registrador(reg_m.group(1)) if reg_m else None, "fuente": "WHOIS " + srv}


# ─────────────────────────────────────────────────────────────────────────────
# SSL, sitio y DNS
# ─────────────────────────────────────────────────────────────────────────────
def consultar_ssl(dom):
    r = {"valido": False}
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((dom, 443), timeout=12) as sock:
            with ctx.wrap_socket(sock, server_hostname=dom) as s:
                c = s.getpeercert()
        r["valido"] = True
        r["vence"] = datetime.strptime(c["notAfter"], "%b %d %H:%M:%S %Y %Z").strftime("%Y-%m-%d")
        emisor = dict(x[0] for x in c.get("issuer", []))
        r["emisor"] = emisor.get("organizationName") or emisor.get("commonName")
        return r
    except ssl.SSLCertVerificationError as e:
        msg = str(e.verify_message or e)
        r["error"] = ("El certificado es de otro nombre (no cubre este dominio)" if "mismatch" in msg or "match" in msg
                      else "El certificado ya venció" if "expired" in msg
                      else "Certificado autofirmado o de emisor no confiable" if "self" in msg or "issuer" in msg
                      else "Certificado no válido: " + msg)
    except (socket.timeout, TimeoutError):
        r["error"] = "No responde por HTTPS (puerto 443)"
        return r
    except ConnectionRefusedError:
        r["error"] = "No acepta conexiones HTTPS (puerto 443 cerrado)"
        return r
    except socket.gaierror:
        r["error"] = "El dominio no resuelve en DNS"
        r["sin_dns"] = True
        return r
    except Exception as e:
        r["error"] = "No pude revisar el certificado: " + str(e)[:120]
        r["transitorio"] = True              # corte de red, reset…: se reintenta pronto y no alerta
        return r
    # certificado inválido: aun así leer su fecha con openssl (sin verificar)
    rc, out, _ = run(["/bin/sh", "-c", f"echo | /usr/bin/openssl s_client -connect {dom}:443 -servername {dom} 2>/dev/null"
                                       " | /usr/bin/openssl x509 -noout -enddate -issuer 2>/dev/null"], 20)
    m = re.search(r"notAfter=(.+)", out)
    if m:
        try:
            r["vence"] = datetime.strptime(m.group(1).strip(), "%b %d %H:%M:%S %Y %Z").strftime("%Y-%m-%d")
        except ValueError:
            pass
    m = re.search(r"O\s*=\s*([^,/\n]+)", out)
    if m:
        r["emisor"] = m.group(1).strip()
    return r


def consultar_web(dom):
    fmt = "%{http_code}|%{url_effective}|%{time_total}"
    for esquema in ("https", "http"):
        rc, out, err = run(["/usr/bin/curl", "-sS", "-k", "-o", "/dev/null", "-L", "--max-redirs", "6", "--max-time", "20",
                            "-A", UA, "-w", fmt, f"{esquema}://{dom}/"], 30)
        partes = out.strip().split("|")
        codigo = int(partes[0]) if partes and partes[0].isdigit() else 0
        if codigo:
            final = partes[1] if len(partes) > 1 else None
            host_final = re.sub(r"^[a-z]+://", "", final or "").split("/")[0].split(":")[0].lower()
            redirige = host_final if host_final and host_final.removeprefix("www.") != dom else None
            return {"codigo": codigo, "final": final, "redirige": redirige, "solo_http": esquema == "http",
                    "tiempo": round(float(partes[2]), 2) if len(partes) > 2 else None}
        ultimo_error = (err or "").strip().split("\n")[-1][:140]
    return {"codigo": 0, "error": traducir_curl(ultimo_error)}


def traducir_curl(e):
    if "resolve host" in e:
        return "El dominio no resuelve en DNS"
    if "timed out" in e or "Timeout" in e:
        return "No respondió en 20 s"
    if "refused" in e:
        return "El servidor rechaza la conexión"
    return e or "No respondió"


def consultar_dns(dom):
    rc, out, _ = run(["/usr/bin/dig", "+short", "+time=4", "+tries=2", "A", dom], 15)
    ips = sorted({l.strip() for l in out.splitlines() if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", l.strip())})
    rc2, out2, _ = run(["/usr/bin/dig", "+short", "+time=4", "+tries=2", "NS", registrable(dom)], 15)
    ns = sorted({l.strip().rstrip(".").lower() for l in out2.splitlines() if l.strip()})
    r = {"ips": ips, "ns": ns}
    if not ips:
        r["error"] = "No resuelve a ninguna IP"
    return r


# ─────────────────────────────────────────────────────────────────────────────
# Correo: MX, SPF, DMARC, DKIM
# ─────────────────────────────────────────────────────────────────────────────
def dig_lista(tipo, nombre):
    rc, out, _ = run(["/usr/bin/dig", "+short", "+time=4", "+tries=2", tipo, nombre], 15)
    res = [l.strip() for l in out.splitlines() if l.strip() and not l.startswith(";")]
    if not res and tipo == "TXT":
        # respuestas grandes se truncan y algunos módems no contestan DNS por TCP: segunda opinión pública
        rc, out, _ = run(["/usr/bin/dig", "+short", "+time=4", "+tries=2", "@1.1.1.1", tipo, nombre], 15)
        res = [l.strip() for l in out.splitlines() if l.strip() and not l.startswith(";")]
    return res


def txts(nombre):
    """Registros TXT ya unidos (un TXT largo llega partido en varias cadenas entre comillas)."""
    out = []
    for l in dig_lista("TXT", nombre):
        partes = re.findall(r'"((?:[^"\\]|\\.)*)"', l)
        out.append("".join(partes) if partes else l)
    return out


def ips_de(nombre, cache):
    k = ("A", nombre.lower().rstrip("."))
    if k not in cache:
        cache[k] = [x for x in dig_lista("A", k[1]) if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", x)]
    return cache[k]


def mx_de(nombre, cache):
    k = ("MX", nombre.lower().rstrip("."))
    if k not in cache:
        mx = []
        for l in dig_lista("MX", k[1]):
            p = l.split()
            if len(p) == 2 and p[0].isdigit():
                mx.append((int(p[0]), p[1].rstrip(".").lower()))
        cache[k] = sorted(mx)
    return cache[k]


def spf_de(nombre, cache):
    k = ("SPF", nombre.lower().rstrip("."))
    if k not in cache:
        cache[k] = [t for t in txts(k[1]) if re.match(r"(?i)^v=spf1(\s|$)", t)]
    return cache[k]


RES_SPF = {"+": "pass", "-": "fail", "~": "softfail", "?": "neutral"}


def spf_evaluar(ip, dom, cache, cuenta=None, prof=0):
    """check_host() simplificado de RFC 7208 para una IPv4: pass/fail/softfail/neutral/none/permerror."""
    cuenta = cuenta if cuenta is not None else {"n": 0}
    if prof > 10:
        return "permerror"
    recs = spf_de(dom, cache)
    if not recs:
        return "none"
    if len(recs) > 1:
        return "permerror"
    ipo = ipaddress.ip_address(ip)

    def en(ips, cidr):
        return any(ipo in ipaddress.ip_network(f"{x}/{cidr}", strict=False) for x in ips)

    redirect = None
    for t in recs[0].split()[1:]:
        q = "+"
        if t[0] in "+-~?":
            q, t = t[0], t[1:]
        tl = t.lower()
        if tl.startswith("redirect="):
            redirect = t[9:]
            continue
        if "=" in tl.split(":")[0]:
            continue                                  # exp= u otros modificadores
        if "%" in t:
            continue                                  # macros: no las evaluamos
        mec, _, arg = t.partition(":")
        mec = mec.lower()
        cidr = 32
        m = re.match(r"^(a|mx)(/\d+)?$", mec)
        if m:
            mec, cidr = m.group(1), int((m.group(2) or "/32")[1:])
        if "/" in arg and mec in ("a", "mx"):
            arg, c = arg.rsplit("/", 1)
            cidr = int(c) if c.isdigit() else 32
        coincide = False
        if mec == "all":
            coincide = True
        elif mec == "ip4":
            try:
                coincide = ipo in ipaddress.ip_network(arg, strict=False)
            except ValueError:
                return "permerror"
        elif mec == "ip6":
            pass
        elif mec == "a":
            cuenta["n"] += 1
            coincide = en(ips_de(arg or dom, cache), cidr)
        elif mec == "mx":
            cuenta["n"] += 1
            coincide = any(en(ips_de(h, cache), cidr) for _, h in mx_de(arg or dom, cache)[:10])
        elif mec == "include":
            cuenta["n"] += 1
            r = spf_evaluar(ip, arg, cache, cuenta, prof + 1)
            if r in ("permerror", "none"):
                return "permerror"
            coincide = r == "pass"
        elif mec == "exists":
            cuenta["n"] += 1
            coincide = bool(ips_de(arg, cache))
        elif mec == "ptr":
            cuenta["n"] += 1
        else:
            return "permerror"
        if cuenta["n"] > 10:
            return "permerror"
        if coincide:
            return RES_SPF[q]
    if redirect:
        cuenta["n"] += 1
        r = spf_evaluar(ip, redirect, cache, cuenta, prof + 1)
        return "permerror" if r == "none" else r
    return "neutral"


def spf_consultas(dom, cache, prof=0):
    """Cuántas consultas DNS gasta el SPF completo (el máximo permitido es 10)."""
    recs = spf_de(dom, cache)
    if not recs or prof > 10:
        return 0
    n = 0
    for t in recs[0].split()[1:]:
        t = t.lstrip("+-~?").lower()
        if t.startswith("include:"):
            n += 1 + spf_consultas(t[8:], cache, prof + 1)
        elif t.startswith("redirect="):
            n += 1 + spf_consultas(t[9:], cache, prof + 1)
        elif re.match(r"^(a|mx|ptr|exists)([:/]|$)", t):
            n += 1
    return n


def dmarc_tags(txt):
    return {k.strip().lower(): v.strip() for k, _, v in (p.partition("=") for p in (txt or "").split(";")) if k.strip()}


def dmarc_sin_politica(txt):
    """El DMARC sin p=/sp=/pct=: subir la política (none → quarantine → reject) no cuenta como «cambio raro»."""
    if not txt:
        return None
    t = dmarc_tags(txt)
    return ";".join(f"{k}={v}" for k, v in sorted(t.items()) if k not in ("p", "sp", "pct"))


def envio_para(ips_dominio):
    """Si el dominio (su web o su MX) vive en un servidor de la pestaña Servidores, la IP que envía su correo."""
    if not servidores:
        return None
    for s in list(servidores.SERVIDORES):
        snap = (servidores.ESTADO.get(s["id"]) or {}).get("snap") or {}
        ips = snap.get("ips") or []
        if any(x["ip"] in ips_dominio for x in ips):
            env = next((x["ip"] for x in ips if x.get("envio")), None)
            if env:
                return {"ip": env, "servidor": s["nombre"]}
    return None


def consultar_correo(dom):
    cache = {}
    mx = mx_de(dom, cache)
    spf = spf_de(dom, cache)
    dmarc = [t for t in txts("_dmarc." + dom) if re.match(r"(?i)^v=dmarc1", t.strip())]
    dkim = [t for t in txts("default._domainkey." + dom) if "p=" in t]
    r = {"mx": [f"{p} {h}" for p, h in mx], "spf": spf, "dmarc": dmarc, "dkim": bool(dkim)}
    if dmarc:
        r["politica"] = (dmarc_tags(dmarc[0]).get("p") or "").lower() or None
    ips_dom = set(ips_de(dom, cache))
    for _, h in mx[:5]:
        ips_dom.update(ips_de(h, cache))
    env = envio_para(ips_dom)
    r["mx_propio"] = bool(env)
    if not env and servidores and any(not ((servidores.ESTADO.get(x["id"]) or {}).get("snap") or {}).get("ips")
                                      for x in list(servidores.SERVIDORES)):
        r["esperando_servidor"] = True               # Servidores aún no sabe sus IP: repetir pronto
    if len(spf) == 1:
        r["spf_consultas"] = spf_consultas(dom, cache)
        if env:
            r["envio"] = dict(env, resultado=spf_evaluar(env["ip"], dom, cache))
    return r


def base_correo(r):
    return {"mx": sorted(x.split(" ", 1)[1] for x in r.get("mx") or []),
            "spf": (r.get("spf") or [None])[0], "dmarc": dmarc_sin_politica((r.get("dmarc") or [None])[0])}


def nombre_servidor(ips):
    """Si la IP es de un servidor dado de alta en la pestaña Servidores, su nombre."""
    if not servidores or not ips:
        return None
    for s in list(servidores.SERVIDORES):
        try:
            ip_srv = socket.gethostbyname(s["host"])
        except Exception:
            ip_srv = s["host"]
        if ip_srv in ips or s["host"] in ips:
            return s["nombre"]
    return None


# ─────────────────────────────────────────────────────────────────────────────
# Evaluación
# ─────────────────────────────────────────────────────────────────────────────
def evaluar(c, e):
    alertas = []

    def alerta(nivel, clave, texto):
        alertas.append({"nivel": nivel, "clave": clave, "texto": texto})

    rg = REG.get(registrable(c["dominio"])) or {}
    d = dias_hasta(rg.get("vence"))
    if d is not None:
        quien = f" en {limpiar_registrador(rg['registrador'])}" if rg.get("registrador") else ""
        if d < 0:
            alerta(3, "registro", f"El dominio VENCIÓ hace {-d} días: renuévalo ya{quien}")
        elif d <= 7:
            alerta(3, "registro", f"El dominio vence en {d} días ({rg['vence']}): renuévalo ya{quien}")
        elif d <= 30:
            alerta(3, "registro", f"El dominio vence en {d} días ({rg['vence']}): renuévalo{quien}")
        elif d <= 60:
            alerta(2, "registro", f"El dominio vence en {d} días ({rg['vence']}){quien}")
    elif rg.get("libre"):
        alerta(3, "registro", rg.get("error"))

    s = e.get("ssl") or {}
    if s.get("ts") and not s.get("transitorio") and not (s.get("sin_dns") and rg.get("libre")):
        ds = dias_hasta(s.get("vence"))
        if not s.get("valido"):
            if (e.get("web") or {}).get("solo_http") or "443" in (s.get("error") or ""):
                alerta(2, "ssl", "Sin HTTPS: " + (s.get("error") or "no tiene certificado"))
            else:
                alerta(3, "ssl", s.get("error") or "Certificado no válido")
        elif ds is not None and ds < 7:
            alerta(3, "ssl", f"El certificado SSL vence en {ds} días: la renovación automática está fallando")
        elif ds is not None and ds < 20:
            alerta(2, "ssl", f"El certificado SSL vence en {ds} días: revisa que se esté renovando (AutoSSL / Let's Encrypt)")

    w = e.get("web") or {}
    if w.get("ts"):
        if not w.get("codigo") or w["codigo"] >= 500:
            if (w.get("fallos") or 0) >= 2:
                alerta(3, "web", "El sitio no responde: " + (w.get("error") or f"error {w.get('codigo')}"))
        elif w["codigo"] >= 400:
            alerta(2, "web", f"El sitio responde con error {w['codigo']}")

    dn = e.get("dns") or {}
    if dn.get("ts") and dn.get("ips") and c.get("dns_base") and set(dn["ips"]) != set(c["dns_base"]):
        alerta(2, "dns", f"Cambió a dónde apunta: antes {', '.join(c['dns_base'])}, ahora {', '.join(dn['ips'])}")

    co = e.get("correo") or {}
    if co.get("ts"):
        for a in alertas_correo(c, co):
            alerta(*a)

    alertas.sort(key=lambda a: -a["nivel"])
    nivel = max([a["nivel"] for a in alertas] + [0 if (w.get("ts") or s.get("ts")) else -1])
    if nivel == 0 and ((s.get("valido") and (dias_hasta(s.get("vence")) or 99) < 30) or (d is not None and d <= 90)):
        nivel = 1
    return nivel, alertas


def alertas_correo(c, co):
    out = []
    base, ahora = c.get("correo_base"), base_correo(co)
    if base:
        if base["mx"] != ahora["mx"]:
            out.append((2, "correo", f"Cambió a dónde llega el correo (MX): antes {', '.join(base['mx']) or 'nada'}, "
                                     f"ahora {', '.join(ahora['mx']) or 'nada'}"))
        if base["spf"] != ahora["spf"]:
            out.append((2, "correo", "Cambió el SPF (quién puede enviar correo como este dominio): "
                                     f"ahora «{ahora['spf'] or 'sin SPF'}»"))
        if base["dmarc"] != ahora["dmarc"]:
            out.append((2, "correo", "Cambió el DMARC: ahora «" + ((co.get('dmarc') or ['sin DMARC'])[0]) + "»"))
    spf = co.get("spf") or []
    if len(spf) > 1:
        out.append((2, "correo", f"Tiene {len(spf)} registros SPF: cuenta como error y el correo puede irse a spam. Debe haber uno"))
    elif spf:
        if re.search(r"(^|\s)\+?all(\s|$)", spf[0], re.I):
            out.append((2, "correo", "El SPF termina en «+all»: permite que CUALQUIERA envíe correo como este dominio"))
        if (co.get("spf_consultas") or 0) > 10:
            out.append((2, "correo", f"El SPF hace {co['spf_consultas']} consultas DNS (máximo 10): cuenta como error"))
        env = co.get("envio")
        if env and env.get("resultado") != "pass":
            p = co.get("politica")
            grave = p in ("quarantine", "reject") and not co.get("dkim")
            out.append((3 if grave else 2, "correo",
                        f"El SPF no autoriza la IP que envía el correo ({env['ip']}, {env['servidor']}): da «{env['resultado']}»"
                        + (". Con DMARC «" + p + "» y sin DKIM, esos correos se van a spam" if grave else "")))
    elif co.get("mx_propio"):
        out.append((2, "correo", "No tiene SPF: los correos de este dominio llegan con más probabilidad a spam"))
    dmarc = co.get("dmarc") or []
    if len(dmarc) > 1:
        out.append((2, "correo", f"Tiene {len(dmarc)} registros DMARC: los servidores de correo lo ignoran. Debe haber uno"))
    elif dmarc and not co.get("politica"):
        out.append((2, "correo", "El DMARC no tiene política (p=): no sirve"))
    elif not dmarc and co.get("mx_propio"):
        out.append((1, "correo", "Sin DMARC"))
    if co.get("mx_propio") and not co.get("dkim"):
        out.append((1, "correo", "No encontré DKIM con el selector «default» de cPanel"))
    return out


def notificar(dom, alertas, silencioso=False):
    if not avisar or silencioso:
        for a in alertas:                            # la primera revisión se ve en pantalla: sólo registrar
            AVISADOS[(dom, a["clave"])] = a["nivel"]
        return
    actuales = {}
    for a in alertas:                                # la más grave de cada clave
        if a["nivel"] > actuales.get(a["clave"], {"nivel": -1})["nivel"]:
            actuales[a["clave"]] = a
    for clave in ("registro", "ssl", "web", "dns", "correo"):
        a = actuales.get(clave)
        previo = AVISADOS.get((dom, clave), 0)
        if a and a["nivel"] >= 2 and a["nivel"] > previo:
            avisar(dom, a["texto"])
            AVISADOS[(dom, clave)] = a["nivel"]
        elif not a and previo:
            if clave == "web":
                avisar(dom, "El sitio volvió a responder")
            AVISADOS[(dom, clave)] = 0


# ─────────────────────────────────────────────────────────────────────────────
# Ciclo de revisión
# ─────────────────────────────────────────────────────────────────────────────
class _YaHecho(Exception):
    pass


def toca(e, tipo, forzar):
    r = e.get(tipo) or {}
    if forzar or not r.get("ts"):
        return True
    cada = CADA[tipo]
    if tipo == "web" and r.get("codigo") in (0, None):
        cada = 120                                   # si está caído, confirmar pronto
    if tipo == "correo" and r.get("esperando_servidor"):
        cada = 120
    if tipo == "ssl" and r.get("transitorio"):
        cada = 600
    return time.time() - r["ts"] >= cada


def revisar_dominio(c, forzar=False):
    dom = c["dominio"]
    e = EST.setdefault(dom, {})
    e["corriendo"] = True
    try:
        if toca(e, "dns", forzar):
            r = consultar_dns(dom)
            r["ts"] = time.time()
            e["dns"] = r
            if r.get("ips") and not c.get("dns_base"):
                with LOCK:
                    c["dns_base"] = r["ips"]            # la primera vez, lo que hay se toma como lo esperado
                    guardar_cfg()
        if toca(e, "correo", forzar):
            r = consultar_correo(dom)
            r["ts"] = time.time()
            e["correo"] = r
            nueva = base_correo(r)
            with LOCK:
                b = c.get("correo_base")
                if not b:
                    c["correo_base"] = nueva          # la primera vez, lo que hay se toma como lo esperado
                    guardar_cfg()
        if toca(e, "web", forzar):
            r = consultar_web(dom)
            r["ts"] = time.time()
            r["fallos"] = ((e.get("web") or {}).get("fallos", 0) + 1) if (not r["codigo"] or r["codigo"] >= 500) else 0
            e["web"] = r
        if toca(e, "ssl", forzar):
            r = consultar_ssl(dom)
            r["ts"] = time.time()
            e["ssl"] = r
        reg = registrable(dom)
        rg = REG.get(reg) or {}
        espera = REINTENTO_REGISTRO if rg.get("error") else CADA["registro"]
        if forzar or not rg.get("ts") or time.time() - rg["ts"] >= espera:
            try:
                with REG_SEM:
                    rg = REG.get(reg) or {}
                    if not forzar and rg.get("ts") and time.time() - rg["ts"] < 60:
                        raise _YaHecho()            # otro subdominio del mismo dominio lo acaba de consultar
                    r = consultar_registro(reg)
                    time.sleep(0.5)
            except _YaHecho:
                r = None
            except Exception as ex:
                r = {"error": "No pude consultar el registro: " + str(ex)[:120]}
            if r is not None:
                if r.get("error") and rg.get("vence") and not r.get("libre"):
                    r = dict(rg, error_ultimo=r["error"])   # conservar lo último que sí se supo
                r["ts"] = time.time()
                REG[reg] = r
    finally:
        e["corriendo"] = False
        e["nivel"], e["alertas"] = evaluar(c, e)
        completo = all((e.get(k) or {}).get("ts") for k in ("web", "ssl", "dns"))
        notificar(dom, e["alertas"], silencioso=not e.get("evaluado"))
        if completo:
            e["evaluado"] = True


def hilo():
    time.sleep(8)
    web_pool = ThreadPoolExecutor(6)
    while True:
        try:
            with LOCK:
                lista = list(CFG["dominios"])
                pedidos = set(PEDIDOS)
                PEDIDOS.clear()
            todos = "*" in pedidos
            # el registro (WHOIS) se consulta de a poco: los servidores WHOIS limitan
            futuros = [web_pool.submit(revisar_dominio, c, todos or c["dominio"] in pedidos) for c in lista]
            for f in futuros:
                try:
                    f.result(timeout=300)
                except Exception as ex:
                    log("dominios:", ex)
            guardar_estado()
        except Exception as ex:
            log("dominios: ciclo:", ex)
        for _ in range(30):
            if PEDIDOS:
                break
            time.sleep(1)


# ─────────────────────────────────────────────────────────────────────────────
# Persistencia
# ─────────────────────────────────────────────────────────────────────────────
def cargar():
    global CFG, EST, REG
    try:
        with open(RUTA_CFG) as f:
            CFG = json.load(f)
        CFG.setdefault("dominios", [])
        CFG.setdefault("auto_importar", [])
    except FileNotFoundError:
        CFG = {"dominios": []}
    except Exception as e:
        log("dominios.json ilegible:", e)
        CFG = {"dominios": []}
    try:
        with open(RUTA_EST) as f:
            j = json.load(f)
        EST, REG = j.get("dominios", {}), j.get("registro", {})
        for e in EST.values():
            e["corriendo"] = False
    except Exception:
        EST, REG = {}, {}


def guardar_cfg():
    tmp = RUTA_CFG + ".tmp"
    with open(tmp, "w") as f:
        json.dump(CFG, f, ensure_ascii=False, indent=2)
    os.replace(tmp, RUTA_CFG)


def guardar_estado():
    tmp = RUTA_EST + ".tmp"
    with open(tmp, "w") as f:
        json.dump({"dominios": EST, "registro": REG}, f, ensure_ascii=False)
    os.replace(tmp, RUTA_EST)


def iniciar(data_dir, _log, _avisar, mod_servidores):
    global DATA, RUTA_CFG, RUTA_EST, log, avisar, servidores
    DATA, log, avisar, servidores = data_dir, _log, _avisar, mod_servidores
    RUTA_CFG = os.path.join(data_dir, "dominios.json")
    RUTA_EST = os.path.join(data_dir, "dominios_estado.json")
    cargar()
    # no volver a notificar al arrancar lo que ya estaba
    for dom, e in EST.items():
        for a in e.get("alertas") or []:
            AVISADOS[(dom, a["clave"])] = a["nivel"]
    threading.Thread(target=hilo, daemon=True).start()
    threading.Thread(target=importar_al_abrir, daemon=True).start()


# ─────────────────────────────────────────────────────────────────────────────
# Importar de un servidor (pestaña Servidores)
# ─────────────────────────────────────────────────────────────────────────────
SCRIPT_IMPORTAR = r"""
if command -v uapi >/dev/null 2>&1; then
  echo "@@@cpanel"; uapi --output=json DomainInfo list_domains 2>/dev/null
fi
echo "@@@web"
grep -rhoE "^\s*server_name\s+[^;]+" /etc/nginx 2>/dev/null
grep -rhiE "^\s*Server(Name|Alias)\s+.+" /etc/apache2 /etc/httpd 2>/dev/null
"""


def importar(sid):
    s = next((x for x in servidores.SERVIDORES if x["id"] == sid), None)
    if not s:
        return 400, {"error": "No encontré ese servidor."}
    rc, out, err = servidores.ssh(s, SCRIPT_IMPORTAR, timeout=60)
    if rc not in (0, 1) and not out:
        return 400, {"error": servidores.traducir_error(err, rc)}
    nombres, origen = set(), None
    if "@@@cpanel" in out:
        js = out.split("@@@cpanel", 1)[1].split("@@@web", 1)[0].strip()
        try:
            d = (json.loads(js).get("result") or {}).get("data") or {}
            for k in ("main_domain",):
                if d.get(k):
                    nombres.add(d[k])
            for k in ("addon_domains", "parked_domains"):
                nombres.update(d.get(k) or [])
            origen = "cPanel"
        except Exception:
            pass
    if not nombres and "@@@web" in out:
        for l in out.split("@@@web", 1)[1].splitlines():
            for t in l.split()[1:]:
                nombres.add(t.strip(";"))
        origen = "configuración de nginx/Apache"
    ya = {c["dominio"] for c in CFG["dominios"]}
    cand = sorted({n for n in (normalizar(x) for x in nombres) if n and not n.endswith((".local", ".localdomain", ".lan"))
                   and n != "localhost"})
    if not cand:
        return 200, {"candidatos": [], "origen": origen,
                     "aviso": "No encontré dominios en ese servidor (busco en cPanel, nginx y Apache)."}
    return 200, {"origen": origen, "candidatos": [{"dominio": n, "ya": n in ya} for n in cand]}


def importar_al_abrir():
    """Al abrir la app, agrega solos los dominios nuevos de los servidores marcados
    («Importar de este servidor cada vez que se abra la app»). Sólo agrega: nunca borra."""
    time.sleep(6)                                    # deja que la conexión SSH de Servidores se acomode
    for sid in list(CFG.get("auto_importar") or []):
        s = next((x for x in (servidores.SERVIDORES if servidores else []) if x["id"] == sid), None)
        if not s:
            continue
        try:
            code, r = importar(sid)
        except Exception as e:  # noqa
            log("dominios: importar al abrir", s["nombre"], e)
            continue
        if code != 200:
            log("dominios: importar al abrir", s["nombre"], r.get("error"))
            continue
        nuevos = []
        with LOCK:
            ya = {c["dominio"] for c in CFG["dominios"]}
            for c in r.get("candidatos") or []:
                n = c["dominio"]
                if n not in ya:
                    CFG["dominios"].append({"dominio": n, "nota": "", "agregado": time.time(), "dns_base": None})
                    ya.add(n)
                    nuevos.append(n)
                    PEDIDOS.add(n)
            if nuevos:
                guardar_cfg()
        log("dominios: importar al abrir", s["nombre"], "nuevos:", nuevos or "ninguno")
        if nuevos:
            muestra = ", ".join(nuevos[:4]) + (" y %d más" % (len(nuevos) - 4) if len(nuevos) > 4 else "")
            avisar("Dominios nuevos de %s" % s["nombre"],
                   "Se agregaron %d: %s" % (len(nuevos), muestra))


# ─────────────────────────────────────────────────────────────────────────────
# API
# ─────────────────────────────────────────────────────────────────────────────
def fila(c):
    e = EST.get(c["dominio"]) or {}
    rg = REG.get(registrable(c["dominio"])) or {}
    dn = e.get("dns") or {}
    return {**c, "nivel": e.get("nivel", -1), "alertas": e.get("alertas") or [], "corriendo": e.get("corriendo"),
            "web": e.get("web"), "ssl": dict(e.get("ssl") or {}, dias=dias_hasta((e.get("ssl") or {}).get("vence"))),
            "registro": dict(rg, dias=dias_hasta(rg.get("vence")), dominio=registrable(c["dominio"]),
                             registrador=limpiar_registrador(rg.get("registrador"))),
            "dns": dict(dn, servidor=nombre_servidor(dn.get("ips"))) if dn else None,
            "correo": e.get("correo")}


def resumen():
    lst = [fila(c) for c in CFG["dominios"]]
    return {"total": len(lst), "peor": max([d["nivel"] for d in lst] + [-1]),
            "rojos": sum(1 for d in lst if d["nivel"] >= 3)}


def api_get(ruta, q):
    if ruta == "/api/dominios":
        lst = [fila(c) for c in CFG["dominios"]]
        srvs = [{"id": s["id"], "nombre": s["nombre"]} for s in servidores.SERVIDORES] if servidores else []
        return 200, {"dominios": lst, "ref": REF, "servidores": srvs, "auto_importar": CFG.get("auto_importar") or []}
    return None


def api_post(ruta, b):
    if ruta == "/api/dominios/agregar":
        crudos = re.split(r"[\s,;]+", str(b.get("texto") or ""))
        nota = str(b.get("nota") or "").strip()[:120]
        agregados, malos, repetidos = [], [], []
        with LOCK:
            ya = {c["dominio"] for c in CFG["dominios"]}
            for x in crudos:
                if not x.strip():
                    continue
                n = normalizar(x)
                if not n:
                    malos.append(x.strip()[:60])
                elif n in ya:
                    repetidos.append(n)
                else:
                    CFG["dominios"].append({"dominio": n, "nota": nota, "agregado": time.time(), "dns_base": None})
                    ya.add(n)
                    agregados.append(n)
                    PEDIDOS.add(n)
            guardar_cfg()
        return 200, {"agregados": agregados, "malos": malos, "repetidos": repetidos}
    if ruta == "/api/dominios/borrar":
        dom = b.get("dominio")
        with LOCK:
            CFG["dominios"] = [c for c in CFG["dominios"] if c["dominio"] != dom]
            EST.pop(dom, None)
            guardar_cfg()
        return 200, {"ok": True}
    if ruta == "/api/dominios/editar":
        dom = b.get("dominio")
        with LOCK:
            c = next((x for x in CFG["dominios"] if x["dominio"] == dom), None)
            if not c:
                return 400, {"error": "No encontré ese dominio."}
            if "nota" in b:
                c["nota"] = str(b.get("nota") or "").strip()[:120]
            if b.get("aceptar_correo"):
                co = (EST.get(dom) or {}).get("correo")
                if co:
                    c["correo_base"] = base_correo(co)
                    e = EST.get(dom)
                    e["nivel"], e["alertas"] = evaluar(c, e)
            if b.get("aceptar_dns"):
                c["dns_base"] = ((EST.get(dom) or {}).get("dns") or {}).get("ips") or c.get("dns_base")
                e = EST.get(dom)
                if e:
                    e["nivel"], e["alertas"] = evaluar(c, e)
            guardar_cfg()
        return 200, {"ok": True}
    if ruta == "/api/dominios/revisar":
        PEDIDOS.add(b.get("dominio") or "*")
        return 200, {"ok": True}
    if ruta == "/api/dominios/importar":
        return importar(b.get("servidor"))
    if ruta == "/api/dominios/auto_importar":
        sid = str(b.get("servidor") or "")
        if not any(x["id"] == sid for x in (servidores.SERVIDORES if servidores else [])):
            return 400, {"error": "No encontré ese servidor."}
        with LOCK:
            lst = [x for x in (CFG.get("auto_importar") or []) if x != sid]
            if b.get("activo"):
                lst.append(sid)
            CFG["auto_importar"] = lst
            guardar_cfg()
        return 200, {"auto_importar": lst}
    return None

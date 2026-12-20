"""Monitor de Red — listas negras de correo (pestaña Servidores).

Revisa desde esta Mac, cada hora, si las IP públicas de cada servidor aparecen en las listas negras de
correo más usadas (consultas DNS, sin cuenta). También revisa el DNS inverso (PTR) de la IP que envía el
correo: Hotmail y Gmail castigan a las IP sin PTR o con un PTR que no regresa a la misma IP.

Algunas listas (Spamhaus) no contestan a través de resolvers públicos o del proveedor: cada lista se prueba
primero con su dirección de prueba (127.0.0.2); si no contesta por el resolver normal, se le pregunta
directo a sus propios servidores DNS. Si aun así no contesta, se marca «sin respuesta» y no alerta.
"""
import json
import os
import re
import socket
import subprocess
import threading
import time

DATA = RUTA = None
log = print
avisar = None
servidores = None

# (zona, nombre, peso, url) — peso 3 = la usan los grandes (Microsoft, Gmail, filtros corporativos)
LISTAS = [
    ("zen.spamhaus.org", "Spamhaus", 3, "https://check.spamhaus.org/"),
    ("b.barracudacentral.org", "Barracuda", 3, "https://www.barracudacentral.org/lookups"),
    ("bl.spamcop.net", "SpamCop", 3, "https://www.spamcop.net/bl.shtml"),
    ("bl.mailspike.net", "Mailspike", 2, "https://mailspike.org/"),
    ("psbl.surriel.com", "PSBL", 2, "https://psbl.org/"),
    ("all.spamrats.com", "SpamRATS", 2, "https://www.spamrats.com/"),
    ("dnsbl-1.uceprotect.net", "UCEPROTECT nivel 1", 2, "https://www.uceprotect.net/"),
]
CADA = 3600
ESTADO = {}            # ip → {"ts", "ptr", "ptr_ok", "listas": [...]}
PEDIDO = threading.Event()
LOCK = threading.Lock()


def run(cmd, timeout=15):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.stdout
    except Exception:
        return ""


def dig(tipo, nombre, ns=None):
    cmd = ["/usr/bin/dig", "+short", "+time=3", "+tries=2"]
    if ns:
        cmd += ["+norec", "@" + ns]
    return [l.strip() for l in run(cmd + [tipo, nombre]).splitlines() if l.strip() and not l.startswith(";")]


def codigos(respuesta):
    return [x for x in respuesta if re.fullmatch(r"127\.\d+\.\d+\.\d+", x)]


def es_error(cods):
    # Spamhaus contesta 127.255.255.x cuando rechaza la consulta (resolver público, límite, etc.)
    return any(c.startswith("127.255.255.") for c in cods)


def modo_de(zona):
    """Cómo consultar la lista: None = resolver normal, 'ns' = servidor de la lista, False = no contesta."""
    cods = codigos(dig("A", "2.0.0.127." + zona))
    if cods and not es_error(cods):
        return None
    partes = zona.split(".")
    for i in range(len(partes) - 1):
        nss = [n.rstrip(".") for n in dig("NS", ".".join(partes[i:]))]
        if nss:
            for ns in nss[:3]:
                cods = codigos(dig("A", "2.0.0.127." + zona, ns))
                if cods and not es_error(cods):
                    return ns
            break
    return False


def revisar_ip(ip, modos):
    inv = ".".join(reversed(ip.split(".")))
    res = []
    for zona, nombre, peso, url in LISTAS:
        r = {"zona": zona, "nombre": nombre, "peso": peso, "url": url}
        modo = modos.get(zona)
        if modo is False:
            r["estado"] = "sin_respuesta"
        else:
            cods = codigos(dig("A", f"{inv}.{zona}", modo))
            if es_error(cods):
                r["estado"] = "sin_respuesta"
            elif cods:
                r["estado"] = "listada"
                r["codigos"] = cods
                txt = " ".join(dig("TXT", f"{inv}.{zona}", modo)).replace('"', "")
                r["motivo"] = txt[:240]
            else:
                r["estado"] = "limpia"
        res.append(r)
    ptr = [p.rstrip(".") for p in dig("PTR", inv + ".in-addr.arpa")]
    ptr_ok = bool(ptr) and any(ip in dig("A", p) for p in ptr[:2])
    return {"ts": time.time(), "ptr": ptr[0] if ptr else None, "ptr_ok": ptr_ok, "listas": res}


def ips_a_revisar():
    """{ip: [(nombre del servidor, envía correo)]} de los servidores de la pestaña Servidores."""
    out = {}
    for s in list(servidores.SERVIDORES if servidores else []):
        snap = (servidores.ESTADO.get(s["id"]) or {}).get("snap") or {}
        ips = snap.get("ips") or []
        if not ips:
            try:
                ips = [{"ip": socket.gethostbyname(s["host"]), "envio": None}]
            except Exception:
                continue
        for x in ips:
            out.setdefault(x["ip"], []).append((s["nombre"], x.get("envio")))
    return out


def ciclo():
    objetivos = ips_a_revisar()
    if not objetivos:
        return
    modos = {z: modo_de(z) for z, *_ in LISTAS}
    for ip, dueños in objetivos.items():
        r = revisar_ip(ip, modos)
        previo = ESTADO.get(ip)
        antes = {x["zona"]: x["estado"] for x in (previo or {}).get("listas", [])}
        quien = dueños[0][0]
        for x in r["listas"]:
            a = antes.get(x["zona"])
            if x["estado"] == "listada" and a != "listada" and avisar:
                avisar(f"IP {ip} en lista negra", f"{quien}: aparece en {x['nombre']}. Puede que los correos no lleguen. "
                                                  f"Revisa en {x['url']}")
            elif x["estado"] == "limpia" and a == "listada" and avisar:
                avisar(f"IP {ip} salió de lista negra", f"{quien}: ya no aparece en {x['nombre']}.")
        with LOCK:
            ESTADO[ip] = r
    with LOCK:
        for ip in list(ESTADO):
            if ip not in objetivos:
                ESTADO.pop(ip)
    guardar()


def hilo():
    time.sleep(25)                     # deja que Servidores haga su primera revisión (trae las IP)
    while True:
        try:
            ciclo()
        except Exception as e:
            log("listas negras:", e)
        PEDIDO.wait(CADA)
        PEDIDO.clear()


def guardar():
    with open(RUTA + ".tmp", "w") as f:
        json.dump(ESTADO, f, ensure_ascii=False)
    os.replace(RUTA + ".tmp", RUTA)


def iniciar(data_dir, _log, _avisar, mod_servidores):
    global DATA, RUTA, log, avisar, servidores
    DATA, log, avisar, servidores = data_dir, _log, _avisar, mod_servidores
    RUTA = os.path.join(data_dir, "listas_negras.json")
    try:
        with open(RUTA) as f:
            ESTADO.update(json.load(f))
    except (FileNotFoundError, ValueError):
        pass
    threading.Thread(target=hilo, daemon=True).start()


def para_servidor(snap, host=None):
    """Lo que la pestaña Servidores muestra y evalúa: una fila por IP del servidor."""
    ips = (snap or {}).get("ips") or []
    if not ips and host:
        try:
            ips = [{"ip": socket.gethostbyname(host), "envio": None}]
        except Exception:
            ips = []
    return [dict(ESTADO.get(x["ip"]) or {}, ip=x["ip"], envio=x.get("envio")) for x in ips]

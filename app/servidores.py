"""Monitor de Red — pestaña Servidores.

Vigila servidores Linux por SSH con una revisión de SÓLO LECTURA (no instala nada, no modifica nada).
Cada usuario carga sus propios servidores (data/servidores.json) con su llave SSH; las contraseñas
nunca se guardan: se exige llave (BatchMode).
"""
import json
import os
import re
import shlex
import socket
import subprocess
import threading
import time
import uuid

import listas_negras

DATA = None          # lo fija iniciar()
RUTA_CFG = None
db_exec = db_all = log = None
avisar = None

LOCK = threading.Lock()
SERVIDORES = []      # configuración
ESTADO = {}          # id → {"snap", "eval", "ts", "corriendo", "error", "duracion"}
PEDIDOS = set()

# Umbrales: [excelente, bien, regular] → por encima = mal. "higher" = más es mejor.
REF = {
    "disco":  {"titulo": "Disco usado", "u": "%", "th": [70, 80, 90]},
    "inodos": {"titulo": "Inodos (archivos) usados", "u": "%", "th": [70, 80, 90]},
    "ram":    {"titulo": "RAM disponible", "u": "%", "th": [30, 15, 8], "higher": True},
    "swap":   {"titulo": "Swap usado", "u": "%", "th": [25, 50, 80]},
    "carga":  {"titulo": "Carga por CPU (5 min)", "u": "", "th": [0.7, 1.0, 2.0]},
    "cpu":    {"titulo": "Uso de CPU", "u": "%", "th": [60, 80, 95]},
}

PUERTOS_CONOCIDOS = {
    21: "FTP", 22: "SSH", 25: "SMTP (correo)", 53: "DNS", 80: "HTTP (web)", 110: "POP3", 143: "IMAP",
    443: "HTTPS (web)", 465: "SMTPS", 587: "SMTP envío", 993: "IMAPS", 995: "POP3S", 2077: "WebDAV cPanel",
    2078: "WebDAV cPanel", 2082: "cPanel", 2083: "cPanel (SSL)", 2086: "WHM", 2087: "WHM (SSL)", 2095: "Webmail",
    2096: "Webmail (SSL)", 3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis", 8080: "HTTP alterno",
    8443: "HTTPS alterno", 9000: "PHP-FPM", 11211: "Memcached", 27017: "MongoDB", 22022: "SSH (alterno)",
}
# Servicios que NO deberían escuchar en todas las redes
SENSIBLES = {3306, 5432, 6379, 11211, 27017, 9000, 9200, 5000}

SCRIPT_BASE = r'''export LC_ALL=C
echo "@@@sistema"
hostname 2>/dev/null
uname -sr 2>/dev/null
( . /etc/os-release 2>/dev/null && echo "$PRETTY_NAME" ) || cat /etc/redhat-release 2>/dev/null || echo "?"
cut -d' ' -f1 /proc/uptime 2>/dev/null
nproc 2>/dev/null || grep -c ^processor /proc/cpuinfo
cat /proc/loadavg 2>/dev/null
echo "@@@cpu"
head -1 /proc/stat; sleep 3; head -1 /proc/stat
echo "@@@memoria"
cat /proc/meminfo
echo "@@@discos"
df -P -k 2>/dev/null
echo "@@@inodos"
df -P -i 2>/dev/null
echo "@@@procesos"
ps -eo pid,user,pcpu,rss,etimes,comm --sort=-rss 2>/dev/null | head -13
echo "@@@procesos_cpu"
ps -eo pid,user,pcpu,rss,etimes,comm --sort=-pcpu 2>/dev/null | head -9
echo "@@@puertos"
cat /proc/net/tcp /proc/net/tcp6 2>/dev/null | awk '$4=="0A"{print $2}'
echo "@@@docker"
if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  docker ps -a --format '{{.Names}}|{{.Image}}|{{.State}}|{{.Status}}' 2>/dev/null
  echo "@@@docker_inspect"
  ids=$(docker ps -aq 2>/dev/null)
  [ -n "$ids" ] && docker inspect -f '{{.Name}}|{{.RestartCount}}|{{.State.OOMKilled}}|{{.HostConfig.RestartPolicy.Name}}' $ids 2>/dev/null
  echo "@@@docker_stats"
  docker stats --no-stream --format '{{.Name}}|{{.CPUPerc}}|{{.MemUsage}}|{{.MemPerc}}' 2>/dev/null
else
  echo "SIN_DOCKER"
fi
echo "@@@vigilar"
__VIGILAR__
echo "@@@quien"
id -un; id -u; id -Gn
( . /etc/os-release 2>/dev/null; echo "${ID:-?}|${VERSION_ID:-?}" )
date '+%Y-%m-%d %H:%M:%S'
echo "@@@rutas"
for c in lastb ssh-keygen; do echo "$c|$(command -v $c 2>/dev/null)"; done
[ -x /usr/local/cpanel/bin/whmapi1 ] && echo "whmapi1|/usr/local/cpanel/bin/whmapi1"
echo "@@@servicios"
systemctl list-units --type=service --all --no-legend --plain 2>/dev/null | awk '{print $1"|"$3"|"$4}'
echo "@@@servicios_arranque"
systemctl list-unit-files --type=service --no-legend 2>/dev/null | awk '{print $1"|"$2}'
echo "@@@reinicio"
if command -v needs-restarting >/dev/null 2>&1; then timeout 30 needs-restarting -r >/dev/null 2>&1; echo "$?"
elif command -v dnf >/dev/null 2>&1; then timeout 30 dnf -q needs-restarting -r >/dev/null 2>&1; echo "$?"
elif [ -f /var/run/reboot-required ]; then echo 1
elif command -v apt-get >/dev/null 2>&1; then echo 0
else echo "?"; fi
echo "@@@llaves"
for f in "$HOME/.ssh/authorized_keys" "$HOME/.ssh/authorized_keys2"; do
  [ -f "$f" ] && ssh-keygen -lf "$f" 2>/dev/null | sed "s/^/$(id -un)|/"
done
echo "@@@llaves_root"
if [ "$(id -u)" = 0 ]; then echo MISMO
elif [ "$MDR_SUDO" = 1 ]; then sudo -n "$(command -v ssh-keygen)" -lf /root/.ssh/authorized_keys 2>/dev/null || echo SIN_PERMISO
else echo SIN_PERMISO; fi
echo "@@@accesos"
last -F -w -i -n 400 2>/dev/null | head -400
echo "@@@ips"
(hostname -I 2>/dev/null || /sbin/ip -4 -o addr show scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1) | tr ' ' '\n'
echo "main|$(cat /var/cpanel/mainip 2>/dev/null)"
echo "ruta|$( (ip route get 1.1.1.1 || /sbin/ip route get 1.1.1.1) 2>/dev/null | grep -oE 'src [0-9.]+' | cut -d' ' -f2)"
echo "@@@vigilante"
f="$HOME/.vigilar-ssh/accesos.json"
if [ -r "$f" ]; then cat "$f"; echo; else echo SIN_VIGILANTE; fi
__PROFUNDA__
echo "@@@fin"
'''

# Lo que tarda más (o casi no cambia) se revisa cada hora, no en cada pasada.
SCRIPT_PROFUNDA = r'''echo "@@@profunda"
echo "@@@fallidos"
L=$(command -v lastb)
if [ "$(id -u)" = 0 ]; then lastb -F -w -i 2>/dev/null | head -30000
elif [ "$MDR_SUDO" = 1 ] && sudo -n -l "$L" -F -w -i >/dev/null 2>&1; then sudo -n "$L" -F -w -i 2>/dev/null | head -30000
else echo SIN_PERMISO; fi
echo "@@@actualizaciones"
if command -v yum >/dev/null 2>&1; then
  # Sin root, yum copia toda su caché a /tmp/yum-<usuario>-* (cientos de MB): leer la del sistema
  Y=""; c=$(ls -d /var/cache/yum/*/* 2>/dev/null | head -1)
  [ "$(id -u)" != 0 ] && [ -n "$c" ] && Y="--setopt=cachedir=$c"
  t=$(timeout 90 yum -C -q $Y check-update 2>/dev/null | awk 'NF==3 && $2 ~ /[0-9]/' | wc -l)
  s=$(timeout 90 yum -C -q $Y updateinfo list security 2>/dev/null | wc -l)
  echo "yum|$t|$s"
  # Fecha en que se publicó cada parche de seguridad pendiente (para saber cuánto lleva esperando)
  [ "$s" != 0 ] && timeout 90 yum -C -q $Y updateinfo info security 2>/dev/null | awk '/Issued :/{print "EMITIDO|"$3}'
  # ¿El servidor se actualiza solo? (cron con «yum update», yum-cron o dnf-automatic)
  grep -hsE '^[^#]*(yum|dnf)[^|;&]* (update|upgrade)( *$| -)' /etc/cron.d/* /etc/crontab 2>/dev/null \
    | grep -vE ' (update|upgrade) +(yum|dnf)$' | awk '{print "AUTO|cron|"$1" "$2" "$3" "$4" "$5}'
  grep -qsE '^ *apply_updates *= *yes' /etc/yum/yum-cron.conf && systemctl is-enabled yum-cron >/dev/null 2>&1 && echo "AUTO|yum-cron|"
  grep -qsE '^ *apply_updates *= *yes' /etc/dnf/automatic.conf && systemctl is-enabled dnf-automatic.timer >/dev/null 2>&1 && echo "AUTO|dnf-automatic|"
  systemctl is-enabled dnf-automatic-install.timer >/dev/null 2>&1 && echo "AUTO|dnf-automatic|"
elif command -v apt >/dev/null 2>&1; then
  l=$(apt list --upgradable 2>/dev/null | grep -c upgradable)
  s=$(apt list --upgradable 2>/dev/null | grep -c -- '-security')
  echo "apt|$l|$s"
  apt-config dump 2>/dev/null | grep -q 'APT::Periodic::Unattended-Upgrade "1"' && echo "AUTO|unattended-upgrades|"
else echo "?|?|?"; fi
echo "@@@respaldos"
W=/usr/local/cpanel/bin/whmapi1
if [ ! -x "$W" ]; then echo SIN_CPANEL
elif [ "$(id -u)" = 0 ]; then $W --output=json backup_config_get 2>/dev/null; echo; echo "@@@respaldos_fechas"; $W --output=json backup_date_list 2>/dev/null
elif [ "$MDR_SUDO" = 1 ]; then
  sudo -n $W --output=json backup_config_get 2>/dev/null || echo SIN_PERMISO
  echo; echo "@@@respaldos_fechas"
  sudo -n $W --output=json backup_date_list 2>/dev/null || echo SIN_PERMISO
else echo SIN_PERMISO; fi
'''

# Servicios que, si están habilitados y se detienen, tiran sitios, correo o el acceso al servidor.
ESENCIALES = {
    "sshd": "SSH", "ssh": "SSH", "nginx": "Nginx", "httpd": "Apache", "apache2": "Apache", "lshttpd": "LiteSpeed",
    "mysqld": "MySQL", "mysql": "MySQL", "mariadb": "MariaDB", "postgresql": "PostgreSQL",
    "exim": "Exim (correo saliente)", "exim4": "Exim (correo saliente)", "postfix": "Postfix (correo)",
    "dovecot": "Dovecot (buzones)", "named": "DNS (named)", "bind9": "DNS (bind)", "pdns": "DNS (PowerDNS)",
    "docker": "Docker", "cpanel": "cPanel", "cphulkd": "cPHulk", "crond": "Cron", "cron": "Cron",
    "fail2ban": "Fail2ban", "redis": "Redis", "redis-server": "Redis", "php-fpm": "PHP-FPM",
    "csf": "Firewall CSF", "lfd": "Firewall LFD", "firewalld": "Firewall", "ufw": "Firewall",
}

# Fin de soporte normal de cada sistema (sin actualizaciones de seguridad después de esa fecha).
FIN_SOPORTE = {
    ("centos", "6"): "2020-11", ("centos", "7"): "2024-06", ("centos", "8"): "2021-12",
    ("rhel", "7"): "2024-06", ("rhel", "8"): "2029-05", ("rhel", "9"): "2032-05",
    ("almalinux", "8"): "2029-03", ("almalinux", "9"): "2032-05", ("rocky", "8"): "2029-05", ("rocky", "9"): "2032-05",
    ("cloudlinux", "7"): "2024-06", ("cloudlinux", "8"): "2029-05",
    ("ubuntu", "16.04"): "2021-04", ("ubuntu", "18.04"): "2023-05", ("ubuntu", "20.04"): "2025-05",
    ("ubuntu", "22.04"): "2027-06", ("ubuntu", "24.04"): "2029-05",
    ("debian", "9"): "2022-06", ("debian", "10"): "2024-06", ("debian", "11"): "2026-08", ("debian", "12"): "2028-06",
}


# Si el servidor se actualiza solo, un parche de seguridad pendiente es normal unos días (la tarea
# semanal aún no corre). Sólo pasados estos días se considera que la actualización automática falló.
ESPERA_AUTO_DIAS = 10
DIAS_SEMANA = ["los domingos", "los lunes", "los martes", "los miércoles", "los jueves", "los viernes",
               "los sábados", "los domingos"]


def describir_cron(campos):
    """«37 0 * * 4» → «los jueves 00:37». Si no es un caso simple, devuelve la expresión tal cual."""
    p = campos.split()
    if len(p) != 5 or not p[0].isdigit() or not p[1].isdigit():
        return f"cron {campos}"
    hora = f"{int(p[1]):02d}:{int(p[0]):02d}"
    mi, dow = p[2:4], p[4]
    if mi == ["*", "*"] and dow == "*":
        return f"a diario {hora}"
    if mi == ["*", "*"] and dow.isdigit() and int(dow) < 8:
        return f"{DIAS_SEMANA[int(dow)]} {hora}"
    return f"cron {campos}"


def leer_auto_actualizacion(lineas):
    """Lee las líneas EMITIDO|fecha y AUTO|tipo|cron que siguen al conteo de actualizaciones."""
    emitidos, autos = [], []
    for l in lineas:
        p = l.strip().split("|")
        if p[0] == "EMITIDO" and len(p) > 1:
            try:
                emitidos.append(time.mktime(time.strptime(p[1], "%Y-%m-%d")))
            except ValueError:
                pass
        elif p[0] == "AUTO" and len(p) > 1:
            d = describir_cron(p[2]) if p[1] == "cron" and len(p) > 2 else p[1]
            if d not in autos:
                autos.append(d)
    return {"auto": ", ".join(autos) or None,
            "dias_espera": int((time.time() - min(emitidos)) // 86400) if emitidos else None}


def script_para(srv, profunda=False):
    lineas = []
    for i, v in enumerate(srv.get("vigilar") or []):
        ruta = str(v.get("ruta") or "").strip()
        if not ruta:
            continue
        q = shlex.quote(ruta)
        lineas.append(
            f'p={q}; p="${{p/#\\~/$HOME}}"; '
            f'if [ -d "$p" ]; then t=$(find "$p" -maxdepth 2 -type f -printf "%T@\\n" 2>/dev/null | sort -n | tail -1); '
            f'elif [ -e "$p" ]; then t=$(stat -c %Y "$p" 2>/dev/null); else t=NOEXISTE; fi; echo "V|{i}|${{t:-VACIA}}"')
    # sudo sólo si el usuario dijo que ya dio los permisos: sin ellos, cada intento deja una alerta
    # de seguridad en el servidor (y un correo a root).
    sudo = "MDR_SUDO=1\n" if srv.get("sudo") else "MDR_SUDO=0\n"
    return sudo + (SCRIPT_BASE.replace("__VIGILAR__", "\n".join(lineas) or "true")
            .replace("__PROFUNDA__", SCRIPT_PROFUNDA if profunda else ""))


def permisos_sugeridos(usuario, rutas):
    """Reglas sudo de SÓLO LECTURA (comandos exactos) para que un usuario normal vea lo que exige root."""
    cmds = []
    if rutas.get("lastb"):
        cmds.append(f"{rutas['lastb']} -F -w -i")
    if rutas.get("ssh-keygen"):
        cmds.append(f"{rutas['ssh-keygen']} -lf /root/.ssh/authorized_keys")
    if rutas.get("whmapi1"):
        cmds += [f"{rutas['whmapi1']} --output=json backup_config_get",
                 f"{rutas['whmapi1']} --output=json backup_date_list"]
    if not cmds or usuario in ("root", ""):
        return ""
    return (f"# Créalo en el servidor con:  sudo visudo -f /etc/sudoers.d/monitor-de-red\n"
            f"# Sólo permite LEER: intentos fallidos, llaves de root y estado de respaldos.\n"
            f"{usuario} ALL=(root) NOPASSWD: " + ", \\\n    ".join(cmds) + "\n")


# ─────────────────────────────────────────────────────────────────────────────
# Configuración
# ─────────────────────────────────────────────────────────────────────────────
def cargar():
    global SERVIDORES
    try:
        with open(RUTA_CFG) as f:
            SERVIDORES = json.load(f).get("servidores", [])
    except FileNotFoundError:
        SERVIDORES = []
    except Exception as e:
        log("servidores.json ilegible:", e)
        SERVIDORES = []


def guardar_cfg():
    tmp = RUTA_CFG + ".tmp"
    with open(tmp, "w") as f:
        json.dump({"servidores": SERVIDORES}, f, ensure_ascii=False, indent=2)
    os.replace(tmp, RUTA_CFG)
    os.chmod(RUTA_CFG, 0o600)


RE_HOST = re.compile(r"^[A-Za-z0-9.\-:]+$")
RE_USER = re.compile(r"^[A-Za-z0-9._\-]+$")


def limpiar_srv(b, existente=None):
    s = dict(existente or {})
    s["id"] = (existente or {}).get("id") or uuid.uuid4().hex[:10]
    s["nombre"] = str(b.get("nombre") or "").strip()[:60]
    s["host"] = str(b.get("host") or "").strip()
    s["usuario"] = str(b.get("usuario") or "").strip()
    s["puerto"] = int(b.get("puerto") or 22)
    s["llave"] = str(b.get("llave") or "").strip()
    s["notas"] = str(b.get("notas") or "").strip()[:300]
    s["intervalo"] = max(1, min(60, int(b.get("intervalo") or 5)))
    s["sudo"] = bool(b.get("sudo"))
    s["vigilar"] = []
    for v in (b.get("vigilar") or [])[:15]:
        ruta = str(v.get("ruta") or "").strip()
        if ruta:
            s["vigilar"].append({"nombre": str(v.get("nombre") or ruta).strip()[:60], "ruta": ruta[:300],
                                 "horas": max(1, min(24 * 60, float(v.get("horas") or 26)))})
    if not s["nombre"]:
        s["nombre"] = s["host"]
    if not RE_HOST.match(s["host"]):
        raise ValueError("El host debe ser una IP o un dominio (sin http://).")
    if not RE_USER.match(s["usuario"]):
        raise ValueError("Escribe el usuario SSH (sólo letras, números, punto, guion).")
    if not (1 <= s["puerto"] <= 65535):
        raise ValueError("Puerto inválido.")
    return s


def llaves_disponibles():
    base = os.path.expanduser("~/.ssh")
    out = []
    try:
        for n in sorted(os.listdir(base)):
            p = os.path.join(base, n)
            if n.endswith(".pub") or n.startswith("known_hosts") or n in ("config", "authorized_keys") \
                    or n.startswith("cm-") or not os.path.isfile(p):
                continue
            try:
                with open(p, "rb") as f:
                    cab = f.read(60)
            except Exception:
                continue
            if b"PRIVATE KEY" in cab:
                out.append("~/.ssh/" + n)
    except FileNotFoundError:
        pass
    return out


# ─────────────────────────────────────────────────────────────────────────────
# SSH
# ─────────────────────────────────────────────────────────────────────────────
def traducir_error(err, rc):
    e = err or ""
    if "IDENTIFICATION HAS CHANGED" in e:
        return ("La identidad del servidor CAMBIÓ desde la última vez. Puede ser una reinstalación o un ataque. "
                "Revísalo antes de seguir (ssh-keygen -R host).")
    if "Permission denied" in e:
        return "El servidor rechazó la llave. ¿Está autorizada en ~/.ssh/authorized_keys de ese usuario?"
    if "bad permissions" in e or "UNPROTECTED PRIVATE KEY" in e:
        return "La llave tiene permisos demasiado abiertos. Arréglalo con: chmod 600 <llave>"
    if "No such file" in e or "not accessible" in e:
        return "No encuentro el archivo de la llave en esta Mac."
    if "Could not resolve" in e:
        return "No se encuentra ese host (revisa la IP o el dominio)."
    if "Connection refused" in e:
        return "El puerto está cerrado. ¿Es el puerto SSH correcto?"
    if "timed out" in e or rc == 255 and not e.strip():
        return "El servidor no responde (host o puerto incorrecto, firewall, o sin conexión)."
    if "passphrase" in e.lower():
        return "La llave tiene contraseña. Agrégala al llavero con: ssh-add --apple-use-keychain <llave>"
    if rc == -9:
        return "La revisión tardó demasiado y se canceló."
    lin = [x for x in e.strip().splitlines() if x.strip() and "setlocale" not in x and "post-quantum" not in x
           and "warning" not in x.lower()]
    return (lin[-1] if lin else f"Error de SSH (código {rc}).")[:300]


def ssh(srv, script, timeout=60):
    llave = os.path.expanduser(srv.get("llave") or "")
    cmd = ["/usr/bin/ssh", "-p", str(srv["puerto"]), "-o", "BatchMode=yes", "-o", "ConnectTimeout=12",
           "-o", "StrictHostKeyChecking=accept-new", "-o", "ServerAliveInterval=10", "-o", "LogLevel=ERROR",
           "-o", "ControlMaster=auto", "-o", "ControlPath=" + os.path.expanduser("~/.ssh/cm-mdr-%C"),
           "-o", "ControlPersist=15m"]
    if llave:
        cmd += ["-i", llave, "-o", "IdentitiesOnly=yes"]
    cmd += [f"{srv['usuario']}@{srv['host']}", "bash -s"]
    env = dict(os.environ)
    env.update({"LC_ALL": "C", "LANG": "C"})
    env.pop("LC_CTYPE", None)
    try:
        r = subprocess.run(cmd, input=script, capture_output=True, text=True, timeout=timeout, env=env)
        return r.returncode, r.stdout, r.stderr
    except subprocess.TimeoutExpired:
        return -9, "", "timeout"
    except Exception as e:
        return -1, "", str(e)


def probar(srv):
    llave = os.path.expanduser(srv.get("llave") or "")
    if llave and not os.path.isfile(llave):
        return {"ok": False, "mensaje": f"No existe la llave {srv.get('llave')} en esta Mac."}
    t0 = time.time()
    rc, out, err = ssh(srv, 'echo OK_MDR; hostname; uname -sr; ( . /etc/os-release 2>/dev/null && echo "$PRETTY_NAME" ); '
                            'command -v docker >/dev/null && (docker info >/dev/null 2>&1 && echo DOCKER_SI || echo DOCKER_SIN_PERMISO) || echo DOCKER_NO',
                       timeout=25)
    if "OK_MDR" not in out:
        return {"ok": False, "mensaje": traducir_error(err, rc)}
    lin = out.split("OK_MDR", 1)[1].strip().splitlines()
    docker = {"DOCKER_SI": "sí (lo puede leer)", "DOCKER_SIN_PERMISO": "instalado, pero este usuario no tiene permiso",
              "DOCKER_NO": "no instalado"}.get(lin[-1] if lin else "", "?")
    return {"ok": True, "mensaje": f"Conectado en {time.time() - t0:.1f} s",
            "host": lin[0] if lin else "", "kernel": lin[1] if len(lin) > 1 else "",
            "so": lin[2] if len(lin) > 3 else "", "docker": docker}


# ─────────────────────────────────────────────────────────────────────────────
# Lectura de la salida
# ─────────────────────────────────────────────────────────────────────────────
def secciones(texto):
    out, cur = {}, None
    for l in texto.splitlines():
        if l.startswith("@@@"):
            cur = l[3:].strip()
            out[cur] = []
        elif cur:
            out[cur].append(l.rstrip())
    return out


MONTAJES_FUERA = ("/dev", "/sys", "/proc", "/run", "/snap", "/var/lib/docker", "/var/lib/containers", "/boot/efi")
FS_FUERA = ("tmpfs", "devtmpfs", "overlay", "shm", "squashfs", "udev", "none", "cgroup")


def leer_df(lineas):
    out = []
    for l in lineas[1:]:
        p = l.split()
        if len(p) < 6:
            continue
        fs, tot, usado, libre, pct, mnt = p[0], p[1], p[2], p[3], p[4], " ".join(p[5:])
        if fs.split("/")[-1] in FS_FUERA or fs in FS_FUERA or fs.startswith("/dev/loop"):
            continue
        if any(mnt == m or mnt.startswith(m + "/") for m in MONTAJES_FUERA):
            continue
        try:
            out.append({"fs": fs, "total": int(tot), "usado": int(usado), "libre": int(libre),
                        "pct": float(pct.rstrip("%")) if pct.rstrip("%").replace(".", "").isdigit() else None,
                        "montaje": mnt})
        except ValueError:
            continue
    vistos, final = {}, []
    for d in sorted(out, key=lambda x: len(x["montaje"])):
        if d["fs"] in vistos:
            vistos[d["fs"]]["tambien"] = vistos[d["fs"]].get("tambien", []) + [d["montaje"]]
            continue
        vistos[d["fs"]] = d
        final.append(d)
    return final


def hex_ip(h):
    if len(h) == 8:
        b = bytes.fromhex(h)[::-1]
        return ".".join(str(x) for x in b)
    if len(h) == 32:
        if h == "0" * 32:
            return "::"
        if h == "00000000000000000000000001000000":
            return "::1"
        if h.startswith("0000000000000000FFFF0000"):
            return hex_ip(h[24:])
        return "ipv6"
    return h


def leer_puertos(lineas):
    vistos = {}
    for l in lineas:
        if ":" not in l:
            continue
        ip_h, port_h = l.split(":")
        try:
            port = int(port_h, 16)
        except ValueError:
            continue
        ip = hex_ip(ip_h)
        if ip in ("0.0.0.0", "::"):
            alcance = "publico"
        elif ip.startswith("127.") or ip == "::1":
            alcance = "local"
        else:
            alcance = "interfaz"
        k = (port, alcance)
        if k not in vistos:
            vistos[k] = {"puerto": port, "ip": ip, "alcance": alcance,
                         "servicio": PUERTOS_CONOCIDOS.get(port, ""),
                         "sensible": port in SENSIBLES and alcance == "publico"}
    return sorted(vistos.values(), key=lambda x: (x["alcance"] != "publico", x["puerto"]))


def leer_proc(lineas):
    out = []
    for l in lineas[1:]:
        p = l.split(None, 5)
        if len(p) < 6:
            continue
        try:
            out.append({"pid": int(p[0]), "usuario": p[1], "cpu": float(p[2]), "mem_mb": round(int(p[3]) / 1024),
                        "segundos": int(p[4]), "comando": p[5]})
        except ValueError:
            continue
    return out


def leer(srv, texto):
    sec = secciones(texto)
    snap = {"ts": time.time()}
    s = sec.get("sistema", [])
    try:
        snap["sistema"] = {"hostname": s[0], "kernel": s[1], "so": s[2],
                           "uptime": float(s[3]), "cpus": int(s[4])}
        la = s[5].split()
        snap["carga"] = [float(la[0]), float(la[1]), float(la[2])]
        snap["procesos_total"] = la[3].split("/")[-1] if len(la) > 3 else None
    except (IndexError, ValueError):
        snap.setdefault("sistema", {})
    c = sec.get("cpu", [])
    if len(c) >= 2:
        a = [int(x) for x in c[0].split()[1:]]
        b = [int(x) for x in c[1].split()[1:]]
        d = [y - x for x, y in zip(a, b)]
        tot = sum(d) or 1
        snap["cpu"] = round(100 * (1 - (d[3] + (d[4] if len(d) > 4 else 0)) / tot), 1)
        snap["iowait"] = round(100 * (d[4] if len(d) > 4 else 0) / tot, 1)
        snap["steal"] = round(100 * (d[7] if len(d) > 7 else 0) / tot, 1)
    mi = {}
    for l in sec.get("memoria", []):
        m = re.match(r"(\w+):\s+(\d+)", l)
        if m:
            mi[m.group(1)] = int(m.group(2))
    if mi.get("MemTotal"):
        disp = mi.get("MemAvailable", mi.get("MemFree", 0) + mi.get("Buffers", 0) + mi.get("Cached", 0))
        snap["memoria"] = {"total_mb": round(mi["MemTotal"] / 1024), "disponible_mb": round(disp / 1024),
                           "disponible_pct": round(100 * disp / mi["MemTotal"], 1),
                           "swap_total_mb": round(mi.get("SwapTotal", 0) / 1024),
                           "swap_usado_mb": round((mi.get("SwapTotal", 0) - mi.get("SwapFree", 0)) / 1024)}
        st = mi.get("SwapTotal", 0)
        snap["memoria"]["swap_pct"] = round(100 * (st - mi.get("SwapFree", 0)) / st, 1) if st else 0.0
    snap["discos"] = leer_df(sec.get("discos", []))
    ino = {d["montaje"]: d["pct"] for d in leer_df(sec.get("inodos", []))}
    for d in snap["discos"]:
        d["inodos_pct"] = ino.get(d["montaje"])
    snap["procesos"] = leer_proc(sec.get("procesos", []))
    snap["procesos_cpu"] = leer_proc(sec.get("procesos_cpu", []))
    snap["puertos"] = leer_puertos(sec.get("puertos", []))
    dk = sec.get("docker", [])
    if dk and dk[0].strip() == "SIN_DOCKER":
        snap["docker"] = None
    else:
        cont = {}
        for l in dk:
            p = l.split("|")
            if len(p) >= 4:
                cont[p[0]] = {"nombre": p[0], "imagen": p[1], "estado": p[2], "detalle": p[3]}
        for l in sec.get("docker_inspect", []):
            p = l.split("|")
            if len(p) >= 4:
                n = p[0].lstrip("/")
                if n in cont:
                    cont[n].update({"reinicios": int(p[1]) if p[1].isdigit() else 0, "oom": p[2] == "true",
                                    "politica": p[3]})
        for l in sec.get("docker_stats", []):
            p = l.split("|")
            if len(p) >= 4 and p[0] in cont:
                cont[p[0]].update({"cpu": p[1], "mem": p[2], "mem_pct": p[3]})
        snap["docker"] = sorted(cont.values(), key=lambda x: (x["estado"] == "running", x["nombre"]))
    vig = []
    vals = {}
    for l in sec.get("vigilar", []):
        p = l.split("|", 2)
        if len(p) == 3 and p[0] == "V":
            vals[int(p[1])] = p[2]
    for i, v in enumerate(srv.get("vigilar") or []):
        raw = vals.get(i)
        item = {"nombre": v["nombre"], "ruta": v["ruta"], "horas": v["horas"], "edad_h": None, "estado": "?"}
        if raw == "NOEXISTE":
            item["estado"] = "no existe"
        elif raw == "VACIA":
            item["estado"] = "carpeta vacía"
        elif raw:
            try:
                item["edad_h"] = round((time.time() - float(raw)) / 3600, 1)
                item["estado"] = "ok" if item["edad_h"] <= v["horas"] else "atrasado"
            except ValueError:
                pass
        vig.append(item)
    snap["vigilar"] = vig
    leer_seguridad(sec, snap)
    leer_ips(sec.get("ips", []), snap)
    return snap


def leer_ips(lineas, snap):
    """IP públicas del servidor y cuál envía el correo (cPanel: mainip; si no, la de la ruta de salida)."""
    import ipaddress
    ips, envio = [], None
    for l in lineas:
        l = l.strip()
        if l.startswith(("main|", "ruta|")):
            v = l.split("|", 1)[1].strip()
            if v and not envio:
                envio = v
            continue
        try:
            if l and ipaddress.ip_address(l).version == 4 and ipaddress.ip_address(l).is_global and l not in ips:
                ips.append(l)
        except ValueError:
            pass
    if envio and envio not in ips:
        envio = None
    snap["ips"] = [{"ip": ip, "envio": ip == envio if envio else None} for ip in ips]


# ── Seguridad y mantenimiento ────────────────────────────────────────────────
MESES = {m: i for i, m in enumerate(("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov",
                                     "Dec"), 1)}
RE_LAST = re.compile(r"^(\S+)\s+(\S+)\s+(\S+)\s+\w{3} (\w{3})\s+(\d+) (\d\d):(\d\d):(\d\d) (\d{4})")


def leer_last(lineas, ahora_srv):
    """Salida de last/lastb -F -w -i → [{usuario, ip, hace_s}] (hace_s: segundos antes de la hora del servidor)."""
    out = []
    for l in lineas:
        m = RE_LAST.match(l)
        if not m or m.group(1) in ("reboot", "shutdown") or m.group(2).startswith("system"):
            continue
        try:
            t = time.mktime((int(m.group(9)), MESES[m.group(4)], int(m.group(5)), int(m.group(6)), int(m.group(7)),
                             int(m.group(8)), 0, 0, -1))
        except (KeyError, ValueError, OverflowError):
            continue
        out.append({"usuario": m.group(1), "ip": m.group(3), "hace_s": max(0, ahora_srv - t)})
    return out


def leer_llaves(lineas):
    """ssh-keygen -lf: «4096 SHA256:abc comentario (RSA)» → [{usuario, bits, huella, comentario, tipo}]."""
    out = []
    for l in lineas:
        usuario, _, resto = l.partition("|")
        m = re.match(r"(\d+)\s+(\S+)\s+(.*?)\s*\((\w+)\)\s*$", resto)
        if m:
            com = m.group(3)
            out.append({"usuario": usuario, "bits": int(m.group(1)), "huella": m.group(2),
                        "comentario": "" if com == "no comment" else com, "tipo": m.group(4)})
    return out


def _json_de(lineas):
    try:
        return json.loads("\n".join(lineas).strip() or "null")
    except ValueError:
        return None


GRAVES_VIG = {"contrasena": "con contraseña", "llave_desconocida": "con una llave que no está autorizada",
              "cert_fuera": "con el certificado del proveedor desde fuera de sus redes"}


def clave_vig(a):
    return f"{a['usuario']}|{a.get('huella') or a['metodo']}|{a['ip']}"


def leer_vigilante(sec, snap, ahora_srv):
    """Resumen que deja el vigilante del servidor (servidor/vigilar-ssh.py) en ~/.vigilar-ssh/accesos.json:
    quién entra, cómo (llave, contraseña, certificado), desde dónde, e intentos fallidos. Sin él, None."""
    vg = sec.get("vigilante")
    j = _json_de(vg) if vg and vg[0].strip() != "SIN_VIGILANTE" else None
    if not isinstance(j, dict) or j.get("formato") != 1:
        snap["vigilante"] = None
        return
    def hace(fecha):
        try:
            return max(0, ahora_srv - time.mktime(time.strptime(fecha, "%Y-%m-%d %H:%M:%S")))
        except (TypeError, ValueError):
            return None
    agr = {}
    for g in j.get("grupos") or []:          # formato del vigilante con grupos (30 días)
        h = hace(g.get("ultimo"))
        if h is None:
            continue
        x = {"clave": clave_vig(g), "usuario": g.get("usuario"), "quien": g.get("quien"), "metodo": g.get("metodo"),
             "ip": g.get("ip"), "huella": g.get("huella"), "sesiones": g.get("sesiones", 0), "ultimo_hace_s": h,
             "tipo": "normal", "tipo_hace_s": None}
        for ev in g.get("eventos") or []:
            he = hace(ev.get("fecha"))
            if he is not None and ev.get("tipo") not in ("normal", "proveedor") and (x["tipo_hace_s"] is None or he < x["tipo_hace_s"]):
                x["tipo"], x["tipo_hace_s"] = ev["tipo"], he
        agr[x["clave"]] = x
    for a in [] if agr else (j.get("accesos") or []):
        h = hace(a.get("fecha"))
        if h is None or h > 30 * 86400:
            continue
        k = clave_vig(a)
        x = agr.setdefault(k, {"clave": k, "usuario": a.get("usuario"), "quien": a.get("quien"), "metodo": a.get("metodo"),
                               "ip": a.get("ip"), "huella": a.get("huella"), "sesiones": 0, "ultimo_hace_s": h,
                               "tipo": "normal", "tipo_hace_s": None})
        x["sesiones"] += 1
        x["ultimo_hace_s"] = min(x["ultimo_hace_s"], h)
        if a.get("nuevo") and a.get("tipo") not in ("normal", "proveedor"):
            if x["tipo_hace_s"] is None or h < x["tipo_hace_s"]:
                x["tipo"], x["tipo_hace_s"] = a.get("tipo"), h
    snap["vigilante"] = {
        "edad_s": hace(j.get("generado")),
        "contrasena_permitida": j.get("contrasena_permitida"),
        "root_por_contrasena": j.get("root_por_contrasena"),
        "accesos": sorted(agr.values(), key=lambda x: x["ultimo_hace_s"]),
        "fallidos": (j.get("fallidos") or [])[:14],
    }
    # Nombres que el administrador dio a cada llave en el vigilante (p. ej. «Marco (Mac)»)
    nombres = {k.get("huella"): k.get("nombre") for f in j.get("llaves") or [] for k in f.get("llaves") or []}
    for k in snap.get("llaves") or []:
        if nombres.get(k.get("huella")):
            k["comentario"] = nombres[k["huella"]]
    # Llaves de root sin sudo: el vigilante (que corre como root) ya las leyó
    if snap.get("llaves_root") == "sin_permiso":
        for f in j.get("llaves") or []:
            if f.get("usuario") == "root":
                snap.setdefault("llaves", [])
                snap["llaves"] += [{"usuario": "root", "bits": "", "huella": k.get("huella", ""),
                                    "comentario": k.get("nombre", ""), "tipo": ""} for k in f.get("llaves") or []]
                snap["llaves_root"] = "vigilante"


def leer_seguridad(sec, snap):
    q = sec.get("quien", [])
    ahora_srv = time.time()
    if len(q) >= 5:
        os_id, _, os_ver = q[3].partition("|")
        snap["usuario"] = {"nombre": q[0], "root": q[1] == "0", "grupos": q[2].split()}
        snap["os_id"] = [os_id.lower(), os_ver]
        try:
            ahora_srv = time.mktime(time.strptime(q[4], "%Y-%m-%d %H:%M:%S"))
        except ValueError:
            pass
    snap["rutas"] = {k: v for k, _, v in (l.partition("|") for l in sec.get("rutas", [])) if v}

    # Servicios: esenciales habilitados (o corriendo) y cualquier unidad caída
    arranque = {}
    for l in sec.get("servicios_arranque", []):
        u, _, est = l.partition("|")
        arranque[u.removesuffix(".service")] = est
    serv, fallidos = [], []
    for l in sec.get("servicios", []):
        p = l.split("|")
        if len(p) < 3:
            continue
        u = p[0].removesuffix(".service")
        if p[1] == "failed":
            fallidos.append({"unidad": u, "arranque": arranque.get(u, "?")})
        base = u.split("@")[0]
        if base in ESENCIALES and (arranque.get(u) == "enabled" or p[1] == "active"):
            serv.append({"unidad": u, "nombre": ESENCIALES[base], "activo": p[1] == "active", "estado": p[2]})
    snap["servicios"] = sorted(serv, key=lambda x: (x["activo"], x["nombre"])) if sec.get("servicios") else None
    snap["servicios_fallidos"] = fallidos

    r = (sec.get("reinicio") or ["?"])[0].strip()
    snap["reinicio_pendiente"] = {"0": False, "1": True}.get(r)

    if "llaves" in sec:
        llaves = leer_llaves(sec.get("llaves", []))
        lr = sec.get("llaves_root", [])
        if lr and lr[0].strip() == "SIN_PERMISO":
            snap["llaves_root"] = "sin_permiso"
        elif lr and lr[0].strip() != "MISMO":
            llaves += leer_llaves("root|" + l for l in lr)
            snap["llaves_root"] = "ok"
        else:
            snap["llaves_root"] = "ok"
        snap["llaves"] = llaves

    leer_vigilante(sec, snap, ahora_srv)

    accesos = {}
    for a in leer_last(sec.get("accesos", []), ahora_srv):
        if a["hace_s"] > 30 * 86400:
            continue
        k = (a["usuario"], a["ip"])
        x = accesos.setdefault(k, {"usuario": a["usuario"], "ip": a["ip"], "sesiones": 0,
                                   "ultimo_hace_s": a["hace_s"], "primero_hace_s": a["hace_s"]})
        x["sesiones"] += 1
        x["ultimo_hace_s"] = min(x["ultimo_hace_s"], a["hace_s"])
        x["primero_hace_s"] = max(x["primero_hace_s"], a["hace_s"])
    snap["accesos"] = sorted(accesos.values(), key=lambda x: x["ultimo_hace_s"])

    if "profunda" not in sec:
        return
    snap["profunda_ts"] = time.time()
    fb = sec.get("fallidos", [])
    if fb and fb[0].strip() == "SIN_PERMISO":
        snap["fallidos"] = "sin_permiso"
    else:
        ult = [a for a in leer_last(fb, ahora_srv) if a["hace_s"] <= 86400]
        por_ip, por_us = {}, {}
        for a in ult:
            por_ip[a["ip"]] = por_ip.get(a["ip"], 0) + 1
            por_us[a["usuario"]] = por_us.get(a["usuario"], 0) + 1
        top = lambda d: sorted(d.items(), key=lambda x: -x[1])[:8]
        snap["fallidos"] = {"total": len(ult), "ips": len(por_ip), "top_ips": top(por_ip), "top_usuarios": top(por_us),
                            "root": por_us.get("root", 0)}
    lin_up = sec.get("actualizaciones") or ["?|?|?"]
    up = lin_up[0].split("|")
    if len(up) == 3 and up[1].isdigit():
        snap["actualizaciones"] = {"gestor": up[0], "total": int(up[1]),
                                   "seguridad": int(up[2]) if up[2].isdigit() else None,
                                   **leer_auto_actualizacion(lin_up[1:])}
    else:
        snap["actualizaciones"] = None
    rs = sec.get("respaldos", [])
    if rs and rs[0].strip() == "SIN_CPANEL":
        snap["respaldos"] = None
    elif rs and rs[0].strip() == "SIN_PERMISO":
        snap["respaldos"] = "sin_permiso"
    else:
        cfg = _json_de(rs) or {}
        bc = ((cfg.get("data") or {}).get("backup_config") or {}) if isinstance(cfg, dict) else {}
        si = lambda v: str(v).lower() in ("1", "yes", "true", "on")
        fechas = sorted(set(re.findall(r"\d{4}-\d{2}-\d{2}", "\n".join(sec.get("respaldos_fechas", [])))))
        snap["respaldos"] = {"activos": si(bc.get("BACKUPENABLE")) if bc else None,
                             "destino": bc.get("BACKUPDIR"), "ultimo": fechas[-1] if fechas else None}


def soporte_os(snap):
    """→ (fecha_fin, vencido, extendido) o None si el sistema no está en la tabla."""
    oid = snap.get("os_id")
    if not oid:
        return None
    fin = FIN_SOPORTE.get((oid[0], oid[1])) or FIN_SOPORTE.get((oid[0], oid[1].split(".")[0]))
    if not fin:
        return None
    kernel = ((snap.get("sistema") or {}).get("kernel") or "").lower()
    return fin, time.strftime("%Y-%m") > fin, "tuxcare" in kernel or ".els" in kernel


# ─────────────────────────────────────────────────────────────────────────────
# Evaluación
# ─────────────────────────────────────────────────────────────────────────────
def grado(v, k):
    if v is None:
        return None
    r = REF[k]
    th = r["th"]
    if r.get("higher"):
        for i, t in enumerate(th):
            if v >= t:
                return i
        return 3
    for i, t in enumerate(th):
        if v < t:
            return i
    return 3


def abierto_desde_aqui(host, puerto, timeout=3):
    """True = conecta desde esta Mac; False = el firewall lo bloquea; None = no se pudo saber."""
    if not host:
        return None
    try:
        with socket.create_connection((host, int(puerto)), timeout=timeout):
            return True
    except (socket.timeout, ConnectionRefusedError):
        return False
    except OSError:
        return None


def evaluar(srv, snap, previo=None):
    al = []

    def alerta(n, txt):
        al.append({"nivel": n, "texto": txt})

    met = {}
    if snap.get("discos"):
        peor = max(snap["discos"], key=lambda d: d["pct"] or 0)
        met["disco"] = peor["pct"]
        for d in snap["discos"]:
            g = grado(d["pct"], "disco")
            if g is not None and g >= 2:
                libre = d["libre"] / 1048576
                alerta(g, f"Disco {d['montaje']} al {d['pct']:.0f}% (quedan {libre:.1f} GB)")
            gi = grado(d.get("inodos_pct"), "inodos")
            if gi is not None and gi >= 2:
                alerta(gi, f"Inodos de {d['montaje']} al {d['inodos_pct']:.0f}%: demasiados archivos pequeños")
    m = snap.get("memoria") or {}
    if m:
        met["ram"] = m["disponible_pct"]
        met["swap"] = m["swap_pct"]
        g = grado(m["disponible_pct"], "ram")
        if g >= 2:
            alerta(g, f"RAM disponible sólo {m['disponible_mb']} MB ({m['disponible_pct']:.0f}%)")
        g = grado(m["swap_pct"], "swap")
        if g >= 2:
            alerta(g, f"Swap usado al {m['swap_pct']:.0f}% ({m['swap_usado_mb']} MB)")
    cpus = (snap.get("sistema") or {}).get("cpus") or 1
    if snap.get("carga"):
        met["carga"] = round(snap["carga"][1] / cpus, 2)
        g = grado(met["carga"], "carga")
        if g >= 2:
            alerta(g, f"Carga alta: {snap['carga'][1]:.2f} con {cpus} CPU")
    if snap.get("cpu") is not None:
        met["cpu"] = snap["cpu"]
        g = grado(snap["cpu"], "cpu")
        if g >= 2:
            alerta(g, f"CPU al {snap['cpu']:.0f}%")
    # Espera de disco y steal se miden en 3 s: una ráfaga (un respaldo, una auditoría) no basta para alertar;
    # sólo si también estaba alta en la revisión anterior.
    io_prev = (previo or {}).get("iowait") or 0
    if (snap.get("iowait") or 0) >= 20 and io_prev >= 20:
        alerta(2, f"El disco está saturado: {snap['iowait']:.0f}% del tiempo la CPU espera al disco "
                  f"(también {io_prev:.0f}% en la revisión anterior)")
    st_prev = (previo or {}).get("steal") or 0
    if (snap.get("steal") or 0) >= 15 and st_prev >= 15:
        alerta(2, f"El proveedor le quita CPU a este VPS ({snap['steal']:.0f}% steal, sostenido)")
    prev_cont = {c["nombre"]: c for c in ((previo or {}).get("docker") or [])}
    for c in snap.get("docker") or []:
        if c["estado"] != "running":
            if c.get("politica") in ("always", "unless-stopped"):
                alerta(3, f"Contenedor {c['nombre']} está {c['estado']} y debería estar corriendo")
            elif c["estado"] in ("restarting", "dead"):
                alerta(3, f"Contenedor {c['nombre']}: {c['estado']}")
        if c.get("oom"):
            alerta(3, f"Contenedor {c['nombre']} se quedó sin memoria (OOM)")
        p = prev_cont.get(c["nombre"])
        if p and c.get("reinicios", 0) > p.get("reinicios", 0):
            c["reinicio_nuevo"] = c["reinicios"] - p.get("reinicios", 0)
    for p in snap.get("puertos") or []:
        if p["sensible"]:
            # ¿El firewall lo tapa? Se prueba desde esta Mac: si conecta, está abierto a internet de verdad.
            p["desde_fuera"] = abierto_desde_aqui(srv.get("host"), p["puerto"])
            nombre = p['servicio'] or 'Servicio'
            if p["desde_fuera"]:
                alerta(3, f"{nombre} (puerto {p['puerto']}) está ABIERTO a internet: cualquiera puede intentar "
                          f"entrar. Ciérralo en el firewall o haz que escuche sólo en 127.0.0.1")
            elif p["desde_fuera"] is None:
                alerta(2, f"{nombre} (puerto {p['puerto']}) escucha en todas las redes: verifica que el firewall lo bloquee")
    for v in snap.get("vigilar") or []:
        if v["estado"] == "atrasado":
            alerta(3, f"«{v['nombre']}» no se actualiza desde hace {v['edad_h']:.0f} h (máximo {v['horas']:.0f} h)")
        elif v["estado"] in ("no existe", "carpeta vacía"):
            alerta(3, f"«{v['nombre']}»: {v['estado']} ({v['ruta']})")
    # ── Servicios y mantenimiento
    for s in snap.get("servicios") or []:
        if not s["activo"]:
            alerta(3, f"El servicio {s['nombre']} ({s['unidad']}) está detenido")
    if snap.get("reinicio_pendiente"):
        alerta(2, "Hay actualizaciones que requieren reiniciar el servidor")
    up = snap.get("actualizaciones")
    if up and up.get("seguridad"):
        n, dias, auto = up["seguridad"], up.get("dias_espera"), up.get("auto")
        uno = n == 1
        if not auto:
            alerta(2, f"{n} {'actualización' if uno else 'actualizaciones'} de seguridad {'pendiente' if uno else 'pendientes'} "
                      "y el servidor no se actualiza solo")
        elif dias is not None and dias > ESPERA_AUTO_DIAS:
            # Se actualiza solo pero no las ha instalado: la actualización automática dejó de funcionar.
            alerta(2, f"{n} {'parche' if uno else 'parches'} de seguridad {'lleva' if uno else 'llevan'} {dias} días esperando aunque el servidor se "
                      f"actualiza solo ({auto}): revisa que la actualización automática siga corriendo")
        else:
            alerta(1, f"{n} {'parche' if uno else 'parches'} de seguridad {'nuevo; se instala solo' if uno else 'nuevos; se instalan solos'} ({auto})")
    so = soporte_os(snap)
    if so and so[1] and not so[2]:
        alerta(2, f"Este sistema ya no recibe parches de seguridad (fin de soporte {so[0]})")
    rs = snap.get("respaldos")
    if isinstance(rs, dict):
        if rs.get("activos") is False:
            alerta(2, "Los respaldos automáticos de cPanel están desactivados")
        elif rs.get("activos") and rs.get("ultimo"):
            dias = (time.time() - time.mktime(time.strptime(rs["ultimo"], "%Y-%m-%d"))) / 86400
            if dias > 3:
                alerta(3, f"El último respaldo de cPanel es de hace {dias:.0f} días ({rs['ultimo']})")
    # ── Seguridad: llaves e IPs que no se habían visto
    conocido = CONOCIDO.get(srv.get("id"), {})
    for k in snap.get("llaves") or []:
        k["nueva"] = bool(conocido) and k["huella"] not in conocido.get("llaves", {})
        if k["nueva"]:
            alerta(3, f"Llave SSH nueva en {k['usuario']}: «{k['comentario'] or 'sin nombre'}» ({k['tipo']}). "
                      "Si no la reconoces, alguien más puede entrar")
    vig = snap.get("vigilante")
    for a in snap.get("accesos") or []:
        a["nueva"] = bool(conocido) and a["ip"] not in conocido.get("ips", {})
        # Con vigilante, sus avisos (más precisos: quién y cómo) sustituyen a los de `last`
        if a["nueva"] and a["ultimo_hace_s"] <= 86400 and not vig:
            alerta(2 if a["usuario"] != "root" else 3, f"Acceso de {a['usuario']} desde una IP nueva: {a['ip']}")
    if vig:
        if vig.get("edad_s") is not None and vig["edad_s"] > 900:
            alerta(2, f"El vigilante de accesos SSH del servidor no se actualiza desde hace {vig['edad_s'] / 60:.0f} min")
        for a in vig["accesos"]:
            a["nueva"] = (a["tipo"] != "normal" and a["tipo_hace_s"] is not None and a["tipo_hace_s"] <= 86400
                          and a["clave"] not in conocido.get("vig", {}))
            if not a["nueva"]:
                continue
            if a["tipo"] in GRAVES_VIG:
                alerta(3, f"Entraron a {a['usuario']} {GRAVES_VIG[a['tipo']]} desde {a['ip']}")
            else:
                alerta(2, f"{a['quien']} entró a {a['usuario']} desde una conexión nueva: {a['ip']}")
    # ── Correo: listas negras y DNS inverso de las IP del servidor (los revisa listas_negras cada hora)
    for x in listas_negras.para_servidor(snap, srv.get("host")):
        que = " (la que envía el correo)" if x.get("envio") else ""
        for l in x.get("listas") or []:
            if l.get("estado") == "listada":
                alerta(l["peso"], f"La IP {x['ip']}{que} está en la lista negra {l['nombre']}: "
                                  "los correos pueden irse a spam o ser rechazados")
        if x.get("envio") and x.get("ts") and not x.get("ptr_ok"):
            alerta(2, f"La IP que envía el correo ({x['ip']}) no tiene DNS inverso válido"
                      + (f" ({x['ptr']} no regresa a esa IP)" if x.get("ptr") else "")
                      + ": Hotmail y Gmail lo castigan")
    fb = snap.get("fallidos")
    if isinstance(fb, dict) and fb["total"] >= 3000:
        alerta(2, f"{fb['total']} intentos fallidos de entrar en 24 h, desde {fb['ips']} IP")
    nivel = max([a["nivel"] for a in al] + [0])
    if nivel == 0:
        gs = [grado(met.get(k), k) for k in ("disco", "ram", "swap", "carga", "cpu") if met.get(k) is not None]
        nivel = 1 if any(g == 1 for g in gs if g is not None) else 0
    al.sort(key=lambda a: -a["nivel"])
    return {"nivel": nivel, "alertas": al, "metricas": met}


# ─────────────────────────────────────────────────────────────────────────────
# Ciclo de revisión
# ─────────────────────────────────────────────────────────────────────────────
PROFUNDA_SEG = 3600
CLAVES_PROFUNDA = ("profunda_ts", "fallidos", "actualizaciones", "respaldos")
CONOCIDO = {}        # id → {"llaves": {huella: ts}, "ips": {ip: ts}}: lo que el usuario ya aceptó


def guardar_conocido():
    ruta = os.path.join(DATA, "servidores_conocido.json")
    with open(ruta + ".tmp", "w") as f:
        json.dump(CONOCIDO, f, indent=1)
    os.replace(ruta + ".tmp", ruta)
    os.chmod(ruta, 0o600)


def recordar_conocido(sid, snap, solo_si_vacio=False):
    """La primera revisión acepta todo lo que ya existe; después sólo «Reconocer» agrega."""
    with LOCK:
        c = CONOCIDO.get(sid)
        if solo_si_vacio and c:
            return
        c = CONOCIDO.setdefault(sid, {"llaves": {}, "ips": {}})
        for k in snap.get("llaves") or []:
            c["llaves"].setdefault(k["huella"], time.time())
        for a in snap.get("accesos") or []:
            c["ips"].setdefault(a["ip"], time.time())
        for a in (snap.get("vigilante") or {}).get("accesos") or []:
            c.setdefault("vig", {}).setdefault(a["clave"], time.time())
        guardar_conocido()


def sembrar_vigilante(sid, snap):
    """La primera vez que aparece el vigilante en un servidor ya conocido, acepta lo que ya existía
    (llaves de root y accesos) para no alertar por todo el historial."""
    if not snap.get("vigilante"):
        return
    with LOCK:
        c = CONOCIDO.get(sid)
        if not c or c.get("vig_sembrado"):
            return
        c["vig_sembrado"] = time.time()
    recordar_conocido(sid, snap)


def revisar(srv, forzar=False):
    sid = srv["id"]
    with LOCK:
        st = ESTADO.setdefault(sid, {})
        if st.get("corriendo"):
            return
        st["corriendo"] = True
    t0 = time.time()
    try:
        llave = os.path.expanduser(srv.get("llave") or "")
        if not srv.get("llave"):
            raise RuntimeError("Falta indicar la llave SSH de este servidor.")
        if not os.path.isfile(llave):
            raise RuntimeError(f"No existe la llave {srv['llave']} en esta Mac.")
        profunda = forzar or time.time() - (st.get("ts_profunda") or 0) >= PROFUNDA_SEG
        rc, out, err = ssh(srv, script_para(srv, profunda), timeout=240 if profunda else 90)
        if "@@@fin" not in out:
            raise RuntimeError(traducir_error(err, rc))
        snap = leer(srv, out)
        if profunda:
            st["profunda"] = {k: snap.get(k) for k in CLAVES_PROFUNDA}
            st["ts_profunda"] = time.time()
        else:
            snap.update(st.get("profunda") or {})
        recordar_conocido(srv["id"], snap, solo_si_vacio=True)
        sembrar_vigilante(srv["id"], snap)
        previo = st.get("snap")
        ev = evaluar(srv, snap, previo)
        antes = (st.get("eval") or {}).get("nivel")
        with LOCK:
            st.update({"snap": snap, "eval": ev, "ts": time.time(), "error": None, "fallos": 0,
                       "duracion": round(time.time() - t0, 1)})
        m = ev["metricas"]
        db_exec("INSERT INTO srv_muestras VALUES (?,?,?,?,?,?,?,?)",
                (time.time(), sid, m.get("disco"), m.get("ram"), m.get("swap"), m.get("carga"), m.get("cpu"),
                 ev["nivel"]))
        if antes is not None and antes < 3 <= ev["nivel"]:
            db_exec("INSERT INTO eventos VALUES (?,?,?)", (time.time(), "servidor",
                                                          f"{srv['nombre']}: {ev['alertas'][0]['texto']}"))
            if avisar:
                avisar(f"Servidor {srv['nombre']}", ev["alertas"][0]["texto"])
        elif antes is not None and antes >= 3 > ev["nivel"] and avisar:
            avisar(f"Servidor {srv['nombre']}", "Se recuperó: ya no hay alertas graves.")
    except Exception as e:
        with LOCK:
            st["fallos"] = st.get("fallos", 0) + 1
            st["error"] = str(e)
            st["ts_error"] = time.time()
        if st["fallos"] == 2:
            db_exec("INSERT INTO eventos VALUES (?,?,?)", (time.time(), "servidor", f"{srv['nombre']}: {e}"))
            if avisar:
                avisar(f"Servidor {srv['nombre']} no responde", str(e))
        log("servidor", srv.get("nombre"), "→", e)
    finally:
        with LOCK:
            st["corriendo"] = False


def hilo():
    while True:
        ahora = time.time()
        for srv in list(SERVIDORES):
            st = ESTADO.get(srv["id"], {})
            ultimo = max(st.get("ts") or 0, st.get("ts_error") or 0)
            pedido = srv["id"] in PEDIDOS
            if pedido or ahora - ultimo >= srv.get("intervalo", 5) * 60:
                PEDIDOS.discard(srv["id"])
                threading.Thread(target=revisar, args=(srv, pedido), daemon=True).start()
        time.sleep(3)


def resumen():
    out = []
    for srv in SERVIDORES:
        st = ESTADO.get(srv["id"], {})
        snap = st.get("snap") or {}
        ev = st.get("eval") or {}
        nivel = ev.get("nivel")
        if st.get("error") and (st.get("ts_error") or 0) >= (st.get("ts") or 0):
            nivel = 4
        out.append({
            "id": srv["id"], "nombre": srv["nombre"], "host": srv["host"], "puerto": srv["puerto"],
            "usuario": srv["usuario"], "llave": srv.get("llave", ""), "notas": srv.get("notas", ""),
            "intervalo": srv.get("intervalo", 5), "vigilar": srv.get("vigilar", []), "sudo": bool(srv.get("sudo")),
            "nivel": nivel, "alertas": ev.get("alertas", []), "metricas": ev.get("metricas", {}),
            "error": st.get("error"), "ts": st.get("ts"), "ts_error": st.get("ts_error"),
            "corriendo": bool(st.get("corriendo")), "duracion": st.get("duracion"),
            "sistema": snap.get("sistema"), "carga": snap.get("carga"),
            "memoria": snap.get("memoria"),
            "contenedores": None if snap.get("docker") is None else {
                "total": len(snap["docker"]), "corriendo": sum(1 for c in snap["docker"] if c["estado"] == "running")},
        })
    return out


def detalle(sid, seg=86400):
    srv = next((s for s in SERVIDORES if s["id"] == sid), None)
    if not srv:
        return None
    st = ESTADO.get(sid, {})
    paso = max(60, int(seg / 300))
    hist = db_all("SELECT CAST(ts/? AS INTEGER)*? AS t, AVG(disco) disco, AVG(ram) ram, AVG(swap) swap, "
                  "AVG(carga) carga, AVG(cpu) cpu, MAX(nivel) nivel FROM srv_muestras WHERE sid=? AND ts>=? "
                  "GROUP BY t ORDER BY t", (paso, paso, sid, time.time() - seg))
    snap = st.get("snap") or {}
    so = soporte_os(snap) if snap else None
    return {"snap": st.get("snap"), "eval": st.get("eval"), "historia": hist, "paso": paso,
            "intervalo": int(srv.get("intervalo") or 5) * 60,
            "listas": listas_negras.para_servidor(snap, srv.get("host")),
            "soporte": so and {"fin": so[0], "vencido": so[1], "extendido": so[2]},
            "permisos": permisos_sugeridos((snap.get("usuario") or {}).get("nombre", ""), snap.get("rutas") or {})}


def iniciar(data_dir, _db_exec, _db_all, _log):
    global DATA, RUTA_CFG, db_exec, db_all, log
    DATA = data_dir
    RUTA_CFG = os.path.join(data_dir, "servidores.json")
    db_exec, db_all, log = _db_exec, _db_all, _log
    db_exec("CREATE TABLE IF NOT EXISTS srv_muestras (ts REAL, sid TEXT, disco REAL, ram REAL, swap REAL, "
            "carga REAL, cpu REAL, nivel INTEGER)")
    db_exec("CREATE INDEX IF NOT EXISTS i_srv ON srv_muestras(sid, ts)")
    cargar()
    try:
        with open(os.path.join(DATA, "servidores_conocido.json")) as f:
            CONOCIDO.update(json.load(f))
    except (FileNotFoundError, ValueError):
        pass
    threading.Thread(target=hilo, daemon=True).start()


# ─────────────────────────────────────────────────────────────────────────────
# API (la llama server.py)
# ─────────────────────────────────────────────────────────────────────────────
def api_get(ruta, q):
    if ruta == "/api/servidores":
        return 200, {"servidores": resumen(), "ref": REF}
    if ruta == "/api/servidores/detalle":
        d = detalle((q.get("id") or [""])[0], int((q.get("seg") or ["86400"])[0]))
        return (200, d) if d else (404, {"error": "no existe"})
    if ruta == "/api/servidores/script":
        srv = next((s for s in SERVIDORES if s["id"] == (q.get("id") or [""])[0]), None)
        return 200, {"script": script_para(srv or {"vigilar": []})}
    if ruta == "/api/servidores/llaves":
        return 200, {"llaves": llaves_disponibles()}
    if ruta == "/api/servidores/exportar":
        lst = [{k: v for k, v in s.items() if k not in ("id", "llave")} for s in SERVIDORES]
        return 200, {"monitor_de_red": "servidores", "version": 1, "servidores": lst}
    return None


def api_post(ruta, b):
    if ruta == "/api/servidores/guardar":
        try:
            existente = next((s for s in SERVIDORES if s["id"] == b.get("id")), None)
            s = limpiar_srv(b, existente)
        except (ValueError, TypeError) as e:
            return 400, {"error": str(e)}
        with LOCK:
            if existente:
                SERVIDORES[SERVIDORES.index(existente)] = s
            else:
                SERVIDORES.append(s)
            guardar_cfg()
        PEDIDOS.add(s["id"])
        return 200, {"ok": True, "id": s["id"]}
    if ruta == "/api/servidores/borrar":
        with LOCK:
            SERVIDORES[:] = [s for s in SERVIDORES if s["id"] != b.get("id")]
            ESTADO.pop(b.get("id"), None)
            if CONOCIDO.pop(b.get("id"), None) is not None:
                guardar_conocido()
            guardar_cfg()
        return 200, {"ok": True}
    if ruta == "/api/servidores/probar":
        try:
            s = limpiar_srv(b)
        except (ValueError, TypeError) as e:
            return 400, {"error": str(e)}
        return 200, probar(s)
    if ruta == "/api/servidores/reconocer":
        sid = b.get("id")
        snap = (ESTADO.get(sid) or {}).get("snap")
        if not snap:
            return 404, {"error": "Aún no hay una revisión de ese servidor."}
        recordar_conocido(sid, snap)
        ev = evaluar(next((x for x in SERVIDORES if x["id"] == sid), {"id": sid}), snap)
        with LOCK:
            (ESTADO.get(sid) or {})["eval"] = ev
        return 200, {"ok": True}
    if ruta == "/api/servidores/listas_revisar":
        listas_negras.PEDIDO.set()
        return 200, {"ok": True}
    if ruta == "/api/servidores/actualizar":
        PEDIDOS.add(b.get("id"))
        return 200, {"ok": True}
    if ruta == "/api/servidores/importar":
        n = 0
        for x in (b.get("servidores") or [])[:50]:
            x = dict(x)
            x.pop("id", None)
            x["llave"] = ""
            try:
                s = limpiar_srv(x)
            except (ValueError, TypeError):
                continue
            with LOCK:
                SERVIDORES.append(s)
            n += 1
        with LOCK:
            guardar_cfg()
        return 200, {"ok": True, "importados": n}
    return None

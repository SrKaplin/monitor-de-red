#!/usr/bin/python3
# -*- coding: utf-8 -*-
"""Vigilancia de accesos SSH (parte del Monitor de Red).

Corre cada minuto desde /etc/cron.d/vigilar-ssh (como root). Lee lo nuevo de
/var/log/secure y avisa por correo SOLO cuando pasa algo fuera de lo normal:
  - alguien entra con CONTRASEÑA;
  - una llave conocida entra desde una conexión (IP) que nunca se había visto;
  - entra una llave que no está en ningún authorized_keys (no debería pasar);
  - el certificado del proveedor entra desde fuera de sus redes;
  - cambian las llaves autorizadas o la configuración de acceso de sshd.

Además deja un resumen en JSON para el Monitor de Red (lo lee la cuenta indicada en json_usuario).

Configuración: /etc/vigilar-ssh.json   Estado: /var/lib/vigilar-ssh/
Bitácora: /var/log/vigilar-ssh.log     Probar sin enviar: --simular
Correo de ejemplo (sólo al correo, no al celular): --prueba
"""
import glob, gzip, hashlib, ipaddress, json, os, pwd, re, subprocess, sys, time
from datetime import datetime, timedelta

CONFIG = os.environ.get('VIGILAR_CONFIG') or '/etc/vigilar-ssh.json'   # la variable sirve para probar otra
DIR_ESTADO = '/var/lib/vigilar-ssh'
ESTADO = DIR_ESTADO + '/estado.json'
LOG = '/var/log/secure'
os.environ['PATH'] = '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'

# Todo lo propio de cada servidor va en /etc/vigilar-ssh.json (ver ejemplo en el LEEME).
CFG_DEFAULT = {
    'correo': '',            # a quién avisar; vacío = no manda correos (sólo bitácora)
    'celular': '',           # opcional: correo que se vuelve notificación (p. ej. Pushover); recibe un aviso corto
    'remitente': '',         # vacío = root@<nombre del servidor>
    # Nombre para mostrar por huella (si falta, se usa el comentario de la llave)
    'nombres': {},
    # Redes de tu proveedor de hosting, si entra con certificado SSH a dar mantenimiento
    'redes_proveedor': [],
    # Usuario (sin root) que podrá leer el resumen; el Monitor de Red lo busca en ~/.vigilar-ssh/accesos.json
    'json_usuario': '',
    'max_accesos_json': 300,
    # Aspecto del correo (colores, tipografía, nombre de tu marca): ver ESTILO_DEFAULT
    'estilo': {},
}

RE_ACEPTADO = re.compile(
    r'^(\w{3}\s+\d+ \d\d:\d\d:\d\d) \S+ sshd\[\d+\]: Accepted (\S+) for (\S+) from (\S+) port \d+ ssh2(?:: (.*))?$')
RE_FALLIDO = re.compile(
    r'^(\w{3}\s+\d+ \d\d:\d\d:\d\d) \S+ sshd\[\d+\]: Failed (?:password|publickey) for (?:invalid user )?(\S+) from (\S+)')

MESES = {m: i for i, m in enumerate('Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec'.split(), 1)}


def correr(cmd, timeout):
    """Ejecuta y devuelve stdout como texto UTF-8 (el servidor corre con LANG=C)."""
    r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=timeout)
    return r.stdout.decode('utf-8', 'replace')


def log(msg):
    linea = '%s %s\n' % (datetime.now().strftime('%Y-%m-%d %H:%M:%S'), msg)
    sys.stdout.buffer.write(linea.encode('utf-8'))
    sys.stdout.flush()


def cargar_json(ruta, defecto):
    try:
        with open(ruta, encoding='utf-8') as f:
            return json.load(f)
    except Exception:
        return defecto


def guardar_json(ruta, datos, modo=0o600):
    tmp = ruta + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump(datos, f, ensure_ascii=False, indent=1)
    os.chmod(tmp, modo)
    os.replace(tmp, ruta)


def fecha_log(txt):
    """'Dec  3 09:13:05' -> datetime (el año se deduce: el registro no lo trae)."""
    try:
        mes, dia, hora = txt.split()
        ahora = datetime.now()
        d = datetime(ahora.year, MESES[mes], int(dia), *map(int, hora.split(':')))
        if d > ahora + timedelta(days=1):
            d = d.replace(year=ahora.year - 1)
        return d
    except Exception:
        return datetime.now()


# ── Llaves autorizadas ──────────────────────────────────────────────────

def huellas_de(ruta):
    """Lista de (huella, comentario) de un authorized_keys, aunque las líneas traigan opciones."""
    try:
        salida_txt = correr(['ssh-keygen', '-lf', ruta], 20)
    except Exception:
        return []
    salida = []
    for linea in salida_txt.splitlines():
        p = linea.split(None, 2)
        if len(p) >= 2:
            resto = p[2] if len(p) > 2 else ''
            com = re.sub(r'\s*\((RSA|DSA|ECDSA|ED25519|ED25519-SK|ECDSA-SK)\)$', '', resto).strip()
            if com.startswith('from=') or com.startswith('no-'):
                com = 'proveedor (llave con restricción de IP)'
            salida.append((p[1], com or 'sin comentario'))
    return salida


def archivos_vigilados():
    rutas = ['/root/.ssh/authorized_keys', '/root/.ssh/authorized_keys2', '/etc/ssh/ca.pub']
    rutas += sorted(glob.glob('/home/*/.ssh/authorized_keys*'))
    rutas += sorted(glob.glob('/etc/ssh/auth_principals/*'))
    return [r for r in rutas if os.path.isfile(r) and not re.search(r'\.(bak|antes)', r)]


def foto_llaves():
    foto = {}
    for ruta in archivos_vigilados():
        try:
            contenido = open(ruta, 'rb').read()
        except Exception:
            continue
        foto[ruta] = {
            'sha': hashlib.sha256(contenido).hexdigest(),
            'llaves': [] if ruta.startswith('/etc/ssh/') else huellas_de(ruta),
        }
    return foto


def config_sshd():
    try:
        salida_txt = correr(['sshd', '-T'], 20)
    except Exception:
        return {}
    claves = ('passwordauthentication', 'permitrootlogin', 'pubkeyauthentication',
              'challengeresponseauthentication', 'trustedusercakeys', 'authorizedkeysfile',
              'allowusers', 'port')
    out = {}
    for l in salida_txt.splitlines():
        p = l.split(None, 1)
        if p and p[0] in claves:
            out[p[0]] = p[1] if len(p) > 1 else ''
    return out


# ── Lectura incremental de /var/log/secure ──────────────────────────────

def leer_nuevas(est):
    """Devuelve las líneas nuevas desde la última corrida, siguiendo la rotación."""
    lineas = []
    try:
        st = os.stat(LOG)
    except FileNotFoundError:
        return lineas
    ino, off = est.get('inodo'), est.get('offset', 0)
    if ino and ino != st.st_ino:
        # Rotó: terminar de leer el archivo viejo (ahora secure-AAAAMMDD)
        for viejo in glob.glob(LOG + '-*'):
            try:
                if os.stat(viejo).st_ino == ino and not viejo.endswith('.gz'):
                    with open(viejo, 'rb') as f:
                        f.seek(off)
                        lineas += f.read().decode('utf-8', 'replace').splitlines()
            except Exception:
                pass
        off = 0
    if st.st_size < off:
        off = 0
    with open(LOG, 'rb') as f:
        f.seek(off)
        datos = f.read()
    # Sólo líneas completas
    corte = datos.rfind(b'\n') + 1
    lineas += datos[:corte].decode('utf-8', 'replace').splitlines()
    est['inodo'], est['offset'] = st.st_ino, off + corte
    return lineas


def leer_historial():
    lineas = []
    for ruta in sorted(glob.glob(LOG + '-*')) + [LOG]:
        try:
            op = gzip.open if ruta.endswith('.gz') else open
            with op(ruta, 'rb') as f:
                lineas += f.read().decode('utf-8', 'replace').splitlines()
        except Exception:
            pass
    return lineas


# ── Interpretar accesos ─────────────────────────────────────────────────

def en_redes(ip, redes):
    try:
        a = ipaddress.ip_address(ip)
        return any(a in ipaddress.ip_network(r, strict=False) for r in redes)
    except ValueError:
        return False


def pais(ip):
    try:
        salida_txt = correr(['geoiplookup', ip], 5)
        m = re.search(r'Country Edition: \w\w, (.+)', salida_txt)
        return m.group(1).strip() if m else ''
    except Exception:
        return ''


def red_de(ip):
    """Dueño de la IP (proveedor de internet), vía whois. Opcional."""
    try:
        salida_txt = correr(['whois', ip], 8)
        for clave in ('owner:', 'OrgName:', 'org-name:', 'descr:', 'netname:'):
            for l in salida_txt.splitlines():
                if l.lower().startswith(clave.lower()):
                    return l.split(':', 1)[1].strip()
    except Exception:
        pass
    return ''


def nombre_llave(huella, est, cfg):
    if huella in cfg.get('nombres', {}):
        return cfg['nombres'][huella]
    for ruta, info in est.get('llaves', {}).items():
        for h, com in info.get('llaves', []):
            if h == huella:
                return com
    return None


def interpretar(linea, est, cfg):
    m = RE_ACEPTADO.match(linea)
    if not m:
        return None
    fecha, metodo, usuario, ip, extra = m.groups()
    extra = extra or ''
    a = {'fecha': fecha_log(fecha).strftime('%Y-%m-%d %H:%M:%S'), 'usuario': usuario, 'ip': ip,
         'metodo': metodo, 'huella': '', 'quien': '', 'tipo': 'normal'}
    if metodo == 'password' or metodo.startswith('keyboard'):
        a['metodo'] = 'contraseña'
        a['quien'] = 'Alguien con la contraseña'
        a['tipo'] = 'contrasena'
    elif '-CERT' in extra:
        a['metodo'] = 'certificado'
        m2 = re.search(r'ID (\S+)', extra)
        a['huella'] = m2.group(1) if m2 else 'certificado'
        a['quien'] = 'Proveedor de hosting (mantenimiento automático)'
        a['tipo'] = 'proveedor' if en_redes(ip, cfg['redes_proveedor']) else 'cert_fuera'
    else:
        a['metodo'] = 'llave'
        a['huella'] = extra.split()[-1] if extra else ''
        nom = nombre_llave(a['huella'], est, cfg)
        a['quien'] = nom or 'LLAVE DESCONOCIDA'
        if not nom:
            a['tipo'] = 'llave_desconocida'
    return a


# ── Correo ──────────────────────────────────────────────────────────────

from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from html import escape as esc

DIAS_ES = 'lunes martes miércoles jueves viernes sábado domingo'.split()
MESES_ES = 'enero febrero marzo abril mayo junio julio agosto septiembre octubre noviembre diciembre'.split()
PAISES_ES = {'Mexico': 'México', 'United States': 'Estados Unidos', 'Canada': 'Canadá', 'Spain': 'España',
             'Germany': 'Alemania', 'France': 'Francia', 'Netherlands': 'Países Bajos', 'Russian Federation': 'Rusia',
             'Brazil': 'Brasil', 'United Kingdom': 'Reino Unido', 'Japan': 'Japón', 'Singapore': 'Singapur',
             'Korea, Republic of': 'Corea del Sur'}

# Por tipo: (encabezado, explicación, ¿grave?)
MOTIVOS = {
    'contrasena': ('Entraron con CONTRASEÑA',
                   'Una contraseña se puede adivinar; una llave no. Si nadie de tu equipo la usa, trátalo como sospechoso.', True),
    'llave_desconocida': ('Entró una llave NO autorizada',
                          'La llave no aparece en ningún authorized_keys del servidor. No debería ser posible.', True),
    'cert_fuera': ('Certificado del proveedor desde fuera de sus redes',
                   'El acceso de mantenimiento del hosting llegó desde una red que no es la suya.', True),
    'conexion_nueva': ('Entrada desde un lugar nuevo',
                       'Una llave conocida entró desde una conexión (IP) que el servidor nunca había visto.', False),
    'llaves': ('Cambiaron las llaves autorizadas',
               'Alguien agregó o quitó llaves con las que se puede entrar al servidor.', True),
    'sshd': ('Cambió la configuración de acceso SSH',
             'Se modificó cómo acepta conexiones el servidor (contraseñas, root, etc.).', False),
}
ASUNTO_CORTO = {'contrasena': 'entraron con contraseña', 'llave_desconocida': 'llave no autorizada',
                'cert_fuera': 'certificado fuera de lugar', 'conexion_nueva': 'entrada desde un lugar nuevo',
                'llaves': 'cambiaron las llaves', 'sshd': 'cambió la configuración'}

# Aspecto del correo. Todo es configurable en "estilo" de /etc/vigilar-ssh.json (p. ej. con los colores
# y la tipografía de tu marca); lo que falte se toma de aquí.
ESTILO_DEFAULT = {
    'marca': '',                 # texto del logotipo; un "|" separa la parte fuerte de la ligera: "Mi|Empresa"
    'signo': '',                 # opcional: un carácter antes del nombre, en color de acento (p. ej. "+")
    'fuente_url': '',            # opcional: hoja de Google Fonts (Apple Mail la usa; Outlook cae a la de respaldo)
    'fuente_titulo': "-apple-system,'Segoe UI',Helvetica,Arial,sans-serif",
    'fuente_texto': "-apple-system,'Segoe UI',Helvetica,Arial,sans-serif",
    'titulo_peso': '700', 'titulo_espaciado': '-.02em',
    'papel': '#F2F3F1', 'blanco': '#FFFFFF', 'tinta': '#16181D', 'gris': '#5B606A', 'linea': '#D9DBD6',
    'acento': '#2B4596',         # enlaces y detalles
    'alerta': '#B3261E',         # lo urgente
}

PLANTILLA_HTML = """<!DOCTYPE html>
<html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="light only"><title>{titulo_txt}</title>{fuente_link}</head>
<body style="margin:0;padding:0;background:{papel};-webkit-text-size-adjust:100%">
<div style="display:none;max-height:0;overflow:hidden;opacity:0;color:{papel}">{preencabezado}</div>
<table role="presentation" cellpadding="0" cellspacing="0" width="100%" style="background:{papel}">
<tr><td align="center" style="padding:32px 16px 40px">
<table role="presentation" cellpadding="0" cellspacing="0" width="580" style="width:100%;max-width:580px;font-family:{fuente_texto};color:{tinta}">

<tr><td style="padding:0 0 14px;border-bottom:1px solid {tinta}">
<table role="presentation" cellpadding="0" cellspacing="0" width="100%"><tr>
<td style="font-family:{fuente_titulo};font-size:17px;letter-spacing:-.01em;color:{tinta}">{marca}</td>
<td align="right" style="font-size:12px;color:{gris};letter-spacing:.04em">Vigilancia SSH &middot; {srv}</td>
</tr></table></td></tr>

<tr><td style="padding:34px 0 0">
<p style="margin:0 0 12px;font-size:12px;font-weight:600;letter-spacing:.1em;text-transform:uppercase;color:{color_estado}">{etiqueta}</p>
<h1 style="margin:0 0 12px;font-family:{fuente_titulo};font-size:30px;line-height:1.15;font-weight:{titulo_peso};letter-spacing:{titulo_espaciado};color:{tinta}">{titulo}</h1>
<p style="margin:0;font-size:16px;line-height:1.55;color:{gris}">{subtitulo}</p>
</td></tr>

<tr><td style="padding:28px 0 0">{bloques}</td></tr>

<tr><td style="padding:34px 0 0">
<p style="margin:0 0 14px;font-family:{fuente_titulo};font-size:19px;font-weight:{titulo_peso};letter-spacing:{titulo_espaciado};color:{tinta}">Qué hacer</p>
<table role="presentation" cellpadding="0" cellspacing="0" width="100%" style="font-size:15px;line-height:1.55">
<tr><td style="padding:12px 0;border-top:1px solid {linea};width:150px;vertical-align:top;color:{tinta};font-weight:600">Si fuiste tú</td>
<td style="padding:12px 0;border-top:1px solid {linea};color:{gris}">o alguien de tu equipo: nada. Ya queda registrado como conocido y no vuelve a avisar.</td></tr>
<tr><td style="padding:12px 0;border-top:1px solid {linea};border-bottom:1px solid {linea};vertical-align:top;color:{alerta};font-weight:600">Si no lo reconoces</td>
<td style="padding:12px 0;border-top:1px solid {linea};border-bottom:1px solid {linea};color:{tinta}">Es una emergencia.<br>
<span style="color:{gris}">1.</span> Quita la llave del <span style="font-family:Menlo,Consolas,monospace;font-size:13px">authorized_keys</span>.<br>
<span style="color:{gris}">2.</span> Cambia las contraseñas del servidor.<br>
<span style="color:{gris}">3.</span> Revisa qué se hizo (<span style="font-family:Menlo,Consolas,monospace;font-size:13px">/var/log/secure</span>).</td></tr>
</table></td></tr>

<tr><td style="padding:30px 0 0;font-size:12px;line-height:1.6;color:{gris}">
{srv_full} &middot; {ruta}<br>Este aviso sólo llega cuando algo sale de lo normal.
</td></tr>

</table></td></tr></table></body></html>"""


def fecha_humana(f):
    """'2026-12-22 09:01:18' → 'martes 22 de diciembre, 09:01:18' (hora del servidor)."""
    try:
        d = datetime.strptime(f, '%Y-%m-%d %H:%M:%S')
        return '%s %d de %s, %s' % (DIAS_ES[d.weekday()], d.day, MESES_ES[d.month - 1], d.strftime('%H:%M:%S'))
    except Exception:
        return f


def pais_es(a):
    p = a.get('pais') or ''
    return PAISES_ES.get(p, p)


def lugar_de(a):
    return ', '.join(x for x in (pais_es(a), a.get('red')) if x) or 'lugar desconocido'


def zona_servidor():
    return 'hora del servidor, ' + (time.strftime('%Z') or '?')


def armar_mensaje(para, remitente, asunto, texto, html=None):
    msg = EmailMessage()
    msg['Subject'] = asunto            # EmailMessage lo codifica (RFC 2047): acentos y emoji llegan bien
    msg['From'] = 'Vigilancia SSH <%s>' % remitente
    msg['To'] = para
    msg['Date'] = formatdate(localtime=True)
    msg['Message-ID'] = make_msgid(domain=os.uname()[1])
    msg.set_content(texto, charset='utf-8')
    if html:
        msg.add_alternative(html, subtype='html', charset='utf-8')
    return msg


def mandar(msg):
    subprocess.run(['/usr/sbin/sendmail', '-t', '-oi'], input=msg.as_bytes(), timeout=30)


def enviar(cfg, asunto, texto, html=None, simular=False):
    if not cfg.get('correo'):
        return
    if not cfg.get('remitente'):
        cfg['remitente'] = 'root@' + os.uname()[1]
    if simular:
        print('--- CORREO (simulado) ---\nAsunto: %s\n\n%s' % (asunto, texto))
        if html and os.environ.get('VIGILAR_HTML'):   # para ver el diseño: VIGILAR_HTML=/tmp/x.html
            with open(os.environ['VIGILAR_HTML'], 'w', encoding='utf-8') as fh:
                fh.write(html)
        return
    mandar(armar_mensaje(cfg['correo'], cfg['remitente'], asunto, texto, html))


def avisar_celular(cfg, titulo, lineas, simular=False):
    """Aviso corto para el teléfono (pasarela de correo a notificación, p. ej. Pushover)."""
    if not cfg.get('celular'):
        return
    texto = '\n'.join(lineas)[:900] + '\n\nDetalle completo en el correo.'
    if simular:
        print('--- CELULAR (simulado) ---\n%s\n%s' % (titulo, texto))
        return
    remitente = cfg.get('remitente') or 'root@' + os.uname()[1]
    mandar(armar_mensaje(cfg['celular'], remitente, titulo, texto))


def corto(a):
    lugar = pais_es(a)
    return '%s → %s desde %s%s (%s, %s)' % (a['quien'], a['usuario'], a['ip'], (' · ' + lugar) if lugar else '',
                                            a['metodo'], a['fecha'][11:16])


def describir(a):
    return ('  Quién:   %s\n  Cuenta:  %s%s\n  Cómo:    %s\n  Desde:   %s (%s)\n'
            '           https://ipinfo.io/%s\n  Cuándo:  %s (%s)' %
            (a['quien'], a['usuario'], ' (control total del servidor)' if a['usuario'] == 'root' else '',
             a['metodo'], a['ip'], lugar_de(a), a['ip'], fecha_humana(a['fecha']), zona_servidor()))


def armar_correo(avisos, servidor, prueba=False, estilo=None):
    """avisos: lista de (tipo, elementos); elementos = accesos (dict) o líneas de texto.
    Devuelve (asunto, texto, html, grave)."""
    e = dict(ESTILO_DEFAULT)
    e.update(estilo or {})
    tipos = [t for t, _ in avisos]
    grave = any(MOTIVOS[t][2] for t in tipos)
    nombre_srv = servidor.split('.')[0]
    accesos = [x for _, el in avisos for x in el if isinstance(x, dict)]
    un_acceso = accesos[0] if len(avisos) == 1 and len(accesos) == 1 else None

    # Titular: si es un solo acceso, decir quién, a qué cuenta y desde dónde.
    if un_acceso:
        a = un_acceso
        titulo = '%s entró a %s' % (a['quien'], a['usuario'])
        asunto = '%s: %s → %s%s' % (MOTIVOS[tipos[0]][0], a['quien'], a['usuario'],
                                    (' desde ' + pais_es(a)) if pais_es(a) else '')
        subtitulo = MOTIVOS[tipos[0]][1]
        pre = '%s → %s desde %s (%s), %s' % (a['quien'], a['usuario'], a['ip'], lugar_de(a), fecha_humana(a['fecha']))
    elif len(avisos) == 1:
        titulo = MOTIVOS[tipos[0]][0]
        asunto = 'SSH: ' + ASUNTO_CORTO[tipos[0]]
        subtitulo = MOTIVOS[tipos[0]][1]
        pre = subtitulo
    else:
        titulo = '%d alertas de acceso SSH' % len(avisos)
        asunto = 'SSH: ' + ', '.join(ASUNTO_CORTO[t] for t in tipos)
        subtitulo = 'Revisa cada una abajo.'
        pre = ', '.join(ASUNTO_CORTO[t] for t in tipos)
    asunto = ('[PRUEBA] ' if prueba else '') + ('URGENTE · ' if grave else '') + asunto

    # Texto plano (lo que ven los clientes sin HTML)
    partes = []
    if prueba:
        partes.append('*** CORREO DE PRUEBA: los datos son de ejemplo, no pasó nada. ***')
    for t, el in avisos:
        enc, expl, _ = MOTIVOS[t]
        cuerpo = '\n\n'.join(describir(x) if isinstance(x, dict) else '  - ' + x for x in el)
        partes.append('%s\n%s\n\n%s' % (enc.upper(), expl, cuerpo))
    texto = '\n\n'.join(partes)
    texto += ('\n\nQUÉ HACER\n'
              '- Si fuiste tú o alguien de tu equipo: nada. Ya queda registrado como conocido y no vuelve a avisar.\n'
              '- Si NO lo reconoces, es una emergencia:\n'
              '  1. Quita la llave del authorized_keys.\n'
              '  2. Cambia las contraseñas del servidor.\n'
              '  3. Revisa qué se hizo (bitácora en /var/log/secure).\n'
              '\n—\nServidor %s · vigilante %s\n' % (servidor, os.path.abspath(__file__)))

    # HTML: tablas y estilos en línea (Outlook y Gmail ignoran casi todo lo demás)
    mono = 'font-family:Menlo,Consolas,monospace;font-size:14px'
    gris = '<span style="color:%s">%%s</span>' % e['gris']

    def fila(k, v, ultima=False):
        borde = 'border-top:1px solid %s;%s' % (e['linea'], ('border-bottom:1px solid %s;' % e['linea']) if ultima else '')
        return ('<tr><td style="%spadding:11px 0;width:110px;vertical-align:top;font-size:13px;color:%s">%s</td>'
                '<td style="%spadding:11px 0;font-size:15px;line-height:1.5;color:%s">%s</td></tr>'
                % (borde, e['gris'], k, borde, e['tinta'], v))

    bloques = []
    if prueba:
        bloques.append('<p style="margin:0 0 22px;padding:10px 0;border-top:1px dashed %s;border-bottom:1px dashed %s;'
                       'font-size:14px;color:%s"><b style="color:%s">Correo de prueba.</b> Los datos son de ejemplo: '
                       'no pasó nada en el servidor.</p>' % (e['gris'], e['gris'], e['gris'], e['tinta']))
    for t, el in avisos:
        enc, expl, g = MOTIVOS[t]
        h = ''
        if not un_acceso:
            h += ('<p style="margin:0 0 4px;font-family:%s;font-size:18px;font-weight:%s;letter-spacing:%s;color:%s">%s</p>'
                  '<p style="margin:0 0 12px;font-size:14px;color:%s">%s</p>'
                  % (e['fuente_titulo'], e['titulo_peso'], e['titulo_espaciado'], e['alerta'] if g else e['tinta'],
                     esc(enc), e['gris'], esc(expl)))
        for x in el:
            if isinstance(x, dict):
                cuenta = '%s' % esc(x['usuario'])
                if x['usuario'] == 'root':
                    cuenta += ' &nbsp;' + gris % '· control total del servidor'
                desde = ('<span style="%s">%s</span> &nbsp;%s<br><a href="https://ipinfo.io/%s" style="color:%s;'
                         'text-decoration:none;font-size:13px">Ver de quién es esta IP &rarr;</a>'
                         % (mono, esc(x['ip']), gris % ('· ' + esc(lugar_de(x))), esc(x['ip']), e['acento']))
                filas = (fila('Quién', '<b>%s</b>' % esc(x['quien'])) + fila('Cuenta', cuenta) +
                         fila('Cómo', 'con %s' % esc(x['metodo'])) + fila('Desde', desde) +
                         fila('Cuándo', '%s<br>%s' % (esc(fecha_humana(x['fecha'])),
                                                      '<span style="font-size:13px;color:%s">%s</span>'
                                                      % (e['gris'], esc(zona_servidor()))), ultima=True))
                h += ('<table role="presentation" cellpadding="0" cellspacing="0" width="100%%" '
                      'style="margin:0 0 18px">%s</table>' % filas)
            else:
                h += ('<p style="margin:0 0 6px;padding:8px 0;border-top:1px solid %s;%s;font-size:13px;line-height:1.5;'
                      'color:%s">%s</p>' % (e['linea'], mono, e['tinta'], esc(x)))
        bloques.append(h)

    # Logotipo en texto (las imágenes remotas vienen bloqueadas en casi todos los correos)
    if e['marca']:
        fuerte, _, ligera = e['marca'].partition('|')
        marca = ('<span style="color:%s;font-weight:700">%s</span>&nbsp;' % (e['acento'], esc(e['signo']))
                 if e['signo'] else '')
        marca += '<b style="font-weight:700">%s</b><span style="font-weight:400">%s</span>' % (esc(fuerte), esc(ligera))
    else:
        marca = '<b>%s</b>' % esc(nombre_srv)

    html = PLANTILLA_HTML.format(
        color_estado=e['alerta'] if grave else e['acento'],
        etiqueta=('Urgente &middot; revísalo ya' if grave else 'Para revisar'),
        titulo=esc(titulo), titulo_txt=esc(titulo), subtitulo=esc(subtitulo), preencabezado=esc(pre),
        marca=marca, srv=esc(nombre_srv), srv_full=esc(servidor), ruta=esc(os.path.abspath(__file__)),
        fuente_link=('<link href="%s" rel="stylesheet">' % esc(e['fuente_url'])) if e['fuente_url'] else '',
        bloques=''.join(bloques), **{k: e[k] for k in ('papel', 'tinta', 'gris', 'linea', 'alerta', 'fuente_texto',
                                                       'fuente_titulo', 'titulo_peso', 'titulo_espaciado')})
    return asunto, texto, html, grave


def correo_de_prueba(cfg, simular=False):
    """--prueba: manda un aviso de ejemplo SOLO al correo (no al celular) para ver cómo se ve."""
    if not cfg.get('correo'):
        print('No hay "correo" en %s: no hay a quién mandar la prueba.' % CONFIG)
        return
    ahora = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    ejemplo = {'fecha': ahora, 'usuario': 'root', 'ip': '203.0.113.7', 'metodo': 'llave',
               'quien': 'Ejemplo (llave de prueba)', 'pais': 'Mexico', 'red': 'Proveedor de ejemplo',
               'tipo': 'conexion_nueva'}
    asunto, texto, html, _ = armar_correo([('conexion_nueva', [ejemplo])], os.uname()[1], prueba=True,
                                          estilo=cfg.get('estilo'))
    enviar(cfg, asunto, texto, html, simular)
    log('PRUEBA: correo de ejemplo a %s' % cfg['correo'])


# ── Principal ───────────────────────────────────────────────────────────

def main():
    simular = '--simular' in sys.argv
    if '--prueba' in sys.argv:
        cfg = dict(CFG_DEFAULT)
        cfg.update(cargar_json(CONFIG, {}))
        correo_de_prueba(cfg, simular)
        return
    os.makedirs(DIR_ESTADO, mode=0o700, exist_ok=True)
    cfg = dict(CFG_DEFAULT)
    cfg.update(cargar_json(CONFIG, {}))
    est = cargar_json(ESTADO, {})
    primera = not est

    llaves_ahora = foto_llaves()
    sshd_ahora = config_sshd()
    avisos = []
    cortos = []

    if primera:
        # Siembra: todo lo que ya está en los registros cuenta como conocido.
        est['llaves'] = llaves_ahora
        est['sshd'] = sshd_ahora
        est['conocidos'] = []
        est['accesos'] = []
        est['grupos'] = {}
        est['fallidos'] = {}
        lineas = leer_historial()
        st = os.stat(LOG)
        est['inodo'], est['offset'] = st.st_ino, st.st_size
    else:
        lineas = leer_nuevas(est)

    conocidos = set(est.get('conocidos', []))
    nuevos_accesos = []
    for l in lineas:
        a = interpretar(l, est, cfg)
        if a:
            clave = '%s|%s|%s' % (a['usuario'], a['huella'] or a['metodo'], a['ip'])
            if a['tipo'] == 'normal' and clave not in conocidos:
                a['tipo'] = 'conexion_nueva'
            a['nuevo'] = a['tipo'] != 'normal' and a['tipo'] != 'proveedor'
            if primera:
                a['nuevo'] = False
                if a['tipo'] == 'conexion_nueva':
                    a['tipo'] = 'normal'
            conocidos.add(clave)
            nuevos_accesos.append(a)
            agrupar(est, clave, a)
            continue
        m = RE_FALLIDO.match(l)
        if m:
            dia = fecha_log(m.group(1)).strftime('%Y-%m-%d')
            f = est['fallidos'].setdefault(dia, {'total': 0, 'usuarios': {}, 'ips': {}})
            f['total'] += 1
            u, ip = m.group(2), m.group(3)
            f['usuarios'][u] = f['usuarios'].get(u, 0) + 1
            f.setdefault('ips', {})[ip] = f['ips'].get(ip, 0) + 1

    # Alertas por accesos
    if not primera:
        raros = [a for a in nuevos_accesos if a['nuevo']]
        for a in raros:
            a['pais'] = pais(a['ip'])
            a['red'] = red_de(a['ip'])
        for tipo in ('contrasena', 'llave_desconocida', 'cert_fuera', 'conexion_nueva'):
            grupo = [a for a in raros if a['tipo'] == tipo]
            if grupo:
                avisos.append((tipo, grupo))
                cortos.extend(corto(a) for a in grupo)

    # Alertas por cambios de llaves / configuración
    if not primera:
        antes = est.get('llaves', {})
        cambios = []
        for ruta in sorted(set(antes) | set(llaves_ahora)):
            a, b = antes.get(ruta), llaves_ahora.get(ruta)
            if a and not b:
                cambios.append('Se BORRÓ el archivo %s' % ruta)
            elif b and not a:
                cambios.append('Archivo NUEVO %s con %d llave(s): %s' %
                               (ruta, len(b['llaves']), ', '.join(c for _, c in b['llaves']) or '(sin llaves legibles)'))
            elif a['sha'] != b['sha']:
                nm = cfg.get('nombres', {})
                ha = {h: nm.get(h, c) for h, c in a['llaves']}
                hb = {h: nm.get(h, c) for h, c in b['llaves']}
                agreg = ['%s (%s)' % (hb[h], h) for h in hb if h not in ha]
                quit_ = ['%s (%s)' % (ha[h], h) for h in ha if h not in hb]
                det = []
                if agreg:
                    det.append('se AGREGÓ: ' + '; '.join(agreg))
                if quit_:
                    det.append('se quitó: ' + '; '.join(quit_))
                cambios.append('%s cambió%s' % (ruta, (' — ' + ' / '.join(det)) if det else ' (mismo juego de llaves)'))
        if cambios:
            avisos.append(('llaves', cambios))
            cortos.append('Cambiaron las llaves SSH autorizadas (%d archivo%s).' % (len(cambios), '' if len(cambios) == 1 else 's'))
        sa = est.get('sshd', {})
        dif = ['%s: %s → %s' % (k, sa.get(k, '(nada)'), sshd_ahora.get(k, '(nada)'))
               for k in sorted(set(sa) | set(sshd_ahora)) if sa.get(k) != sshd_ahora.get(k)]
        if dif and sshd_ahora:
            avisos.append(('sshd', dif))
            cortos.append('Cambió la configuración de acceso SSH.')

    if avisos:
        servidor = os.uname()[1]
        asunto, texto, html, grave = armar_correo(avisos, servidor, estilo=cfg.get('estilo'))
        enviar(cfg, asunto, texto, html, simular)
        titulo = ('🚨 ' if grave else '') + ('ACCESO INDEBIDO? ' if grave else '') + 'SSH servidor ' + servidor.split('.')[0]
        avisar_celular(cfg, titulo, cortos, simular)
        log('AVISO: ' + asunto.replace('\n', ' '))

    # Guardar estado
    if not simular:
        est['conocidos'] = sorted(conocidos)
        est['llaves'] = llaves_ahora
        if sshd_ahora:
            est['sshd'] = sshd_ahora
        est['accesos'] = (est.get('accesos', []) + nuevos_accesos)[-cfg['max_accesos_json']:]
        lim_g = (datetime.now() - timedelta(days=30)).strftime('%Y-%m-%d')
        for g in list(est.get('grupos', {}).values()):
            g['dias'] = {d: n for d, n in g['dias'].items() if d >= lim_g}
        est['grupos'] = {k: g for k, g in est.get('grupos', {}).items() if g['dias']}
        limite = (datetime.now() - timedelta(days=30)).strftime('%Y-%m-%d')
        est['fallidos'] = {d: v for d, v in est['fallidos'].items() if d >= limite}
        guardar_json(ESTADO, est)
        escribir_resumen(est, cfg, sshd_ahora, llaves_ahora)
    if primera:
        log('Siembra: %d conexiones conocidas, %d accesos en historial' % (len(conocidos), len(est['accesos'])))


def agrupar(est, clave, a):
    g = est.setdefault('grupos', {}).setdefault(clave, {
        'usuario': a['usuario'], 'quien': a['quien'], 'metodo': a['metodo'], 'ip': a['ip'], 'huella': a['huella'],
        'primero': a['fecha'], 'ultimo': a['fecha'], 'dias': {}, 'eventos': []})
    g['quien'] = a['quien']
    g['ultimo'] = max(g['ultimo'], a['fecha'])
    g['primero'] = min(g['primero'], a['fecha'])
    dia = a['fecha'][:10]
    g['dias'][dia] = g['dias'].get(dia, 0) + 1
    if a.get('nuevo'):
        g['eventos'] = (g['eventos'] + [{'fecha': a['fecha'], 'tipo': a['tipo']}])[-10:]


def usuario_de(ruta):
    if ruta.startswith('/root/'):
        return 'root'
    m = re.match(r'/home/([^/]+)/', ruta)
    return m.group(1) if m else ''


def escribir_resumen(est, cfg, sshd, llaves):
    """JSON para el Monitor de Red (formato documentado en su repositorio)."""
    if not cfg.get('json_usuario'):
        return
    try:
        pw = pwd.getpwnam(cfg['json_usuario'])
    except KeyError:
        return
    ruta = os.path.join(pw.pw_dir, '.vigilar-ssh', 'accesos.json')
    os.makedirs(os.path.dirname(ruta), mode=0o700, exist_ok=True)
    os.chown(os.path.dirname(ruta), pw.pw_uid, pw.pw_gid)
    resumen = {
        'formato': 1,
        'generado': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        'contrasena_permitida': sshd.get('passwordauthentication', '') == 'yes',
        'root_por_contrasena': sshd.get('permitrootlogin', '') == 'yes',
        'llaves': [{'archivo': r, 'usuario': usuario_de(r),
                    'llaves': [{'huella': h, 'nombre': cfg.get('nombres', {}).get(h, c)} for h, c in v['llaves']]}
                   for r, v in sorted(llaves.items()) if v['llaves']],
        'accesos': list(reversed(est.get('accesos', [])))[:50],
        # Una fila por persona + cuenta + conexión, últimos 30 días
        'grupos': sorted(({'usuario': g['usuario'], 'quien': g['quien'], 'metodo': g['metodo'], 'ip': g['ip'],
                           'huella': g['huella'], 'sesiones': sum(g['dias'].values()), 'primero': g['primero'],
                           'ultimo': g['ultimo'], 'eventos': g['eventos'][-5:]}
                          for g in est.get('grupos', {}).values()), key=lambda g: g['ultimo'], reverse=True),
        'fallidos': [{'dia': d, 'total': v['total'], 'ips': len(v.get('ips', {})),
                      'usuarios': sorted(v['usuarios'].items(), key=lambda x: -x[1])[:8],
                      'top_ips': sorted(v.get('ips', {}).items(), key=lambda x: -x[1])[:8]}
                     for d, v in sorted(est.get('fallidos', {}).items(), reverse=True)][:14],
    }
    guardar_json(ruta, resumen)
    os.chown(ruta, pw.pw_uid, pw.pw_gid)


if __name__ == '__main__':
    try:
        main()
    except Exception as e:
        log('ERROR: %r' % e)
        raise

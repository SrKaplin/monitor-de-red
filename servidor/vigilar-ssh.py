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
"""
import glob, gzip, hashlib, ipaddress, json, os, pwd, re, subprocess, sys, time
from datetime import datetime, timedelta

CONFIG = '/etc/vigilar-ssh.json'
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

def enviar(cfg, asunto, cuerpo, simular=False):
    if not cfg.get('correo'):
        return
    if not cfg.get('remitente'):
        cfg['remitente'] = 'root@' + os.uname()[1]
    if simular:
        print('--- CORREO (simulado) ---\nAsunto: %s\n\n%s' % (asunto, cuerpo))
        return
    msg = ('To: %s\nFrom: Vigilancia SSH <%s>\nSubject: %s\nContent-Type: text/plain; charset=UTF-8\n'
           'Content-Transfer-Encoding: 8bit\n\n%s\n') % (cfg['correo'], cfg['remitente'], asunto, cuerpo)
    subprocess.run(['/usr/sbin/sendmail', '-t'], input=msg.encode('utf-8'), timeout=30)


def avisar_celular(cfg, titulo, lineas, simular=False):
    """Aviso corto para el teléfono (pasarela de correo a notificación, p. ej. Pushover)."""
    if not cfg.get('celular'):
        return
    texto = '\n'.join(lineas)[:900] + '\n\nDetalle completo en el correo.'
    if simular:
        print('--- CELULAR (simulado) ---\n%s\n%s' % (titulo, texto))
        return
    remitente = cfg.get('remitente') or 'root@' + os.uname()[1]
    msg = ('To: %s\nFrom: Vigilancia SSH <%s>\nSubject: %s\nContent-Type: text/plain; charset=UTF-8\n'
           'Content-Transfer-Encoding: 8bit\n\n%s\n') % (cfg['celular'], remitente, titulo, texto)
    subprocess.run(['/usr/sbin/sendmail', '-t'], input=msg.encode('utf-8'), timeout=30)


def corto(a):
    lugar = a.get('pais') or ''
    return '%s → %s desde %s%s (%s, %s)' % (a['quien'], a['usuario'], a['ip'], (' · ' + lugar) if lugar else '',
                                            a['metodo'], a['fecha'][11:16])


def describir(a):
    lugar = ', '.join(x for x in (a.get('pais'), a.get('red')) if x) or 'lugar desconocido'
    return ('- %s · cuenta %s · %s\n  quién: %s\n  desde: %s (%s)' %
            (a['fecha'], a['usuario'], a['metodo'], a['quien'], a['ip'], lugar))


# ── Principal ───────────────────────────────────────────────────────────

def main():
    simular = '--simular' in sys.argv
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
        motivos = {
            'contrasena': 'Entraron con CONTRASEÑA',
            'llave_desconocida': 'Entró una llave que NO está autorizada en ningún archivo',
            'cert_fuera': 'El certificado del proveedor entró desde FUERA de sus redes',
            'conexion_nueva': 'Entrada desde una conexión nueva (llave conocida, lugar nunca visto)',
        }
        for tipo, titulo in motivos.items():
            grupo = [a for a in raros if a['tipo'] == tipo]
            if grupo:
                avisos.append((tipo, titulo + ':\n' + '\n'.join(describir(a) for a in grupo)))
                cortos.extend(corto(a) for a in grupo)

    # Alertas por cambios de llaves / configuración
    if not primera:
        antes = est.get('llaves', {})
        cambios = []
        for ruta in sorted(set(antes) | set(llaves_ahora)):
            a, b = antes.get(ruta), llaves_ahora.get(ruta)
            if a and not b:
                cambios.append('- Se BORRÓ el archivo %s' % ruta)
            elif b and not a:
                cambios.append('- Archivo NUEVO %s con %d llave(s): %s' %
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
                cambios.append('- %s cambió%s' % (ruta, (' — ' + ' / '.join(det)) if det else ' (mismo juego de llaves)'))
        if cambios:
            avisos.append(('llaves', 'Cambiaron las llaves autorizadas:\n' + '\n'.join(cambios)))
            cortos.append('Cambiaron las llaves SSH autorizadas (%d archivo%s).' % (len(cambios), '' if len(cambios) == 1 else 's'))
        sa = est.get('sshd', {})
        dif = ['- %s: %s → %s' % (k, sa.get(k, '(nada)'), sshd_ahora.get(k, '(nada)'))
               for k in sorted(set(sa) | set(sshd_ahora)) if sa.get(k) != sshd_ahora.get(k)]
        if dif and sshd_ahora:
            avisos.append(('sshd', 'Cambió la configuración de acceso SSH:\n' + '\n'.join(dif)))
            cortos.append('Cambió la configuración de acceso SSH.')

    if avisos:
        tipos = {t for t, _ in avisos}
        grave = tipos & {'contrasena', 'llave_desconocida', 'cert_fuera', 'llaves'}
        asunto = ('⚠️ ' if grave else '') + 'Acceso SSH al servidor: ' + ', '.join(
            {'contrasena': 'con contraseña', 'llave_desconocida': 'llave desconocida',
             'cert_fuera': 'certificado fuera de lugar', 'conexion_nueva': 'conexión nueva',
             'llaves': 'cambiaron las llaves', 'sshd': 'cambió la configuración'}[t] for t, _ in avisos)
        cuerpo = '\n\n'.join(txt for _, txt in avisos)
        cuerpo += ('\n\n—\nSi lo reconoces (por ejemplo, entraste tú de viaje), no hay que hacer nada: '
                   'esa conexión ya queda como conocida.\nSi NO lo reconoces, avisa de inmediato: hay que '
                   'quitar la llave, cambiar contraseñas y revisar qué se hizo.\n'
                   'Servidor: %s · vigilante %s' % (os.uname()[1], os.path.abspath(__file__)))
        enviar(cfg, asunto, cuerpo, simular)
        titulo = ('🚨 ' if grave else '') + ('ACCESO INDEBIDO? ' if grave else '') + 'SSH servidor ' + os.uname()[1].split('.')[0]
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

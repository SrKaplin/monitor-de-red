#!/usr/bin/python3
# -*- coding: utf-8 -*-
"""Resumen de lo que filtra el correo de un servidor cPanel (parte del Monitor de Red).

Corre como root (cron, cada hora), porque el registro de Exim sólo lo lee root, y deja un
resumen en JSON que la cuenta indicada (sin root) puede leer:  ~<usuario>/.monitor-spam/resumen.json

Cuenta, en los últimos N días de /var/log/exim_mainlog (y sus rotaciones .gz):
  Capa 1  WHM «Filter Incoming Emails by Domain» (/etc/blocked_incoming_email_domains):
          intentos rechazados por cada entrada («Sender domain is banned»).
  Capa 2  Lista negra de SpamAssassin de la cuenta (~/.spamassassin/user_prefs, blacklist_from):
          correos que llegaron de cada patrón (SpamAssassin los manda a la carpeta Spam).
  Capa 3  Filtros de correo por dominio de la cuenta (/etc/vfilters/<dominio>):
          cada regla distinta, en cuántos dominios está y cuántos correos coinciden (aprox.).

No cambia nada en el servidor: sólo lee y escribe el resumen.

Uso:     resumen-spam.py --usuario TU_USUARIO [--dias 30]
Cron:    /etc/cron.d/resumen-spam
         17 * * * * root /usr/local/sbin/resumen-spam.py --usuario TU_USUARIO >/dev/null 2>&1
"""
import argparse, fnmatch, glob, gzip, json, os, pwd, re, time
from datetime import datetime, timedelta

LOG = '/var/log/exim_mainlog'
BLOQUEADOS = '/etc/blocked_incoming_email_domains'
VFILTERS = '/etc/vfilters'
USERDOMAINS = '/etc/userdomains'

RE_LINEA = re.compile(r'^(\d{4}-\d\d-\d\d) \d\d:\d\d:\d\d ')
RE_LLEGADA = re.compile(r'^\S+ \S+ (?:\[\d+\] )?\S+ <= (\S+) ')
RE_ASUNTO = re.compile(r' T="((?:[^"\\]|\\.)*)"')
RE_RECHAZO_F = re.compile(r' F=<([^>]*)>')
BANEADO = 'Sender domain is banned'


def abrir(ruta):
    if ruta.endswith('.gz'):
        return gzip.open(ruta, 'rt', encoding='utf-8', errors='replace')
    return open(ruta, encoding='utf-8', errors='replace')


def leer_log(desde):
    """Devuelve (llegadas, rechazos): llegadas = [(fecha, remitente, asunto)], rechazos = [(fecha, remitente)]."""
    llegadas, rechazos = [], []
    rutas = sorted(glob.glob(LOG + '-*')) + [LOG]
    for ruta in rutas:
        try:
            if os.path.getmtime(ruta) < time.mktime(time.strptime(desde, '%Y-%m-%d')):
                continue                                 # rotación vieja: todo es anterior a la ventana
            with abrir(ruta) as f:
                for linea in f:
                    m = RE_LINEA.match(linea)
                    if not m or m.group(1) < desde:
                        continue
                    fecha = linea[:19]                    # «AAAA-MM-DD HH:MM:SS»
                    if ' <= ' in linea:
                        ll = RE_LLEGADA.match(linea)
                        if ll:
                            a = RE_ASUNTO.search(linea)
                            llegadas.append((fecha, ll.group(1).lower(), a.group(1) if a else ''))
                    elif BANEADO in linea:
                        r = RE_RECHAZO_F.search(linea)
                        if r:
                            rechazos.append((fecha, r.group(1).lower()))
        except (OSError, EOFError):
            continue
    return llegadas, rechazos


def dominio(correo):
    return correo.rsplit('@', 1)[-1] if '@' in correo else ''


def cuenta(filas, coincide):
    """filas = [(fecha, remitente, ...)] → total, último, 3 dominios que más mandan."""
    n, ultimo, por_dom = 0, None, {}
    for fila in filas:
        if coincide(fila):
            n += 1
            ultimo = max(ultimo or fila[0], fila[0])
            d = dominio(fila[1]) or '(sin remitente)'
            por_dom[d] = por_dom.get(d, 0) + 1
    top = sorted(por_dom.items(), key=lambda x: -x[1])[:3]
    return {'correos': n, 'ultimo': ultimo, 'remitentes': [[d, c] for d, c in top]}


def coincide_capa1(entrada):
    e = entrada.lower()
    if e.startswith('*.'):
        base = e[2:]
        return lambda d: d.endswith('.' + base)
    return lambda d: d == e


def capa1(rechazos, llegadas):
    try:
        with open(BLOQUEADOS) as f:
            entradas = [x.strip() for x in f if x.strip() and not x.startswith('#')]
    except OSError:
        entradas = []
    out = []
    try:       # desde el último cambio de la lista, ningún correo de esas entradas debería haber entrado
        cambio = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(os.path.getmtime(BLOQUEADOS)))
    except OSError:
        cambio = None
    recientes = [f for f in llegadas if cambio and f[0] > cambio]
    for e in entradas:
        c = coincide_capa1(e)
        r = cuenta(rechazos, lambda fila: c(dominio(fila[1])))
        r['entrada'] = e
        r['entraron'] = cuenta(recientes, lambda fila: c(dominio(fila[1])))['correos']
        out.append(r)
    return out, cambio


def capa2(home, llegadas):
    ruta = os.path.join(home, '.spamassassin', 'user_prefs')
    entradas = []
    try:
        with open(ruta, encoding='utf-8', errors='replace') as f:
            for linea in f:
                p = linea.split()
                if len(p) >= 2 and p[0].lower() in ('blacklist_from', 'blocklist_from'):
                    entradas += [x.lower() for x in p[1:]]
    except OSError:
        return None
    out = []
    for e in dict.fromkeys(entradas):              # sin repetidos, en el orden del archivo
        r = cuenta(llegadas, lambda fila, e=e: fnmatch.fnmatchcase(fila[1], e))
        r['entrada'] = e
        out.append(r)
    return out


RE_REGLA = re.compile(r'^#(?P<nombre>[^\n]*)\nif\n(?P<cond>.*?)\nthen\n(?P<acc>.*?)\nendif', re.S | re.M)
RE_COND = re.compile(r'^\s*\$header_(from|subject|to|reply-to):\s*(contains|ends|begins|is|matches)\s+"((?:[^"\\]|\\.)*)"\s*$', re.I)


def condicion(texto):
    """Traduce las condiciones simples a una función sobre (remitente, asunto); None si no se puede medir."""
    lineas = [x.strip() for x in texto.strip().splitlines() if x.strip()]
    if len(lineas) != 1:
        return None
    m = RE_COND.match(lineas[0])
    if not m:
        return None
    campo, op, valor = m.group(1).lower(), m.group(2).lower(), m.group(3).replace('\\"', '"').lower()
    if campo not in ('from', 'subject'):
        return None
    if op == 'matches':
        try:
            rx = re.compile(valor, re.I)
        except re.error:
            return None
        prueba = lambda s: bool(rx.search(s))
    else:
        prueba = {'contains': lambda s: valor in s, 'ends': lambda s: s.endswith(valor),
                  'begins': lambda s: s.startswith(valor), 'is': lambda s: s == valor}[op]
    return (lambda fila: prueba(fila[1])) if campo == 'from' else (lambda fila: prueba(fila[2].lower()))


def capa3(usuario, llegadas):
    try:
        with open(USERDOMAINS) as f:
            mios = {l.split(':')[0].strip() for l in f if l.split(':')[-1].strip() == usuario}
    except OSError:
        mios = set()
    reglas = {}
    for ruta in glob.glob(os.path.join(VFILTERS, '*')):
        dom = os.path.basename(ruta)
        if mios and dom not in mios:
            continue
        try:
            with open(ruta, encoding='utf-8', errors='replace') as f:
                txt = f.read()
        except OSError:
            continue
        for m in RE_REGLA.finditer(txt):
            clave = (m.group('nombre').strip(), ' '.join(m.group('cond').split()))
            r = reglas.setdefault(clave, {'doms': set(), 'acc': []})
            r['doms'].add(dom)
            acc = ' '.join(m.group('acc').split())
            if acc not in r['acc']:
                r['acc'].append(acc)
    out = []
    for (nombre, cond), x in sorted(reglas.items(), key=lambda x: -len(x[1]['doms'])):
        c = condicion(cond)
        r = cuenta(llegadas, c) if c else {'correos': None, 'ultimo': None, 'remitentes': []}
        r.update(nombre=nombre, condicion=cond, accion=' · '.join(x['acc']), dominios=len(x['doms']))
        out.append(r)
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--usuario', required=True, help='cuenta que leerá el resumen (y cuyos filtros se cuentan)')
    ap.add_argument('--dias', type=int, default=30)
    a = ap.parse_args()
    pw = pwd.getpwnam(a.usuario)
    desde = (datetime.now() - timedelta(days=a.dias)).strftime('%Y-%m-%d')
    llegadas, rechazos = leer_log(desde)
    c1, cambio = capa1(rechazos, llegadas)
    resumen = {
        'generado': time.time(), 'dias': a.dias, 'desde': desde,
        'llegadas': len(llegadas), 'rechazados': len(rechazos),
        'capa1': c1, 'capa1_cambio': cambio,
        'capa2': capa2(pw.pw_dir, llegadas),
        'capa3': capa3(a.usuario, llegadas),
    }
    carpeta = os.path.join(pw.pw_dir, '.monitor-spam')
    os.makedirs(carpeta, mode=0o700, exist_ok=True)
    os.chown(carpeta, pw.pw_uid, pw.pw_gid)
    destino = os.path.join(carpeta, 'resumen.json')
    tmp = destino + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump(resumen, f, ensure_ascii=False)
    os.chmod(tmp, 0o600)
    os.chown(tmp, pw.pw_uid, pw.pw_gid)
    os.replace(tmp, destino)


if __name__ == '__main__':
    main()

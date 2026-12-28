#!/usr/bin/python3
# -*- coding: utf-8 -*-
"""Visitas de robots de IA a los sitios de un servidor cPanel (parte del Monitor de Red).

Corre como root (cron, cada hora), porque los registros de Apache/nginx de cada sitio sólo los
lee root, y deja un resumen en JSON que la cuenta indicada (sin root) puede leer:
    ~<usuario>/.monitor-ia/resumen.json
Con --copia RUTA deja además una copia (dueño = la misma cuenta, permisos 600), por ejemplo para
un tablero web.

Qué cuenta, por sitio y por día (últimos N días):
  · Robots de IA por tipo:
      usuario        alguien le preguntó a una IA y la IA abrió la página en ese momento
                     (ChatGPT-User, Claude-User, Perplexity-User…): el dato más valioso.
      busqueda       índices de búsqueda de las IA (OAI-SearchBot, PerplexityBot, Applebot…).
      entrenamiento  recolectores para entrenar modelos (GPTBot, ClaudeBot, meta-externalagent…).
      buscador       Googlebot y Bingbot, como referencia (ChatGPT busca mucho en Bing).
  · Verificación: los robots que publican sus rangos de IP (OpenAI, Perplexity, Google, Bing,
    Apple) se comprueban contra esa lista; los que dicen serlo desde otra IP, o que piden rutas
    de ataque (/.env, /.git…), se cuentan aparte como «falsos» y no suman.
  · Personas que llegan desde una IA (enlace en ChatGPT, Perplexity, Gemini, Copilot, Claude…),
    por el Referer o por utm_source=chatgpt.com.
  · Una vez al día, por sitio: qué robots de IA bloquea su robots.txt, si tiene sitemap,
    llms.txt, datos estructurados (JSON-LD) en la portada, título y descripción.

Fuentes: archivo mensual de cPanel (~/logs/<sitio>[-ssl_log]-Mes-Año_NGINX.gz) + registro vivo
(/var/log/nginx/domains/<sitio>[-ssl_log]). No cambia nada en el servidor.

Uso:     bots-ia.py --usuario TU_USUARIO [--dias 90] [--copia /ruta/bots_ia.json]
Cron:    /etc/cron.d/bots-ia
         23 * * * * root /usr/local/sbin/bots-ia.py --usuario TU_USUARIO >/dev/null 2>&1
"""
import argparse, datetime, gzip, ipaddress, json, os, pwd, re, ssl, sys, time, urllib.request

DOMLOGS = '/var/log/nginx/domains'
ESTADO = '/var/lib/monitor-ia'
USERDATADOMAINS = '/etc/userdatadomains'
DIAS_RESUMEN = 30

# (nombre, patrón en User-Agent, empresa, tipo, URL de rangos de IP oficiales o None)
BOTS = [
    ('ChatGPT-User', r'ChatGPT-User', 'OpenAI', 'usuario', 'https://openai.com/chatgpt-user.json'),
    ('OAI-SearchBot', r'OAI-SearchBot', 'OpenAI', 'busqueda', 'https://openai.com/searchbot.json'),
    ('GPTBot', r'GPTBot', 'OpenAI', 'entrenamiento', 'https://openai.com/gptbot.json'),
    ('Claude-User', r'Claude-User', 'Anthropic', 'usuario', None),
    ('Claude-SearchBot', r'Claude-SearchBot', 'Anthropic', 'busqueda', None),
    ('ClaudeBot', r'ClaudeBot|anthropic-ai', 'Anthropic', 'entrenamiento', None),
    ('Perplexity-User', r'Perplexity-User', 'Perplexity', 'usuario', 'https://www.perplexity.ai/perplexity-user.json'),
    ('PerplexityBot', r'PerplexityBot', 'Perplexity', 'busqueda', 'https://www.perplexity.ai/perplexitybot.json'),
    ('MistralAI-User', r'MistralAI-User', 'Mistral', 'usuario', None),
    ('meta-externalfetcher', r'meta-externalfetcher', 'Meta', 'usuario', None),
    ('DuckAssistBot', r'DuckAssistBot', 'DuckDuckGo', 'busqueda', None),
    ('Applebot', r'Applebot', 'Apple', 'busqueda', 'https://search.developer.apple.com/applebot.json'),
    ('meta-externalagent', r'meta-externalagent', 'Meta', 'entrenamiento', None),
    ('Amazonbot', r'Amazonbot', 'Amazon', 'entrenamiento', None),
    ('Bytespider', r'Bytespider', 'ByteDance', 'entrenamiento', None),
    ('CCBot', r'CCBot', 'Common Crawl', 'entrenamiento', None),
    ('Googlebot', r'Googlebot', 'Google', 'buscador', 'https://developers.google.com/static/search/apis/ipranges/googlebot.json'),
    ('Bingbot', r'bingbot', 'Microsoft', 'buscador', 'https://www.bing.com/toolbox/bingbot.json'),
]
TIPOS = ['usuario', 'busqueda', 'entrenamiento', 'buscador']
# Fichas de robots.txt que importan para las IA (algunas no son User-Agent: sólo se leen en robots.txt)
FICHAS_ROBOTS = ['GPTBot', 'OAI-SearchBot', 'ChatGPT-User', 'ClaudeBot', 'Claude-User', 'Claude-SearchBot',
                 'PerplexityBot', 'Perplexity-User', 'Google-Extended', 'Applebot-Extended', 'Applebot',
                 'meta-externalagent', 'Amazonbot', 'Bytespider', 'CCBot', 'Googlebot', 'Bingbot']
REFERIDOS = [('ChatGPT', r'chatgpt\.com|chat\.openai\.com'), ('Perplexity', r'perplexity\.ai'),
             ('Gemini', r'gemini\.google\.com|bard\.google\.com'), ('Copilot', r'copilot\.microsoft\.com|bing\.com/chat'),
             ('Claude', r'claude\.ai'), ('DeepSeek', r'chat\.deepseek\.com'), ('Meta AI', r'(^|\W)meta\.ai')]

RE_BOTS = [(b[0], re.compile(b[1], re.I)) for b in BOTS]
TIPO = {b[0]: b[3] for b in BOTS}
RE_REF = [(n, re.compile(p, re.I)) for n, p in REFERIDOS]
RE_UTM = re.compile(r'[?&]utm_source=([^&]+)', re.I)
RE_LINEA = re.compile(r'^(\S+) \S+ \S+ \[(\d\d)/(\w{3})/(\d{4}):[^\]]*\] "(\S+) (\S+)[^"]*" (\d{3}) \S+ "([^"]*)" "([^"]*)"')
RE_ESTATICO = re.compile(r'\.(css|js|png|jpe?g|gif|webp|svg|ico|woff2?|ttf|eot|mp4|webm|mp3|map|avif|json|xml|txt|pdf)(\?|$)', re.I)
RE_ATAQUE = re.compile(r'/\.(env|git|svn|aws|ssh|dev\.vars|pypirc|docker)|wp-config|\.sql(\.gz)?$|backup|phpinfo|/config\.ya?ml|xmlrpc', re.I)
RE_SALTAR = re.compile(r'^(cpanel|webmail|webdisk|cpcalendars|cpcontacts|autodiscover|autoconfig|mail|whm)\.|^127\.0\.0\.1')
MESES = 'Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec'.split()
MES = {m: i for i, m in enumerate(MESES, 1)}


# ---------- rangos de IP oficiales ----------
def cargar_rangos():
    os.makedirs(os.path.join(ESTADO, 'rangos'), mode=0o700, exist_ok=True)
    redes = {}
    for nombre, _, _, _, url in BOTS:
        if not url:
            continue
        ruta = os.path.join(ESTADO, 'rangos', nombre + '.json')
        if not os.path.exists(ruta) or time.time() - os.path.getmtime(ruta) > 86400:
            try:
                req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0 (Monitor de Red)'})
                datos = urllib.request.urlopen(req, timeout=20).read()
                json.loads(datos.decode('utf-8'))
                with open(ruta + '.tmp', 'wb') as f:
                    f.write(datos)
                os.replace(ruta + '.tmp', ruta)
            except Exception:
                pass  # se queda con la copia anterior, si la hay
        try:
            pref = json.load(open(ruta, encoding='utf-8')).get('prefixes', [])
            redes[nombre] = [ipaddress.ip_network(p.get('ipv4Prefix') or p.get('ipv6Prefix'), strict=False) for p in pref
                             if p.get('ipv4Prefix') or p.get('ipv6Prefix')]
        except Exception:
            redes[nombre] = None  # sin lista: no se puede verificar
    return redes


class Verificador:
    def __init__(self, redes):
        self.redes, self.cache = redes, {}

    def estado(self, bot, ip):
        """'ok' (IP en la lista oficial), 'falso' (lista existe y la IP no está) o 'sin_lista'."""
        redes = self.redes.get(bot)
        if not redes:
            return 'sin_lista'
        k = (bot, ip)
        if k not in self.cache:
            try:
                a = ipaddress.ip_address(ip)
                self.cache[k] = 'ok' if any(a in r for r in redes if r.version == a.version) else 'falso'
            except ValueError:
                self.cache[k] = 'falso'
        return self.cache[k]


# ---------- sitios del servidor ----------
def sitios():
    """nombre del registro (servername) -> {'dominio', 'usuario', 'docroot'}."""
    m = {}
    for l in open(USERDATADOMAINS, encoding='utf-8', errors='replace'):
        if ': ' not in l:
            continue
        dom, resto = l.split(': ', 1)
        f = resto.strip().split('==')
        if len(f) < 5:
            continue
        usuario, tipo, server, docroot = f[0], f[2], f[3], f[4]
        if tipo in ('main', 'sub'):
            server = dom
        s = m.setdefault(server, {'usuario': usuario, 'docroot': docroot, 'alias': []})
        if tipo in ('addon', 'parked'):
            s['alias'].append(dom)
    for server, s in m.items():
        s['dominio'] = sorted(s['alias'], key=lambda d: (len(d), d))[0] if s['alias'] else server
    return {k: v for k, v in m.items() if not RE_SALTAR.search(k)}


def mes_de(fecha):
    return '%s-%d' % (MESES[fecha.month - 1], fecha.year)


def lineas(server, usuario, dias, con_vivo):
    """Renglones del archivo mensual (mes de cada día y el siguiente) y, si toca, del registro vivo."""
    meses = set()
    for d in dias:
        meses.add(mes_de(d))
        meses.add(mes_de(d + datetime.timedelta(days=1)))
    casa = pwd.getpwnam(usuario).pw_dir
    rutas = []
    for mes in sorted(meses):
        for suf in ('', '-ssl_log'):
            rutas.append(os.path.join(casa, 'logs', '%s%s-%s_NGINX.gz' % (server, suf, mes)))
    if con_vivo:
        rutas += [os.path.join(DOMLOGS, server), os.path.join(DOMLOGS, server + '-ssl_log')]
    for r in rutas:
        if not os.path.exists(r):
            continue
        abrir = gzip.open if r.endswith('.gz') else open
        try:
            with abrir(r, 'rt', encoding='utf-8', errors='replace') as fh:
                for l in fh:
                    yield l
        except (OSError, EOFError):
            continue


def dia_vacio():
    return {'bots': {}, 'falsos': {}, 'ref': {}, 'paginas_usuario': {}, 'bloqueos': {},
            'peticiones': 0, 'redirecciones': 0, 'paginas': 0}


def contar_dias(info, server, dias, verif, con_vivo):
    """Cuenta los días pedidos de un sitio. Devuelve {fecha_iso: datos_del_día}."""
    claves = {'[%02d/%s/%d:' % (d.day, MESES[d.month - 1], d.year): d.isoformat() for d in dias}
    res = {iso: dia_vacio() for iso in claves.values()}
    for l in lineas(server, info['usuario'], dias, con_vivo):
        p = l.find('[')
        iso = claves.get(l[p:p + 13]) if p > 0 else None
        if not iso:
            continue
        m = RE_LINEA.match(l)
        if not m:
            continue
        ip, _, _, _, metodo, url, st, ref, ua = m.groups()
        d = res[iso]
        d['peticiones'] += 1
        estatico = bool(RE_ESTATICO.search(url.split('#')[0]))
        bot = next((n for n, rx in RE_BOTS if rx.search(ua)), None)
        if bot:
            est = 'falso' if RE_ATAQUE.search(url) else verif.estado(bot, ip)
            if est == 'falso':
                d['falsos'][bot] = d['falsos'].get(bot, 0) + 1
                continue
            b = d['bots'].setdefault(bot, {'peticiones': 0, 'paginas': 0, 'robots_txt': 0, 'verificado': 0})
            b['peticiones'] += 1
            if est == 'ok':
                b['verificado'] += 1
            if url.startswith('/robots.txt'):
                b['robots_txt'] += 1
            elif not estatico:
                b['paginas'] += 1
                if TIPO[bot] == 'usuario':
                    u = url[:150]
                    d['paginas_usuario'][u] = d['paginas_usuario'].get(u, 0) + 1
            if st in ('401', '403', '429'):
                d['bloqueos'][bot] = d['bloqueos'].get(bot, 0) + 1
            continue
        if estatico or metodo != 'GET':
            continue
        d['paginas'] += 1
        if st in ('301', '302', '307', '308'):
            d['redirecciones'] += 1
        fuente = None
        for n, rx in RE_REF:
            if rx.search(ref):
                fuente = n
                break
        if not fuente:
            u = RE_UTM.search(url)
            if u:
                v = u.group(1).lower()
                fuente = next((n for n, rx in RE_REF if rx.search(v)), None)
        if fuente:
            d['ref'][fuente] = d['ref'].get(fuente, 0) + 1
    for d in res.values():  # sólo las 15 páginas más pedidas por IA-usuario, para no inflar el archivo
        d['paginas_usuario'] = dict(sorted(d['paginas_usuario'].items(), key=lambda x: -x[1])[:15])
    return res


# ---------- revisión diaria del sitio (robots.txt, sitemap, llms.txt, JSON-LD) ----------
def bajar(url, limite=400000):
    ctx = ssl.create_default_context()
    req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0 (Monitor de Red; revisión de robots.txt)'})
    r = urllib.request.urlopen(req, timeout=15, context=ctx)
    return r.getcode(), r.geturl(), r.read(limite).decode('utf-8', 'replace')


def leer_robots(texto):
    """{ficha: 'bloqueado'|'parcial'|'permitido'} según los grupos User-agent / Disallow."""
    grupos, actual, en_reglas = [], None, False
    for l in texto.splitlines():
        l = l.split('#', 1)[0].strip()
        if ':' not in l:
            continue
        k, v = [x.strip() for x in l.split(':', 1)]
        k = k.lower()
        if k == 'user-agent':
            if actual is None or en_reglas:
                actual = {'agentes': [], 'disallow': [], 'allow': []}
                grupos.append(actual)
                en_reglas = False
            actual['agentes'].append(v.lower())
        elif k in ('disallow', 'allow') and actual is not None:
            en_reglas = True
            actual[k].append(v)
    sitemaps = re.findall(r'(?im)^\s*sitemap\s*:\s*(\S+)', texto)

    def regla(ficha):
        g = [x for x in grupos if ficha.lower() in x['agentes']] or [x for x in grupos if '*' in x['agentes']]
        if not g:
            return 'permitido'
        dis = [d for x in g for d in x['disallow'] if d]
        if '/' in dis and not any(a in ('/', '/*') for x in g for a in x['allow']):
            return 'bloqueado'
        return 'parcial' if dis else 'permitido'
    return {f: regla(f) for f in FICHAS_ROBOTS}, sitemaps


def revisar_sitio(dominio):
    r = {'revisado': time.time(), 'error': None}
    try:
        cod, final, txt = bajar('https://%s/robots.txt' % dominio, 100000)
        es_txt = cod == 200 and not re.search(r'<html', txt[:500], re.I)
        r['robots'] = 'si' if es_txt else 'no'
        r['reglas'], r['sitemaps'] = leer_robots(txt if es_txt else '')
    except Exception as e:
        r['robots'], r['reglas'], r['sitemaps'] = 'no', leer_robots('')[0], []
        r['error'] = 'robots.txt: %s' % str(e)[:80]
    try:
        cod, final, html = bajar('https://%s/' % dominio)
        r['final'] = final
        host = re.sub(r'^https?://([^/:]+).*', r'\1', final).lower()
        r['redirige_a'] = host if re.sub(r'^www\.', '', host) != dominio else None
        tipos = []
        for bloque in re.findall(r'<script[^>]+application/ld\+json[^>]*>(.*?)</script>', html, re.I | re.S):
            tipos += re.findall(r'"@type"\s*:\s*"([^"]+)"', bloque)
        r['jsonld'] = sorted(set(tipos))
        t = re.search(r'<title[^>]*>(.*?)</title>', html, re.I | re.S)
        r['titulo'] = re.sub(r'\s+', ' ', t.group(1)).strip()[:120] if t else ''
        dsc = re.search(r'<meta[^>]+name=["\']description["\'][^>]*content=["\']([^"\']*)', html, re.I) or \
            re.search(r'<meta[^>]+content=["\']([^"\']*)["\'][^>]*name=["\']description["\']', html, re.I)
        r['descripcion'] = dsc.group(1).strip()[:200] if dsc else ''
        r['og'] = bool(re.search(r'property=["\']og:title', html, re.I))
    except Exception as e:
        r['error'] = ((r['error'] + ' · ') if r['error'] else '') + 'portada: %s' % str(e)[:80]
        r.setdefault('jsonld', [])
    try:
        cod, final, txt = bajar('https://%s/llms.txt' % dominio, 20000)
        r['llms_txt'] = cod == 200 and not re.search(r'<html', txt[:300], re.I)
    except Exception:
        r['llms_txt'] = False
    return r


# ---------- resumen ----------
def sumar(dest, orig):
    for k, v in orig.items():
        if isinstance(v, dict):
            sumar(dest.setdefault(k, {}), v)
        else:
            dest[k] = dest.get(k, 0) + v


def resumir(cache, revisiones, hoy, dias):
    desde30 = (hoy - datetime.timedelta(days=DIAS_RESUMEN - 1)).isoformat()
    fechas = [(hoy - datetime.timedelta(days=i)).isoformat() for i in range(dias - 1, -1, -1)]
    out = {'generado': time.time(), 'dias_resumen': DIAS_RESUMEN, 'desde': desde30, 'hasta': hoy.isoformat(),
           'serie_desde': fechas[0], 'tipos': TIPOS,
           'bots': [{'nombre': b[0], 'empresa': b[2], 'tipo': b[3], 'verificable': bool(b[4])} for b in BOTS],
           'referidos': [n for n, _ in REFERIDOS], 'sitios': {}, 'total': {}}
    total = {'bots': {}, 'ref': {}, 'falsos': {}}
    for dominio, dd in sorted(cache.items()):
        s30 = dia_vacio()
        serie = []
        for f in fechas:
            d = dd.get(f)
            fila = {'f': f}
            if d:
                for t in TIPOS:
                    fila[t] = sum(b['paginas'] for n, b in d['bots'].items() if TIPO.get(n) == t)
                fila['ref'] = sum(d['ref'].values())
                if f >= desde30:
                    sumar(s30, {k: v for k, v in d.items() if k != 'paginas_usuario'})
                    sumar(s30['paginas_usuario'], d['paginas_usuario'])
            serie.append(fila)
        s30['paginas_usuario'] = dict(sorted(s30['paginas_usuario'].items(), key=lambda x: -x[1])[:15])
        por_tipo = {t: sum(b['paginas'] for n, b in s30['bots'].items() if TIPO.get(n) == t) for t in TIPOS}
        out['sitios'][dominio] = {'ultimos': s30, 'por_tipo': por_tipo, 'serie': serie,
                                  'redirige': s30['paginas'] > 20 and s30['redirecciones'] > 0.9 * s30['paginas'],
                                  'revision': revisiones.get(dominio)}
        sumar(total['bots'], s30['bots'])
        sumar(total['ref'], s30['ref'])
        sumar(total['falsos'], s30['falsos'])
    total['por_tipo'] = {t: sum(b['paginas'] for n, b in total['bots'].items() if TIPO.get(n) == t) for t in TIPOS}
    out['total'] = total
    return out


def guardar(ruta, datos, pw):
    tmp = ruta + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump(datos, f, ensure_ascii=False, separators=(',', ':'))
    os.chmod(tmp, 0o600)
    if pw:
        os.chown(tmp, pw.pw_uid, pw.pw_gid)
    os.replace(tmp, ruta)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--usuario', required=True, help='cuenta que leerá el resumen')
    ap.add_argument('--dias', type=int, default=90, help='días de historia que se guardan')
    ap.add_argument('--copia', help='ruta de una copia extra del resumen (dueño = --usuario)')
    ap.add_argument('--todo', action='store_true', help='volver a contar todos los días (no sólo los que faltan)')
    a = ap.parse_args()
    pw = pwd.getpwnam(a.usuario)
    os.makedirs(ESTADO, mode=0o700, exist_ok=True)
    ruta_cache = os.path.join(ESTADO, 'dias.json')
    try:
        cache = json.load(open(ruta_cache, encoding='utf-8'))
    except Exception:
        cache = {}
    hoy = datetime.date.today()
    todos = [hoy - datetime.timedelta(days=i) for i in range(a.dias)]
    verif = Verificador(cargar_rangos())
    lista = sitios()
    vigentes, por_dominio = set(), {}
    for server, info in sorted(lista.items()):
        por_dominio.setdefault(info['dominio'], []).append((server, info))
    for dominio, registros in sorted(por_dominio.items()):
        vigentes.add(dominio)
        hechos = cache.setdefault(dominio, {})
        # Hoy y ayer siempre (el archivo mensual se completa por la mañana); los demás sólo si faltan.
        pedir = [d for d in todos if a.todo or d >= hoy - datetime.timedelta(days=1) or d.isoformat() not in hechos]
        if not pedir:
            continue
        con_vivo = any(d >= hoy - datetime.timedelta(days=1) for d in pedir)
        juntos = {}
        for server, info in registros:  # varios registros del mismo dominio se suman
            for f, d in contar_dias(info, server, pedir, verif, con_vivo).items():
                if f in juntos:
                    sumar(juntos[f], d)
                else:
                    juntos[f] = d
        hechos.update(juntos)
    limite = todos[-1].isoformat()
    for dominio in list(cache):
        if dominio not in vigentes:
            del cache[dominio]
            continue
        for f in list(cache[dominio]):
            if f < limite:
                del cache[dominio][f]
    guardar(ruta_cache, cache, None)

    ruta_rev = os.path.join(ESTADO, 'revisiones.json')
    try:
        revisiones = json.load(open(ruta_rev, encoding='utf-8'))
    except Exception:
        revisiones = {}
    for dominio in sorted(vigentes):
        r = revisiones.get(dominio)
        if not r or time.time() - r.get('revisado', 0) > 86400:
            revisiones[dominio] = revisar_sitio(dominio)
    revisiones = {k: v for k, v in revisiones.items() if k in vigentes}
    guardar(ruta_rev, revisiones, None)

    resumen = resumir(cache, revisiones, hoy, a.dias)
    carpeta = os.path.join(pw.pw_dir, '.monitor-ia')
    os.makedirs(carpeta, mode=0o700, exist_ok=True)
    os.chown(carpeta, pw.pw_uid, pw.pw_gid)
    guardar(os.path.join(carpeta, 'resumen.json'), resumen, pw)
    if a.copia:
        guardar(a.copia, resumen, pw)


if __name__ == '__main__':
    main()

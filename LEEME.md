# Monitor de Red

Monitorea cualquier red a la que esté conectada la Mac (Wi-Fi o cable) y dice **en qué tramo falla**:
tu Wi-Fi, tu router, tu proveedor de internet, el DNS o el camino a un servidor (como el VPS).

## Abrir
**Monitor de Red.app**: arrástrala al Dock. La primera vez, o si cambia `macos/main.swift`, créala con
doble clic en **`construir-app.command`**.

- **Cerrar la ventana no detiene las mediciones**: sigue en el Dock juntando historial. Para detenerla: **Cmd+Q**.
- El ícono del Dock muestra **•** (regular), **!** (mal) o **✕** (caído), y llega una notificación de macOS
  cuando la red se cae y cuando se recupera.

## Qué mide

| Tramo | Cómo | Cada |
|---|---|---|
| Señal Wi-Fi | dBm, ruido, SNR y canal (`system_profiler`) | 30 s |
| Router | ping al router de la red actual | 1 s |
| Proveedor | ping al primer equipo público del proveedor (se descubre con traceroute) | 1 s |
| Internet | ping a Cloudflare (1.1.1.1) y Google (8.8.8.8) | 1 s |
| DNS | tiempo de respuesta del DNS de la red | 5 s |
| Servidores | **conexión TCP real** (puerto 443) + ping | 3 s / 1 s |
| Páginas web | tiempo de respuesta desglosado (DNS, conexión, TLS, servidor) | 30 s |
| Ruta | traceroute con el dueño de cada salto (Totalplay, Cogent…); se acumulan varias trazas | 5 min |
| Velocidad | bajada y subida contra Cloudflare (sólo cuando la pides) | — |

**Cómo decide dónde está la falla:** el primer tramo que falla *y* arrastra a los siguientes es el culpable.
Si un tramo responde mal al ping pero lo de adelante va bien, sólo limita el ping y no se culpa.

**Por qué los servidores se miden por TCP:** muchos hostings le dan baja prioridad al ping. El VPS llegó a
marcar 90% de pérdida por ping cuando la pérdida real de conexiones era 0–36%. La pérdida real es la de
conexiones TCP que tardan 1 s o más, es decir, que tuvieron que reintentarse.

## Parámetros de referencia
Están en `app/server.py` (diccionario `REF`) y se muestran en la app. Ejemplos:

- Pérdida hacia internet: < 0.5% excelente · 0.5–1.5% bien · 1.5–4% regular · ≥ 4% mal
- Latencia a internet: < 25 ms excelente · 25–50 bien · 50–100 regular · ≥ 100 mal
- Señal Wi-Fi: ≥ −55 dBm excelente · −55 a −67 bien · −67 a −75 regular · < −75 mal

## Cada red se recuerda
La red se identifica por la MAC de su router. Ponle nombre con el botón de la red (arriba a la izquierda):
"Casa", "Oficina", "Hotel…". El historial y los incidentes quedan etiquetados con ese nombre.

## Pestaña Servidores
Vigila servidores Linux por **SSH de sólo lectura** (no instala ni modifica nada; botón «Ver qué se ejecuta»).
Cada usuario carga los suyos con **+ Agregar servidor**: host, usuario, puerto y **llave SSH de su Mac**
(la app nunca guarda contraseñas). «Probar conexión» explica en español cualquier error.

- Cada 5 min (configurable): disco e inodos, RAM, swap, carga, CPU (incluye espera de disco y *steal*),
  contenedores Docker (estado, reinicios, memoria), puertos abiertos (marca en rojo bases de datos expuestas),
  procesos que más consumen y **servicios esenciales** (web, base de datos, correo, DNS, SSH, cron…): alerta si uno se detiene.
- **Mantenimiento** (cada hora): reinicio pendiente, actualizaciones (y cuántas son de seguridad), si el sistema ya no
  tiene soporte (detecta el soporte extendido TuxCare) y si los respaldos automáticos de cPanel están activos.
- **Seguridad**: llaves SSH autorizadas y accesos exitosos de los últimos 30 días. La primera revisión acepta lo que ya
  existe; después **avisa si aparece una llave o una IP nueva** hasta que presiones «Son míos». Datos en
  `app/data/servidores_conocido.json`.
- **Lo que exige root** (intentos fallidos, llaves de root, respaldos de cPanel): si entras con un usuario normal, el
  detalle muestra una regla `sudo` de **sólo lectura** con los comandos exactos. Agrégala en el servidor y marca
  «Ya agregué los permisos» en Editar. Sin esa casilla la app nunca usa `sudo` (cada intento sin permiso deja una
  alerta en el servidor y un correo a root).
- **Accesos SSH con el vigilante (opcional, recomendado)**: si instalas `servidor/vigilar-ssh.py` en el servidor
  (ver abajo), la sección Seguridad muestra **quién** entró (nombre de su llave), a qué cuenta, **cómo** (llave,
  contraseña o certificado), desde qué IP y cuántas veces en 30 días; también si el servidor acepta contraseñas,
  las llaves de root y los intentos fallidos **sin necesitar sudo**. Avisa en la app y, desde el servidor, **por
  correo al momento**.
- **Archivos vigilados**: rutas que deben actualizarse (ej. carpeta de respaldos); si el archivo más nuevo
  es más viejo que las horas indicadas, alerta.
- Historial (6 h / 24 h / 7 días) y notificación de macOS cuando un servidor pasa a «Mal» o deja de responder.
- **Compartir con otra persona** (un colega o amigo): «Exportar» genera un JSON **sin llaves**; quien lo importe
  edita cada servidor para indicar su propia llave. Sus servidores viven en `app/data/servidores.json`
  (permisos 600), separados por usuario.

### Spam bloqueado y filtrado (servidores con cPanel/WHM)
En el detalle del servidor, **Correo: spam bloqueado y filtrado** maneja la lista de WHM «Filter Incoming Emails by Domain»
(`/etc/blocked_incoming_email_domains`): el servidor rechaza los correos cuyo remitente es de esos dominios.

- **+ Agregar dominios**: pega el encabezado completo de un correo de spam (Mail → Visualización → Mensaje → Todos los
  encabezados) y la app saca From, Return-Path, SPF y DKIM; o pega una lista, un dominio por línea.
- Lo que agregas queda **pendiente** (en ámbar) hasta que pulsas **Subir al servidor** y confirmas. **Descartar** regresa
  la lista a lo que tiene el servidor.
- **`*.dominio`** bloquea también los subdominios (`cursos.dominio`, `eventos.dominio`…). Exim compara el dominio exacto:
  `dominio` solo NO los cubre, y mucho spam llega de subdominios.
- Si la lista cambia en el servidor por fuera de la app (WHM, otra Mac), la app adopta esos cambios al leerla, para que
  «Subir» no los deshaga.
- No deja bloquear proveedores masivos (Gmail, Hotmail, Outlook, Yahoo, iCloud…) ni tus dominios de la pestaña Dominios.
- Es **lo único** de Servidores que cambia algo en el servidor. Con un usuario que no es root hace falta esta regla de sudo
  (la app la muestra con el usuario correcto):
  ```
  usuario ALL=(root) NOPASSWD: /usr/local/cpanel/bin/whmapi1 --output=json list_blocked_incoming_email_domains, \
      /usr/local/cpanel/bin/whmapi1 --output=json block_incoming_email_from_domain *, \
      /usr/local/cpanel/bin/whmapi1 --output=json unblock_incoming_email_from_domain *
  ```
- Lista y bitácora en `app/data/spam.json`.

**Lo que filtra cada capa (sólo lectura, opcional).** Debajo de la lista, la app muestra los últimos 30 días de:
1. **WHM** (la lista de arriba): intentos rechazados por entrada y si alguno «se coló» después del último cambio.
2. **Lista negra de SpamAssassin** de la cuenta (`blacklist_from` en `~/.spamassassin/user_prefs`): correos por patrón
   y remitentes; esos entran y van a la carpeta Spam. Botón **Pasar a capa 1** para los patrones de dominio.
3. **Filtros de correo por dominio** (`/etc/vfilters`): cada regla, en cuántos dominios está y cuántos correos coinciden (aprox.).

El registro de Exim sólo lo lee root, así que esto lo calcula `servidor/resumen-spam.py` (Python 3.6+, sin dependencias,
**sólo lee**) cada hora y deja `~<usuario>/.monitor-spam/resumen.json` (600) para la cuenta de la app:
```
install -m 700 resumen-spam.py /usr/local/sbin/resumen-spam.py
echo '17 * * * * root /usr/local/sbin/resumen-spam.py --usuario TU_USUARIO >/dev/null 2>&1' > /etc/cron.d/resumen-spam
/usr/local/sbin/resumen-spam.py --usuario TU_USUARIO        # primera corrida
```

### Robots de IA (servidores con cPanel)
Qué inteligencias artificiales leen cada sitio del servidor y cuántas personas llegan desde ellas (30 días, y por día 90 días):
- **IA por encargo**: alguien le preguntó algo a una IA y ésta abrió la página para responder (ChatGPT-User, Claude-User,
  Perplexity-User…). Es el dato más valioso.
- **Personas desde una IA**: visitas que llegan con un enlace de ChatGPT, Perplexity, Gemini, Copilot o Claude (Referer o
  `utm_source=chatgpt.com`).
- **Buscadores de IA** (OAI-SearchBot, PerplexityBot, Applebot…), **entrenamiento** (GPTBot, ClaudeBot, Meta, Amazon…) y
  **Google + Bing** como referencia.
- Los robots que publican sus IP (OpenAI, Perplexity, Google, Bing, Apple) se comprueban contra esa lista; los que dicen serlo
  desde otra IP, o piden rutas de ataque (`/.env`, `/.git`…), se cuentan aparte como falsos.
- Una vez al día, por sitio: qué robots bloquea su `robots.txt`, sitemap, datos estructurados (JSON-LD) de la portada y `llms.txt`.

Los registros de cada sitio sólo los lee root, así que esto lo calcula `servidor/bots-ia.py` (Python 3.6+, sin dependencias,
**sólo lee**) cada hora a partir del archivo mensual de cPanel y del registro vivo, y deja `~<usuario>/.monitor-ia/resumen.json`
(600). La primera corrida cuenta hacia atrás lo que haya en los archivos mensuales (hasta 90 días); las siguientes sólo hoy y ayer.
```
install -m 700 bots-ia.py /usr/local/sbin/bots-ia.py
echo '23 * * * * root nice -n 15 /usr/local/sbin/bots-ia.py --usuario TU_USUARIO >/dev/null 2>&1' > /etc/cron.d/bots-ia
/usr/local/sbin/bots-ia.py --usuario TU_USUARIO        # primera corrida
```
Con `--copia /ruta/archivo.json` deja además una copia (600, de la misma cuenta), por ejemplo para un tablero web.

## Pestaña Dispositivos
- **En tu red**: cada 10 min (y al cambiar de red) barre la subred, lee la tabla ARP, pregunta nombres por
  Bonjour y DNS inverso, y saca el fabricante por la MAC (base de Wireshark, se baja sola). Reconoce
  bocinas (HomePod, Bose SoundTouch), Apple TV, impresoras, cámaras, teléfonos, etc. Marca **NUEVO** a los
  equipos que aparecen después del primer escaneo y avisa con notificación. «Analizar a fondo» revisa sus
  puertos y el título de su página de administración. Puedes nombrar cada equipo y marcarlo como conocido.
- **Conectados a esta Mac**: Bluetooth (conectados, emparejados y los que están cerca con su señal), USB,
  Thunderbolt, pantallas, audio, cámaras, impresoras y batería, con números de serie y firmware cuando el
  equipo los reporta (clic para copiar).
- Los iPhone/Android modernos usan **MAC privada** (aleatoria): por eso no muestran fabricante.
- **Botón Router** (por ahora routers ASUS / ZenWiFi / AiMesh): con el usuario y contraseña de administrador,
  la app lee la lista de clientes del router: el nombre que cada equipo da al conectarse (identifica las MAC
  privadas), si va por cable o Wi-Fi 2.4/5 GHz, señal y velocidad. La contraseña vive en el **Llavero de macOS**
  (servicio `MonitorDeRed-router`); se conecta por HTTPS (8443) si el router lo permite; sólo lee. Si la
  contraseña falla deja de intentar (los ASUS bloquean tras ~5 fallos) hasta que la corrijas. Configuración por red
  en `app/data/routers.json` (sin contraseña).
- **Pistas extra**: el TTL del ping sugiere el sistema (64 = Apple/Android/Linux, 128 = Windows, 255 = chips de
  casa inteligente) y UPnP da nombre, modelo y número de serie de televisores, bocinas y nodos del router.

## Pestaña Dominios
Vigila **tus** dominios desde esta Mac con información pública (no pide cuentas ni contraseñas):

| Qué | Cada | Alerta |
|---|---|---|
| Vencimiento del dominio (RDAP para .com/.net/.org…; WHOIS para .mx y .com.mx) | 24 h | amarilla ≤ 60 días · roja ≤ 30 · «renuévalo ya» ≤ 7 |
| Certificado SSL (válido, para ese nombre, vencimiento) | 6 h | amarilla < 20 días (la renovación automática ya debió ocurrir) · roja < 7 o inválido |
| Sitio responde (y a dónde redirige) | 10 min | roja si falla dos veces seguidas |
| DNS: a qué IP apunta | 6 h | amarilla si cambia respecto a la que aceptaste |

- **Dar de alta**: «+ Agregar dominios» (pegar una lista, uno por línea) o **«Importar de un servidor»**: lee los dominios
  de cPanel (o de nginx/Apache) por la conexión SSH de la pestaña Servidores; tú eliges cuáles.
- Si la IP pertenece a un servidor de la pestaña Servidores, muestra su nombre.
- Notifica sólo lo que cambia después de la primera revisión. Datos en `app/data/dominios.json` (tu lista) y
  `dominios_estado.json` (resultados).

## Reporte para el proveedor
El botón **Reporte para el proveedor** arma un texto con el resumen por tramo, los incidentes y la ruta
salto por salto marcando dónde empieza la pérdida, listo para pegar en un ticket.

## Correo: listas negras y registros (1.8.0)

- **Servidores → Correo: listas negras.** Desde esta Mac, cada hora, consulta por DNS si las IP públicas del
  servidor están en Spamhaus, Barracuda, SpamCop, Mailspike, PSBL, SpamRATS y UCEPROTECT (nivel 1), y revisa el
  DNS inverso (PTR) de la IP que envía el correo (cPanel: `/var/cpanel/mainip`; si no, la IP de la ruta de
  salida). Si una lista no contesta por el resolver normal (Spamhaus lo bloquea en resolvers públicos) se le
  pregunta directo a sus servidores; si aun así no contesta, sale «?» y no alerta.
- **Dominios → Correo.** MX, SPF, DMARC y DKIM (selector `default`). La primera revisión toma lo que hay como
  lo esperado; después avisa si cambia (botón «Es correcto: aceptar…»). Subir la política de DMARC no cuenta
  como cambio. Si el dominio vive en un servidor de la pestaña Servidores, evalúa el SPF contra la IP que de
  verdad envía su correo.

## Vigilante de accesos SSH (servidor)
`servidor/vigilar-ssh.py` corre **en el servidor, como root**, cada minuto (Python 3.6+, sin dependencias). Lee
`/var/log/secure` (CentOS/RHEL/cPanel) y manda un correo **sólo cuando pasa algo fuera de lo normal**:
- alguien entra con **contraseña**;
- una llave conocida entra desde una **conexión (IP) que nunca se había visto** (p. ej. tú de viaje: lo reconoces y
  listo, esa conexión queda como conocida);
- entra una llave que **no está autorizada** o el certificado del proveedor desde fuera de sus redes;
- **cambian las llaves autorizadas** (lo primero que haría un intruso) o la configuración de acceso de `sshd`.

La primera corrida aprende lo que ya hay en los registros y no avisa. Además deja un resumen en
`~<json_usuario>/.vigilar-ssh/accesos.json` (permisos 600) que el Monitor de Red lee por la misma conexión SSH.

Instalación (como root):
```
install -m 700 vigilar-ssh.py /root/bin/vigilar-ssh.py
install -m 600 vigilar-ssh.ejemplo.json /etc/vigilar-ssh.json      # y edítalo: correo, usuario, nombres de llaves
/root/bin/vigilar-ssh.py                                           # primera corrida: aprende, no avisa
echo '* * * * * root /usr/bin/flock -n /var/lib/vigilar-ssh/.lock /usr/bin/python3 /root/bin/vigilar-ssh.py >>/var/log/vigilar-ssh.log 2>&1' > /etc/cron.d/vigilar-ssh
```
- `nombres`: huella → nombre para mostrar (las huellas salen con `ssh-keygen -lf ~/.ssh/authorized_keys`).
- `celular` (opcional): una dirección de correo que se vuelve notificación en el teléfono (p. ej. la de
  Pushover): recibe un aviso corto de cada alerta, con 🚨 si parece un acceso indebido.
- `redes_proveedor`: rangos (CIDR) desde los que tu hosting entra con certificado a dar mantenimiento; fuera de
  ellos, avisa.
- Probar sin enviar correo: `/root/bin/vigilar-ssh.py --simular`. Estado en `/var/lib/vigilar-ssh/`.

## Estructura
```
Monitor de Red/
├─ Monitor de Red.app        ← app nativa (se genera con construir-app.command)
├─ construir-app.command     ← compila la app (Swift + WebKit)
├─ macos/                    ← main.swift, Info.plist, icono.swift (dibuja el ícono)
├─ servidor/                 ← se instalan en el servidor (opcionales): vigilar-ssh.py (accesos SSH) y
│                               resumen-spam.py (lo que filtra el correo) y bots-ia.py (robots de IA)
└─ app/
   ├─ server.py              ← motor de mediciones de red + servidor local (Python, sin dependencias)
   ├─ servidores.py          ← pestaña Servidores (SSH de sólo lectura)
   ├─ dispositivos.py        ← pestaña Dispositivos (red local + esta Mac)
   ├─ routers.py             ← lista de clientes del router (ASUS) con contraseña en el Llavero
   ├─ dominios.py            ← pestaña Dominios (vencimientos, SSL, sitio, DNS)
   ├─ bots_ia.py             ← robots de IA en los sitios del servidor (lee el resumen de bots-ia.py)
   ├─ actualizar.py          ← aviso de versión nueva + instalación desde GitHub
   ├─ static/                ← interfaz (index.html, styles.css, app.js)
   └─ data/                  ← config.json, servidores.json, monitor.db (historial), manuf.txt (fabricantes)
```

## Actualizaciones
La app revisa GitHub (repo público `SrKaplin/monitor-de-red`) al abrir y cada 6 h. Si hay versión nueva aparece un
aviso arriba y una notificación de macOS: **Actualizar** descarga la versión, reemplaza el código y reinicia el
motor solo (unos segundos). **No toca `app/data/`** ni el Llavero. Si la versión cambió la app nativa (`macos/`),
el aviso pide **Reconstruir** (abre `construir-app.command`). Clic en el número de versión = buscar ahora.

**Publicar una versión** (sólo quien mantiene el repo):
1. Sube el número y escribe las novedades en `app/version.json` (fuente única de la versión).
2. `git commit`, `git tag vX.Y.Z`, `git push origin master --tags`. La etiqueta es obligatoria: la app baja
   exactamente `vX.Y.Z`.

## Datos técnicos
- Interfaz en http://127.0.0.1:8790/ (también abre en el navegador: `python3 app/server.py`).
- Registro del motor: `~/Library/Logs/MonitorDeRed.log` (menú Visualización → Ver registro del motor).
- No necesita permisos de administrador. Usa `ping`, `traceroute -I`, `dig`, `curl`, `route`, `arp`,
  `scutil` y `system_profiler`, que ya trae macOS.
- Servicios externos: ipinfo.io (proveedor e IP pública), whois.cymru.com (dueño de cada salto),
  speed.cloudflare.com (sólo en la prueba de velocidad) y wireshark.org (base de fabricantes, cada 60 días).
- **Código en GitHub** (público): `SrKaplin/monitor-de-red`. Lo personal vive en `app/data/` y **nunca** se sube
  (está en `.gitignore`): redes, servidores, historial, contraseñas (Llavero). Sin `app/data/` la app arranca vacía.
- **Para pasarle la app a alguien**: que clone el repo (o copia la carpeta sin `app/data/`) y corra
  `construir-app.command`. Necesita Python 3 (Command Line Tools: `xcode-select --install`). Agrega sus propias
  redes, servidores y páginas desde la app.
- Para probar una instalación limpia sin tocar tus datos: `MONITOR_DATA=/tmp/x MONITOR_PORT=8799 python3 app/server.py`.
- macOS oculta el nombre del Wi-Fi (SSID) sin permiso de ubicación; por eso la red se nombra a mano.

/* Monitor de Red — pestaña Dispositivos (usa los ayudantes de app.js) */
"use strict";

const Disp = (() => {
  let datos = { lista: [], escaneo: {}, red: {} };
  let modo = location.hash === "#dispositivos-mac" ? "mac" : store.get("dispModo", "red");
  let timer = null;
  let actual = null;      // mac abierta en el diálogo
  let mac = null;         // datos de "Conectados a esta Mac"
  let tiposSel = new Set(store.get("dispTipos", []));        // filtro por tipo (vacío = todos)
  let plegados = new Set(store.get("dispPlegados", []));     // grupos plegados
  const ORDEN_TIPOS = ["router", "red", "mac", "computadora", "telefono", "tablet", "reloj", "tv", "bocina",
    "impresora", "camara", "consola", "iot", "apple", "desconocido"];

  const TIPOS = {
    router: ["Router", "router"], mac: ["Esta Mac", "mac"], telefono: ["Teléfono", "telefono"], tablet: ["Tablet", "tablet"],
    computadora: ["Computadora", "mac"], tv: ["TV / streaming", "tv"], bocina: ["Bocina", "bocina"], impresora: ["Impresora", "impresora"],
    camara: ["Cámara", "camara"], consola: ["Consola", "consola"], iot: ["Casa inteligente", "iot"], red: ["Equipo de red", "router"],
    reloj: ["Reloj", "reloj"], apple: ["Equipo Apple", "apple"], desconocido: ["Sin identificar", "desconocido"],
  };
  const ICON = {
    router: ICO.router, mac: ICO.mac,
    telefono: '<svg viewBox="0 0 24 24"><rect x="6.5" y="2.5" width="11" height="19" rx="2.5"/><path d="M10.5 18.5h3"/></svg>',
    tablet: '<svg viewBox="0 0 24 24"><rect x="4" y="2.5" width="16" height="19" rx="2.5"/><path d="M11 18.5h2"/></svg>',
    tv: '<svg viewBox="0 0 24 24"><rect x="2.5" y="4.5" width="19" height="12.5" rx="1.5"/><path d="M8 21h8M12 17v4"/></svg>',
    bocina: '<svg viewBox="0 0 24 24"><rect x="5.5" y="2.5" width="13" height="19" rx="3"/><circle cx="12" cy="14.5" r="3.5"/><circle cx="12" cy="6.8" r="1.1"/></svg>',
    impresora: '<svg viewBox="0 0 24 24"><path d="M6.5 9V3.5h11V9"/><rect x="3" y="9" width="18" height="8" rx="1.5"/><path d="M6.5 14h11v6.5h-11z"/></svg>',
    camara: '<svg viewBox="0 0 24 24"><rect x="2.5" y="6.5" width="13" height="11" rx="2"/><path d="m15.5 10.5 6-3.5v10l-6-3.5"/></svg>',
    consola: '<svg viewBox="0 0 24 24"><path d="M6 8h12a4 4 0 0 1 3.9 4.9l-.9 4a2.6 2.6 0 0 1-4.6 1L15 16H9l-1.4 1.9a2.6 2.6 0 0 1-4.6-1l-.9-4A4 4 0 0 1 6 8Z"/><path d="M7.5 11v3M6 12.5h3M15.5 12h.01M17.5 13.5h.01"/></svg>',
    iot: '<svg viewBox="0 0 24 24"><path d="M3 11 12 4l9 7"/><path d="M5.5 9.5V20h13V9.5"/><circle cx="12" cy="14.5" r="2"/></svg>',
    reloj: '<svg viewBox="0 0 24 24"><rect x="6.5" y="6" width="11" height="12" rx="3"/><path d="M9 6l.6-3.5h4.8L15 6M9 18l.6 3.5h4.8L15 18"/></svg>',
    apple: '<svg viewBox="0 0 24 24"><path d="M15.5 3.5c-.2 1.4-1.4 2.6-2.8 2.6.1-1.4 1.3-2.6 2.8-2.6Z"/><path d="M12 7.5c1-.6 2.2-.9 3.3-.6 1.2.2 2.1.9 2.7 1.8-2.4 1.5-2 4.9.6 5.9-.6 1.6-1.4 3.2-2.6 4.5-.9.9-2 .8-3 .3-1-.4-1.9-.4-2.9 0-1 .5-2 .6-2.9-.3C4.6 16.3 3.6 11 6.5 8.3c1.4-1.3 3.4-1.4 5.5-.8Z"/></svg>',
    desconocido: '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9.5"/><path d="M9.5 9.5a2.5 2.5 0 1 1 3.4 2.3c-.6.3-.9.8-.9 1.5v.7M12 17h.01"/></svg>',
  };

  function nombreDe(d) {
    const rt = d.router || {};
    const dhcp = rt.nombre_dhcp && !/^(\*|localhost|android-[0-9a-f]+|unknown)$/i.test(rt.nombre_dhcp) ? rt.nombre_dhcp : null;
    return d.nombre || rt.apodo || d.nombre_bonjour || dhcp || d.modelo || (d.hostname ? d.hostname.replace(/\.(local|lan|home)$/i, "") : null) ||
      ((d.fabricante || {}).corto ? `Equipo ${(d.fabricante || {}).corto}` : null) || (d.privada ? "Equipo con MAC privada" : "Equipo sin identificar");
  }

  async function cargar() {
    try {
      datos = await api("/api/dispositivos");
      if (modo === "red") renderRed();
      const nuevos = datos.lista.filter(d => !d.conocido).length;
      const pd = $("#pdDisp"); pd.hidden = !nuevos; pd.textContent = nuevos;
      $("#dispCuenta").textContent = datos.lista.length ? `(${datos.lista.length})` : "";
    } catch { }
  }

  function renderRed() {
    const e = datos.escaneo || {};
    const enLinea = datos.lista.filter(d => d.en_linea).length;
    $("#dispInfo").innerHTML = `<b>${esc(datos.red.nombre || "Red")}</b> · ${esc(datos.red.subred || "")} · ` +
      (e.corriendo ? `<span class="acento">${esc(e.fase || "Escaneando…")}</span>` :
        (e.ts ? `${enLinea} en línea de ${datos.lista.length} conocidos · escaneado ${hace(e.ts)} (${e.duracion} s)` : "Aún no se ha escaneado esta red.")) +
      (e.error ? ` · <span class="aviso">⚠ ${esc(e.error)}</span>` : "");
    $("#btnEscanear").disabled = !!e.corriendo;
    $("#btnEscanear").textContent = e.corriendo ? "Escaneando…" : "Escanear ahora";
    const q = $("#dispBuscar").value.trim().toLowerCase();
    const f = $("#dispFiltro").value;
    // chips de tipo (con cuántos hay de cada uno, antes de filtrar por tipo)
    const cuenta = {};
    datos.lista.forEach(d => { cuenta[d.tipo] = (cuenta[d.tipo] || 0) + 1; });
    const tiposPresentes = ORDEN_TIPOS.filter(t => cuenta[t]);
    $("#dispTipos").innerHTML = tiposPresentes.length > 1 ? `<button class="tchip${tiposSel.size ? "" : " on"}" data-t="">Todos <b>${datos.lista.length}</b></button>` +
      tiposPresentes.map(t => `<button class="tchip${tiposSel.has(t) ? " on" : ""}" data-t="${t}"><span class="ti t-${t}">${ICON[(TIPOS[t] || TIPOS.desconocido)[1]]}</span>${esc((TIPOS[t] || TIPOS.desconocido)[0])} <b>${cuenta[t]}</b></button>`).join("") : "";
    let lst = datos.lista.filter(d => {
      if (tiposSel.size && !tiposSel.has(d.tipo)) return false;
      if (f === "fuera" && d.en_linea) return false;
      if (f === "linea" && !d.en_linea) return false;
      if (f === "nuevos" && d.conocido) return false;
      if (f === "desconocidos" && d.tipo !== "desconocido") return false;
      if (!q) return true;
      return [nombreDe(d), d.ip, d.mac, d.hostname, d.modelo, (d.fabricante || {}).largo, ...(d.servicios || []), d.nota,
        (d.router || {}).nombre_dhcp, (d.router || {}).conexion]
        .some(x => x && String(x).toLowerCase().includes(q));
    });
    const orden = { router: 0, mac: 1 };
    lst.sort((a, b) => (b.en_linea - a.en_linea) || ((orden[a.tipo] ?? 5) - (orden[b.tipo] ?? 5)) ||
      ipNum(a.ip) - ipNum(b.ip));
    const cont = $("#dispLista");
    const modoGrupo = $("#dispAgrupar").value;
    if (!lst.length) {
      cont.className = "disp-grid";
      cont.innerHTML = `<div class="vacio">${datos.lista.length ? "Nada coincide con el filtro." : (e.corriendo ? "Buscando equipos…" : "Pulsa «Escanear ahora».")}</div>`;
      return;
    }
    if (modoGrupo === "ninguno") { cont.className = "disp-grid"; cont.innerHTML = lst.map(tarjeta).join(""); return; }
    const grupos = new Map();
    for (const d of lst) {
      let k, titulo, ico = null;
      if (modoGrupo === "tipo") { k = d.tipo; titulo = (TIPOS[k] || TIPOS.desconocido)[0]; ico = k; }
      else if (modoGrupo === "fabricante") { k = (d.fabricante || {}).corto || (d.privada ? "MAC privada (fabricante oculto)" : "Fabricante desconocido"); titulo = k; }
      else if (modoGrupo === "modelo") { k = d.modelo || ((TIPOS[d.tipo] || TIPOS.desconocido)[0] + " · modelo desconocido"); titulo = k; ico = d.tipo; }
      else { k = d.en_linea ? "a" : (d.conocido ? "b" : "c"); titulo = d.en_linea ? "En línea" : "Desconectados"; }
      if (!grupos.has(k)) grupos.set(k, { titulo, ico, items: [] });
      grupos.get(k).items.push(d);
    }
    let gOrden = [...grupos.entries()];
    if (modoGrupo === "tipo") gOrden.sort((a, b) => ORDEN_TIPOS.indexOf(a[0]) - ORDEN_TIPOS.indexOf(b[0]));
    else if (modoGrupo === "estado") gOrden.sort((a, b) => a[0] < b[0] ? -1 : 1);
    else gOrden.sort((a, b) => (b[1].items.length - a[1].items.length) || (a[1].titulo < b[1].titulo ? -1 : 1));
    cont.className = "disp-grupos";
    cont.innerHTML = gOrden.map(([k, g]) => {
      const clave = modoGrupo + ":" + k;
      const plegado = plegados.has(clave);
      const enLinea = g.items.filter(d => d.en_linea).length;
      return `<section class="grupo${plegado ? " plegado" : ""}">
        <button class="g-head" data-grupo="${esc(clave)}"><span class="g-flecha">▾</span>
          ${g.ico ? `<span class="ti t-${esc(g.ico)}">${ICON[(TIPOS[g.ico] || TIPOS.desconocido)[1]]}</span>` : ""}
          <b>${esc(g.titulo)}</b><span class="g-cuenta">${g.items.length}</span>
          <span class="dim g-linea">${enLinea} en línea</span></button>
        ${plegado ? "" : `<div class="disp-grid">${g.items.map(tarjeta).join("")}</div>`}
      </section>`;
    }).join("");
  }
  const ipNum = ip => (ip || "0.0.0.0").split(".").reduce((a, x) => a * 256 + (+x), 0);

  function tarjeta(d) {
    const [tipoTxt, ico] = TIPOS[d.tipo] || TIPOS.desconocido;
    const fab = (d.fabricante || {}).corto;
    const chips = (d.servicios || []).slice(0, 4).map(s => `<span class="chip">${esc(s)}</span>`).join("");
    return `<article class="disp${d.en_linea ? "" : " fuera"}${d.conocido ? "" : " nuevo"}" data-mac="${esc(d.mac)}">
      <div class="d-ico t-${esc(d.tipo)}">${ICON[ico] || ICON.desconocido}</div>
      <div class="d-cuerpo">
        <div class="d-nom">${esc(nombreDe(d))}${d.conocido ? "" : ' <span class="etq nuevo">NUEVO</span>'}</div>
        <div class="d-sub">${esc(d.modelo && d.modelo !== nombreDe(d) ? d.modelo : tipoTxt)}${fab ? " · " + esc(fab) : ""}</div>
        ${(d.router || {}).conexion ? `<div class="d-sub">${esc(d.router.conexion)}${d.router.rssi ? " · " + d.router.rssi + " dBm" : ""}</div>` : ""}
        <div class="d-red"><span class="mono">${esc(d.ip)}</span> <span class="mono dim">${esc(d.mac)}</span>${d.privada ? ' <span class="chip mini" title="El equipo usa una dirección MAC aleatoria (iPhone, Android, Windows): por eso no se sabe el fabricante">privada</span>' : ""}</div>
        ${chips ? `<div class="chips">${chips}</div>` : ""}
      </div>
      <div class="d-estado"><span class="bol" style="--nc:${d.en_linea ? "var(--n0)" : "var(--nx)"}"></span>
        <small>${d.en_linea ? (d.rtt !== null && d.rtt !== undefined ? Math.round(d.rtt) + " ms" : "en línea") : "visto " + hace(d.ultimo)}</small></div>
    </article>`;
  }

  /* ── Detalle ─────────────────────────────────────────────────────────── */
  function kv(filas) {
    return `<div class="kv">${filas.filter(f => f[1] !== null && f[1] !== undefined && f[1] !== "").map(([k, v, cls]) =>
      `<div class="kv-k">${esc(k)}</div><div class="kv-v ${cls || ""}">${v}</div>`).join("")}</div>`;
  }

  function abrir(macAddr) {
    const d = datos.lista.find(x => x.mac === macAddr); if (!d) return;
    actual = macAddr;
    const [tipoTxt] = TIPOS[d.tipo] || TIPOS.desconocido;
    const fab = d.fabricante || {};
    $("#dispTitulo").textContent = nombreDe(d);
    const txt = Object.entries(d.txt || {});
    const reg = (d.registros || []).map(r => `<span class="chip" title="${esc(r.tipo)}">${esc(r.tipo.replace(/^_|\._(tcp|udp)$/g, ""))} :${r.puerto}</span>`).join("");
    const puertos = d.analizado ? ((d.puertos || []).length ? (d.puertos || []).map(p => `<span class="chip pub">${p.puerto} · ${esc(p.servicio)}</span>`).join("") : "Ninguno de los puertos comunes está abierto.") :
      (d.analizando ? "Analizando…" : "Pulsa «Analizar a fondo» para ver qué puertos tiene abiertos.");
    const webs = (d.web || []).map(w => `<div><a href="${esc(w.url)}" target="_blank">${esc(w.url)}</a> — ${esc(w.titulo || "sin título")}${w.servidor ? ` <span class="dim">(${esc(w.servidor)})</span>` : ""}</div>`).join("");
    const llamadaRouter = d.tipo === "router" ? `<div class="pista accion-router">
        ${d.router ? "✓ La app ya lee la lista de equipos de este router." : "¿Quieres que la app lea los nombres que conoce este router? Escribe aquí su contraseña de administrador."}
        <button type="button" class="btn primario chico" id="btnIrRouter">${d.router ? "Ver conexión con el router" : "Conectar al router"}</button></div>` : "";
    $("#dispCuerpo").innerHTML = llamadaRouter + `
      <div class="grid2">
        <label class="campo"><span>Nombre que tú le pones</span><input id="dNombre" value="${esc(d.nombre || "")}" placeholder="${esc(nombreDe(d))}" maxlength="60"></label>
        <label class="campo"><span>Nota</span><input id="dNota" value="${esc(d.nota || "")}" placeholder="De quién es, dónde está…" maxlength="300"></label>
      </div>
      <label class="check"><input type="checkbox" id="dConocido" ${d.conocido ? "checked" : ""}> Lo conozco (no marcarlo como nuevo)</label>
      <div class="det-grid dos-col">
        <div class="det-box"><div class="det-tit">Identidad</div>${kv([
          ["Tipo", esc(tipoTxt)], ["Fabricante", esc(fab.largo || fab.corto || (d.privada ? "Desconocido: usa MAC privada" : "Desconocido"))],
          ["Modelo", esc(d.modelo || "") + (d.modelo_id ? ` <span class="dim mono">${esc(d.modelo_id)}</span>` : "")], ["Nombre en la red", esc(d.nombre_bonjour || "")],
          ["Otros nombres", esc((d.otros_nombres || []).join(", "))], ["Hostname", esc(d.hostname || "")],
          ["Sistema probable", d.so_probable ? esc(["router", "red"].includes(d.tipo) && d.ttl <= 64 ? "Linux (firmware del router)" : d.so_probable) + ` <span class="dim">(TTL ${d.ttl})</span>` : ""],
          ["Nombre UPnP", esc(d.nombre_upnp || "")], ["Fabricante UPnP", esc(d.fabricante_upnp || "")],
          ["Modelo UPnP", esc([d.modelo_upnp, d.modelo_num_upnp].filter(Boolean).join(" ") || d.descripcion_upnp || "")],
          ["Serie UPnP", d.serie_upnp ? `<span class="mono copiable serie" data-copiar="${esc(d.serie_upnp)}">${esc(d.serie_upnp)}</span>` : ""],
          ["Servidor UPnP", esc(d.servidor_upnp || "")]])}
          ${d.privada && !d.nombre_bonjour && !d.hostname ? `<div class="pista">¿Cómo saber cuál es? Usa una <b>dirección privada</b>: en cada iPhone/iPad ve a
            Ajustes → Wi-Fi → ⓘ junto a la red → «Dirección Wi-Fi privada»; en Android, Ajustes → Wi-Fi → la red → «Dirección MAC».
            El que diga <span class="mono">${esc(d.mac)}</span> es este equipo.</div>` : ""}</div>
        <div class="det-box"><div class="det-tit">Red</div>${kv([
          ["IP", `<span class="mono">${esc(d.ip)}</span>`], ["MAC", `<span class="mono copiable" data-copiar="${esc(d.mac)}">${esc(d.mac)}</span>`],
          ["MAC privada", d.privada ? "sí (aleatoria)" : "no"], ["Respuesta", d.rtt !== null && d.rtt !== undefined ? Math.round(d.rtt) + " ms" : "no responde a ping"],
          ["Visto por primera vez", fechaHora(d.primero)], ["Última vez", fechaHora(d.ultimo)]])}</div>
        ${d.router ? `<div class="det-box ancho"><div class="det-tit">Según el router</div>${kv([
          ["Nombre que da al conectarse", esc(d.router.nombre_dhcp || "")], ["Apodo en el router", esc(d.router.apodo || "")],
          ["Fabricante (router)", esc(d.router.fabricante || "")], ["Conexión", esc(d.router.conexion || "")],
          ["Señal", d.router.rssi ? d.router.rssi + " dBm" : ""],
          ["Velocidad de enlace", d.router.velocidad_tx ? `${esc(d.router.velocidad_tx)} / ${esc(d.router.velocidad_rx || "?")} Mbps` : ""],
          ["Conectado desde hace", esc(d.router.conectado || "")]])}</div>` : ""}
        <div class="det-box ancho"><div class="det-tit">Servicios que anuncia (Bonjour)</div>
          <div class="chips">${reg || '<span class="dim">No anuncia servicios.</span>'}</div>
          ${txt.length ? `<details class="mas"><summary>Datos técnicos que publica (${txt.length})</summary>${kv(txt.map(([k, v]) => [k, `<span class="mono">${esc(v)}</span>`]))}</details>` : ""}</div>
        <div class="det-box ancho"><div class="det-tit">Puertos abiertos ${d.analizado ? `<small class="dim">· analizado ${hace(d.analizado)}</small>` : ""}</div>
          <div class="chips">${puertos}</div>${webs ? `<div class="det-tit" style="margin-top:12px">Página de administración</div>${webs}` : ""}</div>
      </div>`;
    $("#btnDispAnalizar").disabled = !!d.analizando;
    const ir = $("#btnIrRouter");
    if (ir) ir.onclick = () => { $("#dlgDisp").close(); abrirRouter(); };
    if (!$("#dlgDisp").open) $("#dlgDisp").showModal();
  }

  async function guardar() {
    try {
      await api("/api/dispositivos/editar", { mac: actual, nombre: $("#dNombre").value, nota: $("#dNota").value, conocido: $("#dConocido").checked });
      $("#dlgDisp").close(); toast("Guardado", "ok"); cargar();
    } catch (e) { toast(e.message, "error"); }
  }

  async function analizar() {
    try {
      await api("/api/dispositivos/analizar", { mac: actual });
      $("#btnDispAnalizar").disabled = true;
      toast("Analizando sus puertos (unos segundos)…");
      const m = actual;
      for (let i = 0; i < 12; i++) {
        await new Promise(r => setTimeout(r, 1500));
        await cargar();
        const d = datos.lista.find(x => x.mac === m);
        if (d && !d.analizando && d.analizado) { if ($("#dlgDisp").open && actual === m) abrir(m); break; }
      }
    } catch (e) { toast(e.message, "error"); }
  }

  async function olvidar() {
    if (!confirm("¿Olvidar este dispositivo? Si vuelve a aparecer, se marcará como nuevo.")) return;
    try { await api("/api/dispositivos/olvidar", { mac: actual }); $("#dlgDisp").close(); cargar(); } catch (e) { toast(e.message, "error"); }
  }

  /* ── Conectados a esta Mac ───────────────────────────────────────────── */
  async function cargarMac(forzar) {
    $("#btnMacActualizar").disabled = true;
    if (!mac) $("#macCats").innerHTML = '<div class="vacio">Leyendo Bluetooth, USB, pantallas y demás (unos segundos)…</div>';
    try { mac = await api("/api/equipo" + (forzar ? "?forzar=1" : "")); renderMac(); }
    catch (e) { toast(e.message, "error"); }
    finally { $("#btnMacActualizar").disabled = false; }
  }

  function barrasRssi(r) {
    const n = r >= -50 ? 4 : r >= -65 ? 3 : r >= -78 ? 2 : 1;
    return `<span class="senal mini">${[5, 8, 11, 14].map((h, i) => `<i class="${i < n ? "on" : ""}" style="height:${h}px"></i>`).join("")}</span>`;
  }

  function renderMac() {
    const cats = (mac && mac.categorias) || [];
    $("#macInfo").innerHTML = `Bluetooth, USB, Thunderbolt, pantallas, audio, cámaras, impresoras y batería · leído ${mac && mac.ts ? hace(mac.ts) : ""}. Haz clic en un número de serie para copiarlo.`;
    $("#macCats").innerHTML = cats.map(c => `
      <section class="card mac-cat"><div class="card-head"><div><h3>${esc(c.titulo)} <span class="dim">(${c.items.length})</span></h3>
        ${c.nota ? `<p class="sub">${esc(c.nota)}</p>` : ""}</div></div>
        ${c.items.length ? `<div class="mac-grid">${c.items.map(it => `
          <div class="mac-item${it.conectado ? "" : " fuera"}">
            <div class="mi-head"><span class="bol" style="--nc:${it.conectado ? "var(--n0)" : "var(--nx)"}"></span>
              <b>${esc(it.nombre || "—")}</b><span class="dim">${esc(it.tipo || "")}</span>
              ${it.rssi !== undefined && it.rssi !== null ? `<span class="mi-rssi">${barrasRssi(it.rssi)} ${it.rssi} dBm</span>` : ""}</div>
            ${kv((it.campos || []).map(f => [f.k, f.serie ? `<span class="mono copiable serie" data-copiar="${esc(f.v)}" title="Clic para copiar">${esc(f.v)}</span>` : esc(f.v)]))}
          </div>`).join("")}</div>` : '<div class="vacio">Nada conectado.</div>'}
      </section>`).join("");
  }

  async function abrirRouter() {
    const est = $("#routerEstado");
    est.className = "prueba"; est.textContent = "Revisando el router…";
    $("#dlgRouter").showModal();
    try {
      const r = await api("/api/router");
      const rt = r.router || {};
      $("#btnRouterOlvidar").hidden = !r.configurado;
      if (r.configurado) {
        est.className = "prueba " + (rt.error ? "mal" : "ok");
        est.innerHTML = rt.error ? `✕ ${esc(rt.error)}<br><small>Corrige la contraseña y pulsa «Conectar».</small>` :
          `✓ Conectado a <b>${esc(rt.modelo || "router")}</b> (${esc(rt.host)}) como <b>${esc(rt.usuario)}</b> · ${rt.total ?? "?"} equipos · última lectura ${rt.ok_ts ? hace(rt.ok_ts) : "—"}`;
        $("#routerUsuario").value = rt.usuario || "admin";
      } else if (r.detectado && r.detectado.tipo === "asus") {
        est.innerHTML = `Router detectado: <b>ASUS ${esc(r.detectado.modelo || "")}</b> en ${esc(r.gateway)}. Escribe su usuario y contraseña de administrador.`;
      } else {
        est.className = "prueba mal";
        est.textContent = "Por ahora sólo sé leer routers ASUS, y el de esta red no lo parece.";
      }
    } catch (e) { est.className = "prueba mal"; est.textContent = e.message; }
  }

  async function conectarRouter(ev) {
    ev.preventDefault();
    const est = $("#routerEstado");
    est.className = "prueba"; est.textContent = "Entrando al router…";
    $("#btnRouterConectar").disabled = true;
    try {
      const r = await api("/api/router/conectar", { usuario: $("#routerUsuario").value, contrasena: $("#routerClave").value });
      $("#routerClave").value = "";
      est.className = "prueba ok";
      est.innerHTML = `✓ Listo: el router conoce <b>${r.clientes}</b> equipos, ${r.con_nombre} con nombre. Escaneando la red para aplicarlos…`;
      $("#btnRouterOlvidar").hidden = false;
      await api("/api/dispositivos/escanear", {});
      setTimeout(cargar, 800);
    } catch (e) { est.className = "prueba mal"; est.textContent = "✕ " + e.message; }
    finally { $("#btnRouterConectar").disabled = false; }
  }

  function mostrarModo(m) {
    modo = m; store.set("dispModo", m);
    $$("#dispModo button").forEach(b => b.classList.toggle("on", b.dataset.m === m));
    $("#dispRed").hidden = m !== "red";
    $("#dispMac").hidden = m !== "mac";
    if (m === "mac" && !mac) cargarMac(false);
    if (m === "red") renderRed();
  }

  function enlazar() {
    $$("#dispModo button").forEach(b => b.onclick = () => mostrarModo(b.dataset.m));
    $("#dispLista").addEventListener("click", e => { const c = e.target.closest(".disp"); if (c) abrir(c.dataset.mac); });
    $("#dispBuscar").addEventListener("input", renderRed);
    $("#dispFiltro").addEventListener("change", renderRed);
    $("#dispAgrupar").value = store.get("dispAgrupar", "tipo");
    $("#dispAgrupar").addEventListener("change", () => { store.set("dispAgrupar", $("#dispAgrupar").value); renderRed(); });
    $("#dispTipos").addEventListener("click", e => {
      const b = e.target.closest(".tchip"); if (!b) return;
      const t = b.dataset.t;
      if (!t) tiposSel.clear();
      else if (e.metaKey || e.shiftKey) { tiposSel.has(t) ? tiposSel.delete(t) : tiposSel.add(t); }   // ⌘/⇧: varios a la vez
      else if (tiposSel.size === 1 && tiposSel.has(t)) tiposSel.clear();
      else tiposSel = new Set([t]);
      store.set("dispTipos", [...tiposSel]);
      renderRed();
    });
    $("#dispLista").addEventListener("click", e => {
      const h = e.target.closest(".g-head"); if (!h) return;
      e.stopPropagation();
      const k = h.dataset.grupo;
      plegados.has(k) ? plegados.delete(k) : plegados.add(k);
      store.set("dispPlegados", [...plegados]);
      renderRed();
    }, true);
    $("#btnEscanear").onclick = async () => {
      try { await api("/api/dispositivos/escanear", {}); toast("Escaneando la red (unos 20 segundos)…"); setTimeout(cargar, 500); } catch (e) { toast(e.message, "error"); }
    };
    $("#btnMacActualizar").onclick = () => cargarMac(true);
    $("#btnRouter").onclick = abrirRouter;
    $("#frmRouter").addEventListener("submit", e => { if (e.submitter && e.submitter.value === "cancel") return; conectarRouter(e); });
    $("#btnRouterOlvidar").onclick = async () => {
      if (!confirm("¿Olvidar la contraseña del router? Se borra del Llavero.")) return;
      try { await api("/api/router/olvidar", {}); toast("Contraseña del router olvidada", "ok"); $("#dlgRouter").close(); } catch (e) { toast(e.message, "error"); }
    };
    $("#dispCerrar").onclick = () => $("#dlgDisp").close();
    $("#btnDispGuardar").onclick = guardar;
    $("#btnDispAnalizar").onclick = analizar;
    $("#btnDispOlvidar").onclick = olvidar;
    document.addEventListener("click", async e => {
      const c = e.target.closest("[data-copiar]"); if (!c) return;
      try { await navigator.clipboard.writeText(c.dataset.copiar); toast("Copiado: " + c.dataset.copiar, "ok", 2500); } catch { }
    });
  }

  enlazar();
  mostrarModo(modo);
  cargar();
  return {
    activar() { cargar(); clearInterval(timer); timer = setInterval(() => cargar(), 4000); },
    desactivar() { clearInterval(timer); timer = setInterval(cargar, 60000); },
  };
})();

/* Monitor de Red — interfaz */
"use strict";

const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const NIV = ["Excelente", "Bien", "Regular", "Mal", "Caído"];
const ncol = n => (n === null || n === undefined) ? "var(--nx)" : `var(--n${n})`;
const ncolHex = n => ["#22c55e", "#8bd141", "#f5a524", "#f04545", "#e11d48"][n] || "#56607a";
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const ms = v => v === null || v === undefined ? "—" : (v >= 100 ? Math.round(v) : v >= 10 ? Math.round(v) : v.toFixed(1));
const pct = v => v === null || v === undefined ? "—" : (v >= 10 || v === 0 ? Math.round(v) : v.toFixed(1));
const hora = t => new Date(t * 1000).toLocaleTimeString("es-MX", { hour: "2-digit", minute: "2-digit" });
const fechaHora = t => new Date(t * 1000).toLocaleString("es-MX", { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit" });
function hace(t) {
  const s = Math.max(0, Date.now() / 1000 - t);
  if (s < 60) return "hace " + Math.round(s) + " s";
  if (s < 3600) return "hace " + Math.round(s / 60) + " min";
  if (s < 86400) return "hace " + Math.round(s / 3600) + " h";
  return "hace " + Math.round(s / 86400) + " días";
}
function duracion(seg) {
  seg = Math.max(0, Math.round(seg));
  if (seg < 60) return seg + " s";
  if (seg < 3600) return Math.round(seg / 60) + " min";
  const h = Math.floor(seg / 3600), m = Math.round((seg % 3600) / 60);
  return h + " h" + (m ? " " + m + " min" : "");
}
function nivelDe(v, th, higher) {
  if (v === null || v === undefined || !th) return null;
  if (higher) { for (let i = 0; i < 3; i++) if (v >= th[i]) return i; return 3; }
  for (let i = 0; i < 3; i++) if (v < th[i]) return i;
  return 3;
}
const store = {
  get(k, d) { try { const v = localStorage.getItem(k); return v === null ? d : JSON.parse(v); } catch { return d; } },
  set(k, v) { try { localStorage.setItem(k, JSON.stringify(v)); } catch { } },
};

async function api(path, body) {
  const opt = body === undefined ? {} : { method: "POST", headers: { "Content-Type": "application/json", "X-Monitor": "1" }, body: JSON.stringify(body) };
  const r = await fetch(path, opt);
  const ct = r.headers.get("content-type") || "";
  const data = ct.includes("json") ? await r.json() : await r.text();
  if (!r.ok) throw new Error((data && data.error) || ("Error " + r.status));
  return data;
}

function toast(msg, tipo = "info", ttl = 4500) {
  const el = document.createElement("div");
  el.className = "toast";
  el.style.setProperty("--tc", { ok: "var(--n0)", error: "var(--n3)", aviso: "var(--n2)", info: "var(--acento)" }[tipo]);
  el.textContent = msg;
  $("#toasts").appendChild(el);
  setTimeout(() => { el.classList.add("sale"); setTimeout(() => el.remove(), 350); }, ttl);
}

/* ── Íconos ─────────────────────────────────────────────────────────────── */
const ICO = {
  mac: '<svg viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="12" rx="1.5"/><path d="M1.5 19.5h21"/></svg>',
  wifi: '<svg viewBox="0 0 24 24"><path d="M2 8.8a15 15 0 0 1 20 0M5.5 12.5a10 10 0 0 1 13 0M9 16.2a5 5 0 0 1 6 0"/><circle cx="12" cy="19.5" r=".9" fill="currentColor"/></svg>',
  cable: '<svg viewBox="0 0 24 24"><rect x="7" y="3" width="10" height="9" rx="1"/><path d="M10 12v3M14 12v3M12 15v6M9.5 6.5h5"/></svg>',
  router: '<svg viewBox="0 0 24 24"><rect x="2.5" y="13" width="19" height="7" rx="2"/><path d="M6.5 16.5h.01M10 16.5h.01M7 13l-2-6M17 13l2-6"/></svg>',
  isp: '<svg viewBox="0 0 24 24"><path d="M12 9v12M8 21h8M9 21l3-12 3 12"/><path d="M8.5 5.5a5 5 0 0 1 7 0M6 3a8.5 8.5 0 0 1 12 0"/><circle cx="12" cy="8" r="1.2"/></svg>',
  internet: '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9.5"/><path d="M2.5 12h19M12 2.5c3 3.2 3 15.8 0 19M12 2.5c-3 3.2-3 15.8 0 19"/></svg>',
  dns: '<svg viewBox="0 0 24 24"><path d="M4 6h16M4 12h16M4 18h10"/><circle cx="19" cy="18" r="2"/></svg>',
  servidor: '<svg viewBox="0 0 24 24"><rect x="3" y="3.5" width="18" height="7" rx="1.5"/><rect x="3" y="13.5" width="18" height="7" rx="1.5"/><path d="M7 7h.01M7 17h.01"/></svg>',
  wifiChip: '<svg viewBox="0 0 24 24"><path d="M2 8.8a15 15 0 0 1 20 0M5.5 12.5a10 10 0 0 1 13 0M9 16.2a5 5 0 0 1 6 0"/><circle cx="12" cy="19.5" r=".9"/></svg>',
  cableChip: '<svg viewBox="0 0 24 24"><rect x="7" y="3" width="10" height="9" rx="1"/><path d="M10 12v3M14 12v3M12 15v6"/></svg>',
  sinRed: '<svg viewBox="0 0 24 24"><path d="M3 3l18 18M9 16.2a5 5 0 0 1 6 0M5.5 12.5a10 10 0 0 1 5-2.4M14.6 10.3a10 10 0 0 1 3.9 2.2M2 8.8a15 15 0 0 1 4.2-2.7M10.2 5.1A15 15 0 0 1 22 8.8"/></svg>',
};

/* ── Estado ─────────────────────────────────────────────────────────────── */
let S = null;
let ultimoOk = 0;
let ultimoTitulo = null;
let refsListas = false;

async function refrescar() {
  try {
    S = await api("/api/estado");
    ultimoOk = Date.now();
    render();
  } catch (e) {
    const l = $("#live");
    l.classList.add("off");
    $("#liveTxt").textContent = "Sin conexión con el motor de mediciones";
  }
}

function render() {
  const s = S;
  $("#live").classList.remove("off");
  $("#liveTxt").textContent = "Midiendo en vivo";
  $("#ver").textContent = "v" + s.version;
  if (VER_INICIAL === null) VER_INICIAL = s.version;
  else if (s.version !== VER_INICIAL) { location.reload(); return; }   // el motor se actualizó: cargar la interfaz nueva
  renderActualizacion(s.actualizacion || {});
  renderRed(s);
  requestAnimationFrame(reportarZonas);
  renderHero(s);
  renderCadena(s);
  renderTramos(s);
  renderDestinos(s);
  renderVelocidad(s);
  renderRuta(s);
  renderIncidentes(s);
  renderEventos(s);
  if (!refsListas) { renderRefs(s.ref); refsListas = true; }
  avisarCambios(s);
  avisarDock(s);
  procesarAvisos(s);
  const dn = (s.diag || {}).nivel;
  $("#pdRed").style.setProperty("--nc", dn === null || dn === undefined ? "transparent" : ncol(dn));
}

/* ── Avisos de servidores y dispositivos (toast + notificación de macOS) ─ */
let ultimoAviso = null;
/* ── Actualizaciones ─────────────────────────────────────────────────────── */
let VER_INICIAL = null;
let actInstalando = false;
let actOcultoModo = null;       // «×» en avisos que no se pueden descartar del todo: ocultos sólo en esta sesión

function renderActualizacion(a) {
  const b = $("#actBanner");
  const omitida = store.get("actOmitida", null);
  const reiniciando = a.estado === "reiniciando" || actInstalando;
  let modo = null;
  if (a.recien && store.get("actVista", null) !== a.recien) modo = "recien";
  else if (a.reconstruir) modo = "reconstruir";
  else if (a.estado === "error") modo = "error";
  else if (a.disponible && (omitida !== a.nueva || reiniciando)) modo = "nueva";
  b.hidden = !modo || modo === actOcultoModo;
  if (b.hidden) return;
  b.className = "act-banner " + modo;
  $("#btnActNovedades").hidden = !(modo === "nueva" || modo === "recien");
  $("#btnActInstalar").hidden = !(modo === "nueva" || modo === "reconstruir" || modo === "error");
  $("#btnActInstalar").disabled = reiniciando;
  if (modo === "recien") {
    $("#actIco").textContent = "✓";
    $("#actTxt").innerHTML = `<b>Actualizado a la versión ${esc(a.recien)}.</b> Todo sigue midiendo; tus datos están intactos.`;
  } else if (modo === "reconstruir") {
    $("#actIco").textContent = "!";
    $("#actTxt").innerHTML = `<b>Esta versión trae cambios en la app de Mac.</b> Pulsa «Reconstruir»: se abre la Terminal, la app se cierra, se compila y vuelves a abrirla.`;
    $("#btnActInstalar").textContent = "Reconstruir";
  } else if (modo === "error") {
    $("#actIco").textContent = "✕";
    $("#actTxt").innerHTML = `<b>No se pudo actualizar.</b> ${esc(a.error || "")}`;
    $("#btnActInstalar").textContent = "Reintentar";
  } else {
    $("#actIco").textContent = "↑";
    $("#actTxt").innerHTML = reiniciando ? `<b>Instalando la versión ${esc(a.nueva)}…</b> El monitor se reinicia solo en unos segundos.`
      : `<b>Hay una versión nueva: ${esc(a.nueva)}</b> <span class="dim">(tienes la ${esc(a.actual)})</span>`;
    $("#btnActInstalar").textContent = reiniciando ? "Instalando…" : "Actualizar";
  }
  requestAnimationFrame(reportarZonas);
}

function abrirNovedades() {
  const a = (S && S.actualizacion) || {};
  const recien = a.recien && !a.disponible;
  $("#actDlgTit").textContent = recien ? `Novedades de la versión ${a.recien}` : `Versión ${a.nueva}`;
  const lst = a.novedades && a.novedades.length ? a.novedades : [];
  $("#actDlgCuerpo").innerHTML = lst.length ? lst.map(n => `<div class="act-nov"><div class="det-tit">Versión ${esc(n.version)}${n.fecha ? ` · <span class="dim">${esc(n.fecha)}</span>` : ""}</div>
    <ul>${(n.cambios || []).map(c => `<li>${esc(c)}</li>`).join("")}</ul></div>`).join("") : `<p class="sub">Ya tienes la versión más reciente.</p>`;
  $("#btnActInstalar2").hidden = !a.disponible;
  $("#dlgAct").showModal();
}

async function instalarActualizacion() {
  const a = (S && S.actualizacion) || {};
  if (a.reconstruir) {
    try { await api("/api/actualizacion/reconstruir", {}); toast("Se abrió la Terminal para reconstruir la app", "info"); } catch (e) { toast(e.message, "error"); }
    return;
  }
  if (a.estado === "error") { try { await api("/api/actualizacion/revisar", {}); } catch { } }
  actInstalando = true;
  $("#dlgAct").close();
  renderActualizacion(Object.assign({}, a, { estado: "reiniciando" }));
  try { await api("/api/actualizacion/instalar", {}); }
  catch (e) { actInstalando = false; toast(e.message, "error"); }
}

async function buscarActualizacion() {
  try {
    const a = await api("/api/actualizacion/revisar", {});
    store.set("actOmitida", null);
    if (a.disponible) { S.actualizacion = a; renderActualizacion(a); abrirNovedades(); }
    else toast(`Tienes la versión más reciente (${a.actual})`, "ok");
  } catch (e) { toast(e.message, "error"); }
}

function initActualizacion() {
  $("#ver").onclick = buscarActualizacion;
  $("#btnActNovedades").onclick = abrirNovedades;
  $("#btnActInstalar").onclick = instalarActualizacion;
  $("#btnActInstalar2").onclick = instalarActualizacion;
  $("#btnActCerrar").onclick = () => {
    const a = (S && S.actualizacion) || {};
    if (a.recien) store.set("actVista", a.recien);
    if (a.disponible) store.set("actOmitida", a.nueva);
    actOcultoModo = $("#actBanner").className.replace("act-banner", "").trim();
    $("#actBanner").hidden = true;
  };
}

function procesarAvisos(s) {
  const lst = s.avisos || [];
  const maxId = lst.length ? lst[lst.length - 1].id : 0;
  if (ultimoAviso === null) { ultimoAviso = maxId; return; }
  for (const a of lst) {
    if (a.id <= ultimoAviso) continue;
    toast(`${a.titulo}: ${a.texto}`, /recuper/i.test(a.texto) ? "ok" : "aviso", 8000);
    try { window.webkit?.messageHandlers?.monitor?.postMessage({ tipo: "aviso", titulo: a.titulo, texto: a.texto }); } catch { }
  }
  ultimoAviso = Math.max(ultimoAviso, maxId);
}

/* ── Pestañas ───────────────────────────────────────────────────────────── */
const VISTAS = { red: "#vistaRed", servidores: "#vistaServ", dispositivos: "#vistaDisp", dominios: "#vistaDom" };
let vista = "red";
function mostrarVista(v) {
  if (!VISTAS[v]) v = "red";
  vista = v;
  store.set("vista", v);
  for (const [k, sel] of Object.entries(VISTAS)) $(sel).hidden = k !== v;
  $$("#pestanas button").forEach(b => b.classList.toggle("on", b.dataset.v === v));
  if (typeof Srv !== "undefined") (v === "servidores" ? Srv.activar() : Srv.desactivar());
  if (typeof Disp !== "undefined") (v === "dispositivos" ? Disp.activar() : Disp.desactivar());
  if (typeof Dom !== "undefined") (v === "dominios" ? Dom.activar() : Dom.desactivar());
  if (v === "red" && S) { renderTramos(S); dibujarHistoria(); }
  window.scrollTo(0, 0);
  requestAnimationFrame(reportarZonas);
}

/* ── Red (barra superior) ───────────────────────────────────────────────── */
function renderRed(s) {
  const r = s.red;
  $("#redIco").innerHTML = !r.conectado ? ICO.sinRed : (r.tipo === "Wi-Fi" ? ICO.wifiChip : ICO.cableChip);
  $("#redNombre").textContent = r.conectado ? r.nombre : "Sin red";
  const partes = [];
  if (r.tipo) partes.push(r.tipo);
  if (r.isp) partes.push(r.isp);
  if (r.ip_publica) partes.push("IP " + r.ip_publica);
  $("#redSub").textContent = partes.join(" · ") || (r.conectado ? "Consultando proveedor…" : "Conéctate a una red");
}

/* ── Veredicto ──────────────────────────────────────────────────────────── */
function renderHero(s) {
  const d = s.diag || {};
  const n = d.nivel;
  const hero = $("#hero");
  hero.style.setProperty("--nc", ncol(n));
  $("#diagNivel").textContent = n === null || n === undefined ? "Midiendo" : NIV[n];
  $("#diagTitulo").textContent = d.titulo || "Midiendo…";
  $("#diagDetalle").textContent = d.detalle || "";
  const ac = $("#diagAccionBox");
  ac.hidden = !d.accion || n === null || n === undefined;
  $("#diagAccion").textContent = d.accion || "";
  $("#diagNotas").innerHTML = (d.notas || []).map(x => `<li>${esc(x)}</li>`).join("");
  const sc = s.score;
  $("#score").textContent = sc === null || sc === undefined ? "—" : sc;
  $("#scoreTxt").textContent = "de 100";
  const C = 314.16;
  $("#gaugeArc").style.strokeDashoffset = sc === null || sc === undefined ? C : C * (1 - sc / 100);
}

/* ── Cadena ─────────────────────────────────────────────────────────────── */
function valPing(e) {
  if (!e || e.nivel === null || e.nivel === undefined) return '<span>sin datos</span>';
  if (e.nivel === 4) return "<b>no responde</b>";
  return `<b>${ms(e.prom)} ms</b> · ${pct(e.perdida)}% pérd.`;
}

function renderCadena(s) {
  const r = s.red, ev = s.ev || {}, d = s.diag || {};
  const wifi = r.tipo === "Wi-Fi";
  const nodos = [];
  nodos.push({ id: "mac", nom: "Tu Mac", host: r.ip_local || r.interfaz || "", nivel: r.conectado ? 0 : 4, ico: "mac",
    val: r.conectado ? `<b>${esc(r.interfaz || "")}</b>` : "<b>desconectada</b>" });
  if (wifi) {
    const w = r.wifi || {};
    nodos.push({ id: "wifi", nom: "Wi-Fi", host: w.canal ? w.canal.replace(/\s*\(.*?,\s*/, " (") : "", nivel: ev.wifi ? ev.wifi.nivel : null, ico: "wifi",
      val: w.rssi !== undefined ? `<b>${w.rssi} dBm</b> · SNR ${w.snr}` : "leyendo señal…" });
  } else if (r.conectado) {
    nodos.push({ id: "cable", nom: r.tipo || "Cable", host: r.interfaz, nivel: 0, ico: "cable", val: "<b>conectado</b>" });
  }
  nodos.push({ id: "router", nom: "Router", host: r.gateway || "", nivel: ev.router ? ev.router.nivel : (r.conectado ? null : 4), ico: "router", val: valPing(ev.router) });
  const isp = ev.isp;
  nodos.push({ id: "isp", nom: r.isp ? r.isp.split(" ").slice(0, 2).join(" ") : "Proveedor", host: (isp && isp.host) || (r.isp_hop || "buscando…"),
    nivel: isp ? isp.nivel : null, ico: "isp", val: isp ? valPing(isp) : "no contesta ping" });
  const it = ev.internet;
  nodos.push({ id: "internet", nom: "Internet", host: it ? `${it.etiqueta} ${it.host || ""}` : "", nivel: it ? it.nivel : null, ico: "internet", val: valPing(it) });
  const dn = ev.dns;
  nodos.push({ id: "dns", nom: "DNS", host: s.dns_servidor || (r.dns || [])[0] || "", nivel: dn ? dn.nivel : null, ico: "dns",
    val: dn && dn.nivel !== null && dn.nivel !== undefined ? `<b>${ms(dn.prom)} ms</b> · ${pct(dn.perdida)}% fallos` : "sin datos" });

  let culp = d.culpable || null;
  if (culp && (d.nivel || 0) < 2) culp = null;
  const culpId = culp && culp.startsWith("destino:") ? culp.slice(8) : culp;

  // Si un tramo falla, todo lo de después hereda el color (es consecuencia, no causa)
  const html = [];
  nodos.forEach((n, i) => {
    if (i > 0) html.push(`<div class="enlace${n.nivel === null ? " quieto" : ""}" style="--nc:${ncol(n.nivel)}"></div>`);
    html.push(nodoHtml(n, culpId === n.id));
  });
  const dests = ev.destinos || [];
  if (dests.length) {
    const peor = Math.max(...dests.map(x => x.nivel ?? -1));
    html.push(`<div class="enlace" style="--nc:${ncol(peor < 0 ? null : peor)}"></div>`);
    html.push(`<div class="destinos-col">${dests.map(x => nodoHtml({ id: x.tid, nom: x.etiqueta, host: x.nota ? x.host + " — " + x.nota : x.host, nivel: x.nivel ?? null, ico: "servidor",
      val: valPing(x) }, culpId === x.tid, true)).join("")}</div>`);
  }
  const cad = $("#cadena");
  cad.classList.toggle("con-culpable", !!culpId);
  cad.innerHTML = html.join("");
}

function nodoHtml(n, culpable, chico) {
  const niv = n.nivel === null || n.nivel === undefined ? "" : NIV[n.nivel];
  return `<div class="nodo${culpable ? " culpable" : ""}" style="--nc:${ncol(n.nivel)}" title="${esc(n.host)}">
    <div class="circ">${ICO[n.ico] || ""}</div>
    <div><div class="n-nom">${esc(n.nom)}</div>
    ${chico ? "" : `<div class="n-host">${esc(n.host)}</div>`}
    <div class="n-val">${n.val}</div>
    ${chico ? "" : `<div class="n-niv">${niv}</div>`}</div>
  </div>`;
}

/* ── Tarjetas por tramo ─────────────────────────────────────────────────── */
function metHtml(lbl, val, unidad, nivel) {
  return `<div class="met" style="--mc:${ncol(nivel)}"><div class="m-lbl"><i></i>${lbl}</div>
    <div class="m-val">${val}<small>${unidad}</small></div></div>`;
}

function tarjetaPing(t) {
  const e = t.e || {}, ref = t.ref;
  const sinDatos = e.nivel === null || e.nivel === undefined;
  const nl = nivelDe(e.prom, ref.lat), np = nivelDe(e.perdida, ref.loss), nj = ref.jit ? nivelDe(e.jit, ref.jit) : null;
  return `<div class="tramo" style="--nc:${ncol(e.nivel)}">
    <div class="t-head"><div style="min-width:0"><div class="t-nom">${esc(t.nom)}</div><div class="t-host">${esc(t.host || "")}</div></div>
      <span class="badge">${sinDatos ? "sin datos" : NIV[e.nivel]}</span></div>
    <div class="metricas">
      ${metHtml("Latencia", e.nivel === 4 ? "—" : ms(e.prom), "ms", e.nivel === 4 ? 4 : nl)}
      ${metHtml(t.perdLbl || "Pérdida", pct(e.perdida), "%", e.nivel === 4 ? 4 : np)}
      ${ref.jit ? metHtml("Variación", e.nivel === 4 ? "—" : ms(e.jit), "ms", e.nivel === 4 ? 4 : nj) : metHtml("Máximo", ms(e.max), "ms", null)}
    </div>
    <canvas class="spark" data-tid="${esc(t.tid)}" data-ref="${esc(t.refKey)}"></canvas>
    <div class="t-pie"><span>últimos 15 min</span><span>${esc(t.pie || "")}</span></div>
  </div>`;
}

function tarjetaDestino(x, ref) {
  const tcp = x.tcp || {}, ping = x.ping || {};
  const sinDatos = x.nivel === null || x.nivel === undefined;
  return `<div class="tramo" style="--nc:${ncol(x.nivel)}">
    <div class="t-head"><div style="min-width:0"><div class="t-nom">${esc(x.etiqueta)}</div><div class="t-host">${esc(x.host)} · puerto ${tcp.puerto || 443}</div>${x.nota ? `<div class="t-nota">${esc(x.nota)}</div>` : ""}</div>
      <span class="badge">${sinDatos ? "midiendo" : NIV[x.nivel]}</span></div>
    <div class="metricas">
      ${metHtml("Latencia", x.prom === null || x.prom === undefined ? "—" : ms(x.prom), "ms", nivelDe(x.prom, ref.lat))}
      ${metHtml("Pérd. real", pct(tcp.perdida), "%", nivelDe(tcp.perdida, ref.loss))}
      ${metHtml("Pérd. ping", pct(ping.perdida), "%", nivelDe(ping.perdida, ref.loss))}
    </div>
    <canvas class="spark" data-tid="tcp:${esc(x.host)}" data-ref="destino"></canvas>
    <div class="t-pie"><span>conexión real, 15 min</span><span>${x.ping_limitado ? "el ping exagera" : "servidor"}</span></div>
  </div>`;
}

function tarjetaWifi(s) {
  const w = s.red.wifi || {}, e = s.ev.wifi || {};
  const ref = s.ref.wifi;
  const barras = w.rssi === undefined ? 0 : 4 - (nivelDe(w.rssi, ref.rssi, true) ?? 3);
  return `<div class="tramo" style="--nc:${ncol(e.nivel)}">
    <div class="t-head"><div><div class="t-nom">Señal Wi-Fi</div><div class="t-host">${esc(w.canal || "")} ${esc(w.phy ? "· " + w.phy : "")}</div></div>
      <span class="badge">${e.nivel === null || e.nivel === undefined ? "leyendo…" : NIV[e.nivel]}</span></div>
    <div class="metricas">
      ${metHtml("Señal", w.rssi ?? "—", "dBm", nivelDe(w.rssi, ref.rssi, true))}
      ${metHtml("SNR", w.snr ?? "—", "dB", nivelDe(w.snr, ref.snr, true))}
      ${metHtml("Enlace", w.tx ?? "—", "Mbps", null)}
    </div>
    <div style="display:flex;align-items:center;justify-content:space-between;gap:12px">
      <div class="senal">${[8, 12, 17, 22].map((h, i) => `<i class="${i < barras ? "on" : ""}" style="height:${h}px"></i>`).join("")}</div>
      <canvas class="spark" data-tid="wifi" data-ref="wifi" style="flex:1"></canvas></div>
    <div class="t-pie"><span>se lee cada 30 s</span><span>${esc(w.seguridad || "")}</span></div>
  </div>`;
}

function renderTramos(s) {
  const ev = s.ev || {}, r = s.red, ref = s.ref;
  const t = [];
  if (r.tipo === "Wi-Fi") t.push(tarjetaWifi(s));
  t.push(tarjetaPing({ nom: "Router", host: r.gateway, e: ev.router, ref: ref.router, refKey: "router", tid: "router", pie: "tu red local" }));
  t.push(tarjetaPing({ nom: "Proveedor" + (r.isp ? " · " + r.isp.split(" ").slice(0, 2).join(" ") : ""), host: (ev.isp && ev.isp.host) ? ev.isp.host + (r.isp_hop_dueño ? " · primer equipo" : " · primer equipo") : "no contesta ping (normal en algunos)",
    e: ev.isp, ref: ref.isp, refKey: "isp", tid: "isp", pie: r.asn || "" }));
  (ev.internet_todos || []).forEach(x => t.push(tarjetaPing({ nom: "Internet · " + x.etiqueta, host: x.host, e: x, ref: ref.internet, refKey: "internet", tid: x.tid })));
  t.push(tarjetaPing({ nom: "DNS", host: s.dns_servidor || (r.dns || []).join(", "), e: ev.dns, ref: ref.dns, refKey: "dns", tid: "dns", perdLbl: "Fallos", pie: "traduce nombres" }));
  (ev.destinos || []).forEach(x => t.push(tarjetaDestino(x, ref.destino)));
  $("#tramos").innerHTML = t.join("");
  $$("#tramos canvas.spark").forEach(c => dibujarSpark(c, s));
}

function prepCanvas(c, h) {
  const dpr = window.devicePixelRatio || 1;
  const w = c.clientWidth || 200;
  h = h || c.clientHeight || 46;
  c.width = Math.round(w * dpr); c.height = Math.round(h * dpr);
  const g = c.getContext("2d");
  g.setTransform(dpr, 0, 0, dpr, 0, 0);
  return { g, w, h };
}

function dibujarSpark(c, s) {
  const tid = c.dataset.tid, refKey = c.dataset.ref;
  const serie = (s.series || {})[tid] || [];
  const { g, w, h } = prepCanvas(c, 46);
  g.clearRect(0, 0, w, h);
  if (!serie.length) return;
  const n = serie.length, dx = w / n;
  if (tid === "wifi") {
    const vals = serie.map(p => p ? p[0] : null);
    const y = v => h - 4 - ((Math.max(-90, Math.min(-30, v)) + 90) / 60) * (h - 8);
    g.strokeStyle = "#5b8cff"; g.lineWidth = 1.6; g.beginPath();
    let pen = false;
    vals.forEach((v, i) => { if (v === null) { pen = false; return; } const x = i * dx + dx / 2; pen ? g.lineTo(x, y(v)) : g.moveTo(x, y(v)); pen = true; });
    g.stroke();
    g.fillStyle = "#5b8cff";
    vals.forEach((v, i) => { if (v !== null && vals[i - 1] == null && vals[i + 1] == null) { g.beginPath(); g.arc(i * dx + dx / 2, y(v), 1.8, 0, Math.PI * 2); g.fill(); } });
    return;
  }
  const ref = s.ref[refKey] || {};
  const lats = serie.filter(p => p && p[0] !== null).map(p => p[0]).sort((a, b) => a - b);
  const p95 = lats.length ? lats[Math.floor(lats.length * 0.95)] : 0;
  const ymax = Math.max(p95 * 1.2, (ref.lat || [10, 20])[1]);
  // pérdida: barras rojas desde abajo
  serie.forEach((p, i) => {
    if (!p || !p[1]) return;
    const hh = Math.max(3, Math.min(1, p[1] / 30) * (h - 4));
    g.fillStyle = p[1] >= 50 ? "rgba(225,29,72,.9)" : "rgba(240,69,69,.65)";
    g.fillRect(i * dx + 0.5, h - hh, Math.max(1, dx - 1), hh);
  });
  // latencia: área + línea
  const y = v => h - 3 - Math.min(1, v / ymax) * (h - 8);
  const pts = serie.map((p, i) => p && p[0] !== null ? [i * dx + dx / 2, y(p[0])] : null);
  g.beginPath(); let pen = false;
  pts.forEach(p => { if (!p) { pen = false; return; } if (!pen) g.moveTo(p[0], p[1]); else g.lineTo(p[0], p[1]); pen = true; });
  const tramoCol = c.closest(".tramo").style.getPropertyValue("--nc");
  const hex = resolverColor(tramoCol);
  g.strokeStyle = hex; g.lineWidth = 1.6; g.stroke();
  g.fillStyle = hex;
  pts.forEach((p, i) => { if (p && !pts[i - 1] && !pts[i + 1]) { g.beginPath(); g.arc(p[0], p[1], 1.8, 0, Math.PI * 2); g.fill(); } });
  // umbral "regular"
  if (ref.lat) {
    const yu = y(ref.lat[1]);
    if (yu > 2) { g.strokeStyle = "rgba(255,255,255,.12)"; g.setLineDash([3, 3]); g.lineWidth = 1; g.beginPath(); g.moveTo(0, yu); g.lineTo(w, yu); g.stroke(); g.setLineDash([]); }
  }
}

const cacheColor = {};
function resolverColor(v) {
  v = (v || "").trim();
  if (!v.startsWith("var(")) return v || "#5b8cff";
  if (cacheColor[v]) return cacheColor[v];
  const nombre = v.slice(4, -1).trim();
  const r = getComputedStyle(document.documentElement).getPropertyValue(nombre).trim() || "#5b8cff";
  cacheColor[v] = r;
  return r;
}

/* ── Destinos y webs ────────────────────────────────────────────────────── */
function renderDestinos(s) {
  const ev = s.ev || {};
  const d = (ev.destinos || []).map(x => {
    const tcp = x.tcp || {}, ping = x.ping || {};
    const w = Math.min(100, (x.perdida || 0) * 4);
    const nota = x.ping_limitado ? ` · <span class="aviso" title="El servidor da baja prioridad al ping; la medida real es la conexión TCP">ping ${pct(ping.perdida)}%, exagera</span>` : ` · ping ${pct(ping.perdida)}%`;
    return `<div class="fila" style="--nc:${ncol(x.nivel)}"><span class="bol"></span>
      <div class="f-nom" title="${esc(x.nota || "")}">${esc(x.etiqueta)}<small>${esc(x.host)}${nota}</small></div>
      <div class="barra-col"><div class="perd-barra" title="pérdida real: conexiones que tuvieron que reintentarse"><i style="width:${w}%"></i></div></div>
      <div class="f-num">${x.prom === null || x.prom === undefined ? "—" : ms(x.prom) + " ms"}<small>${pct(x.perdida)}% pérd. real</small></div>
      <span class="badge" style="justify-self:end">${x.nivel === null || x.nivel === undefined ? "midiendo" : NIV[x.nivel]}</span></div>`;
  });
  $("#destinos").innerHTML = d.join("") || '<div class="vacio">Agrega tus servidores en Ajustes.</div>';
  const webs = (ev.webs || []).map(x => {
    const u = x.ultimo || {};
    const tot = Math.max(1500, (u.dns || 0) + (u.conexion || 0) + (u.tls || 0) + (u.servidor || 0));
    const seg = (v, c, nom) => v ? `<i style="width:${(100 * v / tot).toFixed(1)}%;background:var(${c})" title="${nom}: ${v} ms"></i>` : "";
    let host = ""; try { host = new URL(x.url).host; } catch { host = x.url; }
    const aviso = u.error ? `<span class="aviso">⚠ ${esc(u.error)}</span>` : (u.reintento ? '<span class="aviso" title="La conexión tardó más de 1 s: se perdió el primer paquete y se reintentó">⚠ reintentó la conexión</span>' : "");
    return `<div class="fila" style="--nc:${ncol(x.nivel)}"><span class="bol"></span>
      <div class="f-nom">${esc(x.etiqueta)}<small>${esc(host)} ${aviso}</small></div>
      <div class="barra-col"><div class="barra">${seg(u.dns, "--c-dns", "DNS")}${seg(u.conexion, "--c-con", "Conexión")}${seg(u.tls, "--c-tls", "Seguridad (TLS)")}${seg(u.servidor, "--c-srv", "Servidor")}</div></div>
      <div class="f-num">${u.ttfb !== undefined ? u.ttfb + " ms" : "—"}<small>prom. ${ms(x.prom)} ms</small></div>
      <span class="badge" style="justify-self:end">${x.nivel === null || x.nivel === undefined ? "midiendo" : NIV[x.nivel]}</span></div>`;
  });
  $("#webs").innerHTML = webs.join("") || '<div class="vacio">Sin páginas configuradas.</div>';
}

/* ── Velocidad ──────────────────────────────────────────────────────────── */
function renderVelocidad(s) {
  const v = s.vel || {}, u = v.ultimo || {};
  const ref = s.ref;
  const nb = nivelDe(u.bajada, ref.bajada.mbps, true), ns = nivelDe(u.subida, ref.subida.mbps, true);
  $("#velBaj").textContent = u.bajada ?? "—";
  $("#velSub").textContent = u.subida ?? "—";
  $("#velBaj").parentElement.style.setProperty("--nc", ncol(nb));
  $("#velSub").parentElement.style.setProperty("--nc", ncol(ns));
  $("#velBajN").textContent = nb === null ? "" : NIV[nb];
  $("#velSubN").textContent = ns === null ? "" : NIV[ns];
  const b = $("#btnVel");
  b.disabled = !!v.corriendo;
  b.textContent = v.corriendo ? "Midiendo…" : "Medir velocidad";
  $("#velFase").textContent = v.corriendo ? v.fase : (u.ts ? `Última prueba ${hace(u.ts)}${u.red ? " en " + u.red : ""}` : "Aún no hay pruebas.");
  $("#velHist").innerHTML = (v.historial || []).slice(1, 6).map(x =>
    `<div><span>${fechaHora(x.ts)} · ${esc(x.red || "")}</span><span>↓ ${x.bajada ?? "—"} · ↑ ${x.subida ?? "—"} Mbps</span></div>`).join("");
}

/* ── Ruta ───────────────────────────────────────────────────────────────── */
const coloresDueno = {};
const PALETA = ["#5b8cff", "#a78bfa", "#f472b6", "#34d399", "#fb923c", "#facc15", "#38bdf8", "#f87171", "#2dd4bf"];
function colorDueno(n) {
  if (!n || n === "—") return "#3a4357";
  if (n === "Tu router" || n.startsWith("Módem") || n.startsWith("Red interna")) return "#64748b";
  if (!coloresDueno[n]) coloresDueno[n] = PALETA[Object.keys(coloresDueno).length % PALETA.length];
  return coloresDueno[n];
}

let rutaOpcionesFirma = "";
function renderRuta(s) {
  const r = s.ruta || {};
  const ev = s.ev || {};
  const ops = [...(ev.destinos || []).map(x => [x.host, `${x.etiqueta} (${x.host})`]), ...(ev.internet_todos || []).map(x => [x.host, `${x.etiqueta} (${x.host})`])];
  if (r.destino && !ops.some(o => o[0] === r.destino)) ops.unshift([r.destino, r.destino]);
  const firma = JSON.stringify(ops);
  const sel = $("#rutaSel");
  if (firma !== rutaOpcionesFirma && document.activeElement !== sel) {
    sel.innerHTML = ops.map(o => `<option value="${esc(o[0])}">${esc(o[1])}</option>`).join("");
    rutaOpcionesFirma = firma;
  }
  if (document.activeElement !== sel && r.destino) sel.value = r.destino;

  const b = $("#btnRuta");
  const ocupado = r.corriendo || r.pendientes > 0;
  b.disabled = ocupado;
  b.textContent = r.corriendo ? `Trazando… salto ${r.progreso || 1}` : (r.pendientes > 0 ? "En cola…" : "Analizar ruta");

  const saltos = r.saltos || [];
  let sub = "Cada fila es un equipo por el que pasan tus datos. Si un salto pierde paquetes y los siguientes también, ahí empieza la falla.";
  if (saltos.length) {
    sub = `${r.corridas} traza${r.corridas === 1 ? "" : "s"} acumulada${r.corridas === 1 ? "" : "s"} · última ${hace(r.ts)}`;
    if (r.perdida_destino !== null && r.perdida_destino !== undefined) sub += ` · pérdida real hacia el destino: ${pct(r.perdida_destino)}%`;
    if (r.culpable) {
      const c = saltos.find(x => x.n === r.culpable);
      if (c) sub += ` · la pérdida empieza en el salto ${c.n} (${c.dueño || c.ip})`;
    } else if (r.corridas < 3) sub += " · con 3 o más trazas el resultado es más confiable";
  }
  $("#rutaSub").textContent = sub;

  if (!saltos.length) {
    $("#ruta").innerHTML = `<div class="ruta-vacia">${r.corriendo ? "Trazando la ruta por primera vez…" : "Aún no hay trazas. Pulsa «Analizar ruta»."}</div>`;
    return;
  }
  const maxLat = Math.max(50, ...saltos.map(x => x.prom || 0));
  const filas = [`<div class="salto cab"><span class="s-n">#</span><span></span><span>Dirección</span><span>Dueño</span><span>Latencia</span><span>Pérdida</span></div>`];
  for (const x of saltos) {
    const np = x.ip ? nivelDe(x.perdida, [1, 10, 30]) : null;
    const nivel = x.marca === "falla" || x.marca === "arrastra" ? 3 : x.marca === "limita" ? 2 : x.marca === "mudo" ? null : np;
    const etq = x.marca === "falla" ? '<span class="etq falla">AQUÍ EMPIEZA</span>' : x.marca === "limita" ? '<span class="etq limita" title="Este equipo responde poco al ping, pero los siguientes van bien: no es la falla">sólo limita ping</span>' : "";
    filas.push(`<div class="salto ${x.marca || ""}" style="--nc:${ncol(nivel)};--oc:${colorDueno(x.dueño)}">
      <span class="s-n">${x.n}</span><span class="bol"></span>
      <span class="s-ip">${esc(x.ip || "* * *")}</span>
      <span class="s-dueno"><i></i><span>${esc(x.ip ? (x.dueño || "") : "no responde")}</span> <small>${esc(x.asn || "")}</small></span>
      <span class="bv"><span class="barra"><i style="width:${x.prom ? (100 * x.prom / maxLat).toFixed(1) : 0}%;background:${colorDueno(x.dueño)}"></i></span><b>${x.prom ? ms(x.prom) + " ms" : "—"}</b></span>
      <span class="bv"><span class="barra"><i style="width:${x.ip ? Math.min(100, x.perdida) : 0}%;background:${ncol(nivel)}"></i></span><b>${x.ip ? pct(x.perdida) + "%" : "—"}</b>${etq}</span>
    </div>`);
  }
  $("#ruta").innerHTML = filas.join("");
}

/* ── Incidentes y eventos ───────────────────────────────────────────────── */
function renderIncidentes(s) {
  const l = s.incidentes || [];
  $("#incidentes").innerHTML = l.length ? l.map(x => {
    const vivo = !x.fin;
    const dur = (x.fin || Date.now() / 1000) - x.inicio;
    return `<div class="item${vivo ? " vivo" : ""}" style="--nc:${ncol(x.nivel)}"><span class="bol"></span>
      <div><div class="i-tit">${esc(x.etiqueta)}</div><div class="i-sub">${fechaHora(x.inicio)} · ${vivo ? "en curso" : duracion(dur)} · ${esc(x.red || "")}</div></div>
      <div class="i-der">pérdida ${pct(x.peor_perdida)}%<br>${ms(x.peor_lat)} ms</div></div>`;
  }).join("") : '<div class="vacio">Sin incidentes. 🎉</div>';
}

function renderEventos(s) {
  const l = s.eventos || [];
  $("#eventos").innerHTML = l.length ? l.map(x => `<div class="item" style="--nc:${x.texto.startsWith("Sin") ? "var(--n3)" : "var(--acento)"}"><span class="bol"></span>
    <div><div class="i-tit">${esc(x.texto)}</div><div class="i-sub">${fechaHora(x.ts)}</div></div><div class="i-der">${hace(x.ts)}</div></div>`).join("")
    : '<div class="vacio">Sin cambios todavía.</div>';
}

/* ── Referencias ────────────────────────────────────────────────────────── */
function renderRefs(ref) {
  const metr = { lat: ["Latencia", "ms"], loss: ["Pérdida", "%"], jit: ["Variación", "ms"], rssi: ["Señal", "dBm"], snr: ["SNR", "dB"], mbps: ["Velocidad", "Mbps"] };
  const rangos = (th, u, higher) => {
    const f = v => String(v).replace("-", "−");
    if (higher) return [`≥ ${f(th[0])}`, `${f(th[1])} a ${f(th[0])}`, `${f(th[2])} a ${f(th[1])}`, `< ${f(th[2])}`].map(x => x + " " + u);
    return [`< ${th[0]}`, `${th[0]}–${th[1]}`, `${th[1]}–${th[2]}`, `≥ ${th[2]}`].map(x => x + " " + u);
  };
  const html = Object.entries(ref).map(([k, r]) => {
    const filas = Object.entries(metr).filter(([m]) => r[m]).map(([m, [lbl, u]]) => {
      let l = lbl;
      if (k === "web" && m === "lat") l = "Respuesta";
      if (k === "web" && m === "loss") l = "Fallos";
      if (k === "dns" && m === "loss") l = "Fallos";
      const rg = rangos(r[m], u, m === "rssi" || m === "snr" || m === "mbps");
      return `<tr><th>${l}</th>${rg.map((x, i) => `<td><span style="--nc:var(--n${i})">${x}</span></td>`).join("")}</tr>`;
    }).join("");
    return `<div class="ref"><h4>${esc(r.titulo)}</h4><table><thead><tr><th></th>${NIV.slice(0, 4).map(n => `<th>${n}</th>`).join("")}</tr></thead><tbody>${filas}</tbody></table></div>`;
  }).join("");
  $("#refs").innerHTML = html;
}

/* ── Historial ──────────────────────────────────────────────────────────── */
const COL_SERIE = { router: "#38bdf8", isp: "#a78bfa", dns: "#facc15" };
const PAL_EXTRA = ["#f472b6", "#fb923c", "#34d399", "#f87171", "#60a5fa", "#c084fc", "#2dd4bf"];
let H = null;
let rango = store.get("rango", 3600);
let ocultasGuardadas = store.get("ocultas3", null);   // null = usar las de omisión
let ocultas = new Set(ocultasGuardadas || []);

function nombreSerie(tid) {
  if (tid === "router") return "Router";
  if (tid === "isp") return "Proveedor";
  if (tid === "dns") return "DNS";
  const ev = (S && S.ev) || {};
  if (tid.startsWith("tcp:")) {
    const d = (ev.destinos || []).find(e => e.host === tid.slice(4));
    return (d ? d.etiqueta : tid.slice(4)) + " · real";
  }
  const x = [...(ev.internet_todos || []), ...(ev.destinos || [])].find(e => e.tid === tid);
  return x ? x.etiqueta + (tid.startsWith("dest:") ? " · ping" : "") : tid;
}
function colorSerie(tid, i) { return COL_SERIE[tid] || PAL_EXTRA[i % PAL_EXTRA.length]; }

async function cargarHistoria() {
  try {
    H = await api("/api/historia?seg=" + rango);
    dibujarHistoria();
  } catch { }
}

function seriesVisibles() {
  if (!H) return [];
  const orden = ["router", "isp"];
  const tids = Object.keys(H.series).filter(t => t !== "wifi" && !t.startsWith("web:"));
  const resto = tids.filter(t => !orden.includes(t) && t !== "dns").sort((a, b) => {
    const k = t => (t.startsWith("inet:") ? 0 : t.startsWith("tcp:") ? 1 : 2) + t;
    return k(a) < k(b) ? -1 : 1;
  });
  const lista = [...orden.filter(t => tids.includes(t)), ...resto, ...(tids.includes("dns") ? ["dns"] : [])];
  if (ocultasGuardadas === null) {
    // por omisión se ocultan el DNS y el ping a servidores (exagera si el servidor lo limita)
    ocultas = new Set(lista.filter(t => t === "dns" || t.startsWith("dest:")));
  }
  let ex = 0;
  return lista.map(t => ({ tid: t, nom: nombreSerie(t), col: COL_SERIE[t] || PAL_EXTRA[ex++ % PAL_EXTRA.length], pts: H.series[t] }));
}

function dibujarHistoria() {
  const lista = seriesVisibles();
  $("#leyenda").innerHTML = lista.map(s => `<button data-tid="${esc(s.tid)}" class="${ocultas.has(s.tid) ? "off" : ""}" style="--sc:${s.col}"><i></i>${esc(s.nom)}</button>`).join("");
  const vis = lista.filter(s => !ocultas.has(s.tid));
  const cL = $("#histLat"), cP = $("#histPerd");
  const A = prepCanvas(cL, 230), B = prepCanvas(cP, 80);
  const izq = 46, der = 10, arr = 10, abj = 22;
  const W = A.w - izq - der, HH = A.h - arr - abj;
  const ahora = Date.now() / 1000, t0 = ahora - rango;
  const X = t => izq + ((t - t0) / rango) * W;
  // escala Y
  const todos = vis.flatMap(s => s.pts.map(p => p[1]).filter(v => v !== null)).sort((a, b) => a - b);
  let ymax = todos.length ? todos[Math.floor(todos.length * 0.98)] * 1.15 : 50;
  ymax = Math.max(20, ymax);
  const paso = niceStep(ymax / 4);
  ymax = Math.ceil(ymax / paso) * paso;
  const Y = v => arr + HH - Math.min(1, v / ymax) * HH;
  const g = A.g;
  g.clearRect(0, 0, A.w, A.h);
  g.font = "11px -apple-system, sans-serif"; g.fillStyle = "#6b7690"; g.strokeStyle = "rgba(255,255,255,.06)"; g.lineWidth = 1;
  for (let v = 0; v <= ymax + 0.001; v += paso) {
    const y = Y(v); g.beginPath(); g.moveTo(izq, y); g.lineTo(A.w - der, y); g.stroke();
    g.textAlign = "right"; g.fillText(v + " ms", izq - 6, y + 4);
  }
  // eje X
  const marcas = marcasTiempo(t0, ahora);
  g.textAlign = "center";
  marcas.forEach(t => { const x = X(t); g.fillText(etiquetaTiempo(t), x, A.h - 6); g.beginPath(); g.moveTo(x, arr); g.lineTo(x, arr + HH); g.stroke(); });
  // líneas
  const pasoS = H.paso;
  vis.forEach(s => {
    g.strokeStyle = s.col; g.lineWidth = 1.6; g.beginPath();
    let pen = false, tprev = null;
    const solos = [];
    s.pts.forEach((p, i) => {
      if (p[1] === null || (tprev !== null && p[0] - tprev > pasoS * 2.5)) pen = false;
      if (p[1] === null) { tprev = p[0]; return; }
      const x = X(p[0] + pasoS / 2), y = Y(p[1]);
      const sig = s.pts[i + 1];
      if (!pen && !(sig && sig[1] !== null && sig[0] - p[0] <= pasoS * 2.5)) solos.push([x, y]);   // dato aislado
      pen ? g.lineTo(x, y) : g.moveTo(x, y); pen = true; tprev = p[0];
    });
    g.stroke();
    g.fillStyle = s.col;
    solos.forEach(([x, y]) => { g.beginPath(); g.arc(x, y, 2.2, 0, Math.PI * 2); g.fill(); });
  });
  // pérdida
  const gp = B.g; gp.clearRect(0, 0, B.w, B.h);
  const HP = B.h - 16;
  const maxP = Math.max(5, ...vis.flatMap(s => s.pts.map(p => p[2] || 0)));
  const pmax = maxP > 50 ? 100 : maxP > 20 ? 50 : maxP > 10 ? 20 : maxP > 5 ? 10 : 5;
  gp.font = "11px -apple-system, sans-serif"; gp.fillStyle = "#6b7690"; gp.textAlign = "right";
  gp.strokeStyle = "rgba(255,255,255,.06)";
  [0, pmax / 2, pmax].forEach(v => { const y = 4 + HP - (v / pmax) * HP; gp.beginPath(); gp.moveTo(izq, y); gp.lineTo(B.w - der, y); gp.stroke(); gp.fillText(v + " %", izq - 6, y + 4); });
  const bw = Math.max(1.5, (pasoS / rango) * W - 1);
  const peor = {};
  vis.forEach(s => s.pts.forEach(p => { if (p[2] && (!peor[p[0]] || p[2] > peor[p[0]][0])) peor[p[0]] = [p[2], s.col]; }));
  Object.entries(peor).forEach(([t, [v, col]]) => {
    const h = Math.max(2, (Math.min(v, pmax) / pmax) * HP);
    gp.fillStyle = col; gp.globalAlpha = .9;
    gp.fillRect(X(+t), 4 + HP - h, bw, h);
  });
  gp.globalAlpha = 1;
  gp.textAlign = "left"; gp.fillText("pérdida de paquetes", izq + 4, B.h - 2);
  histGeo = { X, t0, izq, W, vis, pasoS };
}
let histGeo = null;

function niceStep(v) {
  const p = Math.pow(10, Math.floor(Math.log10(v)));
  const n = v / p;
  return (n <= 1 ? 1 : n <= 2 ? 2 : n <= 5 ? 5 : 10) * p;
}
function marcasTiempo(t0, t1) {
  const span = t1 - t0;
  const pasos = [60, 300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200, 86400];
  const paso = pasos.find(p => span / p <= 7) || 86400;
  const off = new Date().getTimezoneOffset() * 60;
  const out = [];
  for (let t = Math.ceil((t0 - off) / paso) * paso + off; t <= t1; t += paso) out.push(t);
  return out;
}
function etiquetaTiempo(t) {
  if (rango > 172800) return new Date(t * 1000).toLocaleDateString("es-MX", { weekday: "short", day: "numeric" });
  return hora(t);
}

function tipHistoria(ev) {
  if (!histGeo || !H) return;
  const wrap = $("#histWrap"), rect = wrap.getBoundingClientRect();
  const x = ev.clientX - rect.left;
  const { t0, izq, W, vis, pasoS } = histGeo;
  if (x < izq || x > izq + W) { $("#histTip").hidden = true; return; }
  const t = t0 + ((x - izq) / W) * rango;
  const filas = [];
  vis.forEach(s => {
    let best = null, bd = Infinity;
    for (const p of s.pts) { const d = Math.abs(p[0] + pasoS / 2 - t); if (d < bd) { bd = d; best = p; } }
    if (best && bd <= pasoS * 1.5) filas.push(`<div class="r"><span><i style="--sc:${s.col}"></i>${esc(s.nom)}</span><span>${ms(best[1])} ms · ${pct(best[2])}%</span></div>`);
  });
  const tip = $("#histTip");
  if (!filas.length) { tip.hidden = true; return; }
  tip.innerHTML = `<div class="tt">${rango > 172800 ? fechaHora(t) : hora(t)}</div>${filas.join("")}`;
  tip.hidden = false;
  const tw = tip.offsetWidth;
  tip.style.left = Math.min(rect.width - tw - 4, x + 14) + "px";
  tip.style.top = (ev.clientY - rect.top + 10) + "px";
}

/* ── Avisos ─────────────────────────────────────────────────────────────── */
function avisarCambios(s) {
  const d = s.diag || {};
  if (d.nivel === null || d.nivel === undefined) return;
  const clave = (d.nivel >= 2 ? "mal:" : "ok:") + (d.culpable || "");
  if (ultimoTitulo === null) { ultimoTitulo = clave; return; }
  if (clave !== ultimoTitulo) {
    const antes = ultimoTitulo;
    ultimoTitulo = clave;
    if (d.nivel >= 2) toast("⚠ " + d.titulo, "error", 7000);
    else if (antes.startsWith("mal:")) toast("✓ La conexión se recuperó", "ok");
  }
}

function avisarDock(s) {
  try {
    const d = s.diag || {};
    let nivel = d.nivel ?? -1, titulo = d.titulo || "";
    for (const x of s.servidores || []) {
      if ((x.nivel ?? -1) > nivel) { nivel = x.nivel; titulo = `Servidor ${x.nombre}: ${x.alerta || "con problemas"}`; }
    }
    window.webkit?.messageHandlers?.monitor?.postMessage({ nivel, score: s.score ?? -1, titulo });
  } catch { }
}

/* ── Zona para arrastrar la ventana (la app nativa lo usa) ──────────────── */
let zonasFirma = "";
function reportarZonas() {
  const h = window.webkit?.messageHandlers?.monitor;
  if (!h) return;
  const top = $(".top").getBoundingClientRect();
  const rects = $$(".top button, .top a, .top input, .top select").map(el => {
    const r = el.getBoundingClientRect();
    return [r.left, r.top, r.width, r.height].map(v => Math.round(v));
  });
  const msg = { tipo: "zonas", alto: Math.round(top.bottom), rects };
  const f = JSON.stringify(msg);
  if (f === zonasFirma) return;
  zonasFirma = f;
  try { h.postMessage(msg); } catch { }
}
window.addEventListener("resize", () => requestAnimationFrame(reportarZonas));
window.addEventListener("scroll", () => requestAnimationFrame(reportarZonas), { passive: true });

/* ── Ajustes ────────────────────────────────────────────────────────────── */
function filaCfg(grupo, x) {
  const campo = grupo === "webs" ? "url" : "host";
  const ph = grupo === "webs" ? "https://…" : "IP o dominio";
  const div = document.createElement("div");
  div.className = "cfg-fila";
  div.innerHTML = `<input data-k="nombre" placeholder="Nombre" value="${esc(x.nombre || "")}"><input data-k="${campo}" placeholder="${ph}" value="${esc(x[campo] || "")}"><button type="button" title="Quitar">×</button>`
    + (grupo === "destinos" ? `<input data-k="nota" class="cfg-nota" placeholder="Nota: qué es o en qué se diferencia (opcional)" maxlength="120" value="${esc(x.nota || "")}">` : "");
  div.querySelector("button").onclick = () => div.remove();
  return div;
}
const CFG_CONT = { internet: "#cfgInternet", destinos: "#cfgDestinos", webs: "#cfgWebs" };
async function abrirAjustes(enfocarRed) {
  try {
    const c = await api("/api/config");
    for (const [g, sel] of Object.entries(CFG_CONT)) {
      const cont = $(sel); cont.innerHTML = "";
      (c[g] || []).forEach(x => cont.appendChild(filaCfg(g, x)));
    }
    $("#cfgRuta").value = c.ruta_destino || "";
    const n = S && S.red && S.red.nombre;
    $("#cfgRed").value = n && !n.endsWith("sin nombre") ? n : "";
    $("#dlgAjustes").showModal();
    if (enfocarRed) $("#cfgRed").focus();
  } catch (e) { toast("No pude abrir los ajustes: " + e.message, "error"); }
}
async function guardarAjustes(ev) {
  ev.preventDefault();
  const body = {};
  for (const [g, sel] of Object.entries(CFG_CONT)) {
    body[g] = $$(".cfg-fila", $(sel)).map(f => Object.fromEntries($$("input", f).map(i => [i.dataset.k, i.value.trim()]))).filter(x => x.host || x.url);
  }
  body.ruta_destino = $("#cfgRuta").value.trim();
  try {
    await api("/api/config", body);
    const nombre = $("#cfgRed").value.trim();
    const actual = S && S.red && S.red.nombre;
    if (S && S.red.conectado && nombre !== (actual && !actual.endsWith("sin nombre") ? actual : "")) await api("/api/red/nombre", { nombre });
    $("#dlgAjustes").close();
    toast("Ajustes guardados", "ok");
    setTimeout(() => { refrescar(); cargarHistoria(); }, 600);
  } catch (e) { toast(e.message, "error", 6000); }
}

/* ── Reporte ────────────────────────────────────────────────────────────── */
let repHoras = 24;
async function cargarReporte() {
  $("#repTexto").value = "Generando…";
  $("#repBajar").href = `/api/reporte?horas=${repHoras}&descargar=1`;
  try { $("#repTexto").value = await api(`/api/reporte?horas=${repHoras}`); }
  catch (e) { $("#repTexto").value = "No se pudo generar: " + e.message; }
}
async function copiarReporte() {
  const t = $("#repTexto").value;
  try { await navigator.clipboard.writeText(t); }
  catch { $("#repTexto").select(); document.execCommand("copy"); }
  toast("Reporte copiado. Pégalo en el ticket o correo.", "ok");
}

/* ── Eventos de la interfaz ─────────────────────────────────────────────── */
function enlazar() {
  $$("#pestanas button").forEach(b => b.onclick = () => mostrarVista(b.dataset.v));
  $$("#rangos button").forEach(b => {
    b.classList.toggle("on", +b.dataset.s === rango);
    b.onclick = () => { rango = +b.dataset.s; store.set("rango", rango); $$("#rangos button").forEach(x => x.classList.toggle("on", x === b)); cargarHistoria(); };
  });
  $("#leyenda").addEventListener("click", e => {
    const b = e.target.closest("button"); if (!b) return;
    const t = b.dataset.tid;
    ocultas.has(t) ? ocultas.delete(t) : ocultas.add(t);
    store.set("ocultas3", [...ocultas]); ocultasGuardadas = [...ocultas];
    dibujarHistoria();
  });
  $("#histWrap").addEventListener("mousemove", tipHistoria);
  $("#histWrap").addEventListener("mouseleave", () => { $("#histTip").hidden = true; });

  $("#btnVel").onclick = async () => {
    try { await api("/api/velocidad", {}); toast("Midiendo velocidad, tarda unos 30 segundos…"); setTimeout(refrescar, 400); }
    catch (e) { toast(e.message, "error"); }
  };
  $("#btnRuta").onclick = async () => {
    try { await api("/api/ruta", { destino: $("#rutaSel").value, veces: 5 }); toast("Analizando la ruta: 5 trazas, cerca de un minuto."); setTimeout(refrescar, 400); }
    catch (e) { toast(e.message, "error"); }
  };
  $("#rutaSel").onchange = async () => {
    try { await api("/api/ruta", { destino: $("#rutaSel").value, veces: 3 }); setTimeout(refrescar, 300); }
    catch (e) { toast(e.message, "error"); }
  };
  $("#btnBorrarInc").onclick = async () => {
    if (!confirm("¿Borrar los incidentes ya terminados?")) return;
    try { await api("/api/incidentes/borrar", {}); toast("Incidentes borrados", "ok"); refrescar(); } catch (e) { toast(e.message, "error"); }
  };
  $("#btnAjustes").onclick = () => abrirAjustes(false);
  initActualizacion();
  $("#redChip").onclick = () => abrirAjustes(true);
  $("#frmAjustes").addEventListener("submit", e => { if (e.submitter && e.submitter.value === "cancel") return; guardarAjustes(e); });
  $$("[data-add]").forEach(b => b.onclick = () => $(CFG_CONT[b.dataset.add]).appendChild(filaCfg(b.dataset.add, {})));

  $("#btnReporte").onclick = () => { $("#dlgReporte").showModal(); cargarReporte(); };
  $("#repCerrar").onclick = () => $("#dlgReporte").close();
  $("#repCopiar").onclick = copiarReporte;
  $$("#repHoras button").forEach(b => b.onclick = () => { repHoras = +b.dataset.h; $$("#repHoras button").forEach(x => x.classList.toggle("on", x === b)); cargarReporte(); });

  let rz; window.addEventListener("resize", () => { clearTimeout(rz); rz = setTimeout(() => { if (S) renderTramos(S); dibujarHistoria(); }, 150); });
}

enlazar();
refrescar();
cargarHistoria();
window.addEventListener("load", () => mostrarVista((location.hash || "").slice(1).split("-")[0] || store.get("vista", "red")));
setInterval(refrescar, 2000);
setInterval(() => { if (rango <= 900) cargarHistoria(); }, 10000);
setInterval(() => { if (rango > 900) cargarHistoria(); }, 60000);
setInterval(() => { if (Date.now() - ultimoOk > 8000) { $("#live").classList.add("off"); $("#liveTxt").textContent = "Sin conexión con el motor de mediciones"; } }, 3000);
$("#pie").textContent = "Las mediciones se guardan sólo en esta Mac (carpeta app/data). Para saber tu proveedor y el dueño de cada salto se consulta ipinfo.io y Team Cymru; la velocidad se mide contra Cloudflare.";

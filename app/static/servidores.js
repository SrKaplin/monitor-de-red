/* Monitor de Red — pestaña Servidores (usa los ayudantes de app.js: $, $$, esc, api, toast, NIV, ncol…) */
"use strict";

const Srv = (() => {
  let datos = { servidores: [], ref: {} };
  let abierto = store.get("srvAbierto", null);
  let abrirPrimero = location.hash === "#servidores-detalle";
  let rangoDet = 86400;
  let timer = null;
  let editando = null;

  const pctTxt = v => v === null || v === undefined ? "—" : Math.round(v) + "%";
  const gb = kb => kb === null || kb === undefined ? "—" : (kb / 1048576 >= 100 ? Math.round(kb / 1048576) : (kb / 1048576).toFixed(1)) + " GB";
  const mbTxt = mb => mb >= 1024 ? (mb / 1024).toFixed(1) + " GB" : mb + " MB";
  function nivelRef(k, v) {
    const r = datos.ref[k]; if (!r || v === null || v === undefined) return null;
    return nivelDe(v, r.th, r.higher);
  }
  function tiempoArriba(s) {
    if (!s) return "—";
    const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600);
    return d ? `${d} días ${h} h` : `${h} h ${Math.floor((s % 3600) / 60)} min`;
  }

  async function cargar() {
    try { datos = await api("/api/servidores"); render(); } catch (e) { /* el indicador "en vivo" ya avisa */ }
  }

  function anillo(valor, etiqueta, nivel, sub) {
    const C = 2 * Math.PI * 26, v = valor === null || valor === undefined ? 0 : Math.max(0, Math.min(100, valor));
    return `<div class="anillo" style="--nc:${ncol(nivel)}">
      <svg viewBox="0 0 64 64"><circle class="a-bg" cx="32" cy="32" r="26"/><circle class="a-fg" cx="32" cy="32" r="26"
        style="stroke-dasharray:${C};stroke-dashoffset:${C * (1 - v / 100)}"/></svg>
      <div class="a-val">${valor === null || valor === undefined ? "—" : Math.round(valor) + "<small>%</small>"}</div>
      <div class="a-lbl">${etiqueta}</div>${sub ? `<div class="a-sub">${sub}</div>` : ""}</div>`;
  }

  function tarjeta(s) {
    const m = s.metricas || {}, mem = s.memoria || {};
    const ramUsada = m.ram === undefined || m.ram === null ? null : 100 - m.ram;
    const cont = s.contenedores;
    const err = s.error && (s.ts_error || 0) >= (s.ts || 0);
    const cuando = s.corriendo ? "revisando…" : (s.ts ? "revisado " + hace(s.ts) : (err ? "" : "esperando la primera revisión…"));
    const alertas = (s.alertas || []).slice(0, 3).map(a => `<li style="--nc:${ncol(a.nivel)}">${esc(a.texto)}</li>`).join("");
    return `<article class="srv${abierto === s.id ? " abierto" : ""}" data-id="${esc(s.id)}" style="--nc:${ncol(s.nivel)}">
      <header><span class="bol"></span><div class="srv-nom"><b>${esc(s.nombre)}</b><small>${esc(s.usuario)}@${esc(s.host)}:${s.puerto}</small></div>
        <span class="badge">${s.nivel === null || s.nivel === undefined ? "sin datos" : (s.nivel === 4 ? "No responde" : NIV[s.nivel])}</span></header>
      ${s.notas ? `<p class="srv-notas">${esc(s.notas)}</p>` : ""}
      ${err ? `<div class="srv-error">⚠ ${esc(s.error)}</div>` : `
      <div class="anillos">
        ${anillo(m.disco, "Disco", nivelRef("disco", m.disco))}
        ${anillo(ramUsada, "RAM", nivelRef("ram", m.ram), mem.total_mb ? mbTxt(mem.total_mb) : "")}
        ${anillo(m.swap, "Swap", nivelRef("swap", m.swap))}
        ${anillo(m.cpu, "CPU", nivelRef("cpu", m.cpu), s.carga ? "carga " + s.carga[1].toFixed(2) : "")}
      </div>
      <div class="srv-datos">
        <span>${cont ? `<b>${cont.corriendo}/${cont.total}</b> contenedores` : "sin Docker"}</span>
        <span>arriba ${tiempoArriba((s.sistema || {}).uptime)}</span>
        <span>${esc(((s.sistema || {}).so || "").replace(" (Core)", ""))}</span>
      </div>`}
      ${alertas ? `<ul class="srv-alertas">${alertas}</ul>` : (s.ts && !err ? '<div class="srv-ok">✓ Sin alertas</div>' : "")}
      <footer><span class="cuando">${cuando}</span>
        <span class="acc"><button class="btn sutil chico" data-acc="actualizar">Actualizar</button>
        <button class="btn sutil chico" data-acc="editar">Editar</button>
        <button class="btn chico" data-acc="detalle">${abierto === s.id ? "Ocultar detalle" : "Ver detalle"}</button></span></footer>
    </article>`;
  }

  function render() {
    const lst = datos.servidores || [];
    $("#srvLista").innerHTML = lst.length ? lst.map(tarjeta).join("") : `
      <div class="vacio-grande">
        <div class="vg-ico">${ICO.servidor}</div>
        <h3>Agrega tu primer servidor</h3>
        <p>Necesitas: la IP o dominio, el usuario y el puerto SSH, y una llave SSH de esta Mac autorizada en el servidor.
        Si alguien te compartió su lista, usa <b>Importar</b>.</p>
        <button class="btn primario" onclick="Srv.nuevo()">+ Agregar servidor</button></div>`;
    if (abrirPrimero && lst.length) { abierto = lst[0].id; abrirPrimero = false; }
    if (abierto && !lst.some(s => s.id === abierto)) abierto = null;
    if (abierto) cargarDetalle(); else $("#srvDetalle").hidden = true;
    const peor = Math.max(-1, ...lst.map(s => s.nivel ?? -1));
    $("#pdServ").style.setProperty("--nc", peor < 0 ? "transparent" : ncol(peor));
  }

  /* ── Detalle ─────────────────────────────────────────────────────────── */
  async function cargarDetalle() {
    const id = abierto;
    try {
      const d = await api(`/api/servidores/detalle?id=${encodeURIComponent(id)}&seg=${rangoDet}`);
      if (id !== abierto) return;
      pintarDetalle(datos.servidores.find(s => s.id === id), d);
    } catch (e) { toast(e.message, "error"); }
  }

  function barra(pct, nivel) {
    return `<div class="perd-barra grande" style="--nc:${ncol(nivel)}"><i style="width:${Math.min(100, pct || 0)}%"></i></div>`;
  }

  function pintarDetalle(s, d) {
    const el = $("#srvDetalle");
    if (!s) { el.hidden = true; return; }
    el.hidden = false;
    const sn = d.snap;
    if (!sn) { el.innerHTML = `<div class="vacio">${s.error ? "⚠ " + esc(s.error) : "Aún no hay una revisión completa de este servidor."}</div>`; return; }
    const si = sn.sistema || {}, mem = sn.memoria || {};
    const ev = d.eval || {};
    const discos = (sn.discos || []).map(x => `<div class="kv-fila"><span class="k">${esc(x.montaje)}<small>${esc(x.fs)}</small></span>
        <span class="v">${barra(x.pct, nivelRef("disco", x.pct))}</span>
        <span class="n">${pctTxt(x.pct)}<small>${gb(x.usado)} de ${gb(x.total)} · inodos ${pctTxt(x.inodos_pct)}</small></span></div>`).join("");
    const ramUsadaPct = mem.total_mb ? 100 - mem.disponible_pct : null;
    const memHtml = mem.total_mb ? `
      <div class="kv-fila"><span class="k">RAM</span><span class="v">${barra(ramUsadaPct, nivelRef("ram", mem.disponible_pct))}</span>
        <span class="n">${pctTxt(ramUsadaPct)}<small>libres ${mbTxt(mem.disponible_mb)} de ${mbTxt(mem.total_mb)}</small></span></div>
      <div class="kv-fila"><span class="k">Swap</span><span class="v">${barra(mem.swap_pct, nivelRef("swap", mem.swap_pct))}</span>
        <span class="n">${pctTxt(mem.swap_pct)}<small>${mbTxt(mem.swap_usado_mb)} de ${mbTxt(mem.swap_total_mb)}</small></span></div>` : "";
    const cont = sn.docker === null ? '<div class="vacio">Docker no está instalado o este usuario no puede leerlo.</div>' :
      `<table class="tabla"><thead><tr><th></th><th>Contenedor</th><th>Imagen</th><th>Estado</th><th>CPU</th><th>Memoria</th><th>Reinicios</th></tr></thead><tbody>
      ${(sn.docker || []).map(c => {
        const n = c.estado !== "running" ? (["always", "unless-stopped"].includes(c.politica) ? 3 : 2) : (c.oom ? 3 : 0);
        return `<tr><td><span class="bol" style="--nc:${ncol(n)}"></span></td><td><b>${esc(c.nombre)}</b></td><td class="dim">${esc(c.imagen)}</td>
          <td>${esc(c.detalle)}</td><td>${esc(c.cpu || "—")}</td><td>${esc((c.mem || "—").split(" / ")[0])}<small class="dim"> ${esc(c.mem_pct || "")}</small></td>
          <td>${c.reinicios ?? "—"}${c.reinicio_nuevo ? ` <span class="aviso">+${c.reinicio_nuevo}</span>` : ""}</td></tr>`;
      }).join("")}</tbody></table>`;
    const vig = (sn.vigilar || []).length ? (sn.vigilar || []).map(v => {
      const n = v.estado === "ok" ? 0 : 3;
      return `<div class="kv-fila"><span class="k"><span><span class="bol" style="--nc:${ncol(n)}"></span> ${esc(v.nombre)}</span><small>${esc(v.ruta)}</small></span>
        <span class="v dim">máximo ${Math.round(v.horas)} h</span>
        <span class="n">${v.edad_h !== null ? "hace " + (v.edad_h < 48 ? v.edad_h.toFixed(1) + " h" : Math.round(v.edad_h / 24) + " días") : esc(v.estado)}</span></div>`;
    }).join("") : '<div class="vacio">Nada vigilado. En «Editar» puedes agregar la carpeta de respaldos para saber si dejaron de correr.</div>';
    const puertos = (sn.puertos || []).map(p => `<span class="chip ${p.sensible ? "malo" : (p.alcance === "publico" ? "pub" : "loc")}" title="${p.alcance === "publico" ? "Escucha en todas las redes" : "Sólo dentro del servidor"}">${p.puerto}${p.servicio ? " · " + esc(p.servicio) : ""}</span>`).join("");
    const procs = (lst) => `<table class="tabla"><thead><tr><th>Proceso</th><th>Usuario</th><th>CPU</th><th>Memoria</th><th>Corriendo</th></tr></thead><tbody>
      ${(lst || []).map(p => `<tr><td><b>${esc(p.comando)}</b></td><td class="dim">${esc(p.usuario)}</td><td>${p.cpu}%</td><td>${p.mem_mb} MB</td><td class="dim">${tiempoArriba(p.segundos)}</td></tr>`).join("")}</tbody></table>`;
    const alertas = (ev.alertas || []).map(a => `<li style="--nc:${ncol(a.nivel)}">${esc(a.texto)}</li>`).join("");

    el.innerHTML = `
      <div class="card-head"><div><h3>${esc(s.nombre)} <span class="badge" style="--nc:${ncol(s.nivel)}">${s.nivel === null ? "" : NIV[s.nivel]}</span></h3>
        <p class="sub">${esc(si.hostname || s.host)} · ${esc(si.so || "")} · ${esc(si.kernel || "")} · ${si.cpus || "?"} CPU · arriba ${tiempoArriba(si.uptime)} · revisión en ${s.duracion ?? "?"} s</p></div>
        <div class="acciones"><button class="btn sutil chico" data-dacc="script">Ver qué se ejecuta</button>
        <button class="btn sutil chico" data-dacc="editar">Editar</button><button class="btn chico" data-dacc="actualizar">Actualizar ahora</button></div></div>
      ${alertas ? `<ul class="srv-alertas grande">${alertas}</ul>` : '<div class="srv-ok">✓ Sin alertas: todo dentro de los parámetros.</div>'}
      <div class="det-grid">
        <div class="det-box ancho"><div class="det-tit">Historial <span class="seg mini" id="srvRango">
          <button data-s="21600" class="${rangoDet === 21600 ? "on" : ""}">6 h</button><button data-s="86400" class="${rangoDet === 86400 ? "on" : ""}">24 h</button>
          <button data-s="604800" class="${rangoDet === 604800 ? "on" : ""}">7 días</button></span></div>
          <div class="leyenda-mini"><i style="--c:#5b8cff"></i>Disco <i style="--c:#a78bfa"></i>RAM usada <i style="--c:#f472b6"></i>Swap <i style="--c:#facc15"></i>CPU</div>
          <canvas id="srvHist"></canvas></div>
        <div class="det-box"><div class="det-tit">Discos</div>${discos || '<div class="vacio">—</div>'}</div>
        <div class="det-box"><div class="det-tit">Memoria · carga ${sn.carga ? sn.carga.map(x => x.toFixed(2)).join(" / ") : "—"}
          <small class="dim">(1, 5 y 15 min)</small></div>${memHtml}
          <div class="kv-mini"><span>CPU ${pctTxt(sn.cpu)}</span><span>espera de disco ${pctTxt(sn.iowait)}</span><span>steal ${pctTxt(sn.steal)}</span><span>${sn.procesos_total || "?"} procesos</span></div></div>
        <div class="det-box ancho"><div class="det-tit">Contenedores Docker</div>${cont}</div>
        <div class="det-box"><div class="det-tit">Archivos vigilados</div>${vig}</div>
        <div class="det-box"><div class="det-tit">Puertos abiertos <small class="dim">· azul: a internet · gris: sólo interno · rojo: no debería estar abierto a internet</small></div>
          <div class="chips">${puertos || "—"}</div></div>
        <div class="det-box"><div class="det-tit">Procesos que más memoria usan</div>${procs(sn.procesos)}</div>
        <div class="det-box"><div class="det-tit">Procesos que más CPU usan</div>${procs(sn.procesos_cpu)}</div>
        <div class="det-box ancho"><div class="det-tit">Correo: listas negras <button class="btn sutil chico" data-dacc="listas" style="float:right">Revisar ahora</button></div>${cajaListas(d.listas)}</div>
        ${(sn.rutas || {}).whmapi1 ? `<div class="det-box ancho"><div class="det-tit">Correo: spam bloqueado y filtrado <small class="dim">· arriba, la lista de WHM («Filter Incoming Emails by Domain»: el servidor rechaza esos remitentes); abajo, lo que filtra cada capa</small></div><div id="spamCuerpo"><div class="vacio">Cargando…</div></div></div>` : ""}
        ${(sn.rutas || {}).whmapi1 ? `<div class="det-box ancho"><div class="det-tit">Robots de IA en los sitios <small class="dim">· qué IA leen cada sitio y cuántas personas llegan desde ellas</small></div><div id="botsIACuerpo"><div class="vacio">Cargando…</div></div></div>` : ""}
        <div class="det-box ancho"><div class="det-tit">Servicios y mantenimiento</div>${cajaMantenimiento(sn, d)}</div>
        <div class="det-box ancho"><div class="det-tit">Seguridad ${hayNuevo(sn) ? '<button class="btn chico" data-dacc="reconocer" style="float:right">Son míos: dejar de avisar</button>' : ""}</div>${cajaSeguridad(s, sn, d)}</div>
      </div>`;
    dibujarHist(d);
    if ((sn.rutas || {}).whmapi1 && typeof Spam !== "undefined") Spam.cargar(s.id);
    if ((sn.rutas || {}).whmapi1 && typeof BotsIA !== "undefined") BotsIA.cargar(s.id);
  }

  const sinPermiso = (que) => `<div class="vacio">${que}: hace falta entrar como root o agregar los permisos de lectura (abajo).</div>`;
  const horas = s => s < 3600 ? "hace " + Math.max(1, Math.round(s / 60)) + " min" : (s < 172800 ? "hace " + Math.round(s / 3600) + " h" : "hace " + Math.round(s / 86400) + " días");
  const hayNuevo = sn => (sn.llaves || []).some(k => k.nueva) || (sn.accesos || []).some(a => a.nueva) ||
    ((sn.vigilante || {}).accesos || []).some(a => a.nueva);
  const COMO = { "llave": "llave", "contraseña": "contraseña", "certificado": "certificado" };
  const TIPO_VIG = { contrasena: "CON CONTRASEÑA", llave_desconocida: "LLAVE NO AUTORIZADA", cert_fuera: "FUERA DE LUGAR", conexion_nueva: "CONEXIÓN NUEVA" };

  function cajaMantenimiento(sn, d) {
    const serv = sn.servicios === null || sn.servicios === undefined ? '<div class="vacio">No pude leer los servicios (¿el servidor usa systemd?).</div>' :
      `<div class="chips">${sn.servicios.map(x => `<span class="chip ${x.activo ? "ok" : "malo"}" title="${esc(x.unidad)} · ${esc(x.estado)}">${x.activo ? "✓" : "✕"} ${esc(x.nombre)}</span>`).join("")}</div>`;
    // Un servicio deshabilitado (o enmascarado) que sale «failed» está apagado a propósito: no es una falla.
    const apagado = f => f.arranque === "disabled" || f.arranque === "masked";
    const rotos = (sn.servicios_fallidos || []).filter(f => !apagado(f));
    const apagados = (sn.servicios_fallidos || []).filter(apagado);
    const fall = (rotos.length ? `<div class="det-sub">Otros servicios con falla</div><div class="chips">${rotos.map(f =>
      `<span class="chip reg" title="${f.arranque === "enabled" ? "Debería arrancar con el servidor y no está corriendo" : "Falló y no sé si debería arrancar solo"}">${esc(f.unidad)}</span>`).join("")}</div>` : "")
      + (apagados.length ? `<div class="det-sub">Apagados a propósito</div><div class="chips">${apagados.map(f =>
      `<span class="chip" title="Está ${f.arranque === "masked" ? "enmascarado" : "deshabilitado"}: no arranca solo. Algo intentó levantarlo y se cerró; no es una falla">${esc(f.unidad)} · apagado, no se usa</span>`).join("")}</div>` : "");
    const up = sn.actualizaciones, so = d.soporte, rs = sn.respaldos;
    const fila = (n, txt) => `<div><span class="bol" style="--nc:${n === null ? "var(--txt2)" : ncol(n)}"></span> ${txt}</div>`;
    const items = [];
    if (sn.reinicio_pendiente !== null && sn.reinicio_pendiente !== undefined)
      items.push(fila(sn.reinicio_pendiente ? 2 : 0, sn.reinicio_pendiente ? "<b>Reinicio pendiente</b>: el kernel o librerías base se actualizaron" : "Sin reinicio pendiente"));
    if (up) {
      // Con actualización automática, los parches recientes son normales: sólo preocupan si se atoran.
      const atorado = up.auto && up.dias_espera != null && up.dias_espera > 10;
      const nv = up.seguridad ? (up.auto && !atorado ? 1 : 2) : (up.total ? 1 : 0);
      const espera = up.seguridad && up.dias_espera != null ? ` · el más antiguo lleva ${up.dias_espera === 0 ? "menos de un día" : up.dias_espera === 1 ? "1 día" : up.dias_espera + " días"}` : "";
      const auto = up.auto ? `<br><small class="dim">Se actualiza solo: ${esc(up.auto)}${espera}</small>`
        : (up.seguridad ? `<br><small class="dim">No encontré actualización automática: hay que instalarlas a mano (como root)${espera}</small>` : "");
      items.push(fila(nv, `<b>${up.total}</b> ${up.total === 1 ? "actualización disponible" : "actualizaciones disponibles"}${up.seguridad !== null ? `, <b>${up.seguridad}</b> de seguridad` : ""} <small class="dim">(${esc(up.gestor)})</small>${auto}`));
    }
    else if (sn.profunda_ts) items.push(fila(null, "No pude saber si hay actualizaciones"));
    if (so) items.push(fila(so.vencido ? (so.extendido ? 1 : 2) : 0, so.vencido ? (so.extendido
      ? `El sistema terminó su soporte normal en ${so.fin}; recibe parches por <b>soporte extendido</b> (TuxCare)`
      : `<b>El sistema ya no recibe parches de seguridad</b> (fin de soporte ${so.fin})`) : `Sistema con soporte hasta ${so.fin}`));
    if (rs === "sin_permiso") items.push(fila(null, "Respaldos de cPanel: sin permiso para leerlos (ver Seguridad → permisos de lectura)"));
    else if (rs) items.push(fila(rs.activos === false ? 2 : 0, rs.activos === false ? `<b>Respaldos automáticos de cPanel desactivados</b>${rs.destino ? ` (destino ${esc(rs.destino)})` : ""}`
      : `Respaldos de cPanel activos${rs.ultimo ? ` · último: <b>${esc(rs.ultimo)}</b>` : ""}`));
    const prof = sn.profunda_ts ? `<small class="dim">Actualizaciones, respaldos e intentos fallidos se revisan cada hora (última: ${hace(sn.profunda_ts)}).</small>` : "";
    return `<div class="det-sub">Servicios esenciales</div>${serv}${fall}<div class="det-sub">Mantenimiento</div><div class="seg-lista">${items.join("") || "—"}</div>${prof}`;
  }

  function cajaListas(ips) {
    if (!ips || !ips.length) return '<div class="vacio">Aún no sé las IP de este servidor.</div>';
    if (!ips.some(x => x.ts)) return '<div class="vacio">Se revisa unos segundos después de abrir la app y luego cada hora…</div>';
    const nombres = ((ips.find(x => x.listas) || {}).listas || []).map(l => l.nombre);
    const filas = ips.map(x => {
      const ptr = x.ptr ? `${esc(x.ptr)} ${x.ptr_ok ? "✓" : "✕"}` : "sin PTR";
      const celdas = (x.listas || []).map(l => l.estado === "listada"
        ? `<td class="listada" title="${esc(l.motivo || "")}"><a href="${esc(l.url)}" target="_blank" rel="noopener">✕ listada</a></td>`
        : (l.estado === "limpia" ? '<td class="limpia">✓</td>' : '<td class="sin" title="La lista no contestó">?</td>')).join("");
      return `<tr><td><b class="mono">${esc(x.ip)}</b>${x.envio ? ' <small class="dim">envía el correo</small>' : ""}<br><small class="dim">DNS inverso: ${ptr}</small></td>${celdas}</tr>`;
    }).join("");
    const cuando = Math.max(...ips.map(x => x.ts || 0));
    return `<table class="tabla ln-tabla"><thead><tr><th>IP</th>${nombres.map(n => `<th>${esc(n)}</th>`).join("")}</tr></thead><tbody>${filas}</tbody></table>
      <small class="dim">Se revisa desde esta Mac cada hora (última: ${hace(cuando)}). Si una IP aparece listada, te llega una notificación; los correos desde esa IP pueden irse a spam o ser rechazados.</small>`;
  }

  function cajaVigilante(vg) {
    const pw = vg.contrasena_permitida
      ? `<div><span class="bol" style="--nc:${ncol(1)}"></span> El servidor <b>acepta contraseña</b> por SSH${vg.root_por_contrasena ? " (también para root)" : " (root sólo con llave)"}. Los intentos de adivinarla quedan abajo.</div>`
      : `<div><span class="bol" style="--nc:${ncol(0)}"></span> SSH sólo con llave: no acepta contraseñas.</div>`;
    const viejo = vg.edad_s !== null && vg.edad_s > 900 ? `<div><span class="bol" style="--nc:${ncol(2)}"></span> <b>El vigilante no se actualiza</b> desde ${horas(vg.edad_s)}.</div>` : "";
    const filas = vg.accesos.map(a => `<tr${a.tipo !== "normal" && a.tipo_hace_s !== null && a.tipo_hace_s <= 86400 ? ' class="marcada"' : ""}>
        <td><b>${esc(a.quien || "?")}</b>${a.nueva ? `<span class="nueva">${TIPO_VIG[a.tipo] || "NUEVO"}</span>` : ""}</td>
        <td>${esc(a.usuario)}</td><td class="${a.metodo === "contraseña" ? "malo" : "dim"}">${esc(COMO[a.metodo] || a.metodo)}</td>
        <td>${esc(a.ip)}</td><td>${a.sesiones}</td><td class="dim">${horas(a.ultimo_hace_s)}</td></tr>`).join("");
    const tabla = filas ? `<table class="tabla"><thead><tr><th>Quién</th><th>Cuenta</th><th>Cómo</th><th>Desde</th><th>Accesos</th><th>Último</th></tr></thead><tbody>${filas}</tbody></table>`
      : '<div class="vacio">Sin accesos en los últimos 30 días.</div>';
    return `<div class="det-sub">Accesos SSH (30 días) <small class="dim">· vigilante del servidor</small></div>
      <div class="seg-lista">${viejo}${pw}</div>${tabla}
      <small class="dim">Incluye todas las entradas (con o sin terminal). El servidor manda un correo al momento si alguien entra con contraseña, con una llave no autorizada, desde una conexión nueva, o si cambian las llaves.</small>`;
  }

  function cajaFallidosVig(dias) {
    if (!dias || !dias.length) return '<div class="vacio">Sin intentos fallidos registrados.</div>';
    const hoy = dias[0], sem = dias.slice(0, 7).reduce((t, x) => t + x.total, 0);
    const root = (hoy.usuarios || []).find(([u]) => u === "root");
    return `<div class="seg-cifras"><div><b>${hoy.total}</b>intentos fallidos hoy</div><div><b>${hoy.ips ?? "?"}</b>IP distintas</div>
        <div><b>${root ? root[1] : 0}</b>como root</div><div><b>${sem}</b>en 7 días</div></div>
      ${(hoy.top_ips || []).length ? `<div class="kv-mini"><span>Más intentos hoy: ${hoy.top_ips.slice(0, 5).map(([ip, n]) => `${esc(ip)} (${n})`).join(" · ")}</span></div>` : ""}
      ${(hoy.usuarios || []).length ? `<div class="kv-mini"><span>Usuarios probados: ${hoy.usuarios.slice(0, 6).map(([us, n]) => `${esc(us)} (${n})`).join(" · ")}</span></div>` : ""}`;
  }

  function cajaSeguridad(s, sn, d) {
    const u = sn.usuario || {};
    const llaves = (sn.llaves || []).length ? `<table class="tabla"><thead><tr><th>Usuario</th><th>Llave</th><th>Tipo</th><th>Huella</th></tr></thead><tbody>
      ${sn.llaves.map(k => `<tr><td>${esc(k.usuario)}</td><td><b>${esc(k.comentario || "(sin nombre)")}</b>${k.nueva ? '<span class="nueva">NUEVA</span>' : ""}</td>
        <td class="dim">${esc(k.tipo)} ${k.bits}</td><td class="dim" title="${esc(k.huella)}">${esc(k.huella.slice(0, 19))}…</td></tr>`).join("")}</tbody></table>` : '<div class="vacio">No hay llaves autorizadas que este usuario pueda leer.</div>';
    const llRoot = sn.llaves_root === "sin_permiso" ? sinPermiso("Llaves de root")
      : (sn.llaves_root === "vigilante" ? '<small class="dim">Las llaves de root las lee el vigilante del servidor.</small>' : "");
    const vg = sn.vigilante;
    const acc = (sn.accesos || []).length ? `<table class="tabla"><thead><tr><th>Usuario</th><th>IP</th><th>Sesiones</th><th>Última</th></tr></thead><tbody>
      ${sn.accesos.map(a => `<tr><td>${esc(a.usuario)}</td><td><b>${esc(a.ip)}</b>${a.nueva ? '<span class="nueva">IP NUEVA</span>' : ""}</td><td>${a.sesiones}</td><td class="dim">${horas(a.ultimo_hace_s)}</td></tr>`).join("")}</tbody></table>
      <small class="dim">Sólo sesiones con terminal (las de programas como este monitor no quedan registradas).</small>` : '<div class="vacio">Sin accesos con terminal en los últimos 30 días.</div>';
    const fb = sn.fallidos;
    const fall = fb === "sin_permiso" && vg ? cajaFallidosVig(vg.fallidos) : fb === "sin_permiso" ? sinPermiso("Intentos fallidos") : (fb ? `<div class="seg-cifras">
        <div><b>${fb.total}</b>intentos fallidos (24 h)</div><div><b>${fb.ips}</b>IP distintas</div><div><b>${fb.root}</b>como root</div></div>
        ${fb.top_ips.length ? `<div class="kv-mini"><span>Más intentos: ${fb.top_ips.slice(0, 5).map(([ip, n]) => `${esc(ip)} (${n})`).join(" · ")}</span></div>
        <div class="kv-mini"><span>Usuarios probados: ${fb.top_usuarios.slice(0, 6).map(([us, n]) => `${esc(us)} (${n})`).join(" · ")}</span></div>` : ""}` : '<div class="vacio">Se revisa cada hora.</div>');
    const docker = (u.grupos || []).includes("docker") && !u.root ? `<div class="kv-mini"><span>ℹ︎ El usuario <b>${esc(u.nombre)}</b> está en el grupo docker: eso equivale a tener acceso de root. Cuida mucho su llave.</span></div>` : "";
    const faltan = !u.root && (sn.llaves_root === "sin_permiso" || (fb === "sin_permiso" && !vg) || sn.respaldos === "sin_permiso");
    const permisos = faltan && d.permisos ? `<div class="det-sub">Permisos de lectura (opcional)</div>
      <div class="aviso-caja">Para ver lo marcado arriba sin entrar como root, quien administra el servidor puede agregar esta regla.
        Sólo permite <b>leer</b> esos datos con esos comandos exactos. Después marca «Ya agregué los permisos» en <b>Editar</b>.
        ${s.sudo ? "<br><b>Ya está marcado, pero el servidor aún no da el permiso:</b> revisa que la regla esté igual." : ""}</div>
      <pre class="pre sudo">${esc(d.permisos)}</pre>` : "";
    return `<div class="det-sub">Llaves SSH autorizadas</div>${llaves}${llRoot}
      ${vg ? cajaVigilante(vg) : `<div class="det-sub">Accesos exitosos (30 días)</div>${acc}
        <small class="dim">Para ver quién entra, si fue con llave o contraseña, y recibir un correo cuando pase algo raro, instala el vigilante del servidor (ver LEEME → «Vigilante de accesos SSH»).</small>`}
      <div class="det-sub">Intentos fallidos</div>${fall}${docker}${permisos}`;
  }

  function dibujarHist(d) {
    const c = $("#srvHist"); if (!c) return;
    const { g, w, h } = prepCanvas(c, 170);
    const izq = 38, der = 8, arr = 8, abj = 20, W = w - izq - der, H = h - arr - abj;
    const ahora = Date.now() / 1000, t0 = ahora - rangoDet;
    const X = t => izq + ((t - t0) / rangoDet) * W, Y = v => arr + H - Math.max(0, Math.min(100, v)) / 100 * H;
    g.clearRect(0, 0, w, h);
    g.font = "11px -apple-system, sans-serif"; g.fillStyle = "#6b7690"; g.strokeStyle = "rgba(255,255,255,.06)";
    [0, 25, 50, 75, 100].forEach(v => { const y = Y(v); g.beginPath(); g.moveTo(izq, y); g.lineTo(w - der, y); g.stroke(); g.textAlign = "right"; g.fillText(v + "%", izq - 5, y + 4); });
    g.textAlign = "center";
    marcasTiempoRango(t0, ahora).forEach(t => g.fillText(rangoDet > 172800 ? new Date(t * 1000).toLocaleDateString("es-MX", { weekday: "short", day: "numeric" }) : hora(t), X(t), h - 5));
    const series = [["disco", "#5b8cff", v => v], ["ram", "#a78bfa", v => 100 - v], ["swap", "#f472b6", v => v], ["cpu", "#facc15", v => v]];
    const pts = d.historia || [];
    if (!pts.length) { g.textAlign = "center"; g.fillText("El historial se irá llenando con cada revisión.", izq + W / 2, arr + H / 2); return; }
    series.forEach(([k, col, f]) => {
      // Hueco = más de 3 barras o más de 2.5 revisiones sin datos (un servidor revisado cada hora no es un hueco).
      const hueco = Math.max(d.paso * 3, (d.intervalo || 300) * 2.5);
      g.strokeStyle = col; g.fillStyle = col; g.lineWidth = 1.7; g.beginPath(); let pen = false, tp = null;
      const solos = [];
      pts.forEach((p, i) => {
        if (p[k] === null || (tp !== null && p.t - tp > hueco)) pen = false;
        if (p[k] === null) { tp = p.t; return; }
        const x = X(p.t), y = Y(f(p[k]));
        const sig = pts[i + 1];
        if (!pen && !(sig && sig[k] !== null && sig.t - p.t <= hueco)) solos.push([x, y]);   // punto aislado
        pen ? g.lineTo(x, y) : g.moveTo(x, y); pen = true; tp = p.t;
      });
      g.stroke();
      solos.forEach(([x, y]) => { g.beginPath(); g.arc(x, y, 2.2, 0, Math.PI * 2); g.fill(); });
    });
  }
  function marcasTiempoRango(t0, t1) {
    const span = t1 - t0, pasos = [1800, 3600, 7200, 10800, 21600, 43200, 86400];
    const paso = pasos.find(p => span / p <= 7) || 86400, off = new Date().getTimezoneOffset() * 60, out = [];
    for (let t = Math.ceil((t0 - off) / paso) * paso + off; t <= t1; t += paso) out.push(t);
    return out;
  }

  /* ── Editor ──────────────────────────────────────────────────────────── */
  function filaVigilar(v = {}) {
    const div = document.createElement("div");
    div.className = "cfg-fila tres";
    div.innerHTML = `<input data-k="nombre" placeholder="Nombre (ej. Respaldos)" value="${esc(v.nombre || "")}">
      <input data-k="ruta" placeholder="Ruta (ej. ~/backups/diarios)" value="${esc(v.ruta || "")}">
      <input data-k="horas" type="number" min="1" placeholder="horas máx." value="${v.horas ?? 26}" title="Horas máximas sin actualizarse">
      <button type="button" title="Quitar">×</button>`;
    div.querySelector("button").onclick = () => div.remove();
    return div;
  }

  async function abrirEditor(s) {
    editando = s ? s.id : null;
    $("#srvTitulo").textContent = s ? "Editar servidor" : "Agregar servidor";
    $("#srvNombre").value = s?.nombre || "";
    $("#srvHost").value = s?.host || "";
    $("#srvUsuario").value = s?.usuario || "";
    $("#srvPuerto").value = s?.puerto || 22;
    $("#srvLlave").value = s?.llave || "";
    $("#srvIntervalo").value = s?.intervalo || 5;
    $("#srvNotas").value = s?.notas || "";
    $("#srvSudo").checked = !!s?.sudo;
    $("#srvVigilar").innerHTML = "";
    (s?.vigilar || []).forEach(v => $("#srvVigilar").appendChild(filaVigilar(v)));
    $("#btnSrvBorrar").hidden = !s;
    $("#srvPrueba").hidden = true;
    try {
      const r = await api("/api/servidores/llaves");
      $("#srvLlaves").innerHTML = r.llaves.map(k => `<option value="${esc(k)}">`).join("");
      if (!s && r.llaves.length === 1) $("#srvLlave").value = r.llaves[0];
    } catch { }
    $("#dlgSrv").showModal();
    $("#srvNombre").focus();
  }

  function leerEditor() {
    return {
      id: editando, nombre: $("#srvNombre").value.trim(), host: $("#srvHost").value.trim(), usuario: $("#srvUsuario").value.trim(),
      puerto: +$("#srvPuerto").value || 22, llave: $("#srvLlave").value.trim(), intervalo: +$("#srvIntervalo").value || 5,
      notas: $("#srvNotas").value.trim(), sudo: $("#srvSudo").checked,
      vigilar: $$(".cfg-fila", $("#srvVigilar")).map(f => Object.fromEntries($$("input", f).map(i => [i.dataset.k, i.value.trim()]))).filter(v => v.ruta),
    };
  }

  async function probar() {
    const caja = $("#srvPrueba");
    caja.hidden = false; caja.className = "prueba"; caja.textContent = "Conectando…";
    $("#btnSrvProbar").disabled = true;
    try {
      const r = await api("/api/servidores/probar", leerEditor());
      caja.className = "prueba " + (r.ok ? "ok" : "mal");
      caja.innerHTML = r.ok ? `✓ ${esc(r.mensaje)} · <b>${esc(r.host)}</b> · ${esc(r.so || r.kernel)} · Docker: ${esc(r.docker)}` : "✕ " + esc(r.mensaje);
    } catch (e) { caja.className = "prueba mal"; caja.textContent = "✕ " + e.message; }
    finally { $("#btnSrvProbar").disabled = false; }
  }

  async function guardar(ev) {
    ev.preventDefault();
    try {
      const r = await api("/api/servidores/guardar", leerEditor());
      $("#dlgSrv").close();
      toast("Servidor guardado. Revisándolo…", "ok");
      abierto = r.id; store.set("srvAbierto", abierto);
      setTimeout(cargar, 400);
    } catch (e) { toast(e.message, "error", 6000); }
  }

  async function borrar() {
    if (!editando || !confirm("¿Quitar este servidor del monitor? Su historial se conserva en la base local.")) return;
    try { await api("/api/servidores/borrar", { id: editando }); $("#dlgSrv").close(); toast("Servidor quitado", "ok"); cargar(); }
    catch (e) { toast(e.message, "error"); }
  }

  async function verScript(id) {
    try {
      const r = await api("/api/servidores/script?id=" + encodeURIComponent(id || ""));
      $("#scriptTexto").value = r.script; $("#dlgScript").showModal();
    } catch (e) { toast(e.message, "error"); }
  }

  async function exportar() {
    try {
      const r = await api("/api/servidores/exportar");
      const blob = new Blob([JSON.stringify(r, null, 2)], { type: "application/json" });
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob); a.download = "servidores-monitor-de-red.json";
      document.body.appendChild(a); a.click(); a.remove();
      toast("Lista exportada sin llaves ni contraseñas. Quien la importe usará su propia llave.", "ok", 6000);
    } catch (e) { toast(e.message, "error"); }
  }

  async function importar(archivo) {
    try {
      const j = JSON.parse(await archivo.text());
      const r = await api("/api/servidores/importar", j);
      toast(`${r.importados} servidor(es) importados. Edita cada uno para indicar tu llave SSH.`, "ok", 7000);
      cargar();
    } catch (e) { toast("No pude importar: " + e.message, "error", 6000); }
  }

  function enlazar() {
    $("#srvLista").addEventListener("click", e => {
      const b = e.target.closest("[data-acc]"); if (!b) return;
      const id = b.closest(".srv").dataset.id, s = datos.servidores.find(x => x.id === id);
      if (b.dataset.acc === "detalle") { abierto = abierto === id ? null : id; store.set("srvAbierto", abierto); render(); if (abierto) setTimeout(() => $("#srvDetalle").scrollIntoView({ behavior: "smooth", block: "start" }), 120); }
      if (b.dataset.acc === "editar") abrirEditor(s);
      if (b.dataset.acc === "actualizar") actualizar(id);
    });
    $("#srvDetalle").addEventListener("click", e => {
      const r = e.target.closest("#srvRango button");
      if (r) { rangoDet = +r.dataset.s; cargarDetalle(); return; }
      const b = e.target.closest("[data-dacc]"); if (!b) return;
      const s = datos.servidores.find(x => x.id === abierto);
      if (b.dataset.dacc === "script") verScript(abierto);
      if (b.dataset.dacc === "editar") abrirEditor(s);
      if (b.dataset.dacc === "actualizar") actualizar(abierto);
      if (b.dataset.dacc === "reconocer") reconocer(abierto);
      if (b.dataset.dacc === "listas") { api("/api/servidores/listas_revisar", {}).then(() => { toast("Revisando listas negras…", "ok"); setTimeout(cargarDetalle, 6000); }); }
    });
    $("#btnSrvNuevo").onclick = () => abrirEditor(null);
    $("#btnVigilarAdd").onclick = () => $("#srvVigilar").appendChild(filaVigilar({}));
    $("#btnSrvProbar").onclick = probar;
    $("#btnSrvBorrar").onclick = borrar;
    $("#frmSrv").addEventListener("submit", e => { if (e.submitter && e.submitter.value === "cancel") return; guardar(e); });
    $("#scriptCerrar").onclick = () => $("#dlgScript").close();
    $("#btnSrvExportar").onclick = exportar;
    $("#btnSrvImportar").onclick = () => $("#srvArchivo").click();
    $("#srvArchivo").onchange = e => { const f = e.target.files[0]; if (f) importar(f); e.target.value = ""; };
  }

  async function reconocer(id) {
    if (!confirm("¿Reconoces todas las llaves y las IP marcadas como nuevas? Dejarán de avisar.")) return;
    try { await api("/api/servidores/reconocer", { id }); toast("Listo: ya no se avisará de esas llaves e IP.", "ok"); cargar(); }
    catch (e) { toast(e.message, "error"); }
  }

  async function actualizar(id) {
    try { await api("/api/servidores/actualizar", { id }); toast("Revisando el servidor…"); setTimeout(cargar, 600); setTimeout(cargar, 4000); }
    catch (e) { toast(e.message, "error"); }
  }

  enlazar();
  cargar();
  return {
    nuevo: () => abrirEditor(null),
    activar() { cargar(); clearInterval(timer); timer = setInterval(cargar, 6000); },
    desactivar() { clearInterval(timer); timer = setInterval(cargar, 60000); },
    redibujar() { if (abierto) cargarDetalle(); },
  };
})();

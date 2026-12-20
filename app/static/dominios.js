/* Monitor de Red — pestaña Dominios (usa los ayudantes de app.js: $, $$, esc, api, toast, NIV, ncol, hace…) */
"use strict";

const Dom = (() => {
  let datos = { dominios: [], servidores: [] };
  let timer = null;
  let abierto = null;           // dominio del diálogo de detalle

  const MESES = ["ene", "feb", "mar", "abr", "may", "jun", "jul", "ago", "sep", "oct", "nov", "dic"];
  const fecha = iso => { if (!iso) return "—"; const [a, m, d] = iso.split("-"); return `${+d} ${MESES[+m - 1]} ${a}`; };
  const dias = n => n === null || n === undefined ? "" : n < 0 ? `venció hace ${-n} días` : n === 0 ? "vence hoy" : n === 1 ? "mañana" : `en ${n} días`;
  const nivDias = (n, rojo, amarillo) => n === null || n === undefined ? null : n <= rojo ? 3 : n <= amarillo ? 2 : n <= amarillo * 1.5 ? 1 : 0;

  let abrirAlCargar = location.hash.startsWith("#dominios-") ? decodeURIComponent(location.hash.slice(10)) : null;
  async function cargar() {
    try {
      datos = await api("/api/dominios"); render();
      if (abrirAlCargar && !$("#vistaDom").hidden) { const d = abrirAlCargar; abrirAlCargar = null; detalle(d); }
    } catch (e) { /* el indicador "en vivo" ya avisa */ }
  }

  // Valor del semáforo de cada columna
  function colRegistro(d) {
    const r = d.registro || {};
    if (r.vence) return { n: nivDias(r.dias, 30, 60), t: dias(r.dias), s: fecha(r.vence) };
    if (r.libre) return { n: 3, t: "no registrado", s: "¿libre o mal escrito?" };
    if (r.error) return { n: null, t: "sin dato", s: r.error };
    return { n: null, t: "consultando…", s: "" };
  }
  function colSsl(d) {
    const s = d.ssl || {};
    if (!s.ts) return { n: null, t: "consultando…", s: "" };
    if (!s.valido) return { n: (d.web || {}).solo_http ? 2 : 3, t: s.error && s.error.includes("443") ? "sin HTTPS" : "no válido", s: s.error || "" };
    return { n: nivDias(s.dias, 7, 20), t: dias(s.dias), s: s.emisor || "" };
  }
  function colWeb(d) {
    const w = d.web || {};
    if (!w.ts) return { n: null, t: "consultando…", s: "" };
    if (!w.codigo) return { n: (w.fallos || 0) >= 2 ? 3 : 2, t: "no responde", s: w.error || "" };
    if (w.codigo >= 500) return { n: 3, t: "error " + w.codigo, s: "falla del servidor" };
    if (w.codigo >= 400) return { n: 2, t: "error " + w.codigo, s: "" };
    return { n: w.tiempo > 3 ? 1 : 0, t: w.redirige ? "redirige" : "en línea", s: w.redirige ? "→ " + w.redirige : (w.tiempo ? w.tiempo.toFixed(1) + " s" : "") };
  }

  function colCorreo(d) {
    const co = d.correo || {};
    if (!co.ts) return { n: null, t: "consultando…", s: "" };
    const al = (d.alertas || []).filter(a => a.clave === "correo");
    const n = al.length ? Math.max(...al.map(a => a.nivel)) : 0;
    if (!(co.mx || []).length && !(co.spf || []).length) return { n: null, t: "sin correo", s: "no tiene MX ni SPF" };
    const env = co.envio ? (co.envio.resultado === "pass" ? "SPF ✓" : "SPF ✕ " + co.envio.resultado) : ((co.spf || []).length ? "SPF ✓" : "sin SPF");
    return { n: n >= 2 ? n : (n === 1 ? 1 : 0), t: co.politica ? "DMARC " + co.politica : "sin DMARC", s: env + (co.dkim ? " · DKIM ✓" : "") };
  }

  function celda(c, titulo) {
    return `<div class="dc" style="--nc:${ncol(c.n)}"><span class="dc-t">${titulo}</span>
      <b>${esc(c.t)}</b><small title="${esc(c.s)}">${esc(c.s)}</small></div>`;
  }

  function filaHtml(d) {
    const dn = d.dns || {};
    const srv = dn.servidor ? `<b>${esc(dn.servidor)}</b>` : `<b class="mono">${esc((dn.ips || [])[0] || "—")}</b>`;
    const alertas = (d.alertas || []).filter(a => a.nivel >= 2);
    return `<article class="dom${d.corriendo ? " corriendo" : ""}" data-d="${esc(d.dominio)}" style="--nc:${ncol(d.nivel >= 0 ? d.nivel : null)}">
      <div class="dom-nom"><span class="bol"></span><div><b>${esc(d.dominio)}</b>
        <small>${esc(d.nota || (d.registro || {}).registrador || "")}</small></div></div>
      ${celda(colRegistro(d), "Dominio")}
      ${celda(colSsl(d), "SSL")}
      ${celda(colWeb(d), "Sitio")}
      ${celda(colCorreo(d), "Correo")}
      <div class="dc dc-srv"><span class="dc-t">Apunta a</span>${srv}<small>${dn.servidor ? esc((dn.ips || [])[0] || "") : ""}</small></div>
      ${alertas.length ? `<ul class="dom-alertas">${alertas.map(a => `<li style="--nc:${ncol(a.nivel)}">${esc(a.texto)}</li>`).join("")}</ul>` : ""}
    </article>`;
  }

  function render() {
    const lst = datos.dominios || [];
    // punto de la pestaña
    const peor = Math.max(-1, ...lst.map(d => d.nivel));
    $("#pdDom").style.setProperty("--nc", peor < 2 ? "transparent" : ncol(peor));
    if ($("#vistaDom").hidden) return;

    if (!lst.length) {
      $("#domResumen").innerHTML = "";
      $("#domBarra").hidden = true;
      $("#domLista").innerHTML = `<div class="vacio-grande"><div style="font-size:34px">🌐</div><h3>Aún no vigilas ningún dominio</h3>
        <p>Pega tu lista de dominios o tráelos de uno de tus servidores. La app te avisará antes de que venza un dominio o un
          certificado SSL, y si un sitio deja de responder.</p>
        <button class="btn primario" data-acc="agregar">+ Agregar dominios</button>
        ${datos.servidores.length ? ` <button class="btn" data-acc="importar">Importar de un servidor</button>` : ""}</div>`;
      return;
    }
    $("#domBarra").hidden = false;

    // resumen
    const cuenta = f => lst.filter(f).length;
    const porVencer = cuenta(d => (d.registro || {}).dias !== null && (d.registro || {}).dias !== undefined && d.registro.dias <= 60);
    const sslMal = cuenta(d => { const c = colSsl(d); return c.n >= 2; });
    const caidos = cuenta(d => colWeb(d).n === 3);
    const conAlerta = cuenta(d => d.nivel >= 2);
    const tile = (n, t, nivel, filtro) => `<button class="dom-tile" data-filtro="${filtro}" style="--nc:${ncol(n ? nivel : 0)}"><b>${n}</b><span>${t}</span></button>`;
    $("#domResumen").innerHTML = `<div class="dom-tile neutro" data-filtro="todos"><b>${lst.length}</b><span>dominios</span></div>` +
      tile(conAlerta, "con alertas", 3, "alertas") + tile(porVencer, "vencen en ≤ 60 días", 2, "vencen") +
      tile(sslMal, "SSL con problemas", 3, "alertas") + tile(caidos, "sitios caídos", 3, "caidos");

    // filtro y orden
    const q = $("#domBuscar").value.trim().toLowerCase();
    const f = $("#domFiltro").value;
    let vis = lst.filter(d => {
      if (f === "alertas" && d.nivel < 2) return false;
      if (f === "vencen" && !(((d.registro || {}).dias ?? 999) <= 90 || ((d.ssl || {}).dias ?? 999) <= 20)) return false;
      if (f === "caidos" && colWeb(d).n !== 3) return false;
      if (f === "redirigen" && !(d.web || {}).redirige) return false;
      if (!q) return true;
      return [d.dominio, d.nota, (d.registro || {}).registrador, (d.web || {}).redirige, (d.dns || {}).servidor, ...((d.dns || {}).ips || [])]
        .some(x => x && String(x).toLowerCase().includes(q));
    });
    const vence = d => (d.registro || {}).dias ?? 9999;
    vis.sort((a, b) => (b.nivel - a.nivel) || (vence(a) - vence(b)) || a.dominio.localeCompare(b.dominio));
    $("#domLista").innerHTML = vis.length ? vis.map(filaHtml).join("") : `<div class="vacio">Nada coincide con el filtro.</div>`;
    if (abierto && $("#dlgDom").open) detalle(abierto, true);
  }

  // ── Detalle ──
  function kv(filas) {
    return `<div class="kv">${filas.filter(f => f[1]).map(([k, v]) => `<div class="kv-k">${k}</div><div class="kv-v">${v}</div>`).join("")}</div>`;
  }
  function detalle(dom, refrescar) {
    const d = (datos.dominios || []).find(x => x.dominio === dom);
    if (!d) return;
    abierto = dom;
    const r = d.registro || {}, s = d.ssl || {}, w = d.web || {}, dn = d.dns || {};
    const base = d.dns_base || [];
    const cambioDns = dn.ips && base.length && dn.ips.join() !== [...base].sort().join();
    const co = d.correo || {};
    const cambioCorreo = (d.alertas || []).some(a => a.clave === "correo" && a.texto.startsWith("Cambió"));
    const RES = { pass: "✓ autorizada", softfail: "✕ softfail (no autorizada)", fail: "✕ fail (rechazada)", neutral: "✕ neutral (sin autorizar)", none: "✕ sin SPF", permerror: "✕ error en el SPF" };
    const txtLista = l => (l || []).length ? l.map(x => `<div class="correo-txt">${esc(x)}</div>`).join("") : "";
    $("#domDetTit").textContent = dom;
    const notaPrevia = refrescar ? $("#domDetNota")?.value : null;
    $("#domDetCuerpo").innerHTML = `
      ${(d.alertas || []).length ? `<ul class="dom-alertas grande">${d.alertas.map(a => `<li style="--nc:${ncol(a.nivel)}">${esc(a.texto)}</li>`).join("")}</ul>`
        : `<div class="prueba ok">✓ Todo en orden.</div>`}
      <div class="det-grid">
        <div class="det-box"><div class="det-tit">Registro del dominio</div>${kv([
          ["Dominio", r.dominio && r.dominio !== dom ? esc(r.dominio) + ' <span class="dim">(se revisa el dominio principal)</span>' : ""],
          ["Vence", r.vence ? `<b>${fecha(r.vence)}</b> · ${dias(r.dias)}` : esc(r.error || "consultando…")],
          ["Registrador", esc(r.registrador || "")], ["Registrado desde", r.creado ? fecha(r.creado) : ""],
          ["Fuente", esc(r.fuente || "")], ["Último aviso de error", esc(r.error_ultimo || "")],
          ["Consultado", r.ts ? hace(r.ts) : ""]])}</div>
        <div class="det-box"><div class="det-tit">Certificado SSL</div>${kv([
          ["Estado", s.ts ? (s.valido ? "✓ válido" : "✕ " + esc(s.error || "no válido")) : "consultando…"],
          ["Vence", s.vence ? `<b>${fecha(s.vence)}</b> · ${dias(s.dias)}` : ""], ["Emisor", esc(s.emisor || "")],
          ["Consultado", s.ts ? hace(s.ts) : ""]])}</div>
        <div class="det-box"><div class="det-tit">Sitio</div>${kv([
          ["Responde", w.ts ? (w.codigo ? `código ${w.codigo}${w.solo_http ? " (sólo por http, sin HTTPS)" : ""}` : "✕ " + esc(w.error || "no")) : "consultando…"],
          ["Termina en", w.final ? `<span class="mono">${esc(w.final)}</span>` : ""],
          ["Tiempo", w.tiempo ? w.tiempo.toFixed(2) + " s" : ""], ["Revisado", w.ts ? hace(w.ts) : ""]])}</div>
        <div class="det-box"><div class="det-tit">DNS</div>${kv([
          ["Apunta a", (dn.ips || []).length ? `<span class="mono">${esc(dn.ips.join(", "))}</span>${dn.servidor ? ` · <b>${esc(dn.servidor)}</b>` : ""}` : esc(dn.error || "")],
          ["Esperado", base.length ? `<span class="mono">${esc(base.join(", "))}</span>` : ""],
          ["Nameservers", esc((dn.ns || []).join(", "))]])}
          ${cambioDns ? `<button type="button" class="btn chico" id="btnDomAceptarDns">Es correcto: aceptar la IP nueva</button>` : ""}</div>
        <div class="det-box ancho"><div class="det-tit">Correo</div>${co.ts ? kv([
          ["MX (recibe)", (co.mx || []).length ? `<span class="mono">${esc(co.mx.join(" · "))}</span>` : "sin MX: este dominio no recibe correo"],
          ["SPF", txtLista(co.spf) || "sin SPF"],
          ["IP que envía", co.envio ? `<span class="mono">${esc(co.envio.ip)}</span> (${esc(co.envio.servidor)}) · ${RES[co.envio.resultado] || esc(co.envio.resultado)}` : ""],
          ["Consultas SPF", co.spf_consultas !== undefined ? `${co.spf_consultas} de 10 permitidas` : ""],
          ["DMARC", txtLista(co.dmarc) || "sin DMARC"],
          ["DKIM", co.dkim ? "✓ publicado (selector default)" : "no encontrado con el selector default"],
          ["Revisado", hace(co.ts)]]) : '<div class="vacio">consultando…</div>'}
          ${cambioCorreo ? `<button type="button" class="btn chico" id="btnDomAceptarCorreo">Es correcto: aceptar los registros de correo nuevos</button>` : ""}</div>
      </div>
      <label class="campo"><span>Nota</span><input id="domDetNota" maxlength="120" value="${esc(notaPrevia ?? d.nota ?? "")}" placeholder="Ej. cliente, dónde se renueva, quién lo paga…"></label>`;
    const nota = $("#domDetNota");
    nota.onchange = async () => { try { await api("/api/dominios/editar", { dominio: dom, nota: nota.value }); cargar(); } catch (e) { toast(e.message, "error"); } };
    const acc = $("#btnDomAceptarDns");
    if (acc) acc.onclick = async () => { await api("/api/dominios/editar", { dominio: dom, aceptar_dns: true }); toast("IP aceptada", "ok"); cargar(); };
    const accC = $("#btnDomAceptarCorreo");
    if (accC) accC.onclick = async () => { await api("/api/dominios/editar", { dominio: dom, aceptar_correo: true }); toast("Registros de correo aceptados", "ok"); cargar(); };
    if (!refrescar) $("#dlgDom").showModal();
  }

  // ── Agregar ──
  function abrirAgregar() {
    $("#domTexto").value = ""; $("#domNota").value = ""; $("#domAgregarRes").hidden = true;
    $("#dlgDomAgregar").showModal();
    setTimeout(() => $("#domTexto").focus(), 50);
  }
  async function agregar(ev) {
    ev.preventDefault();
    const res = $("#domAgregarRes");
    try {
      const r = await api("/api/dominios/agregar", { texto: $("#domTexto").value, nota: $("#domNota").value });
      const partes = [];
      if (r.agregados.length) partes.push(`✓ ${r.agregados.length} agregado${r.agregados.length > 1 ? "s" : ""}`);
      if (r.repetidos.length) partes.push(`${r.repetidos.length} ya estaba${r.repetidos.length > 1 ? "n" : ""} en la lista`);
      if (r.malos.length) partes.push(`no reconocí: ${r.malos.slice(0, 6).join(", ")}${r.malos.length > 6 ? "…" : ""}`);
      if (!r.malos.length && r.agregados.length) {
        $("#dlgDomAgregar").close();
        toast(partes.join(" · ") + ". Revisándolos…", "ok");
      } else {
        res.hidden = false; res.className = "prueba " + (r.malos.length ? "mal" : "ok"); res.textContent = partes.join(" · ") || "No había nada que agregar.";
        $("#domTexto").value = r.malos.join("\n");
      }
      cargar(); setTimeout(cargar, 3000);
    } catch (e) { res.hidden = false; res.className = "prueba mal"; res.textContent = e.message; }
  }

  // ── Importar ──
  function abrirImportar() {
    const sel = $("#domImpServidor");
    sel.innerHTML = datos.servidores.map(s => `<option value="${esc(s.id)}">${esc(s.nombre)}</option>`).join("");
    $("#domImpLista").innerHTML = ""; $("#btnDomImpOk").disabled = true; $("#btnDomImpTodos").hidden = true;
    const est = $("#domImpEstado");
    if (!datos.servidores.length) {
      est.hidden = false; est.className = "prueba mal";
      est.innerHTML = "Primero agrega tu servidor en la pestaña <b>Servidores</b> (sólo hace falta su host, usuario y llave SSH).";
      $("#btnDomImpBuscar").disabled = true;
    } else { est.hidden = true; $("#btnDomImpBuscar").disabled = false; }
    marcarAuto();
    $("#dlgDomImportar").showModal();
  }
  function marcarAuto() {
    const sid = $("#domImpServidor").value, caja = $("#domImpAuto");
    caja.disabled = !sid;
    caja.checked = !!sid && (datos.auto_importar || []).includes(sid);
  }
  async function cambiarAuto() {
    const sid = $("#domImpServidor").value, caja = $("#domImpAuto");
    if (!sid) return;
    try {
      const r = await api("/api/dominios/auto_importar", { servidor: sid, activo: caja.checked });
      datos.auto_importar = r.auto_importar || [];
      const nombre = ($("#domImpServidor").selectedOptions[0] || {}).textContent || "";
      toast(caja.checked ? `✓ Al abrir la app se agregarán solos los dominios nuevos de ${nombre}.` : `Ya no se importará solo de ${nombre}.`, "ok");
    } catch (e) { caja.checked = !caja.checked; toast(e.message, "error"); }
  }
  async function buscarEnServidor() {
    const est = $("#domImpEstado");
    est.hidden = false; est.className = "prueba"; est.textContent = "Conectando al servidor…";
    $("#btnDomImpBuscar").disabled = true;
    try {
      const r = await api("/api/dominios/importar", { servidor: $("#domImpServidor").value });
      const c = r.candidatos || [];
      if (!c.length) { est.className = "prueba mal"; est.textContent = r.aviso || "No encontré dominios."; return; }
      const nuevos = c.filter(x => !x.ya).length;
      est.className = "prueba ok";
      est.textContent = `Encontré ${c.length} dominios (desde ${r.origen}). ${nuevos ? `${nuevos} no están en tu lista.` : "Ya tienes todos."}`;
      $("#domImpLista").innerHTML = c.map(x => `<label class="dom-imp${x.ya ? " ya" : ""}"><input type="checkbox" value="${esc(x.dominio)}"
        ${x.ya ? "disabled" : "checked"}> <span>${esc(x.dominio)}</span>${x.ya ? '<small>ya está</small>' : ""}</label>`).join("");
      $("#btnDomImpTodos").hidden = !nuevos;
      actualizarBotonImportar();
    } catch (e) { est.className = "prueba mal"; est.textContent = e.message; }
    finally { $("#btnDomImpBuscar").disabled = false; }
  }
  function actualizarBotonImportar() {
    const n = $$("#domImpLista input:checked:not(:disabled)").length;
    $("#btnDomImpOk").disabled = !n;
    $("#btnDomImpOk").textContent = n ? `Agregar ${n} dominio${n > 1 ? "s" : ""}` : "Agregar seleccionados";
  }
  async function importarSeleccion(ev) {
    ev.preventDefault();
    const sel = $$("#domImpLista input:checked:not(:disabled)").map(i => i.value);
    const nombre = ($("#domImpServidor").selectedOptions[0] || {}).textContent || "";
    try {
      const r = await api("/api/dominios/agregar", { texto: sel.join("\n"), nota: "" });
      $("#dlgDomImportar").close();
      toast(`✓ ${r.agregados.length} dominios de ${nombre} agregados. Revisándolos…`, "ok");
      cargar(); setTimeout(cargar, 3000);
    } catch (e) { toast(e.message, "error"); }
  }

  function enlazar() {
    $("#btnDomAgregar").onclick = abrirAgregar;
    $("#btnDomImportar").onclick = abrirImportar;
    $("#btnDomRevisar").onclick = async () => { await api("/api/dominios/revisar", {}); toast("Revisando todos los dominios…"); setTimeout(cargar, 2000); };
    $("#frmDomAgregar").addEventListener("submit", e => { if (e.submitter && e.submitter.value === "cancel") return; agregar(e); });
    $("#frmDomImportar").addEventListener("submit", e => { if (e.submitter && e.submitter.value === "cancel") return; importarSeleccion(e); });
    $("#btnDomImpBuscar").onclick = buscarEnServidor;
    $("#domImpServidor").addEventListener("change", marcarAuto);
    $("#domImpAuto").addEventListener("change", cambiarAuto);
    $("#domImpLista").addEventListener("change", actualizarBotonImportar);
    $("#btnDomImpTodos").onclick = () => { $$("#domImpLista input:not(:disabled)").forEach(i => { i.checked = true; }); actualizarBotonImportar(); };
    $("#domBuscar").addEventListener("input", render);
    $("#domFiltro").value = store.get("domFiltro", "todos");
    $("#domFiltro").addEventListener("change", () => { store.set("domFiltro", $("#domFiltro").value); render(); });
    $("#domResumen").addEventListener("click", e => {
      const t = e.target.closest("[data-filtro]"); if (!t) return;
      $("#domFiltro").value = t.dataset.filtro; store.set("domFiltro", t.dataset.filtro); render();
    });
    $("#domLista").addEventListener("click", e => {
      const b = e.target.closest("[data-acc]");
      if (b) { b.dataset.acc === "agregar" ? abrirAgregar() : abrirImportar(); return; }
      const f = e.target.closest(".dom"); if (f) detalle(f.dataset.d);
    });
    $("#dlgDom").addEventListener("close", () => { abierto = null; });
    $("#btnDomRevisarUno").onclick = async () => { await api("/api/dominios/revisar", { dominio: abierto }); toast("Revisando " + abierto + "…"); setTimeout(cargar, 2500); setTimeout(cargar, 8000); };
    $("#btnDomBorrar").onclick = async () => {
      if (!confirm(`¿Quitar ${abierto} de la lista? Sólo deja de vigilarse; no le pasa nada al dominio.`)) return;
      await api("/api/dominios/borrar", { dominio: abierto }); $("#dlgDom").close(); toast("Dominio quitado de la lista", "ok"); cargar();
    };
  }

  enlazar();
  cargar();
  return {
    activar() { cargar(); clearInterval(timer); timer = setInterval(cargar, 5000); },
    desactivar() { clearInterval(timer); timer = setInterval(cargar, 60000); },
  };
})();

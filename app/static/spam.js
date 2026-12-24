/* Monitor de Red — dominios bloqueados por spam, dentro del detalle de un servidor (usa $, esc, api, toast, hace, fechaHora de app.js) */
"use strict";

const Spam = (() => {
  let sid = null;
  let v = null;
  let candidatos = [];

  const caja = () => $("#spamCuerpo");

  async function cargar(id) {
    const mismo = sid === id;
    sid = id;
    if (!caja()) return;
    if (mismo && v) pintar();          // al refrescar el detalle, pintar al instante lo que ya teníamos
    try { v = await api("/api/spam?id=" + encodeURIComponent(id)); pintar(); }
    catch (e) { caja().innerHTML = `<div class="vacio">${esc(e.message)}</div>`; }
  }

  function pintar() {
    if (!caja() || !v) return;
    const p = v.pendientes || { agregar: [], quitar: [] };
    const nuevos = new Set(p.agregar);
    const leida = v.ts ? `leída ${hace(v.ts)}` : "aún no la leo";
    const estado = v.remota === null || v.remota === undefined
      ? `<span class="dim">Todavía no leo la lista del servidor.</span>`
      : `<span>El servidor bloquea <b>${v.remota.length}</b> ${v.remota.length === 1 ? "dominio" : "dominios"} · <span class="dim">${leida}</span></span>`;
    const err = v.error ? `<div class="spam-err">${esc(v.error)}</div>` : "";
    const regla = v.sin_permiso && v.regla ? `<div class="det-sub">Permiso necesario (una sola vez)</div>
      <div class="spam-quitar">Pega esta regla en el servidor como root. Sólo deja <b>listar, bloquear y desbloquear</b> dominios en WHM; nada más.</div>
      <pre class="pre sudo">${esc(v.regla)}</pre>` : "";
    const chips = v.local.length ? v.local.map(d => `<span class="chip spam-chip${nuevos.has(d) ? " nuevo" : ""}" title="${nuevos.has(d) ? "Falta subirlo al servidor" : "Ya bloqueado en el servidor"}">${esc(d)}<button type="button" data-quitar="${esc(d)}" aria-label="Quitar ${esc(d)}">×</button></span>`).join("")
      : `<span class="dim">La lista está vacía.</span>`;
    const quitados = p.quitar.length ? `<div class="spam-quitar">Se van a <b>desbloquear</b>: ${p.quitar.map(esc).join(", ")}</div>` : "";
    const hayCambios = p.agregar.length || p.quitar.length;
    const barra = hayCambios ? `<div class="spam-pend">
        <span><b>Cambios sin subir:</b> ${p.agregar.length ? `+${p.agregar.length} por bloquear` : ""}${p.agregar.length && p.quitar.length ? " · " : ""}${p.quitar.length ? `−${p.quitar.length} por desbloquear` : ""}</span>
        <span class="spacer"></span>
        <button type="button" class="btn sutil chico" data-sacc="descartar">Descartar</button>
        <button type="button" class="btn primario chico" data-sacc="subir">Subir al servidor</button></div>` : "";
    const bit = (v.bitacora || []).length ? `<details class="spam-bit"><summary>Bitácora de cambios (${v.bitacora.length})</summary><ul>${v.bitacora.map(b =>
      `<li><span class="dim">${fechaHora(b.ts)}</span> ${b.accion === "bloquear" ? "Bloqueó" : "Desbloqueó"} ${b.dominios.map(esc).join(", ")}${b.resultado === "ok" ? "" : ` <span class="spam-errtxt">(${esc(b.resultado)})</span>`}</li>`).join("")}</ul></details>` : "";
    caja().innerHTML = `
      <div class="spam-top">${estado}<span class="spacer"></span>
        <button type="button" class="btn sutil chico" data-sacc="leer">Leer del servidor</button>
        <button type="button" class="btn chico" data-sacc="agregar">+ Agregar dominios</button></div>
      ${err}${barra}${quitados}
      <div class="chips spam-chips">${chips}</div>
      ${regla}${bit}`;
  }

  async function accion(a) {
    try {
      if (a === "leer") { toast("Leyendo la lista del servidor…"); v = await api("/api/spam/leer", { id: sid }); toast("Lista leída", "ok"); }
      if (a === "agregar") return abrir();
      if (a === "descartar") v = await api("/api/spam/descartar", { id: sid });
      if (a === "subir") {
        const p = v.pendientes;
        const txt = [p.agregar.length ? `Bloquear ${p.agregar.length}: ${p.agregar.join(", ")}` : "", p.quitar.length ? `Desbloquear ${p.quitar.length}: ${p.quitar.join(", ")}` : ""].filter(Boolean).join("\n\n");
        if (!confirm(`¿Subir estos cambios al servidor?\n\n${txt}\n\nEl servidor rechazará los correos cuyo remitente sea de esos dominios.`)) return;
        toast("Subiendo al servidor…");
        v = await api("/api/spam/subir", { id: sid });
        toast(`Listo: ${v.hecho.agregados.length} bloqueados, ${v.hecho.quitados.length} desbloqueados`, "ok", 6000);
      }
    } catch (e) { toast(e.message, "error", 7000); await cargar(sid); return; }
    pintar();
  }

  async function quitar(d) {
    try { v = await api("/api/spam/editar", { id: sid, quitar: [d] }); pintar(); } catch (e) { toast(e.message, "error"); }
  }

  function abrir() {
    $("#spamTexto").value = "";
    $("#spamCands").innerHTML = "";
    $("#spamIp").textContent = "";
    candidatos = [];
    $("#btnSpamAgregar").disabled = true;
    $("#dlgSpam").showModal();
    $("#spamTexto").focus();
  }

  async function analizar() {
    const texto = $("#spamTexto").value;
    if (!texto.trim()) return;
    let r;
    if (texto.includes(":") || texto.includes("@")) r = await api("/api/spam/analizar", { texto });
    else r = await api("/api/spam/analizar", { texto: texto.trim() + "\n" });
    candidatos = r.dominios;
    $("#spamIp").innerHTML = r.ip ? `IP que entregó el correo: <b>${esc(r.ip)}</b> <span class="dim">(informativo: el filtro de WHM es por dominio)</span>` : "";
    $("#spamCands").innerHTML = candidatos.length ? candidatos.map((c, i) => `
      <label class="spam-cand${c.rechazo ? " no" : ""}"><input type="checkbox" data-i="${i}" ${c.rechazo ? "disabled" : "checked"}>
        <b>${esc(c.dominio)}</b> <small class="dim">${esc(c.de)}</small>${c.rechazo ? ` <small class="spam-errtxt">· no se puede: ${esc(c.rechazo)}</small>` : ""}</label>`).join("")
      : `<p class="dim">No encontré dominios. Pega el encabezado completo del correo (en Mail: Visualización → Mensaje → Todos los encabezados) o una lista, un dominio por línea.</p>`;
    $("#btnSpamAgregar").disabled = !candidatos.some(c => !c.rechazo);
  }

  async function agregar() {
    const elegidos = [...$("#spamCands").querySelectorAll("input:checked")].map(x => candidatos[+x.dataset.i].dominio);
    if (!elegidos.length) return;
    try {
      v = await api("/api/spam/editar", { id: sid, agregar: elegidos });
      $("#dlgSpam").close(); pintar();
      toast(`${v.agregados.length} agregados a la lista. Falta «Subir al servidor».`, "ok", 6000);
      if (v.rechazados.length) toast("No agregué: " + v.rechazados.map(r => `${r.dominio} (${r.motivo})`).join("; "), "aviso", 8000);
    } catch (e) { toast(e.message, "error"); }
  }

  function enlazar() {
    document.addEventListener("click", e => {
      if (!e.target.closest("#spamCuerpo")) return;
      const b = e.target.closest("[data-sacc]");
      if (b) { accion(b.dataset.sacc); return; }
      const q = e.target.closest("[data-quitar]");
      if (q) quitar(q.dataset.quitar);
    });
    $("#btnSpamAnalizar").onclick = analizar;
    $("#btnSpamAgregar").onclick = agregar;
    let t = null;
    $("#spamTexto").addEventListener("input", () => { clearTimeout(t); t = setTimeout(analizar, 500); });
  }

  enlazar();
  return { cargar };
})();

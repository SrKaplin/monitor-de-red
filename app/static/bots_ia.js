/* Monitor de Red — robots de IA en los sitios de un servidor, dentro del detalle de un servidor (usa $, esc, api, hace de app.js) */
"use strict";

const BotsIA = (() => {
  let sid = null, v = null, abiertos = new Set(), soloPrincipales = true, espera = null;
  const caja = () => $("#botsIACuerpo");
  const num = n => (n || 0).toLocaleString("es-MX");
  const dia = f => new Date(f + "T12:00:00Z").toLocaleDateString("es-MX", { day: "numeric", month: "short", timeZone: "UTC" });
  const TIPO = {
    usuario: ["Por encargo", "Alguien le preguntó a una IA (ChatGPT, Claude, Perplexity…) y la IA abrió la página para responderle."],
    busqueda: ["Buscadores IA", "Índices de las IA para encontrar y citar páginas (OAI-SearchBot, PerplexityBot, Applebot…)."],
    entrenamiento: ["Entrenamiento", "Recolectores que copian páginas para entrenar modelos (GPTBot, ClaudeBot, Meta, Amazon…)."],
    buscador: ["Google + Bing", "Los buscadores de siempre, como referencia: ChatGPT y Copilot buscan mucho en Bing."],
  };
  const FICHAS_IA = ["GPTBot", "OAI-SearchBot", "ChatGPT-User", "ClaudeBot", "Claude-User", "Claude-SearchBot", "PerplexityBot",
    "Perplexity-User", "Google-Extended", "Applebot-Extended", "meta-externalagent", "Amazonbot", "Bytespider", "CCBot"];

  async function cargar(id) {
    const mismo = sid === id;
    sid = id;
    if (!caja()) return;
    if (mismo && v) pintar();
    try {
      v = await api("/api/bots_ia?id=" + encodeURIComponent(id));
      pintar();
      clearTimeout(espera);
      if (v.leyendo || !v.leido) espera = setTimeout(() => { if (sid === id && caja()) cargar(id); }, 4000);
    } catch (e) { caja().innerHTML = `<div class="vacio">${esc(e.message)}</div>`; }
  }

  const sumaRef = s => Object.values((s.ultimos || {}).ref || {}).reduce((a, b) => a + b, 0);
  const bloqueados = rev => !rev || !rev.reglas ? [] : FICHAS_IA.filter(f => rev.reglas[f] === "bloqueado");

  function serieTotal(r) {
    const m = {};
    Object.values(r.sitios || {}).forEach(s => (s.serie || []).forEach(d => {
      const x = m[d.f] || (m[d.f] = { f: d.f, usuario: 0, ref: 0 });
      x.usuario += d.usuario || 0; x.ref += d.ref || 0;
    }));
    return Object.values(m).sort((a, b) => a.f.localeCompare(b.f));
  }
  function grafica(serie) {
    if (!serie.length) return `<div class="dim">Sin datos.</div>`;
    const W = 900, H = 90, ancho = W / serie.length;
    const max = Math.max(1, ...serie.map(d => d.usuario + d.ref));
    let h = "";
    serie.forEach((d, i) => {
      let y = H;
      [["usuario", "ia-b-usuario", "IA por encargo"], ["ref", "ia-b-ref", "personas desde IA"]].forEach(([k, cls, txt]) => {
        if (!d[k]) return;
        const alto = Math.max(1.5, d[k] / max * (H - 12)); y -= alto;
        h += `<rect class="${cls}" x="${(i * ancho + 1).toFixed(1)}" y="${y.toFixed(1)}" width="${Math.max(1, ancho - 2).toFixed(1)}" height="${alto.toFixed(1)}"><title>${esc(dia(d.f))} · ${txt}: ${d[k]}</title></rect>`;
      });
    });
    const marcas = serie.map((d, i) => d.f.slice(8) === "01" ? `<text x="${(i * ancho + 2).toFixed(1)}" y="10">${esc(dia(d.f))}</text>` : "").join("");
    return `<svg class="ia-grafica" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none">${h}${marcas}</svg>
      <div class="ia-leyenda"><span><i class="ia-b-usuario"></i>IA por encargo de una persona</span><span><i class="ia-b-ref"></i>Personas que llegaron desde una IA</span><span class="dim">máx. ${num(max)} al día</span></div>`;
  }

  function pintar() {
    if (!caja() || !v) return;
    const r = v.resumen;
    if (!r) {
      caja().innerHTML = v.leyendo || !v.leido ? `<div class="vacio">Leyendo el resumen del servidor…</div>`
        : `${v.error ? `<div class="spam-err">${esc(v.error)}</div>` : ""}<div class="dim">El servidor todavía no tiene el contador de robots de IA. Para instalarlo (una sola vez):</div><pre class="pre sudo">${esc(v.instalar)}</pre>`;
      return;
    }
    const T = r.total || {}, pt = T.por_tipo || {};
    const refTot = Object.values(T.ref || {}).reduce((a, b) => a + b, 0);
    const falsos = Object.values(T.falsos || {}).reduce((a, b) => a + b, 0);
    const filas = Object.entries(r.sitios || {}).map(([dom, s]) => ({ dom, s, rev: s.revision || {}, ref: sumaRef(s) }))
      .filter(x => !soloPrincipales || !(x.rev.redirige_a || x.s.redirige))
      .sort((a, b) => (b.s.por_tipo.usuario - a.s.por_tipo.usuario) || (b.ref - a.ref) || a.dom.localeCompare(b.dom));
    const cifras = `<div class="ia-cifras">
      <div title="${esc(TIPO.usuario[1])}"><b>${num(pt.usuario)}</b><span>páginas abiertas por una IA por encargo de una persona</span></div>
      <div title="Visitas de personas que dieron clic en un enlace dentro de ChatGPT, Perplexity, Gemini, Copilot o Claude."><b>${num(refTot)}</b><span>personas que llegaron desde una IA</span></div>
      <div title="${esc(TIPO.busqueda[1])}"><b>${num(pt.busqueda)}</b><span>páginas leídas por buscadores de IA</span></div>
      <div title="${esc(TIPO.entrenamiento[1])}"><b>${num(pt.entrenamiento)}</b><span>páginas copiadas para entrenamiento</span></div></div>`;
    const cuerpo = filas.map(x => {
      const pt2 = x.s.por_tipo, rev = x.rev, bl = bloqueados(rev), ab = abiertos.has(x.dom);
      const robots = rev.robots !== "si" ? `<span class="chip reg" title="No tiene robots.txt">No tiene</span>`
        : bl.length ? `<span class="chip malo" title="Bloquea: ${esc(bl.join(", "))}">Bloquea ${bl.length}</span>` : `<span class="chip ok">Abierto</span>`;
      const jl = rev.jsonld || [];
      const datos = jl.length ? `<span class="chip ok" title="${esc(jl.join(", "))}">${jl.length} tipo${jl.length === 1 ? "" : "s"}</span>` : `<span class="chip reg">Falta</span>`;
      const redir = rev.redirige_a ? ` <span class="dim">→ ${esc(rev.redirige_a)}</span>` : "";
      let h = `<tr class="ia-fila${ab ? " abierta" : ""}" data-ia-dom="${esc(x.dom)}"><td><b>${esc(x.dom)}</b>${redir}</td>
        <td class="num">${pt2.usuario ? `<b>${num(pt2.usuario)}</b>` : `<span class="dim">0</span>`}</td><td class="num">${x.ref ? `<b>${num(x.ref)}</b>` : `<span class="dim">0</span>`}</td>
        <td class="num">${num(pt2.busqueda)}</td><td class="num">${num(pt2.entrenamiento)}</td><td class="num">${num(pt2.buscador)}</td><td>${robots}</td><td>${datos}</td></tr>`;
      if (ab) {
        const u = x.s.ultimos || {};
        const pags = Object.entries(u.paginas_usuario || {}).slice(0, 8).map(([p, c]) => `${esc(p)} <span class="dim">(${c})</span>`).join("<br>") || `<span class="dim">Ninguna</span>`;
        const refs = Object.entries(u.ref || {}).map(([n, c]) => `${esc(n)} ${c}`).join(" · ") || `<span class="dim">Ninguna</span>`;
        const bots = Object.entries(u.bots || {}).sort((a, b) => b[1].paginas - a[1].paginas).slice(0, 8).map(([n, b]) => `${esc(n)} <span class="dim">${num(b.paginas)}</span>`).join(" · ") || "—";
        h += `<tr class="ia-det"><td colspan="8"><div class="ia-det-grid">
          <div><div class="det-sub">Lo que abrieron las IA por encargo</div><div class="ia-mono">${pags}</div></div>
          <div><div class="det-sub">Personas desde una IA</div>${refs}<div class="det-sub">Robots (páginas)</div>${bots}</div>
          <div><div class="det-sub">Cómo lo ve una IA</div>robots.txt: ${rev.robots === "si" ? (bl.length ? "bloquea " + esc(bl.join(", ")) : "deja pasar a todos") : "no tiene"}<br>
            Sitemap: ${(rev.sitemaps || []).length ? "sí" : "no lo indica"} · llms.txt: ${rev.llms_txt ? "sí" : "no"}<br>
            Datos estructurados: ${esc(jl.join(", ") || "ninguno")}<br>Descripción: ${esc(rev.descripcion || "falta")}</div></div></td></tr>`;
      }
      return h;
    }).join("");
    caja().innerHTML = `${cifras}
      <div class="dim ia-periodo">Últimos ${r.dias_resumen} días (${esc(dia(r.desde))} – ${esc(dia(r.hasta))}) · contado en el servidor ${hace(r.generado)}${falsos ? ` · ${num(falsos)} visitas falsas descartadas` : ""}</div>
      ${grafica(serieTotal(r))}
      <div class="ia-top"><label class="dim"><input type="checkbox" data-ia-principales ${soloPrincipales ? "checked" : ""}> Sólo sitios principales (sin los que redirigen)</label></div>
      <table class="tabla ia-tabla"><thead><tr><th>Sitio</th>
        <th class="num" title="${esc(TIPO.usuario[1])}">IA por encargo</th><th class="num" title="Personas que llegaron dando clic en un enlace dentro de una IA">Desde IA</th>
        <th class="num" title="${esc(TIPO.busqueda[1])}">Buscadores IA</th><th class="num" title="${esc(TIPO.entrenamiento[1])}">Entrenamiento</th>
        <th class="num" title="${esc(TIPO.buscador[1])}">Google + Bing</th><th>robots.txt</th><th title="Datos estructurados (JSON-LD) en la portada">Datos estr.</th></tr></thead>
        <tbody>${cuerpo || `<tr><td colspan="8" class="dim">Sin sitios.</td></tr>`}</tbody></table>
      <div class="dim ia-nota">«IA por encargo» es lo más valioso: alguien le preguntó algo a una IA y ésta abrió la página para responder. Los robots de OpenAI, Perplexity, Google, Bing y Apple se comprueban por IP; los impostores se descartan. Clic en un sitio para ver el detalle.</div>`;
  }

  document.addEventListener("click", e => {
    const f = e.target.closest("[data-ia-dom]");
    if (f && caja() && caja().contains(f)) {
      const d = f.dataset.iaDom;
      abiertos.has(d) ? abiertos.delete(d) : abiertos.add(d);
      pintar();
    }
  });
  document.addEventListener("change", e => {
    if (e.target.matches("[data-ia-principales]")) { soloPrincipales = e.target.checked; pintar(); }
  });

  return { cargar };
})();

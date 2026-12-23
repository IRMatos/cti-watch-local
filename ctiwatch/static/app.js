/* CTI Watch Local - frontend (vanilla JS, roteamento por hash) */
"use strict";

const $ = (s, el = document) => el.querySelector(s);
const view = $("#view");
let CFG = null;
let charts = [];
let refreshTimer = null;

// ------------------------------------------------------------------ utilidades
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const fmtNum = (n) => (n ?? 0).toLocaleString("pt-BR");
function fmtDate(s, withTime = true) {
  if (!s) return "—";
  const d = new Date(s.length <= 10 ? s + "T00:00:00" : s + "Z"); // só data = dia do calendário, sem fuso
  if (isNaN(d)) return esc(s);
  return withTime ? d.toLocaleString("pt-BR", { dateStyle: "short", timeStyle: "short" }) : d.toLocaleDateString("pt-BR");
}
function ago(s) {
  if (!s) return "nunca";
  const sec = (Date.now() - new Date(s + "Z").getTime()) / 1000;
  if (sec < 60) return "agora";
  if (sec < 3600) return Math.floor(sec / 60) + " min atrás";
  if (sec < 86400) return Math.floor(sec / 3600) + " h atrás";
  return Math.floor(sec / 86400) + " d atrás";
}
function flag(cc) {
  if (!cc || cc.length !== 2 || !/^[A-Z]{2}$/i.test(cc)) return "";
  return String.fromCodePoint(...[...cc.toUpperCase()].map((c) => 0x1f1a5 + c.charCodeAt(0)));
}
const sevPill = (s) => (s ? `<span class="pill ${esc(s)}">${esc(s)}</span>` : `<span class="pill">N/A</span>`);
const cvssColor = (v) => (v >= 9 ? "var(--crit)" : v >= 7 ? "var(--high)" : v >= 4 ? "var(--med)" : "var(--low)");
const pct = (v) => (v == null ? "—" : (v * 100).toFixed(1) + "%");
const hostOf = (u) => { try { return new URL(u).hostname.replace(/^www\./, ""); } catch { return u; } };

// cada troca de página incrementa renderSeq; leituras (GET) de uma página que já foi trocada são descartadas,
// para um carregamento lento não escrever por cima da página nova
let renderSeq = 0;
class StaleRender extends Error {}

// ------------------------------------------------------------------ autenticação (opcional) e URLs seguras
let CSRF_TOKEN = null;
const AUTH = { required: false, authed: true };

// aceita só http(s) em links vindos de fontes externas (rejeita javascript:, data: etc.)
function safeUrl(u) {
  u = u == null ? "" : String(u).trim();
  return /^https?:\/\//i.test(u) ? esc(u) : "#";
}
function openExternal(u) {
  u = u == null ? "" : String(u).trim();
  if (/^https?:\/\//i.test(u)) window.open(u, "_blank", "noopener");
}

async function api(path, opts = {}) {
  const seq = renderSeq;
  const method = (opts.method || "GET").toUpperCase();
  const headers = { "Content-Type": "application/json", ...(opts.headers || {}) };
  if (CSRF_TOKEN && ["POST", "PUT", "PATCH", "DELETE"].includes(method)) headers["X-CSRF-Token"] = CSRF_TOKEN;
  const o = { ...opts, headers, credentials: "same-origin" };
  if (o.body && typeof o.body !== "string") o.body = JSON.stringify(o.body);
  const r = await fetch(path, o);
  if (!o.method && !opts.keep && seq !== renderSeq) throw new StaleRender("página trocada");
  if (r.status === 401 && path !== "/api/auth/login") { CSRF_TOKEN = null; showLogin(); throw new Error("Sessão expirada"); }
  if (!r.ok) {
    let msg = r.statusText;
    try { msg = (await r.json()).detail || msg; } catch {}
    throw new Error(msg);
  }
  return r.json();
}

async function checkAuth() {
  try {
    const m = await api("/api/auth/me");
    AUTH.required = !!m.auth_required;
    AUTH.authed = !!m.authenticated;
    if (m.csrf_token) CSRF_TOKEN = m.csrf_token;
  } catch {}
}

function showLogin(msg) {
  CSRF_TOKEN = null;
  let o = document.getElementById("login-overlay");
  if (!o) { o = document.createElement("div"); o.id = "login-overlay"; document.body.appendChild(o); }
  o.style.cssText = "position:fixed;inset:0;z-index:9999;display:flex;align-items:center;justify-content:center;background:var(--bg,#0b1120);padding:20px";
  o.innerHTML = `<form id="login-form" class="card" style="width:340px;max-width:92vw">
      <h3>CTI Watch Local</h3>
      <p class="meta" style="margin-top:-6px">Acesso restrito. Informe a senha administrativa.</p>
      <input type="password" id="login-pass" placeholder="Senha" autocomplete="current-password" style="width:100%;box-sizing:border-box">
      <div id="login-err" class="meta" style="color:var(--crit,#f87171);min-height:18px;margin:8px 0"></div>
      <button class="btn" type="submit" style="width:100%">Entrar</button></form>`;
  document.getElementById("login-form").onsubmit = async (e) => {
    e.preventDefault();
    try {
      const r = await api("/api/auth/login", { method: "POST", body: { password: document.getElementById("login-pass").value } });
      CSRF_TOKEN = r.csrf_token; AUTH.authed = true;
      o.remove();
      bootApp();
    } catch (err) {
      document.getElementById("login-err").textContent = err.message || "Falha no login";
    }
  };
  document.getElementById("login-pass").focus();
  if (msg) document.getElementById("login-err").textContent = msg;
}

async function bootApp() {
  try { CFG = await api("/api/config"); } catch {}
  applyUi();
  render();
}
function toast(msg, ms = 3200) {
  const t = $("#toast");
  t.textContent = msg; t.hidden = false;
  clearTimeout(toast._t); toast._t = setTimeout(() => (t.hidden = true), ms);
}
function modal(html) { $("#modal-body").innerHTML = html; $("#modal").hidden = false; }
function closeModal() { $("#modal").hidden = true; }
$("#modal-close").onclick = closeModal;
$("#modal").onclick = (e) => { if (e.target.id === "modal") closeModal(); };
document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeModal(); });

function parseHash() {
  const [path, qs] = location.hash.replace(/^#\/?/, "").split("?");
  return { page: path || "dashboard", params: Object.fromEntries(new URLSearchParams(qs || "")) };
}
function go(page, params = {}) {
  const qs = new URLSearchParams(Object.entries(params).filter(([, v]) => v !== "" && v != null)).toString();
  location.hash = "#/" + page + (qs ? "?" + qs : "");
}
function qsOf(obj) {
  return new URLSearchParams(Object.entries(obj).filter(([, v]) => v !== "" && v != null && v !== false)).toString();
}
function destroyCharts() { charts.forEach((c) => c.destroy()); charts = []; }

// ------------------------------------------------------------------ gráficos
function cssVar(n) { return getComputedStyle(document.documentElement).getPropertyValue(n).trim(); }
const PALETTE = ["#38bdf8", "#818cf8", "#f472b6", "#fb923c", "#facc15", "#34d399", "#a78bfa", "#f87171", "#2dd4bf", "#94a3b8"];
function chart(canvas, type, labels, data, opts = {}) {
  if (!window.Chart) { canvas.parentElement.innerHTML = '<div class="empty">Chart.js indisponível (sem internet?)</div>'; return; }
  const text = cssVar("--muted"), grid = cssVar("--border");
  const isPie = type === "doughnut";
  const c = new Chart(canvas, {
    type,
    data: { labels, datasets: [{ data, borderWidth: isPie ? 0 : 2, tension: .3, fill: type === "line",
      backgroundColor: opts.colors || (isPie ? PALETTE : type === "line" ? "rgba(56,189,248,.15)" : "#38bdf8"),
      borderColor: "#38bdf8", pointRadius: 2, borderRadius: 4 }] },
    options: {
      responsive: true, maintainAspectRatio: false, indexAxis: opts.horizontal ? "y" : "x",
      plugins: { legend: { display: isPie, position: "right", labels: { color: text, boxWidth: 12 } } },
      scales: isPie ? {} : {
        x: { ticks: { color: text, maxRotation: 0, autoSkip: true }, grid: { color: grid } },
        y: { ticks: { color: text, precision: 0 }, grid: { color: grid }, beginAtZero: true },
      },
      onClick: opts.onClick ? (_, el) => el.length && opts.onClick(labels[el[0].index]) : undefined,
    },
  });
  charts.push(c);
}

// ------------------------------------------------------------------ páginas
const pages = {};
const TITLES = { dashboard: "Dashboard", ransomware: "Vítimas de Ransomware", groups: "Grupos de Ransomware", vulns: "Vulnerabilidades",
  news: "Notícias", iocs: "Indicadores de Comprometimento", alerts: "Watchlist & Alertas", collectors: "Saúde da Plataforma", settings: "Configurações", search: "Busca", resources: "Frameworks & Ferramentas de CTI",
  threats: "Diretório de Ameaças", reports: "Relatórios de Ameaças", sectors: "Ameaças por Setor", misp: "Integração MISP",
  status: "Status de Serviços", exposure: "Exposição a Infostealers", orgs: "Organizações monitoradas", clients: "Clientes em destaque" };

// ---- Dashboard
const PERIODS = [[1, "24h"], [7, "7D"], [30, "30D"], [90, "90D"], [365, "1A"], [0, "Tudo"]];
const periodLabel = (d) => ({ 1: "24 horas", 7: "7 dias", 30: "30 dias", 90: "90 dias", 365: "1 ano", 0: "todo o período" }[d] ?? `${d} dias`);
const periodSeg = (cur) => `<span class="seg period">${PERIODS.map(([d, l]) => `<button type="button" data-d="${d}" class="chip ${d === cur ? "active" : ""}">${l}</button>`).join("")}</span>`;
const daysQ = (d) => (d ? `days=${d}` : "");
// painel: título, largura, período padrão, link "ver mais" e como desenhar
const DASH = {
  victims_per_day: { title: "Vítimas de ransomware", span: 8, def: 30, more: (d) => `ransomware?${daysQ(d)}`, draw: (b, r) => {
    const fmt = { hour: (x) => x.slice(11, 13) + "h", day: (x) => x.slice(5).split("-").reverse().join("/"), week: (x) => "sem. " + x.slice(5).split("-").reverse().join("/") }[r.bucket];
    panelChart(b, "line", r.rows.map((x) => fmt(x.d)), r.rows.map((x) => x.n));
    b.insertAdjacentHTML("beforeend", `<div class="meta">${fmtNum(r.rows.reduce((s, x) => s + x.n, 0))} vítimas · por ${({ hour: "hora", day: "dia", week: "semana" })[r.bucket]}</div>`); } },
  top_groups: { title: "Top grupos", span: 4, def: 30, more: (d) => `groups?days=${d || 3650}`, draw: (b, r, d) =>
    panelChart(b, "bar", r.rows.map((x) => x.k), r.rows.map((x) => x.n), { horizontal: true, onClick: (g) => go("ransomware", { group: g, days: d || "" }) }) },
  top_countries: { title: "Top países", span: 4, def: 30, more: (d) => `ransomware?${daysQ(d)}`, draw: (b, r, d) => {
    panelChart(b, "bar", r.rows.map((x) => `${flag(x.k)} ${x.k}`), r.rows.map((x) => x.n), { horizontal: true, colors: "#818cf8", onClick: (c) => go("ransomware", { country: c.split(" ").pop(), days: d || "" }) });
    if (r.unknown) b.insertAdjacentHTML("beforeend", `<div class="meta" style="margin-top:6px" title="Vítimas que só aparecem no RansomLook (que não informa país) e cujo nome não indica o país. O país é preenchido quando o ransomware.live publica a mesma vítima.">+ ${fmtNum(r.unknown)} vítima(s) sem país informado</div>`);
  } },
  top_sectors: { title: "Setores mais atingidos", span: 4, def: 30, more: (d) => `sectors?days=${[7, 30, 90, 365].includes(d) ? d : 365}`, draw: (b, r, d) =>
    panelChart(b, "doughnut", r.rows.map((x) => x.k), r.rows.map((x) => x.n), { onClick: (s) => go("sectors", { name: s, days: [7, 30, 90, 365].includes(d) ? d : 365 }) }) },
  cve_severity: { title: "Severidade das CVEs publicadas", span: 4, def: 7, more: (d) => `vulns?${daysQ(d)}`, draw: (b, r, d) => {
    const order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "N/A"];
    panelChart(b, "doughnut", order, order.map((k) => r.rows.find((x) => x.k === k)?.n || 0),
      { colors: ["#f43f5e", "#f97316", "#eab308", "#22c55e", "#64748b"], onClick: (s) => go("vulns", { severity: s === "N/A" ? "" : s, days: d || "" }) }); } },
  latest_victims: { title: "Últimas vítimas", span: 6, def: 30, more: (d) => `ransomware?${daysQ(d)}`, draw: (b, r) => { b.innerHTML = victimList(r.items); } },
  latest_kev: { title: "Adições ao CISA KEV", span: 6, def: 30, more: (d) => `vulns?kev=1&${daysQ(d)}`, draw: (b, r) => { b.innerHTML = r.items.length ? cveList(r.items, true) : empty("Nenhuma adição ao KEV no período."); } },
  priority_cves: { title: "Maior prioridade de correção", span: 6, def: 7, more: (d) => `vulns?sort=priority&${daysQ(d)}`, draw: (b, r) => { b.innerHTML = r.items.length ? cveList(r.items) : empty("Nenhuma CVE publicada no período."); } },
  news: { title: "Notícias", span: 6, def: 7, more: (d) => `news?${daysQ(d)}`, draw: (b, r) => { b.innerHTML = r.items.length ? newsList(r.items) : empty("Nenhuma notícia no período."); } },
  exploit_status: { title: "Status de exploração das CVEs", span: 4, def: 0, more: (d) => `vulns?sort=priority&${daysQ(d)}`, draw: (b, r, d) => {
    const order = ["in_the_wild", "weaponized", "poc", "none"];
    panelChart(b, "doughnut", order.map((e) => EXPLOIT[e].label), order.map((e) => r.rows.find((x) => x.k === e)?.n || 0),
      { colors: ["#f43f5e", "#f97316", "#eab308", "#64748b"], onClick: (l) => go("vulns", { exploit_status: order.find((e) => EXPLOIT[e].label === l), sort: "priority", days: d || "" }) }); } },
  kev_vendors: { title: "Fabricantes no KEV", span: 4, def: 90, more: (d) => `vulns?kev=1&${daysQ(d)}`, draw: (b, r, d) =>
    panelChart(b, "bar", r.rows.map((x) => x.k), r.rows.map((x) => x.n), { horizontal: true, colors: "#f472b6", onClick: (v) => go("vulns", { kev: 1, vendor: v, days: d || "" }) }) },
  ioc_malware: { title: "Malware em IOCs", span: 4, def: 7, more: (d) => `iocs?${daysQ(d)}`, draw: (b, r, d) =>
    panelChart(b, "bar", r.rows.map((x) => x.k), r.rows.map((x) => x.n), { horizontal: true, colors: "#34d399", onClick: (m) => go("iocs", { malware: m === "?" ? "" : m, days: d || "" }) }) },
  alerts: { title: "Alertas da watchlist", span: 4, def: 30, more: () => "alerts", draw: (b, r) => { b.innerHTML = alertList(r.items); } },
};
const DASH_ORDER = ["victims_per_day", "top_groups", "top_countries", "top_sectors", "cve_severity", "latest_victims", "latest_kev",
  "priority_cves", "news", "exploit_status", "kev_vendors", "ioc_malware", "alerts"];
const dashPeriods = () => { try { return JSON.parse(localStorage.getItem("dashPeriods") || "{}"); } catch { return {}; } };
const DASH_DEF_EXTRA = { map: 30, kpis: 7, totals: 0 };
const dashDays = (name) => dashPeriods()[name] ?? DASH_DEF_EXTRA[name] ?? DASH[name].def;
function setDashDays(name, d) { const p = dashPeriods(); p[name] = d; localStorage.setItem("dashPeriods", JSON.stringify(p)); }
function panelChart(body, type, labels, data, opts) {
  body.querySelectorAll("canvas").forEach((c) => { const old = window.Chart?.getChart(c); if (old) { old.destroy(); charts = charts.filter((x) => x !== old); } });
  body.innerHTML = labels.length ? '<div class="chart-box"><canvas></canvas></div>' : empty("Sem dados no período.");
  if (labels.length) chart(body.querySelector("canvas"), type, labels, data, opts);
}
async function loadPanel(name) {
  const card = view.querySelector(`[data-panel="${name}"]`);
  if (!card) return;
  const d = dashDays(name), def = DASH[name];
  card.querySelectorAll(".period button").forEach((b) => b.classList.toggle("active", +b.dataset.d === d));
  const r = await api(`/api/dashboard/${name}?days=${d}`);
  card.querySelector(".p-title").textContent = `${def.title} · ${periodLabel(d)}${r.total != null ? ` (${fmtNum(r.total)})` : ""}`;
  card.querySelector(".more").href = "#/" + def.more(d);
  def.draw(card.querySelector(".p-body"), r, d);
}
async function loadTotals() {
  const d = dashDays("totals");
  const t = await api(`/api/dashboard/totals?days=${d}`);
  const p = d ? periodLabel(d) : "base inteira", q = daysQ(d);
  const undated = d && t.iocs_undated && t.ioc_collect_start
    ? `<div class="meta kpi-note">⚠ ${fmtNum(t.iocs_undated)} IoCs vêm de listas de bloqueio sem data (blocklist.de, CINS, Spamhaus, ET, C2Intel) e contam a partir da primeira coleta, em ${fmtDate(t.ioc_collect_start, false)}. Por isso 24h, 7D e 30D ficam parecidos até a base acumular histórico.</div>` : "";
  $("#kpi-totals").innerHTML = `
    ${kpi(d ? "IoCs novos" : "IoCs", t.iocs, `${fmtNum(t.iocs_ips)} IPs/redes · ${fmtNum(t.iocs_domains)} domínios/URLs · ${p}`, "info", `iocs?${q}`)}
    ${kpi(d ? "CVEs publicadas" : "CVEs", t.cves, `${fmtNum(t.cves_critical)} críticas · ${fmtNum(t.cves_exploitable)} com exploit · ${p}`, "warn", `vulns?sort=priority&${q}`)}
    ${kpi(d ? "Novas no KEV (CISA)" : "KEV (CISA)", t.kev, `exploradas ativamente · ${p}`, "crit", `vulns?kev=1&${q}`)}
    ${kpi("Ameaças rastreadas", t.threats, `catálogo (sem data) · ${fmtNum(t.groups_active)} grupos de ransomware ativos · ${p}`, "info", "threats")}
    ${kpi("Vítimas", t.victims, `ransomware.live + RansomLook · ${p}`, "crit", `ransomware?${q}`)}
    ${kpi("Alertas", t.alerts_unread, `não lidos de ${fmtNum(t.alerts)} · ${p} · ${t.sources_active} coletores ativos`, t.alerts_unread ? "crit" : "", "alerts")}
    ${undated}`;
  document.querySelectorAll("#totals-seg button").forEach((b) => b.classList.toggle("active", +b.dataset.d === d));
}
async function loadKpis() {
  const d = dashDays("kpis");
  const k = await api(`/api/dashboard/kpis?days=${d}`);
  const p = periodLabel(d), q = daysQ(d), f = k.focus;
  $("#kpi-period").innerHTML = `
    ${kpi("Vítimas", k.victims, p, "crit", `ransomware?${q}`)}
    ${kpi(`Vítimas ${esc(f.join(", ") || "países em foco")}`, k.victims_focus, p, "warn", f.length === 1 ? `ransomware?country=${f[0]}&${q}` : `ransomware?${q}`)}
    ${kpi("Grupos ativos", k.groups_active, `com vítimas · ${p}`, "info", "threats?kind=ransomware&active=1")}
    ${kpi("Novas no KEV", k.kev, p, "crit", `vulns?kev=1&${q}`)}
    ${kpi("CVEs críticas", k.critical, `${fmtNum(k.cves)} CVEs · ${p}`, "warn", `vulns?severity=CRITICAL&${q}`)}
    ${kpi("Notícias", k.news, p, "info", `news?${q}`)}
    ${kpi("IOCs novos", k.iocs, p, "info", `iocs?${q}`)}`;
  document.querySelectorAll("#kpi-seg button").forEach((b) => b.classList.toggle("active", +b.dataset.d === d));
}
pages.dashboard = async () => {
  const s = await api("/api/stats");
  const mapDays = dashDays("map");
  view.innerHTML = `
  <div class="card kpi-card"><h3>Visão geral ${periodSeg(dashDays("totals")).replace('class="seg period"', 'class="seg" id="totals-seg"')}</h3><div class="kpis big" id="kpi-totals"></div></div>
  <div class="filters dash-global"><b>Período de todos os painéis</b>${periodSeg(-1).replace('class="seg period"', 'class="seg" id="dash-all"')}
    <button type="button" class="btn ghost sm" id="dash-reset" title="Volta cada painel ao período padrão">Padrão</button>
    <span class="spacer"></span><span class="meta">Cada painel também tem o seu seletor.</span></div>
  <div class="card kpi-card"><h3>Indicadores do período ${periodSeg(dashDays("kpis")).replace('class="seg period"', 'class="seg" id="kpi-seg"')}</h3><div class="kpis" id="kpi-period"></div></div>
  <div class="grid">
    <div class="card span-8"><h3>Mapa global de ataques
      <span class="more seg" id="map-layer"><button data-l="ransomware" class="chip active">Ransomware</button><button data-l="apt" class="chip">Atores APT</button></span>
      ${periodSeg(mapDays).replace('class="seg period"', 'class="seg" id="map-days"')}</h3>
      <div class="chart-box" style="height:360px"><canvas id="c-map"></canvas></div>
      <div class="meta">Clique em um país para ver a inteligência dele.</div></div>
    <div class="card span-4" id="country-panel"><h3>Inteligência por país</h3>${empty("Selecione um país no mapa.")}</div>
    ${DASH_ORDER.map((n) => `<div class="card span-${DASH[n].span}" data-panel="${n}"><h3><span class="p-title">${DASH[n].title}</span>
      ${periodSeg(dashDays(n))}<a class="more" href="#/">ver →</a></h3><div class="p-body"><div class="empty">carregando…</div></div></div>`).join("")}
    <div class="card span-12"><h3>Status dos coletores<a class="more" href="#/collectors">detalhes →</a></h3>${collectorMini(s.collectors)}</div>
  </div>`;
  // seletor de cada painel
  view.querySelectorAll("[data-panel] .period").forEach((seg) => (seg.onclick = (e) => {
    const b = e.target.closest("button"); if (!b) return;
    const name = seg.closest("[data-panel]").dataset.panel;
    setDashDays(name, +b.dataset.d); loadPanel(name);
  }));
  $("#totals-seg").onclick = (e) => { const b = e.target.closest("button"); if (b) { setDashDays("totals", +b.dataset.d); loadTotals(); } };
  $("#kpi-seg").onclick = (e) => { const b = e.target.closest("button"); if (b) { setDashDays("kpis", +b.dataset.d); loadKpis(); } };
  // mapa
  const mapState = { layer: "ransomware", days: mapDays };
  const drawMap = () => worldMap($("#c-map"), mapState.layer, mapState.days, (cc) => countryPanel(cc, mapState.days));
  $("#map-layer").onclick = (e) => { const b = e.target.closest("button"); if (!b) return; mapState.layer = b.dataset.l; segActive("#map-layer", b); drawMap(); };
  $("#map-days").onclick = (e) => { const b = e.target.closest("button"); if (!b) return; mapState.days = +b.dataset.d; setDashDays("map", mapState.days); segActive("#map-days", b); drawMap(); };
  // período global: aplica a todos os painéis, aos indicadores e ao mapa
  $("#dash-all").onclick = (e) => {
    const b = e.target.closest("button"); if (!b) return;
    const d = +b.dataset.d;
    localStorage.setItem("dashPeriods", JSON.stringify(Object.fromEntries([...DASH_ORDER, "totals", "kpis", "map"].map((n) => [n, d]))));
    segActive("#dash-all", b);
    mapState.days = d; document.querySelectorAll("#map-days button").forEach((x) => x.classList.toggle("active", +x.dataset.d === d)); drawMap();
    loadTotals(); loadKpis(); DASH_ORDER.forEach(loadPanel);
  };
  $("#dash-reset").onclick = () => { localStorage.removeItem("dashPeriods"); render(); };
  const all = new Set([...DASH_ORDER, "totals", "kpis", "map"].map(dashDays));
  if (all.size === 1) document.querySelectorAll("#dash-all button").forEach((x) => x.classList.toggle("active", +x.dataset.d === [...all][0]));
  drawMap();
  await Promise.all([loadTotals(), loadKpis(), ...DASH_ORDER.map((n) => loadPanel(n).catch((err) => {
    const b = view.querySelector(`[data-panel="${n}"] .p-body`); if (b) b.innerHTML = empty("Erro: " + esc(err.message));
  }))]);
};
const segActive = (sel, btn) => document.querySelectorAll(`${sel} button`).forEach((b) => b.classList.toggle("active", b === btn));
const EXPLOIT = {
  in_the_wild: { label: "Exploração ativa", cls: "CRITICAL" }, weaponized: { label: "Weaponizada", cls: "HIGH" },
  poc: { label: "PoC disponível", cls: "MEDIUM" }, none: { label: "Sem exploit conhecido", cls: "" },
};
const exploitPill = (e) => `<span class="pill ${EXPLOIT[e || "none"].cls}">${EXPLOIT[e || "none"].label}</span>`;
const prioColor = (p) => (p >= 80 ? "var(--crit)" : p >= 65 ? "var(--high)" : p >= 45 ? "var(--med)" : "var(--low)");

// ---- mapa mundial (chartjs-chart-geo + world-atlas, servidos localmente)
let WORLD = null;
const ATLAS_ALIAS = { "United States": "United States of America", "Bosnia & Herzegovina": "Bosnia and Herz.", "Central African Republic": "Central African Rep.",
  "Congo - Brazzaville": "Congo", "Congo - Kinshasa": "Dem. Rep. Congo", "Côte d’Ivoire": "Côte d'Ivoire", "Dominican Republic": "Dominican Rep.",
  "Equatorial Guinea": "Eq. Guinea", "Falkland Islands": "Falkland Is.", "North Macedonia": "Macedonia", "Myanmar (Burma)": "Myanmar",
  "Palestinian Territories": "Palestine", "South Sudan": "S. Sudan", "Solomon Islands": "Solomon Is.", "Türkiye": "Turkey", "Western Sahara": "W. Sahara",
  "Eswatini": "eSwatini", "Trinidad & Tobago": "Trinidad and Tobago", "Czech Republic": "Czechia", "French Southern Territories": "Fr. S. Antarctic Lands" };
let NAME2CC = null;
function atlasIndex() {
  if (NAME2CC) return NAME2CC;
  NAME2CC = {};
  const dn = new Intl.DisplayNames(["en"], { type: "region" });
  for (let a = 65; a <= 90; a++) for (let b = 65; b <= 90; b++) {
    const cc = String.fromCharCode(a, b);
    let n; try { n = dn.of(cc); } catch { continue; }
    if (n && n !== cc) NAME2CC[ATLAS_ALIAS[n] || n] = cc;
  }
  return NAME2CC;
}
const ccName = (cc) => { try { return new Intl.DisplayNames(["pt-BR"], { type: "region" }).of(cc); } catch { return cc; } };
async function worldMap(canvas, layer, days, onPick) {
  if (!window.ChartGeo) { canvas.parentElement.innerHTML = empty("Biblioteca de mapa indisponível."); return; }
  if (!WORLD) WORLD = await fetch("/static/vendor/countries-110m.json").then((r) => r.json());
  const data = await api(`/api/map?layer=${layer}&days=${days}`);
  const counts = Object.fromEntries(data.map((r) => [r.k, r.n]));
  const idx = atlasIndex();
  const features = ChartGeo.topojson.feature(WORLD, WORLD.objects.countries).features.filter((f) => f.properties.name !== "Antarctica");
  const old = charts.find((c) => c.canvas === canvas);
  if (old) { old.destroy(); charts = charts.filter((c) => c !== old); }
  const text = cssVar("--muted");
  const c = new Chart(canvas, {
    type: "choropleth",
    data: { labels: features.map((f) => f.properties.name),
      datasets: [{ label: layer === "apt" ? "Atores APT" : "Vítimas", outline: features,
        data: features.map((f) => ({ feature: f, value: counts[idx[f.properties.name]] || undefined })),
        borderColor: cssVar("--border"), borderWidth: 0.5 }] },
    options: {
      responsive: true, maintainAspectRatio: false,
      plugins: { legend: { display: false },
        tooltip: { callbacks: { label: (ctx) => `${ccName(idx[ctx.raw.feature.properties.name]) || ctx.raw.feature.properties.name}: ${fmtNum(ctx.raw.value)}` } } },
      scales: {
        projection: { axis: "x", projection: "equalEarth" },
        // raiz quadrada para os países menores não sumirem perto dos EUA
        color: { axis: "x", missing: cssVar("--panel-2"),
          interpolate: (v) => `rgba(${layer === "apt" ? "129,140,248" : "244,63,94"},${(0.25 + 0.75 * Math.sqrt(v)).toFixed(3)})`,
          legend: { position: "bottom-left", align: "right" }, ticks: { color: text } },
      },
      onClick: (_, el) => { if (el.length) { const cc = idx[features[el[0].index].properties.name]; if (cc) onPick(cc); } },
    },
  });
  charts.push(c);
}
async function countryPanel(cc, days) {
  const d = await api(`/api/country/${cc}?days=${days || 0}`);
  $("#country-panel").innerHTML = `<h3>${flag(cc)} ${esc(ccName(cc))} <span class="pill">${cc}</span>
      <a class="more" href="#/ransomware?country=${cc}">vítimas →</a></h3>
    <div class="kv"><dt>Vítimas (${days ? days + " dias" : "todo período"})</dt><dd><b>${fmtNum(d.victims)}</b></dd>
      <dt>Atores APT do país</dt><dd><b>${d.actors.length}</b></dd></div>
    ${d.groups.length ? `<h4 class="section-title">Grupos mais ativos</h4><div>${d.groups.map((g) => `<a class="pill group" href="#/ransomware?country=${cc}&group=${encodeURIComponent(g.k)}">${esc(g.k)} · ${g.n}</a>`).join(" ")}</div>` : ""}
    ${d.sectors.length ? `<h4 class="section-title">Setores</h4><div>${d.sectors.map((g) => `<span class="pill">${esc(g.k)} · ${g.n}</span>`).join(" ")}</div>` : ""}
    ${d.actors.length ? `<h4 class="section-title">Atores com origem atribuída</h4><div>${d.actors.slice(0, 15).map((a) => `<a class="pill" href="#/threats?id=${a.id}">${esc(a.name)}</a>`).join(" ")}</div>` : ""}
    ${d.recent.length ? `<h4 class="section-title">Vítimas recentes</h4>${victimList(d.recent.slice(0, 5))}` : ""}`;
}
const kpi = (label, value, sub, cls, link) =>
  `<div class="kpi ${cls}" onclick="location.hash='#/${link}'"><div class="label">${label}</div><div class="value">${fmtNum(value)}</div><div class="sub">${sub}</div></div>`;

function victimList(items) {
  if (!items.length) return empty("Sem vítimas coletadas ainda.");
  return `<div class="list">${items.map((v) => `
    <div class="list-item click" onclick='showVictim(${JSON.stringify(v.id)})' style="cursor:pointer">
      <span class="flag" title="${esc(v.country)}">${flag(v.country) || "🏳"}</span>
      <div class="grow"><div><b>${esc(v.name)}</b></div><div class="meta">${esc(v.sector || v.activity || "setor não informado")} · ${fmtDate(v.discovered)}</div></div>
      <span class="pill group">${esc(v.group_name)}</span>${srcPills(v.source)}</div>`).join("")}</div>`;
}
function cveList(items, kev = false) {
  if (!items.length) return empty("Sem CVEs coletadas ainda.");
  return `<div class="list">${items.map((c) => `
    <div class="list-item" style="cursor:pointer" onclick='showCve(${JSON.stringify(c.cve_id)})'>
      <div class="grow"><div><b class="mono">${esc(c.cve_id)}</b> ${c.kev ? '<span class="pill kev">KEV</span>' : ""} ${c.ransomware_use === "Known" ? '<span class="pill CRITICAL">Ransomware</span>' : ""}</div>
      <div class="meta clamp">${esc(kev ? c.kev_name || c.description : (c.vendor ? c.vendor + (c.vendor_src === "inferido" ? " (provisório)" : "") + " " + (c.product || "") + " — " : "") + c.description)}</div></div>
      <div style="text-align:right">${c.cvss != null ? `<b style="color:${cvssColor(c.cvss)}">${c.cvss}</b>` : ""}<div class="meta nowrap">${fmtDate(kev ? c.kev_date : c.published, false)}</div></div></div>`).join("")}</div>`;
}
function newsList(items) {
  if (!items.length) return empty("Sem notícias coletadas ainda.");
  return `<div class="list">${items.map((n) => `
    <div class="list-item"><div class="grow"><a href="${safeUrl(n.link)}" target="_blank" rel="noopener">${esc(n.title)}</a>
    <div class="meta">${esc(n.feed)} · ${fmtDate(n.published)}</div></div></div>`).join("")}</div>`;
}
function alertList(items) {
  if (!items.length) return empty('Nenhum alerta. <a href="#/alerts">Adicione termos à watchlist</a>.');
  return `<div class="list">${items.map((a) => `
    <div class="list-item" style="cursor:pointer" onclick="openAlert('${a.item_type}', ${JSON.stringify(a.item_id).replace(/"/g, "&quot;")})">
      <div class="grow"><div>${a.read ? "" : "🔴 "}<b>${esc(a.term)}</b> → ${esc(a.title)}</div>
      <div class="meta">${TYPE_LABEL[a.item_type]} · ${fmtDate(a.item_date, false)}</div></div></div>`).join("")}</div>`;
}
function collectorMini(list) {
  return `<div class="table-wrap"><table><tr><th>Coletor</th><th>Status</th><th>Última execução</th><th>Itens</th><th>Mensagem</th></tr>
  ${list.map((c) => `<tr><td>${esc(c.label)}</td><td>${statusPill(c)}</td><td class="nowrap">${ago(c.last_run)}</td><td>${fmtNum(c.items)}</td><td class="desc"><span class="clamp">${esc(c.last_message || "")}</span></td></tr>`).join("")}</table></div>`;
}
const vendProv = (c) => (c.vendor_src === "inferido" ? ' <span class="pill" title="O NVD ainda não associou esta CVE a um produto (CPE). O fabricante foi deduzido de quem publicou a CVE ou da descrição e será trocado pelo oficial quando o NVD publicar.">provisório</span>' : "");
const srcPills = (s) => (s || "RL").split(",").map((x) => `<span class="pill src" title="${x === "RL" ? "ransomware.live" : "RansomLook"}">${x}</span>`).join("");
const statusPill = (c) => !c.enabled ? '<span class="pill">desativado</span>' : c.running ? '<span class="pill">⟳ executando</span>'
  : c.last_status ? `<span class="pill ${c.last_status}">${c.last_status}</span>` : '<span class="pill">pendente</span>';
const empty = (msg) => `<div class="empty">${msg}</div>`;
const TYPE_LABEL = { victims: "Ransomware", cves: "Vulnerabilidade", news: "Notícia", iocs: "IOC", any: "Todas as fontes",
  status: "Status de serviço", infostealers: "Infostealers" };
const CVE_SCOPE = { all: "todas as CVEs", relevant: "CVEs altas, críticas ou exploradas", critical: "só críticas ou exploradas", exploited: "só exploradas (KEV/exploit)" };
const WATCH_TYPES = ["victims", "cves", "news", "iocs", "any"]; // categorias da watchlist (status e infostealers têm alertas próprios)

// ---- tabela genérica com filtros e paginação
async function listPage({ endpoint, exportKind, filtersHtml, columns, row, params, onRow, extraButtons = "", before = "", after }) {
  const size = CFG?.ui?.page_size || 50;
  const offset = +(params.offset || 0);
  const query = { ...params, limit: size, offset };
  delete query.page;
  const data = await api(`${endpoint}?${qsOf(query)}`);
  view.innerHTML = `${before}
    <form class="filters" id="filters">${filtersHtml}
      <button class="btn" type="submit">Filtrar</button>
      <button class="btn ghost" type="button" id="clear-f">Limpar</button>
      <span class="spacer"></span>${extraButtons}
      ${exportKind ? `<a class="btn ghost" href="/api/export/${exportKind}.csv?${qsOf({ ...params, offset: "" })}">⬇ CSV</a>` : ""}
    </form>
    <div class="card"><div class="table-wrap"><table>
      <tr>${columns.map((c) => `<th>${c}</th>`).join("")}</tr>
      ${data.items.map((it, i) => `<tr class="click" data-i="${i}">${row(it)}</tr>`).join("") || `<tr><td colspan="${columns.length}">${empty("Nenhum resultado.")}</td></tr>`}
    </table></div>
    <div class="pager">${fmtNum(data.total)} resultados · página ${Math.floor(offset / size) + 1} de ${Math.max(1, Math.ceil(data.total / size))}
      <button class="btn ghost sm" id="prev" ${offset <= 0 ? "disabled" : ""}>‹ Anterior</button>
      <button class="btn ghost sm" id="next" ${offset + size >= data.total ? "disabled" : ""}>Próxima ›</button></div></div>`;
  const { page } = parseHash();
  const form = $("#filters");
  for (const [k, v] of Object.entries(params)) { const el = form.elements[k]; if (el) el.type === "checkbox" ? (el.checked = !!v) : (el.value = v); }
  form.onsubmit = (e) => {
    e.preventDefault();
    const p = {};
    for (const el of form.elements) if (el.name) p[el.name] = el.type === "checkbox" ? (el.checked ? 1 : "") : el.value.trim();
    go(page, p);
  };
  $("#clear-f").onclick = () => go(page, {});
  $("#prev").onclick = () => go(page, { ...params, offset: Math.max(0, offset - size) });
  $("#next").onclick = () => go(page, { ...params, offset: offset + size });
  view.querySelectorAll("tr.click").forEach((tr) => (tr.onclick = (e) => { if (e.target.closest("a,button")) return; onRow(data.items[+tr.dataset.i]); }));
  if (after) await after(data);
}
const opts = (list, label) => `<option value="">${label}</option>` + list.map((v) => `<option value="${esc(v)}">${esc(v)}</option>`).join("");
const daysSel = `<select name="days"><option value="">Qualquer data</option><option value="1">Últimas 24h</option><option value="7">7 dias</option><option value="30">30 dias</option><option value="90">90 dias</option><option value="365">1 ano</option></select>`;

// ---- Ransomware
pages.ransomware = async (params) => {
  const [f, hm] = await Promise.all([api("/api/victims/facets"), api("/api/victims/heatmap?days=90")]);
  const max = Math.max(1, ...hm.rows.flat());
  const heat = hm.sectors.length ? `<div class="card" style="margin-bottom:16px"><h3>Setor × país (últimos 90 dias)<span class="more meta">clique em uma célula para filtrar</span></h3>
    <div class="table-wrap"><table class="heat"><tr><th></th>${hm.countries.map((c) => `<th title="${esc(ccName(c))}">${flag(c)} ${c}</th>`).join("")}</tr>
    ${hm.sectors.map((sec, i) => `<tr><th>${esc(sec)}</th>${hm.rows[i].map((n, j) => `<td><a class="cell" style="--a:${(n / max).toFixed(3)}"
      href="#/ransomware?sector=${encodeURIComponent(sec)}&country=${hm.countries[j]}&days=90">${n || ""}</a></td>`).join("")}</tr>`).join("")}
    </table></div></div>` : "";
  await listPage({
    endpoint: "/api/victims", exportKind: "victims", params, before: heat,
    filtersHtml: `<input type="search" name="q" placeholder="Vítima, domínio, descrição…">
      <select name="sector">${opts(f.sectors, "Todos os setores")}</select>
      <select name="country">${opts(f.countries, "Todos os países")}</select>
      <select name="group">${opts(f.groups, "Todos os grupos")}</select>
      <select name="source"><option value="">Todas as fontes</option><option value="RL">ransomware.live (RL)</option><option value="RSL">RansomLook (RSL)</option></select>${daysSel}`,
    columns: ["Descoberta", "Vítima", "Grupo", "País", "Setor", "Fonte", "Site"],
    row: (v) => `<td class="nowrap">${fmtDate(v.discovered)}</td><td><b>${esc(v.name)}</b><div class="meta clamp">${esc(v.description || "")}</div></td>
      <td><span class="pill group">${esc(v.group_name)}</span></td><td class="nowrap">${flag(v.country)} ${esc(v.country)}</td>
      <td>${esc(v.sector || v.activity)}</td><td class="nowrap">${srcPills(v.source)}</td><td>${v.website ? esc(v.website) : "—"}</td>`,
    onRow: (v) => victimModal(v),
  });
};
function victimModal(v) {
  modal(`<h2>${flag(v.country)} ${esc(v.name)}</h2><span class="pill group">${esc(v.group_name)}</span>
    <dl class="kv"><dt>Descoberta</dt><dd>${fmtDate(v.discovered)}</dd><dt>Publicação (grupo)</dt><dd>${fmtDate(v.published)}</dd>
    <dt>País</dt><dd>${v.country ? esc(ccName(v.country)) + " (" + esc(v.country) + ")" : "—"}</dd>
    <dt>Setor</dt><dd>${esc(v.sector || "—")} <span class="meta">${esc(v.activity || "")}</span></dd>
    <dt>Site</dt><dd>${v.website ? esc(v.website) : "—"}</dd>
    <dt>Fontes</dt><dd>${(v.source || "RL").includes("RL") && !(v.source === "RSL") ? `<a target="_blank" rel="noopener" href="https://www.ransomware.live/group/${encodeURIComponent(v.group_name)}">ransomware.live</a> ` : ""}
      ${(v.source || "").includes("RSL") ? `<a target="_blank" rel="noopener" href="${v.url && v.url.includes("ransomlook") ? esc(v.url) : "https://www.ransomlook.io/group/" + encodeURIComponent(v.group_name)}">RansomLook</a>` : ""}</dd>
    <dt>Descrição</dt><dd>${esc(v.description || "—")}</dd></dl>
    <p><a href="#/ransomware?group=${encodeURIComponent(v.group_name)}" onclick="closeModal()">Ver todas as vítimas de ${esc(v.group_name)} →</a> ·
      <a href="#/threats?kind=ransomware&q=${encodeURIComponent(v.group_name)}" onclick="closeModal()">Perfil do grupo →</a></p>
    <div id="misp-box"></div>`);
  mispBox("victims", v.id, `Criar no MISP um evento com a vítima ${v.name}, o grupo ${v.group_name}, o domínio, o link do post e o contexto?`);
}

// ---- Grupos
pages.groups = async (params) => {
  const days = params.days || 30;
  const g = await api(`/api/groups?days=${days}`);
  view.innerHTML = `<div class="filters"><label>Período:</label>
    <select id="gdays">${[7, 30, 90, 180].map((d) => `<option ${+days === d ? "selected" : ""} value="${d}">${d} dias</option>`).join("")}</select>
    <span class="spacer"></span><span class="meta">${g.length} grupos com vítimas no período</span></div>
    <div class="grid"><div class="card span-12"><div class="chart-box" style="height:320px"><canvas id="c-g"></canvas></div></div>
    <div class="card span-12"><div class="table-wrap"><table><tr><th>#</th><th>Grupo</th><th>Vítimas</th><th>Últimos 7 dias</th><th>Países</th><th>Última vítima</th></tr>
    ${g.map((r, i) => `<tr class="click" onclick="go('ransomware',{group:${JSON.stringify(r.group_name).replace(/"/g, "&quot;")}})"><td>${i + 1}</td><td><span class="pill group">${esc(r.group_name)}</span></td>
      <td><b>${r.total}</b></td><td>${r.last_7d}</td><td>${r.countries}</td><td>${fmtDate(r.last_seen)}</td></tr>`).join("") || `<tr><td colspan="6">${empty("Sem dados.")}</td></tr>`}
    </table></div></div></div>`;
  $("#gdays").onchange = (e) => go("groups", { days: e.target.value });
  const top = g.slice(0, 20);
  chart($("#c-g"), "bar", top.map((r) => r.group_name), top.map((r) => r.total), { colors: "#818cf8", onClick: (x) => go("ransomware", { group: x }) });
};

// ---- Vulnerabilidades
pages.vulns = async (params) => {
  if (params.tab === "vendors") return vendorsView(params);
  const quick = [["Todas as CVEs", {}], ["Crítica", { severity: "CRITICAL" }], ["Exploração ativa", { exploit_status: "in_the_wild" }],
    ["Weaponizada", { exploit_status: "weaponized" }], ["PoC disponível", { exploit_status: "poc" }], ["Corrigir imediatamente", { action: "Corrigir imediatamente" }]];
  const cur = JSON.stringify({ severity: params.severity, exploit_status: params.exploit_status, action: params.action });
  await listPage({
    endpoint: "/api/cves", exportKind: "cves", params,
    before: `<div class="chips"><a class="chip active" href="#/vulns">Banco de CVEs</a><a class="chip" href="#/vulns?tab=vendors">Por fabricante</a><span class="spacer"></span>
      ${quick.map(([l, q]) => `<a class="chip ${JSON.stringify({ severity: q.severity, exploit_status: q.exploit_status, action: q.action }) === cur ? "active" : ""}" href="#/vulns?${qsOf({ ...q, sort: "priority" })}">${l}</a>`).join("")}</div>`,
    filtersHtml: `<input type="search" name="q" placeholder="CVE, fabricante, produto, descrição…">
      <select name="exploit_status"><option value="">Exploração: todos</option>${Object.entries(EXPLOIT).map(([k, v]) => `<option value="${k}">${v.label}</option>`).join("")}</select>
      <input name="cwe" placeholder="CWE" style="width:100px">
      <label class="switch"><input type="checkbox" name="kev"> Só KEV</label>
      <select name="severity"><option value="">Severidade</option><option>CRITICAL</option><option>HIGH</option><option>MEDIUM</option><option>LOW</option></select>
      <input name="vendor" placeholder="Fabricante" style="width:130px">
      <input name="min_cvss" type="number" step="0.1" min="0" max="10" placeholder="CVSS ≥" style="width:90px">
      <input name="min_epss" type="number" step="0.01" min="0" max="1" placeholder="EPSS ≥" style="width:90px">
      ${daysSel}
      <select name="sort"><option value="date">Mais recentes</option><option value="priority">Maior prioridade</option><option value="cvss">Maior CVSS</option><option value="epss">Maior EPSS</option></select>`,
    columns: ["Vulnerabilidade", "Data", "CVSS", "EPSS (30 dias)", "Exploração", "Prioridade", "Fabricante / Produto"],
    row: (c) => `<td class="desc" style="max-width:460px"><b class="mono">${esc(c.cve_id)}</b> ${c.kev ? '<span class="pill kev">CISA KEV</span> ' : ""}${c.ransomware_use === "Known" ? '<span class="pill CRITICAL">Ransomware</span> ' : ""}<span class="meta mono">${esc((c.cwe || "").replace(/,/g, ", "))}</span>
        <div class="clamp">${esc(c.description)}</div></td>
      <td class="nowrap">${fmtDate(params.kev ? c.kev_date || c.published : c.published, false)}</td>
      <td class="nowrap">${c.cvss != null ? `<b style="color:${cvssColor(c.cvss)}">${c.cvss}</b> ` : ""}${sevPill(c.severity)}</td>
      <td class="nowrap">${pct(c.epss)}${c.epss_percentile != null ? `<div class="meta">p${Math.round(c.epss_percentile * 100)}</div>` : ""}</td>
      <td>${exploitPill(c.exploit_status)}</td>
      <td class="nowrap">${c.priority != null ? `<b style="color:${prioColor(c.priority)}">${c.priority}</b>/100<div class="meta">${esc(c.action || "")}</div>` : "—"}</td>
      <td>${esc(c.vendor)}${vendProv(c)}<br><span class="meta">${esc(c.product)}</span></td>`,
    onRow: (c) => cveModal(c),
  });
};
async function cveModal(c) {
  modal(`<h2 class="mono">${esc(c.cve_id)}</h2>${c.kev ? '<span class="pill kev">CISA KEV</span> ' : ""}${sevPill(c.severity)} ${exploitPill(c.exploit_status)}
    <p>${esc(c.description)}</p>
    <dl class="kv"><dt>Prioridade</dt><dd>${c.priority != null ? `<b style="color:${prioColor(c.priority)}">${c.priority}/100</b> · ${esc(c.action || "")}` : "—"}
      <div class="meta">Combina CVSS, EPSS, status de exploração e uso por ransomware.</div></dd>
    <dt>CWE</dt><dd>${(c.cwe || "").split(",").filter(Boolean).map((w) => `<a target="_blank" rel="noopener" href="https://cwe.mitre.org/data/definitions/${w.replace("CWE-", "")}.html">${w}</a>`).join(", ") || "—"}</dd>
    <dt>Divulgação original</dt><dd id="cve-adv">carregando…</dd>
    <dt>Exploits públicos</dt><dd id="cve-ex">carregando…</dd>
    <dt>CVSS</dt><dd>${c.cvss ?? "—"} <span class="mono meta">${esc(c.vector)}</span></dd>
    <dt>EPSS</dt><dd>${pct(c.epss)} ${c.epss_percentile != null ? `(percentil ${pct(c.epss_percentile)})` : ""}</dd>
    <dt>Fabricante / Produto</dt><dd>${esc(c.vendor || "—")}${vendProv(c)} / ${esc(c.product || "—")}</dd>
    <dt>Publicada</dt><dd>${fmtDate(c.published)}</dd><dt>Modificada</dt><dd>${fmtDate(c.modified)}</dd>
    ${c.kev ? `<dt>Adicionada ao KEV</dt><dd>${fmtDate(c.kev_date, false)}</dd><dt>Prazo CISA</dt><dd>${esc(c.kev_due || "—")}</dd>
      <dt>Nome KEV</dt><dd>${esc(c.kev_name || "—")}</dd><dt>Uso por ransomware</dt><dd>${esc(c.ransomware_use || "—")}</dd>` : ""}
    <dt>Referências</dt><dd><a target="_blank" rel="noopener" href="https://nvd.nist.gov/vuln/detail/${esc(c.cve_id)}">NVD</a> ·
      <a target="_blank" rel="noopener" href="https://www.cve.org/CVERecord?id=${esc(c.cve_id)}">CVE.org</a> ·
      <a target="_blank" rel="noopener" href="https://github.com/search?q=${esc(c.cve_id)}&type=repositories">GitHub (PoCs)</a></dd>
    <dt>Todas as referências</dt><dd id="cve-refs">carregando…</dd></dl>
    <div id="misp-box"></div>`);
  mispBox("cves", c.cve_id, `Criar no MISP um evento com a vulnerabilidade ${c.cve_id} e seu contexto (CVSS, EPSS, KEV, prioridade)?`);
  const d = Array.isArray(c.refs) ? c : await api(`/api/cves/${encodeURIComponent(c.cve_id)}/details`).catch(() => null);
  if (!d || !$("#cve-adv")) return;
  $("#cve-adv").innerHTML = d.advisory
    ? `<a target="_blank" rel="noopener" href="${safeUrl(d.advisory)}">${esc(hostOf(d.advisory))}</a>${d.cna ? ` <span class="meta">· CNA ${esc(d.cna)}</span>` : ""}
       <div class="meta mono" style="word-break:break-all">${esc(d.advisory)}</div>`
    : d.refs_loaded ? "não identificada nas referências" : "referências ainda não carregadas";
  $("#cve-ex").innerHTML = (d.exploit_links.map((e) => `<div><span class="pill ${e.source === "Metasploit" ? "HIGH" : "CRITICAL"}">${esc(e.source)}</span>
      <a target="_blank" rel="noopener" href="${safeUrl(e.url)}">${esc(e.title || e.url)}</a></div>`).join("") || `<span class="meta">nenhum exploit público conhecido</span>`) +
    `<div style="margin-top:4px"><a target="_blank" rel="noopener" href="${esc(d.exploitdb_search)}">Buscar ${esc(c.cve_id)} no Exploit-DB →</a></div>`;
  const refs = d.refs || [];
  $("#cve-refs").innerHTML = refs.length ? `<div class="ref-list">${refs.map((r, i) => `<div ${i >= 8 ? 'class="more-ref" hidden' : ""}>
      <a target="_blank" rel="noopener" href="${safeUrl(r.url)}">${esc(hostOf(r.url))}</a> ${(r.tags || []).map((t) => `<span class="pill">${esc(t)}</span>`).join(" ")}
      <div class="meta mono" style="word-break:break-all">${esc(r.url)}</div></div>`).join("")}</div>
    ${refs.length > 8 ? `<button class="btn ghost sm" id="refs-more">mostrar todas (${refs.length})</button>` : ""}` : "—";
  const more = $("#refs-more");
  if (more) more.onclick = () => { document.querySelectorAll(".more-ref").forEach((x) => (x.hidden = false)); more.remove(); };
}
async function vendorsView(params) {
  const list = await api(`/api/cves/vendors?${qsOf({ q: params.q })}`);
  view.innerHTML = `<div class="chips"><a class="chip" href="#/vulns">Banco de CVEs</a><a class="chip active" href="#/vulns?tab=vendors">Por fabricante</a></div>
    <form class="filters" id="vf"><input type="search" name="q" placeholder="Fabricante…" value="${esc(params.q || "")}"><button class="btn">Filtrar</button></form>
    <div class="card"><div class="table-wrap"><table><tr><th>Fabricante</th><th>CVEs</th><th>Críticas</th><th>No KEV</th><th>Com exploit</th><th>Maior prioridade</th><th>Última CVE</th></tr>
    ${list.map((v) => `<tr class="click" data-v="${esc(v.vendor)}"><td><b>${esc(v.vendor)}</b></td><td>${fmtNum(v.total)}</td>
      <td>${v.critical ? `<b style="color:var(--crit)">${v.critical}</b>` : 0}</td><td>${v.kev ? `<span class="pill kev">${v.kev}</span>` : 0}</td>
      <td>${v.exploitable}</td><td>${v.max_priority != null ? `<b style="color:${prioColor(v.max_priority)}">${v.max_priority}</b>` : "—"}</td><td>${fmtDate(v.last, false)}</td></tr>`).join("") || `<tr><td colspan="7">${empty("Sem dados.")}</td></tr>`}
    </table></div></div>`;
  $("#vf").onsubmit = (e) => { e.preventDefault(); go("vulns", { tab: "vendors", q: e.target.q.value.trim() }); };
  view.querySelectorAll("tr[data-v]").forEach((tr) => (tr.onclick = () => go("vulns", { vendor: tr.dataset.v, sort: "priority" })));
}

// ---- Notícias
pages.news = async (params) => {
  const feeds = await api("/api/news/feeds");
  const size = CFG?.ui?.page_size || 50, offset = +(params.offset || 0);
  const data = await api(`/api/news?${qsOf({ ...params, limit: size, offset })}`);
  view.innerHTML = `<form class="filters" id="filters"><input type="search" name="q" placeholder="Buscar nas notícias…">
    <select name="feed">${opts(feeds, "Todas as fontes")}</select>${daysSel}
    <button class="btn">Filtrar</button><button class="btn ghost" type="button" id="clear-f">Limpar</button><span class="spacer"></span>
    <a class="btn ghost" href="/api/export/news.csv?${qsOf(params)}">⬇ CSV</a></form>
    <div class="card"><div class="list">${data.items.map((n) => `
      <div class="list-item"><div class="grow"><a href="${safeUrl(n.link)}" target="_blank" rel="noopener"><b>${esc(n.title)}</b></a>
      <div class="meta">${esc(n.feed)} · ${fmtDate(n.published)}</div><div class="meta clamp" style="margin-top:4px">${esc(n.summary)}</div></div></div>`).join("") || empty("Nenhuma notícia.")}</div>
    <div class="pager">${fmtNum(data.total)} notícias <button class="btn ghost sm" id="prev" ${offset <= 0 ? "disabled" : ""}>‹</button><button class="btn ghost sm" id="next" ${offset + size >= data.total ? "disabled" : ""}>›</button></div></div>`;
  const form = $("#filters");
  for (const [k, v] of Object.entries(params)) if (form.elements[k]) form.elements[k].value = v;
  form.onsubmit = (e) => { e.preventDefault(); go("news", Object.fromEntries(new FormData(form))); };
  $("#clear-f").onclick = () => go("news");
  $("#prev").onclick = () => go("news", { ...params, offset: Math.max(0, offset - size) });
  $("#next").onclick = () => go("news", { ...params, offset: offset + size });
};

// ---- IOCs
const torPill = (i) => (i.tor ? ' <span class="pill tor" title="Nó de saída Tor (lista do Tor Project)">Tor</span>' : "");
pages.iocs = async (params) => {
  const f = await api("/api/iocs/facets");
  await listPage({
    endpoint: "/api/iocs", exportKind: "iocs", params,
    before: `<div class="chips">${["", ...f.types].map((t) => `<a class="chip ${(params.type || "") === t ? "active" : ""}" href="#/iocs?${qsOf({ ...params, type: t, offset: "" })}">${t || "Todos os tipos"}</a>`).join("")}</div>`,
    extraButtons: `<a class="btn ghost" href="/api/export/iocs.txt?${qsOf(params)}" title="Lista simples para bloqueio">⬇ TXT</a>
      <button type="button" class="btn ghost" id="misp-iocs" title="Cria um evento no MISP com os IOCs deste filtro">⇄ Enviar ao MISP</button>`,
    filtersHtml: `<input type="search" name="q" placeholder="IP, domínio, URL, hash, tag…">
      <select name="type">${opts(f.types, "Todos os tipos")}</select>
      <select name="source">${opts(f.sources, "Todas as fontes")}</select>
      <select name="malware">${opts(f.malware, "Malware / ferramenta")}</select>${daysSel}
      <label class="switch"><input type="checkbox" name="active"> Apenas ativos</label>
      <label class="switch" title="IPs que estão na lista de nós de saída do Tor Project"><input type="checkbox" name="tor"> Só saídas Tor</label>`,
    columns: ["Primeira vez", "IOC", "Tipo", "Malware / ferramenta", "Fonte", "Confiança", "Contexto"],
    row: (i) => `<td class="nowrap">${fmtDate(i.first_seen)}<div class="meta">visto ${ago(i.last_seen || i.first_seen)}</div></td><td class="mono" style="word-break:break-all">${esc(i.ioc)}${torPill(i)}</td>
      <td class="nowrap">${esc(i.type)}</td><td>${esc(i.malware)}</td><td class="nowrap">${esc(i.source)}</td>
      <td>${i.confidence ?? "—"}</td><td class="desc">${esc(i.tags)}</td>`,
    onRow: (i) => {
      modal(`<h2 class="mono" style="word-break:break-all">${esc(i.ioc)}</h2><button class="btn sm" id="copy">Copiar</button>
        <dl class="kv"><dt>Tipo</dt><dd>${esc(i.type)}${i.tor ? ` ${torPill(i)} <span class="meta">nó de saída Tor: o tráfego pode ser de qualquer usuário da rede Tor, bloquear pode afetar usuários legítimos</span>` : ""}</dd><dt>Malware</dt><dd>${esc(i.malware)}</dd><dt>Fonte</dt><dd>${esc(i.source)}</dd>
        <dt>Primeira vez</dt><dd>${fmtDate(i.first_seen)}</dd><dt>Confiança</dt><dd>${i.confidence ?? "—"}</dd><dt>Tags / contexto</dt><dd>${esc(i.tags)}</dd>
        <dt>Referência</dt><dd>${i.reference ? `<a target="_blank" rel="noopener" href="${safeUrl(i.reference)}">${esc(i.reference)}</a>` : "—"}</dd></dl>`);
      $("#copy").onclick = () => navigator.clipboard.writeText(i.ioc).then(() => toast("Copiado"));
    },
  });
  const mb = $("#misp-iocs");
  if (mb) mb.onclick = () => mispPushIocs(params);
};

// ---- Watchlist & alertas
function watchItem(w) {
  const alt = w.display !== w.term ? `<div class="meta wl-terms" title="${esc(w.term)}">${esc(w.term)}</div>` : "";
  const scope = ["cves", "any"].includes(w.category) ? ` · <select class="wl-scope" data-scope="${w.id}" title="Quais CVEs geram alerta">${Object.entries(CVE_SCOPE).map(([k, l]) => `<option value="${k}" ${(w.cve_scope || "all") === k ? "selected" : ""}>${l}</option>`).join("")}</select>` : "";
  const since = w.since ? ` · desde ${fmtDate(w.since, false)}` : "";
  return `<div class="list-item"><input type="checkbox" ${w.enabled ? "checked" : ""} data-toggle="${w.id}" title="Ativo">
    <div class="grow"><a href="#/alerts?watch_id=${w.id}"><b>${esc(w.display)}</b></a>${alt}
    <div class="meta">${w.category.split(",").map((c) => TYPE_LABEL[c] || c).join(" + ")}${w.news_scope === "security" ? " (só TI/segurança)" : ""}${scope}${since} · ${w.hits} ocorrências${w.unread ? ` · <b style="color:var(--crit)">${w.unread} novas</b>` : ""}</div></div>
    <button class="icon-btn" data-del="${w.id}" title="Remover">🗑</button></div>`;
}

function watchGroups(wl) {
  const groups = {};
  wl.forEach((w) => (groups[w.grp || ""] ||= []).push(w));
  return Object.entries(groups).map(([g, ws]) => g
    ? `<details class="wl-group"><summary>${esc(g)} <span class="meta">${ws.length} · ${fmtNum(ws.reduce((s, w) => s + w.hits, 0))} ocorrências${ws.some((w) => w.unread) ? ` · <b style="color:var(--crit)">${ws.reduce((s, w) => s + w.unread, 0)} novas</b>` : ""}</span></summary>${ws.map(watchItem).join("")}</details>`
    : ws.map(watchItem).join("")).join("");
}

async function vendorPicker() {
  const cat = await api("/api/watchlist/vendors");
  modal(`<h2>Fornecedores de segurança</h2>
    <p class="meta">${esc(cat.note)}</p>
    <div class="vendor-opts filters">
      <label>Procurar em <select id="vcat"><option value="cves">CVEs</option><option value="any">Tudo (CVEs, notícias, vítimas, IOCs)</option></select></label>
      <label>CVEs <select id="vscope"><option value="auto">filtro recomendado de cada fornecedor</option>${Object.entries(CVE_SCOPE).map(([k, l]) => `<option value="${k}">${l}</option>`).join("")}</select></label>
      <label>Histórico <select id="vsince"><option value="30">últimos 30 dias</option><option value="90">últimos 90 dias</option><option value="365">último ano</option><option value="0">tudo</option></select></label>
    </div>
    ${cat.categories.map((c) => `<div class="vendor-cat"><label class="vendor-cat-h"><input type="checkbox" data-cat="${c.id}"> <b>${esc(c.name)}</b></label>
      <div class="meta">${esc(c.gartner)}</div>
      <div class="vendor-grid">${c.vendors.map((v, i) => `<label class="vendor ${v.watch_id ? "on" : ""}" title="${esc(v.terms)}${v.cve_scope ? " · filtro recomendado: " + CVE_SCOPE[v.cve_scope] : ""}${v.note ? " · " + esc(v.note) : ""}${v.noisy ? " · nome genérico, pode gerar muitos alertas" : ""}">
        <input type="checkbox" data-c="${c.id}" data-i="${i}" ${v.watch_id ? "checked disabled" : ""}> ${esc(v.name)}${v.noisy ? ' <span class="meta">⚠</span>' : ""}${v.watch_id ? ' <span class="meta">✓</span>' : ""}</label>`).join("")}</div></div>`).join("")}
    <p class="meta">✓ = já monitorado · ⚠ = nome genérico (Cisco/IBM/Huawei aparecem em muitas CVEs), desmarcado por padrão no "marcar grupo".</p>
    <div style="display:flex;gap:8px;justify-content:flex-end"><span class="meta grow" id="vcount"></span><button class="btn" id="vadd">Adicionar selecionados</button></div>`);
  const box = $("#modal-body");
  const picked = () => [...box.querySelectorAll("input[data-c]:checked:not(:disabled)")];
  const count = () => { $("#vcount").textContent = `${picked().length} selecionado(s)`; };
  box.querySelectorAll("input[data-cat]").forEach((cb) => (cb.onchange = () => {
    const c = cat.categories.find((x) => x.id === cb.dataset.cat);
    box.querySelectorAll(`input[data-c="${cb.dataset.cat}"]:not(:disabled)`).forEach((v) => { v.checked = cb.checked && !c.vendors[+v.dataset.i].noisy; });
    count();
  }));
  box.querySelectorAll("input[data-c]").forEach((v) => (v.onchange = count));
  count();
  $("#vadd").onclick = async () => {
    const vendors = picked().map((v) => {
      const c = cat.categories.find((x) => x.id === v.dataset.c), it = c.vendors[+v.dataset.i];
      return { name: it.name, terms: it.terms, group: c.name, cve_scope: it.cve_scope || "relevant" };
    });
    if (!vendors.length) return toast("Selecione ao menos um fornecedor");
    $("#vadd").disabled = true;
    try {
      const r = await api("/api/watchlist/bulk", { method: "POST", body: { vendors, category: $("#vcat").value, cve_scope: $("#vscope").value, since_days: +$("#vsince").value } });
      closeModal();
      toast(`${r.added} fornecedor(es) adicionado(s) · ${r.matches} alerta(s) gerado(s)${r.skipped ? ` · ${r.skipped} já existiam` : ""}`);
      render();
    } catch (err) { toast("Erro: " + err.message); $("#vadd").disabled = false; }
  };
}

pages.alerts = async (params) => {
  const [wl, al] = await Promise.all([api("/api/watchlist"), api(`/api/alerts?${qsOf({ unread: params.unread, type: params.type, watch_id: params.watch_id, limit: 200 })}`)]);
  view.innerHTML = `<div class="grid">
    <div class="card span-4"><h3>Watchlist</h3>
      <p class="meta" style="margin-top:-6px">Termos monitorados (nome da empresa, domínio, fabricante, produto, malware…). Cada coleta gera alertas para novas ocorrências.</p>
      <form id="wform" class="filters"><input name="term" placeholder="Ex.: minhaempresa.com.br  ·  Trend Micro|Apex One|=trendmicro" required style="flex:1"
          title="Alternativas separadas por | · cada uma é buscada como palavra inteira · =nome casa exatamente com o fabricante da CVE (CPE do NVD)">
        <select name="category">${WATCH_TYPES.slice().reverse().map((k) => `<option value="${k}">${TYPE_LABEL[k]}</option>`).join("")}</select>
        <button class="btn">Adicionar</button></form>
      <p class="meta wl-hint">Use <code>|</code> para alternativas e <code>=fabricante</code> para casar o fabricante exato da CVE.</p>
      <button class="btn ghost sm" id="wvendors" style="margin-bottom:10px">+ Fornecedores de segurança (Gartner)</button>
      <div class="list">${watchGroups(wl) || empty("Nenhum termo cadastrado.")}</div></div>
    <div class="card span-8"><h3>Alertas
      <span class="more"><select id="atype">${opts([], "Todos os tipos")}${["victims", "cves", "news", "iocs", "status", "infostealers"].map((t) => `<option value="${t}" ${params.type === t ? "selected" : ""}>${TYPE_LABEL[t]}</option>`).join("")}</select>
      <label class="switch"><input type="checkbox" id="aunread" ${params.unread ? "checked" : ""}> não lidos</label>
      <button class="btn ghost sm" id="readall">Marcar todos como lidos</button> <button class="btn danger sm" id="clearall">Limpar</button></span></h3>
      ${params.watch_id ? `<p class="meta">Filtrando por um termo · <a href="#/alerts">mostrar todos</a></p>` : ""}
      <div class="table-wrap"><table><tr><th></th><th>Termo</th><th>Tipo</th><th>Item</th><th>Data</th></tr>
      ${al.items.map((a) => `<tr class="click" data-type="${a.item_type}" data-id="${esc(a.item_id)}" data-aid="${(a.ids || [a.id]).join(",")}"><td>${a.read ? "" : "🔴"}</td><td><b>${esc(a.term)}</b></td>
        <td class="nowrap">${TYPE_LABEL[a.item_type]}</td><td>${esc(a.title)}${a.cve ? cveAlertLinks(a.cve) : ""}</td><td class="nowrap">${fmtDate(a.item_date, false)}</td></tr>`).join("") || `<tr><td colspan="5">${empty("Nenhum alerta.")}</td></tr>`}
      </table></div><div class="pager">${fmtNum(al.total)} alertas · o mesmo item que casa com vários termos aparece uma vez, com os termos juntos</div></div></div>`;
  $("#wform").onsubmit = async (e) => {
    e.preventDefault();
    try {
      const r = await api("/api/watchlist", { method: "POST", body: Object.fromEntries(new FormData(e.target)) });
      toast(`Termo adicionado · ${r.matches} ocorrência(s) nos dados já coletados`);
      render();
    } catch (err) { toast("Erro: " + err.message); }
  };
  view.querySelectorAll("[data-del]").forEach((b) => (b.onclick = async () => {
    if (!confirm("Remover este termo e seus alertas?")) return;
    await api(`/api/watchlist/${b.dataset.del}`, { method: "DELETE" }); render();
  }));
  view.querySelectorAll("[data-toggle]").forEach((c) => (c.onchange = () => api(`/api/watchlist/${c.dataset.toggle}`, { method: "PATCH", body: { enabled: c.checked } })));
  view.querySelectorAll("[data-scope]").forEach((s) => (s.onchange = async () => {
    const r = await api(`/api/watchlist/${s.dataset.scope}`, { method: "PATCH", body: { cve_scope: s.value } });
    toast(`Filtro de CVEs: ${CVE_SCOPE[s.value]}${r.matches ? ` · ${r.matches} alerta(s) novo(s)` : ""}`);
  }));
  $("#wvendors").onclick = vendorPicker;
  $("#atype").onchange = (e) => go("alerts", { ...params, type: e.target.value });
  $("#aunread").onchange = (e) => go("alerts", { ...params, unread: e.target.checked ? 1 : "" });
  $("#readall").onclick = async () => { await api("/api/alerts/read", { method: "POST", body: { ids: [] } }); render(); };
  $("#clearall").onclick = async () => { if (confirm("Apagar todos os alertas?")) { await api("/api/alerts", { method: "DELETE" }); render(); } };
  view.querySelectorAll("tr.click").forEach((tr) => (tr.onclick = async (e) => {
    if (e.target.closest("a")) return; // links de divulgação/exploit abrem direto
    await api("/api/alerts/read", { method: "POST", body: { ids: tr.dataset.aid.split(",").map(Number) } });
    tr.firstElementChild.textContent = "";
    openAlert(tr.dataset.type, tr.dataset.id);
    updateBadge();
  }));
};
function cveAlertLinks(c) {
  const ex = c.exploits[0];
  return `<div class="alert-links">${exploitPill(c.exploit_status)}${c.kev ? '<span class="pill kev">KEV</span>' : ""}
    ${c.advisory ? `<a target="_blank" rel="noopener" href="${safeUrl(c.advisory)}" title="${esc(c.advisory)}">📄 Divulgação original · ${esc(hostOf(c.advisory))}</a>`
      : `<span class="meta">divulgação original: ${c.in_db ? "buscando nas referências…" : "abra para buscar no NVD"}</span>`}
    ${ex ? `<a target="_blank" rel="noopener" href="${safeUrl(ex.url)}" title="${esc(ex.title)}">💥 ${esc(ex.source)}${c.exploits.length > 1 ? ` (+${c.exploits.length - 1})` : ""}</a>`
      : `<a target="_blank" rel="noopener" href="${esc(c.exploitdb_search)}" class="meta">buscar no Exploit-DB</a>`}</div>`;
}
async function openAlert(type, id) {
  if (type === "status") { closeModal(); location.hash = "#/status"; return setTimeout(() => statusModal(id.split("|")[0]), 400); }
  if (type === "infostealers") { closeModal(); location.hash = "#/exposure"; return; }
  let it;
  try { it = await api(type === "cves" ? `/api/cves/${encodeURIComponent(id)}/details` : `/api/item/${type}/${encodeURIComponent(id)}`); }
  catch (err) { return toast(err.message, 6000); }
  if (type === "cves") return cveModal(it);
  if (type === "victims") return victimModal(it);
  if (type === "news") return openExternal(it.link);
  modal(`<h2 class="mono" style="word-break:break-all">${esc(it.ioc)}</h2><dl class="kv"><dt>Tipo</dt><dd>${esc(it.type)}</dd><dt>Malware</dt><dd>${esc(it.malware)}</dd>
    <dt>Fonte</dt><dd>${esc(it.source)}</dd><dt>Visto</dt><dd>${fmtDate(it.first_seen)}</dd><dt>Tags</dt><dd>${esc(it.tags)}</dd>
    <dt>Referência</dt><dd>${it.reference ? `<a target="_blank" rel="noopener" href="${safeUrl(it.reference)}">${esc(it.reference)}</a>` : "—"}</dd></dl>`);
}
const showVictim = (id) => openAlert("victims", id);
const showCve = (id) => openAlert("cves", id);
window.showVictim = showVictim;

// ---- Status de serviços
const LVL = { 0: ["ok", "Operacional"], 1: ["att", "Atenção"], 2: ["warn", "Instável"], 3: ["down", "Fora do ar"], null: ["none", "Sem dados"] };
const lvl = (l) => LVL[l ?? null] || LVL.null;
const SIG_LABEL = { statuspage: "Página de status", feed: "Página de status", probe: "Teste de conexão daqui", news: "Relatos na imprensa", ioda: "IODA (internet)" };
function statusBar(hist, slots = 48) {
  // últimas 24 h em blocos de 30 min; cada bloco mostra o pior nível visto nele
  const now = Date.now(), step = 24 * 3600e3 / slots, cells = Array(slots).fill(undefined);
  for (const [ts, l] of hist) {
    const i = Math.floor((new Date(ts + "Z").getTime() - (now - 24 * 3600e3)) / step);
    if (i >= 0 && i < slots && l != null) cells[i] = Math.max(cells[i] ?? -1, l);
  }
  return `<div class="sbar" title="Últimas 24 h">${cells.map((l) => `<i class="${l === undefined ? "" : lvl(l)[0]}"></i>`).join("")}</div>`;
}
function statusTile(s) {
  const [cls, label] = lvl(s.level);
  return `<div class="stile ${cls}" data-sid="${esc(s.id)}">
    <div class="stile-head"><span class="dot ${cls}"></span><b>${esc(s.name)}</b><span class="spacer"></span><span class="pill st-${cls}">${label}</span></div>
    <div class="meta stile-sum">${esc(s.summary || "aguardando a primeira verificação…")}</div>
    ${statusBar(s.history || [])}
    <div class="meta">${s.checked ? "verificado " + ago(s.checked) : ""}${s.changed && s.level ? ` · nesse estado desde ${fmtDate(s.changed)}` : ""}${s.latency_ms ? ` · ${s.latency_ms} ms` : ""}</div></div>`;
}
pages.status = async (params) => {
  const d = await api("/api/status");
  const active = d.services.filter((s) => s.enabled);
  const cnt = (l) => active.filter((s) => (s.level ?? null) === l).length;
  const groups = [...new Set(active.map((s) => s.grp))];
  const problems = active.filter((s) => s.level >= 1).sort((a, b) => b.level - a.level);
  view.innerHTML = `<div class="kpis">
      ${[[3, "crit"], [2, "warn"], [1, "att"], [0, "ok"]].map(([l, c]) => `<div class="kpi ${c}"><div class="label">${lvl(l)[1]}</div><div class="value">${cnt(l)}</div>
        <div class="sub">${{ 3: "serviços sem resposta ou com queda grave", 2: "degradação parcial ou vários relatos", 1: "relatos isolados, lentidão ou manutenção", 0: "nenhum sinal de problema" }[l]}</div></div>`).join("")}</div>
    <div class="card"><h3>Como funciona<span class="more"><button class="btn sm" id="st-check" ${d.running ? "disabled" : ""}>${d.running ? "⟳ verificando…" : "⟳ Verificar agora"}</button>
      <button class="btn ghost sm" id="st-add">+ Adicionar serviço</button> <button class="btn ghost sm" id="st-manage">Gerenciar</button></span></h3>
      <p class="meta" style="margin-top:-6px">Cada serviço combina os sinais disponíveis: <b>página de status oficial</b>, <b>teste de conexão</b> feito desta máquina,
      <b>relatos na imprensa</b> nas últimas ${d.config.news_hours} h (o mais próximo do Downdetector, que não tem API pública) e o <b>IODA</b> para quedas de internet no país.
      Verificação a cada ${d.config.interval_minutes} min (imprensa a cada ${d.config.news_interval_minutes} min) · última: ${d.run.last_run ? ago(d.run.last_run) : "nunca"}.
      Mudança para <b>${lvl(d.config.alert_level)[1].toLowerCase()}</b> ou pior gera alerta${CFG?.notifications?.enabled ? " e notificação no webhook" : ""}.</p>
      ${problems.length ? `<div class="list">${problems.map((s) => `<div class="list-item click-row" data-sid="${esc(s.id)}"><span class="dot ${lvl(s.level)[0]}"></span>
        <div class="grow"><b>${esc(s.name)}</b> <span class="pill st-${lvl(s.level)[0]}">${lvl(s.level)[1]}</span><div class="meta">${esc(s.summary)}</div></div></div>`).join("")}</div>`
        : `<div class="empty">Nenhum serviço com sinal de problema agora.</div>`}</div>
    ${groups.map((g) => `<h4 class="section-title">${esc(g)}</h4><div class="stiles">${active.filter((s) => s.grp === g).map(statusTile).join("")}</div>`).join("")}`;
  view.querySelectorAll("[data-sid]").forEach((el) => (el.onclick = () => statusModal(el.dataset.sid)));
  $("#st-check").onclick = async () => { await api("/api/status/check", { method: "POST" }); toast("Verificação iniciada"); setTimeout(render, 1500); };
  $("#st-add").onclick = statusAddForm;
  $("#st-manage").onclick = () => statusManage(d.services);
  if (params.id) statusModal(params.id);
  refreshTimer = setTimeout(render, d.running ? 4000 : 60000);
};
async function statusModal(sid) {
  const s = await api(`/api/status/${encodeURIComponent(sid)}`);
  const [cls, label] = lvl(s.level);
  const pagesLinks = s.statuspage.map((u) => `<a target="_blank" rel="noopener" href="${esc(u)}">${esc(hostOf(u))}</a>`).join(" · ");
  modal(`<h2><span class="dot ${cls}"></span> ${esc(s.name)} <span class="pill st-${cls}">${label}</span></h2>
    ${s.extra ? `<p class="meta">${esc(s.extra)}</p>` : ""}
    <div class="table-wrap"><table><tr><th>Sinal</th><th>Situação</th><th>Detalhe</th></tr>
      ${s.signals.map((x) => `<tr><td class="nowrap">${SIG_LABEL[x.kind] || x.kind}${x.url ? `<div class="meta"><a target="_blank" rel="noopener" href="${esc(x.url)}">abrir ↗</a></div>` : ""}</td>
        <td><span class="pill st-${lvl(x.level)[0]}">${lvl(x.level)[1]}</span></td><td class="desc">${esc(x.msg)}</td></tr>`).join("") || `<tr><td colspan="3">${empty("Ainda não verificado.")}</td></tr>`}</table></div>
    <h4 class="section-title">Últimos 7 dias</h4><canvas id="st-chart" height="90"></canvas>
    <h4 class="section-title">Relatos na imprensa</h4>
    ${s.reports.length ? `<div class="list">${s.reports.map((r) => `<div class="list-item"><div class="grow"><a target="_blank" rel="noopener" href="${safeUrl(r.link)}">${esc(r.title)}</a>
      <div class="meta">${esc(r.source)} · ${fmtDate(r.published)}</div></div></div>`).join("")}</div>` : empty(s.news ? `Nenhum relato guardado para “${esc(s.news)}”.` : "Este serviço não busca relatos na imprensa.")}
    <p class="meta" style="margin-top:12px">${pagesLinks ? `Páginas de status: ${pagesLinks} · ` : ""}${s.probe ? `Teste: <span class="mono">${esc(s.probe)}</span> · ` : ""}
      <a target="_blank" rel="noopener" href="${esc(s.downdetector)}">procurar no Downdetector ↗</a></p>`);
  const pts = s.history.filter((h) => h.latency_ms);
  if (pts.length) {
    charts.push(new Chart($("#st-chart"), { type: "line", data: { labels: pts.map((h) => fmtDate(h.ts)), datasets: [{ label: "Tempo de resposta (ms)", data: pts.map((h) => h.latency_ms),
      borderColor: cssVar("--accent"), pointRadius: 0, borderWidth: 1.5, tension: 0.2 }] },
      options: { plugins: { legend: { display: false } }, scales: { x: { display: false }, y: { ticks: { color: cssVar("--muted") }, grid: { color: cssVar("--border") } } } } }));
  } else $("#st-chart").replaceWith(Object.assign(document.createElement("div"), { className: "meta", textContent: `${s.history.length} verificações; sem teste de conexão para traçar o tempo de resposta.` }));
}
function statusAddForm() {
  modal(`<h2>Adicionar serviço</h2><form id="st-form" class="form-grid">
    <label>Nome</label><input name="name" required placeholder="Ex.: Portal do meu fornecedor">
    <label>Grupo</label><input name="grp" value="Meus serviços">
    <label>Páginas de status</label><input name="statuspage" placeholder="https://status.exemplo.com (Atlassian Statuspage; várias separadas por espaço)">
    <label>Só componentes com</label><input name="components" placeholder="opcional, ex.: pix">
    <label>URL para testar</label><input name="probe" placeholder="https://www.exemplo.com.br (teste de conexão daqui)">
    <label>Termos na imprensa</label><input name="news" placeholder="Ex.: Exemplo|Exemplo Bank (alternativas com |)">
    <div class="hint">Preencha ao menos um. Para saber se uma página de status é Statuspage, abra <code>/api/v2/summary.json</code> nela.</div>
    <label></label><div><button class="btn">Adicionar</button></div></form>`);
  $("#st-form").onsubmit = async (e) => {
    e.preventDefault();
    try { await api("/api/status/services", { method: "POST", body: Object.fromEntries(new FormData(e.target)) }); closeModal(); toast("Serviço adicionado · verificando…"); setTimeout(render, 2500); }
    catch (err) { toast("Erro: " + err.message, 6000); }
  };
}
function statusManage(all) {
  const groups = [...new Set(all.map((s) => s.grp))];
  modal(`<h2>Serviços monitorados</h2><p class="meta">Desmarque o que não interessa. Serviços que você adicionou podem ser apagados.</p>
    ${groups.map((g) => `<h4 class="section-title">${esc(g)}</h4><div class="vendor-grid">${all.filter((s) => s.grp === g).map((s) => `<label class="vendor">
      <input type="checkbox" data-en="${esc(s.id)}" ${s.enabled ? "checked" : ""}> ${esc(s.name)}${s.custom ? ` <a href="#" data-rm="${esc(s.id)}" title="Apagar">✕</a>` : ""}</label>`).join("")}</div>`).join("")}`);
  $("#modal-body").querySelectorAll("[data-en]").forEach((c) => (c.onchange = () => api(`/api/status/services/${c.dataset.en}`, { method: "PATCH", body: { enabled: c.checked } })));
  $("#modal-body").querySelectorAll("[data-rm]").forEach((a) => (a.onclick = async (e) => {
    e.preventDefault(); if (!confirm("Apagar este serviço e seu histórico?")) return;
    await api(`/api/status/services/${a.dataset.rm}`, { method: "DELETE" }); a.closest("label").remove();
  }));
  $("#modal-close").addEventListener("click", render, { once: true });
}

// ---- Infostealers (Hudson Rock)
const pctOf = (o) => (o && o.perc != null ? `${o.perc}%` : "—");
function pwStats(p) {
  if (!p || !p.has_stats) return "";
  return `<div class="meta">senhas: ${p.totalPass ?? "?"} · muito fracas ${pctOf(p.too_weak)} · fracas ${pctOf(p.weak)} · médias ${pctOf(p.medium)} · fortes ${pctOf(p.strong)}</div>`;
}
function domainCard(x) {
  const l = x.last, d = l?.data || {};
  if (!l) return `<div class="card span-6"><h3>${esc(x.domain)}<span class="more"><button class="btn ghost sm" data-rmd="${esc(x.domain)}">remover</button></span></h3>${empty("Aguardando a primeira consulta…")}</div>`;
  const h = x.history, prev = h.length > 1 ? h[h.length - 2] : null;
  const delta = (k) => (prev && l[k] !== prev[k] ? ` <span class="delta ${l[k] > prev[k] ? "up" : "down"}">${l[k] > prev[k] ? "▲" : "▼"} ${Math.abs(l[k] - prev[k])}</span>` : "");
  return `<div class="card span-6"><h3>${esc(x.domain)}<span class="more meta">consultado ${ago(l.checked)} <button class="btn ghost sm" data-rmd="${esc(x.domain)}">remover</button></span></h3>
    <div class="kpis mini">
      <div class="kpi ${l.employees ? "crit" : ""}"><div class="label">Funcionários</div><div class="value">${fmtNum(l.employees)}${delta("employees")}</div><div class="sub">máquinas com login no domínio${l.last_employee ? " · última " + fmtDate(db8(l.last_employee), false) : ""}</div></div>
      <div class="kpi ${l.users ? "warn" : ""}"><div class="label">Usuários / clientes</div><div class="value">${fmtNum(l.users)}${delta("users")}</div><div class="sub">contas no site${l.last_user ? " · última " + fmtDate(db8(l.last_user), false) : ""}</div></div>
      <div class="kpi"><div class="label">Terceiros</div><div class="value">${fmtNum(l.third_parties)}</div><div class="sub">credenciais de serviços de terceiros</div></div></div>
    ${pwStats(d.employee_passwords)}
    ${(d.families || []).length ? `<h4 class="section-title">Famílias de infostealer</h4><div>${d.families.map(([f, n]) => `<span class="pill">${esc(f)} · ${fmtNum(n)}</span>`).join(" ")}</div>` : ""}
    ${(d.employee_urls || []).length ? `<h4 class="section-title">URLs de login de funcionários nos logs</h4><div class="list">${d.employee_urls.slice(0, 8).map((u) => `<div class="list-item"><div class="grow mono" style="word-break:break-all">${esc(u.url)}</div><span class="meta">${fmtNum(u.occurrence)}×</span></div>`).join("")}</div>` : ""}
    ${(d.third_party_domains || []).length ? `<h4 class="section-title">Serviços de terceiros mais vistos</h4><div>${d.third_party_domains.slice(0, 10).map((t) => `<span class="pill">${esc(t.domain)} · ${fmtNum(t.occurrence)}</span>`).join(" ")}</div>` : ""}</div>`;
}
const db8 = (s) => (s || "").replace(/\.\d+Z$|Z$/, "");
// agrupa os domínios monitorados pela organização dona (um card por empresa); domínios sem org ficam avulsos
function groupExposure(domains) {
  const groups = new Map();
  for (const x of domains) {
    const k = x.org ? "org" + x.org.id : "dom:" + x.domain;
    if (!groups.has(k)) groups.set(k, { name: x.org ? x.org.name : x.domain, org: x.org || null, domains: [] });
    groups.get(k).domains.push(x);
  }
  const score = (g) => g.domains.reduce((a, x) => a + ((x.last && (x.last.employees + x.last.users + x.last.third_parties)) || 0), 0);
  return [...groups.values()].sort((a, b) => score(b) - score(a));
}
function _sum(ds, k, prev) { return ds.reduce((a, x) => { const h = x.history || []; const src = prev ? (h.length > 1 ? h[h.length - 2] : null) : x.last; return a + ((src && src[k]) || 0); }, 0); }
function _mergePairs(ds) { const m = {}; ds.forEach((x) => ((x.last && x.last.data && x.last.data.families) || []).forEach(([k, n]) => (m[k] = (m[k] || 0) + n))); return Object.entries(m).sort((a, b) => b[1] - a[1]); }
function _mergeTP(ds) { const m = {}; ds.forEach((x) => ((x.last && x.last.data && x.last.data.third_party_domains) || []).forEach((t) => (m[t.domain] = (m[t.domain] || 0) + t.occurrence))); return Object.entries(m).sort((a, b) => b[1] - a[1]).map(([domain, occurrence]) => ({ domain, occurrence })); }
function _mergeUrls(ds) { const m = {}; ds.forEach((x) => ((x.last && x.last.data && x.last.data.employee_urls) || []).forEach((u) => (m[u.url] = (m[u.url] || 0) + u.occurrence))); return Object.entries(m).sort((a, b) => b[1] - a[1]).map(([url, occurrence]) => ({ url, occurrence })); }
function exposureCard(g) {
  const ds = g.domains, rm = (dom) => `<button class="btn ghost sm" data-rmd="${esc(dom)}">remover</button>`;
  if (ds.length === 1 && !g.org) return domainCard(ds[0]); // domínio avulso: card por domínio, como antes
  const domList = ds.map((x) => esc(x.domain)).join(" · ");
  const withData = ds.filter((x) => x.last);
  if (!withData.length) return `<div class="card span-6"><h3>${esc(g.name)}<span class="more meta">${ds.length} domínio(s)</span></h3>
    <p class="meta" style="margin-top:-6px">${domList}</p>${empty(ds.every((x) => x.last) ? "Sem exposição encontrada nos domínios." : "Aguardando a primeira consulta…")}
    <div class="list" style="margin-top:8px">${ds.map((x) => `<div class="list-item"><div class="grow mono">${esc(x.domain)}</div>${rm(x.domain)}</div>`).join("")}</div></div>`;
  const emp = _sum(ds, "employees"), usr = _sum(ds, "users"), tp = _sum(ds, "third_parties");
  const delta = (cur, prev) => (cur !== prev ? ` <span class="delta ${cur > prev ? "up" : "down"}">${cur > prev ? "▲" : "▼"} ${Math.abs(cur - prev)}</span>` : "");
  const de = delta(emp, _sum(ds, "employees", true)), du = delta(usr, _sum(ds, "users", true));
  const lastEmp = ds.map((x) => x.last && x.last.last_employee).filter(Boolean).sort().pop();
  const lastUsr = ds.map((x) => x.last && x.last.last_user).filter(Boolean).sort().pop();
  const checked = ds.map((x) => x.last && x.last.checked).filter(Boolean).sort().pop();
  const families = _mergePairs(ds), tpDomains = _mergeTP(ds), empUrls = _mergeUrls(ds);
  const pwDom = withData.slice().sort((a, b) => b.last.employees - a.last.employees)[0];
  const pw = (pwDom.last.data || {}).employee_passwords;
  const breakdown = ds.map((x) => {
    const l = x.last, z = l && !l.employees && !l.users && !l.third_parties;
    const n = l ? (z ? "sem exposição" : `${fmtNum(l.employees)} func · ${fmtNum(l.users)} usr · ${fmtNum(l.third_parties)} terc`) : "aguardando";
    return `<div class="list-item"><div class="grow mono">${esc(x.domain)}</div><span class="meta">${n}</span> ${rm(x.domain)}</div>`;
  }).join("");
  return `<div class="card span-6"><h3>${esc(g.name)}<span class="more meta">consultado ${ago(checked)}</span></h3>
    <p class="meta" style="margin-top:-6px">${domList}</p>
    <div class="kpis mini">
      <div class="kpi ${emp ? "crit" : ""}"><div class="label">Funcionários</div><div class="value">${fmtNum(emp)}${de}</div><div class="sub">máquinas com login no domínio${emp && lastEmp ? " · última " + fmtDate(db8(lastEmp), false) : ""}</div></div>
      <div class="kpi ${usr ? "warn" : ""}"><div class="label">Usuários / clientes</div><div class="value">${fmtNum(usr)}${du}</div><div class="sub">contas no site${usr && lastUsr ? " · última " + fmtDate(db8(lastUsr), false) : ""}</div></div>
      <div class="kpi"><div class="label">Terceiros</div><div class="value">${fmtNum(tp)}</div><div class="sub">credenciais de serviços de terceiros</div></div></div>
    ${pwStats(pw)}
    ${families.length ? `<h4 class="section-title">Famílias de infostealer</h4><div>${families.map(([f, n]) => `<span class="pill">${esc(f)} · ${fmtNum(n)}</span>`).join(" ")}</div>` : ""}
    ${empUrls.length ? `<h4 class="section-title">URLs de login de funcionários nos logs</h4><div class="list">${empUrls.slice(0, 8).map((u) => `<div class="list-item"><div class="grow mono" style="word-break:break-all">${esc(u.url)}</div><span class="meta">${fmtNum(u.occurrence)}×</span></div>`).join("")}</div>` : ""}
    ${tpDomains.length ? `<h4 class="section-title">Serviços de terceiros mais vistos</h4><div>${tpDomains.slice(0, 10).map((t) => `<span class="pill">${esc(t.domain)} · ${fmtNum(t.occurrence)}</span>`).join(" ")}</div>` : ""}
    <h4 class="section-title">Domínios (${ds.length})</h4><div class="list">${breakdown}</div></div>`;
}
pages.exposure = async () => {
  const d = await api("/api/infostealers");
  view.innerHTML = `<div class="card"><h3>Consulta avulsa</h3>
      <p class="meta" style="margin-top:-6px">Busca no índice gratuito do <b>Hudson Rock</b> (Cavalier) de máquinas infectadas por infostealers (RedLine, Lumma, Vidar, StealC…).
      Domínio mostra funcionários e clientes afetados; e-mail ou usuário mostra as máquinas em que aparecem. As credenciais vêm mascaradas pela fonte.
      <b>O termo consultado é enviado ao Hudson Rock.</b></p>
      <form id="hr-form" class="filters"><input name="query" required placeholder="dominio.com.br · pessoa@dominio.com.br · usuário" style="flex:1">
        <select name="type"><option value="">Detectar tipo</option><option value="domain">Domínio</option><option value="email">E-mail</option><option value="username">Usuário</option></select>
        <button class="btn">Consultar</button></form><div id="hr-result"></div></div>
    <div class="card" style="margin-top:16px"><h3>Domínios monitorados<span class="more">
      <form id="hr-add" class="filters" style="margin:0"><input name="domain" placeholder="suaempresa.com.br" required><button class="btn sm">Monitorar</button></form></span></h3>
      <p class="meta" style="margin-top:-6px">Consulta diária. Se o número de máquinas comprometidas de funcionários ou usuários subir, gera alerta${CFG?.notifications?.enabled ? " e notificação" : ""}.
      Última execução: ${d.run.last_run ? ago(d.run.last_run) : "nunca"}${d.running ? " · ⟳ consultando…" : ""}.</p></div>
    <div class="grid" style="margin-top:16px">${groupExposure(d.domains).map(exposureCard).join("") || `<div class="card span-12">${empty("Nenhum domínio monitorado. Adicione os domínios da sua organização acima.")}</div>`}</div>`;
  $("#hr-form").onsubmit = async (e) => {
    e.preventDefault();
    const f = Object.fromEntries(new FormData(e.target)), box = $("#hr-result");
    box.innerHTML = empty("consultando o Hudson Rock…");
    try { box.innerHTML = hrResult(await api(`/api/infostealers/lookup?${qsOf(f)}`)); }
    catch (err) { box.innerHTML = `<div class="empty">Erro: ${esc(err.message)}</div>`; }
  };
  $("#hr-add").onsubmit = async (e) => {
    e.preventDefault();
    try { const r = await api("/api/infostealers/domains", { method: "POST", body: Object.fromEntries(new FormData(e.target)) }); toast(`${r.domain} adicionado · consultando…`); setTimeout(render, 4000); }
    catch (err) { toast("Erro: " + err.message, 6000); }
  };
  view.querySelectorAll("[data-rmd]").forEach((b) => (b.onclick = async () => {
    if (!confirm(`Parar de monitorar ${b.dataset.rmd} e apagar o histórico?`)) return;
    await api(`/api/infostealers/domains/${encodeURIComponent(b.dataset.rmd)}`, { method: "DELETE" }); render();
  }));
  if (d.running) refreshTimer = setTimeout(render, 4000);
};
function hrResult(r) {
  if (r.type === "domain") {
    return domainCard({ domain: r.query, last: { ...r, checked: new Date().toISOString().slice(0, 19), data: r }, history: [] })
      .replace('class="card span-6"', 'class="hr-box"').replace(/<button class="btn ghost sm" data-rmd="[^"]*">remover<\/button>/, "");
  }
  if (!r.compromised) return `<div class="empty">✓ Nenhuma máquina infectada encontrada para <b>${esc(r.query)}</b>. ${esc(r.message || "")}</div>`;
  return `<p><b>${esc(r.query)}</b> aparece em <b>${r.stealers.length}</b> máquina(s) comprometida(s). ${esc(r.message || "")}</p>
    <div class="table-wrap"><table><tr><th>Comprometida em</th><th>Computador</th><th>Sistema</th><th>Malware</th><th>Antivírus</th><th>IP</th><th>Senhas / logins (mascarados)</th></tr>
    ${r.stealers.map((s) => `<tr><td class="nowrap">${fmtDate(db8(s.date_compromised))}</td><td>${esc(s.computer_name)}</td><td>${esc(s.operating_system)}</td>
      <td class="mono" style="word-break:break-all">${esc(s.malware_path)}</td><td>${esc((s.antiviruses || []).join?.(", ") ?? s.antiviruses ?? "")}</td><td class="mono">${esc(s.ip)}</td>
      <td class="mono">${esc([...(s.top_passwords || []), ...(s.top_logins || [])].slice(0, 6).join(" · "))}</td></tr>`).join("")}</table></div>
    <p class="meta">Serviços corporativos: ${r.total_corporate_services ?? "—"} · serviços pessoais: ${r.total_user_services ?? "—"}</p>`;
}

// ---- Coletores
pages.collectors = async () => {
  const [list, info] = await Promise.all([api("/api/collectors"), api("/api/db/info")]);
  const hc = (h) => list.filter((c) => c.health === h).length;
  const HEALTH = { OK: "ok", WARN: "warn", STALE: "stale", DOWN: "down", NEVER: "never", OFF: "never" };
  view.innerHTML = `<div class="kpis">${["OK", "WARN", "STALE", "DOWN", "NEVER"].map((h) => `<div class="kpi health-${HEALTH[h]}"><div class="label">${h}</div><div class="value">${hc(h)}</div>
      <div class="sub">${{ OK: "coletando normalmente", WARN: "falhou, mas teve sucesso recente", STALE: "atrasado", DOWN: "falhando", NEVER: "nunca executou" }[h]}</div></div>`).join("")}</div>
    <div class="card"><h3>Saúde da plataforma<span class="more"><button class="btn sm" id="runall">⟳ Executar todos</button></span></h3>
    <div class="table-wrap"><table><tr><th>Coletor</th><th>Saúde</th><th>Status</th><th>Intervalo</th><th>Última execução</th><th>Duração</th><th>Itens</th><th>Mensagem</th><th></th></tr>
    ${list.map((c) => `<tr><td><b>${esc(c.label)}</b><div class="meta mono">${c.name}</div></td><td><span class="pill health-${HEALTH[c.health]}">${c.health}</span></td><td>${statusPill(c)}</td><td>${c.interval_minutes} min</td>
      <td class="nowrap">${c.last_run ? fmtDate(c.last_run) + "<div class='meta'>" + ago(c.last_run) + "</div>" : "nunca"}</td><td>${c.duration != null ? c.duration + " s" : "—"}</td>
      <td>${fmtNum(c.items)}</td><td class="desc">${esc(c.last_message || "")}</td>
      <td><button class="btn ghost sm" data-run="${c.name}" ${c.running ? "disabled" : ""}>Executar</button></td></tr>`).join("")}</table></div></div>
    <div class="card" style="margin-top:16px"><h3>Banco de dados</h3><dl class="kv">
      <dt>Arquivo</dt><dd class="mono">${esc(info.path)} (${info.size_mb} MB)</dd>
      <dt>Vítimas</dt><dd>${fmtNum(info.victims)}</dd><dt>CVEs</dt><dd>${fmtNum(info.cves)}</dd><dt>Notícias</dt><dd>${fmtNum(info.news)}</dd>
      <dt>IOCs</dt><dd>${fmtNum(info.iocs)}</dd><dt>Watchlist / alertas</dt><dd>${fmtNum(info.watchlist)} / ${fmtNum(info.alerts)}</dd></dl></div>
    <div class="card" style="margin-top:16px" id="backfill"></div>`;
  const bf = await backfillCard();
  view.querySelectorAll("[data-run]").forEach((b) => (b.onclick = async () => {
    const r = await api(`/api/collectors/${b.dataset.run}/run`, { method: "POST" });
    toast(r.started ? "Coletor iniciado" : "Já está em execução"); setTimeout(render, 800);
  }));
  $("#runall").onclick = runAll;
  refreshTimer = setTimeout(render, list.some((c) => c.running) || bf.running ? 4000 : 30000);
};
async function backfillCard() {
  const b = await api("/api/backfill");
  const steps = Object.entries(b.steps || {});
  const ST = { ok: "ok", erro: "down", rodando: "warn", "na fila": "never" };
  $("#backfill").innerHTML = `<h3>Carga de histórico (até 1 ano)</h3>
    <p class="meta">Busca o passado nas fontes que permitem: <b>CVEs</b> no NVD (com EPSS), <b>notícias</b> do The Hacker News e, para os outros feeds, pela busca do Google News (até 100 por semana e por site; o link abre pelo Google News), e <b>IoCs</b> do Feodo Tracker, TweetFeed (último ano), ViriBack${b.abusech_key ? ", ThreatFox (últimos 6 meses) e URLhaus (dump completo)" : ` — ThreatFox e URLhaus exigem a <a href="#/settings">Auth-Key do abuse.ch</a>`}.
      Vítimas, grupos ativos e KEV já vêm com 1 ano pelos coletores normais. blocklist.de, CINS, Spamhaus, ET e C2Intel só publicam a lista atual, sem histórico.
      Sem chave da API do NVD, as CVEs levam alguns minutos (limite de 5 consultas a cada 30 s). Os alertas da watchlist são gerados sem enviar notificações.</p>
    <div class="filters">${Object.entries(b.sources).map(([k, v]) => `<label class="switch"><input type="checkbox" data-bf="${k}" checked> ${esc(v)}</label>`).join("")}
      <select id="bf-days"><option value="365">1 ano</option><option value="180">6 meses</option><option value="90">90 dias</option><option value="30">30 dias</option></select>
      <button class="btn" id="bf-go" ${b.running ? "disabled" : ""}>${b.running ? "Carregando…" : "Buscar histórico"}</button></div>
    ${steps.length ? `<div class="table-wrap"><table><tr><th>Fonte</th><th>Status</th><th>Itens</th><th>Detalhes</th></tr>
      ${steps.map(([, s]) => `<tr><td><b>${esc(s.label)}</b></td><td><span class="pill health-${ST[s.status] || "never"}">${esc(s.status)}</span></td><td>${fmtNum(s.items)}</td><td class="desc">${esc(s.message || "")}</td></tr>`).join("")}</table></div>
      <p class="meta">${b.running ? `Iniciada ${ago(b.started)} · ${b.days} dias` : `Última carga: ${fmtDate(b.finished)} · ${b.days} dias${b.alerts_created != null ? ` · ${fmtNum(b.alerts_created)} alertas da watchlist gerados` : ""}`}</p>` : ""}`;
  $("#bf-go").onclick = async () => {
    const sources = [...document.querySelectorAll("[data-bf]:checked")].map((c) => c.dataset.bf);
    if (!sources.length) return toast("Escolha ao menos uma fonte");
    const r = await api("/api/backfill", { method: "POST", body: { sources, days: +$("#bf-days").value } });
    toast(r.started ? "Carga de histórico iniciada em segundo plano" : "Já existe uma carga em andamento");
    setTimeout(render, 1000);
  };
  return b;
}
async function runAll() { await api("/api/collectors/run-all", { method: "POST" }); toast("Coleta iniciada em segundo plano"); setTimeout(render, 1000); }
$("#refresh-btn").onclick = runAll;

// ---- Configurações
pages.settings = async () => {
  const c = await api("/api/config");
  const col = c.collectors;
  const coll = (name, label, extra = "") => `
    <h4 class="section-title">${label}</h4><div class="form-grid">
      <label>Ativo</label><label class="switch"><input type="checkbox" data-k="collectors.${name}.enabled" ${col[name].enabled ? "checked" : ""}> coletar automaticamente</label>
      <label>Intervalo (minutos)</label><input type="number" min="5" data-k="collectors.${name}.interval_minutes" data-num value="${col[name].interval_minutes}">
      ${extra}</div>`;
  view.innerHTML = `<form id="sform">
  <div class="card"><h3>Geral</h3><div class="form-grid">
    <label>Título do painel</label><input data-k="ui.title" value="${esc(c.ui.title)}">
    <label>Tema</label><select data-k="ui.theme"><option value="dark">Escuro</option><option value="light">Claro</option></select>
    <label>Países em foco</label><input data-k="ui.focus_countries" data-list value="${esc(c.ui.focus_countries.join(", "))}">
    <div class="hint">Códigos ISO de 2 letras separados por vírgula (ex.: BR, PT). Usado no KPI do dashboard.</div>
    <label>Atualizar dashboard a cada (s)</label><input type="number" min="0" data-k="ui.refresh_seconds" data-num value="${c.ui.refresh_seconds}">
    <label>Itens por página</label><input type="number" min="10" max="500" data-k="ui.page_size" data-num value="${c.ui.page_size}">
    <label>Retenção de dados (dias)</label><input type="number" min="7" data-k="retention_days" data-num value="${c.retention_days}">
    <label>Chave OTX (AlienVault)</label><input type="password" data-k="surface.otx_api_key" value="${esc((c.surface || {}).otx_api_key || "")}" placeholder="opcional — passive DNS na superfície de clientes">
    <div class="hint">Chave gratuita em otx.alienvault.com (Settings &gt; API). Enriquece a descoberta de subdomínios na superfície. Sem ela, usa crt.sh e HackerTarget.</div>
    <label>Proxy HTTP</label><input data-k="http.proxy" value="${esc(c.http.proxy)}" placeholder="http://proxy:3128 (opcional)">
    <label>Timeout HTTP (s)</label><input type="number" data-k="http.timeout_seconds" data-num value="${c.http.timeout_seconds}">
    <label>Porta do servidor</label><input type="number" data-k="server.port" data-num value="${c.server.port}">
    <div class="hint">Alterações de porta/host valem após reiniciar o app.</div>
  </div></div>

  <div class="card" style="margin-top:16px"><h3>Fontes de dados</h3>
    ${coll("ransomware", "Ransomware (ransomware.live)", `
      <label>URL alternativa</label><input data-k="collectors.ransomware.url" value="${esc(col.ransomware.url)}" placeholder="vazio = arquivos anuais do ransomware.live (recomendado)">
      <label>Janela (dias)</label><input type="number" data-k="collectors.ransomware.days" data-num value="${col.ransomware.days}">
      <div class="hint">O ransomware.live permite 1 download por arquivo a cada 30 min por IP. O coletor respeita o bloqueio (Retry-After) e usa o histórico completo como reserva. Use intervalo ≥ 30.</div>`)}
    ${coll("ransomlook", "Ransomware (RansomLook)", `<label>URL da API</label><input data-k="collectors.ransomlook.url" value="${esc(col.ransomlook.url)}">`)}
    ${coll("kev", "CISA KEV", `<label>URL do catálogo</label><input data-k="collectors.kev.url" value="${esc(col.kev.url)}">`)}
    ${coll("nvd", "NVD (CVEs)", `
      <label>API key do NVD</label><input type="password" data-k="collectors.nvd.api_key" value="${esc(col.nvd.api_key)}" placeholder="opcional, aumenta o limite de requisições">
      <div class="hint">Grátis em nvd.nist.gov/developers/request-an-api-key</div>
      <label>Janela (dias, máx. 119)</label><input type="number" max="119" data-k="collectors.nvd.days" data-num value="${col.nvd.days}">
      <label>CVSS mínimo</label><input type="number" step="0.1" data-k="collectors.nvd.min_cvss" data-num value="${col.nvd.min_cvss}">
      <label>CVEs do KEV completadas por execução</label><input type="number" data-k="collectors.nvd.backfill_kev" data-num value="${col.nvd.backfill_kev}">`)}
    ${coll("epss", "FIRST EPSS")}
    ${coll("exploits", "Exploits públicos", `<label>Fontes</label><div>${Object.keys(col.exploits.sources).map((s) =>
      `<label class="switch" style="margin-right:14px"><input type="checkbox" data-k="collectors.exploits.sources.${s}" ${col.exploits.sources[s] ? "checked" : ""}> ${s}</label>`).join("")}</div>`)}
    ${coll("threats", "Diretório de ameaças", `<label>Fontes</label><div>${Object.keys(col.threats.sources).map((s) =>
      `<label class="switch" style="margin-right:14px"><input type="checkbox" data-k="collectors.threats.sources.${s}" ${col.threats.sources[s] ? "checked" : ""}> ${s}</label>`).join("")}</div>`)}
    ${coll("iocs", "IOCs (abuse.ch)", `
      <label>Auth-Key abuse.ch</label><input type="password" data-k="collectors.iocs.abusech_auth_key" value="${esc(col.iocs.abusech_auth_key)}" placeholder="necessária para ThreatFox e URLhaus">
      <div class="hint">Grátis em auth.abuse.ch. Sem ela, ThreatFox, URLhaus e MalwareBazaar ficam de fora; as demais fontes são livres.</div>
      <label>Janela (dias)</label><input type="number" data-k="collectors.iocs.days" data-num value="${col.iocs.days}">
      <label>Máx. por lista</label><input type="number" data-k="collectors.iocs.max_per_source" data-num value="${col.iocs.max_per_source}">
      <label>Fontes</label><div>${Object.keys(col.iocs.sources).map((s) => `<label class="switch" style="margin-right:14px"><input type="checkbox" data-k="collectors.iocs.sources.${s}" ${col.iocs.sources[s] ? "checked" : ""}> ${s}</label>`).join("")}</div>`)}
    ${coll("infostealers", "Infostealers (Hudson Rock)", `
      <label>Domínios monitorados</label><input data-k="collectors.infostealers.domains" data-tags value="${esc((col.infostealers.domains || []).join(", "))}" placeholder="suaempresa.com.br, outra.com">
      <div class="hint">Consultados no Hudson Rock (o domínio é enviado a eles). Aumento de máquinas comprometidas gera alerta. Também dá para gerenciar em <a href="#/exposure">Infostealers</a>.</div>`)}
    ${coll("status", "Status de serviços", `
      <label>Imprensa a cada (min)</label><input type="number" min="5" data-k="collectors.status.news_interval_minutes" data-num value="${col.status.news_interval_minutes}">
      <label>Relatos recentes (horas)</label><input type="number" min="1" max="24" data-k="collectors.status.news_hours" data-num value="${col.status.news_hours}">
      <label>Lento acima de (ms)</label><input type="number" min="1000" data-k="collectors.status.slow_ms" data-num value="${col.status.slow_ms}">
      <label>Alertar a partir de</label><select data-k="collectors.status.alert_level" data-num><option value="2">Instável</option><option value="3">Fora do ar</option></select>
      <label>Normalização</label><label class="switch"><input type="checkbox" data-k="collectors.status.notify_recovery" ${col.status.notify_recovery ? "checked" : ""}> avisar no webhook quando voltar ao normal</label>
      <div class="hint">Os serviços monitorados ficam em <a href="#/status">Status de Serviços</a> (Gerenciar / Adicionar).</div>`)}
    ${coll("news", "Notícias (RSS/Atom)", `
      <label>Máx. itens por feed</label><input type="number" data-k="collectors.news.max_items_per_feed" data-num value="${col.news.max_items_per_feed}">`)}
    <div id="feeds" style="margin-top:10px">${col.news.feeds.map(feedRow).join("")}</div>
    <button type="button" class="btn ghost sm" id="addfeed">+ Adicionar feed</button>
  </div>

  <div class="card" style="margin-top:16px" id="misp-settings"><h3>MISP<span class="more"><a href="#/misp">abrir integração →</a></span></h3>
    <p class="meta" style="margin-top:-6px">Conecta o painel à sua instância MISP: a coleta traz eventos e atributos como IOCs, e os botões "Enviar ao MISP" criam eventos a partir de vítimas, CVEs e listas de IOCs.</p>
    <div class="form-grid">
    <label>URL da instância</label><input data-k="collectors.misp.url" value="${esc(col.misp.url)}" placeholder="https://misp.suaempresa.com.br">
    <label>Chave de API</label><input type="password" data-k="collectors.misp.api_key" value="${esc(col.misp.api_key)}" placeholder="Auth key do usuário (40 caracteres)" autocomplete="off">
    <div class="hint">No MISP: menu do usuário &gt; My Profile &gt; Auth keys &gt; Add authentication key. Para enviar eventos o papel do usuário precisa da permissão de criar eventos (ex.: User ou Org Admin); para só ler, um papel read-only basta.</div>
    <label>Certificado TLS</label><label class="switch"><input type="checkbox" data-k="collectors.misp.verify_tls" ${col.misp.verify_tls ? "checked" : ""}> verificar certificado</label>
    <div class="hint">Desmarque só se a instância usa certificado autoassinado numa rede confiável.</div>
    <label>Coleta</label><label class="switch"><input type="checkbox" data-k="collectors.misp.enabled" ${col.misp.enabled ? "checked" : ""}> trazer eventos e atributos automaticamente</label>
    <label>Intervalo (minutos)</label><input type="number" min="5" data-k="collectors.misp.interval_minutes" data-num value="${col.misp.interval_minutes}">
    <label>Janela (dias)</label><input type="number" min="1" data-k="collectors.misp.days" data-num value="${col.misp.days}">
    <label>Filtrar por tags</label><input data-k="collectors.misp.tags" data-tags value="${esc((col.misp.tags || []).join(", "))}" placeholder="vazio = todos os eventos; ex.: tlp:green, ransomware">
    <label>Atributos</label><div><label class="switch" style="margin-right:14px"><input type="checkbox" data-k="collectors.misp.to_ids_only" ${col.misp.to_ids_only ? "checked" : ""}> só os marcados para IDS</label>
      <label class="switch"><input type="checkbox" data-k="collectors.misp.published_only" ${col.misp.published_only ? "checked" : ""}> só eventos publicados</label></div>
    <label>Máx. atributos por coleta</label><input type="number" data-k="collectors.misp.max_attributes" data-num value="${col.misp.max_attributes}">
    <label><b>Envio de eventos</b></label><div></div>
    <label>Distribuição</label><select data-k="collectors.misp.push.distribution" data-num>${[[0, "Só a sua organização"], [1, "Esta comunidade"], [2, "Comunidades conectadas"], [3, "Todas as comunidades"]].map(([v, l]) => `<option value="${v}">${l}</option>`).join("")}</select>
    <label>Nível de ameaça</label><select data-k="collectors.misp.push.threat_level_id" data-num>${[[1, "Alto"], [2, "Médio"], [3, "Baixo"], [4, "Indefinido"]].map(([v, l]) => `<option value="${v}">${l}</option>`).join("")}</select>
    <label>Análise</label><select data-k="collectors.misp.push.analysis" data-num>${[[0, "Inicial"], [1, "Em andamento"], [2, "Concluída"]].map(([v, l]) => `<option value="${v}">${l}</option>`).join("")}</select>
    <label>Tags dos eventos</label><input data-k="collectors.misp.push.tags" data-tags value="${esc((col.misp.push.tags || []).join(", "))}" placeholder="ex.: tlp:amber, type:OSINT">
    <label>Opções</label><div><label class="switch" style="margin-right:14px"><input type="checkbox" data-k="collectors.misp.push.publish" ${col.misp.push.publish ? "checked" : ""}> publicar ao criar</label>
      <label class="switch"><input type="checkbox" data-k="collectors.misp.push.group_tag" ${col.misp.push.group_tag ? "checked" : ""}> tag ransomware-group:"&lt;grupo&gt;" nas vítimas</label></div>
    <label>Máx. IOCs por envio</label><input type="number" data-k="collectors.misp.push.max_iocs" data-num value="${col.misp.push.max_iocs}">
    <label></label><div><button type="button" class="btn ghost sm" id="testmisp">Testar conexão</button> <span class="meta">salve antes de testar mudanças</span></div>
  </div></div>

  <div class="card" style="margin-top:16px"><h3>Notificações</h3><div class="form-grid">
    <label>Ativas</label><label class="switch"><input type="checkbox" data-k="notifications.enabled" ${c.notifications.enabled ? "checked" : ""}> enviar novos alertas da watchlist</label>
    <label>Tipo de webhook</label><select data-k="notifications.webhook_type">${["generic", "discord", "slack", "teams", "telegram"].map((t) => `<option value="${t}">${t}</option>`).join("")}</select>
    <label>URL do webhook</label><input data-k="notifications.webhook_url" value="${esc(c.notifications.webhook_url)}" placeholder="https://…">
    <div class="hint">Telegram: https://api.telegram.org/bot&lt;TOKEN&gt;/sendMessage?chat_id=&lt;ID&gt;</div>
    <label></label><div><button type="button" class="btn ghost sm" id="testn">Enviar teste</button></div>
  </div></div>

  <div class="filters" style="margin-top:16px"><button class="btn">💾 Salvar configurações</button>
    <button type="button" class="btn ghost" id="rawbtn">Editar JSON</button><span class="spacer"></span>
    <button type="button" class="btn danger" id="resetbtn">Restaurar padrões</button></div>
  </form>`;
  const form = $("#sform");
  form.querySelector('[data-k="ui.theme"]').value = c.ui.theme;
  form.querySelector('[data-k="collectors.status.alert_level"]').value = col.status.alert_level;
  form.querySelector('[data-k="notifications.webhook_type"]').value = c.notifications.webhook_type;
  for (const k of ["distribution", "threat_level_id", "analysis"]) form.querySelector(`[data-k="collectors.misp.push.${k}"]`).value = col.misp.push[k];
  $("#testmisp").onclick = () => mispTest();
  $("#addfeed").onclick = () => $("#feeds").insertAdjacentHTML("beforeend", feedRow({ name: "", url: "", enabled: true }));
  $("#feeds").onclick = (e) => { if (e.target.dataset.rm !== undefined) e.target.closest(".feed-row").remove(); };
  form.onsubmit = async (e) => {
    e.preventDefault();
    const cfg = structuredClone(c);
    form.querySelectorAll("[data-k]").forEach((el) => {
      let v = el.type === "checkbox" ? el.checked : el.value;
      if (el.hasAttribute("data-num")) v = Number(v);
      if (el.hasAttribute("data-list")) v = v.split(",").map((x) => x.trim().toUpperCase()).filter(Boolean);
      if (el.hasAttribute("data-tags")) v = v.split(",").map((x) => x.trim()).filter(Boolean);
      const path = el.dataset.k.split(".");
      let o = cfg; path.slice(0, -1).forEach((p) => (o = o[p] ??= {})); o[path.at(-1)] = v;
    });
    cfg.collectors.news.feeds = [...form.querySelectorAll(".feed-row")].map((r) => ({
      enabled: r.querySelector("[data-f=enabled]").checked, name: r.querySelector("[data-f=name]").value.trim(), url: r.querySelector("[data-f=url]").value.trim(),
    })).filter((f) => f.url);
    await saveConfig(cfg);
  };
  $("#testn").onclick = async () => {
    try { await api("/api/notifications/test", { method: "POST" }); toast("Notificação enviada (salve antes de testar mudanças)"); }
    catch (err) { toast("Falha: " + err.message); }
  };
  $("#resetbtn").onclick = async () => { if (confirm("Restaurar todas as configurações padrão?")) { CFG = await api("/api/config/reset", { method: "POST" }); applyUi(); render(); toast("Padrões restaurados"); } };
  $("#rawbtn").onclick = () => {
    modal(`<h2>config.json</h2><p class="meta">Edição avançada. O arquivo fica em data/config.json.</p>
      <textarea id="raw" style="min-height:55vh" class="mono">${esc(JSON.stringify(c, null, 2))}</textarea>
      <div class="filters" style="margin-top:10px"><button class="btn" id="saveraw">Salvar JSON</button></div>`);
    $("#saveraw").onclick = async () => {
      try { await saveConfig(JSON.parse($("#raw").value)); closeModal(); } catch (err) { toast("JSON inválido: " + err.message); }
    };
  };
};
const feedRow = (f) => `<div class="feed-row"><input type="checkbox" data-f="enabled" ${f.enabled !== false ? "checked" : ""} title="Ativo">
  <input data-f="name" placeholder="Nome" value="${esc(f.name)}"><input class="feed-url" data-f="url" placeholder="https://…/feed.xml" value="${esc(f.url)}">
  <button type="button" class="icon-btn" data-rm title="Remover">✕</button></div>`;
async function saveConfig(cfg) {
  try { CFG = await api("/api/config", { method: "PUT", body: cfg }); applyUi(); toast("Configurações salvas"); render(); }
  catch (err) { toast("Erro ao salvar: " + err.message); }
}


// ---- Diretório de ameaças
const KIND = { apt: "Ator de ameaça", malware: "Família de malware", ransomware: "Grupo de ransomware" };
const MOTIV = { espionage: "Espionagem", financial: "Financeira", hacktivism: "Hacktivismo", sabotage: "Sabotagem" };
pages.threats = async (params) => {
  if (params.id) return threatProfile(params.id);
  const size = 30, offset = +(params.offset || 0);
  const [f, data] = await Promise.all([api("/api/threats/facets"),
    api(`/api/threats?${qsOf({ ...params, limit: size, offset })}`)]);
  const kn = Object.fromEntries(f.kinds.map((k) => [k.k, k.n]));
  view.innerHTML = `
    <div class="chips">${[["", `Todos · ${fmtNum(f.total)}`], ["apt", `Atores de ameaça · ${fmtNum(kn.apt || 0)}`], ["malware", `Malware · ${fmtNum(kn.malware || 0)}`],
      ["ransomware", `Ransomware · ${fmtNum(kn.ransomware || 0)}`]].map(([k, l]) => `<a class="chip ${(params.kind || "") === k ? "active" : ""}" href="#/threats?${qsOf({ kind: k })}">${l}</a>`).join("")}</div>
    <form class="filters" id="filters"><input type="search" name="q" placeholder="Nome, sinônimo ou descrição…">
      <input type="hidden" name="kind">
      <select name="motivation"><option value="">Todas as motivações</option>${f.motivations.map((m) => `<option value="${m.k}">${MOTIV[m.k] || m.k} (${m.n})</option>`).join("")}</select>
      <select name="country"><option value="">Todos os países</option>${f.countries.map((c) => `<option value="${c.k}">${flag(c.k)} ${esc(ccName(c.k))} (${c.n})</option>`).join("")}</select>
      ${params.kind !== "malware" && params.kind !== "ransomware" ? `<select name="sector"><option value="">Todos os setores-alvo</option>${f.sectors.map((s) => `<option value="${esc(s)}">${SECTOR_ICON[s] || ""} ${esc(s)}</option>`).join("")}</select>` : ""}
      ${params.kind === "ransomware" ? `<label class="switch"><input type="checkbox" name="active"> Só com vítimas recentes</label>` : ""}
      <button class="btn">Filtrar</button><button class="btn ghost" type="button" id="clear-f">Limpar</button>
      <span class="spacer"></span><span class="meta">${fmtNum(data.total)} entidades</span></form>
    <div class="res-grid">${data.items.map(threatCard).join("") || empty("Nenhuma ameaça encontrada. O coletor de ameaças já rodou?")}</div>
    <div class="pager">página ${Math.floor(offset / size) + 1} de ${Math.max(1, Math.ceil(data.total / size))}
      <button class="btn ghost sm" id="prev" ${offset <= 0 ? "disabled" : ""}>‹ Anterior</button>
      <button class="btn ghost sm" id="next" ${offset + size >= data.total ? "disabled" : ""}>Próxima ›</button></div>`;
  const form = $("#filters");
  for (const [k, v] of Object.entries(params)) { const el = form.elements[k]; if (el) el.type === "checkbox" ? (el.checked = !!v) : (el.value = v); }
  form.onsubmit = (e) => { e.preventDefault(); const p = {}; for (const el of form.elements) if (el.name) p[el.name] = el.type === "checkbox" ? (el.checked ? 1 : "") : el.value.trim(); go("threats", p); };
  $("#clear-f").onclick = () => go("threats", { kind: params.kind });
  $("#prev").onclick = () => go("threats", { ...params, offset: Math.max(0, offset - size) });
  $("#next").onclick = () => go("threats", { ...params, offset: offset + size });
};
function threatCard(t) {
  const malpedia = (t.refs || []).find((r) => r.includes("malpedia"));
  return `<div class="res-card">
    <a class="title" href="#/threats?id=${t.id}">${t.country ? flag(t.country) + " " : ""}${esc(t.name)}</a>
    <div><span class="pill ${t.kind === "ransomware" ? "CRITICAL" : t.kind === "apt" ? "group" : ""}">${KIND[t.kind]}</span>
      ${t.motivation ? `<span class="pill">${MOTIV[t.motivation] || t.motivation}</span>` : ""}
      ${t.mitre_id ? `<span class="pill">${t.mitre_id} · ${t.techniques_count} técnicas</span>` : ""}
      ${t.victims_90d ? `<span class="pill CRITICAL">${t.victims_90d} vítimas (90d)</span>` : ""}</div>
    <div class="desc clamp3">${esc(t.description || (t.synonyms.length ? "Também conhecido como " + t.synonyms.slice(0, 6).join(", ") : "Sem descrição nas fontes."))}</div>
    <div class="host">${esc(t.sources || "")}${t.platform ? " · " + esc(t.platform) : ""}</div>
    <div class="links"><a href="#/threats?id=${t.id}">Ver perfil</a>${malpedia ? ` · <a target="_blank" rel="noopener" href="${esc(malpedia)}">Malpedia</a>` : ""}</div></div>`;
}
async function threatProfile(id) {
  const t = await api(`/api/threats/${id}`);
  $("#page-title").textContent = t.name;
  const tactics = t.techniques || [];
  view.innerHTML = `<p><a href="javascript:history.back()">← voltar</a></p>
    <div class="grid">
    <div class="card span-8"><h3 style="font-size:18px">${t.country ? flag(t.country) + " " : ""}${esc(t.name)}</h3>
      <div><span class="pill ${t.kind === "ransomware" ? "CRITICAL" : "group"}">${KIND[t.kind]}</span>
        ${t.motivation ? `<span class="pill">${MOTIV[t.motivation] || t.motivation}</span>` : ""}
        ${t.country ? `<span class="pill">Origem atribuída: ${esc(ccName(t.country))}</span>` : ""}
        ${t.mitre_id ? `<a class="pill" target="_blank" rel="noopener" href="https://attack.mitre.org/groups/${t.mitre_id}/">MITRE ${t.mitre_id}</a>` : ""}</div>
      <p style="white-space:pre-line">${esc(t.description || "Sem descrição nas fontes.")}</p>
      ${(t.sectors || []).length ? `<dl class="kv"><dt>Setores-alvo</dt><dd>${t.sectors.map((s) => `<a class="pill" href="#/sectors?name=${encodeURIComponent(s)}">${SECTOR_ICON[s] || ""} ${esc(s)}</a>`).join(" ")}</dd></dl>` : ""}
      ${t.synonyms.length ? `<dl class="kv"><dt>Também conhecido como</dt><dd>${t.synonyms.map(esc).join(", ")}</dd></dl>` : ""}
      <dl class="kv"><dt>Fontes</dt><dd>${esc(t.sources)}</dd><dt>Atualizado</dt><dd>${fmtDate(t.updated)}</dd>${t.platform ? `<dt>Plataforma</dt><dd>${esc(t.platform)}</dd>` : ""}</dl></div>
    <div class="card span-4"><h3>Atividade em vazamentos</h3>
      <div class="kv"><dt>Vítimas na base</dt><dd><b>${fmtNum(t.victims_total)}</b></dd></div>
      ${t.victims_by_country.length ? `<h4 class="section-title">Países</h4>${t.victims_by_country.map((c) => `<span class="pill">${flag(c.k)} ${c.k} · ${c.n}</span>`).join(" ")}` : ""}
      ${t.victims_by_sector.length ? `<h4 class="section-title">Setores</h4>${t.victims_by_sector.map((c) => `<a class="pill" href="#/sectors?name=${encodeURIComponent(c.k)}">${esc(c.k)} · ${c.n}</a>`).join(" ")}` : ""}
      ${t.victims_total ? "" : empty("Sem vítimas associadas.")}</div>
    ${tactics.length ? `<div class="card span-12"><h3>TTPs — técnicas MITRE ATT&CK (${tactics.length})</h3><div>${tactics.map((x) =>
      `<a class="pill" target="_blank" rel="noopener" href="https://attack.mitre.org/techniques/${x.id.replace(".", "/")}/" title="${esc(x.name)}">${esc(x.id)} ${esc(x.name)}</a>`).join(" ")}</div></div>` : ""}
    ${t.victims.length ? `<div class="card span-6"><h3>Vítimas recentes<a class="more" href="#/ransomware?group=${encodeURIComponent(t.victims[0].group_name)}">ver todas →</a></h3>${victimList(t.victims.slice(0, 12))}</div>` : ""}
    ${t.iocs.length ? `<div class="card span-6"><h3>IOCs relacionados<a class="more" href="#/iocs?q=${encodeURIComponent(t.name)}">ver todos →</a></h3><div class="list">${t.iocs.slice(0, 15).map((i) =>
      `<div class="list-item"><div class="grow mono" style="word-break:break-all">${esc(i.ioc)}</div><span class="meta nowrap">${esc(i.type)} · ${esc(i.source)}</span></div>`).join("")}</div></div>` : ""}
    ${t.news.length ? `<div class="card span-6"><h3>Notícias</h3>${newsList(t.news)}</div>` : ""}
    <div class="card span-6"><h3>Referências (${t.refs.length})</h3><div class="list">${t.refs.slice(0, 40).map((r) =>
      `<div class="list-item"><a target="_blank" rel="noopener" href="${esc(r)}" style="word-break:break-all">${esc(r)}</a></div>`).join("") || empty("Nenhuma.")}</div></div>
    </div>`;
}

// ---- Setores
const SECTOR_ICON = { "Saúde": "🏥", "Finanças": "🏦", "Governo": "🏛", "Educação": "🎓", "Tecnologia": "💻", "Energia": "⚡",
  "Indústria": "🏭", "Varejo": "🛒", "Telecomunicações": "📡", "Transporte": "🚚", "Construção": "🏗", "Jurídico": "⚖",
  "Mídia": "📰", "Hotelaria e turismo": "🏨", "Imobiliário": "🏢", "Serviços profissionais": "💼", "Agronegócio": "🌾",
  "Terceiro setor": "🤝", "Outros": "◌", "Não informado": "?" };
const SECTOR_DAYS = [[7, "7D"], [30, "30D"], [90, "90D"], [365, "1A"]];
function sparkline(values, w = 120, h = 30) {
  const max = Math.max(1, ...values), step = values.length > 1 ? w / (values.length - 1) : w;
  const pts = values.map((v, i) => `${(i * step).toFixed(1)},${(h - 2 - (v / max) * (h - 4)).toFixed(1)}`).join(" ");
  return `<svg class="spark" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none"><polyline points="0,${h} ${pts} ${w},${h}" class="area"/><polyline points="${pts}" class="line"/></svg>`;
}
const deltaPill = (ch) => ch == null ? "" : `<span class="delta ${ch > 0 ? "up" : ch < 0 ? "down" : ""}" title="vs. período anterior">${ch > 0 ? "▲" : ch < 0 ? "▼" : "="} ${Math.abs(ch)}%</span>`;
function sectorControls(params, days) {
  return `<div class="filters" id="sector-ctl">
    <span class="seg" id="sec-days">${SECTOR_DAYS.map(([d, l]) => `<button data-d="${d}" class="chip ${d === days ? "active" : ""}">${l}</button>`).join("")}</span>
    <select id="sec-country"><option value="">Todos os países</option></select>
    <span class="spacer"></span><span class="meta" id="sec-meta"></span></div>`;
}
async function bindSectorControls(params, days) {
  $("#sec-days").onclick = (e) => { const b = e.target.closest("button"); if (b) go("sectors", { ...params, days: b.dataset.d }); };
  const f = await api("/api/victims/facets");
  const sel = $("#sec-country");
  sel.innerHTML += f.countries.map((c) => `<option value="${c}">${flag(c)} ${esc(ccName(c))}</option>`).join("");
  sel.value = (params.country || "").toUpperCase();
  sel.onchange = () => go("sectors", { ...params, country: sel.value });
}
pages.sectors = async (params) => {
  if (params.name) return sectorDetail(params);
  const days = +(params.days || 30);
  const d = await api(`/api/sectors?${qsOf({ days, country: params.country })}`);
  const known = d.items.filter((s) => !["Outros", "Não informado"].includes(s.sector)).sort((a, b) => b.victims - a.victims || b.apt_actors - a.apt_actors);
  const rest = d.items.filter((s) => ["Outros", "Não informado"].includes(s.sector));
  const max = Math.max(1, ...d.items.map((s) => s.victims));
  const card = (s) => `<a class="sector-card ${s.victims ? "" : "quiet"}" href="#/sectors?${qsOf({ name: s.sector, days, country: params.country })}">
      <div class="sc-head"><span class="sc-icon">${SECTOR_ICON[s.sector] || "▦"}</span><b>${esc(s.sector)}</b>${deltaPill(s.change)}</div>
      <div class="sc-num"><span class="value">${fmtNum(s.victims)}</span><span class="meta">vítimas · ${s.share}%</span></div>
      <div class="share-bar"><i style="width:${(s.victims * 100 / max).toFixed(1)}%"></i></div>
      ${sparkline(s.spark)}
      <div class="sc-groups">${s.groups.map((g) => `<span class="pill group">${esc(g.k)} · ${g.n}</span>`).join(" ") || '<span class="meta">sem vítimas no período</span>'}</div>
      <div class="meta">${s.group_count} grupos · ${s.countries.map((c) => `${flag(c.k)} ${c.k}`).join(" ") || "—"}${s.apt_actors ? ` · <b>${s.apt_actors}</b> atores APT miram o setor` : ""}</div></a>`;
  view.innerHTML = `${sectorControls(params, days)}
    <div class="sector-grid">${known.map(card).join("")}</div>
    <h4 class="section-title">Sem setor definido</h4>
    <div class="sector-grid">${rest.map(card).join("")}</div>
    <p class="meta">O setor vem do campo de atividade do ransomware.live. Quando ele falta, é deduzido por palavras-chave no nome, domínio e descrição da vítima.
      Atores APT: setores-alvo citados no MISP Galaxy e nas descrições do MITRE ATT&CK.</p>`;
  $("#sec-meta").innerHTML = `${fmtNum(d.total)} vítimas em ${days} dias${d.country ? " · " + flag(d.country) + " " + esc(ccName(d.country)) : ""}` +
    (d.comparable ? "" : ` · <span title="A coleta tem pouca informação do período anterior">variação indisponível</span>`);
  await bindSectorControls(params, days);
};
async function sectorDetail(params) {
  const days = +(params.days || 90);
  const name = params.name;
  const d = await api(`/api/sectors/${encodeURIComponent(name)}?${qsOf({ days, country: params.country })}`);
  $("#page-title").textContent = `${SECTOR_ICON[name] || ""} Setor: ${name}`;
  const vq = { sector: name, days, country: params.country };
  const tl = d.timeline, n = tl.values.length, t0 = new Date(tl.start), t1 = new Date(tl.end);
  const labels = tl.values.map((_, i) => new Date(t0.getTime() + (t1 - t0) * i / n).toLocaleDateString("pt-BR", { day: "2-digit", month: "2-digit" }));
  const MOT = { espionage: "Espionagem", financial: "Financeira", hacktivism: "Hacktivismo", sabotage: "Sabotagem" };
  view.innerHTML = `<p><a href="#/sectors?${qsOf({ days: params.days, country: params.country })}">← todos os setores</a></p>
    ${sectorControls(params, days)}
    <div class="kpis">
      <div class="kpi crit" onclick="location.hash='#/ransomware?${qsOf(vq)}'"><div class="label">Vítimas de ransomware</div><div class="value">${fmtNum(d.victims)} ${deltaPill(d.change)}</div>
        <div class="sub">${d.comparable ? `${fmtNum(d.prev)} no período anterior` : "período anterior sem dados suficientes"}</div></div>
      <div class="kpi warn" onclick="location.hash='#/ransomware?${qsOf({ days, country: params.country })}'"><div class="label">Participação</div>
        <div class="value">${d.share.toLocaleString("pt-BR")}%</div><div class="sub">das vítimas em ${days} dias</div></div>
      ${kpi("Grupos ativos", d.group_count, "atacaram o setor", "info", `ransomware?${qsOf(vq)}`)}
      ${kpi("Países", d.country_count, "com vítimas no setor", "info", `ransomware?${qsOf(vq)}`)}
      ${kpi("Atores APT", d.actors.length, "têm o setor como alvo", "crit", `threats?${qsOf({ kind: "apt", sector: name })}`)}
    </div>
    <div class="grid">
      <div class="card span-8"><h3>Vítimas ao longo do período</h3><div class="chart-box"><canvas id="c-sec-tl"></canvas></div></div>
      <div class="card span-4"><h3>Grupos que mais atacaram</h3><div class="chart-box"><canvas id="c-sec-groups"></canvas></div></div>
      <div class="card span-4"><h3>Países mais afetados</h3><div class="chart-box"><canvas id="c-sec-countries"></canvas></div></div>
      <div class="card span-8"><h3>Vítimas recentes<a class="more" href="#/ransomware?${qsOf(vq)}">ver todas →</a></h3>${victimList(d.recent.slice(0, 12))}</div>
      <div class="card span-6"><h3>Atores APT que miram o setor (${d.actors.length})<a class="more" href="#/threats?${qsOf({ kind: "apt", sector: name })}">ver no diretório →</a></h3>
        <div class="actor-list">${d.actors.slice(0, 60).map((a) => `<a class="pill ${a.mitre_id ? "group" : ""}" href="#/threats?id=${a.id}" title="${esc(MOT[a.motivation] || a.motivation || "")}">${a.country ? flag(a.country) + " " : ""}${esc(a.name)}${a.mitre_id ? " · " + a.mitre_id : ""}</a>`).join(" ") || empty("Nenhum ator com este setor nas fontes.")}</div></div>
      <div class="card span-6"><h3>Notícias sobre o setor</h3>${d.news.length ? newsList(d.news) : empty("Nenhuma notícia recente com termos do setor no título.")}</div>
    </div>`;
  $("#sec-meta").textContent = `${fmtDate(tl.start, false)} – ${fmtDate(tl.end, false)}`;
  chart($("#c-sec-tl"), "line", labels, tl.values);
  chart($("#c-sec-groups"), "bar", d.groups.map((r) => r.k), d.groups.map((r) => r.n), { horizontal: true, onClick: (g) => go("ransomware", { ...vq, group: g }) });
  chart($("#c-sec-countries"), "bar", d.countries.map((r) => `${flag(r.k)} ${r.k}`), d.countries.map((r) => r.n),
    { horizontal: true, colors: "#818cf8", onClick: (c) => go("sectors", { ...params, country: c.split(" ").pop() }) });
  await bindSectorControls(params, days);
}

// ---- MISP
const mispReady = () => !!(CFG?.collectors?.misp?.url && CFG?.collectors?.misp?.api_key);
async function mispTest() {
  try {
    const r = await api("/api/misp/test", { method: "POST" });
    toast(`Conectado ao MISP ${r.version} · ${r.org || "?"} · papel ${r.role || "?"}${r.can_add ? "" : " (sem permissão para criar eventos)"}`, 6000);
    return r;
  } catch (err) { toast("Falha: " + err.message, 7000); }
}
async function mispBox(kind, id, question) {
  const box = $("#misp-box");
  if (!box) return;
  if (!mispReady()) { box.innerHTML = `<p class="meta">⇄ <a href="#/settings" onclick="closeModal()">Configure o MISP</a> para enviar este item como evento.</p>`; return; }
  const prev = await api(`/api/misp/pushes?${qsOf({ kind, item_id: id })}`).catch(() => []);
  box.innerHTML = `<div class="filters"><button class="btn sm" id="misp-send">⇄ ${prev.length ? "Enviar de novo ao MISP" : "Enviar ao MISP"}</button>
    ${prev.map((p) => `<span class="meta">enviado ${fmtDate(p.created)} · <a target="_blank" rel="noopener" href="${esc(p.url)}">evento #${esc(p.event_id)}</a></span>`).join(" ")}</div>`;
  $("#misp-send").onclick = async (e) => {
    if (!confirm(question + (prev.length ? "\n\nEste item já foi enviado antes; será criado outro evento." : ""))) return;
    e.target.disabled = true; e.target.textContent = "Enviando…";
    try {
      const r = await api("/api/misp/push", { method: "POST", body: { kind, id } });
      toast(`Evento #${r.event_id} criado no MISP com ${r.attributes} atributos${r.published ? " e publicado" : ""}`, 6000);
      mispBox(kind, id, question);
    } catch (err) { toast("Falha: " + err.message, 7000); e.target.disabled = false; e.target.textContent = "⇄ Enviar ao MISP"; }
  };
}
async function mispPushIocs(params) {
  if (!mispReady()) { toast("Configure a URL e a chave do MISP em Configurações."); return go("settings"); }
  const filters = { ...params }; delete filters.offset;
  const data = await api(`/api/iocs?${qsOf({ ...filters, limit: 1 })}`);
  const max = CFG.collectors.misp.push.max_iocs;
  if (!data.total) return toast("Nenhum IOC com esses filtros.");
  const title = prompt(`Criar um evento no MISP com ${fmtNum(Math.min(data.total, max))} IOC(s)` +
    (data.total > max ? ` (os ${max} mais recentes de ${fmtNum(data.total)})` : "") + `, marcados para IDS.\n\nTítulo do evento:`,
    `IOCs ${filters.malware || filters.source || filters.type || ""} - CTI Watch Local`.replace("  ", " "));
  if (title === null) return;
  try {
    const r = await api("/api/misp/push", { method: "POST", body: { kind: "iocs", filters, info: title } });
    toast(`Evento #${r.event_id} criado com ${r.attributes} atributos${r.skipped ? ` (${r.skipped} de tipo não aceito ficaram de fora)` : ""}`, 7000);
  } catch (err) { toast("Falha: " + err.message, 7000); }
}
pages.misp = async (params) => {
  const size = 50, offset = +(params.offset || 0);
  const [st, ev, pushes] = await Promise.all([api("/api/misp/status"), api(`/api/misp/events?${qsOf({ q: params.q, limit: size, offset })}`), api("/api/misp/pushes?limit=30")]);
  const run = st.run || {};
  const KIND_PT = { victims: "Vítima", cves: "CVE", iocs: "IOCs" };
  view.innerHTML = `
    <div class="kpis">
      <div class="kpi ${st.configured ? "health-ok" : "health-never"}" onclick="location.hash='#/settings'"><div class="label">Conexão</div>
        <div class="value" style="font-size:18px">${st.configured ? "Configurada" : "Não configurada"}</div><div class="sub mono">${esc(st.url || "Configurações > MISP")}</div></div>
      <div class="kpi ${!st.enabled ? "" : run.last_status === "erro" ? "health-down" : "health-ok"}" onclick="location.hash='#/collectors'"><div class="label">Coleta automática</div>
        <div class="value" style="font-size:18px">${st.enabled ? "Ativa" : "Desligada"}</div><div class="sub">${run.last_run ? `última ${ago(run.last_run)} · ${esc(run.last_status)}` : "nunca executou"}</div></div>
      ${kpi("Eventos MISP", st.events, `na base local · coleta dos últimos ${st.days} dias`, "info", "misp")}
      ${kpi("IOCs vindos do MISP", st.iocs, "na tela de indicadores", "info", "iocs?source=MISP")}
      ${kpi("Envios ao MISP", st.pushes, "eventos criados por este painel", "warn", "misp")}
    </div>
    <div class="filters"><button class="btn" id="m-test" ${st.configured ? "" : "disabled"}>Testar conexão</button>
      <button class="btn ghost" id="m-pull" ${st.configured ? "" : "disabled"}>⟳ Coletar agora</button>
      <a class="btn ghost" href="#/settings" onclick="setTimeout(() => document.getElementById('misp-settings')?.scrollIntoView(), 300)">⚙ Configurar</a>
      <span class="spacer"></span><span class="meta" id="m-info">${run.last_message ? esc(run.last_message) : ""}</span></div>
    ${st.configured ? "" : `<div class="card" style="margin-bottom:16px"><h3>Como conectar</h3><ol class="meta">
      <li>No MISP, abra o menu do seu usuário &gt; <b>My Profile</b> &gt; <b>Auth keys</b> &gt; <b>Add authentication key</b> e copie a chave.</li>
      <li>Aqui, em <a href="#/settings">Configurações &gt; MISP</a>, informe a URL da instância e a chave, salve e clique em <b>Testar conexão</b>.</li>
      <li>Marque "trazer eventos e atributos automaticamente" para a coleta periódica. Os botões <b>Enviar ao MISP</b> aparecem nos detalhes de vítimas e CVEs e na tela de IOCs.</li>
      <li>Para o MISP consumir os IOCs deste painel como feed, cadastre em Sync Actions &gt; Feeds um feed do tipo <b>Freetext</b> com a URL <span class="mono">http://&lt;este-pc&gt;:${CFG?.server?.port || 8000}/api/export/iocs.txt</span> (o servidor precisa escutar na rede, não só em 127.0.0.1).</li></ol></div>`}
    <div class="grid">
      <div class="card span-8"><h3>Eventos recentes no MISP</h3>
        <form class="filters" id="m-f"><input type="search" name="q" placeholder="Título, organização, tag…" value="${esc(params.q || "")}"><button class="btn">Filtrar</button>
          <span class="spacer"></span><span class="meta">${fmtNum(ev.total)} eventos</span></form>
        <div class="table-wrap"><table><tr><th>Data</th><th>Evento</th><th>Org</th><th>Ameaça</th><th>Atributos</th></tr>
        ${ev.items.map((e) => `<tr><td class="nowrap">${fmtDate(e.date, false)}<div class="meta">alterado ${ago(e.timestamp)}</div></td>
          <td><a target="_blank" rel="noopener" href="${safeUrl(e.url)}"><b>#${esc(e.event_id)}</b> ${esc(e.info)}</a>
            <div>${e.published ? "" : '<span class="pill">não publicado</span> '}${e.tags.slice(0, 8).map((t) => `<span class="pill">${esc(t.replace(/^misp-galaxy:/, ""))}</span>`).join(" ")}</div></td>
          <td>${esc(e.org)}</td><td class="nowrap">${esc(e.threat_label)}<div class="meta">${esc(e.analysis_label)}</div></td>
          <td><a href="#/iocs?${qsOf({ source: "MISP", q: "evento " + e.event_id + ":" })}">${fmtNum(e.attribute_count)}</a></td></tr>`).join("") ||
          `<tr><td colspan="5">${empty(st.configured ? "Nenhum evento coletado ainda. Use Coletar agora." : "Conecte uma instância MISP para ver os eventos.")}</td></tr>`}
        </table></div>
        <div class="pager"><button class="btn ghost sm" id="prev" ${offset <= 0 ? "disabled" : ""}>‹</button><button class="btn ghost sm" id="next" ${offset + size >= ev.total ? "disabled" : ""}>›</button></div></div>
      <div class="card span-4"><h3>Enviados por este painel</h3><div class="list">${pushes.map((p) => `<div class="list-item"><div class="grow">
          <a target="_blank" rel="noopener" href="${esc(p.url)}"><b>#${esc(p.event_id)}</b> ${esc(p.label)}</a>
          <div class="meta">${KIND_PT[p.kind] || p.kind} · ${p.attributes} atributos · ${fmtDate(p.created)}${p.published ? " · publicado" : ""}</div></div></div>`).join("") || empty("Nada enviado ainda.")}</div></div>
    </div>`;
  $("#m-test").onclick = async () => { const r = await mispTest(); if (r) $("#m-info").textContent = `MISP ${r.version} · ${r.org} · ${r.role}`; };
  $("#m-pull").onclick = async () => { await api("/api/collectors/misp/run", { method: "POST" }); toast("Coleta do MISP iniciada"); setTimeout(render, 3000); };
  $("#m-f").onsubmit = (e) => { e.preventDefault(); go("misp", { q: e.target.q.value.trim() }); };
  $("#prev").onclick = () => go("misp", { ...params, offset: Math.max(0, offset - size) });
  $("#next").onclick = () => go("misp", { ...params, offset: offset + size });
};

// ---- Relatórios periódicos
pages.reports = async (params) => {
  if (params.id) return reportView(params.id);
  const list = await api(`/api/reports?${qsOf({ period: params.periodo })}`);
  const tabs = [["", "Todos"], ["weekly", "Semanal"], ["monthly", "Mensal"], ["quarterly", "Trimestral"], ["semiannual", "Semestral"], ["annual", "Anual"]];
  view.innerHTML = `<div class="chips">${tabs.map(([k, l]) => `<a class="chip ${(params.periodo || "") === k ? "active" : ""}" href="#/reports?${qsOf({ periodo: k })}">${l}</a>`).join("")}</div>
    <p class="meta">Gerados a partir dos dados locais. Períodos anteriores à janela coletada aparecem incompletos.</p>
    <div class="res-grid">${list.map((r) => `<div class="res-card">
      <div class="host">${esc(r.id)} · ${fmtDate(r.start, false)} – ${fmtDate(r.end, false)} ${r.partial ? '<span class="pill">em andamento</span>' : ""}</div>
      <a class="title" href="#/reports?id=${r.id}">${esc(r.title)}</a>
      <div class="desc">${esc(r.summary)}</div>
      <div><span class="pill CRITICAL">${fmtNum(r.victims)} vítimas</span> <span class="pill kev">${r.kev} KEV</span> <span class="pill HIGH">${fmtNum(r.critical)} críticas</span></div></div>`).join("")}</div>`;
};
async function reportView(id) {
  const r = await api(`/api/reports/${id}`);
  $("#page-title").textContent = r.title;
  view.innerHTML = `<p><a href="#/reports">← todos os relatórios</a> · <a href="javascript:window.print()">Imprimir / salvar PDF</a></p>
    <div class="card" style="margin-bottom:16px"><h3 style="font-size:18px">${esc(r.title)} <span class="meta">${fmtDate(r.start, false)} – ${fmtDate(r.end, false)}</span></h3>
      <p>${esc(r.summary)}</p>
      ${r.new_groups.length ? `<p>Grupos que publicaram a primeira vítima no período: ${r.new_groups.map((g) => `<span class="pill group">${esc(g)}</span>`).join(" ")}</p>` : ""}
      ${r.oldest_data && r.oldest_data > r.start ? `<p class="meta">Atenção: a base local só tem vítimas a partir de ${fmtDate(r.oldest_data, false)}; o período está incompleto.</p>` : ""}</div>
    <div class="kpis">${kpi("Vítimas de ransomware", r.victims, "no período", "crit", `ransomware`)}${kpi("Adições ao KEV", r.kev, "CISA", "crit", "vulns?kev=1")}${kpi("CVEs críticas", r.critical, "publicadas", "warn", "vulns?severity=CRITICAL")}</div>
    <div class="grid">
      <div class="card span-8"><h3>Vítimas por dia</h3><div class="chart-box"><canvas id="r-days"></canvas></div></div>
      <div class="card span-4"><h3>Grupos mais ativos</h3><div class="chart-box"><canvas id="r-groups"></canvas></div></div>
      <div class="card span-6"><h3>Países</h3><div class="chart-box"><canvas id="r-countries"></canvas></div></div>
      <div class="card span-6"><h3>Setores</h3><div class="chart-box"><canvas id="r-sectors"></canvas></div></div>
      <div class="card span-6"><h3>Adicionadas ao CISA KEV (${r.kev_list.length})</h3>${cveList(r.kev_list, true)}</div>
      <div class="card span-6"><h3>CVEs de maior prioridade publicadas</h3>${cveList(r.top_cves)}</div>
      <div class="card span-6"><h3>Vítimas em ${esc(r.focus_countries.join(", ") || "países em foco")}</h3>${r.focus_countries.length ? victimList(r.focus) : empty('Defina países em foco em <a href="#/settings">Configurações</a>.')}</div>
      <div class="card span-6"><h3>Notícias do período</h3>${newsList(r.news)}</div>
      <div class="card span-12 report-sources"><h3>De onde vêm os dados</h3>
        <p class="meta">O relatório é montado na hora a partir da base local (SQLite), com o que os coletores já baixaram. Nada é buscado na internet ao abrir esta página.</p>
        <table><tr><th>Seção</th><th>Fonte</th><th>Critério de data</th></tr>
          <tr><td>Vítimas, por dia, grupos, países, setores, países em foco</td><td>ransomware.live (${fmtNum(r.sources.ransomware_live)}) e RansomLook (${fmtNum(r.sources.ransomlook)}), deduplicadas por vítima + grupo. Setor: classificação local a partir da atividade e do site da vítima</td><td>data em que o site de vazamento publicou a vítima (<code>discovered</code>)</td></tr>
          <tr><td>Grupos novos</td><td>mesma base de vítimas</td><td>primeira vítima do grupo dentro do período</td></tr>
          <tr><td>Adições ao KEV</td><td>catálogo CISA Known Exploited Vulnerabilities</td><td><code>dateAdded</code> do KEV</td></tr>
          <tr><td>CVEs críticas e de maior prioridade</td><td>NVD (${fmtNum(r.sources.nvd)} CVEs publicadas no período), com CVSS, KEV, EPSS e exploits públicos (Exploit-DB/Metasploit) compondo a prioridade</td><td>data de publicação no NVD</td></tr>
          <tr><td>Notícias</td><td>feeds RSS configurados (${fmtNum(r.sources.feeds)} com itens no período)</td><td>data de publicação do item</td></tr>
        </table>
        <p class="meta">Períodos anteriores ao início da coleta ficam incompletos. Ajuste fontes e intervalos em <a href="#/settings">Configurações</a> e acompanhe em <a href="#/collectors">Saúde da Plataforma</a>.</p></div>
    </div>`;
  chart($("#r-days"), "bar", r.by_day.map((x) => x.d.slice(5).split("-").reverse().join("/")), r.by_day.map((x) => x.n));
  chart($("#r-groups"), "bar", r.top_groups.map((x) => x.k), r.top_groups.map((x) => x.n), { horizontal: true, colors: "#818cf8" });
  chart($("#r-countries"), "bar", r.top_countries.map((x) => `${flag(x.k)} ${x.k}`), r.top_countries.map((x) => x.n), { horizontal: true, colors: "#f472b6" });
  chart($("#r-sectors"), "doughnut", r.top_sectors.map((x) => x.k), r.top_sectors.map((x) => x.n));
}

// ---- Organizações monitoradas (setor = grupo maior, empresa = grupo menor)
const ORG_SECTORS = Object.keys(SECTOR_ICON).filter((s) => s !== "Não informado");
const EXP_PILL = { crit: "CRITICAL", high: "HIGH", med: "MEDIUM", low: "LOW" };
const expPill = (e) => `<span class="pill ${EXP_PILL[e.cls]}" title="${esc(e.reasons.join(" · ") || "nenhum achado no período")}">${esc(e.level)} · ${e.score}</span>`;
const ORG_NEWS_MODES = { it: "Qualquer notícia de TI/segurança", victim: "Só quando for a vítima" };
const NEWS_CAT_PILL = { "Vazamento de dados": "CRITICAL", "Ransomware / extorsão": "CRITICAL", "Ataque / invasão": "HIGH",
  "Vulnerabilidade / malware": "HIGH", "Phishing / golpe digital": "MEDIUM", "Indisponibilidade de sistemas": "LOW" };
const orgDays = (p) => (p.days != null && p.days !== "" ? +p.days : 30);
function bindPeriod(page, params) {
  view.querySelectorAll(".period [data-d]").forEach((b) => (b.onclick = () => go(page, { ...params, days: b.dataset.d })));
}

pages.clients = async (params) => {
  const days = orgDays(params);
  const d = await api(`/api/clients?days=${days}`);
  view.innerHTML = `<div class="card"><h3>Clientes em destaque<span class="more">${periodSeg(days)}</span></h3>
      <p class="meta" style="margin-top:-6px">Seus clientes mais importantes, com marca e logo. Clique para abrir o relatório de CTI e a superfície de domínios e IPs.
      Para destacar uma empresa, abra a organização e clique na estrela.</p></div>
    ${d.clients.length ? `<div class="brand-grid">${d.clients.map(brandTile).join("")}</div>`
      : `<div class="card" style="margin-top:16px">${empty('Nenhum cliente em destaque. Abra uma <a href="#/orgs">organização</a> e clique em <b>☆ destacar</b>.')}</div>`}`;
  bindPeriod("clients", {});
  view.querySelectorAll("[data-org]").forEach((t) => (t.onclick = () => go("orgs", { id: t.dataset.org, days })));
};
function brandInitials(name) {
  return (name || "?").split(/\s+/).filter(Boolean).slice(0, 2).map((w) => w[0]).join("").toUpperCase();
}
function brandTile(p) {
  const o = p.org, e = p.exposure;
  const ico = `<div class="brand-ico"><span>${esc(brandInitials(o.name))}</span>${o.logo ? `<img src="${esc(o.logo)}" alt="" onerror="this.remove()">` : ""}</div>`;
  return `<div class="brand-tile exp-${e.cls}" data-org="${o.id}">${ico}
    <div class="brand-name">${flag(o.country)} ${esc(o.name)}</div><div class="meta">${SECTOR_ICON[o.sector] || ""} ${esc(o.sector)}</div>
    ${expPill(e)}<div class="meta brand-dom mono">${esc((o.domains_list || []).join(", ") || "sem domínio")}</div>
    ${p.alerts_unread ? `<div class="meta">🔴 ${p.alerts_unread} alerta(s) não lido(s)</div>` : ""}</div>`;
}
async function loadSurface(id, force) {
  const body = $("#surface-body");
  if (!body) return;
  body.innerHTML = empty("coletando superfície (DNS, RDAP, crt.sh… pode levar alguns segundos)…");
  try { body.innerHTML = surfaceHTML(await api(`/api/orgs/${id}/surface${force ? "?force=1" : ""}`)); }
  catch (err) { body.innerHTML = `<div class="empty">Erro ao coletar: ${esc(err.message)}</div>`; }
}
function surfaceHTML(s) {
  if (!s.domains || !s.domains.length) return empty("Nenhum domínio cadastrado para esta organização.");
  const sc = s.signal_counts || {};
  return `<div class="surface-sum"><span class="pill">${s.ip_total} IP(s)</span><span class="pill">${s.subdomain_total} subdomínio(s)</span>
    ${sc.HIGH ? `<span class="pill st-r">${sc.HIGH} sinal(is) alto(s)</span>` : ""}${sc.MEDIUM ? `<span class="pill st-y">${sc.MEDIUM} médio(s)</span>` : ""}
    <span class="meta">gerado ${ago(s.generated)}</span></div>` + s.domains.map(domSurface).join("");
}
function domSurface(d) {
  if (d.error) return `<div class="surface-dom"><h4 class="section-title mono">${esc(d.domain)}</h4>${empty("Falha ao coletar: " + esc(d.error))}</div>`;
  const dns = d.dns || {}, reg = d.registration, subs = d.subdomains || [], rep = d.reputation || [];
  const sig = (d.signals || []).map((x) => `<li class="sig-${x.sev.toLowerCase()}"><b>[${x.sev}]</b> ${esc(x.text)}</li>`).join("");
  const addrs = (d.addresses || []).map((a) => `<div class="addr"><div class="mono"><b>${esc(a.ip)}</b>${a.cdn ? ' <span class="pill st-y">CDN</span>' : ""}</div>
      <div class="meta">${a.asn ? esc(a.asn) + (a.as_name ? " " + esc(a.as_name) : "") : "ASN ?"}${a.prefix ? " · " + esc(a.prefix) : ""}${a.cc ? " · " + esc(a.cc) : ""}</div>
      ${a.ptr ? `<div class="meta mono" style="word-break:break-all">PTR: ${esc(a.ptr)}</div>` : ""}</div>`).join("") || empty("Sem IP resolvido.");
  const kv = [];
  if (dns.dns_provider) kv.push(["Provedor DNS", dns.dns_provider]);
  if (dns.mail_provider) kv.push(["E-mail", dns.mail_provider]);
  kv.push(["NS", (dns.ns || []).join(", ") || "—"], ["MX", (dns.mx || []).map((m) => `${m.pref} ${m.host}`).join(", ") || "—"]);
  if (dns.spf) kv.push(["SPF", dns.spf]);
  if (dns.dmarc) kv.push(["DMARC", dns.dmarc]);
  kv.push(["CAA", (dns.caa || []).join(", ") || "nenhum"], ["DNSSEC", dns.dnssec ? "assinado" : "não assinado"]);
  const regKv = reg ? [["Registrar", reg.registrar || "—"], ["Registrante", reg.registrant || "—"], ["Criado", reg.created || "—"],
    ["Atualizado", reg.updated || "—"], ["Expira", reg.expires || "—"], ["Status", reg.status || "—"]] : null;
  return `<div class="surface-dom"><h4 class="section-title mono">${esc(d.domain)}</h4>
    ${sig ? `<ul class="sig-list">${sig}</ul>` : ""}
    <div class="surface-grid">
      <div><div class="sg-h">Endereços e rede</div><div class="list">${addrs}</div></div>
      <div><div class="sg-h">DNS</div><dl class="kv tight">${kv.map(([k, v]) => `<dt>${k}</dt><dd class="mono" style="word-break:break-all">${esc(v)}</dd>`).join("")}</dl></div>
      <div><div class="sg-h">Registro (RDAP)</div>${regKv ? `<dl class="kv tight">${regKv.map(([k, v]) => `<dt>${k}</dt><dd>${esc(v)}</dd>`).join("")}</dl>` : empty("indisponível")}</div>
      <div><div class="sg-h">Reputação (IoCs locais)</div>${rep.length ? `<div class="list">${rep.slice(0, 10).map((r) => `<div class="list-item"><div class="grow mono" style="word-break:break-all">${esc(r.ioc)}</div><span class="meta">${esc(r.source)}${r.malware ? " · " + esc(r.malware) : ""}</span></div>`).join("")}</div>` : empty("Nenhum IoC local bate.")}</div>
    </div>
    ${subs.length ? `<div class="sg-h">Subdomínios (${subs.length}) <span class="meta">${esc((d.sub_sources || ["crt.sh"]).join(" · "))}</span></div><div class="sub-tags">${subs.slice(0, 80).map((h) => `<span class="pill mono">${esc(h)}</span>`).join(" ")}${subs.length > 80 ? ` <span class="meta">+${subs.length - 80}</span>` : ""}</div>` : ""}
    ${(d.gaps || []).length ? `<p class="meta">Falhas de fonte: ${esc(d.gaps.join("; "))}</p>` : ""}</div>`;
}
async function loadLookalikes(id, force) {
  const body = $("#lookalike-body");
  if (!body) return;
  body.innerHTML = empty("analisando variantes (centenas de consultas DNS, pode levar ~1 min)…");
  try { body.innerHTML = lookalikesHTML(await api(`/api/orgs/${id}/lookalikes${force ? "?force=1" : ""}`)); }
  catch (err) { body.innerHTML = `<div class="empty">Erro: ${esc(err.message)}</div>`; }
}
function lookalikesHTML(s) {
  const doms = s.domains || [];
  if (!doms.length) return empty("Nenhum domínio para analisar.");
  const sig = (s.signals || []).map((x) => `<li class="sig-${x.sev.toLowerCase()}"><b>[${x.sev}]</b> ${esc(x.text)}</li>`).join("");
  return `<div class="surface-sum"><span class="pill ${s.mail_total ? "st-r" : "st-y"}">${s.total} registrado(s)${s.mail_total ? ` · ${s.mail_total} com MX` : ""}</span>
      <span class="meta">gerado ${ago(s.generated)}</span></div>
    ${sig ? `<ul class="sig-list">${sig}</ul>` : ""}
    ${doms.map((d) => `<div class="surface-dom"><h4 class="section-title mono">${esc(d.domain)} <span class="meta">${d.registered.length} registrado(s) de ${d.checked} variantes</span></h4>
      ${d.registered.length ? `<div class="list">${d.registered.map((h) => `<div class="list-item"><div class="grow mono" style="word-break:break-all">${esc(h.domain)}</div>
        <span>${h.mail ? '<span class="pill st-r">MX · recebe e-mail</span> ' : ""}${h.resolves ? '<span class="pill st-y">resolve</span>' : ""}${!h.mail && !h.resolves ? '<span class="pill">registrado</span>' : ""}</span></div>`).join("")}</div>`
        : `<p class="meta">Nenhuma variante registrada encontrada.</p>`}</div>`).join("")}`;
}
pages.orgs = async (params) => {
  if (params.id) return orgView(params.id, orgDays(params));
  if (params.sector) return sectorReportView(params.sector, orgDays(params));
  const days = orgDays(params);
  const d = await api(`/api/orgs?days=${days}`);
  const total = d.sectors.reduce((s, x) => s + x.orgs.length, 0);
  view.innerHTML = `<div class="card"><h3>Organizações monitoradas<span class="more">${periodSeg(days)} <button class="btn sm" id="org-add">+ Adicionar organização</button></span></h3>
      <p class="meta" style="margin-top:-6px">Cada empresa fica dentro do seu setor. A plataforma cruza o nome, os nomes alternativos e os domínios com o que já coleta:
      sites de vazamento de ransomware, imprensa (feeds + busca dedicada no Google News), IoCs (domínio próprio em lista maliciosa e domínios que imitam a marca),
      infostealers (Hudson Rock) e o monitor de status. Abra uma empresa para ver o relatório de CTI dela, ou o relatório do setor.
      ${d.run?.last_run ? `Busca na imprensa: ${ago(d.run.last_run)}` : "A busca na imprensa ainda não rodou"}${d.running ? " · ⟳ buscando…" : ""}.</p></div>
    ${total ? d.sectors.map((s) => `<div class="card org-sector">
      <h3>${SECTOR_ICON[s.sector] || ""} ${esc(s.sector)} <span class="meta">· ${s.orgs.length} organização(ões)</span>
        <span class="more"><a href="#/orgs?${qsOf({ sector: s.sector, days })}">Relatório do setor →</a></span></h3>
      <p class="meta" style="margin-top:-6px">Setor no período: <b>${fmtNum(s.victims)}</b> vítima(s) de ransomware no mundo${s.groups.length ? " · mais ativos: " + s.groups.map((g) => `<span class="pill group">${esc(g.k)} · ${g.n}</span>`).join(" ") : ""}
        · <a href="#/sectors?${qsOf({ name: s.sector, days: [7, 30, 90, 365].includes(days) ? days : 365 })}">panorama do setor</a></p>
      <div class="org-tiles">${s.orgs.map(orgTile).join("")}</div></div>`).join("")
      : `<div class="card" style="margin-top:16px">${empty("Nenhuma organização cadastrada. Use <b>+ Adicionar organização</b> para começar a acompanhar empresas e o setor delas.")}</div>`}`;
  bindPeriod("orgs", {});
  $("#org-add").onclick = () => orgForm();
  view.querySelectorAll("[data-org]").forEach((t) => (t.onclick = () => go("orgs", { id: t.dataset.org, days })));
  if (d.running) refreshTimer = setTimeout(render, 5000);
};
function orgTile(p) {
  const o = p.org, c = p.counts;
  const n = (v, l, cls) => `<span class="org-n ${v ? cls : ""}"><b>${fmtNum(v)}</b> ${l}</span>`;
  return `<div class="org-tile exp-${p.exposure.cls}" data-org="${o.id}" title="${esc(p.exposure.reasons.join("\n") || "Nenhum achado no período")}">
    <div class="org-head"><b>${o.featured ? '<span class="star" title="Cliente em destaque">★</span> ' : ""}${flag(o.country)} ${esc(o.name)}</b>${expPill(p.exposure)}</div>
    <div class="meta">${esc(o.domains_list.join(", ") || "sem domínio cadastrado")}${o.enabled ? "" : " · pausada"}</div>
    <div class="org-ns">${n(c.victims, "ransomware", "crit")}${n(c.victims_mentioned, "citada", "warn")}${n(c.news, "notícias", "warn")}
      ${n(c.employees, "func. infostealer", "crit")}${n(c.iocs_own, "IoC domínio", "crit")}${n(c.iocs_brand, "IoC marca", "warn")}</div>
    ${p.alerts_unread ? `<div class="meta">🔴 ${p.alerts_unread} alerta(s) não lido(s)</div>` : ""}</div>`;
}

function orgForm(o = null) {
  const v = (k) => esc(o?.[k] ?? "");
  modal(`<h2>${o ? "Editar" : "Adicionar"} organização</h2><form id="org-form" class="form-grid">
    <label>Nome</label><input name="name" required value="${v("name")}" placeholder="Ex.: Banco Exemplo">
    <label>Setor</label><select name="sector">${ORG_SECTORS.map((s) => `<option ${s === (o?.sector || "Finanças") ? "selected" : ""}>${esc(s)}</option>`).join("")}</select>
    <label>País</label><input name="country" maxlength="2" value="${v("country") || (o ? "" : "BR")}" placeholder="BR" style="max-width:80px">
    <label>Outros nomes</label><input name="aliases" value="${esc((o?.aliases_list || []).join(" | "))}" placeholder="Ex.: Exemplo S.A. | Exemplo Bank | marca do app">
    <div class="hint">Separados por <code>|</code>. Cada um casa como palavra inteira; evite termos genéricos que gerem falso positivo.</div>
    <label>Domínios</label><input name="domains" value="${esc((o?.domains_list || []).join(", "))}" placeholder="exemplo.com.br, exemplo.com">
    <div class="hint">Usados para IoCs (domínio próprio e imitações da marca) e para a consulta de infostealers.</div>
    <label>Notas</label><textarea name="notes" rows="2" placeholder="Contexto: cliente, fornecedor crítico, concorrente…">${v("notes")}</textarea>
    <label>Excluir notícias com</label><input name="exclude" value="${esc((o?.exclude || "").split("|").filter(Boolean).join(" | "))}" placeholder="Ex.: Bosques de Santander | Cantábria | Racing de Santander">
    <div class="hint">Para quando o nome também é um lugar, time ou homônimo. A notícia com um desses termos é descartada, a não ser que traga um nome composto da organização (ex.: "Banco Santander").</div>
    <label>Imprensa</label><select name="news_mode">${Object.entries(ORG_NEWS_MODES).map(([k, l]) => `<option value="${k}" ${(o?.news_mode || "it") === k ? "selected" : ""}>${l}</option>`).join("")}</select>
    <div class="hint">"Só quando for a vítima": ataque, vazamento, sistema fora do ar ou golpe com o nome dela. Serve para quem aparece muito na imprensa de segurança sem ser o alvo: polícia que investiga ataques, fabricante cujos produtos têm falhas.</div>
    <label></label><label class="switch"><input type="checkbox" name="infostealers" ${o && !o.infostealers ? "" : "checked"}> Monitorar os domínios no Hudson Rock (infostealers)</label>
    <div class="hint">O nome e os outros nomes são buscados no Google News (pt-BR e en-US); com a opção acima, os domínios são consultados diariamente no Hudson Rock.
      Fora isso, tudo é cruzado com a base local.</div>
    <label></label><div><button class="btn">${o ? "Salvar" : "Adicionar"}</button></div></form>`);
  $("#org-form").onsubmit = async (e) => {
    e.preventDefault();
    const body = Object.fromEntries(new FormData(e.target));
    body.infostealers = !!e.target.infostealers.checked;
    try {
      const r = await api(o ? `/api/orgs/${o.id}` : "/api/orgs", { method: o ? "PUT" : "POST", body });
      closeModal();
      toast(o ? "Organização atualizada" : "Organização adicionada · buscando na imprensa…");
      if (o) render(); else go("orgs", { id: r.id });
    } catch (err) { toast("Erro: " + err.message, 6000); }
  };
}

function iocTable(rows, total) {
  if (!rows.length) return empty("Nenhum no período.");
  return `<div class="table-wrap"><table><tr><th>Indicador</th><th>Tipo</th><th>Malware / tags</th><th>Fonte</th><th>Visto por último</th></tr>
    ${rows.slice(0, 25).map((i) => `<tr><td class="mono" style="word-break:break-all"><a href="#/iocs?${qsOf({ q: i.ioc })}">${esc(i.ioc)}</a></td><td>${esc(i.type)}</td>
      <td class="desc">${esc(i.malware || i.tags || "")}</td><td>${esc(i.source)}</td><td class="nowrap">${fmtDate(i.last_seen || i.first_seen, false)}</td></tr>`).join("")}</table></div>
    ${total > 25 ? `<p class="meta">Mostrando 25 de ${fmtNum(total)}.</p>` : ""}`;
}
const newsSource = (n) => (/^Fonte: (.+?) · /.exec(n.summary || "") || [])[1] || n.feed;
function orgNewsList(items) {
  if (!items.length) return empty("Nenhuma menção relacionada a segurança no período.");
  return `<div class="list">${items.slice(0, 30).map((n) => `<div class="list-item"><div class="grow"><a href="${safeUrl(n.link)}" target="_blank" rel="noopener">${esc(n.title)}</a>
    <div class="meta">${esc(newsSource(n))} · ${fmtDate(n.published)}${n.also?.length ? ` · <span title="${esc(n.also.join(", "))}">também em ${n.also.length} outro(s) veículo(s): ${esc(n.also.slice(0, 3).join(", "))}${n.also.length > 3 ? "…" : ""}</span>` : ""}</div></div><span class="pill ${NEWS_CAT_PILL[n.category] || ""}">${esc(n.category)}</span></div>`).join("")}</div>
    ${items.length > 30 ? `<p class="meta">Mostrando 30 de ${items.length}.</p>` : ""}`;
}
function infostealerBlock(info, on) {
  if (!info.length) return empty("Nenhum domínio cadastrado.");
  if (!on) return empty('Monitoramento de infostealers desligado para esta organização (<a href="#" class="org-edit-link">editar</a> para ligar). Os domínios não são enviados ao Hudson Rock.');
  return `<div class="table-wrap"><table><tr><th>Domínio</th><th>Funcionários</th><th>Usuários</th><th>Terceiros</th><th>Famílias</th><th>Consulta</th></tr>
    ${info.map((i) => i.checked == null ? `<tr><td>${esc(i.domain)}</td><td colspan="5" class="meta">aguardando a primeira consulta ao Hudson Rock</td></tr>` : `<tr><td><b>${esc(i.domain)}</b></td>
      <td>${i.employees ? `<b style="color:var(--crit)">${fmtNum(i.employees)}</b>` : "0"}${i.employees_30d ? ` <span class="delta up">▲ ${i.employees_30d}</span>` : ""}${i.last_employee ? `<div class="meta">última ${fmtDate(db8(i.last_employee), false)}</div>` : ""}</td>
      <td>${fmtNum(i.users)}${i.users_30d ? ` <span class="delta up">▲ ${i.users_30d}</span>` : ""}</td><td>${fmtNum(i.third_parties)}</td>
      <td>${(i.families || []).map(([f, n]) => `<span class="pill">${esc(f)} · ${fmtNum(n)}</span>`).join(" ")}</td><td class="nowrap">${ago(i.checked)}</td></tr>`).join("")}</table></div>`;
}
function sectorBlock(s, days, prefix) {
  return `<div class="card span-12"><h3>${SECTOR_ICON[s.sector] || ""} Panorama do setor ${esc(s.sector)} <span class="meta">(${periodLabel(days)})</span></h3>
      <div class="kpis mini">
        <div class="kpi crit"><div class="label">Vítimas de ransomware no setor</div><div class="value">${fmtNum(s.victims)} ${deltaPill(s.change)}</div><div class="sub">no mundo · período anterior: ${fmtNum(s.prev)}</div></div>
        ${s.country ? `<div class="kpi warn"><div class="label">No país (${flag(s.country)} ${esc(s.country)})</div><div class="value">${fmtNum(s.victims_country)}</div><div class="sub">vítimas do setor</div></div>` : ""}
        <div class="kpi"><div class="label">Atores APT que miram o setor</div><div class="value">${fmtNum(s.actors_total)}</div><div class="sub">diretório de ameaças</div></div></div></div>
    <div class="card span-6"><h3>Grupos de ransomware mais ativos no setor</h3>${s.groups.length ? `<div class="chart-box"><canvas id="${prefix}-groups"></canvas></div>` : empty("Nenhuma vítima do setor no período.")}</div>
    <div class="card span-6"><h3>Países das vítimas do setor</h3>${s.countries.length ? `<div class="chart-box"><canvas id="${prefix}-countries"></canvas></div>` : empty("—")}</div>
    <div class="card span-6"><h3>Vítimas recentes do setor${s.recent_country?.length ? ` em ${flag(s.country)} ${esc(s.country)}` : ""}</h3>${s.country && !s.recent_country?.length ? `<p class="meta" style="margin-top:-6px">Nenhuma em ${esc(s.country)} no período; abaixo, as mais recentes no mundo.</p>` : ""}${victimList((s.recent_country?.length ? s.recent_country : s.recent).slice(0, 10))}</div>
    <div class="card span-6"><h3>Atores APT associados ao setor</h3>${s.actors.length ? `<div>${s.actors.map((a) => `<a class="pill" href="#/threats?id=${esc(a.id)}" title="${esc([a.country, a.motivation].filter(Boolean).join(" · "))}">${flag(a.country)} ${esc(a.name)}${a.mitre_id ? ` · ${esc(a.mitre_id)}` : ""}</a>`).join(" ")}</div>
      ${s.actors_total > s.actors.length ? `<p class="meta">e mais ${s.actors_total - s.actors.length} no <a href="#/threats">diretório</a>.</p>` : ""}` : empty("Nenhum ator APT associado ao setor no diretório.")}
      <h4 class="section-title">Notícias sobre o setor</h4>${s.news.length ? newsList(s.news) : empty("Nenhuma no período.")}</div>`;
}
function sectorCharts(s, prefix) {
  if (s.groups.length) chart($(`#${prefix}-groups`), "bar", s.groups.map((x) => x.k), s.groups.map((x) => x.n), { horizontal: true, colors: "#818cf8", onClick: (g) => go("ransomware", { group: g }) });
  if (s.countries.length) chart($(`#${prefix}-countries`), "bar", s.countries.map((x) => `${flag(x.k)} ${x.k}`), s.countries.map((x) => x.n), { horizontal: true, colors: "#f472b6" });
}

async function orgView(id, days) {
  const p = await api(`/api/orgs/${id}?days=${days}`);
  const o = p.org, c = p.counts, m = p.matches, e = p.exposure;
  $("#page-title").textContent = `Relatório de CTI · ${o.name}`;
  view.innerHTML = `<div class="no-print org-nav"><span><a href="#/orgs?days=${days}">← organizações</a> · <a href="#/orgs?${qsOf({ sector: o.sector, days })}">relatório do setor ${esc(o.sector)}</a>
      · <a href="#" id="org-feat">${o.featured ? "★ em destaque" : "☆ destacar"}</a>
      · <a href="javascript:window.print()">Imprimir / salvar PDF</a> · <a href="#" id="org-edit">editar</a> · <a href="#" id="org-del">remover</a>
      ${p.alerts_unread ? ` · <a href="#/alerts">🔴 ${p.alerts_unread} alerta(s) não lido(s)</a>` : ""}</span>${periodSeg(days)}</div>
    <div class="card org-hero exp-${e.cls}">
      <div class="org-score"><div class="n">${e.score}</div><div>${expPill(e)}</div><div class="meta">exposição /100</div></div>
      <div class="grow"><div class="org-title">${flag(o.country)} ${esc(o.name)}</div>
        <div class="meta">${SECTOR_ICON[o.sector] || ""} ${esc(o.sector)} · período: ${periodLabel(days)} · gerado em ${fmtDate(new Date().toISOString().slice(0, 19))}</div>
        <p>${esc(p.summary)}</p>
        ${e.reasons.length ? `<ul class="org-reasons">${e.reasons.map((r) => `<li>${esc(r)}</li>`).join("")}</ul>` : ""}
        <dl class="kv"><dt>Domínios</dt><dd class="mono">${esc(o.domains_list.join(", ") || "—")}</dd><dt>Outros nomes</dt><dd>${esc(o.aliases_list.join(" · ") || "—")}</dd>
          ${o.notes ? `<dt>Notas</dt><dd>${esc(o.notes)}</dd>` : ""}<dt>Busca na imprensa</dt><dd>${o.news_checked ? ago(o.news_checked) : "pendente"}${o.news_mode === "victim" ? " · só notícias em que é a vítima" : ""}</dd>${o.exclude ? `<dt>Exclui notícias com</dt><dd>${esc(o.exclude.split("|").join(" · "))}</dd>` : ""}</dl></div></div>
    <div class="kpis">
      <div class="kpi ${c.victims ? "crit" : "ok"}"><div class="label">Sites de vazamento</div><div class="value">${fmtNum(c.victims)}</div><div class="sub">publicações de ransomware</div></div>
      <div class="kpi ${c.victims_mentioned ? "warn" : ""}"><div class="label">Citada por vítimas</div><div class="value">${fmtNum(c.victims_mentioned)}</div><div class="sub">risco de terceiros</div></div>
      <div class="kpi ${c.employees ? "crit" : ""}"><div class="label">Infostealers</div><div class="value">${fmtNum(c.employees)}</div><div class="sub">máquinas de funcionários · ${fmtNum(c.users)} de usuários</div></div>
      <div class="kpi ${c.news ? "warn" : ""}"><div class="label">Imprensa</div><div class="value">${fmtNum(c.news)}</div><div class="sub">menções de segurança</div></div>
      <div class="kpi ${c.iocs_own ? "crit" : ""}"><div class="label">IoCs no domínio</div><div class="value">${fmtNum(c.iocs_own)}</div><div class="sub">host próprio em lista</div></div>
      <div class="kpi ${c.iocs_brand ? "warn" : ""}"><div class="label">Imitação da marca</div><div class="value">${fmtNum(c.iocs_brand)}</div><div class="sub">domínios/URLs maliciosos</div></div></div>
    <div class="grid">
      <div class="card span-6"><h3>Sites de vazamento de ransomware</h3>${m.victims.length ? victimList(m.victims) : empty("✓ Não aparece em sites de vazamento no período.")}
        ${m.victims_mentioned.length ? `<h4 class="section-title">Citada na publicação de outras vítimas</h4><p class="meta">A organização aparece na descrição dessas vítimas, geralmente como cliente, fornecedor ou parceiro. Confira a relação.</p>${victimList(m.victims_mentioned)}` : ""}</div>
      <div class="card span-6"><h3>Imprensa</h3>${p.news_categories.length ? `<div style="margin:-4px 0 8px">${p.news_categories.map(([k, n]) => `<span class="pill ${NEWS_CAT_PILL[k] || ""}">${esc(k)} · ${n}</span>`).join(" ")}</div>` : ""}${orgNewsList(m.news)}</div>
      <div class="card span-12"><h3>Credenciais em logs de infostealer <span class="meta">Hudson Rock</span></h3>${infostealerBlock(p.infostealers, o.infostealers)}</div>
      <div class="card span-6"><h3>IoCs no domínio da organização</h3><p class="meta" style="margin-top:-6px">Host da própria empresa em lista de URL/domínio malicioso: pode ser página comprometida servindo malware ou phishing, ou falso positivo do feed. Confirme antes de agir.</p>${iocTable(m.iocs_own, c.iocs_own)}</div>
      <div class="card span-6"><h3>Domínios e URLs usando a marca</h3><p class="meta" style="margin-top:-6px">Indicadores maliciosos que contêm o nome ou a raiz do domínio da empresa: candidatos a phishing e takedown.</p>${iocTable(m.iocs_brand, c.iocs_brand)}</div>
      ${p.status.length ? `<div class="card span-12"><h3>Status dos serviços</h3><div class="list">${p.status.map((s) => `<div class="list-item"><span class="dot ${lvl(s.level)[0]}"></span><div class="grow"><a href="#/status"><b>${esc(s.name)}</b></a><div class="meta">${esc(s.summary || "")}${s.checked ? " · " + ago(s.checked) : ""}</div></div><span class="pill st-${lvl(s.level)[0]}">${esc(lvl(s.level)[1])}</span></div>`).join("")}</div></div>` : ""}
      <div class="card span-12" id="surface-card"><h3>Superfície de domínios e IPs <span class="meta">passivo</span><span class="more"><a href="#" id="surface-stix">STIX 2.1</a> · <a href="#" id="surface-refresh">atualizar</a></span></h3>
        <p class="meta" style="margin-top:-6px">Mapa de superfície coletado só de fontes de terceiros (DNS, Team Cymru, RDAP, crt.sh) e da base local — não envia tráfego aos domínios do cliente. Inspirado no <b>domint</b>.</p>
        <div id="surface-body">${empty("carregando…")}</div></div>
      <div class="card span-12" id="lookalike-card"><h3>Domínios sósia (typosquatting) <span class="meta">passivo</span><span class="more"><a href="#" id="lookalike-run">analisar</a></span></h3>
        <p class="meta" style="margin-top:-6px">Gera variantes do nome do cliente (omissão, troca de tecla, homoglifo, hífen, palavra de phishing, TLD alternativo) e checa quais estão registradas e quais recebem e-mail (MX) — candidatos a phishing e fraude de boleto. Faz centenas de consultas DNS, por isso roda sob demanda. Para marcas curtas, variantes muito curtas são descartadas; confirme o registro antes de agir.</p>
        <div id="lookalike-body">${empty('Clique em "analisar" para rodar a verificação.')}</div></div>
      <div class="card span-12"><h3>Recomendações</h3><ol class="org-recs">${p.recommendations.map((r) => `<li>${esc(r)}</li>`).join("")}</ol></div>
      ${sectorBlock(p.sector, days, "os")}
      <div class="card span-12 report-sources"><h3>Metodologia e fontes</h3>
        <p class="meta">Relatório montado na hora a partir da base local. Os termos (nome, outros nomes, domínios) são comparados como palavras inteiras.</p>
        <table><tr><th>Seção</th><th>Fonte</th><th>Critério</th></tr>
          <tr><td>Sites de vazamento</td><td>ransomware.live e RansomLook</td><td>nome ou site da vítima = organização; só na descrição = citada (terceiro)</td></tr>
          <tr><td>Imprensa</td><td>feeds RSS configurados + Google News (busca dedicada a cada ${CFG?.collectors?.orgs?.interval_minutes || 120} min)</td><td>título/resumo com o nome; categoria por palavras-chave</td></tr>
          <tr><td>Infostealers</td><td>Hudson Rock Cavalier (índice gratuito), consulta diária</td><td>máquinas infectadas com login nos domínios; variação contra 30 dias atrás</td></tr>
          <tr><td>IoCs</td><td>abuse.ch, TweetFeed, ViriBack, OpenPhish e demais listas de IoCs</td><td>visto no período; host igual ao domínio = próprio, nome ou raiz do domínio no indicador = marca</td></tr>
          <tr><td>Exposição</td><td colspan="2">ransomware +50 · citada +10 · funcionários com infostealer +20 (+10 se novos) · usuários +5 · notícia de vazamento/ataque +15 · IoC no domínio +15 · imitação da marca +10 · instabilidade +5 (máximo 100). Crítico ≥ 60, Alto ≥ 35, Moderado ≥ 15.</td></tr>
          <tr><td>Setor</td><td>vítimas classificadas por setor e diretório de ameaças (MITRE/MISP Galaxy)</td><td>mesmo período; variação contra o período anterior de mesmo tamanho</td></tr></table></div>
    </div>`;
  sectorCharts(p.sector, "os");
  bindPeriod("orgs", { id });
  view.querySelectorAll("#org-edit, .org-edit-link").forEach((a) => (a.onclick = (ev) => { ev.preventDefault(); orgForm(o); }));
  $("#org-del").onclick = async (ev) => {
    ev.preventDefault();
    if (!confirm(`Remover ${o.name}? A entrada da watchlist e os alertas dela também são apagados.`)) return;
    await api(`/api/orgs/${o.id}`, { method: "DELETE" }); toast("Organização removida"); go("orgs", { days });
  };
  $("#org-feat").onclick = async (ev) => {
    ev.preventDefault();
    const on = !o.featured;
    try {
      await api(`/api/orgs/${o.id}/featured`, { method: "POST", body: { on } });
      toast(on ? "Marcada como cliente em destaque · buscando a logo…" : "Removida dos clientes em destaque");
      render();
    } catch (err) { toast("Erro: " + err.message); }
  };
  $("#surface-refresh").onclick = (ev) => { ev.preventDefault(); loadSurface(o.id, true); };
  $("#surface-stix").onclick = async (ev) => {
    ev.preventDefault();
    toast("Gerando bundle STIX…");
    try {
      const b = await api(`/api/orgs/${o.id}/stix`);
      const blob = new Blob([JSON.stringify(b, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob), a = document.createElement("a");
      a.href = url; a.download = `stix-${(o.name || "org").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "")}.json`;
      a.click(); URL.revokeObjectURL(url);
      toast(`STIX 2.1 gerado · ${b.objects.length} objetos`);
    } catch (err) { toast("Erro: " + err.message, 6000); }
  };
  loadSurface(o.id);
  let laRan = false;
  $("#lookalike-run").onclick = (ev) => { ev.preventDefault(); loadLookalikes(o.id, laRan); laRan = true; };
}

async function sectorReportView(sector, days) {
  const r = await api(`/api/orgs/sector-report?${qsOf({ sector, days })}`);
  const leaks = new Map(); // uma linha por vítima, dizendo qual organização ela envolve e como
  for (const p of r.orgs) {
    for (const [list, how] of [[p.matches.victims, "é a própria"], [p.matches.victims_mentioned, "citada na publicação"]]) {
      for (const v of list) {
        if (!leaks.has(v.id)) leaks.set(v.id, { v, rel: [] });
        leaks.get(v.id).rel.push(`${p.org.name}: ${how}`);
      }
    }
  }
  const leakRows = [...leaks.values()];
  $("#page-title").textContent = `Relatório de CTI · Setor ${sector}`;
  view.innerHTML = `<div class="no-print org-nav"><span><a href="#/orgs?days=${days}">← organizações</a> · <a href="javascript:window.print()">Imprimir / salvar PDF</a></span>${periodSeg(days)}</div>
    <div class="card" style="margin-bottom:16px"><div class="org-title">${SECTOR_ICON[sector] || ""} Setor ${esc(sector)}</div><div class="meta">período: ${periodLabel(days)} · gerado em ${fmtDate(new Date().toISOString().slice(0, 19))}</div><p>${esc(r.summary)}</p></div>
    <div class="grid">
      <div class="card span-12"><h3>Organizações monitoradas no setor</h3>${r.orgs.length ? `<div class="table-wrap"><table>
        <tr><th>Organização</th><th>Exposição</th><th>Ransomware</th><th>Citada</th><th>Infostealer (func./usu.)</th><th>Imprensa</th><th>IoCs domínio/marca</th><th>Resumo</th></tr>
        ${r.orgs.map((p) => `<tr class="click-row" onclick="go('orgs',{id:${p.org.id},days:${days}})"><td><b>${flag(p.org.country)} ${esc(p.org.name)}</b></td><td>${expPill(p.exposure)}</td>
          <td>${fmtNum(p.counts.victims)}</td><td>${fmtNum(p.counts.victims_mentioned)}</td><td>${fmtNum(p.counts.employees)} / ${fmtNum(p.counts.users)}</td><td>${fmtNum(p.counts.news)}</td>
          <td>${fmtNum(p.counts.iocs_own)} / ${fmtNum(p.counts.iocs_brand)}</td><td class="desc">${esc(p.summary)}</td></tr>`).join("")}</table></div>`
        : empty("Nenhuma organização cadastrada neste setor.")}</div>
      ${leakRows.length ? `<div class="card span-12"><h3>Organizações do setor em sites de vazamento</h3><div class="list">${leakRows.map(({ v, rel }) => `
        <div class="list-item click" onclick='showVictim(${JSON.stringify(v.id)})' style="cursor:pointer"><span class="flag">${flag(v.country) || "🏳"}</span>
          <div class="grow"><b>${esc(v.name)}</b><div class="meta">${fmtDate(v.discovered)} · ${rel.map((x) => esc(x)).join(" · ")}</div></div>
          <span class="pill group">${esc(v.group_name)}</span></div>`).join("")}</div></div>` : ""}
      ${sectorBlock(r.context, days, "ss")}
    </div>`;
  sectorCharts(r.context, "ss");
  bindPeriod("orgs", { sector });
}

// ---- Frameworks & ferramentas
let RESOURCES = null;
pages.resources = async (params) => {
  if (!RESOURCES) RESOURCES = await fetch("/static/resources.json").then((r) => r.json());
  const cfg = await api("/api/config");
  const custom = (cfg.resources?.custom || []).map((r, i) => ({ ...r, custom: true, idx: i }));
  const all = [...RESOURCES, ...custom];
  const cats = [...new Set(all.map((r) => r.category || "Outros"))];
  let cat = params.cat || "", q = params.q || "";
  const host = (u) => { try { return new URL(u).hostname.replace(/^www\./, ""); } catch { return u; } };

  view.innerHTML = `
    <div class="filters"><input type="search" id="rq" placeholder="Filtrar por nome, descrição ou categoria…" value="${esc(q)}">
      <span class="spacer"></span><span class="meta" id="rcount"></span>
      <button class="btn" id="radd">+ Adicionar link</button></div>
    <div class="chips" id="rchips">${["", ...cats].map((c) => `<button class="chip" data-cat="${esc(c)}">${c ? esc(c) : "Todas"}</button>`).join("")}</div>
    <div id="rlist"></div>`;

  const draw = () => {
    const needle = q.toLowerCase();
    const shown = all.filter((r) => (!cat || (r.category || "Outros") === cat) &&
      (!needle || `${r.name} ${r.description} ${r.category} ${r.url}`.toLowerCase().includes(needle)));
    $("#rcount").textContent = `${shown.length} de ${all.length} links`;
    view.querySelectorAll(".chip").forEach((b) => b.classList.toggle("active", b.dataset.cat === cat));
    $("#rlist").innerHTML = cats.map((c) => {
      const items = shown.filter((r) => (r.category || "Outros") === c);
      if (!items.length) return "";
      return `<div class="res-group"><h3>${esc(c)} · ${items.length}</h3><div class="res-grid">${items.map((r) => `
        <div class="res-card">
          <a class="title" href="${safeUrl(r.url)}" target="_blank" rel="noopener">${esc(r.name)} ↗</a>
          <div class="desc">${esc(r.description || "")}</div>
          <div class="host">${esc(host(r.url))}${r.custom ? ' · <span class="pill">personalizado</span>' : ""}</div>
          ${r.custom ? `<button class="icon-btn rm" data-rm="${r.idx}" title="Remover">✕</button>` : ""}
        </div>`).join("")}</div></div>`;
    }).join("") || empty("Nenhum link encontrado.");
    view.querySelectorAll("[data-rm]").forEach((b) => (b.onclick = async () => {
      if (!confirm("Remover este link personalizado?")) return;
      cfg.resources.custom.splice(+b.dataset.rm, 1);
      await api("/api/config", { method: "PUT", body: cfg }); toast("Link removido"); render();
    }));
  };
  draw();

  $("#rq").oninput = (e) => { q = e.target.value; draw(); };
  $("#rchips").onclick = (e) => { const b = e.target.closest(".chip"); if (b) { cat = b.dataset.cat; draw(); } };
  $("#radd").onclick = () => {
    modal(`<h2>Adicionar link</h2><form id="rform" class="form-grid" style="margin-top:14px">
      <label>Nome</label><input name="name" required>
      <label>URL</label><input name="url" type="url" required placeholder="https://…">
      <label>Categoria</label><input name="category" list="rcats" required value="${esc(cat)}">
      <datalist id="rcats">${cats.map((c) => `<option value="${esc(c)}">`).join("")}</datalist>
      <label>Descrição</label><input name="description">
      <label></label><div><button class="btn">Salvar</button></div></form>`);
    $("#rform").onsubmit = async (e) => {
      e.preventDefault();
      const item = Object.fromEntries([...new FormData(e.target)].map(([k, v]) => [k, v.trim()]));
      cfg.resources = cfg.resources || { custom: [] };
      cfg.resources.custom.push(item);
      await api("/api/config", { method: "PUT", body: cfg });
      closeModal(); toast("Link adicionado"); render();
    };
  };
};

// ---- Busca global
pages.search = async (params) => {
  const q = params.q || "";
  $("#global-q").value = q;
  if (q.length < 2) { view.innerHTML = empty("Digite ao menos 2 caracteres."); return; }
  const r = await api(`/api/search?q=${encodeURIComponent(q)}`);
  const sec = (title, link, body, n) => `<div class="card span-6"><h3>${title} <span class="pill">${n}</span><a class="more" href="${link}">ver todos →</a></h3>${body}</div>`;
  const enc = encodeURIComponent(q);
  view.innerHTML = `<div class="grid">
    ${sec("Vítimas de ransomware", `#/ransomware?q=${enc}`, victimList(r.victims.items), r.victims.total)}
    ${sec("Vulnerabilidades", `#/vulns?q=${enc}`, cveList(r.cves.items), r.cves.total)}
    ${sec("Notícias", `#/news?q=${enc}`, newsList(r.news.items), r.news.total)}
    ${sec("IOCs", `#/iocs?q=${enc}`, r.iocs.items.length ? `<div class="list">${r.iocs.items.map((i) => `<div class="list-item"><div class="grow mono" style="word-break:break-all">${esc(i.ioc)}</div><span class="meta">${esc(i.malware)} · ${esc(i.source)}</span></div>`).join("")}</div>` : empty("Nada encontrado."), r.iocs.total)}
    <div class="card span-12">Quer ser avisado quando "<b>${esc(q)}</b>" aparecer? <button class="btn sm" id="watchq">+ Adicionar à watchlist</button></div></div>`;
  $("#watchq").onclick = async () => { await api("/api/watchlist", { method: "POST", body: { term: q, category: "any" } }); toast("Adicionado à watchlist"); };
};
$("#global-search").onsubmit = (e) => { e.preventDefault(); go("search", { q: $("#global-q").value.trim() }); };

// ------------------------------------------------------------------ shell
function applyUi() {
  if (!CFG) return;
  document.documentElement.dataset.theme = localStorage.getItem("theme") || CFG.ui.theme || "dark";
  document.title = CFG.ui.title;
  $("#brand-title").textContent = CFG.ui.title;
}
$("#theme-btn").onclick = () => {
  const t = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
  localStorage.setItem("theme", t); applyUi(); render();
};
$("#menu-btn").onclick = () => $("#sidebar").classList.toggle("open");

async function updateBadge() {
  try {
    const r = await api("/api/alerts?unread=1&limit=1");
    const b = $("#alert-badge"); b.textContent = r.total; b.hidden = !r.total;
    const st = await api("/api/status?brief=1");
    const sb = $("#status-badge"); sb.textContent = st.problems; sb.hidden = !st.problems;
    sb.title = st.names.join(", ");
  } catch {}
}

async function render() {
  const seq = ++renderSeq;
  clearTimeout(refreshTimer);
  destroyCharts();
  if (render._last !== location.hash) closeModal(); // trocou de página (o auto-refresh não fecha o detalhe aberto)
  const { page, params } = parseHash();
  const fn = pages[page] || pages.dashboard;
  $("#page-title").textContent = TITLES[page] || "Dashboard";
  document.querySelectorAll("nav a").forEach((a) => a.classList.toggle("active", a.dataset.page === page));
  $("#sidebar").classList.remove("open");
  const keepScroll = render._last === location.hash;
  const y = window.scrollY;
  render._last = location.hash;
  try {
    await fn(params);
    window.scrollTo(0, keepScroll ? y : 0);
  } catch (err) {
    if (err instanceof StaleRender || seq !== renderSeq) return; // o usuário já foi para outra página
    view.innerHTML = `<div class="card">${empty("Erro ao carregar: " + esc(err.message))}</div>`;
  }
  if (seq !== renderSeq) return;
  updateBadge();
  if (page === "dashboard" && CFG?.ui?.refresh_seconds > 0) refreshTimer = setTimeout(render, CFG.ui.refresh_seconds * 1000);
}
window.addEventListener("hashchange", render);
window.addEventListener("unhandledrejection", (e) => { if (e.reason instanceof StaleRender) e.preventDefault(); });
window.go = go; window.closeModal = closeModal; window.showCve = showCve; window.openAlert = openAlert;

(async () => {
  await checkAuth();                                  // autenticação é opt-in: sem ela, auth_required=false
  if (AUTH.required && !AUTH.authed) { showLogin(); return; }
  bootApp();
})();

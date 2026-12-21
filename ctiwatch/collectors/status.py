"""Monitor de status de serviços: instabilidade de bancos, Pix, nuvem, redes sociais etc.

Não existe API pública do Downdetector nem status em tempo real do Pix pelo Banco Central, então
cada serviço combina os sinais que houver:

- página de status oficial (Atlassian Statuspage, RSS da AWS/Azure, JSON do Google, Microsoft 365, Slack);
  com `components`, só conta os componentes com aquele texto (ex.: "pix" nas páginas dos PSPs)
- teste de conexão HTTP feito desta máquina (respondeu? em quanto tempo?); 4xx de WAF conta como no ar
- relatos na imprensa: Google News das últimas horas com o nome do serviço + "fora do ar",
  "instabilidade", "falha"… (é o que mais se aproxima do Downdetector, que vive de relatos de usuários)
- IODA (Georgia Tech): quedas de conectividade de internet num país

Níveis: 0 operacional, 1 atenção, 2 instável, 3 fora do ar; None = sem dados.
"""
import json
import re
import time
import unicodedata
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from urllib.parse import quote_plus

import feedparser

from .. import db, notify

CATALOG = Path(__file__).resolve().parent.parent / "static" / "status_services.json"
LABELS = {0: "Operacional", 1: "Atenção", 2: "Instável", 3: "Fora do ar", None: "Sem dados"}
BROWSER_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
              "Chrome/131.0 Safari/537.36")
SP_INDICATOR = {"none": 0, "maintenance": 1, "minor": 2, "major": 3, "critical": 3}
SP_COMPONENT = {"operational": 0, "under_maintenance": 1, "degraded_performance": 2, "partial_outage": 2,
                "major_outage": 3}
OUTAGE = re.compile(r"fora do ar|instabilidade|inst[aá]ve(l|is)|indispon[ií]ve(l|is)|falha|pane|\bca(iu|em|i)\b|queda|"
                    r"n[aã]o (funciona|abre|carrega)|lentid[aã]o|problemas?\b|erro\b|apag[aã]o|outage|\bdown\b|offline",
                    re.I)
NOT_OUTAGE = re.compile(r"vulnerab|falha de seguran|falha cr[ií]tica|falha (no|na|em) .*(permite|pode|expor)|golpe|fraude|"
                        r"CVE-|exploit|vazamento|expor|credenciais|\bCISA\b|patch|corrige|"
                        r"cotaç|ações|\b[A-Z]{4}(3|4|11)\b|\d+(,\d+)?\s?%|ibovespa|bolsa|dividend|lucro|balanço|"
                        r"resultado|pre[cç]o|investidor|fraudul|exp[oô][se]\b|indeniza|justi[cç]a|processo|multa|"
                        r"an[uú]ncio|regula", re.I)


def _fold(s: str) -> str:
    return "".join(c for c in unicodedata.normalize("NFD", s or "") if unicodedata.category(c) != "Mn").lower()


# ----------------------------------------------------------------- catálogo
def seed():
    """Carrega o catálogo no banco. Serviços do catálogo têm os campos atualizados; o 'ativo' do usuário fica."""
    try:
        cat = json.loads(CATALOG.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return
    n = 0
    with db.connect() as c:
        for g in cat.get("groups", []):
            for s in g.get("services", []):
                n += 1
                row = (s["name"], g["name"], json.dumps(s.get("statuspage") or []), s.get("components", ""),
                       s.get("feed", ""), s.get("probe", ""), s.get("news", ""), s.get("note", ""), n)
                c.execute("""INSERT INTO status_services(id, name, grp, statuspage, components, feed, probe, news, extra,
                             sort, enabled, custom) VALUES(?,?,?,?,?,?,?,?,?,?,?,0)
                             ON CONFLICT(id) DO UPDATE SET name=excluded.name, grp=excluded.grp,
                             statuspage=excluded.statuspage, components=excluded.components, feed=excluded.feed,
                             probe=excluded.probe, news=excluded.news, extra=excluded.extra, sort=excluded.sort
                             WHERE status_services.custom = 0""",
                          (s["id"], *row, 1 if s.get("enabled", True) else 0))


# ----------------------------------------------------------------- sinais
def sig(kind, level, msg, url="", **extra):
    return {"kind": kind, "level": level, "msg": msg, "url": url, **extra}


def statuspage(http, base, comp_filter):
    base = base.rstrip("/")
    r = http.get(base + "/api/v2/summary.json", timeout=20)
    r.raise_for_status()
    d = r.json()
    name = (d.get("page") or {}).get("name") or base
    incidents = [i for i in d.get("incidents") or [] if i.get("status") not in ("resolved", "postmortem")]
    now = db.now_iso()
    maint = [m for m in d.get("scheduled_maintenances") or [] if m.get("status") == "in_progress"
             and (db.norm_date(m.get("scheduled_until")) or "9999") >= now
             and not re.search(r"no (operational|customer|service) impact|sem impacto", m.get("name", ""), re.I)]
    if comp_filter:
        f = _fold(comp_filter)
        comps = [c for c in d.get("components") or [] if f in _fold(c.get("name", ""))]
        bad = [c for c in comps if c.get("status") != "operational"]
        level = max([SP_COMPONENT.get(c.get("status"), 0) for c in comps] or [0])
        inc = [i for i in incidents if f in _fold(i.get("name", "")) or
               any(f in _fold(c.get("name", "")) for c in i.get("components") or [])]
        if inc:
            level = max(level, SP_INDICATOR.get(inc[0].get("impact"), 2))
        if not comps:
            return sig("statuspage", None, f"{name}: nenhum componente com '{comp_filter}'", base)
        msg = (f"{name}: " + ", ".join(f"{c['name']} ({c['status'].replace('_', ' ')})" for c in bad[:4])) if bad \
            else f"{name}: {len(comps)} componente(s) de {comp_filter} operacionais"
        if inc:
            msg += " · incidente: " + inc[0].get("name", "")
        return sig("statuspage", level, msg, base)
    st = d.get("status") or {}
    level = SP_INDICATOR.get(st.get("indicator"), 0)
    if maint and level == 0:
        level = 1
    parts = [st.get("description") or LABELS[level]]
    if incidents:
        parts.append("incidente: " + "; ".join(i.get("name", "") for i in incidents[:2]))
    elif maint:
        parts.append("manutenção: " + maint[0].get("name", ""))
    bad = [c["name"] for c in d.get("components") or [] if c.get("status") not in ("operational", None)
           and not c.get("group")]
    if bad:
        parts.append("afetados: " + ", ".join(bad[:3]) + (f" e mais {len(bad) - 3}" if len(bad) > 3 else ""))
    return sig("statuspage", level, f"{name}: " + " · ".join(parts), base)


def rss_feed(http, url, hours=6):
    r = http.get(url, timeout=20)
    r.raise_for_status()
    f = feedparser.parse(r.content)
    cutoff = datetime.now(timezone.utc) - timedelta(hours=hours)
    recent = []
    for e in f.entries:
        t = e.get("published_parsed") or e.get("updated_parsed")
        if t and datetime(*t[:6], tzinfo=timezone.utc) >= cutoff:
            recent.append(e.get("title", ""))
    if not recent:
        return sig("feed", 0, f"nenhum aviso nas últimas {hours} h na página de status", url)
    resolved = all(re.search(r"resolved|resolvido", t, re.I) for t in recent)
    return sig("feed", 1 if resolved else 2, f"{len(recent)} aviso(s) na página de status: " + "; ".join(recent[:2]), url)


def google_status(http, url):
    r = http.get(url, timeout=30)
    r.raise_for_status()
    ongoing = [i for i in r.json() if not i.get("end")]
    if not ongoing:
        return sig("feed", 0, "nenhum incidente em andamento", url.replace("incidents.json", ""))
    sev = {"high": 3, "medium": 2, "low": 1}
    level = max(sev.get(i.get("severity"), 2) for i in ongoing)
    names = sorted({i.get("service_name", "") for i in ongoing})
    return sig("feed", level, f"{len(ongoing)} incidente(s) em andamento: " + ", ".join(names[:5]),
               url.replace("incidents.json", "").replace("dashboard/", "dashboard"))


def m365_status(http, url):
    r = http.get(url, timeout=20)
    r.raise_for_status()
    bad = [x for x in r.json() if (x.get("Status") or "Operational") != "Operational"]
    if not bad:
        return sig("feed", 0, "todos os serviços operacionais", "https://status.cloud.microsoft")
    return sig("feed", 2, "; ".join(f"{x.get('ServiceDisplayName')}: {x.get('Status')} {x.get('Title') or ''}".strip()
                                      for x in bad[:3]), "https://status.cloud.microsoft")


def slack_status(http, url):
    r = http.get(url, timeout=20)
    r.raise_for_status()
    d = r.json()
    inc = d.get("active_incidents") or []
    if not inc:
        return sig("feed", 0, "nenhum incidente ativo", "https://slack-status.com")
    level = 3 if any(i.get("type") == "outage" for i in inc) else 2 if any(i.get("type") == "incident" for i in inc) else 1
    return sig("feed", level, "; ".join(i.get("title", "") for i in inc[:2]), "https://slack-status.com")


def ioda(http, cc):
    until = int(time.time())
    r = http.get("https://api.ioda.inetintel.cc.gatech.edu/v2/outages/alerts",
                 params={"entityType": "country", "entityCode": cc, "from": until - 6 * 3600, "until": until},
                 timeout=30)
    r.raise_for_status()
    alerts = [a for a in r.json().get("data") or [] if a.get("level") in ("critical", "warning")]
    link = f"https://ioda.inetintel.cc.gatech.edu/country/{cc}"
    if not alerts:
        return sig("ioda", 0, "sem quedas de conectividade detectadas nas últimas 6 h", link)
    crit = [a for a in alerts if a.get("level") == "critical"]
    methods = sorted({a.get("datasource", "") for a in alerts})
    return sig("ioda", 3 if len(crit) >= 2 else 2,
               f"{len(alerts)} alerta(s) de queda de conectividade ({', '.join(methods)})", link)


def probe(http, url, slow_ms):
    last_exc = None
    for attempt in range(2):
        t0 = time.time()
        try:
            r = http.get(url, timeout=20, headers={"User-Agent": BROWSER_UA, "Accept": "text/html,*/*"})
            ms = int((time.time() - t0) * 1000)
            if r.status_code >= 500:
                last_exc = f"HTTP {r.status_code}"
                continue
            if ms > slow_ms:
                return sig("probe", 1, f"respondeu devagar ({ms / 1000:.1f} s, HTTP {r.status_code})", url, latency=ms)
            return sig("probe", 0, f"respondeu em {ms} ms (HTTP {r.status_code})", url, latency=ms)
        except Exception as exc:
            last_exc = exc.__class__.__name__
        time.sleep(2)
    level = 2 if str(last_exc).startswith("HTTP") else 3
    return sig("probe", level, f"sem resposta daqui ({last_exc}) em 2 tentativas", url, latency=None, failed=True)


def news(http, sid, terms, hours):
    alts = [t.strip() for t in terms.split("|") if t.strip()]
    q = "(" + " OR ".join(f'"{t}"' for t in alts) + ') ("fora do ar" OR instabilidade OR falha OR indisponível OR pane OR queda) when:1d'
    url = f"https://news.google.com/rss/search?q={quote_plus(q)}&hl=pt-BR&gl=BR&ceid=BR:pt-419"
    r = http.get(url, timeout=20)
    r.raise_for_status()
    f = feedparser.parse(r.content)
    rx = re.compile(r"(?<!\w)(" + "|".join(re.escape(_fold(t)) for t in alts) + r")(?!\w)")
    found = []
    for e in f.entries:
        title = e.get("title", "")
        src = (e.get("source") or {}).get("title", "")
        head = re.sub(r"\s+-\s+[^-]+$", "", title)  # tira " - Veículo" do fim
        if not rx.search(_fold(head)) or not OUTAGE.search(head) or NOT_OUTAGE.search(head):
            continue
        try:
            pub = parsedate_to_datetime(e.get("published")).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
        except (TypeError, ValueError):
            pub = db.now_iso()
        found.append((db.hid(sid, e.get("link", title)), sid, head, e.get("link", ""), src, pub))
    if found:
        with db.connect() as c:
            c.executemany("INSERT OR IGNORE INTO status_reports(id, service_id, title, link, source, published) "
                          "VALUES(?,?,?,?,?,?)", found)
    return recent_reports_signal(sid, hours, terms)


def recent_reports_signal(sid, hours, terms=""):
    rows = db.rows("SELECT title, source, published FROM status_reports WHERE service_id = ? AND published >= ? "
                   "ORDER BY published DESC", (sid, db.ago_iso(hours=hours)))
    link = "https://news.google.com/search?q=" + quote_plus(f'{terms.split("|")[0]} fora do ar') + "&hl=pt-BR&gl=BR&ceid=BR:pt-419"
    if not rows:
        return sig("news", 0, f"nenhum relato na imprensa nas últimas {hours} h", link, reports=0)
    n = len(rows)
    return sig("news", 2 if n >= 3 else 1, f"{n} relato(s) na imprensa nas últimas {hours} h: “{rows[0]['title']}”",
               link, reports=n)


# ----------------------------------------------------------------- execução
def check_service(http, s, cfg_s, do_news):
    signals = []
    sid = s["id"]
    hours = int(cfg_s.get("news_hours", 6))
    for base in json.loads(s.get("statuspage") or "[]"):
        try:
            signals.append(statuspage(http, base, s.get("components") or ""))
        except Exception as exc:
            signals.append(sig("statuspage", None, f"{base}: erro {exc.__class__.__name__}", base))
    feed = s.get("feed") or ""
    if feed:
        kind, _, arg = feed.partition(":")
        try:
            fn = {"rss": lambda: rss_feed(http, arg), "google": lambda: google_status(http, arg),
                  "m365": lambda: m365_status(http, arg), "slack": lambda: slack_status(http, arg),
                  "ioda": lambda: ioda(http, arg)}[kind]
            signals.append(fn())
        except Exception as exc:
            signals.append(sig("ioda" if kind == "ioda" else "feed", None, f"erro ao ler {kind}: {exc.__class__.__name__}",
                               arg if arg.startswith("http") else ""))
    if s.get("probe"):
        signals.append(probe(http, s["probe"], int(cfg_s.get("slow_ms", 10000))))
    if s.get("news"):
        try:
            signals.append(news(http, sid, s["news"], hours) if do_news else recent_reports_signal(sid, hours, s["news"]))
        except Exception as exc:
            signals.append(sig("news", None, f"busca na imprensa falhou: {exc.__class__.__name__}"))
    return signals


def combine(signals):
    levels = [x["level"] for x in signals if x["level"] is not None]
    level = max(levels) if levels else None
    # um único sinal fraco não derruba o serviço: só relatos ou só o teste daqui ficam em "atenção"/"instável"
    strong = [x for x in signals if x["level"] and x["level"] >= 2]
    if level == 3 and len(signals) > 1 and len(strong) == 1 and strong[0]["kind"] == "probe":
        level = 2
    notable = sorted([x for x in signals if x["level"]], key=lambda x: -x["level"])
    summary = " · ".join(x["msg"] for x in notable[:2]) if notable else \
        ("tudo normal nos sinais disponíveis" if level == 0 else "nenhum sinal disponível")
    lat = next((x.get("latency") for x in signals if x["kind"] == "probe" and x.get("latency")), None)
    return level, summary, lat


def run(cfg):
    from . import client

    cfg_s = cfg["collectors"].get("status", {})
    seed()
    services = db.rows("SELECT * FROM status_services WHERE enabled = 1 ORDER BY sort, name")
    if not services:
        return 0, "nenhum serviço ativo"
    state = {r["service_id"]: r for r in db.rows("SELECT * FROM status_state")}
    news_every = float(cfg_s.get("news_interval_minutes", 15)) * 60
    now = db.now_iso()
    now_dt = datetime.fromisoformat(now)

    def due_news(sid):
        last = (state.get(sid) or {}).get("news_checked")
        return not last or (now_dt - datetime.fromisoformat(last)).total_seconds() >= news_every

    with client(cfg) as http:
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(lambda s: (s, check_service(http, s, cfg_s, due_news(s["id"]))), services))

    # se nenhum teste de conexão passou, o problema é a rede daqui, não os serviços
    probes = [x for _, sigs in results for x in sigs if x["kind"] == "probe"]
    local_down = len(probes) >= 3 and all(x.get("failed") for x in probes)
    alert_level = int(cfg_s.get("alert_level", 2))
    changes, counts = [], {0: 0, 1: 0, 2: 0, 3: 0, None: 0}
    with db.connect() as c:
        for s, sigs in results:
            if local_down:
                for x in sigs:
                    if x["kind"] == "probe":
                        x.update(level=None, msg="sem conexão a partir desta máquina (todos os testes falharam)")
            level, summary, lat = combine(sigs)
            counts[level] += 1
            old = state.get(s["id"]) or {}
            changed = old.get("changed") if old and old.get("level") == level else now
            news_checked = now if s.get("news") and due_news(s["id"]) else old.get("news_checked")
            c.execute("""INSERT INTO status_state(service_id, level, label, summary, signals, latency_ms, checked, changed,
                         news_checked) VALUES(?,?,?,?,?,?,?,?,?)
                         ON CONFLICT(service_id) DO UPDATE SET level=excluded.level, label=excluded.label,
                         summary=excluded.summary, signals=excluded.signals, latency_ms=excluded.latency_ms,
                         checked=excluded.checked, changed=excluded.changed, news_checked=excluded.news_checked""",
                      (s["id"], level, LABELS[level], summary, json.dumps(sigs, ensure_ascii=False), lat, now, changed,
                       news_checked))
            c.execute("INSERT OR REPLACE INTO status_history(service_id, ts, level, latency_ms) VALUES(?,?,?,?)",
                      (s["id"], now, level, lat))
            was = old.get("level")
            if old and level is not None and was is not None and level != was:
                if level >= alert_level > was:
                    changes.append({"term": s["name"], "type": "status", "date": now,
                                    "title": f"{s['name']}: {LABELS[level].lower()} · {summary}"[:300], "sid": s["id"]})
                elif was >= alert_level > level and cfg_s.get("notify_recovery", True):
                    changes.append({"term": s["name"], "type": "status", "date": now, "recovered": True,
                                    "title": f"{s['name']}: normalizado ({LABELS[level].lower()})", "sid": s["id"]})
        for ch in changes:
            if not ch.get("recovered"):
                c.execute("""INSERT OR IGNORE INTO alerts(watch_id, term, item_type, item_id, title, item_date, created)
                             VALUES(0, ?, 'status', ?, ?, ?, ?)""", (ch["term"], f"{ch['sid']}|{now}", ch["title"], now, now))
    if changes:
        notify.send_alerts(cfg, changes)
    msg = (f"{len(services)} serviços · operacional {counts[0]} · atenção {counts[1]} · instável {counts[2]} · "
           f"fora do ar {counts[3]} · sem dados {counts[None]}")
    if local_down:
        msg += " · sem conexão local"
    return len(services), msg

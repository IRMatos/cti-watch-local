"""Carga de histórico: busca até 1 ano para trás nas fontes que permitem consultar o passado.

Executada sob demanda (tela Saúde da Plataforma ou POST /api/backfill), em segundo plano.

- CVEs      NVD API 2.0 por data de publicação, em janelas de 119 dias; depois EPSS (arquivo completo do FIRST)
- Notícias  The Hacker News pela API do Blogger; demais feeds pela busca do Google News (site:dominio),
            em janelas de 7 dias (máx. 100 por janela). O link aponta para o Google News, que redireciona.
- IoCs      Feodo Tracker (lista "agressiva", com first_seen desde 2021, livre);
            com Auth-Key do abuse.ch: exportação completa do ThreatFox (o abuse.ch expira IOCs após 6 meses)
            e do URLhaus (últimos 90 dias + ativos)

Sem histórico possível: blocklist.de, CINS, Spamhaus DROP, Emerging Threats e C2IntelFeeds publicam só a
lista atual. Vítimas, grupos ativos e KEV já vêm completos dos coletores normais.
"""
import csv
import gzip
import io
import json
import logging
import re
import threading
import time
import zipfile
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

import feedparser

from . import config, cveinfo, db, watchlist

log = logging.getLogger("ctiwatch.backfill")

NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_CSV = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
EPSS_API = "https://api.first.org/data/v1/epss"
GNEWS = "https://news.google.com/rss/search"
BLOGGER_THN = "https://thehackernews.com/feeds/posts/default"
FEODO_ALL = "https://feodotracker.abuse.ch/downloads/ipblocklist_aggressive.csv"
THREATFOX_FULL = "https://threatfox-api.abuse.ch/v2/files/exports/{key}/full.csv.zip"
URLHAUS_FULL = ["https://urlhaus-api.abuse.ch/v2/files/exports/{key}/full.csv.zip",
                "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv"]

SOURCES = {"cves": "CVEs (NVD + EPSS)", "news": "Notícias", "iocs": "IoCs"}
# feeds cujo domínio sozinho traria páginas demais na busca
NEWS_QUERY = {"cisa.gov": "site:cisa.gov/news-events/cybersecurity-advisories"}

_state = {"running": False}
_lock = threading.Lock()


class Progress:
    def __init__(self, name):
        self.name = name
        _state["steps"][name] = {"label": SOURCES[name], "status": "rodando", "items": 0, "message": "iniciando…"}

    def __call__(self, message, items=None):
        step = _state["steps"][self.name]
        step["message"] = message
        if items is not None:
            step["items"] = items


def status() -> dict:
    if _state.get("steps"):
        return {k: v for k, v in _state.items()}
    last = db.one("SELECT v FROM kv WHERE k = 'backfill_last'")
    return {"running": False, **(json.loads(last["v"]) if last else {})}


def start(sources, days: int) -> bool:
    sources = [s for s in sources if s in SOURCES]
    with _lock:
        if _state["running"] or not sources:
            return False
        _state.clear()
        _state.update(running=True, days=days, started=db.now_iso(), finished=None,
                      steps={s: {"label": SOURCES[s], "status": "na fila", "items": 0, "message": ""} for s in sources})
    threading.Thread(target=_run, args=(sources, days), daemon=True, name="backfill").start()
    return True


def _run(sources, days):
    cfg = config.load()
    from .collectors import client
    try:
        with client(cfg) as http:
            for s in sources:
                p = Progress(s)
                try:
                    n, msg = {"cves": cves, "news": news, "iocs": iocs}[s](cfg, http, days, p)
                    _state["steps"][s].update(status="ok", items=n, message=msg)
                except Exception as exc:
                    log.exception("carga de histórico %s falhou", s)
                    _state["steps"][s].update(status="erro", message=f"{exc.__class__.__name__}: {exc}")
        # alertas da watchlist sobre o que entrou (sem disparar webhooks com histórico)
        try:
            n = watchlist.scan(cfg, send_notifications=False)
            _state["alerts_created"] = n
        except Exception:
            log.exception("watchlist após carga de histórico")
    finally:
        _state["running"] = False
        _state["finished"] = db.now_iso()
        db.execute("INSERT INTO kv(k, v) VALUES('backfill_last', ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
                   (json.dumps({k: v for k, v in _state.items() if k != "running"}),))


# ------------------------------------------------------------------ CVEs
def cves(cfg, http, days, p):
    from .collectors.nvd import _row

    c = cfg["collectors"]["nvd"]
    headers = {"apiKey": c["api_key"]} if c.get("api_key") else {}
    pause = 1 if c.get("api_key") else 6  # NVD: 5 requisições a cada 30 s sem chave
    min_cvss = float(c.get("min_cvss", 0) or 0)
    fmt = "%Y-%m-%dT%H:%M:%S.000Z"
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=days)
    windows, a = [], start
    while a < end:
        b = min(a + timedelta(days=119), end)
        windows.append((a, b))
        a = b
    saved = 0
    for wi, (a, b) in enumerate(windows, 1):
        idx, total = 0, None
        while total is None or idx < total:
            params = {"pubStartDate": a.strftime(fmt), "pubEndDate": b.strftime(fmt),
                      "resultsPerPage": 2000, "startIndex": idx}
            for attempt in range(4):
                r = http.get(NVD, params=params, headers=headers, timeout=120)
                if r.status_code not in (403, 429, 503):
                    break
                time.sleep(pause * (attempt + 2))
            r.raise_for_status()
            data = r.json()
            total = data.get("totalResults", 0)
            vulns = data.get("vulnerabilities", [])
            rows = [_row(v["cve"]) for v in vulns if v["cve"].get("vulnStatus") != "Rejected"]
            rows = [x for x in rows if (x[3] or 0) >= min_cvss]
            if rows:
                cveinfo.save_nvd(rows)
                saved += len(rows)
            idx += len(vulns) or 2000
            p(f"NVD: janela {wi}/{len(windows)} ({a:%d/%m/%Y}–{b:%d/%m/%Y}), {min(idx, total)}/{total}", saved)
            time.sleep(pause)
    p("EPSS: baixando o arquivo completo do FIRST…", saved)
    epss = _epss(http)
    return saved, f"{saved} CVEs publicadas desde {start:%d/%m/%Y} gravadas · {epss}"


def _epss(http):
    try:
        r = http.get(EPSS_CSV, timeout=180)
        r.raise_for_status()
        text = gzip.decompress(r.content).decode("utf-8", "replace")
        rows = [(float(x["epss"]), float(x["percentile"]), x["cve"])
                for x in csv.DictReader(line for line in io.StringIO(text) if not line.startswith("#"))]
    except Exception as exc:  # reserva: API em lotes, só para CVEs sem EPSS
        log.warning("EPSS CSV indisponível (%s), usando a API", exc)
        ids = [x["cve_id"] for x in db.rows("SELECT cve_id FROM cves WHERE epss IS NULL ORDER BY published DESC LIMIT 20000")]
        rows = []
        for i in range(0, len(ids), 100):
            r = http.get(EPSS_API, params={"cve": ",".join(ids[i:i + 100]), "limit": 100})
            if r.status_code != 200:
                break
            rows += [(float(d["epss"]), float(d["percentile"]), d["cve"]) for d in r.json().get("data", [])]
    with db.connect() as conn:
        conn.executemany("UPDATE cves SET epss=?, epss_percentile=? WHERE cve_id=?", rows)
        db.recompute_priority(conn)
    return f"EPSS aplicado ({len(rows)} pontuações)"


# ------------------------------------------------------------------ notícias
def _domain(url):
    host = urlparse(url).netloc.lower().removeprefix("www.")
    return "thehackernews.com" if "TheHackersNews" in url else host


def _clean(text, limit=600):
    from .collectors.news import _clean as clean
    return clean(text, limit)


def news(cfg, http, days, p):
    from .collectors.news import _date

    cutoff = db.ago_iso(days=days)
    feeds = [f for f in cfg["collectors"]["news"].get("feeds", []) if f.get("enabled", True) and f.get("url")]
    with db.connect() as conn:
        seen = {(r[0], r[1].lower()) for r in conn.execute("SELECT feed, title FROM news")}
    total, notes = 0, []
    for fi, feed in enumerate(feeds, 1):
        name, dom = feed["name"], _domain(feed["url"])
        batch = []

        def add(title, link, published, summary=""):
            title = _clean(title, 400)
            if not title or published < cutoff or (name, title.lower()) in seen:
                return
            seen.add((name, title.lower()))
            batch.append((db.hid(link or title), name, title, link, published, _clean(summary)))

        try:
            if dom == "thehackernews.com":  # Blogger: paginação por start-index
                i = 1
                while True:
                    r = http.get(BLOGGER_THN, params={"max-results": 150, "start-index": i, "alt": "rss"})
                    r.raise_for_status()
                    entries = feedparser.parse(r.content).entries
                    if not entries:
                        break
                    for e in entries:
                        add(e.get("title", ""), e.get("link", ""), _date(e), e.get("summary", ""))
                    i += len(entries)
                    p(f"{name}: {len(batch)} notícias ({fi}/{len(feeds)} feeds)", total + len(batch))
                    if _date(entries[-1]) < cutoff:
                        break
                    time.sleep(1)
            else:  # Google News, semana a semana
                q = NEWS_QUERY.get(dom, f"site:{dom}")
                end = datetime.now(timezone.utc).date() + timedelta(days=1)
                a = end - timedelta(days=days)
                blocked = 0
                while a < end:
                    b = min(a + timedelta(days=7), end)
                    r = http.get(GNEWS, params={"q": f"{q} after:{a.isoformat()} before:{b.isoformat()}",
                                                "hl": "en-US", "gl": "US", "ceid": "US:en"})
                    if r.status_code in (429, 503):
                        blocked += 1
                        if blocked >= 3:
                            notes.append(f"{name}: Google News limitou as consultas")
                            break
                        time.sleep(20)
                        continue
                    r.raise_for_status()
                    for e in feedparser.parse(r.content).entries:
                        src = (e.get("source") or {}).get("title", "")
                        title = e.get("title", "")
                        if src and title.endswith(" - " + src):
                            title = title[: -len(src) - 3]
                        add(title, e.get("link", ""), _date(e))
                    p(f"{name}: semana de {a:%d/%m/%Y}, {len(batch)} notícias ({fi}/{len(feeds)} feeds)", total + len(batch))
                    a = b
                    time.sleep(1.2)
        except Exception as exc:
            notes.append(f"{name}: {exc.__class__.__name__}")
        with db.connect() as conn:
            conn.executemany("INSERT OR IGNORE INTO news(id,feed,title,link,published,summary) VALUES(?,?,?,?,?,?)", batch)
        total += len(batch)
        notes.append(f"{name}: {len(batch)}")
    return total, " | ".join(notes)


# ------------------------------------------------------------------ IoCs
def _save_iocs(items):
    from .collectors.iocs import item  # noqa: F401  (mesmo formato de linha)
    now = db.now_iso()
    with db.connect() as conn:
        conn.executemany(
            """INSERT INTO iocs(id,ioc,type,malware,source,first_seen,confidence,tags,reference,last_seen)
               VALUES(?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(id) DO UPDATE SET
               first_seen=CASE WHEN excluded.first_seen < iocs.first_seen THEN excluded.first_seen ELSE iocs.first_seen END,
               malware=CASE WHEN excluded.malware<>'' THEN excluded.malware ELSE iocs.malware END""",
            [(*i, now) for i in items])


def _csv_rows(text):
    """CSVs do abuse.ch: comentários com #, o cabeçalho às vezes vem comentado."""
    lines = text.splitlines()
    header = None
    body = []
    for line in lines:
        if line.startswith("#"):
            h = line.lstrip("# ").strip()
            if h.count(",") >= 2 and not body:  # "# id,dateadded,..." ou '# "first_seen_utc","ioc_id",...'
                header = h
            continue
        if line.strip():
            body.append(line)
    if header is None and body:
        header, body = body[0], body[1:]
    return csv.DictReader([header, *body], skipinitialspace=True) if header else []


def _unzip(content):
    if content[:2] == b"PK":
        z = zipfile.ZipFile(io.BytesIO(content))
        return z.read(z.namelist()[0]).decode("utf-8", "replace")
    return content.decode("utf-8", "replace")


def iocs(cfg, http, days, p):
    from .collectors.iocs import item

    cutoff = db.ago_iso(days=days)
    notes, total = [], 0

    p("Feodo Tracker: baixando a lista completa…", 0)
    r = http.get(FEODO_ALL)
    r.raise_for_status()
    feodo = []
    for x in _csv_rows(r.text):
        fs = db.norm_date(x.get("first_seen_utc"))
        if fs and fs >= cutoff and x.get("dst_ip"):
            feodo.append(item("Feodo Tracker", f"{x['dst_ip']}:{x.get('dst_port', '')}", "ip:port", x.get("malware", ""), fs, 100,
                              f"C2, status={x.get('c2_status', '')}, última vez online={x.get('last_online', '')}",
                              "https://feodotracker.abuse.ch/browse/host/" + x["dst_ip"]))
    _save_iocs(feodo)
    total += len(feodo)
    notes.append(f"Feodo Tracker: {len(feodo)}")

    from .collectors import iocs as iocs_col

    p("TweetFeed: baixando o último ano…", total)
    try:
        r = http.get(iocs_col.TWEETFEED.format(period="year" if days > 30 else "month"), timeout=300)
        r.raise_for_status()
        tw = [i for i in iocs_col.tweetfeed_rows(r.text) if i[5] >= cutoff]
        _save_iocs(tw)
        total += len(tw)
        notes.append(f"TweetFeed: {len(tw)}")
    except Exception as exc:
        notes.append(f"TweetFeed: {exc.__class__.__name__}")

    p("ViriBack C2 Tracker: baixando o histórico…", total)
    try:
        r = http.get(iocs_col.VIRIBACK, timeout=300)
        r.raise_for_status()
        vb = iocs_col.viriback_rows(r.text, cutoff)
        _save_iocs(vb)
        total += len(vb)
        notes.append(f"ViriBack: {len(vb)}")
    except Exception as exc:
        notes.append(f"ViriBack: {exc.__class__.__name__}")

    key = (cfg["collectors"]["iocs"].get("abusech_auth_key") or "").strip()
    if not key:
        notes.append("ThreatFox/URLhaus: sem Auth-Key do abuse.ch (Configurações > IoCs)")
        return total, " | ".join(notes)

    p("ThreatFox: baixando a exportação completa…", total)
    try:
        r = http.get(THREATFOX_FULL.format(key=key), timeout=300)
        r.raise_for_status()
        tf = []
        for x in _csv_rows(_unzip(r.content)):
            fs = db.norm_date(x.get("first_seen_utc"))
            if not fs or fs < cutoff or not x.get("ioc_value"):
                continue
            tf.append(item("ThreatFox", x["ioc_value"], x.get("ioc_type", ""), x.get("malware_printable", ""), fs,
                           int(x["confidence_level"]) if (x.get("confidence_level") or "").isdigit() else None,
                           x.get("tags", ""), f"https://threatfox.abuse.ch/ioc/{x.get('ioc_id', '')}/"))
        _save_iocs(tf)
        total += len(tf)
        notes.append(f"ThreatFox: {len(tf)} (o abuse.ch só exporta os últimos 6 meses)")
    except Exception as exc:
        notes.append(f"ThreatFox: {exc.__class__.__name__}")

    p("URLhaus: baixando a exportação…", total)
    for url in URLHAUS_FULL:
        try:
            r = http.get(url.format(key=key), timeout=300)
            if r.status_code == 404:
                continue
            r.raise_for_status()
            uh = []
            for x in _csv_rows(_unzip(r.content)):
                fs = db.norm_date(x.get("dateadded"))
                if fs and fs >= cutoff and x.get("url"):
                    uh.append(item("URLhaus", x["url"], "url", x.get("threat", ""), fs, None,
                                   x.get("tags", ""), x.get("urlhaus_link", "")))
            _save_iocs(uh)
            total += len(uh)
            notes.append(f"URLhaus: {len(uh)}" + ("" if "full" in url else " (exportação recente cobre ~30 dias)"))
            break
        except Exception as exc:
            notes.append(f"URLhaus: {exc.__class__.__name__}")
            break
    return total, " | ".join(notes)

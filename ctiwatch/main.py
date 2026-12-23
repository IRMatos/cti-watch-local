"""API HTTP (FastAPI) e servidor do frontend."""
import csv
import inspect
import json
import re
from datetime import date, datetime, timedelta, timezone
import io
import logging
import os
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import quote_plus

from fastapi import Body, FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from . import __version__, auth, backfill, config, cveinfo, db, misp, notify, orgs, scheduler, surface, vendorguess, watchlist
from .collectors import REGISTRY, client as http_client
from .collectors import infostealers as infostealers_col
from .collectors import status as status_col

log = logging.getLogger("ctiwatch.main")


def _safe(fn, *args):
    try:
        fn(*args)
    except Exception:
        log.exception("%s", getattr(fn, "__name__", fn))

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
STATIC = Path(__file__).parent / "static"


@asynccontextmanager
async def lifespan(_app):
    db.init()
    config.load()
    status_col.seed()
    threading.Thread(target=lambda: _safe(vendorguess.backfill_once, config.load()), daemon=True).start()
    scheduler.start()
    yield
    scheduler.stop()


app = FastAPI(title="CTI Watch Local", version=__version__, lifespan=lifespan)
app.mount("/static", StaticFiles(directory=STATIC), name="static")

# ----------------------------------------------------------------- segurança
_STARTUP_CFG = config.load()
AUTH_ON = auth.enabled(_STARTUP_CFG)
PUBLIC_API = {"/api/auth/login", "/api/auth/me", "/api/health/live"}


def _validate_security(cfg):
    """Impede iniciar de forma insegura (fora do loopback sem autenticação) e valida o setup de auth."""
    host = (cfg.get("server") or {}).get("host", "127.0.0.1")
    if host not in ("127.0.0.1", "localhost", "::1") and not auth.enabled(cfg):
        raise RuntimeError(f"Recusando iniciar: host {host} não é loopback e a autenticação está desligada. "
                           "Ligue auth.enabled antes de expor o serviço na rede.")
    if auth.enabled(cfg):
        auth.session_secret()  # exige CTIWATCH_SESSION_SECRET (falha cedo se faltar)
        if not auth.configured_hash(cfg):
            raise RuntimeError("auth.enabled=true mas sem senha definida. Gere o hash com "
                               "tools/gerar_hash.py e grave em auth.admin_password_hash "
                               "(ou na variável CTIWATCH_ADMIN_PASSWORD_HASH).")


_validate_security(_STARTUP_CFG)


@app.middleware("http")
async def security_headers(request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "same-origin")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data: https:; connect-src 'self'; object-src 'none'; base-uri 'self'; "
        "frame-ancestors 'none'")
    return response


if AUTH_ON:
    from starlette.middleware.sessions import SessionMiddleware

    @app.middleware("http")
    async def protect_api(request, call_next):
        path = request.url.path
        if path.startswith("/api/") and path not in PUBLIC_API:
            if not request.session.get(auth.SESSION_USER):
                return JSONResponse({"detail": "Autenticação necessária"}, status_code=401)
            if request.method in auth.MUTATING and not auth.csrf_ok(request):
                return JSONResponse({"detail": "Token CSRF inválido"}, status_code=403)
        return await call_next(request)

    # add_middleware fica mais externo que o @app.middleware acima → request.session já existe no protect_api
    app.add_middleware(
        SessionMiddleware, secret_key=auth.session_secret(), session_cookie="cti_session",
        max_age=int((_STARTUP_CFG.get("auth") or {}).get("session_ttl_seconds", 28800)),
        same_site="lax", https_only=os.getenv("CTIWATCH_COOKIE_SECURE", "0") == "1")


@app.middleware("http")
async def no_stale_assets(request, call_next):
    # força o navegador a revalidar o frontend, para atualizações do app aparecerem na hora
    response = await call_next(request)
    if request.url.path == "/" or request.url.path.startswith("/static/"):
        response.headers["Cache-Control"] = "no-cache"
    return response


@app.get("/")
def index():
    return FileResponse(STATIC / "index.html")


# ----------------------------------------------------------------- autenticação (rotas públicas)
@app.get("/api/health/live")
def health_live():
    return {"status": "ok"}


@app.get("/api/auth/me")
def auth_me(request: Request):
    if not AUTH_ON:
        return {"authenticated": True, "auth_required": False, "csrf_token": None}
    user = request.session.get(auth.SESSION_USER)
    return {"authenticated": bool(user), "auth_required": True,
            "csrf_token": request.session.get(auth.SESSION_CSRF) if user else None}


@app.post("/api/auth/login")
def auth_login(body: auth.LoginRequest, request: Request):
    if not AUTH_ON:
        return {"authenticated": True, "auth_required": False, "csrf_token": None}
    csrf = auth.login(request, body.password, config.load())
    return {"authenticated": True, "auth_required": True, "csrf_token": csrf}


@app.post("/api/auth/logout")
def auth_logout(request: Request):
    if AUTH_ON:
        auth.logout(request)
    return {"ok": True}


# ----------------------------------------------------------------- helpers
def _where(filters):
    clauses, params = [], []
    for clause, value in filters:
        if value not in (None, "", []):
            clauses.append(clause)
            params.extend(value if isinstance(value, (list, tuple)) else [value])
    return ("WHERE " + " AND ".join(clauses)) if clauses else "", params


def _like(q, cols):
    if not q:
        return ("", None)
    return ("(" + " OR ".join(f"{c} LIKE ? COLLATE NOCASE" for c in cols) + ")", [f"%{q}%"] * len(cols))


def _clamp(limit, offset=0, maxv=1000):
    # evita LIMIT negativo (que no SQLite desliga a paginação) e OFFSET negativo
    return max(1, min(int(limit), maxv)), max(0, int(offset))


def _page(table, filters, order, limit, offset, cols="*"):
    limit, offset = _clamp(limit, offset)
    where, params = _where(filters)
    total = db.one(f"SELECT COUNT(*) n FROM {table} {where}", params)["n"]
    items = db.rows(f"SELECT {cols} FROM {table} {where} ORDER BY {order} LIMIT ? OFFSET ?", [*params, limit, offset])
    return {"total": total, "items": items}


def _since(days):
    return db.ago_iso(days=days) if days else None


# ----------------------------------------------------------------- queries
def q_victims(q=None, group=None, country=None, sector=None, days=None, source=None):
    return [
        _like(q, ["name", "website", "description", "group_name"]),
        ("group_name = ?", group), ("country = ?", country.upper() if country else None),
        ("sector = ?", sector), ("discovered >= ?", _since(days)),
        ("source LIKE ?", f"%{source}%" if source else None),
    ]


def q_cves(q=None, kev=None, severity=None, min_cvss=None, min_epss=None, days=None, vendor=None,
           exploit_status=None, cwe=None, action=None):
    datecol = "COALESCE(NULLIF(kev_date,''), published)" if kev else "published"
    return [
        ("exploit_status = ?", exploit_status), ("cwe LIKE ?", f"%{cwe}%" if cwe else None),
        ("action = ?", action),
        _like(q, ["cve_id", "description", "vendor", "product", "kev_name"]),
        ("kev = ?", 1 if kev else None), ("severity = ?", severity.upper() if severity else None),
        ("cvss >= ?", min_cvss), ("epss >= ?", min_epss),
        ("vendor LIKE ? COLLATE NOCASE", f"%{vendor}%" if vendor else None),
        (f"{datecol} >= ?", _since(days)),
    ]


def q_news(q=None, feed=None, days=None):
    return [_like(q, ["title", "summary"]), ("feed = ?", feed), ("published >= ?", _since(days))]


IOC_IP = "(CASE WHEN instr(ioc, ':') > 0 THEN substr(ioc, 1, instr(ioc, ':') - 1) ELSE ioc END)"


def q_iocs(q=None, type=None, source=None, malware=None, days=None, active=None, tor=None):
    return [
        _like(q, ["ioc", "malware", "tags"]), ("type = ?", type), ("source = ?", source),
        ("malware = ?", malware), ("first_seen >= ?", _since(days)),
        ("last_seen >= ?", db.ago_iso(days=2) if active else None),
        (f"type IN ('ip', 'ip:port') AND {IOC_IP} IN (SELECT ip FROM tor_exits) AND 1 = ?", 1 if tor else None),
    ]


def mark_tor(items):
    """Marca IoCs de IP que são nós de saída Tor (lista do Tor Project, atualizada pela coleta de IoCs)."""
    ips = {i["ioc"].split(":")[0] for i in items if i.get("type") in ("ip", "ip:port")}
    tor = set()
    if ips:
        ips = list(ips)
        tor = {r["ip"] for r in db.rows(f"SELECT ip FROM tor_exits WHERE ip IN ({','.join('?' * len(ips))})", ips)}
    for i in items:
        i["tor"] = i.get("type") in ("ip", "ip:port") and i["ioc"].split(":")[0] in tor
    return items



# ----------------------------------------------------------------- endpoints
@app.get("/api/stats")
def stats():
    cfg = config.load()
    d1, d7, d30 = db.ago_iso(days=1), db.ago_iso(days=7), db.ago_iso(days=30)
    focus = [c.upper() for c in cfg["ui"].get("focus_countries", []) if c]
    ph = ",".join("?" * len(focus)) or "''"
    kpi = {
        "victims_24h": db.one("SELECT COUNT(*) n FROM victims WHERE discovered >= ?", (d1,))["n"],
        "victims_7d": db.one("SELECT COUNT(*) n FROM victims WHERE discovered >= ?", (d7,))["n"],
        "victims_focus_30d": db.one(
            f"SELECT COUNT(*) n FROM victims WHERE discovered >= ? AND country IN ({ph})", (d30, *focus))["n"],
        "groups_active_30d": db.one(
            "SELECT COUNT(DISTINCT group_name) n FROM victims WHERE discovered >= ?", (d30,))["n"],
        "kev_30d": db.one("SELECT COUNT(*) n FROM cves WHERE kev = 1 AND kev_date >= ?", (d30,))["n"],
        "kev_total": db.one("SELECT COUNT(*) n FROM cves WHERE kev = 1")["n"],
        "critical_7d": db.one(
            "SELECT COUNT(*) n FROM cves WHERE severity = 'CRITICAL' AND published >= ?", (d7,))["n"],
        "cves_7d": db.one("SELECT COUNT(*) n FROM cves WHERE published >= ?", (d7,))["n"],
        "news_24h": db.one("SELECT COUNT(*) n FROM news WHERE published >= ?", (d1,))["n"],
        "iocs_24h": db.one("SELECT COUNT(*) n FROM iocs WHERE first_seen >= ?", (d1,))["n"],
        "alerts_unread": db.one("SELECT COUNT(*) n FROM alerts WHERE read = 0")["n"],
        "iocs_total": db.one("SELECT COUNT(*) n FROM iocs")["n"],
        "iocs_ips": db.one("SELECT COUNT(*) n FROM iocs WHERE type IN ('ip','ip:port','cidr')")["n"],
        "iocs_domains": db.one("SELECT COUNT(*) n FROM iocs WHERE type IN ('domain','url')")["n"],
        "cves_total": db.one("SELECT COUNT(*) n FROM cves")["n"],
        "cves_critical": db.one("SELECT COUNT(*) n FROM cves WHERE severity = 'CRITICAL'")["n"],
        "cves_exploitable": db.one("SELECT COUNT(*) n FROM cves WHERE exploit_status <> 'none'")["n"],
        "threats_total": db.one("SELECT COUNT(*) n FROM threats")["n"],
        "victims_total": db.one("SELECT COUNT(*) n FROM victims")["n"],
        "sources_active": sum(1 for c in collectors() if c["health"] in ("OK", "WARN")),
    }
    charts = {
        "victims_per_day": db.rows(
            "SELECT substr(discovered,1,10) d, COUNT(*) n FROM victims WHERE discovered >= ? GROUP BY d ORDER BY d", (d30,)),
        "top_groups": db.rows(
            "SELECT group_name k, COUNT(*) n FROM victims WHERE discovered >= ? GROUP BY k ORDER BY n DESC LIMIT 10", (d30,)),
        "top_countries": db.rows(
            "SELECT country k, COUNT(*) n FROM victims WHERE discovered >= ? AND country <> '' GROUP BY k ORDER BY n DESC LIMIT 10", (d30,)),
        "top_sectors": db.rows(
            "SELECT COALESCE(sector,'Não informado') k, COUNT(*) n FROM victims WHERE discovered >= ? GROUP BY k ORDER BY n DESC LIMIT 8", (d30,)),
        "exploit_status": db.rows("SELECT COALESCE(exploit_status,'none') k, COUNT(*) n FROM cves GROUP BY k"),
        "cve_severity": db.rows(
            "SELECT COALESCE(NULLIF(severity,''),'N/A') k, COUNT(*) n FROM cves WHERE published >= ? GROUP BY k", (d7,)),
        "kev_vendors": db.rows(
            "SELECT vendor k, COUNT(*) n FROM cves WHERE kev = 1 AND kev_date >= ? GROUP BY k ORDER BY n DESC LIMIT 8", (db.ago_iso(days=90),)),
        "ioc_malware": db.rows(
            "SELECT COALESCE(NULLIF(malware,''),'?') k, COUNT(*) n FROM iocs WHERE first_seen >= ? GROUP BY k ORDER BY n DESC LIMIT 8", (d7,)),
    }
    latest = {
        "victims": db.rows("SELECT * FROM victims ORDER BY discovered DESC LIMIT 10"),
        "kev": db.rows("SELECT * FROM cves WHERE kev = 1 ORDER BY kev_date DESC, cve_id DESC LIMIT 8"),
        "critical": db.rows(
            "SELECT * FROM cves WHERE published >= ? ORDER BY priority DESC NULLS LAST LIMIT 8", (d7,)),
        "news": db.rows("SELECT * FROM news ORDER BY published DESC LIMIT 10"),
        "alerts": alert_groups(order="created DESC, id DESC", limit=8)["items"],
    }
    return {"kpi": kpi, "charts": charts, "latest": latest, "focus_countries": focus,
            "collectors": collectors()}


# ----------------------------------------------------------------- painéis do dashboard com período
def _since_days(days: int) -> str:
    return db.ago_iso(days=days) if days and days > 0 else "0000"


def _panel_kpis(since, days):
    focus = [c.upper() for c in config.load()["ui"].get("focus_countries", []) if c]
    ph = ",".join("?" * len(focus)) or "''"
    n = lambda sql, *p: db.one(sql, p)["n"]
    return {
        "victims": n("SELECT COUNT(*) n FROM victims WHERE discovered >= ?", since),
        "victims_focus": n(f"SELECT COUNT(*) n FROM victims WHERE discovered >= ? AND country IN ({ph})", since, *focus),
        "focus": focus,
        "groups_active": n("SELECT COUNT(DISTINCT group_name) n FROM victims WHERE discovered >= ?", since),
        "kev": n("SELECT COUNT(*) n FROM cves WHERE kev = 1 AND kev_date >= ?", since),
        "critical": n("SELECT COUNT(*) n FROM cves WHERE severity = 'CRITICAL' AND published >= ?", since),
        "cves": n("SELECT COUNT(*) n FROM cves WHERE published >= ?", since),
        "exploitable": n("SELECT COUNT(*) n FROM cves WHERE exploit_status <> 'none' AND published >= ?", since),
        "news": n("SELECT COUNT(*) n FROM news WHERE published >= ?", since),
        "iocs": n("SELECT COUNT(*) n FROM iocs WHERE first_seen >= ?", since),
        "alerts": n("SELECT COUNT(*) n FROM alerts WHERE COALESCE(NULLIF(item_date,''), created) >= ?", since),
    }


# listas de bloqueio que não informam data: o first_seen é o momento da primeira coleta
UNDATED_IOC_SOURCES = ("blocklist.de", "CINS Army", "Spamhaus DROP", "Emerging Threats", "C2IntelFeeds")


def _panel_totals(since, days):
    """Faixa principal do dashboard: os mesmos números da base, recortados pelo período."""
    n = lambda sql, *p: db.one(sql, p)["n"]
    ph = ",".join("?" * len(UNDATED_IOC_SOURCES))
    return {
        "iocs": n("SELECT COUNT(*) n FROM iocs WHERE first_seen >= ?", since),
        "iocs_ips": n("SELECT COUNT(*) n FROM iocs WHERE type IN ('ip','ip:port','cidr') AND first_seen >= ?", since),
        "iocs_domains": n("SELECT COUNT(*) n FROM iocs WHERE type IN ('domain','url') AND first_seen >= ?", since),
        "iocs_undated": n(f"SELECT COUNT(*) n FROM iocs WHERE first_seen >= ? AND source IN ({ph})", since, *UNDATED_IOC_SOURCES),
        "ioc_collect_start": (db.one(f"SELECT MIN(first_seen) d FROM iocs WHERE source IN ({ph})", UNDATED_IOC_SOURCES) or {}).get("d"),
        "cves": n("SELECT COUNT(*) n FROM cves WHERE published >= ?", since),
        "cves_critical": n("SELECT COUNT(*) n FROM cves WHERE severity = 'CRITICAL' AND published >= ?", since),
        "cves_exploitable": n("SELECT COUNT(*) n FROM cves WHERE exploit_status <> 'none' AND published >= ?", since),
        "kev": n("SELECT COUNT(*) n FROM cves WHERE kev = 1 AND kev_date >= ?", since),
        "threats": n("SELECT COUNT(*) n FROM threats"),
        "groups_active": n("SELECT COUNT(DISTINCT group_name) n FROM victims WHERE discovered >= ?", since),
        "victims": n("SELECT COUNT(*) n FROM victims WHERE discovered >= ?", since),
        "victims_oldest": (db.one("SELECT MIN(discovered) d FROM victims") or {}).get("d"),
        "alerts": n("SELECT COUNT(*) n FROM alerts WHERE COALESCE(NULLIF(item_date,''), created) >= ?", since),
        "alerts_unread": n("SELECT COUNT(*) n FROM alerts WHERE read = 0 AND COALESCE(NULLIF(item_date,''), created) >= ?", since),
        "sources_active": sum(1 for c in collectors() if c["health"] in ("OK", "WARN")),
    }


def _panel_victims_per_day(since, days):
    if days == 0 or days > 120:  # janelas longas: por semana
        rows = db.rows("""SELECT date(discovered, 'weekday 1', '-7 days') d, COUNT(*) n FROM victims
                          WHERE discovered >= ? GROUP BY d ORDER BY d""", (since,))
        return {"rows": rows, "bucket": "week"}
    if days <= 1:
        rows = db.rows("""SELECT substr(discovered,1,13) d, COUNT(*) n FROM victims
                          WHERE discovered >= ? GROUP BY d ORDER BY d""", (since,))
        return {"rows": rows, "bucket": "hour"}
    return {"rows": db.rows("""SELECT substr(discovered,1,10) d, COUNT(*) n FROM victims
                               WHERE discovered >= ? GROUP BY d ORDER BY d""", (since,)), "bucket": "day"}


def _top_sql(sql, since, limit=10):
    return {"rows": db.rows(sql + f" ORDER BY n DESC LIMIT {limit}", (since,))}


def alert_groups(where: str = "", params=(), order: str = "created DESC, item_date DESC", limit: int = 100, offset: int = 0):
    """Alertas agrupados por item: a mesma vítima ou notícia que casa com vários termos (Itaú, Bradesco, Santander)
    vira uma linha só, com os termos juntos. ids = os alertas do grupo (para marcar como lido)."""
    limit, offset = _clamp(limit, offset)
    sql = f"""SELECT item_type, item_id, MIN(id) id, GROUP_CONCAT(id) ids, GROUP_CONCAT(term, char(31)) terms,
                     GROUP_CONCAT(watch_id) watch_ids, MAX(title) title, MAX(item_date) item_date, MAX(created) created,
                     MIN(read) read FROM alerts {where} GROUP BY item_type, item_id"""
    total = db.one(f"SELECT COUNT(*) n FROM ({sql})", params)["n"]
    items = db.rows(f"{sql} ORDER BY {order} LIMIT ? OFFSET ?", [*params, limit, offset])
    for a in items:
        a["ids"] = [int(x) for x in str(a["ids"]).split(",")]
        a["terms"] = list(dict.fromkeys((a["terms"] or "").split(chr(31))))
        a["term"] = " · ".join(a["terms"])
        if len(a["terms"]) > 1 and str(a["title"]).startswith("Risco de terceiro:"):
            a["title"] = a["title"].replace(" cita a organização", f" cita {len(a['terms'])} organizações monitoradas")
    return {"total": total, "items": items}


def _latest(table, where, order, since, limit, total_where=None):
    return {"items": db.rows(f"SELECT * FROM {table} WHERE {where} ORDER BY {order} LIMIT {limit}", (since,)),
            "total": db.one(f"SELECT COUNT(*) n FROM {table} WHERE {total_where or where}", (since,))["n"]}


PANELS = {
    "kpis": _panel_kpis,
    "totals": _panel_totals,
    "victims_per_day": _panel_victims_per_day,
    "top_groups": lambda s, d: _top_sql("SELECT group_name k, COUNT(*) n FROM victims WHERE discovered >= ? GROUP BY k", s),
    "top_countries": lambda s, d: {
        **_top_sql("SELECT country k, COUNT(*) n FROM victims WHERE discovered >= ? AND country <> '' GROUP BY k", s),
        "unknown": db.one("SELECT COUNT(*) n FROM victims WHERE discovered >= ? AND COALESCE(country, '') = ''", (s,))["n"]},
    "top_sectors": lambda s, d: _top_sql("SELECT COALESCE(sector,'Não informado') k, COUNT(*) n FROM victims WHERE discovered >= ? GROUP BY k", s, 8),
    "cve_severity": lambda s, d: _top_sql("SELECT COALESCE(NULLIF(severity,''),'N/A') k, COUNT(*) n FROM cves WHERE published >= ? GROUP BY k", s),
    "exploit_status": lambda s, d: _top_sql("SELECT COALESCE(exploit_status,'none') k, COUNT(*) n FROM cves WHERE published >= ? GROUP BY k", s),
    "kev_vendors": lambda s, d: _top_sql("SELECT vendor k, COUNT(*) n FROM cves WHERE kev = 1 AND kev_date >= ? GROUP BY k", s, 8),
    "ioc_malware": lambda s, d: _top_sql(
        "SELECT COALESCE(NULLIF(malware,''),'?') k, COUNT(*) n FROM iocs WHERE first_seen >= ? GROUP BY k", s, 8),
    "latest_victims": lambda s, d: _latest("victims", "discovered >= ?", "discovered DESC", s, 10),
    "latest_kev": lambda s, d: _latest("cves", "kev = 1 AND kev_date >= ?", "kev_date DESC, cve_id DESC", s, 8),
    "priority_cves": lambda s, d: _latest("cves", "published >= ?", "priority DESC NULLS LAST", s, 8),
    "news": lambda s, d: _latest("news", "published >= ?", "published DESC", s, 10),
    "alerts": lambda s, d: alert_groups("WHERE COALESCE(NULLIF(item_date,''), created) >= ?", (s,),
                                        "COALESCE(NULLIF(item_date,''), created) DESC, id DESC", 8),
}


@app.get("/api/dashboard/{name}")
def dashboard_panel(name: str, days: int = 30):
    """Dados de um painel do dashboard para o período escolhido (days=0: todo o período)."""
    if name not in PANELS:
        raise HTTPException(404, "Painel desconhecido")
    return {"panel": name, "days": days, **PANELS[name](_since_days(days), days)}


@app.get("/api/victims")
def victims(q: str = None, group: str = None, country: str = None, sector: str = None,
            days: int = None, source: str = None, limit: int = Query(50, le=1000), offset: int = 0):
    return _page("victims", q_victims(q, group, country, sector, days, source), "discovered DESC", limit, offset)


@app.get("/api/victims/facets")
def victim_facets():
    return {
        "groups": [r["k"] for r in db.rows("SELECT DISTINCT group_name k FROM victims WHERE k<>'' ORDER BY k")],
        "countries": [r["k"] for r in db.rows("SELECT DISTINCT country k FROM victims WHERE k<>'' ORDER BY k")],
        "sectors": [s for s in db.SECTORS if s not in ("Outros", "Não informado")] + ["Outros", "Não informado"],
        "sources": ["RL", "RSL"],
    }


@app.get("/api/victims/heatmap")
def victim_heatmap(days: int = 90):
    since = db.ago_iso(days=days)
    sectors = [r["k"] for r in db.rows(
        """SELECT sector k, COUNT(*) n FROM victims WHERE discovered >= ? AND sector NOT IN ('Outros','Não informado')
           GROUP BY k ORDER BY n DESC LIMIT 8""", (since,))]
    countries = [r["k"] for r in db.rows(
        "SELECT country k, COUNT(*) n FROM victims WHERE discovered >= ? AND country <> '' GROUP BY k ORDER BY n DESC LIMIT 10",
        (since,))]
    cells = db.rows(
        "SELECT sector, country, COUNT(*) n FROM victims WHERE discovered >= ? GROUP BY sector, country", (since,))
    grid = {(c["sector"], c["country"]): c["n"] for c in cells}
    return {"days": days, "sectors": sectors, "countries": countries,
            "rows": [[grid.get((s, c), 0) for c in countries] for s in sectors]}


@app.get("/api/groups")
def groups(days: int = 30):
    return db.rows(
        """SELECT group_name, COUNT(*) total, MAX(discovered) last_seen,
                  SUM(discovered >= ?) last_7d, COUNT(DISTINCT country) countries
           FROM victims WHERE discovered >= ? GROUP BY group_name ORDER BY total DESC""",
        (db.ago_iso(days=7), db.ago_iso(days=days)),
    )


@app.get("/api/cves")
def cves(q: str = None, kev: bool = False, severity: str = None, min_cvss: float = None,
         min_epss: float = None, days: int = None, vendor: str = None, exploit_status: str = None,
         cwe: str = None, action: str = None,
         sort: str = "date", limit: int = Query(50, le=1000), offset: int = 0):
    order = {
        "date": "COALESCE(NULLIF(kev_date,''), published) DESC" if kev else "published DESC",
        "cvss": "cvss DESC NULLS LAST", "epss": "epss DESC NULLS LAST",
        "priority": "priority DESC NULLS LAST, epss DESC NULLS LAST",
    }.get(sort, "published DESC")
    return _page("cves", q_cves(q, kev, severity, min_cvss, min_epss, days, vendor, exploit_status, cwe, action),
                 order, limit, offset)


@app.get("/api/cves/vendors")
def cve_vendors(q: str = None, limit: int = 200):
    limit, _ = _clamp(limit, maxv=1000)
    where, params = _where([_like(q, ["vendor"]), ("vendor <> ?", "")])
    return db.rows(
        f"""SELECT vendor, COUNT(*) total, SUM(severity = 'CRITICAL') critical, SUM(kev) kev,
                   SUM(exploit_status <> 'none') exploitable, MAX(priority) max_priority, MAX(published) last
            FROM cves {where} GROUP BY vendor ORDER BY kev DESC, critical DESC, total DESC LIMIT ?""",
        [*params, limit])


@app.get("/api/cves/{cve_id}/exploits")
def cve_exploits(cve_id: str):
    return db.rows("SELECT * FROM exploits WHERE cve_id = ? ORDER BY source", (cve_id.upper(),))


@app.get("/api/cves/{cve_id}/details")
def cve_details(cve_id: str):
    """CVE completa com divulgação original, referências e exploits. Busca no NVD/CVE.org se faltar na base."""
    cve_id = cve_id.strip().upper()
    if not cveinfo.CVE_RE.match(cve_id):
        raise HTTPException(400, "Identificador de CVE inválido")
    row = db.one("SELECT * FROM cves WHERE cve_id = ?", (cve_id,))
    fetched_from = ""
    if not row or row.get("refs") is None:
        fetched_from = cveinfo.fetch(config.load(), cve_id)
        row = db.one("SELECT * FROM cves WHERE cve_id = ?", (cve_id,)) or row
    if not row:
        raise HTTPException(404, f"{cve_id} não está na base e não foi encontrada no NVD nem no CVE.org")
    row["refs_loaded"] = row.get("refs") is not None
    refs = json.loads(row.get("refs") or "[]")
    row["refs"] = refs
    row["fetched_from"] = fetched_from
    row["exploit_links"] = cveinfo.exploit_links(cve_id, refs)
    row["exploitdb_search"] = cveinfo.exploitdb_search(cve_id)
    return row


@app.get("/api/news")
def news(q: str = None, feed: str = None, days: int = None,
         limit: int = Query(50, le=1000), offset: int = 0):
    return _page("news", q_news(q, feed, days), "published DESC", limit, offset)


@app.get("/api/news/feeds")
def news_feeds():
    return [r["feed"] for r in db.rows("SELECT DISTINCT feed FROM news ORDER BY feed")]


@app.get("/api/iocs")
def iocs(q: str = None, type: str = None, source: str = None, malware: str = None, days: int = None,
         active: bool = False, tor: bool = False, limit: int = Query(50, le=1000), offset: int = 0):
    page = _page("iocs", q_iocs(q, type, source, malware, days, active, tor), "first_seen DESC", limit, offset)
    mark_tor(page["items"])
    return page


@app.get("/api/tor/{ip}")
def tor_check(ip: str):
    row = db.one("SELECT updated FROM tor_exits WHERE ip = ?", (ip.strip(),))
    info = db.one("SELECT COUNT(*) n, MAX(updated) u FROM tor_exits")
    return {"ip": ip, "tor_exit": bool(row), "list_size": info["n"], "list_updated": info["u"]}


@app.get("/api/iocs/facets")
def ioc_facets():
    return {
        "types": [r["k"] for r in db.rows("SELECT DISTINCT type k FROM iocs ORDER BY k")],
        "sources": [r["k"] for r in db.rows("SELECT DISTINCT source k FROM iocs ORDER BY k")],
        "malware": [r["k"] for r in db.rows(
            "SELECT malware k, COUNT(*) n FROM iocs WHERE k<>'' GROUP BY k ORDER BY n DESC LIMIT 100")],
    }


ITEM_TABLES = {"victims": ("victims", "id"), "cves": ("cves", "cve_id"), "news": ("news", "id"), "iocs": ("iocs", "id")}


@app.get("/api/item/{kind}/{item_id}")
def item(kind: str, item_id: str):
    if kind not in ITEM_TABLES:
        raise HTTPException(404)
    table, col = ITEM_TABLES[kind]
    row = db.one(f"SELECT * FROM {table} WHERE {col} = ?", (item_id,))
    if not row:
        raise HTTPException(404, "Item não encontrado (pode ter expirado pela retenção)")
    return row


@app.get("/api/search")
def search(q: str = Query(..., min_length=2)):
    return {
        "victims": _page("victims", q_victims(q), "discovered DESC", 15, 0),
        "cves": _page("cves", q_cves(q), "published DESC", 15, 0),
        "news": _page("news", q_news(q), "published DESC", 15, 0),
        "iocs": _page("iocs", q_iocs(q), "first_seen DESC", 15, 0),
    }


EXPORTS = {
    "victims": ("victims", q_victims, "discovered DESC"),
    "cves": ("cves", q_cves, "published DESC"),
    "news": ("news", q_news, "published DESC"),
    "iocs": ("iocs", q_iocs, "first_seen DESC"),
}


@app.get("/api/export/{kind}.{fmt}")
def export(kind: str, fmt: str, request: Request):
    if kind not in EXPORTS or fmt not in ("csv", "txt"):
        raise HTTPException(404)
    table, qfn, order = EXPORTS[kind]
    accepted = inspect.signature(qfn).parameters
    args = {k: v for k, v in request.query_params.items() if k in accepted and v != ""}
    for k in ("kev", "active", "tor"):
        if k in args:
            args[k] = args[k] not in ("0", "false", "")
    where, params = _where(qfn(**args))
    data = db.rows(f"SELECT * FROM {table} {where} ORDER BY {order} LIMIT 100000", params)
    if fmt == "txt":  # lista simples de IOCs para bloqueio
        body = "\n".join(r.get("ioc", "") for r in data) + "\n"
        return StreamingResponse(iter([body]), media_type="text/plain",
                                 headers={"Content-Disposition": f"attachment; filename={kind}.txt"})
    buf = io.StringIO()
    if data:
        w = csv.DictWriter(buf, fieldnames=list(data[0].keys()))
        w.writeheader()
        w.writerows(data)
    return StreamingResponse(iter(["﻿" + buf.getvalue()]), media_type="text/csv",
                             headers={"Content-Disposition": f"attachment; filename={kind}.csv"})



# ----------------------------------------------------------------- diretório de ameaças
def _threat_row(r):
    for k in ("synonyms", "refs", "techniques", "sectors"):
        try:
            r[k] = json.loads(r.get(k) or "[]")
        except ValueError:
            r[k] = []
    return r


def _group_counts(days=90):
    """Vítimas por grupo (chave normalizada) nos últimos N dias."""
    out = {}
    for r in db.rows("SELECT group_name, COUNT(*) n, MAX(discovered) last FROM victims WHERE discovered >= ? GROUP BY group_name",
                     (db.ago_iso(days=days),)):
        k = db.norm_token(r["group_name"])
        prev = out.get(k, {"n": 0, "last": ""})
        out[k] = {"n": prev["n"] + r["n"], "last": max(prev["last"], r["last"] or "")}
    return out


def _victims_for(t, counts):
    keys = {db.norm_token(t["name"]), *(db.norm_token(x) for x in t["synonyms"])}
    hits = [counts[k] for k in keys if k in counts]
    return sum(h["n"] for h in hits), max((h["last"] for h in hits), default="")


@app.get("/api/threats")
def threats(q: str = None, kind: str = None, motivation: str = None, country: str = None, sector: str = None,
            active: bool = False, limit: int = Query(30, le=500), offset: int = 0):
    filters = [_like(q, ["name", "synonyms", "description"]), ("kind = ?", kind), ("motivation = ?", motivation),
               ("country = ?", country.upper() if country else None),
               ("sectors LIKE ?", f'%"{sector}"%' if sector else None)]
    counts = _group_counts(90)
    if active:  # só grupos de ransomware com vítimas nos últimos 90 dias
        filters.append(("kind = 'ransomware' AND sources LIKE ?", "%vazamento%"))
    order = """(sources LIKE '%vazamento%') DESC, (mitre_id <> '') DESC,
               (country <> '') DESC, length(description) DESC, name COLLATE NOCASE"""
    if active:  # ordena pelos grupos com mais vítimas recentes
        page = _page("threats", filters, order, 2000, 0)
        for t in page["items"]:
            t["victims_90d"], t["last_victim"] = _victims_for(_threat_row(dict(t)), counts)
        page["items"] = sorted(page["items"], key=lambda t: -t["victims_90d"])[offset:offset + limit]
    else:
        page = _page("threats", filters, order, limit, offset)
    for t in page["items"]:
        _threat_row(t)
        t["victims_90d"], t["last_victim"] = _victims_for(t, counts)
        t["description"] = (t["description"] or "")[:400]
        t["techniques_count"] = len(t.pop("techniques"))
        t["refs"] = t["refs"][:3]
    return page


@app.get("/api/threats/facets")
def threat_facets():
    return {
        "kinds": db.rows("SELECT kind k, COUNT(*) n FROM threats GROUP BY kind"),
        "motivations": db.rows("SELECT motivation k, COUNT(*) n FROM threats WHERE motivation <> '' GROUP BY k ORDER BY n DESC"),
        "countries": db.rows("SELECT country k, COUNT(*) n FROM threats WHERE country <> '' GROUP BY k ORDER BY n DESC"),
        "sectors": [s for s in db.SECTORS if s not in ("Outros", "Não informado")],
        "total": db.one("SELECT COUNT(*) n FROM threats")["n"],
    }


@app.get("/api/threats/{tid}")
def threat(tid: str):
    t = db.one("SELECT * FROM threats WHERE id = ?", (tid,))
    if not t:
        raise HTTPException(404, "Ameaça não encontrada")
    _threat_row(t)
    names = [t["name"], *t["synonyms"]][:25]
    keys = {db.norm_token(n) for n in names}
    groups = [r["group_name"] for r in db.rows("SELECT DISTINCT group_name FROM victims")
              if db.norm_token(r["group_name"]) in keys]
    ph = ",".join("?" * len(groups)) or "''"
    t["victims"] = db.rows(f"SELECT * FROM victims WHERE group_name IN ({ph}) ORDER BY discovered DESC LIMIT 50", groups)
    t["victims_total"] = db.one(f"SELECT COUNT(*) n FROM victims WHERE group_name IN ({ph})", groups)["n"]
    t["victims_by_country"] = db.rows(
        f"SELECT country k, COUNT(*) n FROM victims WHERE group_name IN ({ph}) AND country <> '' GROUP BY k ORDER BY n DESC LIMIT 10", groups)
    t["victims_by_sector"] = db.rows(
        f"SELECT sector k, COUNT(*) n FROM victims WHERE group_name IN ({ph}) GROUP BY k ORDER BY n DESC LIMIT 8", groups)
    long_names = [n for n in names if len(n) >= 4][:10]
    like = " OR ".join("malware LIKE ? COLLATE NOCASE" for _ in long_names) or "0"
    t["iocs"] = db.rows(f"SELECT * FROM iocs WHERE {like} ORDER BY first_seen DESC LIMIT 50", [f"%{n}%" for n in long_names])
    like_news = " OR ".join("title LIKE ? COLLATE NOCASE" for _ in long_names) or "0"
    t["news"] = db.rows(f"SELECT * FROM news WHERE {like_news} ORDER BY published DESC LIMIT 10", [f"%{n}%" for n in long_names])
    return t


# ----------------------------------------------------------------- setores
def _sector_window(days: int, country: str = None):
    """Vítimas do período atual e do anterior (mesmo tamanho), com filtro opcional de país."""
    now = datetime.now(timezone.utc)
    start, prev_start = now - timedelta(days=days), now - timedelta(days=2 * days)
    fmt = lambda d: d.strftime("%Y-%m-%dT%H:%M:%S")
    cond, params = "discovered >= ?", [fmt(prev_start)]
    if country:
        cond += " AND country = ?"
        params.append(country.upper())
    rows = db.rows(f"SELECT sector, group_name, country, discovered FROM victims WHERE {cond}", params)
    cur = [r for r in rows if r["discovered"] >= fmt(start)]
    prev = [r for r in rows if r["discovered"] < fmt(start)]
    # período anterior com bem menos dados que o atual = lacuna na coleta; a variação % enganaria
    comparable = len(prev) >= 0.25 * len(cur)
    return cur, prev, start, now, comparable


def _change(cur: int, prev: int, comparable: bool):
    return round((cur - prev) * 100 / prev) if comparable and prev else None


def _buckets(rows, start, end, n):
    """Distribui as datas em n intervalos iguais entre start e end."""
    span = (end - start).total_seconds() / n
    out = [0] * n
    for r in rows:
        try:
            d = datetime.fromisoformat(r["discovered"][:19]).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
        i = int((d - start).total_seconds() // span)
        if 0 <= i < n:
            out[i] += 1
    return out


def _top(rows, key, n):
    c = {}
    for r in rows:
        if r[key]:
            c[r[key]] = c.get(r[key], 0) + 1
    return [{"k": k, "n": v} for k, v in sorted(c.items(), key=lambda x: -x[1])[:n]]


def _apt_by_sector():
    out = {}
    for r in db.rows("SELECT sectors FROM threats WHERE kind = 'apt' AND sectors <> '[]'"):
        for s in json.loads(r["sectors"] or "[]"):
            out[s] = out.get(s, 0) + 1
    return out


@app.get("/api/sectors")
def sectors(days: int = 30, country: str = None):
    cur, prev, start, end, comparable = _sector_window(days, country)
    apts = _apt_by_sector()
    total = len(cur)
    items = []
    for s in db.SECTORS:
        c = [r for r in cur if (r["sector"] or "Não informado") == s]
        p = sum(1 for r in prev if (r["sector"] or "Não informado") == s)
        items.append({
            "sector": s, "victims": len(c), "prev": p,
            "change": _change(len(c), p, comparable),
            "share": round(len(c) * 100 / total, 1) if total else 0,
            "groups": _top(c, "group_name", 3), "countries": _top(c, "country", 3),
            "group_count": len({r["group_name"] for r in c}),
            "apt_actors": apts.get(s, 0), "spark": _buckets(c, start, end, 12),
        })
    return {"days": days, "country": (country or "").upper(), "total": total, "prev_total": len(prev),
            "comparable": comparable, "items": items}


@app.get("/api/sectors/{name}")
def sector_detail(name: str, days: int = 90, country: str = None):
    if name not in db.SECTORS:
        raise HTTPException(404, "Setor desconhecido")
    cur, prev, start, end, comparable = _sector_window(days, country)
    c = [r for r in cur if (r["sector"] or "Não informado") == name]
    p = sum(1 for r in prev if (r["sector"] or "Não informado") == name)
    n_buckets = 12 if days <= 90 else 24
    filters = [("sector = ?", name), ("discovered >= ?", start.strftime("%Y-%m-%dT%H:%M:%S")),
               ("country = ?", country.upper() if country else None)]
    where, params = _where(filters)
    actors = db.rows(
        """SELECT id, name, country, motivation, mitre_id, sectors FROM threats
           WHERE kind = 'apt' AND sectors LIKE ? ORDER BY (mitre_id <> '') DESC, (country <> '') DESC, name LIMIT 200""",
        (f'%"{name}"%',))
    for a in actors:
        a["sectors"] = json.loads(a["sectors"] or "[]")
    rx = dict(db._TARGET_RES).get(name)
    news = []
    if rx:
        for r in db.rows("SELECT id, feed, title, link, published, summary FROM news ORDER BY published DESC LIMIT 1500"):
            if rx.search(r["title"] or ""):
                r["summary"] = (r["summary"] or "")[:240]
                news.append(r)
                if len(news) >= 15:
                    break
    return {
        "sector": name, "days": days, "country": (country or "").upper(),
        "victims": len(c), "prev": p, "change": _change(len(c), p, comparable), "comparable": comparable,
        "share": round(len(c) * 100 / len(cur), 1) if cur else 0,
        "group_count": len({r["group_name"] for r in c}), "country_count": len({r["country"] for r in c if r["country"]}),
        "timeline": {"start": start.strftime("%Y-%m-%d"), "end": end.strftime("%Y-%m-%d"),
                     "values": _buckets(c, start, end, n_buckets)},
        "groups": _top(c, "group_name", 12), "countries": _top(c, "country", 12),
        "recent": db.rows(f"SELECT * FROM victims {where} ORDER BY discovered DESC LIMIT 25", params),
        "actors": actors, "news": news,
    }


# ----------------------------------------------------------------- mapa e países
@app.get("/api/map")
def attack_map(layer: str = "ransomware", days: int = 30):
    if layer == "apt":
        return db.rows("SELECT country k, COUNT(*) n FROM threats WHERE kind = 'apt' AND country <> '' GROUP BY k")
    since = db.ago_iso(days=days) if days else "0000"
    return db.rows("SELECT country k, COUNT(*) n FROM victims WHERE discovered >= ? AND country <> '' GROUP BY k", (since,))


@app.get("/api/country/{cc}")
def country_intel(cc: str, days: int = 90):
    cc = cc.upper()
    since = db.ago_iso(days=days) if days else "0000"
    return {
        "country": cc, "days": days,
        "victims": db.one("SELECT COUNT(*) n FROM victims WHERE country = ? AND discovered >= ?", (cc, since))["n"],
        "groups": db.rows("""SELECT group_name k, COUNT(*) n FROM victims WHERE country = ? AND discovered >= ?
                             GROUP BY k ORDER BY n DESC LIMIT 8""", (cc, since)),
        "sectors": db.rows("""SELECT sector k, COUNT(*) n FROM victims WHERE country = ? AND discovered >= ?
                              GROUP BY k ORDER BY n DESC LIMIT 8""", (cc, since)),
        "recent": db.rows("SELECT * FROM victims WHERE country = ? ORDER BY discovered DESC LIMIT 8", (cc,)),
        "actors": db.rows("""SELECT id, name, motivation, mitre_id FROM threats WHERE kind = 'apt' AND country = ?
                             ORDER BY (mitre_id <> '') DESC, name LIMIT 30""", (cc,)),
    }


# ----------------------------------------------------------------- relatórios periódicos
PERIODS = {"weekly": "Semanal", "monthly": "Mensal", "quarterly": "Trimestral", "semiannual": "Semestral", "annual": "Anual"}


def _period_range(pid: str):
    """Converte '2026-W48', '2026-11', '2026-Q4', '2026-H2' ou '2026' em (início, fim, tipo)."""
    if "-W" in pid:
        y, w = pid.split("-W")
        start = date.fromisocalendar(int(y), int(w), 1)
        return start, start + timedelta(days=7), "weekly"
    if "-Q" in pid:
        y, q = pid.split("-Q")
        start = date(int(y), 3 * int(q) - 2, 1)
        end = date(int(y) + (int(q) == 4), (3 * int(q)) % 12 + 1, 1)
        return start, end, "quarterly"
    if "-H" in pid:
        y, h = pid.split("-H")
        return date(int(y), 1 if h == "1" else 7, 1), date(int(y) + (h == "2"), 7 if h == "1" else 1, 1), "semiannual"
    if "-" in pid:
        y, m = map(int, pid.split("-"))
        return date(y, m, 1), date(y + (m == 12), m % 12 + 1, 1), "monthly"
    return date(int(pid), 1, 1), date(int(pid) + 1, 1, 1), "annual"


def _period_ids(kind: str, n: int):
    today = date.today()
    ids = []
    if kind == "weekly":
        d = today
        for _ in range(n):
            y, w, _wd = d.isocalendar()
            ids.append(f"{y}-W{w:02d}")
            d -= timedelta(days=7)
    elif kind == "monthly":
        y, m = today.year, today.month
        for _ in range(n):
            ids.append(f"{y}-{m:02d}")
            y, m = (y - 1, 12) if m == 1 else (y, m - 1)
    elif kind == "quarterly":
        y, q = today.year, (today.month - 1) // 3 + 1
        for _ in range(n):
            ids.append(f"{y}-Q{q}")
            y, q = (y - 1, 4) if q == 1 else (y, q - 1)
    elif kind == "semiannual":
        y, h = today.year, 1 if today.month <= 6 else 2
        for _ in range(n):
            ids.append(f"{y}-H{h}")
            y, h = (y - 1, 2) if h == 1 else (y, 1)
    else:
        ids = [str(today.year - i) for i in range(n)]
    return ids


def _report_summary(pid: str):
    start, end, kind = _period_range(pid)
    a, b = start.isoformat(), end.isoformat()
    victims = db.one("SELECT COUNT(*) n FROM victims WHERE discovered >= ? AND discovered < ?", (a, b))["n"]
    kev = db.one("SELECT COUNT(*) n FROM cves WHERE kev = 1 AND kev_date >= ? AND kev_date < ?", (a, b))["n"]
    critical = db.one("SELECT COUNT(*) n FROM cves WHERE severity = 'CRITICAL' AND published >= ? AND published < ?", (a, b))["n"]
    top = db.one("""SELECT group_name k, COUNT(*) n FROM victims WHERE discovered >= ? AND discovered < ?
                    GROUP BY k ORDER BY n DESC LIMIT 1""", (a, b))
    end_shown = end - timedelta(days=1)
    summary = (f"{victims} vítimas de ransomware publicadas, {kev} vulnerabilidades adicionadas ao CISA KEV "
               f"e {critical} CVEs críticas publicadas.")
    if top:
        summary += f" Grupo mais ativo: {top['k']} ({top['n']} vítimas)."
    return {"id": pid, "kind": kind, "kind_label": PERIODS[kind], "start": a, "end": end_shown.isoformat(),
            "title": f"Relatório {PERIODS[kind].lower()} {pid}", "summary": summary,
            "victims": victims, "kev": kev, "critical": critical, "partial": end > date.today()}


@app.get("/api/reports")
def reports(period: str = None, n: int = 12):
    kinds = [period] if period in PERIODS else list(PERIODS)
    out = []
    for k in kinds:
        out += [_report_summary(pid) for pid in _period_ids(k, n if period else {"weekly": 6, "monthly": 4}.get(k, 2))]
    return out


@app.get("/api/reports/{pid}")
def report(pid: str):
    try:
        r = _report_summary(pid)
    except (ValueError, KeyError):
        raise HTTPException(404, "Período inválido")
    a, b = r["start"], (date.fromisoformat(r["end"]) + timedelta(days=1)).isoformat()
    w = "discovered >= ? AND discovered < ?"
    r["by_day"] = db.rows(f"SELECT substr(discovered,1,10) d, COUNT(*) n FROM victims WHERE {w} GROUP BY d ORDER BY d", (a, b))
    r["top_groups"] = db.rows(f"SELECT group_name k, COUNT(*) n FROM victims WHERE {w} GROUP BY k ORDER BY n DESC LIMIT 10", (a, b))
    r["top_countries"] = db.rows(f"SELECT country k, COUNT(*) n FROM victims WHERE {w} AND country <> '' GROUP BY k ORDER BY n DESC LIMIT 10", (a, b))
    r["top_sectors"] = db.rows(f"SELECT sector k, COUNT(*) n FROM victims WHERE {w} GROUP BY k ORDER BY n DESC LIMIT 10", (a, b))
    focus = [c.upper() for c in config.load()["ui"].get("focus_countries", []) if c]
    ph = ",".join("?" * len(focus)) or "''"
    r["focus_countries"] = focus
    r["focus"] = db.rows(f"SELECT * FROM victims WHERE {w} AND country IN ({ph}) ORDER BY discovered DESC LIMIT 20",
                         (a, b, *focus))
    src = db.one(f"""SELECT SUM(source LIKE '%RL%' AND source <> 'RSL') rl, SUM(source LIKE '%RSL%') rsl
                     FROM victims WHERE {w}""", (a, b)) or {}
    r["sources"] = {
        "ransomware_live": src.get("rl") or 0, "ransomlook": src.get("rsl") or 0,
        "feeds": db.one("SELECT COUNT(DISTINCT feed) n FROM news WHERE published >= ? AND published < ?", (a, b))["n"],
        "nvd": db.one("SELECT COUNT(*) n FROM cves WHERE published >= ? AND published < ?", (a, b))["n"],
    }
    r["kev_list"] = db.rows("SELECT * FROM cves WHERE kev = 1 AND kev_date >= ? AND kev_date < ? ORDER BY kev_date", (a, b))
    r["top_cves"] = db.rows("""SELECT * FROM cves WHERE published >= ? AND published < ?
                               ORDER BY priority DESC NULLS LAST LIMIT 15""", (a, b))
    r["news"] = db.rows("SELECT * FROM news WHERE published >= ? AND published < ? ORDER BY published DESC LIMIT 15", (a, b))
    r["new_groups"] = [g["group_name"] for g in db.rows(
        """SELECT group_name, MIN(discovered) first FROM victims GROUP BY group_name HAVING first >= ? AND first < ?""", (a, b))]
    r["oldest_data"] = (db.one("SELECT MIN(discovered) d FROM victims") or {}).get("d")
    return r

# ----------------------------------------------------------------- watchlist & alertas
@app.get("/api/watchlist")
def get_watchlist():
    rows = db.rows(
        """SELECT w.*, (SELECT COUNT(*) FROM alerts a WHERE a.watch_id = w.id) hits,
                  (SELECT COUNT(*) FROM alerts a WHERE a.watch_id = w.id AND a.read = 0) unread
           FROM watchlist w ORDER BY COALESCE(w.grp, '') <> '', w.grp, COALESCE(w.label, w.term) COLLATE NOCASE""")
    for w in rows:
        w["display"] = watchlist.label_of(w)
    return rows


SECURITY_VENDORS = Path(__file__).parent / "static" / "security_vendors.json"


def _since_from(days):
    return db.ago_iso(days=int(days)) if days not in (None, "", 0, "0") else None


@app.post("/api/watchlist")
def add_watch(term: str = Body(...), category: str = Body("any"), label: str = Body(None), cve_scope: str = Body("all"),
              since_days: int = Body(None)):
    term = term.strip()
    if len(term) < 2:
        raise HTTPException(400, "Termo muito curto")
    if category not in watchlist.CATEGORIES:
        raise HTTPException(400, "Categoria inválida")
    _, wid = db.execute("INSERT INTO watchlist(term,category,enabled,created,label,cve_scope,since) VALUES(?,?,1,?,?,?,?)",
                        (term, category, db.now_iso(), (label or "").strip() or None,
                         watchlist.scope_of(cve_scope), _since_from(since_days)))
    created = watchlist.scan(config.load(), send_notifications=False, watch_id=wid)
    return {"id": wid, "matches": created}


@app.get("/api/watchlist/vendors")
def security_vendors():
    """Catálogo de fornecedores de segurança (por quadrante do Gartner), marcando os já monitorados."""
    cat = json.loads(SECURITY_VENDORS.read_text(encoding="utf-8"))
    watched = {}
    for w in db.rows("SELECT id, term, label, enabled FROM watchlist"):
        for key in {watchlist.label_of(w).lower(), (w["term"] or "").lower()}:
            watched[key] = w
    for c in cat["categories"]:
        for v in c["vendors"]:
            w = watched.get(v["name"].lower()) or watched.get(v["terms"].lower())                 or watched.get(watchlist.parse_term(v["terms"])[0][0].lower())
            v["watch_id"] = w["id"] if w else None
    return cat


@app.post("/api/watchlist/bulk")
def add_watch_bulk(vendors: list = Body(...), category: str = Body("cves"), cve_scope: str = Body("relevant"),
                   since_days: int = Body(30)):
    """Cadastra vários fornecedores de uma vez (ignora os já monitorados) e gera os alertas."""
    if category not in watchlist.CATEGORIES:
        raise HTTPException(400, "Categoria inválida")
    since = _since_from(since_days)
    existing = {watchlist.label_of(w).lower() for w in db.rows("SELECT term, label FROM watchlist")}
    ids, skipped = [], 0
    for v in vendors:
        name, terms = (v.get("name") or "").strip(), (v.get("terms") or "").strip()
        if not name or not terms or name.lower() in existing:
            skipped += 1
            continue
        _, wid = db.execute(
            "INSERT INTO watchlist(term,category,enabled,created,label,grp,cve_scope,since) VALUES(?,?,1,?,?,?,?,?)",
            (terms, category, db.now_iso(), name, (v.get("group") or "").strip() or None,
             watchlist.scope_of(v.get("cve_scope") if cve_scope == "auto" else cve_scope), since))
        ids.append(wid)
        existing.add(name.lower())
    created = watchlist.scan(config.load(), send_notifications=False, watch_ids=ids) if ids else 0
    return {"added": len(ids), "skipped": skipped, "matches": created}


@app.patch("/api/watchlist/{wid}")
def update_watch(wid: int, enabled: bool = Body(None, embed=True), cve_scope: str = Body(None, embed=True)):
    if enabled is not None:
        db.execute("UPDATE watchlist SET enabled=? WHERE id=?", (1 if enabled else 0, wid))
    matches = 0
    if cve_scope in watchlist.CVE_SCOPES:
        db.execute("UPDATE watchlist SET cve_scope=? WHERE id=?", (cve_scope, wid))
        # filtro mais amplo: gera (sem notificar) os alertas que o anterior deixava de fora
        matches = watchlist.scan(config.load(), send_notifications=False, watch_id=wid)
    return {"ok": True, "matches": matches}


@app.delete("/api/watchlist/{wid}")
def del_watch(wid: int):
    db.execute("DELETE FROM alerts WHERE watch_id=?", (wid,))
    db.execute("DELETE FROM watchlist WHERE id=?", (wid,))
    return {"ok": True}


@app.get("/api/alerts")
def alerts(unread: bool = False, type: str = None, watch_id: int = None,
           limit: int = Query(100, le=1000), offset: int = 0):
    where, params = _where([("read = ?", 0 if unread else None), ("item_type = ?", type), ("watch_id = ?", watch_id)])
    page = alert_groups(where, params, "created DESC, item_date DESC", limit, offset)
    ids = [a["item_id"] for a in page["items"] if a["item_type"] == "cves"]
    if ids:  # divulgação original e exploit direto na lista
        ph = ",".join("?" * len(ids))
        info = {r["cve_id"]: r for r in db.rows(
            f"SELECT cve_id, advisory, exploit_status, priority, kev, refs FROM cves WHERE cve_id IN ({ph})", ids)}
        for a in page["items"]:
            c = info.get(a["item_id"]) if a["item_type"] == "cves" else None
            if a["item_type"] != "cves":
                continue
            refs = json.loads(c["refs"] or "[]") if c else []
            a["cve"] = {
                "in_db": bool(c), "advisory": (c or {}).get("advisory") or "",
                "exploit_status": (c or {}).get("exploit_status") or "none", "priority": (c or {}).get("priority"),
                "kev": (c or {}).get("kev"), "exploits": cveinfo.exploit_links(a["item_id"], refs)[:3],
                "exploitdb_search": cveinfo.exploitdb_search(a["item_id"]),
            }
    return page


@app.post("/api/alerts/read")
def mark_read(ids: list[int] = Body(default=[], embed=True)):
    if ids:
        db.execute(f"UPDATE alerts SET read=1 WHERE id IN ({','.join('?' * len(ids))})", ids)
    else:
        db.execute("UPDATE alerts SET read=1")
    return {"ok": True}


@app.delete("/api/alerts")
def clear_alerts():
    db.execute("DELETE FROM alerts")
    return {"ok": True}


# ----------------------------------------------------------------- coletores & config
@app.get("/api/collectors")
def collectors():
    cfg = config.load()
    runs = {r["name"]: r for r in db.rows("SELECT * FROM collector_runs")}
    out = []
    for name, (label, _) in REGISTRY.items():
        c = cfg["collectors"].get(name, {})
        run = runs.get(name, {})
        out.append({"name": name, "label": label, "enabled": c.get("enabled", True),
                    "interval_minutes": c.get("interval_minutes"), "running": scheduler.is_running(name),
                    "health": _health(run, c), **{k: v for k, v in run.items() if k != "name"}})
    return out


def _age_min(ts):
    if not ts:
        return None
    return (datetime.now(timezone.utc).replace(tzinfo=None) - datetime.fromisoformat(ts)).total_seconds() / 60


def _health(run: dict, c: dict) -> str:
    """OK, WARN (falhou mas teve sucesso recente), STALE (atrasado), DOWN, NEVER ou OFF."""
    if not c.get("enabled", True):
        return "OFF"
    if not run.get("last_run"):
        return "NEVER"
    interval = float(c.get("interval_minutes") or 60)
    ok_age = _age_min(run.get("last_ok"))
    if run.get("last_status") == "erro":
        return "WARN" if ok_age is not None and ok_age < interval * 3 else "DOWN"
    if _age_min(run["last_run"]) > interval * 2 + 30:
        return "STALE"
    return "OK"


@app.post("/api/collectors/{name}/run")
def run_collector(name: str):
    if name not in REGISTRY:
        raise HTTPException(404)
    return {"started": scheduler.run_async(name)}


@app.post("/api/collectors/run-all")
def run_all():
    cfg = config.load()
    return {n: scheduler.run_async(n) for n in REGISTRY if cfg["collectors"].get(n, {}).get("enabled", True)}


# ----------------------------------------------------------------- carga de histórico
@app.get("/api/backfill")
def backfill_status():
    return {**backfill.status(), "sources": backfill.SOURCES,
            "abusech_key": bool((config.load()["collectors"]["iocs"].get("abusech_auth_key") or "").strip())}


@app.post("/api/backfill")
def backfill_start(sources: list = Body(...), days: int = Body(365)):
    days = max(7, min(int(days), 365))
    return {"started": backfill.start(sources, days)}


# ----------------------------------------------------------------- infostealers (Hudson Rock)
@app.get("/api/infostealers")
def infostealers_overview():
    cfg = config.load()
    domains = [infostealers_col.clean_domain(d) for d in cfg["collectors"]["infostealers"].get("domains", [])]
    out = []
    for d in filter(None, domains):
        hist = db.rows("SELECT checked, total, employees, users, third_parties FROM infostealer_checks "
                       "WHERE domain = ? ORDER BY checked DESC LIMIT 60", (d,))
        last = db.one("SELECT * FROM infostealer_checks WHERE domain = ? ORDER BY checked DESC LIMIT 1", (d,))
        if last:
            last["data"] = json.loads(last["data"] or "{}")
        out.append({"domain": d, "last": last, "history": hist[::-1]})
    # a qual organização cada domínio pertence (para agrupar os cards: um por empresa, não um por domínio)
    org_by_domain = {}
    for o in db.rows("SELECT id, name, domains FROM orgs"):
        for dom in (o["domains"] or "").split(","):
            dom = infostealers_col.clean_domain(dom)
            if dom:
                org_by_domain.setdefault(dom, {"id": o["id"], "name": o["name"]})
    for entry in out:
        entry["org"] = org_by_domain.get(entry["domain"])
    run = db.one("SELECT * FROM collector_runs WHERE name = 'infostealers'") or {}
    return {"domains": out, "run": run, "running": scheduler.is_running("infostealers")}


@app.get("/api/infostealers/lookup")
def infostealers_lookup(query: str, type: str = None):
    if not query.strip():
        raise HTTPException(400, "Informe um domínio, e-mail ou usuário")
    try:
        with http_client(config.load()) as http:
            r = infostealers_col.lookup(http, query, type)
    except Exception as exc:
        raise HTTPException(502, f"Hudson Rock: {exc}")
    r.pop("raw", None)
    return r


@app.post("/api/infostealers/domains")
def infostealers_add(domain: str = Body(..., embed=True)):
    d = infostealers_col.clean_domain(domain)
    if not infostealers_col.DOMAIN_RE.match(d):
        raise HTTPException(400, "Domínio inválido")
    cfg = config._load_raw()  # _load_raw: não injeta segredos de ambiente, que não devem ir para o arquivo
    lst = cfg["collectors"]["infostealers"].setdefault("domains", [])
    if d not in lst:
        lst.append(d)
        config.save(cfg)
    return {"domain": d, "started": scheduler.run_async("infostealers")}


@app.delete("/api/infostealers/domains/{domain}")
def infostealers_del(domain: str):
    cfg = config._load_raw()  # idem: preserva o arquivo sem gravar segredos de ambiente
    lst = cfg["collectors"]["infostealers"].get("domains", [])
    cfg["collectors"]["infostealers"]["domains"] = [x for x in lst if infostealers_col.clean_domain(x) != domain]
    config.save(cfg)
    db.execute("DELETE FROM infostealer_checks WHERE domain = ?", (domain,))
    return {"ok": True}


# ----------------------------------------------------------------- organizações monitoradas
@app.get("/api/orgs")
def orgs_list(days: int = 30):
    rows = db.rows("SELECT id, sector FROM orgs ORDER BY name")
    with ThreadPoolExecutor(8) as ex:  # o SQLite solta o GIL durante a consulta
        profiles = list(ex.map(lambda r: orgs.profile(r["id"], days, full=False), rows))
    since = db.ago_iso(days=days) if days else "0000"
    sectors = {}
    for p in profiles:
        sectors.setdefault(p["org"]["sector"], []).append(p)
    out = []
    for sec in sorted(sectors, key=lambda s: -max(p["exposure"]["score"] for p in sectors[s])):
        v = db.one("SELECT COUNT(*) n FROM victims WHERE sector = ? AND discovered >= ?", (sec, since))["n"]
        top = db.rows("SELECT group_name k, COUNT(*) n FROM victims WHERE sector = ? AND discovered >= ? "
                      "GROUP BY k ORDER BY n DESC LIMIT 3", (sec, since))
        out.append({"sector": sec, "victims": v, "groups": top,
                    "orgs": sorted(sectors[sec], key=lambda p: -p["exposure"]["score"])})
    run = db.one("SELECT * FROM collector_runs WHERE name = 'orgs'") or {}
    return {"sectors": out, "days": days, "all_sectors": db.SECTORS, "run": run, "running": scheduler.is_running("orgs")}


def _scan_bg(wid):
    """Gera os alertas da watchlist da organização em segundo plano (varre toda a base; não segura a requisição)."""
    def job():
        try:
            watchlist.scan(config.load(), send_notifications=False, watch_id=wid)
        except Exception:
            log.exception("watchlist da organização")
    threading.Thread(target=job, daemon=True).start()


@app.post("/api/orgs")
def orgs_add(body: dict = Body(...)):
    try:
        o = orgs.normalize(body)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    _, oid = db.execute("""INSERT INTO orgs(name, sector, country, aliases, domains, notes, infostealers, news_mode, exclude,
                           enabled, created) VALUES(?,?,?,?,?,?,?,?,?,1,?)""",
                        (o["name"], o["sector"], o["country"], o["aliases"], o["domains"], o["notes"], o["infostealers"],
                         o["news_mode"], o["exclude"], db.now_iso()))
    wid = orgs.sync(oid)
    _scan_bg(wid)
    scheduler.run_async("orgs")
    if o["domains"] and o["infostealers"]:
        scheduler.run_async("infostealers")
    return {"id": oid}


@app.get("/api/orgs/sector-report")
def orgs_sector_report(sector: str, days: int = 30):
    if sector not in db.SECTORS:
        raise HTTPException(404, "Setor desconhecido")
    return orgs.sector_report(sector, days)


@app.get("/api/orgs/{oid}")
def orgs_get(oid: int, days: int = 30):
    p = orgs.profile(oid, days)
    if not p:
        raise HTTPException(404, "Organização não encontrada")
    p["summary"] = orgs.summary_text(p)
    return p


@app.put("/api/orgs/{oid}")
def orgs_update(oid: int, body: dict = Body(...)):
    old = db.one("SELECT * FROM orgs WHERE id = ?", (oid,))
    if not old:
        raise HTTPException(404)
    try:
        o = orgs.normalize(body)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    db.execute("""UPDATE orgs SET name=?, sector=?, country=?, aliases=?, domains=?, notes=?, infostealers=?, news_mode=?,
                  exclude=? WHERE id=?""",
               (o["name"], o["sector"], o["country"], o["aliases"], o["domains"], o["notes"], o["infostealers"],
                o["news_mode"], o["exclude"], oid))
    if (old.get("news_mode") != o["news_mode"] or (old.get("exclude") or "") != o["exclude"]) and old.get("watch_id"):
        # regra de notícias mudou: os alertas de imprensa ainda não lidos são refeitos com a regra nova
        db.execute("DELETE FROM alerts WHERE watch_id = ? AND item_type = 'news' AND read = 0", (old["watch_id"],))
    old_d, new_d = set(orgs._split(old["domains"], r"[,\s]+")), set(orgs._split(o["domains"], r"[,\s]+"))
    wid = orgs.sync(oid)
    # tira do Hudson Rock os domínios que saíram (ou todos, se a empresa deixou de monitorar infostealers)
    orgs.sync_infostealer_domains((old_d - new_d) | (new_d if not o["infostealers"] else set()))
    _scan_bg(wid)
    if o["domains"] and o["infostealers"] and new_d - old_d:
        scheduler.run_async("infostealers")
    return {"ok": True}


@app.delete("/api/orgs/{oid}")
def orgs_delete(oid: int):
    o = db.one("SELECT * FROM orgs WHERE id = ?", (oid,))
    if not o:
        raise HTTPException(404)
    db.execute("DELETE FROM orgs WHERE id = ?", (oid,))
    if o.get("watch_id"):
        db.execute("DELETE FROM alerts WHERE watch_id = ?", (o["watch_id"],))
        db.execute("DELETE FROM watchlist WHERE id = ?", (o["watch_id"],))
    orgs.sync_infostealer_domains(set(orgs._split(o["domains"], r"[,\s]+")))
    surface.invalidate(oid)
    return {"ok": True}


# ----------------------------------------------------------------- clientes em destaque
def _fetch_logo_bg(oid):
    def job():
        o = db.one("SELECT * FROM orgs WHERE id = ?", (oid,))
        if not o:
            return
        try:
            path = surface.fetch_logo(config.load(), o, str(STATIC))
            if path:
                db.execute("UPDATE orgs SET logo = ? WHERE id = ?", (path, oid))
        except Exception:
            log.exception("busca de logo da organização %s", oid)
    threading.Thread(target=job, daemon=True).start()


@app.get("/api/clients")
def clients_list(days: int = 30):
    rows = db.rows("SELECT id FROM orgs WHERE featured = 1 ORDER BY name")
    with ThreadPoolExecutor(8) as ex:
        profiles = list(ex.map(lambda r: orgs.profile(r["id"], days, full=False), rows))
    profiles.sort(key=lambda p: -p["exposure"]["score"])
    return {"clients": profiles, "days": days}


@app.post("/api/orgs/{oid}/featured")
def orgs_featured(oid: int, on: bool = Body(..., embed=True)):
    o = db.one("SELECT * FROM orgs WHERE id = ?", (oid,))
    if not o:
        raise HTTPException(404)
    db.execute("UPDATE orgs SET featured = ? WHERE id = ?", (1 if on else 0, oid))
    if on and not (o.get("logo") or ""):
        _fetch_logo_bg(oid)
    return {"featured": bool(on)}


@app.post("/api/orgs/{oid}/logo")
def orgs_logo_refresh(oid: int):
    if not db.one("SELECT id FROM orgs WHERE id = ?", (oid,)):
        raise HTTPException(404)
    _fetch_logo_bg(oid)
    return {"ok": True}


@app.get("/api/orgs/{oid}/surface")
def orgs_surface(oid: int, force: bool = False):
    o = db.one("SELECT * FROM orgs WHERE id = ?", (oid,))
    if not o:
        raise HTTPException(404)
    if not (o["domains"] or "").strip():
        return {"domains": [], "signal_counts": {}, "subdomain_total": 0, "ip_total": 0, "generated": db.now_iso()}
    return surface.collect(o, config.load(), force=force)


@app.get("/api/orgs/{oid}/lookalikes")
def orgs_lookalikes(oid: int, force: bool = False):
    o = db.one("SELECT * FROM orgs WHERE id = ?", (oid,))
    if not o:
        raise HTTPException(404)
    if not (o["domains"] or "").strip():
        return {"domains": [], "total": 0, "mail_total": 0, "signals": [], "generated": db.now_iso()}
    return surface.collect_lookalikes(o, config.load(), force=force)


@app.get("/api/orgs/{oid}/stix")
def orgs_stix(oid: int):
    o = db.one("SELECT * FROM orgs WHERE id = ?", (oid,))
    if not o:
        raise HTTPException(404)
    if not (o["domains"] or "").strip():
        raise HTTPException(400, "Organização sem domínios para exportar")
    surf = surface.collect(o, config.load())
    la = surface.cached_lookalikes(oid)  # só inclui lookalikes já analisados (não dispara o scan lento)
    bundle = surface.stix_bundle(o, surf, la)
    slug = re.sub(r"[^a-z0-9]+", "-", (o["name"] or "org").lower()).strip("-") or f"org-{oid}"
    from fastapi.responses import JSONResponse
    return JSONResponse(bundle, headers={"Content-Disposition": f'attachment; filename="stix-{slug}.json"'})


# ----------------------------------------------------------------- status de serviços
def _status_services(where="", params=()):
    rows = db.rows(f"""SELECT s.*, st.level, st.label, st.summary, st.signals, st.latency_ms, st.checked, st.changed
                       FROM status_services s LEFT JOIN status_state st ON st.service_id = s.id {where}
                       ORDER BY s.sort, s.name""", params)
    for r in rows:
        r["statuspage"] = json.loads(r["statuspage"] or "[]")
        r["signals"] = json.loads(r["signals"] or "[]")
        r["downdetector"] = "https://www.google.com/search?q=" + quote_plus(f"site:downdetector.com.br {r['name']}")
    return rows


@app.get("/api/status")
def status_overview(brief: bool = False):
    if brief:  # para o contador do menu
        bad = db.rows("""SELECT s.name FROM status_services s JOIN status_state st ON st.service_id = s.id
                         WHERE s.enabled = 1 AND st.level >= 2 ORDER BY st.level DESC""")
        return {"problems": len(bad), "names": [b["name"] for b in bad]}
    services = _status_services()
    since = db.ago_iso(hours=24)
    hist = {}
    for h in db.rows("SELECT service_id, ts, level FROM status_history WHERE ts >= ? ORDER BY ts", (since,)):
        hist.setdefault(h["service_id"], []).append([h["ts"], h["level"]])
    for s in services:
        s["history"] = hist.get(s["id"], [])
    run = db.one("SELECT * FROM collector_runs WHERE name = 'status'") or {}
    cfg = config.load()["collectors"]["status"]
    return {"services": services, "run": run, "running": scheduler.is_running("status"), "config": cfg}


@app.get("/api/status/{sid}")
def status_detail(sid: str):
    rows = _status_services("WHERE s.id = ?", (sid,))
    if not rows:
        raise HTTPException(404)
    s = rows[0]
    s["history"] = db.rows("SELECT ts, level, latency_ms FROM status_history WHERE service_id = ? AND ts >= ? ORDER BY ts",
                           (sid, db.ago_iso(days=7)))
    s["reports"] = db.rows("SELECT title, link, source, published FROM status_reports WHERE service_id = ? "
                           "ORDER BY published DESC LIMIT 40", (sid,))
    return s


@app.post("/api/status/check")
def status_check():
    return {"started": scheduler.run_async("status")}


@app.post("/api/status/services")
def status_add(name: str = Body(...), grp: str = Body("Meus serviços"), statuspage: str = Body(""),
               components: str = Body(""), probe: str = Body(""), news: str = Body(""), feed: str = Body("")):
    name = name.strip()
    if not name:
        raise HTTPException(400, "Informe o nome")
    pages = [u.strip().rstrip("/") for u in statuspage.replace(",", " ").split() if u.strip()]
    for u in [*pages, probe.strip()]:
        if u and not u.startswith(("http://", "https://")):
            raise HTTPException(400, f"URL inválida: {u}")
    if not (pages or probe.strip() or news.strip() or feed.strip()):
        raise HTTPException(400, "Informe ao menos uma fonte: página de status, URL para testar ou termo na imprensa")
    sid = "c-" + db.hid(name, db.now_iso())[:10]
    db.execute("""INSERT INTO status_services(id, name, grp, statuspage, components, feed, probe, news, extra, enabled,
                  custom, sort) VALUES(?,?,?,?,?,?,?,?,'',1,1,999)""",
               (sid, name, grp.strip() or "Meus serviços", json.dumps(pages), components.strip(), feed.strip(),
                probe.strip(), news.strip()))
    scheduler.run_async("status")
    return {"id": sid}


@app.patch("/api/status/services/{sid}")
def status_toggle(sid: str, enabled: bool = Body(..., embed=True)):
    db.execute("UPDATE status_services SET enabled = ? WHERE id = ?", (1 if enabled else 0, sid))
    if not enabled:
        db.execute("DELETE FROM status_state WHERE service_id = ?", (sid,))
    return {"ok": True}


@app.delete("/api/status/services/{sid}")
def status_delete(sid: str):
    row = db.one("SELECT custom FROM status_services WHERE id = ?", (sid,))
    if not row:
        raise HTTPException(404)
    if not row["custom"]:
        raise HTTPException(400, "Serviços do catálogo não são apagados; desative-os")
    for t, col in (("status_services", "id"), ("status_state", "service_id"), ("status_history", "service_id"),
                   ("status_reports", "service_id")):
        db.execute(f"DELETE FROM {t} WHERE {col} = ?", (sid,))
    return {"ok": True}


# ----------------------------------------------------------------- MISP
def _misp_call(fn, *args):
    try:
        return fn(*args)
    except misp.MispError as exc:
        raise HTTPException(400, str(exc))


@app.get("/api/misp/status")
def misp_status():
    cfg = config.load()
    c = misp.settings(cfg)
    run = db.one("SELECT * FROM collector_runs WHERE name = 'misp'")
    return {
        "configured": misp.configured(cfg), "enabled": bool(c.get("enabled")), "url": (c.get("url") or "").rstrip("/"),
        "verify_tls": c.get("verify_tls", True), "days": c.get("days"), "tags": c.get("tags") or [],
        "push": c.get("push", {}), "run": run,
        "events": db.one("SELECT COUNT(*) n FROM misp_events")["n"],
        "iocs": db.one("SELECT COUNT(*) n FROM iocs WHERE source = 'MISP'")["n"],
        "pushes": db.one("SELECT COUNT(*) n FROM misp_pushes")["n"],
    }


@app.post("/api/misp/test")
def misp_test():
    return _misp_call(misp.test, config.load())


@app.get("/api/misp/events")
def misp_events(q: str = None, limit: int = Query(50, le=500), offset: int = 0):
    page = _page("misp_events", [_like(q, ["info", "org", "tags"])], "timestamp DESC", limit, offset)
    for e in page["items"]:
        e["tags"] = json.loads(e["tags"] or "[]")
        e["threat_label"] = misp.THREAT_LEVELS.get(e["threat_level"], "")
        e["analysis_label"] = misp.ANALYSIS.get(e["analysis"], "")
    return page


@app.get("/api/misp/pushes")
def misp_pushes(kind: str = None, item_id: str = None, limit: int = Query(50, le=500)):
    where, params = _where([("kind = ?", kind), ("item_id = ?", item_id)])
    return db.rows(f"SELECT * FROM misp_pushes {where} ORDER BY id DESC LIMIT ?", [*params, limit])


@app.post("/api/misp/push")
def misp_push(body: dict = Body(...)):
    """Cria um evento no MISP. kind = victims | cves (com id) ou iocs (com os filtros da tela e um título)."""
    cfg = config.load()
    c = misp.settings(cfg)
    kind = body.get("kind")
    if kind == "victims":
        v = db.one("SELECT * FROM victims WHERE id = ?", (body.get("id"),))
        if not v:
            raise HTTPException(404, "Vítima não encontrada")
        payload, ref, label = misp.victim_event(c, v), v["id"], f"{v['name']} ({v['group_name']})"
    elif kind == "cves":
        cve = db.one("SELECT * FROM cves WHERE cve_id = ?", (body.get("id"),))
        if not cve:
            raise HTTPException(404, "CVE não encontrada")
        payload, ref, label = misp.cve_event(c, cve), cve["cve_id"], cve["cve_id"]
    elif kind == "iocs":
        f = body.get("filters") or {}
        allowed = set(inspect.signature(q_iocs).parameters)
        f = {k: v for k, v in f.items() if k in allowed and v not in (None, "")}
        limit = int(c.get("push", {}).get("max_iocs", 1000))
        page = _page("iocs", q_iocs(**f), "first_seen DESC", limit, 0)
        if not page["items"]:
            raise HTTPException(400, "Nenhum IOC com esses filtros.")
        desc = ", ".join(f"{k}={v}" for k, v in f.items()) or "sem filtros"
        info = (body.get("info") or "").strip() or f"IOCs do CTI Watch Local ({desc})"
        payload, skipped = misp.iocs_event(c, page["items"], info)
        ref, label = json.dumps(f, ensure_ascii=False), f"{len(page['items'])} IOCs ({desc})"
        result = _misp_call(misp.push, cfg, kind, payload, ref, label)
        return {**result, "skipped": skipped, "total": page["total"], "sent": len(page["items"]) - skipped}
    else:
        raise HTTPException(400, "kind deve ser victims, cves ou iocs")
    return _misp_call(misp.push, cfg, kind, payload, ref, label)


@app.get("/api/config")
def get_config():
    return config.public_view(config.load())


@app.put("/api/config")
def put_config(cfg: dict = Body(...)):
    # segredos chegam mascarados da interface; _merge_preserving_secrets mantém o valor já guardado
    return config.public_view(config.save_public_update(cfg))


@app.post("/api/config/reset")
def reset_config():
    # volta aos padrões, mas preserva os segredos já guardados (não apaga chaves sem pedido explícito)
    return config.public_view(config.reset_preserving_secrets())


@app.post("/api/notifications/test")
def test_notification():
    try:
        notify.send_text(config.load(), "✅ Teste de notificação do CTI Watch Local")
    except Exception as exc:
        raise HTTPException(400, str(exc))
    return {"ok": True}


@app.get("/api/db/info")
def db_info():
    return {t: db.one(f"SELECT COUNT(*) n FROM {t}")["n"]
            for t in ("victims", "cves", "news", "iocs", "watchlist", "alerts")} | {
        "path": str(db.DB_PATH), "size_mb": round(db.DB_PATH.stat().st_size / 1e6, 2) if db.DB_PATH.exists() else 0}

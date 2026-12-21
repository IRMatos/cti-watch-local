"""Exposição a infostealers pela API OSINT gratuita do Hudson Rock (Cavalier).

O Hudson Rock indexa logs de máquinas infectadas por infostealers (RedLine, Lumma, Vidar, StealC…).
Para um domínio, a API diz quantas máquinas comprometidas têm credenciais dele: de funcionários
(logins no próprio domínio, SSO, VPN) e de usuários/clientes (contas no site). Para e-mail ou
usuário, lista as máquinas em que ele aparece. As credenciais já vêm mascaradas pela fonte.

Atenção: o termo consultado (domínio, e-mail, usuário) é enviado ao Hudson Rock.
"""
import json
import re
import threading
import time

from .. import db, notify

BASE = "https://cavalier.hudsonrock.com/api/json/v2/osint-tools"
ENDPOINTS = {
    "email": ("search-by-email", "email"),
    "domain": ("search-by-domain", "domain"),
    "username": ("search-by-username", "username"),
}
RETRY_MIN = 15  # limite da API atingido: tenta os domínios restantes daqui a 15 min


class RateLimited(RuntimeError):
    def __init__(self, wait: int):
        super().__init__(f"limite de consultas do Hudson Rock (HTTP 429, aguardar {wait}s)")
        self.wait = wait


DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9-]+)+$", re.I)


def detect_type(q: str) -> str:
    q = q.strip()
    if "@" in q:
        return "email"
    if DOMAIN_RE.match(q):
        return "domain"
    return "username"


def clean_domain(d: str) -> str:
    d = (d or "").strip().lower()
    d = re.sub(r"^[a-z]+://", "", d).split("/")[0].split(":")[0]
    return d[4:] if d.startswith("www.") else d


def _int(v):
    try:
        return int(str(v).replace(",", ""))
    except (TypeError, ValueError):
        return 0


def lookup(http, query: str, type_: str | None = None) -> dict:
    query = query.strip()
    type_ = type_ if type_ in ENDPOINTS else detect_type(query)
    if type_ == "domain":
        query = clean_domain(query)
    path, param = ENDPOINTS[type_]
    r = http.get(f"{BASE}/{path}", params={param: query}, timeout=60)
    if r.status_code == 429:  # a API gratuita limita a taxa
        try:
            wait = int(r.headers.get("Retry-After") or 60)
        except ValueError:
            wait = 60
        raise RateLimited(wait)
    try:
        data = r.json()
    except ValueError:
        data = None
    if r.status_code >= 400 or data is None:
        msg = (data or {}).get("error") if isinstance(data, dict) else None
        raise RuntimeError(msg or f"Hudson Rock respondeu HTTP {r.status_code}")
    if type_ == "domain":
        return {"query": query, "type": type_, **summarize_domain(data), "raw": data}
    stealers = data.get("stealers") or []
    return {"query": query, "type": type_, "compromised": bool(stealers), "message": data.get("message", ""),
            "total_corporate_services": data.get("total_corporate_services"),
            "total_user_services": data.get("total_user_services"), "stealers": stealers}


def summarize_domain(d: dict) -> dict:
    families = d.get("stealerFamilies") or {}
    fam = sorted(((k, v) for k, v in families.items() if k != "total" and isinstance(v, (int, float))),
                 key=lambda x: -x[1])
    data = d.get("data") or {}
    return {
        "total": _int(d.get("total")),
        "employees": _int(d.get("employees")),
        "users": _int(d.get("users")),
        "third_parties": _int(d.get("third_parties")),
        "total_urls": _int(d.get("totalUrls")),
        "last_employee": d.get("last_employee_compromised") or "",
        "last_user": d.get("last_user_compromised") or "",
        "families": fam[:12],
        "employee_urls": (data.get("employees_urls") or [])[:15],
        "user_urls": (data.get("clients_urls") or data.get("users_urls") or [])[:15],
        "third_party_domains": (d.get("thirdPartyDomains") or [])[:15],
        "employee_passwords": d.get("employeePasswords") or {},
        "user_passwords": d.get("userPasswords") or {},
        "antiviruses": d.get("antiviruses") or {},
        "applications": [a.get("keyword") for a in (d.get("applications") or []) if isinstance(a, dict)],
    }


def run(cfg):
    from . import client

    c = cfg["collectors"].get("infostealers", {})
    domains = [clean_domain(x) for x in c.get("domains", []) if clean_domain(x)]
    if not domains:
        return 0, "Nenhum domínio monitorado (Infostealers > Domínios monitorados)"
    notes, created = [], []
    now = db.now_iso()
    # domínio consultado há menos de 20 h fica para o próximo ciclo: a rodada extra disparada ao cadastrar uma
    # organização consulta só os domínios novos, sem gastar o limite da API com os que já estão em dia
    fresh = {r["domain"] for r in db.rows("SELECT domain FROM infostealer_checks GROUP BY domain HAVING MAX(checked) > ?",
                                          (db.ago_iso(hours=20),))}
    skipped = [d for d in domains if d in fresh]
    domains = [d for d in domains if d not in fresh]
    if not domains:
        return 0, f"{len(skipped)} domínios já consultados nas últimas 20 h"
    with client(cfg) as http:
        for i, dom in enumerate(domains):
            if i:
                time.sleep(3)
            try:
                try:
                    s = lookup(http, dom, "domain")
                except RateLimited as rl:
                    time.sleep(min(rl.wait, 90) + 1)  # uma espera curta; se continuar limitado, para e agenda
                    s = lookup(http, dom, "domain")
            except RateLimited:
                left = len(domains) - i
                notes.append(f"limite da API: {left} domínio(s) ficam para daqui a {RETRY_MIN} min")
                from .. import scheduler  # import tardio: o scheduler importa os coletores
                t = threading.Timer(RETRY_MIN * 60, scheduler.run_async, ["infostealers"])
                t.daemon = True
                t.start()
                break
            except Exception as exc:
                notes.append(f"{dom}: erro {exc}")
                continue
            prev = db.one("SELECT total, employees, users FROM infostealer_checks WHERE domain = ? "
                          "ORDER BY checked DESC LIMIT 1", (dom,))
            db.execute(
                """INSERT OR REPLACE INTO infostealer_checks(domain, checked, total, employees, users, third_parties,
                   last_employee, last_user, data) VALUES(?,?,?,?,?,?,?,?,?)""",
                (dom, now, s["total"], s["employees"], s["users"], s["third_parties"], s["last_employee"],
                 s["last_user"], json.dumps({k: v for k, v in s.items() if k != "raw"}, ensure_ascii=False)))
            notes.append(f"{dom}: {s['total']} máquinas ({s['employees']} funcionários, {s['users']} usuários)")
            # funcionário novo sempre alerta; usuário/cliente novo só em domínio pequeno (em itau.com.br ou facebook.com
            # o número de clientes infectados sobe todo dia e viraria ruído)
            if prev and (s["employees"] > prev["employees"] or (s["users"] > prev["users"] and prev["users"] < 1000)):
                de, du = s["employees"] - prev["employees"], s["users"] - prev["users"]
                title = (f"{dom}: novas máquinas comprometidas por infostealer "
                         f"(funcionários {'+' if de >= 0 else ''}{de}, usuários {'+' if du >= 0 else ''}{du}; total {s['total']})")
                cur = db.execute(
                    """INSERT OR IGNORE INTO alerts(watch_id, term, item_type, item_id, title, item_date, created)
                       VALUES(0, ?, 'infostealers', ?, ?, ?, ?)""",
                    (dom, f"{dom}|{now}", title,
                     db.norm_date(s["last_employee"] if de > 0 else s["last_user"]) or now, now))
                if cur[0]:
                    created.append({"term": dom, "type": "infostealers", "title": title, "date": now})
    if created:
        notify.send_alerts(cfg, created)
    return len(domains), (f"{len(skipped)} já em dia · " if skipped else "") + " | ".join(notes)

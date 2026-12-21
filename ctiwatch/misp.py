"""Integração com uma instância MISP (API REST).

Leitura (coletor "misp"): eventos e atributos recentes viram IOCs locais.
Envio: vítimas, CVEs e listas de IOCs viram eventos no MISP.

Documentação da API: https://www.misp-project.org/openapi/
"""
import json
import re
from datetime import datetime, timezone

import httpx

from . import db

# tipos de atributo do MISP -> tipos locais de IOC
MISP_TO_LOCAL = {
    "ip-dst": "ip", "ip-src": "ip", "ip-dst|port": "ip:port", "ip-src|port": "ip:port",
    "domain": "domain", "hostname": "domain", "domain|ip": "domain", "url": "url", "uri": "url",
    "md5": "hash_md5", "sha1": "hash_sha1", "sha256": "hash_sha256", "sha512": "hash_sha512",
    "filename|md5": "hash_md5", "filename|sha1": "hash_sha1", "filename|sha256": "hash_sha256",
    "email-src": "email", "email-dst": "email", "ja3-fingerprint-md5": "ja3", "btc": "btc",
}
PULL_TYPES = sorted(MISP_TO_LOCAL)

# tipos locais -> (tipo MISP, categoria)
LOCAL_TO_MISP = {
    "ip": ("ip-dst", "Network activity"), "ip:port": ("ip-dst|port", "Network activity"),
    "cidr": ("ip-dst", "Network activity"), "domain": ("domain", "Network activity"),
    "url": ("url", "Network activity"), "email": ("email-src", "Payload delivery"),
    "hash_md5": ("md5", "Payload delivery"), "hash_sha1": ("sha1", "Payload delivery"),
    "hash_sha256": ("sha256", "Payload delivery"), "hash_sha512": ("sha512", "Payload delivery"),
    "ja3": ("ja3-fingerprint-md5", "Network activity"), "btc": ("btc", "Financial fraud"),
}

THREAT_LEVELS = {"1": "Alto", "2": "Médio", "3": "Baixo", "4": "Indefinido"}
ANALYSIS = {"0": "Inicial", "1": "Em andamento", "2": "Concluída"}
_GALAXY_TAG = re.compile(r'^misp-galaxy:(malpedia|ransomware|threat-actor|tool|botnet|rat|backdoor|stealer|banker)="(.+)"$')
_DOMAIN = re.compile(r"^(?=.{4,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$", re.I)


class MispError(Exception):
    pass


def settings(cfg: dict) -> dict:
    return cfg["collectors"]["misp"]


def configured(cfg: dict) -> bool:
    c = settings(cfg)
    return bool((c.get("url") or "").strip() and (c.get("api_key") or "").strip())


class Session:
    """Cliente HTTP autenticado para uma instância MISP."""

    def __init__(self, cfg: dict):
        c = settings(cfg)
        self.base = (c.get("url") or "").strip().rstrip("/")
        key = (c.get("api_key") or "").strip()
        if not self.base or not key:
            raise MispError("Informe a URL e a chave de API do MISP em Configurações > MISP.")
        http = cfg.get("http", {})
        kwargs = {
            "timeout": max(30, http.get("timeout_seconds", 60)),
            "verify": bool(c.get("verify_tls", True)),
            "headers": {"Authorization": key, "Accept": "application/json", "Content-Type": "application/json",
                        "User-Agent": http.get("user_agent", "CTI-Watch-Local/1.0")},
        }
        if http.get("proxy"):
            kwargs["proxy"] = http["proxy"]
        self.http = httpx.Client(**kwargs)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.http.close()

    def call(self, method: str, path: str, body=None):
        try:
            r = self.http.request(method, self.base + path, json=body)
        except httpx.ConnectError as exc:
            raise MispError(f"Não foi possível conectar em {self.base}: {exc}") from exc
        except httpx.TimeoutException as exc:
            raise MispError(f"Tempo esgotado ao falar com {self.base}") from exc
        if r.status_code in (401, 403):
            raise MispError(f"O MISP recusou a chave de API (HTTP {r.status_code}). Confira a chave e as permissões do usuário.")
        try:
            data = r.json()
        except ValueError:
            raise MispError(f"Resposta inesperada do MISP (HTTP {r.status_code}). A URL aponta para a instância certa?")
        if r.status_code >= 400:
            msg = data.get("message") or data.get("errors") or data.get("name") if isinstance(data, dict) else data
            raise MispError(f"MISP HTTP {r.status_code}: {json.dumps(msg, ensure_ascii=False)[:400]}")
        return data

    def event_url(self, event_id) -> str:
        return f"{self.base}/events/view/{event_id}"


# ------------------------------------------------------------------ utilidades
def epoch_iso(value) -> str:
    try:
        return datetime.fromtimestamp(int(value), timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    except (TypeError, ValueError):
        return db.norm_date(value)


def tag_names(obj: dict) -> list:
    return [t.get("name", "") for t in (obj.get("Tag") or []) if t.get("name")]


def malware_from_tags(tags) -> str:
    for t in tags:
        m = _GALAXY_TAG.match(t)
        if m:
            return m.group(2)
    return ""


def local_value(misp_type: str, value: str) -> str:
    if "|" in misp_type and "|" in value:
        left, right = value.split("|", 1)
        if misp_type.endswith("|port"):
            return f"{left}:{right}"
        return right if misp_type.startswith("filename|") else left
    return value


def test(cfg: dict) -> dict:
    with Session(cfg) as s:
        version = s.call("GET", "/servers/getVersion")
        me = s.call("GET", "/users/view/me")
    role = me.get("Role") or {}
    return {
        "url": s.base, "version": version.get("version", "?"),
        "org": (me.get("Organisation") or {}).get("name", ""),
        "role": role.get("name", ""),
        "can_add": bool(role.get("perm_add")), "can_publish": bool(role.get("perm_publish")),
    }


# ------------------------------------------------------------------ envio
def _tags(c: dict, extra=()) -> list:
    names = [t.strip() for t in (c.get("push", {}).get("tags") or []) if t.strip()] + [t for t in extra if t]
    return [{"name": n} for n in dict.fromkeys(names)]


def _event(c: dict, info: str, date: str, attributes: list, extra_tags=()) -> dict:
    p = c.get("push", {})
    return {"Event": {
        "info": info[:250], "date": (date or db.now_iso())[:10],
        "distribution": str(p.get("distribution", 0)), "threat_level_id": str(p.get("threat_level_id", 2)),
        "analysis": str(p.get("analysis", 0)), "Attribute": attributes, "Tag": _tags(c, extra_tags),
    }}


def _attr(type_, category, value, comment="", to_ids=False):
    return {"type": type_, "category": category, "value": str(value), "comment": comment[:250], "to_ids": to_ids,
            "distribution": "5"}  # 5 = herda a distribuição do evento


def victim_event(c: dict, v: dict) -> dict:
    attrs = [_attr("text", "Other", v["name"], "Vítima publicada em site de vazamento"),
             _attr("threat-actor", "Attribution", v["group_name"], "Grupo de ransomware")]
    site = (v.get("website") or "").lower().strip()
    site = re.sub(r"^https?://", "", site).split("/")[0]
    if _DOMAIN.match(site):
        attrs.append(_attr("domain", "Network activity", site, "Domínio da vítima (não é indicador malicioso)"))
    if v.get("url"):
        attrs.append(_attr("link", "External analysis", v["url"], "Post no site de vazamento / fonte"))
    details = [f"País: {v['country']}" if v.get("country") else "", f"Setor: {v['sector']}" if v.get("sector") else "",
               f"Atividade informada: {v['activity']}" if v.get("activity") else "",
               f"Descoberta: {v.get('discovered', '')}", f"Fontes: {v.get('source') or 'RL'}"]
    attrs.append(_attr("text", "Other", " | ".join(d for d in details if d), "Contexto (CTI Watch Local)"))
    if v.get("description"):
        attrs.append(_attr("text", "Other", v["description"][:4000], "Descrição publicada"))
    info = f"Ransomware {v['group_name']}: vítima {v['name']}" + (f" ({v['country']})" if v.get("country") else "")
    return _event(c, info, v.get("discovered"), attrs, [f'ransomware-group:"{v["group_name"]}"'] if c.get("push", {}).get("group_tag") else [])


def cve_event(c: dict, cve: dict) -> dict:
    attrs = [_attr("vulnerability", "External analysis", cve["cve_id"], (cve.get("description") or "")[:250]),
             _attr("link", "External analysis", f"https://nvd.nist.gov/vuln/detail/{cve['cve_id']}", "NVD")]
    details = [f"CVSS {cve['cvss']} ({cve.get('severity') or ''})" if cve.get("cvss") is not None else "",
               f"EPSS {cve['epss']:.3f}" if cve.get("epss") is not None else "",
               f"Exploração: {cve.get('exploit_status') or 'none'}",
               f"Prioridade {cve['priority']}/100 - {cve.get('action') or ''}" if cve.get("priority") is not None else "",
               "CISA KEV" + (f" desde {cve['kev_date'][:10]}, prazo {cve.get('kev_due') or '-'}" if cve.get("kev_date") else "") if cve.get("kev") else "",
               f"Uso por ransomware: {cve['ransomware_use']}" if cve.get("ransomware_use") else "",
               f"Fabricante/produto: {cve.get('vendor') or '-'} / {cve.get('product') or '-'}",
               f"CWE: {cve['cwe']}" if cve.get("cwe") else ""]
    attrs.append(_attr("text", "Other", " | ".join(d for d in details if d), "Contexto (CTI Watch Local)"))
    if cve.get("description"):
        attrs.append(_attr("text", "Other", cve["description"][:4000], "Descrição"))
    title = cve.get("kev_name") or " ".join(x for x in (cve.get("vendor"), cve.get("product")) if x)
    return _event(c, f"Vulnerabilidade {cve['cve_id']}" + (f": {title}" if title else ""), cve.get("published"), attrs)


def iocs_event(c: dict, items: list, info: str) -> tuple:
    attrs, skipped = [], 0
    for i in items:
        mt = LOCAL_TO_MISP.get(i["type"])
        if not mt:
            skipped += 1
            continue
        value = i["ioc"]
        if mt[0] == "ip-dst|port":
            value = value.replace(":", "|", 1) if value.count(":") == 1 else value
        comment = " | ".join(x for x in (i.get("source"), i.get("malware"), (i.get("tags") or "")[:120]) if x)
        attrs.append(_attr(mt[0], mt[1], value, comment, to_ids=True))
    return _event(c, info, db.now_iso(), attrs), skipped


def push(cfg: dict, kind: str, payload: dict, ref_id: str, label: str) -> dict:
    """Cria o evento no MISP, publica se configurado e registra o envio localmente."""
    c = settings(cfg)
    n_attr = len(payload["Event"]["Attribute"])
    if not n_attr:
        raise MispError("Nada para enviar: nenhum atributo com tipo aceito pelo MISP.")
    with Session(cfg) as s:
        r = s.call("POST", "/events/add", payload)
        ev = r.get("Event") or r
        eid, uuid = ev.get("id"), ev.get("uuid")
        if not eid:
            raise MispError(f"O MISP não devolveu o evento criado: {json.dumps(r)[:300]}")
        published = False
        if c.get("push", {}).get("publish"):
            s.call("POST", f"/events/publish/{eid}")
            published = True
        url = s.event_url(eid)
    db.execute("""INSERT INTO misp_pushes(kind, item_id, label, event_id, event_uuid, attributes, url, published, created)
                  VALUES(?,?,?,?,?,?,?,?,?)""", (kind, ref_id, label[:300], str(eid), uuid, n_attr, url, int(published), db.now_iso()))
    return {"event_id": eid, "uuid": uuid, "url": url, "attributes": n_attr, "published": published}

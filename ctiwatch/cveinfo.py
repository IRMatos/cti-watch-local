"""Referências de CVEs: divulgação original (advisory do fabricante/CNA), links de exploit e busca sob demanda.

Fontes:
- NVD API 2.0: referências com tags ("Vendor Advisory", "Exploit", "Patch"...) e o CNA (sourceIdentifier)
- CISA KEV: campo "notes", que traz o link do advisory do fabricante
- CVE.org (cveawg.mitre.org): reserva quando o NVD não responde ou ainda não tem a CVE
"""
import json
import re
from urllib.parse import urlparse

import httpx

from . import db, vendorguess

NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CVEORG = "https://cveawg.mitre.org/api/cve/{}"
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_URL_RE = re.compile(r"https?://[^\s;,<>\"]+")
_AGGREGATORS = ("nvd.nist.gov", "cve.org", "cve.mitre.org", "cisa.gov/known-exploited")
_EXPLOIT_HOSTS = ("exploit-db.com", "packetstormsecurity", "github.com/rapid7/metasploit", "seclists.org/fulldisclosure")


def _host(url: str) -> str:
    try:
        return urlparse(url).netloc.lower()
    except ValueError:
        return ""


def nvd_refs(cve: dict) -> list:
    out, seen = [], set()
    for r in cve.get("references", []) or []:
        url = (r.get("url") or "").strip()
        if url and url not in seen:
            seen.add(url)
            out.append({"url": url, "source": r.get("source", ""), "tags": r.get("tags") or []})
    return out


def pick_advisory(refs: list, cna: str = "") -> str:
    """Página onde a CVE foi divulgada: advisory do fabricante; senão a primeira referência do próprio CNA."""
    usable = [r for r in refs if not any(a in r["url"] for a in _AGGREGATORS)]
    for r in usable:
        if any(t.lower() in ("vendor advisory", "vendor-advisory") for t in r["tags"]):
            return r["url"]
    if cna:
        for r in usable:
            if r.get("source") == cna and not is_exploit(r):
                return r["url"]
    for r in usable:
        if not is_exploit(r):
            return r["url"]
    return ""


def is_exploit(r: dict) -> bool:
    return any(t.lower() == "exploit" for t in r.get("tags") or []) or any(h in r["url"] for h in _EXPLOIT_HOSTS)


def kev_advisory(notes: str) -> str:
    """O campo notes do KEV lista URLs separadas por ';' - a primeira que não é do NVD é o advisory."""
    for url in _URL_RE.findall(notes or ""):
        if not any(a in url for a in _AGGREGATORS):
            return url.rstrip(".)")
    return ""


def exploit_links(cve_id: str, refs: list) -> list:
    """Exploit-DB / Metasploit (tabela exploits) + referências marcadas como exploit no NVD."""
    out, seen = [], set()
    for e in db.rows("SELECT source, ref, title FROM exploits WHERE cve_id = ? ORDER BY source DESC", (cve_id,)):
        if e["source"] == "metasploit":
            url = f"https://github.com/rapid7/metasploit-framework/blob/master/modules/{e['ref']}.rb"
            out.append({"source": "Metasploit", "url": url, "title": e["title"] or e["ref"]})
        else:
            out.append({"source": "Exploit-DB", "url": e["ref"], "title": e["title"]})
        seen.add(out[-1]["url"])
    for r in refs:
        if is_exploit(r) and r["url"] not in seen:
            host = _host(r["url"]).replace("www.", "")
            label = "Exploit-DB" if "exploit-db.com" in host else "GitHub" if host == "github.com" else host
            out.append({"source": label, "url": r["url"], "title": "referência marcada como exploit no NVD"})
            seen.add(r["url"])
    return out


def exploitdb_search(cve_id: str) -> str:
    return "https://www.exploit-db.com/search?cve=" + cve_id.upper().removeprefix("CVE-")


# ------------------------------------------------------------------ busca sob demanda
def _from_cveorg(data: dict) -> dict:
    meta = data.get("cveMetadata", {})
    cna = data.get("containers", {}).get("cna", {})
    refs = [{"url": r["url"], "source": meta.get("assignerShortName", ""), "tags": r.get("tags") or []}
            for r in cna.get("references", []) if r.get("url")]
    desc = next((d["value"] for d in cna.get("descriptions", []) if d.get("lang", "").startswith("en")), "")
    score, sev, vector = None, "", ""
    for m in cna.get("metrics", []):
        for key in ("cvssV4_0", "cvssV3_1", "cvssV3_0"):
            if key in m:
                score, sev, vector = m[key].get("baseScore"), (m[key].get("baseSeverity") or "").upper(), m[key].get("vectorString", "")
                break
        if score is not None:
            break
    vendor = product = ""
    if cna.get("affected"):
        vendor, product = cna["affected"][0].get("vendor", ""), cna["affected"][0].get("product", "")
    return {"published": db.norm_date(meta.get("datePublished")), "modified": db.norm_date(meta.get("dateUpdated")),
            "cvss": score, "severity": sev, "vector": vector, "description": desc[:4000],
            "vendor": vendor if vendor.lower() != "n/a" else "", "product": product if product.lower() != "n/a" else "",
            "refs": refs, "cna": meta.get("assignerShortName", "")}


def fetch(cfg: dict, cve_id: str) -> str:
    """Busca a CVE no NVD (ou no CVE.org) e grava/atualiza na base. Retorna a fonte usada ou ''."""
    from .collectors import client
    from .collectors.nvd import _row

    key = cfg["collectors"]["nvd"].get("api_key")
    with client(cfg) as http:
        try:
            r = http.get(NVD, params={"cveId": cve_id}, headers={"apiKey": key} if key else {}, timeout=20)
            r.raise_for_status()
            vulns = r.json().get("vulnerabilities", [])
            if vulns:
                save_nvd([_row(vulns[0]["cve"])])
                return "NVD"
        except (httpx.HTTPError, ValueError):
            pass
        try:
            r = http.get(CVEORG.format(cve_id), timeout=20)
            if r.status_code == 200:
                d = _from_cveorg(r.json())
                save_nvd([(cve_id, d["published"], d["modified"], d["cvss"], d["severity"], d["vector"], d["description"],
                           d["vendor"], d["product"], 0, "", "", json.dumps(d["refs"]), pick_advisory(d["refs"], d["cna"]), d["cna"])])
                return "CVE.org"
        except (httpx.HTTPError, ValueError):
            pass
    return ""


def save_nvd(batch):
    """Grava linhas no formato de collectors.nvd._row."""
    with db.connect() as conn:
        conn.executemany(
            """INSERT INTO cves(cve_id,published,modified,cvss,severity,vector,description,vendor,product,kev,kev_date,cwe,
                                refs,advisory,cna)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(cve_id) DO UPDATE SET published=excluded.published, modified=excluded.modified,
               cvss=COALESCE(excluded.cvss, cves.cvss), severity=COALESCE(NULLIF(excluded.severity,''), cves.severity),
               vector=COALESCE(NULLIF(excluded.vector,''), cves.vector),
               description=COALESCE(NULLIF(excluded.description,''), cves.description),
               vendor=CASE WHEN excluded.vendor<>'' THEN excluded.vendor ELSE cves.vendor END,
               vendor_src=CASE WHEN excluded.vendor<>'' THEN '' ELSE cves.vendor_src END,
               product=CASE WHEN excluded.product<>'' THEN excluded.product ELSE cves.product END,
               kev=MAX(cves.kev, excluded.kev), cwe=COALESCE(NULLIF(excluded.cwe,''), cves.cwe),
               kev_date=COALESCE(NULLIF(cves.kev_date,''), excluded.kev_date),
               refs=excluded.refs, cna=COALESCE(NULLIF(excluded.cna,''), cves.cna),
               advisory=CASE WHEN excluded.advisory<>'' THEN excluded.advisory ELSE cves.advisory END""",
            batch,
        )
        vendorguess.infer(conn, [row[0] for row in batch])  # fabricante provisório enquanto o NVD não publica o CPE
        db.recompute_priority(conn)

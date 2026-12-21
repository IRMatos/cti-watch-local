"""CVEs recentes da API 2.0 do NVD (publicadas ou modificadas nos últimos N dias)."""
import json
import time
from datetime import datetime, timedelta, timezone

from .. import cveinfo, db

API = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def _metrics(cve):
    m = cve.get("metrics", {})
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        items = m.get(key) or []
        if not items:
            continue
        prim = next((i for i in items if i.get("type") == "Primary"), items[0])
        d = prim.get("cvssData", {})
        sev = d.get("baseSeverity") or prim.get("baseSeverity") or ""
        return d.get("baseScore"), sev.upper(), d.get("vectorString", "")
    return None, "", ""


def _vendor_product(cve):
    for conf in cve.get("configurations", []) or []:
        for node in conf.get("nodes", []):
            for match in node.get("cpeMatch", []):
                parts = match.get("criteria", "").split(":")
                if len(parts) > 5:
                    return parts[3].replace("_", " "), parts[4].replace("_", " ")
    return "", ""


def _cwe(cve):
    ids = []
    for w in cve.get("weaknesses", []) or []:
        for d in w.get("description", []):
            v = d.get("value", "")
            if v.startswith("CWE-") and v not in ids:
                ids.append(v)
    return ",".join(ids)


def _row(cve):
    score, sev, vector = _metrics(cve)
    desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    vendor, product = _vendor_product(cve)
    refs = cveinfo.nvd_refs(cve)
    cna = cve.get("sourceIdentifier", "")
    return (
        cve["id"], db.norm_date(cve.get("published")), db.norm_date(cve.get("lastModified")),
        score, sev, vector, desc[:4000], vendor, product,
        1 if cve.get("cisaExploitAdd") else 0, db.norm_date(cve.get("cisaExploitAdd")), _cwe(cve),
        json.dumps(refs[:60]), cveinfo.pick_advisory(refs, cna), cna,
    )


def run(cfg):
    from . import client

    c = cfg["collectors"]["nvd"]
    days = max(1, min(int(c.get("days", 7)), 119))
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=days)
    fmt = "%Y-%m-%dT%H:%M:%S.000Z"
    headers = {"apiKey": c["api_key"]} if c.get("api_key") else {}
    pause = 1 if c.get("api_key") else 6  # limites do NVD: 5 req/30s sem chave

    total, start_index, batch = None, 0, []
    with client(cfg) as http:
        while total is None or start_index < total:
            params = {
                "lastModStartDate": start.strftime(fmt), "lastModEndDate": end.strftime(fmt),
                "resultsPerPage": 2000, "startIndex": start_index,
            }
            r = http.get(API, params=params, headers=headers)
            if r.status_code in (403, 503):
                time.sleep(pause * 2)
                r = http.get(API, params=params, headers=headers)
            r.raise_for_status()
            data = r.json()
            total = data.get("totalResults", 0)
            vulns = data.get("vulnerabilities", [])
            for item in vulns:
                cve = item["cve"]
                if cve.get("vulnStatus") == "Rejected":
                    continue
                row = _row(cve)
                if (row[3] or 0) < float(c.get("min_cvss", 0) or 0):
                    continue
                batch.append(row)
            start_index += len(vulns) or 2000
            if start_index < total:
                time.sleep(pause)

        # completa aos poucos (respeitando o limite da API) CVSS/CWE de CVEs antigas do KEV e as referências
        # de CVEs coletadas antes de o painel guardá-las: primeiro as que têm alerta, depois KEV e prioridade
        backfilled = 0
        fetched = {row[0] for row in batch}
        missing = [r["cve_id"] for r in db.rows(
            "SELECT cve_id FROM cves WHERE kev = 1 AND cvss IS NULL AND modified IS NULL ORDER BY kev_date DESC LIMIT ?",
            (int(c.get("backfill_kev", 40)),))]
        missing += [r["cve_id"] for r in db.rows(
            """SELECT cve_id FROM cves WHERE refs IS NULL
               ORDER BY cve_id IN (SELECT item_id FROM alerts WHERE item_type = 'cves') DESC, kev DESC, priority DESC LIMIT ?""",
            (int(c.get("backfill_refs", 40)),)) if r["cve_id"] not in missing]
        missing = [m for m in missing if m not in fetched]
        for cve_id in missing:
            time.sleep(pause)
            try:
                r = http.get(API, params={"cveId": cve_id}, headers=headers)
                r.raise_for_status()
                for item in r.json().get("vulnerabilities", []):
                    batch.append(_row(item["cve"]))
                    backfilled += 1
            except Exception:
                break

    cveinfo.save_nvd(batch)
    return len(batch), f"{len(batch) - backfilled} CVEs modificadas nos últimos {days} dias; {backfilled} CVEs antigas completadas (CVSS/referências)"

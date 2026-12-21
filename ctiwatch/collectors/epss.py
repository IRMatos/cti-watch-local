"""Enriquecimento EPSS (FIRST.org) para CVEs recentes e do KEV."""
from .. import db

API = "https://api.first.org/data/v1/epss"


def run(cfg):
    from . import client

    ids = [r["cve_id"] for r in db.rows(
        """SELECT cve_id FROM cves WHERE published >= ? OR kev = 1
           ORDER BY kev DESC, (epss IS NULL) DESC, published DESC LIMIT 6000""",
        (db.ago_iso(days=30),),
    )]
    updated = 0
    with client(cfg) as http, db.connect() as conn:
        for i in range(0, len(ids), 100):
            chunk = ids[i:i + 100]
            r = http.get(API, params={"cve": ",".join(chunk), "limit": 100})
            r.raise_for_status()
            for d in r.json().get("data", []):
                conn.execute(
                    "UPDATE cves SET epss=?, epss_percentile=? WHERE cve_id=?",
                    (float(d["epss"]), float(d["percentile"]), d["cve"]),
                )
                updated += 1
    return updated, f"EPSS atualizado para {updated} CVEs"

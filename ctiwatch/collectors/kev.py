"""Catálogo CISA Known Exploited Vulnerabilities."""
from .. import cveinfo, db


def run(cfg):
    from . import client

    c = cfg["collectors"]["kev"]
    with client(cfg) as http:
        r = http.get(c["url"])
        r.raise_for_status()
        data = r.json()

    batch = []
    for v in data.get("vulnerabilities", []):
        batch.append((
            v["cveID"], db.norm_date(v.get("dateAdded")), v.get("shortDescription", ""),
            v.get("vendorProject", ""), v.get("product", ""),
            db.norm_date(v.get("dateAdded")), v.get("dueDate", ""), v.get("vulnerabilityName", ""),
            v.get("knownRansomwareCampaignUse", ""), cveinfo.kev_advisory(v.get("notes", "")),
        ))
    with db.connect() as conn:
        conn.executemany(
            """INSERT INTO cves(cve_id,published,description,vendor,product,kev,kev_date,kev_due,kev_name,ransomware_use,advisory)
               VALUES(?,?,?,?,?,1,?,?,?,?,?)
               ON CONFLICT(cve_id) DO UPDATE SET kev=1, kev_date=excluded.kev_date, kev_due=excluded.kev_due,
               kev_name=excluded.kev_name, ransomware_use=excluded.ransomware_use,
               vendor=CASE WHEN excluded.vendor <> '' AND (COALESCE(cves.vendor,'') = '' OR cves.vendor_src = 'inferido') THEN excluded.vendor ELSE cves.vendor END,
               product=COALESCE(NULLIF(cves.product,''), excluded.product),
               vendor_src=CASE WHEN excluded.vendor <> '' AND (COALESCE(cves.vendor,'') = '' OR cves.vendor_src = 'inferido') THEN '' ELSE cves.vendor_src END,
               description=COALESCE(NULLIF(cves.description,''), excluded.description),
               advisory=COALESCE(NULLIF(cves.advisory,''), NULLIF(excluded.advisory,''))""",
            batch,
        )
    return len(batch), f"Catálogo {data.get('catalogVersion', '?')}: {len(batch)} CVEs"

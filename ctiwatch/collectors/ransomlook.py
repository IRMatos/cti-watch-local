"""Vítimas recentes publicadas no RansomLook (segunda fonte de sites de vazamento).

Vítimas que também aparecem no ransomware.live são mescladas e marcadas "RL,RSL".
"""
import re

from .. import db

DOMAIN = re.compile(r"^(?:https?://)?(?:www\.)?([a-z0-9-]+(?:\.[a-z0-9-]+)+)/?$", re.I)


def run(cfg):
    from . import client

    c = cfg["collectors"]["ransomlook"]
    with client(cfg) as http:
        r = http.get(c["url"])
        r.raise_for_status()
        data = r.json()
    if not isinstance(data, list):
        raise RuntimeError("Formato inesperado do RansomLook")

    new = merged = 0
    with db.connect() as conn:
        for v in data:
            if v.get("private"):
                continue
            name = re.sub(r"(?i)\s*leak date:.*$", "", v.get("post_title") or "").strip()
            group = v.get("group_name") or ""
            if not name:
                continue
            key = db.victim_key(group, name)
            row = conn.execute("SELECT id, source FROM victims WHERE match_key = ?", (key,)).fetchone()
            if row:
                if "RSL" not in (row["source"] or ""):
                    conn.execute("UPDATE victims SET source = ? WHERE id = ?",
                                 (((row["source"] or "RL") + ",RSL").lstrip(","), row["id"]))
                    merged += 1
                continue
            m = DOMAIN.match(name)
            website = m.group(1).lower() if m else ""
            description = (v.get("description") or "")[:2000]
            link = v.get("link") or ""
            conn.execute(
                """INSERT OR IGNORE INTO victims(id,name,group_name,discovered,published,website,country,activity,
                                                 description,url,sector,match_key,source)
                   VALUES(?,?,?,?,?,?,?,'',?,?,?,?,'RSL')""",
                (db.hid("rsl", key), name, group, db.norm_date(v.get("discovered")), db.norm_date(v.get("discovered")),
                 website, db.country_guess(name, website), description,
                 ("https://www.ransomlook.io" + link) if link.startswith("/") else link,
                 db.sector_pt("", name, description, website), key),
            )
            new += 1
    return new + merged, f"{len(data)} posts lidos: {new} vítimas novas, {merged} confirmadas pelo ransomware.live"

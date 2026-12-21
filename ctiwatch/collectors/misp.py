"""Coletor MISP: eventos recentes e atributos (IP, domínio, URL, hash…) como IOCs locais."""
import json

from .. import db, misp
from .iocs import item

PAGE = 2000


def _response(data):
    """O restSearch devolve {"response": ...} ou a lista direto, conforme a versão do MISP."""
    return data.get("response", data) if isinstance(data, dict) else data


def run(cfg):
    c = misp.settings(cfg)
    days = int(c.get("days", 7))
    base = {"returnFormat": "json", "timestamp": f"{days}d"}
    if c.get("published_only"):
        base["published"] = True
    tags = [t.strip() for t in (c.get("tags") or []) if t.strip()]
    if tags:
        base["tags"] = tags
    max_attr = int(c.get("max_attributes", 20000))

    with misp.Session(cfg) as s:
        # eventos (só metadados)
        raw = _response(s.call("POST", "/events/restSearch", {**base, "metadata": True, "limit": 1000, "page": 1}))
        events = [e.get("Event", e) for e in (raw or [])]
        now = db.now_iso()
        with db.connect() as conn:
            conn.executemany(
                """INSERT INTO misp_events(uuid, event_id, info, date, threat_level, analysis, org, tags,
                                           attribute_count, published, timestamp, url, updated)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(uuid) DO UPDATE SET info=excluded.info, date=excluded.date, threat_level=excluded.threat_level,
                   analysis=excluded.analysis, org=excluded.org, tags=excluded.tags, attribute_count=excluded.attribute_count,
                   published=excluded.published, timestamp=excluded.timestamp, url=excluded.url, updated=excluded.updated""",
                [(e.get("uuid"), str(e.get("id")), e.get("info", ""), e.get("date", ""),
                  str(e.get("threat_level_id", "")), str(e.get("analysis", "")),
                  (e.get("Orgc") or e.get("Org") or {}).get("name", ""),
                  json.dumps(misp.tag_names(e), ensure_ascii=False), int(e.get("attribute_count") or 0),
                  int(bool(e.get("published"))), misp.epoch_iso(e.get("timestamp")), s.event_url(e.get("id")), now)
                 for e in events if e.get("uuid")],
            )

        # atributos -> IOCs
        query = {**base, "type": misp.PULL_TYPES, "includeEventTags": True, "includeEventUuid": True, "limit": PAGE}
        if c.get("to_ids_only", True):
            query["to_ids"] = True
        rows, page = [], 1
        while len(rows) < max_attr:
            data = _response(s.call("POST", "/attributes/restSearch", {**query, "page": page}))
            attrs = (data or {}).get("Attribute", []) if isinstance(data, dict) else []
            for a in attrs:
                ltype = misp.MISP_TO_LOCAL.get(a.get("type"))
                if not ltype or not a.get("value"):
                    continue
                ev = a.get("Event") or {}
                names = misp.tag_names(a)
                context = [f"evento {ev.get('id') or a.get('event_id')}: {ev.get('info', '')}".strip(": ")]
                context += [t for t in names if not t.startswith("misp-galaxy:")][:8]
                if a.get("comment"):
                    context.append(a["comment"])
                rows.append(item("MISP", misp.local_value(a["type"], a["value"]), ltype, misp.malware_from_tags(names),
                                 misp.epoch_iso(a.get("first_seen") or a.get("timestamp")),
                                 90 if a.get("to_ids") else 50, " | ".join(context)[:500],
                                 s.event_url(ev.get("id") or a.get("event_id"))))
            if len(attrs) < PAGE:
                break
            page += 1
        rows = rows[:max_attr]

    with db.connect() as conn:
        conn.executemany(
            """INSERT INTO iocs(id,ioc,type,malware,source,first_seen,confidence,tags,reference,last_seen)
               VALUES(?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(id) DO UPDATE SET last_seen=excluded.last_seen, tags=excluded.tags,
               reference=excluded.reference, confidence=excluded.confidence,
               malware=CASE WHEN excluded.malware<>'' THEN excluded.malware ELSE iocs.malware END""",
            [(*r, now) for r in rows],
        )
    filt = f", tags {', '.join(tags)}" if tags else ""
    return len(events) + len(rows), f"{len(events)} eventos e {len(rows)} atributos dos últimos {days} dias ({s.base}{filt})"

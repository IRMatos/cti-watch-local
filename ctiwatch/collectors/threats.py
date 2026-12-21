"""Diretório de ameaças: atores (APT), famílias de malware e grupos de ransomware.

Fontes:
- MISP Galaxy threat-actor   atores, país de origem, motivação, sinônimos, referências
- MISP Galaxy ransomware     famílias/grupos de ransomware
- MISP Galaxy malpedia       famílias de malware catalogadas no Malpedia
- MITRE ATT&CK Enterprise    grupos (Gxxxx) e técnicas usadas (Txxxx)
- Vítimas coletadas          grupos de ransomware ativos que não estão nas bases acima
"""
import json

from .. import db

GALAXY = "https://raw.githubusercontent.com/MISP/misp-galaxy/main/clusters/{}.json"
ATTACK = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"


def _motivation(*texts) -> str:
    t = " ".join(str(x) for x in texts if x).lower()
    if "espionage" in t:
        return "espionage"
    if "hacktiv" in t or "nationalist" in t:
        return "hacktivism"
    if "financ" in t or "crime" in t or "criminal" in t:
        return "financial"
    if "sabotage" in t or "destruct" in t:
        return "sabotage"
    return ""


class Directory:
    def __init__(self):
        self.items = {}   # id -> dict
        self.alias = {}   # (kind, token) -> id

    def add(self, kind, name, **fields):
        name = (name or "").strip()
        if not name:
            return None
        tok = db.norm_token(name)
        existing = self.alias.get((kind, tok))
        if existing:
            self.merge(existing, **fields)
            return existing
        tid = db.hid(kind, tok)
        self.items[tid] = {"id": tid, "name": name, "kind": kind, "country": "", "motivation": "",
                           "synonyms": [], "description": "", "refs": [], "mitre_id": "", "techniques": [],
                           "platform": "", "sources": [], "sectors": []}
        self.alias[(kind, tok)] = tid
        self.merge(tid, **fields)
        return tid

    def merge(self, tid, synonyms=(), refs=(), sources=(), techniques=(), sectors=(), **fields):
        it = self.items[tid]
        for k, v in fields.items():
            if v and not it.get(k):
                it[k] = v
        for s in synonyms:
            if s and s not in it["synonyms"] and s != it["name"]:
                it["synonyms"].append(s)
                self.alias.setdefault((it["kind"], db.norm_token(s)), tid)
        it["refs"] += [r for r in refs if r and r not in it["refs"]]
        it["sources"] += [s for s in sources if s not in it["sources"]]
        it["techniques"] += [t for t in techniques if t not in it["techniques"]]
        it["sectors"] += [s for s in sectors if s not in it["sectors"]]

    def find(self, kind, *names):
        for n in names:
            tid = self.alias.get((kind, db.norm_token(n)))
            if tid:
                return tid
        return None


def _as_list(v):
    if not v:
        return []
    return v if isinstance(v, list) else [v]


def _galaxy(http, name):
    r = http.get(GALAXY.format(name))
    r.raise_for_status()
    return r.json().get("values", [])


def run(cfg):
    from . import client

    src = cfg["collectors"]["threats"].get("sources", {})
    d = Directory()
    notes = []
    with client(cfg) as http:
        if src.get("misp_threat_actor", True):
            vals = _galaxy(http, "threat-actor")
            for v in vals:
                m = v.get("meta") or {}
                d.add("apt", v.get("value"), country=(m.get("country") or "").upper()[:2],
                      motivation=_motivation(m.get("cfr-type-of-incident"), m.get("motive"), v.get("description", "")[:400]),
                      description=v.get("description", ""), synonyms=m.get("synonyms") or [],
                      refs=m.get("refs") or [], sources=["MISP Galaxy"],
                      sectors=db.target_sectors(_as_list(m.get("cfr-target-category")) + _as_list(m.get("targeted-sector")),
                                                v.get("description", "")))
            notes.append(f"MISP threat-actor: {len(vals)}")
        if src.get("misp_ransomware", True):
            vals = _galaxy(http, "ransomware")
            for v in vals:
                m = v.get("meta") or {}
                d.add("ransomware", v.get("value"), motivation="financial", description=v.get("description", ""),
                      synonyms=m.get("synonyms") or [], refs=(m.get("refs") or []) + (m.get("links") or []),
                      sources=["MISP Galaxy"])
            notes.append(f"MISP ransomware: {len(vals)}")
        if src.get("malpedia", True):
            vals = _galaxy(http, "malpedia")
            for v in vals:
                m = v.get("meta") or {}
                refs = m.get("refs") or []
                platform = ""
                if refs and "/details/" in refs[0]:
                    platform = refs[0].split("/details/")[1].split(".")[0]
                d.add("malware", v.get("value"), description=v.get("description", ""), platform=platform,
                      synonyms=m.get("synonyms") or [], refs=refs, sources=["Malpedia"])
            notes.append(f"Malpedia: {len(vals)}")
        if src.get("mitre_attack", True):
            r = http.get(ATTACK)
            r.raise_for_status()
            objs = r.json()["objects"]
            by_id = {o["id"]: o for o in objs}
            ext = lambda o: next((e for e in o.get("external_references", []) if e.get("source_name") == "mitre-attack"), {})
            uses = {}
            for o in objs:
                if o.get("type") == "relationship" and o.get("relationship_type") == "uses" and not o.get("revoked"):
                    tgt = by_id.get(o["target_ref"])
                    if tgt and tgt.get("type") == "attack-pattern" and not tgt.get("x_mitre_deprecated"):
                        e = ext(tgt)
                        uses.setdefault(o["source_ref"], set()).add((e.get("external_id", ""), tgt.get("name", "")))
            groups = 0
            for o in objs:
                if o.get("type") != "intrusion-set" or o.get("revoked") or o.get("x_mitre_deprecated"):
                    continue
                e = ext(o)
                aliases = o.get("aliases") or []
                techs = [{"id": t[0], "name": t[1]} for t in sorted(uses.get(o["id"], set()))]
                tid = d.find("apt", o["name"], *aliases)
                fields = dict(mitre_id=e.get("external_id", ""), techniques=techs, synonyms=aliases,
                              refs=[e.get("url", "")], sources=["MITRE ATT&CK"],
                              motivation=_motivation(o.get("description", "")[:600]),
                              sectors=db.target_sectors(description=o.get("description", "")))
                if tid:
                    d.merge(tid, **fields)
                else:
                    d.add("apt", o["name"], description=o.get("description", ""), **fields)
                groups += 1
            notes.append(f"ATT&CK: {groups} grupos")

    # grupos de ransomware ativos vistos nas vítimas
    active = 0
    for r in db.rows("SELECT group_name FROM victims GROUP BY group_name"):
        g = r["group_name"]
        if g and not d.find("ransomware", g):
            d.add("ransomware", g, motivation="financial", sources=["Sites de vazamento"])
            active += 1
        elif g:
            d.merge(d.find("ransomware", g), sources=["Sites de vazamento"])
    notes.append(f"grupos só vistos em vazamentos: {active}")

    now = db.now_iso()
    with db.connect() as conn:
        conn.execute("DELETE FROM threats")
        conn.executemany(
            """INSERT OR REPLACE INTO threats(id,name,kind,country,motivation,synonyms,description,refs,mitre_id,
                                             techniques,platform,sources,updated,sectors) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            [(i["id"], i["name"], i["kind"], i["country"], i["motivation"], json.dumps(i["synonyms"], ensure_ascii=False),
              i["description"][:6000], json.dumps(i["refs"][:60]), i["mitre_id"], json.dumps(i["techniques"]),
              i["platform"], ", ".join(i["sources"]), now, json.dumps(i["sectors"], ensure_ascii=False))
             for i in d.items.values()],
        )
    return len(d.items), f"{len(d.items)} entidades | " + " | ".join(notes)

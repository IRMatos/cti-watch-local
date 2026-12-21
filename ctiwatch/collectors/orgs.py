"""Menções das organizações monitoradas na imprensa (Google News), em português e inglês.

Busca o nome (e os nomes alternativos) junto com termos de segurança: vazamento, ataque hacker, ransomware,
golpe, dados expostos, fora do ar… Só ficam as matérias cujo título cita a organização E um desses assuntos.
As matérias entram na tabela de notícias (feed "Google News · organizações"); a watchlist da organização
gera os alertas. O nome da organização é enviado ao Google na busca.
"""
import re
import time
from datetime import timezone
from email.utils import parsedate_to_datetime
from urllib.parse import quote_plus

import feedparser

from .. import db, orgs

FEED = "Google News · organizações"
QUERIES = [
    ("pt-BR", "BR", "BR:pt-419",
     '(vazamento OR "dados expostos" OR hacker OR ransomware OR ciberataque OR invasão OR phishing OR "site falso" OR '
     'vulnerabilidade OR malware OR "fora do ar" OR ANPD OR LGPD OR "golpe digital")'),
    ("en-US", "US", "US:en",
     '(breach OR "data leak" OR ransomware OR hacked OR cyberattack OR hackers OR phishing OR vulnerability OR malware OR outage)'),
]


def run(cfg):
    from . import client

    rows = db.rows("SELECT * FROM orgs WHERE enabled = 1 ORDER BY name")
    if not rows:
        return 0, "Nenhuma organização cadastrada (Organizações > + Adicionar)"
    c = cfg["collectors"].get("orgs", {})
    first_days = int(c.get("first_days", 30))
    batch, notes = [], []
    from ..watchlist import group_stories, news_keys, same_story, story_key, story_tokens
    seen = set()  # a mesma matéria vem em pt-BR e en-US (traduzida pelo Google) ou de vários veículos com o mesmo título
    for n in db.rows("SELECT title, summary, published FROM news WHERE feed = ? AND published >= ?", (FEED, db.ago_iso(days=45))):
        seen |= news_keys(n["title"], n["summary"], n["published"])
    with client(cfg) as http:
        for o in rows:
            names = [o["name"], *orgs._split(o["aliases"])]
            ignore = set().union(*(story_tokens(x) for x in names))
            rx = orgs._rx(names + orgs._split(o["domains"], r"[,\s]+"))
            window = f"{first_days}d" if not o.get("news_checked") else "3d"
            found, failed, cands = 0, False, []
            oldest = db.ago_iso(days=(first_days if not o.get("news_checked") else 3) + 1)
            for hl, gl, ceid, topics in QUERIES:
                q = "(" + " OR ".join(f'"{n}"' for n in names) + f") {topics} when:{window}"
                url = f"https://news.google.com/rss/search?q={quote_plus(q)}&hl={hl}&gl={gl}&ceid={ceid}"
                try:
                    r = http.get(url, timeout=30)
                    r.raise_for_status()
                except Exception as exc:
                    notes.append(f"{o['name']} ({hl}): {exc.__class__.__name__}")
                    failed = True
                    continue
                for e in feedparser.parse(r.content).entries:
                    title = re.sub(r"\s+-\s+[^-]+$", "", e.get("title", "")).strip()
                    if not rx or not rx.search(title) or orgs.classify(title) == "Outras menções" or orgs.excluded(o, title):
                        continue
                    try:
                        pub = parsedate_to_datetime(e.get("published")).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
                    except (TypeError, ValueError):
                        pub = db.now_iso()
                    if pub < oldest:
                        continue  # o Google News às vezes ignora o "when:" e devolve matérias de anos atrás
                    src = (e.get("source") or {}).get("title", "")
                    link = e.get("link", "")
                    summary = f"Fonte: {src} · Organização monitorada: {o['name']}"
                    keys = news_keys(title, summary, pub)
                    if keys & seen:
                        continue
                    seen |= keys
                    cands.append({"id": db.hid(link or title), "title": title, "link": link, "published": pub,
                                  "summary": summary, "feed": FEED})
                time.sleep(1)
            # mesma notícia em vários veículos: fica uma (veículo preferido) e só se ainda não houver outra na base
            known = [story_key(n, ignore, orgs.classify) for n in db.rows(
                "SELECT title, published FROM news WHERE feed = ? AND summary LIKE ? AND published >= ?",
                (FEED, f"%Organização monitorada: {o['name']}", db.ago_iso(days=45)))]
            for n in group_stories(cands, names, orgs.classify):
                k = story_key(n, ignore, orgs.classify)
                if any(same_story(k, x) for x in known):
                    continue
                known.append(k)
                summary = n["summary"]
                if n["also"]:  # os outros veículos que publicaram o mesmo fato ficam registrados na escolhida
                    summary = summary.replace(" · Organização monitorada:",
                                              f" · Também em: {', '.join(n['also'][:8])} · Organização monitorada:")
                batch.append((n["id"], FEED, n["title"], n["link"], n["published"], summary))
                found += 1
            if not failed:  # com erro, a próxima rodada repete a janela longa
                db.execute("UPDATE orgs SET news_checked = ? WHERE id = ?", (db.now_iso(), o["id"]))
            notes.append(f"{o['name']}: {found}")
    with db.connect() as conn:
        cur = conn.executemany("INSERT OR IGNORE INTO news(id, feed, title, link, published, summary) VALUES(?,?,?,?,?,?)",
                               batch)
        new = cur.rowcount
    return len(batch), f"{new} menções novas · " + " | ".join(notes)

"""Notícias de segurança a partir de feeds RSS/Atom configuráveis."""
import html
import re
from datetime import datetime, timezone

import feedparser

from .. import db

_TAGS = re.compile(r"<[^>]+>")


def _clean(text, limit=600):
    text = html.unescape(_TAGS.sub(" ", text or ""))
    return re.sub(r"\s+", " ", text).strip()[:limit]


def _date(entry):
    for key in ("published_parsed", "updated_parsed"):
        t = entry.get(key)
        if t:
            return datetime(*t[:6], tzinfo=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    return db.now_iso()


def run(cfg):
    from . import client

    c = cfg["collectors"]["news"]
    limit = int(c.get("max_items_per_feed", 50))
    total, errors, batch = 0, [], []
    with client(cfg) as http:
        for feed in c.get("feeds", []):
            if not feed.get("enabled", True) or not feed.get("url"):
                continue
            try:
                r = http.get(feed["url"])
                r.raise_for_status()
                parsed = feedparser.parse(r.content)
                for e in parsed.entries[:limit]:
                    link = e.get("link", "")
                    title = _clean(e.get("title", ""), 400)
                    if not title:
                        continue
                    batch.append((db.hid(link or title), feed["name"], title, link, _date(e),
                                  _clean(e.get("summary", ""))))
                    total += 1
            except Exception as exc:  # um feed com problema não derruba os outros
                errors.append(f"{feed['name']}: {exc.__class__.__name__}")
    with db.connect() as conn:
        conn.executemany(
            "INSERT OR IGNORE INTO news(id,feed,title,link,published,summary) VALUES(?,?,?,?,?,?)", batch
        )
    msg = f"{total} itens lidos"
    if errors:
        msg += " | falhas: " + "; ".join(errors)
    return total, msg

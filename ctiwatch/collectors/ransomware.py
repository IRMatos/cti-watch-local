"""Vítimas publicadas em sites de vazamento, via datasets públicos do ransomware.live.

O ransomware.live permite baixar cada arquivo uma vez a cada 30 min por IP e responde
429 + Retry-After quando o limite é excedido. Por isso o coletor:
  1. usa os arquivos por ano (<ano>-victims.json), bem menores que o histórico completo;
  2. guarda até quando cada arquivo está bloqueado e não o requisita antes disso
     (insistir durante o bloqueio pode renovar a janela);
  3. se algum arquivo anual estiver bloqueado ou falhar, tenta o arquivo completo.
"""
import json
import time
from datetime import datetime, timezone

from .. import db

BASE = "https://data.ransomware.live/"
FULL = BASE + "victims.json"


class RateLimited(Exception):
    pass


def _blocked_until(url: str) -> float:
    row = db.one("SELECT v FROM kv WHERE k = ?", ("ratelimit:" + url,))
    return float(row["v"]) if row else 0.0


def _block(url: str, seconds: float):
    db.execute("INSERT INTO kv(k, v) VALUES(?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
               ("ratelimit:" + url, str(time.time() + seconds)))


def _fetch(http, url: str):
    wait = _blocked_until(url) - time.time()
    if wait > 0:
        raise RateLimited(f"{url.rsplit('/', 1)[-1]} bloqueado por mais {int(wait // 60) + 1} min")
    r = http.get(url)
    if r.status_code == 429 or "rate_limited" in r.text[:200]:
        try:
            retry = float(r.headers.get("Retry-After") or json.loads(r.text).get("retry_after") or 1800)
        except (ValueError, AttributeError):
            retry = 1800
        _block(url, retry + 60)
        raise RateLimited(f"{url.rsplit('/', 1)[-1]}: limite de taxa (Retry-After {int(retry)} s)")
    r.raise_for_status()
    _block(url, 31 * 60)  # o próprio download consome a cota dos próximos 30 min
    data = r.json()
    if isinstance(data, dict):
        data = data.get("victims") or data.get("data")
        if not isinstance(data, list):
            raise RuntimeError(f"Formato inesperado em {url}")
    return data


CACHE = db.DATA_DIR / "cache"


def _cache_path(url: str):
    return CACHE / ("ransomware_" + url.rsplit("/", 1)[-1])


def _load(http, url: str):
    """Baixa o arquivo; se o site estiver bloqueando, usa a última cópia salva em data/cache."""
    try:
        data = _fetch(http, url)
        CACHE.mkdir(parents=True, exist_ok=True)
        _cache_path(url).write_text(json.dumps(data), encoding="utf-8")
        return data, "baixado"
    except RateLimited as exc:
        cached = _cache_path(url)
        if cached.exists():
            return json.loads(cached.read_text(encoding="utf-8")), f"cache ({exc})"
        raise


def _files(c: dict, cutoff: str):
    custom = (c.get("url") or "").strip()
    if custom and custom != FULL:
        return [custom]
    this_year = datetime.now(timezone.utc).year
    return [f"{BASE}{y}-victims.json" for y in range(int(cutoff[:4]), this_year + 1)]


def run(cfg):
    from . import client

    c = cfg["collectors"]["ransomware"]
    days = c.get("days", 90)
    cutoff = db.ago_iso(days=days)
    data, used, errors = [], [], []
    with client(cfg) as http:
        for url in _files(c, cutoff):
            try:
                part, how = _load(http, url)
                data += part
                used.append(f"{url.rsplit('/', 1)[-1]} [{how}]")
            except Exception as exc:
                errors.append(str(exc))
        if not used:  # nenhum arquivo anual disponível: tenta o histórico completo
            try:
                data, how = _load(http, FULL)
                used.append(f"victims.json [{how}]")
            except Exception as exc:
                errors.append(str(exc))
    if not used:
        raise RuntimeError("ransomware.live indisponível: " + " | ".join(errors))

    batch = []
    for v in data:
        disc = db.norm_date(v.get("discovered") or v.get("published"))
        if not disc or disc < cutoff:
            continue
        name = v.get("post_title") or v.get("victim") or ""
        group = v.get("group_name") or v.get("group") or ""
        activity = v.get("activity") or ""
        website = v.get("website") or v.get("domain") or ""
        description = (v.get("description") or "")[:2000]
        batch.append((
            db.hid(group, name),
            name, group, disc, db.norm_date(v.get("published")),
            website,
            (v.get("country") or "").upper() or db.country_guess(name, website),
            activity,
            description,
            v.get("post_url") or v.get("url") or "",
            db.sector_pt(activity, name, description, website), db.victim_key(group, name),
        ))
    save_victims(batch)
    msg = f"{len(batch)} vítimas nos últimos {days} dias ({', '.join(used)})"
    if errors:
        msg += " | falhas: " + "; ".join(errors)
    return len(batch), msg


def save_victims(batch):
    """Grava vítimas do ransomware.live, absorvendo registros que só existiam no RansomLook."""
    with db.connect() as conn:
        for b in batch:
            key = b[-1]
            rsl = conn.execute("SELECT id FROM victims WHERE match_key = ? AND source = 'RSL'", (key,)).fetchall()
            source = "RL,RSL" if rsl else None
            for r in rsl:
                conn.execute("DELETE FROM victims WHERE id = ?", (r["id"],))
                conn.execute("UPDATE OR IGNORE alerts SET item_id = ? WHERE item_type = 'victims' AND item_id = ?", (b[0], r["id"]))
            conn.execute(
                """INSERT INTO victims(id,name,group_name,discovered,published,website,country,activity,description,url,
                                       sector,match_key,source)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,COALESCE(?, 'RL'))
                   ON CONFLICT(id) DO UPDATE SET website=excluded.website, country=excluded.country,
                   activity=excluded.activity, description=excluded.description, url=excluded.url,
                   sector=excluded.sector, match_key=excluded.match_key,
                   source=CASE WHEN ? IS NOT NULL THEN 'RL,RSL' ELSE victims.source END""",
                (*b, source, source),
            )

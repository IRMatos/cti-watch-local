"""Watchlist: termos monitorados que geram alertas quando aparecem nos dados coletados.

Sintaxe do termo:
- alternativas separadas por |       ex.: "Trend Micro|Apex One"
- cada alternativa é buscada como palavra inteira (ESET não casa com "reset")
- "=nome" casa exatamente com o fabricante da CVE (nome no CPE do NVD), ex.: "=trendmicro"

Opções por termo:
- cve_scope (filtro de CVEs, do mais amplo ao mais estrito):
  "all" todas · "relevant" KEV, exploit, CVSS >= 7 ou alta/crítica · "critical" KEV, exploit ou crítica (CVSS >= 9)
  · "exploited" só KEV ou exploit público. Fabricantes com muito volume (Microsoft, Google, Linux) pedem os estritos.
- since: só itens com data a partir daí (evita uma enxurrada de alertas antigos ao cadastrar)
- news_scope "security": notícias só contam se forem de TI/segurança (classificação de orgs.classify); usado nas
  organizações monitoradas, para "Caixa" ou "ADP" não alertarem por qualquer matéria
- news_scope "victim": além disso, só quando a organização é o alvo (orgs.victim_news): a Polícia Federal investigando
  um ataque ou a Fortinet publicando uma falha do produto não contam
"""
import re
from datetime import datetime
import unicodedata

from . import db, notify

# tipo -> (tabela, coluna id, coluna título, coluna data, colunas pesquisadas)
TARGETS = {
    "victims": ("victims", "id", "name || ' [' || group_name || ']'", "discovered",
                ["name", "website", "group_name", "description", "activity"]),
    "cves": ("cves", "cve_id", "cve_id || ' - ' || COALESCE(vendor,'') || ' ' || COALESCE(product,'')", "published",
             ["cve_id", "vendor", "product", "description", "kev_name"]),
    "news": ("news", "id", "title", "published", ["title", "summary"]),
    "iocs": ("iocs", "id", "ioc || ' (' || COALESCE(malware,'') || ')'", "first_seen",
             ["ioc", "malware", "tags"]),
}

CATEGORIES = ["any", *TARGETS.keys()]
RELEVANT_CVE = "(kev = 1 OR exploit_status <> 'none' OR cvss >= 7 OR severity IN ('HIGH','CRITICAL'))"
CVE_SCOPES = {
    "all": None,
    "relevant": RELEVANT_CVE,
    "critical": "(kev = 1 OR exploit_status <> 'none' OR cvss >= 9 OR severity = 'CRITICAL')",
    "exploited": "(kev = 1 OR exploit_status <> 'none')",
}


def scope_of(v) -> str:
    return v if v in CVE_SCOPES else "all"


def parse_term(term: str):
    """Separa as alternativas em texto livre e fabricantes exatos (=nome)."""
    words, vendors = [], []
    for alt in (term or "").split("|"):
        alt = alt.strip()
        if alt.startswith("="):
            if alt[1:].strip():
                vendors.append(alt[1:].strip().lower())
        elif len(alt) >= 2:
            words.append(alt)
    return words, vendors


def word_regex(words):
    if not words:
        return None
    return re.compile(r"(?<![A-Za-z0-9])(?:" + "|".join(re.escape(w) for w in words) + r")(?![A-Za-z0-9])", re.I)


def label_of(w: dict) -> str:
    if w.get("label"):
        return w["label"]
    words, vendors = parse_term(w["term"])
    return (words or vendors or [w["term"]])[0]


def _matches(conn, w: dict, kind: str):
    table, idcol, titlecol, datecol, cols = TARGETS[kind]
    words, vendors = parse_term(w["term"])
    if kind != "cves":
        vendors = []
    if not words and not vendors:
        return []
    ors, params = [], []
    for word in words:  # pré-filtro rápido no SQLite; a palavra inteira é conferida depois
        ors += [f"{c} LIKE ? COLLATE NOCASE" for c in cols]
        params += [f"%{word}%"] * len(cols)
    for v in vendors:
        ors.append("LOWER(vendor) = ?")
        params.append(v)
    where = "(" + " OR ".join(ors) + ")"
    if kind == "cves" and CVE_SCOPES.get(w.get("cve_scope") or "all"):
        where += " AND " + CVE_SCOPES[w["cve_scope"]]
    if w.get("since"):
        where += f" AND {datecol} >= ?"
        params.append(w["since"])
    sel = ", ".join(f"{c} AS c{i}" for i, c in enumerate(cols))
    rows = conn.execute(
        f"SELECT {idcol} AS iid, {titlecol} AS title, {datecol} AS d, {sel}"
        + (", vendor AS v" if kind == "cves" else "") + f" FROM {table} WHERE {where}", params).fetchall()
    rx = word_regex(words)
    org = w.get("news_scope") in ("security", "victim")  # watch de organização monitorada: regras do relatório dela
    if org:
        from .orgs import _host, _on_platform, classify, excluded, victim_news  # import tardio: orgs importa este módulo
        platform = any(_on_platform(x) for x in words if "." in x)
        org_row = conn.execute("SELECT name, aliases, exclude FROM orgs WHERE watch_id = ?", (w["id"],)).fetchone()
        org_row = {"name": org_row[0], "aliases": org_row[1], "exclude": org_row[2]} if org_row else {}
    out = []
    for r in rows:
        if org and kind == "news" and classify(f"{r['c0'] or ''} {(r['c1'] or '')[:200]}") == "Outras menções":
            continue  # só notícia de TI/segurança
        if org and kind == "news" and excluded(org_row, r["c0"] or ""):
            continue  # exclusões da organização (o nome aqui é um lugar, time, homônimo)
        if org and kind == "news" and w["news_scope"] == "victim" and not (rx and victim_news(r["c0"] or "", rx)):
            continue  # só quando a organização é o alvo
        if org and kind == "victims":
            # vítima = nome ou site da organização; citação na descrição só para quem não é plataforma ("segundo o
            # LinkedIn…"); site "linkedin.com/company/x" é a página da vítima, não o LinkedIn
            site = str(r["c1"] or "")
            if _on_platform(_host(site)) and "/" in re.sub(r"^[a-z]+://", "", site.lower()).strip("/"):
                site = ""
            if rx and (rx.search(str(r["c0"] or "")) or rx.search(site)):
                out.append(r)
            elif rx and not platform and rx.search(str(r["c3"] or "")):
                # citada na descrição de outra vítima (cliente, fornecedor, parceiro): o título deixa claro que não é
                # a organização que está no site de vazamento
                d = dict(r)
                d["title"] = f"Risco de terceiro: {d['title']} cita a organização"
                out.append(d)
            continue
        if kind == "cves" and vendors and (r["v"] or "").lower() in vendors:
            out.append(r)
        elif rx and any(rx.search(str(r[f"c{i}"] or "")) for i in range(len(cols))):
            out.append(r)
    return out


def news_keys(title: str, summary: str = "", published: str = "") -> set:
    """Chaves de duplicata de uma notícia: o título normalizado e, no Google News, a fonte + o horário de publicação
    (o Google News devolve a mesma matéria traduzida para o português e para o inglês, com títulos diferentes)."""
    t = unicodedata.normalize("NFKD", (title or "").lower()).encode("ascii", "ignore").decode()
    t = re.sub(r"\s+[-|–]\s+[^-|–]{2,40}$", "", t)  # " - Nome do site" no fim
    keys = {"t:" + re.sub(r"[^a-z0-9]+", " ", t).strip()}
    m = re.match(r"Fonte: (.+?) · ", summary or "")
    if m and published:
        keys.add(f"s:{m.group(1).lower()}|{published[:16]}")
    return keys


# ----------------------------------------------------------------- mesma notícia em vários veículos
# Vários sites publicam o mesmo fato com títulos diferentes ("PF faz operação contra hackers que atacaram Caixa, Itaú,
# Bradesco e BV" / "PF caça hackers que fizeram ataques coordenados aos bancos…"). Duas matérias são a mesma notícia se
# saíram com até 3 dias de diferença e dividem boa parte das palavras significativas do título. Fica uma só, do
# veículo preferido: imprensa de referência e especializada primeiro; empate fica com a publicação mais antiga.
_STOP = set("""a o os as um uma uns umas de da do das dos em no na nos nas por pela pelo pelas pelos para pra com sem sob
sobre entre ate apos ante e ou mas que se ao aos ja nao sim mais menos muito como quando onde qual quais quem seu sua
seus suas ele ela eles elas isso isto esse essa este esta hoje ontem nesta neste nessa nesse diz dizem afirma segundo
apos sao foi foram ser sera tem ter teve ha vai vao pode podem the of and or to in on at for from by with as is are was
were be been has have had its it this that after over new says said will how why what who""".split())
PREFERRED_SOURCES = [  # ordem de preferência (parte do nome do veículo, sem acento e minúsculo)
    "g1", "folha", "estadao", "o globo", "valor", "uol", "cnn brasil", "exame", "infomoney", "agencia brasil", "poder360",
    "metropoles", "band", "r7", "terra", "veja", "istoe", "correio braziliense", "estado de minas",
    "tecmundo", "olhar digital", "canaltech", "ciso advisor", "convergencia digital", "tecnoblog", "baguete", "tele.sintese",
    "the record", "bleepingcomputer", "securityweek", "the hacker news", "dark reading", "krebs", "cyberscoop",
    "reuters", "associated press", "bloomberg", "techcrunch", "the register", "bbc", "the verge", "wired",
    "cnn", "nbc", "cbs", "abc news", "the guardian", "the independent", "new york times", "washington post", "forbes",
    "newsweek", "yahoo", "zdnet", "ars technica", "engadget", "infosecurity", "sc media", "help net security",
]
# por último: redes sociais e agregadores (post não é matéria) e sites sem nome de veículo (só o domínio)
_LOW_SOURCES = {"x", "twitter", "facebook", "instagram", "youtube", "linkedin", "tiktok", "reddit", "threads", "bluesky",
                "medium", "substack", "msn", "telegram", "quora"}


def _fold(s: str) -> str:
    return unicodedata.normalize("NFKD", (s or "").lower()).encode("ascii", "ignore").decode()


def story_tokens(title: str) -> set:
    t = re.sub(r"\s+[-|–]\s+[^-|–]{2,40}$", "", _fold(title))
    # radical curto: "hackers"/"hacker", "atacaram"/"ataques"/"atacar" caem no mesmo token
    return {w[:5] for w in re.findall(r"[a-z0-9]+", t) if (len(w) >= 3 or w.isdigit() or w in ("pf", "bv", "bb"))
            and w not in _STOP}


def same_story(a: dict, b: dict) -> bool:
    """a e b: {"tokens", "published", "category"}. Os tokens já vêm sem o nome da organização (está em todas)."""
    try:
        gap = abs((datetime.fromisoformat((a["published"] or "")[:19]) -
                   datetime.fromisoformat((b["published"] or "")[:19])).total_seconds())
    except ValueError:
        return False
    if gap > 3 * 86400:
        return False
    if a.get("category") == b.get("category") == "Indisponibilidade de sistemas" and gap <= 36 * 3600:
        return True  # queda do mesmo serviço em até 36 h é o mesmo incidente, por mais que os títulos variem
    ta, tb = a["tokens"], b["tokens"]
    if len(ta) < 2 or len(tb) < 2:
        return False
    common = len(ta & tb)
    return common >= 2 and common / min(len(ta), len(tb)) >= 0.5 and common / len(ta | tb) >= 0.25


def news_source(n: dict) -> str:
    m = re.match(r"Fonte: (.+?) · ", n.get("summary") or "")
    return m.group(1) if m else (n.get("feed") or "")


def source_rank(src: str) -> int:
    f = _fold(src).strip()
    if f in _LOW_SOURCES or not f:
        return len(PREFERRED_SOURCES) + 100
    rank = next((i for i, p in enumerate(PREFERRED_SOURCES) if re.search(r"(?<![a-z])" + re.escape(p) + r"(?![a-z])", f)), None)
    if rank is not None:
        return rank
    return len(PREFERRED_SOURCES) + (50 if re.search(r"^www\.|\.(?:com|br|net|org|tv|id|info)\b", f) else 0)


def story_key(n: dict, ignore=frozenset(), classify=None) -> dict:
    return {"tokens": story_tokens(n.get("title")) - ignore, "published": n.get("published"),
            "category": n.get("category") or (classify(n.get("title") or "") if classify else None)}


def group_stories(items: list, names=(), classify=None) -> list:
    """Agrupa as notícias (dicts com title, summary/feed, published) pela mesma notícia. Devolve uma por grupo, a do
    veículo preferido, com "also" = os outros veículos que publicaram. names: nomes da organização (saem da
    comparação); classify: função de categoria (ativa a regra de incidente de indisponibilidade)."""
    ignore = set().union(*(story_tokens(n) for n in names)) if names else set()
    ordered = sorted(items, key=lambda n: (source_rank(news_source(n)), n.get("published") or ""))
    kept = []
    for n in ordered:
        n = dict(n)
        n["_s"] = story_key(n, ignore, classify)
        k = next((k for k in kept if same_story(k["_s"], n["_s"])), None)
        if k is None:
            m = re.search(r"· Também em: (.+?) · ", n.get("summary") or "")
            n["also"] = [x.strip() for x in m.group(1).split(",")] if m else []
            kept.append(n)
        elif news_source(n) not in k["also"] and news_source(n) != news_source(k):
            k["also"].append(news_source(n))
    for k in kept:
        k.pop("_s", None)
    return sorted(kept, key=lambda n: n.get("published") or "", reverse=True)


def scan(cfg: dict, send_notifications: bool = True, watch_id: int | None = None, watch_ids=None) -> int:
    """Procura correspondências e cria alertas novos. Retorna quantos alertas foram criados."""
    sql = "SELECT * FROM watchlist WHERE enabled = 1"
    params = []
    ids = list(watch_ids or []) + ([watch_id] if watch_id is not None else [])
    if ids:
        sql += f" AND id IN ({','.join('?' * len(ids))})"
        params = ids
    watches = db.rows(sql, params)
    created, pending = [], []
    now = db.now_iso()
    # 1) só leitura: acha as correspondências de todos os termos. Nada de INSERT aqui: o primeiro INSERT abre a
    #    transação de escrita e seguraria o banco durante toda a varredura (os coletores ficavam em "database is locked")
    with db.connect() as conn:
        existing = {(r[0], r[1], r[2]) for r in conn.execute("SELECT watch_id, item_type, item_id FROM alerts")}
        for w in watches:
            if not (w["term"] or "").strip():
                continue
            label = label_of(w)
            cats = (w["category"] or "any").split(",")  # uma categoria ou várias ("victims,news")
            for kind in TARGETS:
                if "any" not in cats and kind not in cats:
                    continue
                seen, stories = set(), []  # notícia repetida: mesmo título, mesma matéria traduzida ou o mesmo fato
                found = _matches(conn, w, kind)
                if kind == "news":
                    from .orgs import classify  # import tardio: orgs importa este módulo
                    ignore = set().union(*(story_tokens(x) for x in parse_term(w["term"])[0] if "." not in x))
                    for n in conn.execute("SELECT n.title, n.summary, n.published FROM alerts a JOIN news n ON n.id = a.item_id "
                                          "WHERE a.watch_id = ? AND a.item_type = 'news' AND n.published >= ?",
                                          (w["id"], db.ago_iso(days=45))).fetchall():
                        seen |= news_keys(n[0], n[1], n[2])
                        stories.append(story_key({"title": n[0], "published": n[2]}, ignore, classify))
                    # veículo preferido primeiro: é ele que vira o alerta quando o mesmo fato chega junto de vários sites
                    found = sorted(found, key=lambda f: (source_rank(news_source({"summary": f["c1"], "feed": ""})), f["d"] or ""))
                for f in found:
                    if kind == "news":
                        keys = news_keys(f["c0"], f["c1"], f["d"])
                        k = story_key({"title": f["c0"], "published": f["d"]}, ignore, classify)
                        if keys & seen or any(same_story(k, x) for x in stories):
                            continue
                        seen |= keys
                        stories.append(k)
                    if (w["id"], kind, f["iid"]) not in existing:
                        existing.add((w["id"], kind, f["iid"]))
                        pending.append((w["id"], label, kind, f["iid"], f["title"], f["d"], now))
    # 2) escrita curta, só com o que é novo
    if pending:
        with db.connect() as conn:
            for p in pending:
                cur = conn.execute("""INSERT OR IGNORE INTO alerts(watch_id,term,item_type,item_id,title,item_date,created)
                                      VALUES(?,?,?,?,?,?,?)""", p)
                if cur.rowcount:
                    created.append({"term": p[1], "type": p[2], "title": p[4], "date": p[5]})
    if created and send_notifications:
        notify.send_alerts(cfg, created)
    return len(created)

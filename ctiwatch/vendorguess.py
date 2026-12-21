"""Fabricante provisório para CVEs que o NVD ainda não classificou (sem CPE).

O NVD leva de dias a semanas para associar a CVE a um produto (CPE). Até lá o campo fabricante fica vazio, e o
filtro por fabricante e os termos "=fabricante" da watchlist não acham a CVE. Aqui o fabricante é deduzido com o que
a própria base já sabe, em duas etapas:

1. Quem publicou a CVE (CNA): CNAs de fabricante (secure@microsoft.com, psirt@adobe.com, hirt@hitachi.co.jp…) quase
   sempre publicam CVEs dos próprios produtos. O mapa CNA -> fabricante é aprendido das CVEs que já têm CPE e só vale
   quando um fabricante domina as CVEs daquele CNA. CNAs genéricos (MITRE, GitHub, VulDB, VulnCheck) ficam de fora sozinhos.
2. A descrição: o primeiro nome de fabricante ou de produto conhecido no começo do texto ("GeoServer is…",
   "Missing authentication in Ivanti Virtual Traffic Manager…"). Nomes e produtos também vêm da própria base.

O valor fica marcado como provisório (vendor_src = 'inferido') e é substituído quando o NVD publicar o CPE.
"""
import logging
import re
from collections import Counter, defaultdict

log = logging.getLogger("ctiwatch.vendorguess")
VERSION = "2"  # mude para refazer a dedução em toda a base na próxima inicialização

CNA_MIN, CNA_SHARE = 10, 0.7          # CVEs com CPE do CNA e participação mínima do fabricante dominante
VENDOR_MIN, PRODUCT_MIN, PRODUCT_SHARE = 15, 8, 0.9
MIN_EVIDENCE, MIN_PRECISION = 3, 0.6  # nome que erra em mais de 40% das CVEs conhecidas é descartado
HEAD = 200                             # só o começo da descrição: o produto afetado costuma vir primeiro
STOP = set("""
server client manager management portal plugin plugins theme themes module modules system systems security network
networks cloud desktop mobile router firmware office edge access word teams exchange connect gateway platform service
services application applications framework library data database studio suite enterprise center centre control monitor
agent console dashboard editor viewer reader player browser kernel driver drivers camera printer storage backup email
mail chat store shop forms form calendar gallery image images video media files file upload login admin user users
search analytics contact payment payments booking events event slider popup social share blocks builder elements
widget widgets table tables maps map notes time point project projects school hospital online simple smart easy
advanced ultimate premium basic free plus open http https remote local multiple certain versions version before
through prior affected vulnerability issue allows attacker attackers default directory content contents manager
toolkit tools tool utility utilities software hardware device devices component components package packages api apis
core common general unknown generic sdk web site sites page pages app apps lite light express standard professional
community commerce order orders product products report reports school ticket tickets support help chatbot assistant
""".split())
WP = re.compile(r"\b(?:for|in) wordpress\b|\bwordpress (?:plugin|theme)\b|\bplugin for\b", re.I)
TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+_/-]*")


def norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (s or "").lower())


def build_index(conn):
    """Aprende os mapas CNA -> fabricante e nome -> fabricante das CVEs que já têm CPE (fabricante não inferido)."""
    rows = conn.execute("""SELECT cna, vendor, product, description FROM cves
                           WHERE vendor <> '' AND vendor IS NOT NULL AND COALESCE(vendor_src, '') = ''""").fetchall()
    by_cna, vendors, products = defaultdict(Counter), Counter(), defaultdict(Counter)
    for cna, vendor, product, _ in rows:
        v = vendor.strip()
        if v.lower() != v:          # nomes do KEV ("Microsoft") têm outro formato; o CPE é minúsculo
            continue
        vendors[v] += 1
        if cna:
            by_cna[cna][v] += 1
        if product:
            products[product.strip()][v] += 1
    cna_map = {}
    for cna, c in by_cna.items():
        total = sum(c.values())
        v, n = c.most_common(1)[0]
        if (total >= CNA_MIN and n / total >= CNA_SHARE) or (total >= 5 and n / total >= 0.95):  # CNA pequeno, mas de um só fabricante
            cna_map[cna] = v
    names = {}
    for p, c in products.items():
        v, n = c.most_common(1)[0]
        k = norm(p)
        if sum(c.values()) >= PRODUCT_MIN and n / sum(c.values()) >= PRODUCT_SHARE and len(k) >= 5 and k not in STOP:
            names[k] = v
    for v, n in vendors.items():  # nome de fabricante vence nome de produto
        k = norm(v)
        if n >= VENDOR_MIN and len(k) >= 4 and k not in STOP:
            names[k] = v
    # autoavaliação: nas CVEs que o CNA não resolve, um nome que mais erra do que acerta sai do índice
    # (ex.: "scripting", de "cross-site scripting", é produto da Oracle; "linux" e "python" costumam ser só a plataforma)
    score = defaultdict(lambda: [0, 0])
    for cna, vendor, _, desc in rows:
        if vendor.lower() != vendor or cna_map.get(cna or ""):
            continue
        k = _first_key(desc, names)
        if k:
            score[k][0] += 1
            score[k][1] += names[k] == vendor
    for k, (n, ok) in score.items():
        if n >= MIN_EVIDENCE and ok / n < MIN_PRECISION:
            del names[k]
    return {"cna": cna_map, "names": names}


def _first_key(desc: str, names: dict) -> str:
    """Primeiro nome conhecido no começo da descrição (a sequência mais longa, de 3 palavras a 1, em cada posição)."""
    head = (desc or "")[:HEAD]
    if not head or WP.search(head):  # plugin de WordPress: o fabricante no CPE é o autor do plugin, não dá para deduzir
        return ""
    toks = [t.strip("./-_+") for t in TOKEN.findall(head)]
    for i in range(len(toks)):
        for size in (3, 2, 1):
            if i + size <= len(toks):
                k = norm(" ".join(toks[i:i + size]))
                if k in names:
                    return k
    return ""


def from_description(desc: str, names: dict) -> str:
    k = _first_key(desc, names)
    return names[k] if k else ""


def guess(cna: str, desc: str, idx: dict) -> str:
    return idx["cna"].get(cna or "") or from_description(desc, idx["names"])


def infer(conn, ids=None) -> int:
    """Preenche fabricante provisório nas CVEs sem fabricante (todas, ou só as de `ids`). Retorna quantas preencheu."""
    idx = build_index(conn)
    sql = "SELECT cve_id, cna, description FROM cves WHERE (vendor = '' OR vendor IS NULL)"
    params = []
    if ids is not None:
        ids = list(ids)
        if not ids:
            return 0
        rows = []
        for i in range(0, len(ids), 900):
            chunk = ids[i:i + 900]
            rows += conn.execute(sql + f" AND cve_id IN ({','.join('?' * len(chunk))})", chunk).fetchall()
    else:
        rows = conn.execute(sql, params).fetchall()
    upd = [(v, r[0]) for r in rows if (v := guess(r[1], r[2], idx))]
    conn.executemany("UPDATE cves SET vendor = ?, vendor_src = 'inferido' WHERE cve_id = ?", upd)
    return len(upd)


def backfill_once(cfg):
    """Na primeira inicialização com esta versão: deduz o fabricante de todas as CVEs sem CPE e gera, sem notificar,
    os alertas da watchlist que dependiam do fabricante ("=fabricante")."""
    from . import db, watchlist
    with db.connect() as conn:
        row = conn.execute("SELECT v FROM kv WHERE k = 'vendor_guess'").fetchone()
        if row and row[0] == VERSION:
            return
        n = infer(conn)
        conn.execute("INSERT INTO kv(k, v) VALUES('vendor_guess', ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v", (VERSION,))
    ids = [w["id"] for w in db.rows("SELECT id, term FROM watchlist WHERE enabled = 1 AND category IN ('cves', 'any')")
           if "=" in (w["term"] or "")]
    alerts = watchlist.scan(cfg, send_notifications=False, watch_ids=ids) if ids else 0
    log.info("fabricante provisório deduzido para %s CVEs; %s alerta(s) novos da watchlist", n, alerts)

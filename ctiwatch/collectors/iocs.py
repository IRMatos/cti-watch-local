"""Indicadores de comprometimento de várias fontes públicas.

Livres (sem chave):
- Feodo Tracker (abuse.ch)      C2 de botnets bancárias
- C2IntelFeeds (drb-ra)         C2 de Cobalt Strike e outras ferramentas, por IP:porta e domínio
- DShield / SANS ISC            IPs que mais atacam a rede de honeypots/sensores do ISC
- blocklist.de                  IPs que atacaram servidores (força bruta, SSH, e-mail…)
- CINS Army                     IPs com pior reputação na rede de sensores da Sentinel IPS
- Emerging Threats              IPs comprometidos conhecidos
- Spamhaus DROP                 redes sequestradas ou controladas por criminosos
- TweetFeed                     IoCs que pesquisadores publicam no X (#phishing, #malware, #C2…), com link do post
- ViriBack C2 Tracker           painéis de C2 identificados (URL, IP, família)
Enriquecimento:
- Tor Project                   lista de nós de saída Tor (marca IPs dos IoCs; não vira IoC)
Com Auth-Key gratuita do abuse.ch (https://auth.abuse.ch/):
- ThreatFox, URLhaus, MalwareBazaar
"""
import json
import re

from .. import db

FEODO = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"
THREATFOX = "https://threatfox-api.abuse.ch/api/v1/"
URLHAUS = "https://urlhaus-api.abuse.ch/v1/urls/recent/"
BAZAAR = "https://mb-api.abuse.ch/api/v1/"
C2INTEL = "https://raw.githubusercontent.com/drb-ra/C2IntelFeeds/master/feeds/"
DSHIELD = "https://isc.sans.edu/api/sources/attacks/500?json"
BLOCKLIST_DE = "https://lists.blocklist.de/lists/all.txt"
CINS = "https://cinsscore.com/list/ci-badguys.txt"
ET_COMPROMISED = "https://rules.emergingthreats.net/blockrules/compromised-ips.txt"
SPAMHAUS_DROP = "https://www.spamhaus.org/drop/drop_v4.json"
TWEETFEED = "https://raw.githubusercontent.com/0xDanielLopez/TweetFeed/master/{period}.csv"
VIRIBACK = "https://tracker.viriback.com/dump.php"
TOR_EXITS = "https://check.torproject.org/torbulkexitlist"

TYPE_MAP = {"md5_hash": "hash_md5", "sha256_hash": "hash_sha256", "sha1_hash": "hash_sha1",
            "md5": "hash_md5", "sha256": "hash_sha256", "sha1": "hash_sha1"}
IP_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


def item(source, ioc, type_, malware="", first_seen="", confidence=None, tags="", reference=""):
    return (db.hid(source, ioc), ioc, TYPE_MAP.get(type_, type_), malware or "", source,
            first_seen or db.now_iso(), confidence, tags, reference)


def _lines(http, url, limit):
    r = http.get(url)
    r.raise_for_status()
    out = []
    for line in r.text.splitlines():
        line = line.strip()
        if line and not line.startswith("#") and IP_RE.match(line):
            out.append(line)
            if len(out) >= limit:
                break
    return out


def _tool(label: str) -> str:
    label = re.sub(r"^Possible\s+", "", label or "", flags=re.I)
    label = re.sub(r"\s+(C2\s+)?(Fronted\s+)?(IP|Domain)$", "", label, flags=re.I)
    label = re.sub(r"\s+C2$", "", label, flags=re.I)
    return {"Cobaltstrike": "Cobalt Strike"}.get(label, label)


# ---------------------------------------------------------------- fontes livres
def feodo(http, **_):
    r = http.get(FEODO)
    r.raise_for_status()
    return [item("Feodo Tracker", f"{i['ip_address']}:{i.get('port', '')}", "ip:port", i.get("malware", ""),
                 db.norm_date(i.get("first_seen")), 100,
                 f"C2, {i.get('country', '')}, {i.get('as_name', '')}, status={i.get('status', '')}",
                 "https://feodotracker.abuse.ch/browse/host/" + i["ip_address"]) for i in r.json()]


def c2intel(http, **_):
    out = []
    r = http.get(C2INTEL + "IPPortC2s-30day.csv")
    r.raise_for_status()
    for line in r.text.splitlines()[1:]:
        parts = line.split(",")
        if len(parts) >= 3:
            out.append(item("C2IntelFeeds", f"{parts[0]}:{parts[1]}", "ip:port", _tool(parts[2]),
                            confidence=75, tags="C2", reference="https://github.com/drb-ra/C2IntelFeeds"))
    r = http.get(C2INTEL + "domainC2s-30day-filter-abused.csv")
    r.raise_for_status()
    for line in r.text.splitlines()[1:]:
        parts = line.split(",")
        if len(parts) >= 2:
            out.append(item("C2IntelFeeds", parts[0], "domain", _tool(parts[1]), confidence=75, tags="C2",
                            reference="https://github.com/drb-ra/C2IntelFeeds"))
    return out


def dshield(http, **_):
    r = http.get(DSHIELD)
    r.raise_for_status()
    return [item("DShield (SANS ISC)", i["ip"], "ip", "", db.norm_date(i.get("firstseen")), 80,
                 f"honeypot, scanner, ataques={i.get('attacks')}, últimos={i.get('lastseen')}",
                 f"https://isc.sans.edu/ipinfo/{i['ip']}") for i in r.json() if i.get("ip")]


def blocklist_de(http, limit, **_):
    return [item("blocklist.de", ip, "ip", "", confidence=60, tags="força bruta, ataques a serviços",
                 reference=f"https://www.blocklist.de/en/view.html?ip={ip}") for ip in _lines(http, BLOCKLIST_DE, limit)]


def cins(http, limit, **_):
    return [item("CINS Army", ip, "ip", "", confidence=70, tags="reputação ruim, scanner",
                 reference="https://cinsscore.com/") for ip in _lines(http, CINS, limit)]


def et_compromised(http, limit, **_):
    return [item("Emerging Threats", ip, "ip", "", confidence=70, tags="host comprometido",
                 reference="https://rules.emergingthreats.net/") for ip in _lines(http, ET_COMPROMISED, limit)]


def spamhaus_drop(http, **_):
    r = http.get(SPAMHAUS_DROP)
    r.raise_for_status()
    out = []
    for line in r.text.splitlines():
        try:
            d = json.loads(line)
        except json.JSONDecodeError:
            continue
        if d.get("cidr"):
            out.append(item("Spamhaus DROP", d["cidr"], "cidr", "", confidence=95,
                            tags=f"rede criminosa, {d.get('rir', '')}, {d.get('sblid', '')}",
                            reference="https://www.spamhaus.org/drop/"))
    return out


# hashtags genéricas do TweetFeed (o resto costuma ser a família: #Vidar, #AgentTesla…)
TWEET_GENERIC = {"phishing", "malware", "scam", "cryptoscam", "ioc", "iocs", "c2", "botnet", "opendir", "apt",
                 "android", "infostealer", "stealer", "rat", "maldoc", "threatintel", "cybersecurity", "fakecaptcha",
                 "clickfix", "magecart", "ransomware", "loader", "spam", "honeypot"}


def tweetfeed_rows(text):
    """CSV do TweetFeed: data, autor, tipo, valor, hashtags, link do post (sem cabeçalho)."""
    import csv
    out = []
    for r in csv.reader(text.splitlines()):
        if len(r) < 6 or not r[3].strip():
            continue
        date, user, type_, value, tags, link = (x.strip() for x in r[:6])
        words = [t.lstrip("#") for t in tags.split() if t.startswith("#")]
        family = next((w for w in words if w.lower() not in TWEET_GENERIC), "")
        out.append(item("TweetFeed", value, type_, family, db.norm_date(date), 60,
                        f"{tags} · por @{user}".strip(" ·"), link))
    return out


def tweetfeed(http, **_):
    r = http.get(TWEETFEED.format(period="week"))
    r.raise_for_status()
    return tweetfeed_rows(r.text)


def viriback_rows(text, cutoff=""):
    import csv
    out = []
    for x in csv.DictReader(text.splitlines()):
        url, ip = (x.get("URL") or "").strip(), (x.get("IP") or "").strip()
        d = (x.get("FirstSeen") or "").strip()  # dd-mm-aaaa
        fs = f"{d[6:10]}-{d[3:5]}-{d[0:2]}T00:00:00" if re.match(r"^\d{2}-\d{2}-\d{4}$", d) else ""
        if not url or (cutoff and fs and fs < cutoff):
            continue
        out.append(item("ViriBack C2 Tracker", url, "url", x.get("Family", ""), fs, 85,
                        f"painel de C2{', IP ' + ip if ip else ''}",
                        f"https://tracker.viriback.com/index.php?q={ip or url}"))
    return out


def viriback(http, days, **_):
    r = http.get(VIRIBACK)
    r.raise_for_status()
    # o dump traz o histórico inteiro; na coleta normal só entram os de até 30 dias
    return viriback_rows(r.text, db.ago_iso(days=max(days, 30)))


def tor_exits(http):
    """Atualiza a lista de saídas Tor (tabela tor_exits) e devolve quantos IPs tem."""
    r = http.get(TOR_EXITS)
    r.raise_for_status()
    ips = sorted({l.strip() for l in r.text.splitlines() if IP_RE.match(l.strip())})
    if not ips:
        raise RuntimeError("lista vazia")
    now = db.now_iso()
    with db.connect() as conn:
        conn.execute("DELETE FROM tor_exits")
        conn.executemany("INSERT INTO tor_exits(ip, updated) VALUES(?, ?)", [(ip, now) for ip in ips])
    return len(ips)


# ---------------------------------------------------------------- abuse.ch com chave
def threatfox(http, key, days, **_):
    r = http.post(THREATFOX, json={"query": "get_iocs", "days": min(days, 7)}, headers={"Auth-Key": key})
    r.raise_for_status()
    data = r.json()
    if data.get("query_status") not in ("ok", "no_result"):
        raise RuntimeError(f"ThreatFox: {data.get('query_status')}")
    return [item("ThreatFox", i.get("ioc", ""), i.get("ioc_type", ""), i.get("malware_printable", ""),
                 db.norm_date(i.get("first_seen")), i.get("confidence_level"), ", ".join(i.get("tags") or []),
                 f"https://threatfox.abuse.ch/ioc/{i.get('id')}/") for i in data.get("data") or []]


def urlhaus(http, key, **_):
    r = http.get(URLHAUS, headers={"Auth-Key": key})
    r.raise_for_status()
    return [item("URLhaus", i.get("url", ""), "url", i.get("threat", ""), db.norm_date(i.get("date_added")), None,
                 ", ".join(i.get("tags") or []), i.get("urlhaus_reference", "")) for i in r.json().get("urls") or []]


def malwarebazaar(http, key, **_):
    r = http.post(BAZAAR, data={"query": "get_recent", "selector": "time"}, headers={"Auth-Key": key})
    r.raise_for_status()
    data = r.json()
    if data.get("query_status") not in ("ok", "no_results"):
        raise RuntimeError(f"MalwareBazaar: {data.get('query_status')}")
    return [item("MalwareBazaar", i["sha256_hash"], "hash_sha256", i.get("signature") or "",
                 db.norm_date(i.get("first_seen")), None,
                 ", ".join([i.get("file_type") or "", *(i.get("tags") or [])]).strip(", "),
                 f"https://bazaar.abuse.ch/sample/{i['sha256_hash']}/") for i in data.get("data") or []]


FREE = {"feodo": feodo, "c2intel": c2intel, "dshield": dshield, "blocklist_de": blocklist_de,
        "cins": cins, "et_compromised": et_compromised, "spamhaus_drop": spamhaus_drop,
        "tweetfeed": tweetfeed, "viriback": viriback}
KEYED = {"threatfox": threatfox, "urlhaus": urlhaus, "malwarebazaar": malwarebazaar}


def run(cfg):
    from . import client

    c = cfg["collectors"]["iocs"]
    src = c.get("sources", {})
    key = (c.get("abusech_auth_key") or "").strip()
    kwargs = {"key": key, "days": int(c.get("days", 3)), "limit": int(c.get("max_per_source", 20000))}
    jobs = {n: f for n, f in FREE.items() if src.get(n, True)}
    if key:
        jobs.update({n: f for n, f in KEYED.items() if src.get(n, True)})
    notes = [] if key else ["ThreatFox/URLhaus/MalwareBazaar exigem Auth-Key do abuse.ch"]
    now = db.now_iso()
    total = 0
    with client(cfg) as http:
        for name, fn in jobs.items():
            try:
                items = fn(http, **kwargs)
            except Exception as exc:
                notes.append(f"{name}: erro {exc.__class__.__name__}")
                continue
            with db.connect() as conn:
                conn.executemany(
                    """INSERT INTO iocs(id,ioc,type,malware,source,first_seen,confidence,tags,reference,last_seen)
                       VALUES(?,?,?,?,?,?,?,?,?,?)
                       ON CONFLICT(id) DO UPDATE SET last_seen=excluded.last_seen, tags=excluded.tags,
                       malware=CASE WHEN excluded.malware<>'' THEN excluded.malware ELSE iocs.malware END""",
                    [(*i, now) for i in items],
                )
            total += len(items)
            notes.append(f"{name}: {len(items)}")
        if src.get("tor_exits", True):
            try:
                notes.append(f"saídas Tor: {tor_exits(http)}")
            except Exception as exc:
                notes.append(f"tor_exits: erro {exc.__class__.__name__}")
    return total, " | ".join(notes)

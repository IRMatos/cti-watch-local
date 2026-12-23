"""Banco SQLite e utilitários de data."""
import hashlib
import re
import sqlite3
from datetime import datetime, timedelta, timezone

from .config import DATA_DIR

DB_PATH = DATA_DIR / "ctiwatch.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS victims (
    id TEXT PRIMARY KEY,
    name TEXT, group_name TEXT, discovered TEXT, published TEXT,
    website TEXT, country TEXT, activity TEXT, description TEXT, url TEXT
);
CREATE INDEX IF NOT EXISTS ix_victims_disc ON victims(discovered);
CREATE INDEX IF NOT EXISTS ix_victims_group ON victims(group_name);

CREATE TABLE IF NOT EXISTS cves (
    cve_id TEXT PRIMARY KEY,
    published TEXT, modified TEXT,
    cvss REAL, severity TEXT, vector TEXT,
    description TEXT, vendor TEXT, product TEXT,
    kev INTEGER DEFAULT 0, kev_date TEXT, kev_due TEXT, kev_name TEXT,
    ransomware_use TEXT, epss REAL, epss_percentile REAL
);
CREATE INDEX IF NOT EXISTS ix_cves_pub ON cves(published);
CREATE INDEX IF NOT EXISTS ix_cves_kev ON cves(kev_date);

CREATE TABLE IF NOT EXISTS news (
    id TEXT PRIMARY KEY,
    feed TEXT, title TEXT, link TEXT, published TEXT, summary TEXT
);
CREATE INDEX IF NOT EXISTS ix_news_pub ON news(published);

CREATE TABLE IF NOT EXISTS iocs (
    id TEXT PRIMARY KEY,
    ioc TEXT, type TEXT, malware TEXT, source TEXT,
    first_seen TEXT, confidence INTEGER, tags TEXT, reference TEXT
);
CREATE INDEX IF NOT EXISTS ix_iocs_seen ON iocs(first_seen);

CREATE TABLE IF NOT EXISTS watchlist (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    term TEXT NOT NULL, category TEXT DEFAULT 'any',
    enabled INTEGER DEFAULT 1, created TEXT
);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    watch_id INTEGER, term TEXT, item_type TEXT, item_id TEXT,
    title TEXT, item_date TEXT, created TEXT, read INTEGER DEFAULT 0,
    UNIQUE(watch_id, item_type, item_id)
);

CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT);

CREATE TABLE IF NOT EXISTS threats (
    id TEXT PRIMARY KEY,
    name TEXT, kind TEXT, country TEXT, motivation TEXT,
    synonyms TEXT, description TEXT, refs TEXT,
    mitre_id TEXT, techniques TEXT, platform TEXT,
    sources TEXT, updated TEXT
);
CREATE INDEX IF NOT EXISTS ix_threats_kind ON threats(kind);
CREATE INDEX IF NOT EXISTS ix_threats_name ON threats(name COLLATE NOCASE);

CREATE TABLE IF NOT EXISTS exploits (
    cve_id TEXT, source TEXT, ref TEXT, title TEXT,
    PRIMARY KEY (cve_id, source, ref)
);

CREATE TABLE IF NOT EXISTS misp_events (
    uuid TEXT PRIMARY KEY, event_id TEXT, info TEXT, date TEXT, threat_level TEXT, analysis TEXT,
    org TEXT, tags TEXT, attribute_count INTEGER, published INTEGER, timestamp TEXT, url TEXT, updated TEXT
);
CREATE INDEX IF NOT EXISTS ix_misp_events_ts ON misp_events(timestamp);

CREATE TABLE IF NOT EXISTS misp_pushes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT, item_id TEXT, label TEXT, event_id TEXT, event_uuid TEXT,
    attributes INTEGER, url TEXT, published INTEGER, created TEXT
);
CREATE INDEX IF NOT EXISTS ix_misp_pushes_item ON misp_pushes(kind, item_id);

CREATE TABLE IF NOT EXISTS tor_exits (ip TEXT PRIMARY KEY, updated TEXT);

-- organizações monitoradas (setor > empresa)
CREATE TABLE IF NOT EXISTS orgs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL, sector TEXT, country TEXT, aliases TEXT, domains TEXT, notes TEXT,
    infostealers INTEGER DEFAULT 1, enabled INTEGER DEFAULT 1, watch_id INTEGER, news_checked TEXT, created TEXT
);

CREATE TABLE IF NOT EXISTS infostealer_checks (
    domain TEXT, checked TEXT, total INTEGER, employees INTEGER, users INTEGER, third_parties INTEGER,
    last_employee TEXT, last_user TEXT, data TEXT,
    PRIMARY KEY (domain, checked)
);

-- monitor de status de serviços (páginas de status, teste de conexão, relatos na imprensa, IODA)
CREATE TABLE IF NOT EXISTS status_services (
    id TEXT PRIMARY KEY, name TEXT, grp TEXT, statuspage TEXT, components TEXT, feed TEXT, probe TEXT,
    news TEXT, extra TEXT, enabled INTEGER DEFAULT 1, custom INTEGER DEFAULT 0, sort INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS status_state (
    service_id TEXT PRIMARY KEY, level INTEGER, label TEXT, summary TEXT, signals TEXT,
    latency_ms INTEGER, checked TEXT, changed TEXT, news_checked TEXT
);
CREATE TABLE IF NOT EXISTS status_history (
    service_id TEXT, ts TEXT, level INTEGER, latency_ms INTEGER, PRIMARY KEY (service_id, ts)
);
CREATE TABLE IF NOT EXISTS status_reports (
    id TEXT PRIMARY KEY, service_id TEXT, title TEXT, link TEXT, source TEXT, published TEXT
);
CREATE INDEX IF NOT EXISTS ix_status_reports ON status_reports(service_id, published);

CREATE TABLE IF NOT EXISTS collector_runs (
    name TEXT PRIMARY KEY,
    last_run TEXT, last_status TEXT, last_message TEXT,
    items INTEGER, duration REAL
);
"""


def connect() -> sqlite3.Connection:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(DB_PATH, timeout=120, check_same_thread=False)  # vários coletores escrevem ao mesmo tempo
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("PRAGMA busy_timeout=120000")
    return c


# colunas acrescentadas depois da primeira versão (migração automática)
MIGRATIONS = {
    "victims": [("source", "TEXT DEFAULT 'RL'"), ("sector", "TEXT"), ("match_key", "TEXT")],
    "cves": [("cwe", "TEXT"), ("exploit_status", "TEXT DEFAULT 'none'"), ("priority", "INTEGER"), ("action", "TEXT"),
             ("refs", "TEXT"), ("advisory", "TEXT"), ("cna", "TEXT"), ("vendor_src", "TEXT DEFAULT ''")],
    "iocs": [("last_seen", "TEXT")],
    "collector_runs": [("last_ok", "TEXT")],
    "threats": [("sectors", "TEXT DEFAULT '[]'")],
    "orgs": [("news_mode", "TEXT DEFAULT 'it'"), ("exclude", "TEXT DEFAULT ''"),
             ("featured", "INTEGER DEFAULT 0"), ("logo", "TEXT DEFAULT ''")],
    "watchlist": [("label", "TEXT"), ("grp", "TEXT"), ("cve_scope", "TEXT DEFAULT 'all'"), ("since", "TEXT"),
                  ("news_scope", "TEXT DEFAULT 'all'")],
}


def init():
    with connect() as c:
        c.executescript(SCHEMA)
        for table, cols in MIGRATIONS.items():
            have = {r[1] for r in c.execute(f"PRAGMA table_info({table})")}
            for col, decl in cols:
                if col not in have:
                    c.execute(f"ALTER TABLE {table} ADD COLUMN {col} {decl}")
        c.execute("CREATE INDEX IF NOT EXISTS ix_victims_key ON victims(match_key)")
        c.execute("CREATE INDEX IF NOT EXISTS ix_victims_sector ON victims(sector, country)")
        c.execute("CREATE INDEX IF NOT EXISTS ix_cves_prio ON cves(priority)")
        c.execute("CREATE INDEX IF NOT EXISTS ix_iocs_last ON iocs(last_seen)")
        # preenche campos derivados de linhas antigas
        ver = c.execute("SELECT v FROM kv WHERE k = 'sector_rules'").fetchone()
        everything = not ver or ver[0] != SECTOR_RULES_VERSION  # regras mudaram: reclassifica tudo
        sql = "SELECT id, name, group_name, activity, description, website FROM victims"
        if not everything:
            sql += " WHERE match_key IS NULL OR sector IS NULL"
        c.executemany("UPDATE victims SET match_key=?, sector=? WHERE id=?", [
            (victim_key(r["group_name"], r["name"]),
             sector_pt(r["activity"], r["name"], r["description"], r["website"]), r["id"])
            for r in c.execute(sql).fetchall()])
        c.execute("INSERT INTO kv(k, v) VALUES('sector_rules', ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
                  (SECTOR_RULES_VERSION,))
        c.execute("UPDATE iocs SET last_seen = first_seen WHERE last_seen IS NULL")
        # vítimas sem país na fonte: deduz pelo domínio ou pelo nome (as que o ransomware.live completa depois são sobrescritas)
        c.executemany("UPDATE victims SET country = ? WHERE id = ?", [
            (g, r["id"]) for r in c.execute("SELECT id, name, website FROM victims WHERE country = '' OR country IS NULL")
            if (g := country_guess(r["name"], r["website"]))])


# --------------------------------------------------------------- normalizações
def norm_token(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (s or "").lower())


def victim_key(group: str, name: str) -> str:
    """Chave para reconhecer a mesma vítima vinda de fontes diferentes."""
    name = re.sub(r"(?i)\s*leak date:.*$", "", name or "")
    name = re.sub(r"(?i)^(https?://)?(www\.)?", "", name.strip())
    return norm_token(group) + "|" + norm_token(name)


# --------------------------------------------------------------- país deduzido (vítimas sem país na fonte)
_GENERIC_TLD = {"com", "org", "net", "info", "biz", "io", "co", "ai", "tv", "me", "cc", "ly", "gg", "app", "dev",
                "xyz", "online", "site", "store", "shop", "tech", "group", "global", "int", "eu", "asia", "travel"}
_TLD_FIX = {"uk": "GB", "gov": "US", "mil": "US", "edu": "US", "su": "RU"}
_COUNTRY_NAMES = {
    "BR": "brazil|brasil", "US": "united states|usa", "GB": "united kingdom|england|scotland|wales",
    "CA": "canada", "MX": "mexico|méxico", "AR": "argentina", "CL": "chile", "CO": "colombia|colômbia",
    "PE": "peru", "PT": "portugal", "ES": "spain|españa|espanha", "FR": "france|frança", "DE": "germany|deutschland|alemanha",
    "IT": "italy|italia|itália", "NL": "netherlands|holland|holanda", "BE": "belgium|bélgica|belgique", "CH": "switzerland|suíça",
    "AT": "austria|áustria", "SE": "sweden|suécia", "NO": "norway|noruega", "DK": "denmark|dinamarca", "FI": "finland|finlândia",
    "PL": "poland|polônia", "CZ": "czech republic|czechia", "IE": "ireland|irlanda", "GR": "greece|grécia",
    "TR": "turkey|türkiye|turquia", "IL": "israel", "AE": "united arab emirates|uae|dubai|abu dhabi", "SA": "saudi arabia",
    "QA": "qatar", "KW": "kuwait", "EG": "egypt|egito", "ZA": "south africa|áfrica do sul", "NG": "nigeria",
    "KE": "kenya", "MA": "morocco|marrocos", "IN": "india|índia", "PK": "pakistan", "CN": "china", "HK": "hong kong",
    "TW": "taiwan", "JP": "japan|japão", "KR": "south korea|korea|coreia", "SG": "singapore|singapura",
    "MY": "malaysia|malásia", "TH": "thailand|tailândia", "ID": "indonesia|indonésia", "PH": "philippines|filipinas",
    "VN": "vietnam|vietnã", "AU": "australia|austrália", "NZ": "new zealand|nova zelândia", "RU": "russia|rússia",
    "UA": "ukraine|ucrânia", "RO": "romania|romênia", "HU": "hungary|hungria",
}
_US_STATES = ("alabama|alaska|arizona|arkansas|california|colorado|connecticut|delaware|florida|hawaii|idaho|illinois|"
              "indiana|iowa|kansas|kentucky|louisiana|maine|maryland|massachusetts|michigan|minnesota|mississippi|"
              "missouri|montana|nebraska|nevada|new hampshire|new jersey|new mexico|new york|north carolina|"
              "north dakota|ohio|oklahoma|oregon|pennsylvania|rhode island|south carolina|south dakota|tennessee|"
              "texas|utah|vermont|virginia|west virginia|wisconsin|wyoming")
_NAME_RX = [(cc, re.compile(r"(?<![\w-])(" + rx + r")(?![\w-])", re.I)) for cc, rx in _COUNTRY_NAMES.items()]
_STATE_RX = re.compile(r"(?<![\w-])(" + _US_STATES + r")(?![\w-])", re.I)
_TLD_RX = re.compile(r"(?:[a-z0-9*-]+\.)+([a-z]{2,})(?![\w.-])", re.I)


def country_guess(name: str, website: str = "") -> str:
    """País pela terminação do domínio (.br, .co.uk, .ae…) ou pelo nome do país/estado americano no nome da vítima."""
    for text in (website or "", name or ""):
        for tld in _TLD_RX.findall(text.lower()):
            if tld in _TLD_FIX:
                return _TLD_FIX[tld]
            if len(tld) == 2 and tld not in _GENERIC_TLD:
                return tld.upper()
    for cc, rx in _NAME_RX:
        if rx.search(name or ""):
            return cc
    if _STATE_RX.search(name or ""):
        return "US"
    return ""


SECTORS = [
    "Saúde", "Finanças", "Governo", "Educação", "Tecnologia", "Energia", "Indústria", "Varejo",
    "Telecomunicações", "Transporte", "Construção", "Jurídico", "Mídia", "Hotelaria e turismo",
    "Imobiliário", "Serviços profissionais", "Agronegócio", "Terceiro setor", "Outros", "Não informado",
]
SECTOR_RULES_VERSION = "2"

# taxonomia do ransomware.live (campo "activity") -> setor
_ACTIVITY_MAP = {
    "manufacturing": "Indústria", "professional services": "Serviços profissionais",
    "business services": "Serviços profissionais", "technology": "Tecnologia", "healthcare": "Saúde",
    "retail & e-commerce": "Varejo", "consumer services": "Varejo", "financial services": "Finanças",
    "transportation": "Transporte", "transportation/logistics": "Transporte", "education": "Educação",
    "government & defense": "Governo", "public sector": "Governo", "energy & utilities": "Energia",
    "agriculture and food production": "Agronegócio", "hospitality": "Hotelaria e turismo",
    "hospitality and tourism": "Hotelaria e turismo", "construction": "Construção",
    "telecommunication": "Telecomunicações", "telecommunications": "Telecomunicações",
    "legal": "Jurídico", "media & entertainment": "Mídia", "real estate": "Imobiliário",
}

# palavras-chave (en/pt/es/fr/de/it) testadas em ordem; a primeira que bater define o setor
_KEYWORDS = [
    ("Saúde", r"hospitals?|hospitais|hospitalar|hospitaux|ospedal\w*|krankenhaus|cl[ií]nic\w*|clinique|klinik\w*|"
              r"health\s?care|healthcare|sa[uú]de|salud|sanidad|sant[ée]|medical|m[ée]dic\w*|medizin\w*|pharma\w*|"
              r"farmac\w*|dental|dentist\w*|odonto\w*|laborat[oó]ri\w*|laboratory|nursing|physicians?|"
              r"diagn[oó]stic\w*|orthop\w*|pediatr\w*|cardiolog\w*|radiolog\w*|veterinar\w*"),
    ("Finanças", r"banks?|banco|bancos|bancari\w*|banque|bankhaus|sparkasse|financ\w*|fintech|insurance|insurer|"
                 r"seguros?|seguradora|assurances?|versicherung\w*|assicurazion\w*|credit union|cr[eé]dito|"
                 r"wealth management|asset management|investments?|investimentos?|inversiones|brokerage|"
                 r"mortgage|lending|payments?|pagamentos?|corretora|cooperativa de cr[eé]dito"),
    ("Governo", r"government|governo|gobierno|gouvernement|municipal\w*|municipality|munic[ií]pio|prefeitura|"
                r"c[aâ]mara municipal|ayuntamiento|alcald[ií]a|city of|county|township|borough|ministry|"
                r"minist[eé]rio|ministerio|minist[eè]re|secretaria|police|pol[ií]cia|military|militar|army|"
                r"defen[cs]e|tribunal|courts?|judici\w*|federal|state of|public administration|"
                r"administra[cç][aã]o p[uú]blica|comune|gemeinde|stadtverwaltung|mairie|commune de|"
                r"conseil d[eé]partemental|r[ée]gion"),
    ("Educação", r"schools?|escolas?|col[eé]gios?|universit\w*|universidad\w*|faculdade|faculdad|college|"
                 r"academy|academia|educa\w*|ensino|enseñanza|kindergarten|schule|gymnasium|[eé]cole|lyc[eé]e|"
                 r"school district|students?|alunos|instituto federal|scuola"),
    ("Telecomunicações", r"telecom\w*|telecomunica\w*|t[eé]l[eé]communication\w*|internet service provider|isp|"
                         r"broadband|fibra [oó]ptica|fiber optic|provedor de internet|mobile operator"),
    ("Tecnologia", r"software|technolog\w*|tecnolog\w*|technologie|informatique|inform[aá]tica|it services|"
                   r"it solutions|managed services|cloud|saas|data cent(er|re)|cyber\w*|computers?|"
                   r"digital solutions|systems integrat\w*|semiconductor\w*|electronics?|eletr[oô]nic\w*"),
    ("Energia", r"energy|energia|energ[ií]a|[eé]nergie|electricity|electric utility|power (plant|generation)|"
                r"utilit(y|ies)|oil|petrol\w*|petr[oó]leo|natural gas|gas distribution|solar|renewables?|"
                r"saneamento|water (utility|authority|district)|stadtwerke|mining|minera[cç][aã]o|miner[ií]a"),
    ("Construção", r"construction|constru[cç]\w*|constructora|construtora|contractors?|engineering|engenharia|"
                   r"ingenier[ií]a|architect\w*|arquitet\w*|bau(unternehmen|gesellschaft)|b[aâ]timent|"
                   r"infrastructure|roofing|plumbing|hvac"),
    ("Jurídico", r"law firm|law offices?|lawyers?|attorneys?|advogados|advocacia|abogados|avocats?|"
                 r"rechtsanw[aä]lt\w*|solicitors|barristers|legal services|notar\w*|cart[oó]rio|llp law"),
    ("Mídia", r"media|newspapers?|jornal|peri[oó]dico|television|televis[aã]o|televisi[oó]n|tv|radio|"
              r"broadcast\w*|publishing|publisher|editora|editorial|entertainment|entretenimento|"
              r"advertising|publicidade|marketing agency|film|studios?|music"),
    ("Hotelaria e turismo", r"hotels?|hot[eé]is|hotel\w*|resorts?|hospitality|tourism|turismo|tourisme|"
                            r"travel|viagens|viajes|restaurants?|restaurantes?|casinos?|cruise\w*|pousada"),
    ("Imobiliário", r"real estate|realty|realtors?|imobili[aá]ri\w*|inmobiliari\w*|immobili\w*|"
                    r"property management|properties|condom[ií]ni\w*|immobilien"),
    ("Transporte", r"logistic\w*|log[ií]stic\w*|transport\w*|shipping|freight|trucking|airlines?|aviation|"
                   r"airports?|aeroporto|aeropuerto|maritime|mar[ií]tim\w*|courier|railways?|ferrovi\w*|"
                   r"spedition|automotive dealer\w*"),
    ("Varejo", r"retail\w*|varejo|varejista|minorista|stores?|lojas?|tiendas?|supermarkets?|supermercados?|"
               r"e-?commerce|wholesale\w*|atacad\w*|mayorista|distribut\w*|distribuidora|furniture|m[oó]veis|"
               r"fashion|moda|apparel|clothing|jewel\w*|cosmetic\w*|consumer goods|dealership"),
    ("Indústria", r"manufactur\w*|fabricante|f[aá]brica|fabrica[cç][aã]o|ind[uú]stri\w*|industrial|"
                  r"metal\w*|steel|a[cç]o|sider[uú]rgic\w*|plastics?|pl[aá]stic\w*|chemicals?|qu[ií]mic\w*|"
                  r"chemie|automotive|auto parts|autope[cç]as|machinery|m[aá]quinas|maschinenbau|textil\w*|"
                  r"textile|packaging|embalage\w*|paper mill|aerospace|precision|tooling"),
    ("Agronegócio", r"agricult\w*|agro\w*|agr[ií]col\w*|farms?|farming|fazendas?|food|foods|alimentos|"
                    r"alimentaci[oó]n|alimentari\w*|beverages?|bebidas|dairy|latic[ií]nios|meat|carnes|"
                    r"frigor[ií]fic\w*|seeds?|sementes|fertiliz\w*|winery|vin[ií]cola|brewery|cervejaria|"
                    r"poultry|av[ií]cola|cooperativa agr\w*|sugar|a[cç][uú]car"),
    ("Serviços profissionais", r"consult\w*|consultoria|accounting|accountants?|contabilidade|cont[aá]bil|"
                               r"contadores|cpas?|audit\w*|auditoria|staffing|recruit\w*|recrutamento|"
                               r"outsourcing|terceiriza[cç][aã]o|business services|human resources|payroll|"
                               r"steuerberat\w*|expert-comptable|security services|cleaning services"),
    ("Terceiro setor", r"non-?profit|ngo|ong|charit\w*|foundation|funda[cç][aã]o|fundaci[oó]n|stiftung|"
                       r"church|igreja|iglesia|religious|diocese|parish|par[oó]quia|associa[cç][aã]o|"
                       r"association|museums?|museu|union|sindicato"),
]
_KEYWORD_RES = [(s, re.compile(r"(?<![a-z0-9])(?:" + p + r")(?![a-z0-9])", re.I)) for s, p in _KEYWORDS]
_GOV_DOMAIN = re.compile(r"\.(gov|gob|gouv|mil|govt)(\.[a-z]{2})?$|\.leg\.br$|\.jus\.br$|\.mp\.br$", re.I)
_EDU_DOMAIN = re.compile(r"\.(edu|ac|k12)(\.[a-z]{2})?$|\.edu\.[a-z]{2}$|\.sch\.[a-z]{2}$", re.I)
_AI_PREFIX = re.compile(r"^\s*\[ai generated\]\s*", re.I)


def _keyword_sector(text: str) -> str:
    """Setor da palavra-chave que aparece primeiro no texto (a descrição costuma começar pelo ramo)."""
    best, best_pos = "", None
    for sector, rx in _KEYWORD_RES:
        m = rx.search(text)
        if m and (best_pos is None or m.start() < best_pos):
            best, best_pos = sector, m.start()
    return best


def sector_pt(activity: str, name: str = "", description: str = "", website: str = "") -> str:
    """Setor em português. Usa o campo de atividade da fonte e, quando ele falta ou é genérico,
    procura palavras-chave no domínio, no nome e na descrição da vítima."""
    a = (activity or "").lower().strip()
    sector = _ACTIVITY_MAP.get(a)
    if not sector and a and a not in ("not found", "unknown", "n/a", "other", "others"):
        sector = _keyword_sector(a) or "Outros"
    if sector:
        return sector
    domain = (website or name or "").lower().strip().split("/")[0]
    if _GOV_DOMAIN.search(domain):
        return "Governo"
    if _EDU_DOMAIN.search(domain):
        return "Educação"
    # nome primeiro (mais confiável), depois a descrição
    hit = _keyword_sector(re.sub(r"[._-]", " ", name or "")) or _keyword_sector(_AI_PREFIX.sub("", description or "")[:600])
    if hit:
        return hit
    return "Outros" if a in ("other", "others") else "Não informado"


# setores-alvo de atores (rótulos do MISP e frases "has targeted ..." do MISP/ATT&CK, em inglês)
_TARGET_KEYS = [
    ("Saúde", r"health\s?care|health|medical|hospitals?|pharmaceuticals?|pharma|biotech\w*|life sciences"),
    ("Finanças", r"financial|finance|banks?|banking|insurance|cryptocurrenc\w*|crypto|fintech|investment\w*|"
                 r"payment\w*|casinos?|gambling"),
    ("Governo", r"governments?|governmental|defen[cs]e|military|diplomatic|diplomats?|embass(y|ies)|ministr(y|ies)|"
                r"public sector|public administration|law enforcement|political|politicians?|elections?|"
                r"intelligence agencies|state agencies"),
    ("Educação", r"education\w*|universit(y|ies)|academic\w*|academia|schools?|research institut\w*|"
                 r"research centers?|scholars"),
    ("Telecomunicações", r"telecommunications?|telecoms?|telcos?|isps?|internet service providers?|satellite\w*"),
    ("Tecnologia", r"technology|technologies|high-?tech|information technology|software|semiconductor\w*|"
                   r"electronics|managed service providers?|msps?|cloud|it companies|it sector|it services"),
    ("Energia", r"energy|oil|gas|utilit(y|ies)|nuclear|electric\w*|power grid|petrochemical\w*|mining|water"),
    ("Indústria", r"manufactur\w*|industrial|industry|chemicals?|aerospace|automotive|engineering|"
                  r"defense industrial base|defense contractors?|maritime industry"),
    ("Varejo", r"retail\w*|e-?commerce|consumer goods|point-of-sale"),
    ("Transporte", r"transportation|transport|logistics|aviation|airlines?|maritime|shipping|railways?"),
    ("Construção", r"construction"),
    ("Jurídico", r"legal|law firms?|lawyers?"),
    ("Mídia", r"media|journalists?|news|entertainment|broadcast\w*|gaming|video game\w*"),
    ("Hotelaria e turismo", r"hospitality|hotels?|travel|tourism"),
    ("Imobiliário", r"real estate"),
    ("Serviços profissionais", r"professional services|consulting|business services|accounting"),
    ("Agronegócio", r"agricultur\w*|food"),
    ("Terceiro setor", r"ngos?|non-?governmental|non-?profits?|think tanks?|civil society|activists?|dissidents?|"
                       r"human rights|religious|minorit(y|ies)|uyghurs?|tibetans?"),
]
_TARGET_RES = [(s, re.compile(r"(?<![a-z0-9])(?:" + p + r")(?![a-z0-9])", re.I)) for s, p in _TARGET_KEYS]
_TARGET_SENTENCE = re.compile(r"[^.;\n]*\b(target\w*|victims? (include|in)|sectors?|industr(y|ies) such as)\b[^.;\n]*", re.I)


def target_sectors(labels=(), description: str = "") -> list:
    """Setores (em português) atacados por um ator, a partir de rótulos curtos e da descrição."""
    texts = [str(x) for x in labels if x]
    texts += [m.group(0) for m in _TARGET_SENTENCE.finditer(description or "")]
    out = []
    for t in texts:
        for sector, rx in _TARGET_RES:
            if sector not in out and rx.search(t):
                out.append(sector)
    return [s for s in SECTORS if s in out]


def recompute_priority(conn):
    """Nota de prioridade 0-100 e status de exploração de cada CVE."""
    # KEV (explorada no mundo real) tem precedência sobre módulo do Metasploit: uma CVE no KEV é
    # 'in_the_wild' mesmo que também exista módulo Metasploit (que sozinho seria 'weaponized').
    conn.execute("""
        UPDATE cves SET exploit_status = CASE
            WHEN kev = 1 THEN 'in_the_wild'
            WHEN EXISTS (SELECT 1 FROM exploits e WHERE e.cve_id = cves.cve_id AND e.source = 'metasploit') THEN 'weaponized'
            WHEN EXISTS (SELECT 1 FROM exploits e WHERE e.cve_id = cves.cve_id) THEN 'poc'
            ELSE 'none' END""")
    # o +7 garante que KEV com módulo Metasploit fique acima de KEV sem módulo (sem o rebaixamento antigo)
    conn.execute("""
        UPDATE cves SET priority = MIN(100, CAST(ROUND(
            COALESCE(cvss, CASE WHEN kev = 1 THEN 7.5 ELSE 5 END) * 5.5
            + COALESCE(epss, 0) * 20
            + CASE exploit_status WHEN 'in_the_wild' THEN 25 WHEN 'weaponized' THEN 18 WHEN 'poc' THEN 8 ELSE 0 END
            + CASE WHEN kev = 1 AND EXISTS (SELECT 1 FROM exploits e WHERE e.cve_id = cves.cve_id AND e.source = 'metasploit') THEN 7 ELSE 0 END
            + CASE WHEN ransomware_use = 'Known' THEN 5 ELSE 0 END) AS INTEGER))""")
    conn.execute("""
        UPDATE cves SET action = CASE
            WHEN priority >= 80 THEN 'Corrigir imediatamente'
            WHEN priority >= 65 THEN 'Alta'
            WHEN priority >= 45 THEN 'Média'
            WHEN priority >= 25 THEN 'Baixa'
            ELSE 'Mínima' END""")

def rows(sql, params=()):
    with connect() as c:
        return [dict(r) for r in c.execute(sql, params).fetchall()]


def one(sql, params=()):
    with connect() as c:
        r = c.execute(sql, params).fetchone()
        return dict(r) if r else None


def execute(sql, params=()):
    with connect() as c:
        cur = c.execute(sql, params)
        return cur.rowcount, cur.lastrowid


def hid(*parts) -> str:
    return hashlib.sha1("|".join(str(p or "") for p in parts).encode("utf-8")).hexdigest()


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")


def ago_iso(days: float = 0, hours: float = 0) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days, hours=hours)).strftime("%Y-%m-%dT%H:%M:%S")


def norm_date(value) -> str:
    """Converte formatos variados para 'YYYY-MM-DDTHH:MM:SS' (UTC)."""
    if not value:
        return ""
    if isinstance(value, datetime):
        dt = value
    else:
        s = str(value).strip().replace("Z", "+00:00")
        dt = None
        for fmt in (None, "%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M:%S UTC", "%Y-%m-%d"):
            try:
                dt = datetime.fromisoformat(s) if fmt is None else datetime.strptime(s, fmt)
                break
            except ValueError:
                continue
        if dt is None:
            return s[:19]
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt.strftime("%Y-%m-%dT%H:%M:%S")


def purge(retention_days: int, news_retention_days: int = 30):
    cutoff = ago_iso(days=retention_days)
    # notícias têm retenção própria (padrão 1 mês): o volume é alto e perdem relevância rápido
    news_cutoff = ago_iso(days=max(1, int(news_retention_days or 30)))
    with connect() as c:
        # itens com alerta da watchlist ficam, para o alerta continuar abrindo
        keep = "NOT IN (SELECT item_id FROM alerts WHERE item_type = '{}')"
        c.execute(f"DELETE FROM victims WHERE discovered < ? AND id {keep.format('victims')}", (cutoff,))
        c.execute(f"DELETE FROM news WHERE published < ? AND id {keep.format('news')}", (news_cutoff,))
        c.execute(f"DELETE FROM iocs WHERE COALESCE(last_seen, first_seen) < ? AND id {keep.format('iocs')}", (cutoff,))
        c.execute(f"DELETE FROM cves WHERE kev = 0 AND published < ? AND cve_id {keep.format('cves')}", (cutoff,))
        c.execute("DELETE FROM misp_events WHERE timestamp < ?", (cutoff,))
        c.execute("DELETE FROM status_history WHERE ts < ?", (ago_iso(days=14),))
        c.execute("DELETE FROM status_reports WHERE published < ?", (ago_iso(days=90),))

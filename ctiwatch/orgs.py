"""Organizações monitoradas: empresas agrupadas por setor, com perfil de exposição e relatório de CTI.

Cada organização junta o que a plataforma já coleta e casa com o nome, os nomes alternativos e os domínios dela:
- sites de vazamento de ransomware (vítimas do ransomware.live / RansomLook)
- imprensa: feeds de segurança + busca dedicada no Google News (coletor "orgs")
- IoCs: o domínio da própria empresa em listas maliciosas (site comprometido) e domínios/URLs que imitam a marca
- infostealers: consulta diária ao Hudson Rock dos domínios da empresa
- status de serviços: se a empresa também está no monitor de status
O setor é o grupo maior: o relatório traz o panorama de ameaças do setor (vítimas, grupos, atores APT, notícias).
"""
import copy
import json
import re
import time
import unicodedata
from datetime import datetime, timedelta, timezone

from . import config, db, watchlist

GENERIC_STEMS = {"www", "mail", "web", "site", "online", "app", "portal", "grupo", "group", "banco", "bank", "info",
                 "home", "loja", "shop", "store", "global", "brasil", "brazil", "corp", "company",
                 "swap", "pay", "cash", "card", "credit", "real", "copper", "network", "solutions", "fazenda", "gov",
                 "educacao", "saude"}  # palavras comuns em phishing ou de órgão público genérico
# Só assuntos de TI e segurança: golpe por telefone, multa do Procon ou processo trabalhista ficam de fora ("Outras menções")
_DADOS = r"(?:dados|informa[cç][oõ]es|senhas|credenciais|chaves pix|cpfs?|cadastros?|e-?mails|documentos|registros)"
CATEGORIES = [
    ("Ransomware / extorsão", r"ransomware|sequestro de dados|lockbit|akira|qilin|\bransom\b|extors[aã]o digital|ciberextors"),
    ("Vazamento de dados", r"vazamento (?:de |massivo de |em massa de )?" + _DADOS + r"|" + _DADOS + r"[^.]{0,25}(?:vazad|expost|vazam|vazou)|"
                           r"vaza(?:m|ram|ou)? " + _DADOS + r"|exp[oõ]e(?:m)? (?:os |as )?" + _DADOS + r"|exposi[cç][aã]o de dados|data breach|data leak|security breach|"
                           r"leaked (?:data|database|credentials)|exposed (?:data|database)|breached|\bleak site\b"),
    ("Ataque / invasão", r"ataques? hacker|ciberataque|ataques? cibern|cyber ?attack|\bhackers?\b|hackead|hacked|"
                         r"invas[aã]o (?:hacker|cibern|digital|(?:de|a|ao|aos|no|nos|em|dos?) (?:sistemas?|sites?|servidor|servidores|rede|redes|contas?|e-?mails?|computador|celular|portal|perfis|perfil|app|aplicativo|banco de dados))|"
                         r"(?:site|sistema|portal|perfil|conta|servidor|rede)s? (?:foi |foram |é |são )?invadid|invad(?:e|em|iu|iram) (?:o |a |os |as )?(?:site|sistema|portal|perfil|conta|servidor|rede)|"
                         r"incidente cibern|incidente de seguran|ddos|nega[cç][aã]o de servi|cibercrimin|crimes? cibern"),
    ("Phishing / golpe digital", r"phishing|smishing|vishing|site falso|sites falsos|p[aá]ginas? falsas?|apps? falsos?|aplicativos? falsos?|"
                                 r"e-?mails? falsos?|sms falsos?|perfil falso|perfis falsos|links? falsos?|golpe digital|golpe virtual|"
                                 r"golpes? (?:no|pelo|via|por) (?:whatsapp|pix|instagram|site|app|aplicativo|e-?mail|sms|redes sociais)|"
                                 r"clonagem de whatsapp|conta clonada|sites? clonad|deepfake|malvertising|scam site|fake (?:app|site|login)"),
    ("Vulnerabilidade / malware", r"vulnerabilidades?(?! social)|vulnerabilit|falha de seguran|brecha de seguran|\bexploit|zero-day|zero day|"
                                  r"\bcve-\d|malware|trojan|cavalo de tr[oó]ia|spyware|infostealer|stealer|botnet|backdoor|rootkit|"
                                  r"credenciais (?:roubadas|vazadas|expostas)|account takeover|sequestro de conta|security patch|patch de seguran|patch tuesday|patch(?:es)? (?:for|para|de|against|critical|cr[ií]tic|emergenc)[^.]{0,30}(?:falha|flaw|bug|seguran|security|zero)|\bpatched\b"),
    ("Indisponibilidade de sistemas", r"fora do ar|instabilidade|indispon[ií]ve|apag[aã]o cibern|pane (?:no|nos|em) (?:sistema|app|aplicativo|site)|"
                                      r"(?:sistemas?|app|aplicativo|site|portal|pix)\b[^.]{0,20}(?:caiu|ca[ií]ram|inst[aá]ve|travad|lentid)|"
                                      r"outage|\bis [\w ]{1,20} down\b"),
    ("Proteção de dados (LGPD)", r"\banpd\b|\blgpd\b|prote[cç][aã]o de dados|\bgdpr\b|privacidade de dados"),
]
# contextos que tiram o termo do campo de TI ("jovens em situação de vulnerabilidade", "vazamento de gás")
_NOT_IT = re.compile(r"(?:situa[cç][aã]o|condi[cç][aã]o|contexto|risco) de vulnerabilidade|em vulnerabilidade|vulnerabilidade (?:social|econ[oô]mica|socioecon)|"
                     r"vulner[aá]ve(?:l|is)", re.I)
_CAT_RX = [(c, re.compile(p, re.I)) for c, p in CATEGORIES]


# ----------------------------------------------------------------- cadastro
def _split(s, sep=r"[|,;\n]"):
    return [x.strip() for x in re.split(sep, s or "") if x.strip()]


def clean_domain(d: str) -> str:
    d = (d or "").strip().lower()
    d = re.sub(r"^[a-z]+://", "", d).split("/")[0].split(":")[0]
    return d[4:] if d.startswith("www.") else d


def normalize(body: dict) -> dict:
    name = (body.get("name") or "").strip()
    if len(name) < 2:
        raise ValueError("Informe o nome da organização")
    sector = body.get("sector") or "Outros"
    if sector not in db.SECTORS:
        raise ValueError("Setor inválido")
    domains = []
    for d in _split(body.get("domains"), r"[\s,;|]+"):
        d = clean_domain(d)
        if not re.match(r"^[a-z0-9-]+(\.[a-z0-9-]+)+$", d):
            raise ValueError(f"Domínio inválido: {d}")
        if d not in domains:
            domains.append(d)
    return {"name": name, "sector": sector, "country": (body.get("country") or "").strip().upper()[:2],
            "aliases": "|".join(a for a in _split(body.get("aliases")) if a.lower() != name.lower()),
            "domains": ",".join(domains), "notes": (body.get("notes") or "").strip()[:2000],
            "infostealers": 1 if body.get("infostealers", True) else 0,
            "news_mode": body.get("news_mode") if body.get("news_mode") in NEWS_MODES else "it",
            "exclude": "|".join(_split(body.get("exclude")))[:1000]}


def watch_term(o: dict) -> str:
    """Termo da watchlist: nome | apelidos | domínios (cada um casa como palavra inteira)."""
    parts = [o["name"], *_split(o.get("aliases"))] + _split(o.get("domains"), r"[,\s]+")
    seen, out = set(), []
    for p in parts:
        if p.lower() not in seen and len(p) >= 2:
            seen.add(p.lower())
            out.append(p)
    return "|".join(out)


# a empresa como possível vítima: publicação em site de ransomware e notícia de TI/segurança. CVEs (que seriam dos
# produtos dela, não ataques a ela) e IoCs com a marca (milhares para Facebook, Instagram…) ficam só no perfil.
WATCH_CATEGORY = "victims,news"


def _scope(o):  # news_scope da watch: "security" (qualquer notícia de TI) ou "victim" (só a organização como alvo)
    return "victim" if o.get("news_mode") == "victim" else "security"


def sync(org_id: int):
    """Mantém a watchlist e a lista de domínios do Hudson Rock alinhadas com o cadastro."""
    o = db.one("SELECT * FROM orgs WHERE id = ?", (org_id,))
    if not o:
        return
    term = watch_term(o)
    if o.get("watch_id") and db.one("SELECT id FROM watchlist WHERE id = ?", (o["watch_id"],)):
        db.execute("UPDATE watchlist SET term = ?, label = ?, grp = ?, enabled = ?, category = ?, news_scope = ? "
                   "WHERE id = ?", (term, o["name"], "Organizações · " + o["sector"], o["enabled"], WATCH_CATEGORY,
                                    _scope(o), o["watch_id"]))
        wid = o["watch_id"]
    else:
        _, wid = db.execute(
            "INSERT INTO watchlist(term, category, enabled, created, label, grp, cve_scope, since, news_scope) "
            "VALUES(?,?,?,?,?,?,?,?,?)",
            (term, WATCH_CATEGORY, o["enabled"], db.now_iso(), o["name"], "Organizações · " + o["sector"], "relevant",
             db.ago_iso(days=90), _scope(o)))
        db.execute("UPDATE orgs SET watch_id = ? WHERE id = ?", (wid, org_id))
    sync_infostealer_domains()
    return wid


def sync_infostealer_domains(removed=()):
    cfg = config._load_raw()  # _load_raw: não injeta segredos de ambiente, que não devem ir para o arquivo
    c = cfg["collectors"].setdefault("infostealers", {})
    cur = [clean_domain(d) for d in c.get("domains", [])]
    wanted = {d for o in db.rows("SELECT domains FROM orgs WHERE enabled = 1 AND infostealers = 1")
              for d in _split(o["domains"], r"[,\s]+")}
    still_used = wanted  # domínio ainda usado por outra organização com infostealers ligado fica
    new = [d for d in cur if not (d in removed and d not in still_used)]
    new += [d for d in sorted(wanted) if d not in new]
    if new != cur:
        c["domains"] = new
        config.save(cfg)


# ----------------------------------------------------------------- correspondências
def _terms(o):
    words = [o["name"], *_split(o.get("aliases"))]
    domains = _split(o.get("domains"), r"[,\s]+")
    stems = []
    for d in domains:
        s = d.split(".")[0]
        if len(s) >= 4 and s not in GENERIC_STEMS and s.lower() not in (w.lower() for w in words):
            stems.append(s)
    return words, domains, stems


def _fold(s: str) -> str:
    return unicodedata.normalize("NFKD", (s or "").lower()).encode("ascii", "ignore").decode()


def excluded(o: dict, text: str) -> bool:
    """Notícia descartada pelas exclusões da organização ("Bosques de Santander", "Cantábria"…): o nome casa com
    outra coisa (lugar, time, homônimo). Fica se a notícia também trouxer um nome composto da organização
    ("Banco Santander", "Santander Brasil"), que não deixa dúvida."""
    ex = _split(o.get("exclude"))
    if not ex:
        return False
    t = _fold(text)
    if not re.search(r"(?<![a-z0-9])(?:" + "|".join(re.escape(_fold(x)) for x in ex) + r")(?![a-z0-9])", t):
        return False
    strong = [n for n in [o.get("name") or "", *_split(o.get("aliases"))] if " " in n.strip()]
    return not any(re.search(r"(?<![a-z0-9])" + re.escape(_fold(n)) + r"(?![a-z0-9])", t) for n in strong)


def _rx(words):
    return watchlist.word_regex([w for w in words if len(w) >= 2])


def _like_rows(sql_base, cols, words, params_tail=(), limit=500):
    if not words:
        return []
    ors, params = [], []
    for w in words:
        for c in cols:
            ors.append(f"{c} LIKE ? COLLATE NOCASE")
            params.append(f"%{w}%")
    return db.rows(sql_base.format(where="(" + " OR ".join(ors) + ")") + f" LIMIT {limit}", [*params, *params_tail])


# modo "só como vítima": a notícia de TI só conta quando a organização é o alvo (site invadido, dados vazados, sistema
# fora do ar, golpe usando o nome dela), não quando é quem investiga (Polícia Federal), quem publica a pesquisa ou o
# alerta (Fortinet) ou o fabricante do produto vulnerável
NEWS_MODES = {"it": "Qualquer assunto de TI/segurança que cite a organização",
              "victim": "Só quando a organização for a vítima (ataque, vazamento, sistema fora do ar, golpe com o nome dela)"}
VICTIM_CATS = {"Vazamento de dados", "Ransomware / extorsão", "Ataque / invasão", "Phishing / golpe digital",
               "Indisponibilidade de sistemas", "Proteção de dados (LGPD)"}
_ACTOR_AFTER = (r"\s*(?:\([^)]*\)\s*)?(?:,\s*)?(?:e (?:a |o )?[\w\- ]{2,25}?\s)?(?:investig|deflagr|prend|cumpr|faz |fazem |realiz|abre |abrem |"
                r"mira|caça|indici|aciona|apreend|desarticul|derrub|identific|alerta|adverte|orienta|recomend|divulg|"
                r"lança|anuncia|apresenta|desenvolve|adquire|compra|patch|fix|releas|launch|warn|says|said|report|"
                r"research|disclos|discover|detect|block|disrupt|took down|takes down|seiz|arrest|charg|data show|"
                r"threat|labs?\b|fortiguard|security research|é acionad|são acionad|foram acionad|chega|entra no caso|"
                r"(?:forti\w+|vpns?|firewalls?|devices?|products?|appliances?|flaws?|bugs?|vulnerabilit\w*|zero-day|cves?|"
                r"auth\w*|sso|admins?|users|instances|servers?|gateways?|software|switch\w*|access points?|"
                r"customers|clientes)\b)")
_ACTOR_BEFORE = (r"(?:opera[cç][aã]o (?:da|do)|segundo (?:a|o)|de acordo com (?:a|o)|according to|per|via|diz (?:a|o)|"
                 r"aponta (?:a|o)|afirma (?:a|o)|relat[oó]rio (?:da|do)|pesquisa (?:da|do)|dados (?:da|do)|"
                 r"pesquisadores (?:da|do)|researchers? (?:at|from)|desafiar (?:a|o)|"
                 r"investiga[cç][aã]o (?:da|do)|inqu[eé]rito (?:da|do)|aciona(?:m|da|das)? (?:a|o)|[–—-]|\|)\s*$")


def victim_news(title: str, names_rx) -> bool:
    """A organização aparece como alvo no título? (usado no modo "só como vítima")."""
    if classify(title) not in VICTIM_CATS:
        return False  # vulnerabilidade/malware de produto não é ataque à organização
    for m in names_rx.finditer(title or ""):
        after, before = title[m.end():m.end() + 60], title[max(0, m.start() - 45):m.start()]
        if re.match(_ACTOR_AFTER, after, re.I) or re.search(_ACTOR_BEFORE, before, re.I):
            continue  # nessa citação ela é quem age, não o alvo
        return True
    return False


def classify(title: str) -> str:
    title = _NOT_IT.sub(" ", title or "")
    for cat, rx in _CAT_RX:
        if rx.search(title):
            return cat
    return "Outras menções"


# sites onde qualquer um publica conteúdo: um perfil, página ou repositório neles não é o site da organização, e um IoC
# apontando para lá é conteúdo malicioso hospedado na plataforma, não a plataforma comprometida nem imitada
PLATFORMS = {"linkedin.com", "facebook.com", "fb.com", "instagram.com", "tiktok.com", "x.com", "twitter.com", "youtube.com",
             "youtu.be", "github.com", "githubusercontent.com", "gitlab.com", "bitbucket.org", "google.com", "t.me",
             "telegram.org", "telegram.me", "discord.com", "discord.gg", "discordapp.com", "medium.com", "wordpress.com",
             "blogspot.com", "dropbox.com", "wa.me", "whatsapp.com", "pastebin.com", "vercel.app", "netlify.app",
             "pages.dev", "web.app", "firebaseapp.com", "glitch.me", "weebly.com", "wixsite.com", "sharepoint.com"}
_LOGIN = re.compile(r"login|log-in|signin|sign-in|secure|verif|account|conta|acesso|auth|senha|password|seguranca|atualiza", re.I)


def _host(u: str) -> str:
    return re.sub(r"^[a-z]+://", "", (u or "").strip().lower()).split("/")[0].split(":")[0].removeprefix("www.")


def _on_platform(host: str) -> bool:
    return any(host == p or host.endswith("." + p) for p in PLATFORMS)


_CACHE: dict = {}
_CACHE_TTL = 300  # s; a busca de IoCs varre a tabela inteira (todos foram vistos no período), então a lista reaproveita


def matches(o: dict, since: str, until: str | None = None):
    key = (o.get("name"), o.get("aliases"), o.get("domains"), o.get("news_mode"), o.get("exclude"), since[:13], until)  # janela arredondada à hora
    hit = _CACHE.get(key)
    if hit and time.time() - hit[0] < _CACHE_TTL:
        return copy.deepcopy(hit[1])
    res = _matches(o, since, until)
    if len(_CACHE) > 500:
        _CACHE.clear()
    _CACHE[key] = (time.time(), res)
    return copy.deepcopy(res)


def _matches(o: dict, since: str, until: str | None = None):
    until = until or "9999"
    words, domains, stems = _terms(o)
    rx = _rx(words + domains)
    platform = any(_on_platform(d) for d in domains)  # a própria organização é uma plataforma (LinkedIn, Facebook…)
    # ransomware: nome/site = a própria organização; só na descrição = citada (cliente, fornecedor, parceiro)
    victims, mentioned = [], []
    for v in _like_rows("SELECT * FROM victims WHERE {where} AND discovered >= ? AND discovered < ? ORDER BY discovered DESC",
                        ["name", "website", "description"], words + domains, (since, until)):
        if not rx:
            break
        desc = v["description"] or ""
        v["description"] = desc[:400]
        site = v["website"] or ""
        if _on_platform(_host(site)) and "/" in re.sub(r"^[a-z]+://", "", site.lower()).strip("/"):
            site = ""  # "linkedin.com/company/xyz" é a página da vítima no LinkedIn, não o LinkedIn
        if rx.search(v["name"] or "") or rx.search(site):
            victims.append(v)
        elif rx.search(desc) and not platform:  # descrições citam "segundo o LinkedIn", "página no Facebook"
            mentioned.append(v)
    # imprensa (feeds + Google News)
    news, seen = [], set()
    for n in _like_rows("SELECT id, feed, title, link, published, summary FROM news WHERE {where} AND published >= ? "
                        "AND published < ? ORDER BY published DESC", ["title", "summary"], words + domains, (since, until)):
        if rx and (rx.search(n["title"] or "") or rx.search(n["summary"] or "")):
            n["category"] = classify(n["title"] + " " + (n["summary"] or "")[:200])
            if n["category"] == "Outras menções":
                continue  # só o que é de TI ou segurança
            if excluded(o, n["title"]):
                continue  # o nome aqui é outra coisa (lugar, time, homônimo)
            if o.get("news_mode") == "victim" and not victim_news(n["title"], rx):
                continue  # modo "só como vítima"
            keys = watchlist.news_keys(n["title"], n["summary"], n["published"])
            if keys & seen:
                continue  # mesma matéria em outro idioma ou outro veículo com o mesmo título
            seen |= keys
            n["summary"] = (n["summary"] or "")[:300]
            news.append(n)
    news = watchlist.group_stories(news, words)  # mesma notícia em vários veículos: uma, com "also" = os outros
    # IoCs: domínio próprio em lista maliciosa x imitação da marca
    own, impersonation = [], []
    if domains or stems or words:
        rows = _like_rows("SELECT * FROM iocs WHERE {where} AND COALESCE(last_seen, first_seen) >= ? "
                          "AND first_seen < ? ORDER BY first_seen DESC", ["ioc"],
                          domains + stems + [w for w in words if len(w) >= 4 and " " not in w], (since, until), 2000)
        own_rx = re.compile(r"(?:^|[/.@])(" + "|".join(re.escape(d) for d in domains) + r")(?:$|[/:?#])", re.I) if domains else None
        brand_rx = _rx(stems + [w for w in words if len(w) >= 4 and " " not in w])
        seen = set()  # o mesmo indicador aparece como URL e como domínio: conta um por host (ou URL distinta no domínio próprio)
        for i in rows:
            host = re.sub(r"^[a-z]+://", "", i["ioc"].lower()).split("/")[0].split(":")[0]
            path = i["ioc"].lower().split(host, 1)[-1] if i["type"] == "url" else ""
            key = i["ioc"].lower().rstrip("/") if any(host == d or host.endswith("." + d) for d in domains) else host
            key = re.sub(r"^[a-z]+://", "", key)
            if key in seen:
                continue
            seen.add(key)
            if own_rx and own_rx.search(host if i["type"] != "url" else i["ioc"].lower()) and \
                    any(host == d or host.endswith("." + d) for d in domains):
                if platform and path.strip("/"):
                    continue  # perfil ou página maliciosa publicada na plataforma, não a plataforma comprometida
                own.append(i)
            elif brand_rx and (brand_rx.search(host) or (not _on_platform(host) and brand_rx.search(path) and _LOGIN.search(path))):
                # a marca no nome do host (itau-com.vercel.app conta), ou no caminho de uma página de login; repositório
                # "facebook-clone" no GitHub ou URL qualquer que só cita a marca não contam
                impersonation.append(i)
    return {"victims": victims, "victims_mentioned": mentioned, "news": news, "iocs_own": own,
            "iocs_brand": impersonation}


def infostealer_state(o: dict):
    out = []
    for d in _split(o.get("domains"), r"[,\s]+"):
        last = db.one("SELECT * FROM infostealer_checks WHERE domain = ? ORDER BY checked DESC LIMIT 1", (d,))
        if not last:
            out.append({"domain": d, "checked": None})
            continue
        prev = db.one("SELECT employees, users FROM infostealer_checks WHERE domain = ? AND checked <= ? "
                      "ORDER BY checked DESC LIMIT 1", (d, db.ago_iso(days=30)))
        data = json.loads(last["data"] or "{}")
        out.append({"domain": d, "checked": last["checked"], "total": last["total"], "employees": last["employees"],
                    "users": last["users"], "third_parties": last["third_parties"],
                    "last_employee": last["last_employee"], "last_user": last["last_user"],
                    "employees_30d": (last["employees"] - prev["employees"]) if prev else None,
                    "users_30d": (last["users"] - prev["users"]) if prev else None,
                    "families": data.get("families", [])[:8], "employee_urls": data.get("employee_urls", [])[:8]})
    return out


def status_state(o: dict):
    rx = _rx([o["name"], *_split(o.get("aliases"))])
    out = []
    for s in db.rows("""SELECT s.id, s.name, st.level, st.label, st.summary, st.checked FROM status_services s
                        LEFT JOIN status_state st ON st.service_id = s.id WHERE s.enabled = 1"""):
        if rx and rx.search(s["name"]):
            out.append(s)
    return out


# ----------------------------------------------------------------- exposição
LEVELS = [(60, "Crítico", "crit"), (35, "Alto", "high"), (15, "Moderado", "med"), (0, "Baixo", "low")]


def exposure(m: dict, info: list, status: list):
    score, reasons = 0, []
    if m["victims"]:
        score += 50
        groups = sorted({v["group_name"] for v in m["victims"]})
        reasons.append(f"Listada em site de vazamento de ransomware ({', '.join(groups)})")
    if m["victims_mentioned"]:
        score += 10
        reasons.append(f"Citada na publicação de {len(m['victims_mentioned'])} vítima(s) de ransomware "
                       "(possível cliente, fornecedor ou parceiro afetado)")
    emp = sum(i.get("employees") or 0 for i in info)
    usr = sum(i.get("users") or 0 for i in info)
    emp_new = sum(max(i.get("employees_30d") or 0, 0) for i in info)
    if emp:
        score += 20 + (10 if emp_new else 0)
        reasons.append(f"{emp} máquina(s) de funcionários infectadas por infostealer"
                       + (f", {emp_new} nova(s) em 30 dias" if emp_new else ""))
    if usr:
        score += 5
        reasons.append(f"{usr} máquina(s) de clientes/usuários com credenciais do domínio")
    serious = [n for n in m["news"] if n["category"] in ("Vazamento de dados", "Ransomware / extorsão", "Ataque / invasão",
                                                          "Vulnerabilidade / malware")]
    if serious:
        score += 15
        reasons.append(f"{len(serious)} notícia(s) de vazamento, ataque ou ransomware")
    if m["iocs_own"]:
        score += 15
        reasons.append(f"{len(m['iocs_own'])} IoC(s) no domínio da própria organização (possível site comprometido ou falso positivo do feed)")
    if m["iocs_brand"]:
        score += 10
        reasons.append(f"{len(m['iocs_brand'])} domínio(s)/URL(s) maliciosos usando a marca (possível phishing)")
    bad = [s for s in status if (s.get("level") or 0) >= 2]
    if bad:
        score += 5
        reasons.append("Instabilidade agora: " + ", ".join(s["name"] for s in bad))
    score = min(score, 100)
    label, cls = next((lbl, c) for lim, lbl, c in LEVELS if score >= lim)
    return {"score": score, "level": label, "cls": cls, "reasons": reasons}


def recommendations(m, info, exp):
    rec = []
    if m["victims"]:
        rec.append("Acionar o plano de resposta a incidentes: confirmar a autenticidade da publicação no site de vazamento, "
                   "avaliar os dados expostos e as obrigações de notificação (LGPD/ANPD, clientes, reguladores).")
    if m["victims_mentioned"]:
        rec.append("Avaliar o risco de terceiros: a organização aparece na publicação de outra vítima de ransomware. "
                   "Verificar se há contrato, troca de dados ou acesso entre as partes e o que pode ter vazado.")
    if any((i.get("employees") or 0) for i in info):
        rec.append("Redefinir as senhas e revogar as sessões das contas de funcionários expostas por infostealer; "
                   "exigir MFA resistente a phishing no SSO/VPN e investigar as máquinas de origem (EDR).")
    if any((i.get("users") or 0) for i in info):
        rec.append("Forçar troca de senha das contas de clientes afetadas e monitorar login suspeito (credential stuffing).")
    if m["iocs_own"]:
        rec.append("Verificar os hosts do próprio domínio listados como maliciosos: pode haver página comprometida "
                   "hospedando malware ou phishing. Remover o conteúdo e pedir a retirada das listas.")
    if m["iocs_brand"]:
        rec.append("Solicitar a derrubada (takedown) dos domínios que imitam a marca, bloqueá-los no proxy/DNS e "
                   "alertar clientes e colaboradores sobre a campanha de phishing.")
    if any(n["category"] in ("Vazamento de dados", "Ataque / invasão") for n in m["news"]):
        rec.append("Acompanhar a repercussão na imprensa e alinhar a comunicação com jurídico e relações públicas.")
    rec.append("Priorizar a correção das vulnerabilidades do CISA KEV e das exploradas pelos grupos ativos no setor.")
    rec.append("Revisar backups offline e o plano de recuperação contra ransomware, à luz dos grupos mais ativos no setor.")
    return rec


# ----------------------------------------------------------------- setor
def sector_context(sector: str, since: str, until: str, country: str = ""):
    w = "sector = ? AND discovered >= ? AND discovered < ?"
    p = (sector, since, until)
    total = db.one(f"SELECT COUNT(*) n FROM victims WHERE {w}", p)["n"]
    span = (datetime.fromisoformat(until[:19]) if until != "9999" else datetime.now(timezone.utc).replace(tzinfo=None)) \
        - datetime.fromisoformat(since[:19])
    prev_since = (datetime.fromisoformat(since[:19]) - span).strftime("%Y-%m-%dT%H:%M:%S")
    prev = db.one("SELECT COUNT(*) n FROM victims WHERE sector = ? AND discovered >= ? AND discovered < ?",
                  (sector, prev_since, since))["n"]
    out = {
        "sector": sector, "victims": total, "prev": prev,
        "change": round((total - prev) * 100 / prev) if prev else None,
        "groups": db.rows(f"SELECT group_name k, COUNT(*) n FROM victims WHERE {w} GROUP BY k ORDER BY n DESC LIMIT 10", p),
        "countries": db.rows(f"SELECT country k, COUNT(*) n FROM victims WHERE {w} AND country <> '' "
                             "GROUP BY k ORDER BY n DESC LIMIT 8", p),
        "recent": db.rows(f"SELECT id, name, group_name, country, sector, discovered, website, source FROM victims WHERE {w} "
                          "ORDER BY discovered DESC LIMIT 15", p),
        "actors": db.rows("""SELECT id, name, country, motivation, mitre_id FROM threats WHERE kind = 'apt' AND sectors LIKE ?
                             ORDER BY (mitre_id <> '') DESC, (country <> '') DESC, name LIMIT 15""", (f'%"{sector}"%',)),
        "actors_total": db.one("SELECT COUNT(*) n FROM threats WHERE kind = 'apt' AND sectors LIKE ?",
                               (f'%"{sector}"%',))["n"],
    }
    if country:
        out["country"] = country
        out["victims_country"] = db.one(f"SELECT COUNT(*) n FROM victims WHERE {w} AND country = ?", (*p, country))["n"]
        out["recent_country"] = db.rows(f"SELECT id, name, group_name, country, sector, discovered, website, source FROM victims WHERE {w} "
                                        "AND country = ? ORDER BY discovered DESC LIMIT 10", (*p, country))
    rx = dict(db._TARGET_RES).get(sector)
    news = []
    if rx:
        for r in db.rows("SELECT id, feed, title, link, published FROM news WHERE published >= ? AND published < ? "
                         "ORDER BY published DESC LIMIT 3000", (since, until)):
            if rx.search(r["title"] or ""):
                news.append(r)
                if len(news) >= 10:
                    break
    out["news"] = news
    return out


# ----------------------------------------------------------------- perfil e relatórios
def _window(days: int):
    since = db.ago_iso(days=days) if days else "0000"
    return since, "9999"


def profile(org_id: int, days: int = 30, full=True):
    o = db.one("SELECT * FROM orgs WHERE id = ?", (org_id,))
    if not o:
        return None
    since, until = _window(days)
    m = matches(o, since, until)
    info = infostealer_state(o)
    st = status_state(o)
    exp = exposure(m, info, st)
    o["aliases_list"] = _split(o["aliases"])
    o["domains_list"] = _split(o["domains"], r"[,\s]+")
    out = {"org": o, "days": days, "exposure": exp, "infostealers": info, "status": st,
           "counts": {"victims": len(m["victims"]), "victims_mentioned": len(m["victims_mentioned"]), "news": len(m["news"]), "iocs_own": len(m["iocs_own"]),
                      "iocs_brand": len(m["iocs_brand"]),
                      "employees": sum(i.get("employees") or 0 for i in info),
                      "users": sum(i.get("users") or 0 for i in info)},
           "alerts_unread": db.one("SELECT COUNT(*) n FROM alerts WHERE watch_id = ? AND read = 0",
                                   (o.get("watch_id") or -1,))["n"]}
    if full:
        cats = {}
        for n in m["news"]:
            cats[n["category"]] = cats.get(n["category"], 0) + 1
        # a lista completa de IoCs pode ter milhares de linhas: a contagem fica em counts, a página recebe as mais recentes
        m = {**m, "iocs_own": m["iocs_own"][:100], "iocs_brand": m["iocs_brand"][:100]}
        out.update(matches=m, news_categories=sorted(cats.items(), key=lambda x: -x[1]),
                   recommendations=recommendations(m, info, exp),
                   sector=sector_context(o["sector"], since, until, o.get("country") or ""))
    return out


def summary_text(p):
    o, c, e = p["org"], p["counts"], p["exposure"]
    parts = [f"No período, {o['name']} tem nível de exposição {e['level'].lower()} ({e['score']}/100)."]
    parts.append(f"{'Foi' if c['victims'] else 'Não foi'} encontrada em sites de vazamento de ransomware"
                 + (f" ({c['victims']} publicação(ões))" if c["victims"] else "") + ".")
    if c.get("victims_mentioned"):
        parts.append(f"É citada na publicação de {c['victims_mentioned']} outra(s) vítima(s), o que indica risco de terceiros.")
    if c["employees"] or c["users"]:
        parts.append(f"Há {c['employees']} máquina(s) de funcionários e {c['users']} de usuários/clientes com credenciais "
                     "dos domínios da organização em logs de infostealer.")
    if c["news"]:
        parts.append(f"A imprensa trouxe {c['news']} menção(ões) relacionadas a segurança.")
    if c["iocs_own"] or c["iocs_brand"]:
        parts.append(f"Foram vistos {c['iocs_own']} IoC(s) no domínio próprio e {c['iocs_brand']} usando a marca.")
    s = p["sector"]
    chg = f", {'+' if (s['change'] or 0) > 0 else ''}{s['change']}% em relação ao período anterior" if s.get("change") is not None else ""
    parts.append(f"No setor {s['sector']}, {s['victims']} vítima(s) de ransomware foram publicadas{chg}"
                 + (f"; o grupo mais ativo foi {s['groups'][0]['k']} ({s['groups'][0]['n']})" if s["groups"] else "") + ".")
    return " ".join(parts)


def sector_report(sector: str, days: int = 30):
    orgs = db.rows("SELECT id FROM orgs WHERE sector = ? AND enabled = 1 ORDER BY name", (sector,))
    since, until = _window(days)
    profiles = [profile(o["id"], days) for o in orgs]
    for p in profiles:
        p["summary"] = summary_text(p)
    ctx = sector_context(sector, since, until, config.load()["ui"].get("focus_countries", [""])[0] if
                         config.load()["ui"].get("focus_countries") else "")
    worst = sorted(profiles, key=lambda p: -p["exposure"]["score"])
    text = (f"{len(profiles)} organização(ões) monitorada(s) no setor {sector}. "
            + (f"Maior exposição: {worst[0]['org']['name']} ({worst[0]['exposure']['level'].lower()}, "
               f"{worst[0]['exposure']['score']}/100). " if worst else "")
            + f"No período, {ctx['victims']} vítima(s) de ransomware do setor foram publicadas no mundo"
            + (f", {ctx.get('victims_country', 0)} em {ctx['country']}" if ctx.get("country") else "") + ".")
    return {"sector": sector, "days": days, "orgs": profiles, "context": ctx, "summary": text}

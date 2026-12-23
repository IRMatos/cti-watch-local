"""Superfície passiva de domínios e IPs de uma organização (inspirado no domint, de Leandro Rudnik).

Coleta, apenas de fontes de terceiros (resolvers DNS-over-HTTPS, Team Cymru, RDAP, crt.sh) e da base
local, dados de: endereços (IP, PTR, ASN, prefixo), DNS (NS/MX/SPF/DMARC/CAA/DNSSEC/SOA/TXT), registro
(RDAP), subdomínios (Certificate Transparency) e reputação (IoCs locais). Não envia tráfego ao alvo.
A única exceção é a busca da logo, que acessa o próprio site do cliente (fetch_logo)."""
import json
import os
import re
import socket
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

import httpx

from . import db, netguard

CACHE_TTL = 6 * 3600
_CACHE = {}  # org_id -> {"ts": epoch, "key": str, "data": dict}

_RTYPE = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28, "DS": 43, "CAA": 257}
_NONPROD = ("dev", "dev2", "test", "tst", "qa", "qa2", "hml", "homolog", "homologacao", "homologacao",
            "staging", "stg", "sandbox", "sbx", "uat", "preprod", "pre", "demo", "lab")
_CDN = ("CLOUDFLARE", "AKAMAI", "FASTLY", "AMAZON", "AWS", "MICROSOFT", "GOOGLE", "INCAPSULA", "IMPERVA", "SUCURI")


def _http(cfg):
    ua = (cfg.get("http", {}) or {}).get("user_agent", "CTI-Watch-Local/1.0")
    # event_hooks bloqueia SSRF: a busca de logo acessa o domínio do cliente (influenciável)
    return httpx.Client(timeout=20, follow_redirects=True, headers={"User-Agent": ua}, event_hooks=netguard.HOOKS)


def _doh_client(cfg):
    # verify=False: proxies corporativos de inspeção TLS costumam interceptar justamente os endpoints DoH
    # (cloudflare-dns.com, dns.google), apresentando um certificado próprio. A rede já inspeciona o tráfego;
    # são consultas DNS públicas, sem dado sensível. crt.sh/RDAP/logo seguem com verificação normal.
    ua = (cfg.get("http", {}) or {}).get("user_agent", "CTI-Watch-Local/1.0")
    return httpx.Client(timeout=10, verify=False, headers={"User-Agent": ua, "accept": "application/dns-json"})


def _resolve(domain):
    """Resolve A/AAAA pelo resolver do sistema (passa pela rede corporativa normalmente, sem TLS)."""
    ips = []
    try:
        for res in socket.getaddrinfo(domain, None):
            ip = res[4][0]
            if ip not in ips:
                ips.append(ip)
    except Exception:
        pass
    return ips


def _ptr(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return None


# --------------------------------------------------------------- DNS over HTTPS
def _doh(http, name, rtype):
    """Consulta DoH (Cloudflare) e devolve os dados das respostas do tipo pedido."""
    try:
        r = http.get("https://cloudflare-dns.com/dns-query", params={"name": name, "type": rtype},
                     headers={"accept": "application/dns-json"}, timeout=10)
        r.raise_for_status()
        ans = r.json().get("Answer") or []
    except Exception:
        return None  # None = falha (vira "gap"); [] = respondeu sem registros
    want = _RTYPE.get(rtype)
    out = []
    for a in ans:
        if a.get("type") != want:
            continue
        data = (a.get("data") or "").strip()
        if rtype == "TXT":  # DoH devolve com aspas e pode vir fatiado em "parte" "parte"
            data = "".join(re.findall(r'"((?:[^"\\]|\\.)*)"', data)) or data.strip('"')
        out.append(data.rstrip("."))
    return out


# --------------------------------------------------------------- endereços / ASN
def ip_info(http, ip):
    info = {"ip": ip, "ptr": None, "asn": None, "as_name": None, "prefix": None, "cc": None,
            "registry": None, "allocated": None, "cdn": False}
    info["ptr"] = _ptr(ip)
    if ":" in ip:
        return info  # Team Cymru origin6 omitido para manter leve
    # Team Cymru: origin.asn.cymru.com devolve "ASN | Prefixo | CC | Registro | Alocado"
    org = _doh(http, ".".join(reversed(ip.split("."))) + ".origin.asn.cymru.com", "TXT")
    if org:
        parts = [p.strip() for p in org[0].split("|")]
        if len(parts) >= 5:
            info.update(asn="AS" + parts[0].split()[0], prefix=parts[1], cc=parts[2],
                        registry=parts[3], allocated=parts[4])
            name = _doh(http, f"AS{parts[0].split()[0]}.asn.cymru.com", "TXT")
            if name:
                np = [p.strip() for p in name[0].split("|")]
                info["as_name"] = np[-1] if np else None
            full = f"{info['asn']} {info.get('as_name') or ''}".upper()
            info["cdn"] = any(c in full for c in _CDN)
    return info


# --------------------------------------------------------------- DNS do domínio
def _provider(hosts, table):
    for h in hosts:
        for needle, label in table:
            if needle in h:
                return label
    return None


_NS_PROV = [("azure-dns", "Azure DNS"), ("awsdns", "Route 53 (AWS)"), ("cloudflare", "Cloudflare"),
            ("domaincontrol", "GoDaddy"), ("registro.br", "Registro.br"), ("googledomains", "Google"),
            ("google.com", "Google Cloud DNS"), ("dns.br", "Registro.br"), ("ns.cloudflare", "Cloudflare")]
_MX_PROV = [("protection.outlook", "Microsoft 365"), ("google", "Google Workspace"), ("googlemail", "Google Workspace"),
            ("pphosted", "Proofpoint"), ("mimecast", "Mimecast"), ("secureserver", "GoDaddy"),
            ("zoho", "Zoho Mail"), ("locaweb", "Locaweb"), ("umbler", "Umbler")]


def dns_records(http, domain):
    ns = _doh(http, domain, "NS") or []
    mx_raw = _doh(http, domain, "MX") or []
    mx = sorted((tuple(x.split(None, 1)) for x in mx_raw), key=lambda t: int(t[0]) if t[0].isdigit() else 99)
    txt = _doh(http, domain, "TXT") or []
    caa = _doh(http, domain, "CAA") or []
    ds = _doh(http, domain, "DS")
    soa = _doh(http, domain, "SOA") or []
    dmarc = _doh(http, "_dmarc." + domain, "TXT") or []
    spf = next((t for t in txt if t.lower().startswith("v=spf1")), None)
    dmarc_rec = next((t for t in dmarc if t.lower().startswith("v=dmarc1")), None)
    return {
        "ns": sorted(ns), "mx": [{"pref": p, "host": h} for p, h in mx], "txt": txt,
        "spf": spf, "dmarc": dmarc_rec, "caa": caa, "soa": soa[0] if soa else None,
        "dnssec": bool(ds), "dns_provider": _provider(ns, _NS_PROV),
        "mail_provider": _provider([h for _, h in mx], _MX_PROV) or ("sem MX" if not mx else None),
    }


# --------------------------------------------------------------- registro (RDAP)
def rdap(http, domain):
    try:
        r = http.get(f"https://rdap.org/domain/{domain}", timeout=15,
                     headers={"accept": "application/rdap+json"})
        if r.status_code >= 400:
            return None
        d = r.json()
    except Exception:
        return None
    ev = {e.get("eventAction"): e.get("eventDate", "")[:10] for e in d.get("events", [])}
    registrar = registrant = None
    for ent in d.get("entities", []):
        roles = ent.get("roles", [])
        name = _vcard_name(ent)
        if "registrar" in roles and not registrar:
            registrar = name
        if "registrant" in roles and not registrant:
            registrant = name
    return {
        "server": (d.get("port43") or "").strip() or _rdap_host(r),
        "registrar": registrar, "registrant": registrant,
        "created": ev.get("registration"), "updated": ev.get("last changed") or ev.get("last update of RDAP database"),
        "expires": ev.get("expiration"), "status": ", ".join(d.get("status", [])) or None,
        "ns": sorted(n.get("ldhName", "") for n in d.get("nameservers", []) if n.get("ldhName")),
    }


def _rdap_host(resp):
    try:
        return httpx.URL(str(resp.url)).host
    except Exception:
        return None


def _vcard_name(ent):
    try:
        for item in ent.get("vcardArray", [None, []])[1]:
            if item[0] == "fn" and item[3]:
                return item[3]
    except Exception:
        pass
    return ent.get("handle")


# --------------------------------------------------------------- subdomínios (CT + passive DNS)
def _add_host(found, n, domain):
    n = (n or "").strip().lower().rstrip(".").lstrip("*.")
    if n and "@" not in n and (n == domain or n.endswith("." + domain)):
        found.add(n)


def subdomains(http, domain, otx_key=""):
    """Subdomínios de Certificate Transparency (crt.sh) e passive DNS (AlienVault OTX, HackerTarget)."""
    found, gaps, sources = set(), [], []
    try:  # Certificate Transparency
        r = http.get("https://crt.sh/", params={"q": "%." + domain, "output": "json"}, timeout=30)
        r.raise_for_status()
        for row in r.json():
            for n in (row.get("name_value") or "").split("\n"):
                _add_host(found, n, domain)
        sources.append("crt.sh")
    except Exception as exc:
        gaps.append(f"crt.sh ({exc.__class__.__name__})")
    if otx_key:  # AlienVault OTX passive DNS (exige chave gratuita)
        try:
            r = http.get(f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns",
                         headers={"X-OTX-API-KEY": otx_key}, timeout=20)
            r.raise_for_status()
            for rec in r.json().get("passive_dns", []):
                _add_host(found, rec.get("hostname"), domain)
            sources.append("OTX")
        except Exception as exc:
            gaps.append(f"OTX ({exc.__class__.__name__})")
    else:
        gaps.append("OTX (precisa de chave gratuita, em Configurações)")
    try:  # HackerTarget hostsearch (CSV: hostname,ip); conta grátis tem limite diário
        r = http.get("https://api.hackertarget.com/hostsearch/", params={"q": domain}, timeout=20)
        r.raise_for_status()
        txt = (r.text or "").strip()
        low = txt.lower()
        if txt and "api count exceeded" not in low and "error" not in low and "invalid" not in low:
            for line in txt.splitlines():
                _add_host(found, line.split(",")[0], domain)
            sources.append("HackerTarget")
        elif "exceeded" in low:
            gaps.append("HackerTarget (limite diário)")
    except Exception as exc:
        gaps.append(f"HackerTarget ({exc.__class__.__name__})")
    return sorted(found), gaps, sources


# --------------------------------------------------------------- reputação local
def _host_of(ioc):
    """Extrai o host de um IoC (domínio ou URL), sem esquema, porta, caminho ou credenciais."""
    s = ioc.strip().lower()
    if "://" in s:
        s = s.split("://", 1)[1]
    s = s.split("/", 1)[0].split("@")[-1].split(":", 1)[0]
    return s.strip(".")


def reputation(domain, ips):
    """IoCs locais do próprio domínio: só casa quando o host do IoC É o domínio ou um subdomínio dele
    (evita falso positivo de substring, ex.: 'myacme.com' para 'acme.com'). IPs casam exatos."""
    hits, seen = [], set()
    d = domain.lower()
    # LIKE estreita o escaneamento; o filtro de host confirma. LIMIT alto porque pode casar lixo antes do filtro.
    for row in db.rows("SELECT ioc, type, malware, source, last_seen, first_seen FROM iocs WHERE ioc LIKE ? LIMIT 400", (f"%{d}%",)):
        host = _host_of(row["ioc"])
        if (host == d or host.endswith("." + d)) and row["ioc"] not in seen:
            seen.add(row["ioc"])
            hits.append(dict(row))
            if len(hits) >= 25:
                break
    for ip in ips:
        for row in db.rows("SELECT ioc, type, malware, source, last_seen, first_seen FROM iocs WHERE ioc = ? LIMIT 5", (ip,)):
            if row["ioc"] not in seen:
                seen.add(row["ioc"])
                hits.append(dict(row))
    return hits


# --------------------------------------------------------------- lookalikes (typosquatting)
_MULTI_SUFFIX = ("com.br", "net.br", "org.br", "gov.br", "eco.br", "app.br", "co.uk", "com.mx",
                 "com.ar", "com.co", "co.jp", "com.pt")
_ALT_TLDS = ("com", "net", "org", "co", "io", "app", "online", "site", "info", "biz", "com.br", "net.br", "shop", "xyz")
_PHISH_WORDS = ("login", "secure", "seguro", "account", "conta", "verify", "suporte", "atendimento",
                "portal", "acesso", "app", "pay", "pagamento", "online", "web", "cliente")
_KEYBOARD = {
    "q": "wa", "w": "qeas", "e": "wrsd", "r": "etdf", "t": "rygf", "y": "tugh", "u": "yihj", "i": "uojk",
    "o": "ipkl", "p": "ol", "a": "qwsz", "s": "awedxz", "d": "serfcx", "f": "drtgvc", "g": "ftyhbv",
    "h": "gyujnb", "j": "huikmn", "k": "jiolm", "l": "kop", "z": "asx", "x": "zsdc", "c": "xdfv",
    "v": "cfgb", "b": "vghn", "n": "bhjm", "m": "njk", "0": "9o", "1": "2l", "5": "s", "3": "e"}
_HOMO = {"o": "0", "0": "o", "l": "1i", "1": "l", "i": "l1", "m": "rn", "s": "5", "e": "3", "b": "d", "g": "q", "rn": "m"}
_LABEL_RE = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?$")


def _split_suffix(domain):
    for suf in _MULTI_SUFFIX:
        if domain.endswith("." + suf):
            return domain[:-(len(suf) + 1)], suf
    i = domain.rfind(".")
    return domain[:i], domain[i + 1:]


def _variants(domain):
    base, tld = _split_suffix(domain)
    if len(base) < 3:
        return []
    chars = set("abcdefghijklmnopqrstuvwxyz0123456789-")
    labels = set()
    n = len(base)
    for i in range(n):
        labels.add(base[:i] + base[i + 1:])                       # omissão
        labels.add(base[:i] + base[i] + base[i:])                 # repetição
        for sub in _KEYBOARD.get(base[i], ""):                    # tecla vizinha
            labels.add(base[:i] + sub + base[i + 1:])
        for sub in _HOMO.get(base[i], ""):                        # homoglifo
            labels.add(base[:i] + sub + base[i + 1:])
        for b in range(8):                                        # bitsquatting
            c = chr(ord(base[i]) ^ (1 << b))
            if c in chars:
                labels.add(base[:i] + c + base[i + 1:])
    for i in range(n - 1):
        labels.add(base[:i] + base[i + 1] + base[i] + base[i + 2:])  # transposição
    for i in range(1, n):
        labels.add(base[:i] + "-" + base[i:])                    # hífen
    # descarta rótulos com menos de 4 caracteres: o espaço de domínios curtos é saturado (quase todos
    # registrados/estacionados) e gera falso positivo para marcas curtas. Palavra de phishing e TLD alternativo
    # (abaixo) mantêm a marca inteira, então seguem válidos mesmo para marcas curtas.
    labels = {l for l in labels if len(l) >= 4 and l != base and _LABEL_RE.match(l)}
    out = {f"{l}.{tld}" for l in labels}
    for w in _PHISH_WORDS:                                        # palavra de phishing
        out.add(f"{base}-{w}.{tld}")
        out.add(f"{w}-{base}.{tld}")
    for t in _ALT_TLDS:                                           # TLD alternativo
        if t != tld:
            out.add(f"{base}.{t}")
    out.discard(domain)
    return sorted(out)


def _variant_detail(doh, v):
    a = _doh(doh, v, "A") or []
    mx = bool(_doh(doh, v, "MX"))
    return {"domain": v, "resolves": bool(a), "mail": mx}


def lookalikes(doh, domain, cap=200):
    """Variantes typosquatting: fase 1 marca as registradas (têm NS); fase 2 vê, só nessas, se resolvem (A)
    e se recebem e-mail (MX). Tudo por DoH e em paralelo — o resolver do sistema é lento em NXDOMAIN no Windows."""
    variants = _variants(domain)[:cap]
    if not variants:
        return {"checked": 0, "registered": []}
    with ThreadPoolExecutor(40) as ex:
        flags = list(ex.map(lambda v: (v, bool(_doh(doh, v, "NS"))), variants))
    registered = [v for v, ok in flags if ok]
    hits = []
    if registered:
        with ThreadPoolExecutor(40) as ex:
            hits = list(ex.map(lambda v: _variant_detail(doh, v), registered))
    hits.sort(key=lambda h: (not h["mail"], not h["resolves"], h["domain"]))
    return {"checked": len(variants), "registered": hits}


# --------------------------------------------------------------- sinais
def _signals(dom):
    s = []
    reg, dns, rep = dom.get("registration"), dom["dns"], dom["reputation"]
    if rep:
        s.append(("HIGH", f"{len(rep)} indicador(es) de IoC batem com o domínio ou seus IPs (ver reputação)."))
    if reg and reg.get("created"):
        try:
            age = (time.time() - time.mktime(time.strptime(reg["created"], "%Y-%m-%d"))) / 86400
            if age < 30:
                s.append(("HIGH", f"Domínio registrado há {int(age)} dia(s) — muito recente."))
        except Exception:
            pass
    spf = (dns.get("spf") or "").lower()
    if dns["mx"] and not spf:
        s.append(("MEDIUM", "Domínio recebe e-mail (MX) mas não tem SPF."))
    if "+all" in spf.replace(" ", ""):
        s.append(("HIGH", "SPF termina em +all: qualquer servidor pode enviar e-mail como o domínio."))
    if dns["mx"] and not dns.get("dmarc"):
        s.append(("MEDIUM", "Domínio recebe e-mail mas não tem DMARC."))
    elif dns.get("dmarc") and "p=none" in dns["dmarc"].replace(" ", ""):
        s.append(("LOW", "DMARC em modo monitoramento (p=none): e-mail que falha autenticação ainda é entregue."))
    if not dns.get("caa"):
        s.append(("INFO", "Sem registro CAA: qualquer autoridade certificadora pode emitir certificado para o domínio."))
    if not dns.get("dnssec"):
        s.append(("INFO", "Domínio não assinado com DNSSEC."))
    nonprod = [h for h in dom["subdomains"] if h.split(".")[0] in _NONPROD]
    if nonprod:
        s.append(("INFO", f"{len(nonprod)} ambiente(s) de não produção (dev/test/homologação) em registros públicos: "
                          + ", ".join(nonprod[:12]) + ("…" if len(nonprod) > 12 else "")))
    if any(a.get("cdn") for a in dom["addresses"]):
        s.append(("INFO", "Servido por CDN/proxy (Cloudflare, Azure, etc.), que esconde o IP de origem."))
    return [{"sev": sev, "text": t} for sev, t in s]


_SEV_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}


# --------------------------------------------------------------- orquestração
def _collect_domain(http, doh, domain, otx_key=""):
    dns = dns_records(doh, domain)
    ips = _resolve(domain) or (_doh(doh, domain, "A") or []) + (_doh(doh, domain, "AAAA") or [])
    addresses = [ip_info(doh, ip) for ip in ips[:6]]
    subs, gaps, sub_sources = subdomains(http, domain, otx_key)
    dom = {
        "domain": domain, "dns": dns, "addresses": addresses,
        "registration": rdap(http, domain), "subdomains": subs, "sub_sources": sub_sources,
        "reputation": reputation(domain, ips), "gaps": gaps,
    }
    dom["signals"] = _signals(dom)
    return dom


def collect(org, cfg, force=False):
    """Monta a superfície de todos os domínios da organização (passivo), com cache em memória."""
    domains = [d.strip() for d in (org["domains"] or "").split(",") if d.strip()]
    key = ",".join(domains)
    cached = _CACHE.get(org["id"])
    if cached and not force and cached["key"] == key and time.time() - cached["ts"] < CACHE_TTL:
        return cached["data"]
    otx_key = (cfg.get("surface") or {}).get("otx_api_key", "")
    out = {"domains": [], "generated": db.now_iso()}
    with _http(cfg) as http, _doh_client(cfg) as doh:
        for d in domains:
            try:
                out["domains"].append(_collect_domain(http, doh, d, otx_key))
            except Exception as exc:
                out["domains"].append({"domain": d, "error": exc.__class__.__name__, "dns": {}, "addresses": [],
                                       "subdomains": [], "reputation": [], "signals": [], "gaps": ["falha geral"]})
    # resumo: contagem de sinais por severidade (do mais grave de todos os domínios)
    sev = {"HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for dom in out["domains"]:
        for s in dom.get("signals", []):
            sev[s["sev"]] = sev.get(s["sev"], 0) + 1
    out["signal_counts"] = sev
    out["subdomain_total"] = sum(len(d.get("subdomains", [])) for d in out["domains"])
    out["ip_total"] = sum(len(d.get("addresses", [])) for d in out["domains"])
    _CACHE[org["id"]] = {"ts": time.time(), "key": key, "data": out}
    return out


# lookalikes rodam à parte (centenas de consultas DNS): endpoint próprio, carregado sob demanda, cache separado
_LA_CACHE = {}


def _lookalike_signals(domains):
    s = []
    mail = [h["domain"] for d in domains for h in d["registered"] if h["mail"]]
    serv = [h["domain"] for d in domains for h in d["registered"] if h["resolves"] and not h["mail"]]
    if mail:
        s.append({"sev": "MEDIUM", "text": f"{len(mail)} domínio(s) sósia podem receber e-mail (MX) — configuração "
                  "usada em phishing e fraude de boleto: " + ", ".join(mail[:10]) + ("…" if len(mail) > 10 else "")})
    if serv:
        s.append({"sev": "LOW", "text": f"{len(serv)} domínio(s) sósia registrados apontando para um servidor: "
                  + ", ".join(serv[:10]) + ("…" if len(serv) > 10 else "")})
    return s


def collect_lookalikes(org, cfg, force=False):
    domains = [d.strip() for d in (org["domains"] or "").split(",") if d.strip()]
    key = ",".join(domains)
    cached = _LA_CACHE.get(org["id"])
    if cached and not force and cached["key"] == key and time.time() - cached["ts"] < CACHE_TTL:
        return cached["data"]
    out = {"domains": [], "generated": db.now_iso()}
    with _doh_client(cfg) as doh:
        for d in domains:
            out["domains"].append({"domain": d, **lookalikes(doh, d)})
    reg = [h for d in out["domains"] for h in d["registered"]]
    out["total"] = len(reg)
    out["mail_total"] = sum(1 for h in reg if h["mail"])
    out["signals"] = _lookalike_signals(out["domains"])
    _LA_CACHE[org["id"]] = {"ts": time.time(), "key": key, "data": out}
    return out


def invalidate(org_id):
    _CACHE.pop(org_id, None)
    _LA_CACHE.pop(org_id, None)


def cached_lookalikes(org_id):
    """Lookalikes já calculados (sem rodar o scan). Usado no STIX, que não deve disparar a análise lenta."""
    return (_LA_CACHE.get(org_id) or {}).get("data")


# --------------------------------------------------------------- export STIX 2.1
_STIX_NS = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")  # namespace de UUIDv5 para SCOs (STIX 2.1)


def _now_stix():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _sco_id(type_, props):
    name = json.dumps(props, sort_keys=True, separators=(",", ":"))
    return f"{type_}--{uuid.uuid5(_STIX_NS, name)}"  # determinístico: reimportar atualiza em vez de duplicar


def _esc_stix(v):
    return str(v).replace("\\", "\\\\").replace("'", "\\'")


def _pattern_for(ioc, ioc_type):
    t = (ioc_type or "").lower()
    val = _esc_stix(ioc)
    if "url" in t:
        return f"[url:value = '{val}']"
    if t in ("ip", "ip-dst", "ip-src", "ipv4", "cidr") or re.match(r"^\d+\.\d+\.\d+\.\d+$", ioc):
        return f"[ipv4-addr:value = '{val}']"
    return f"[domain-name:value = '{val}']"


def stix_bundle(org, surf, la):
    """Bundle STIX 2.1 da superfície: observáveis (domain/ip/AS) com resolves-to/belongs-to, indicadores para IoCs
    (malicious-activity) e lookalikes (anomalous-activity), uma note com os sinais e um report que referencia tudo."""
    now = _now_stix()
    objs, seen = [], set()

    def add(obj):
        if obj["id"] not in seen:
            seen.add(obj["id"])
            objs.append(obj)
        return obj["id"]

    def rel(rtype, src, tgt):
        add({"type": "relationship", "spec_version": "2.1", "id": f"relationship--{uuid.uuid4()}",
             "created": now, "modified": now, "relationship_type": rtype, "source_ref": src, "target_ref": tgt})

    def domain_name(value):
        return add({"type": "domain-name", "spec_version": "2.1", "id": _sco_id("domain-name", {"value": value}), "value": value})

    domain_ids = []
    for dom in surf.get("domains", []):
        did = domain_name(dom["domain"])
        domain_ids.append(did)
        for sub in dom.get("subdomains", [])[:300]:
            domain_name(sub)
        for a in dom.get("addresses", []):
            ip = a["ip"]
            v6 = ":" in ip
            ipid = add({"type": "ipv6-addr" if v6 else "ipv4-addr", "spec_version": "2.1",
                        "id": _sco_id("ipv6-addr" if v6 else "ipv4-addr", {"value": ip}), "value": ip})
            rel("resolves-to", did, ipid)
            num = int(re.sub(r"\D", "", (a.get("asn") or "").split()[0] or "0") or 0) if a.get("asn") else 0
            if num:
                asobj = {"type": "autonomous-system", "spec_version": "2.1",
                         "id": _sco_id("autonomous-system", {"number": num}), "number": num}
                if a.get("as_name"):
                    asobj["name"] = a["as_name"]
                rel("belongs-to", ipid, add(asobj))
        for r in dom.get("reputation", []):
            add({"type": "indicator", "spec_version": "2.1", "id": f"indicator--{uuid.uuid4()}", "created": now, "modified": now,
                 "name": f"IoC: {r['ioc']}", "description": f"Listado em {r.get('source', '')}".strip(),
                 "indicator_types": ["malicious-activity"], "pattern": _pattern_for(r["ioc"], r.get("type")),
                 "pattern_type": "stix", "valid_from": now})

    for dom in (la.get("domains", []) if la else []):
        for h in dom.get("registered", []):
            tags = []
            if h.get("mail"):
                tags.append("recebe e-mail")
            if h.get("resolves"):
                tags.append("resolve")
            add({"type": "indicator", "spec_version": "2.1", "id": f"indicator--{uuid.uuid4()}", "created": now, "modified": now,
                 "name": f"Lookalike: {h['domain']}", "description": f"Variante typosquatting de {dom['domain']}"
                 + (f" ({', '.join(tags)})" if tags else ""), "indicator_types": ["anomalous-activity"],
                 "pattern": f"[domain-name:value = '{_esc_stix(h['domain'])}']", "pattern_type": "stix", "valid_from": now})

    sigs = [f"[{s['sev']}] {s['text']}" for dom in surf.get("domains", []) for s in dom.get("signals", [])]
    if la:
        sigs += [f"[{s['sev']}] {s['text']}" for s in la.get("signals", [])]
    if sigs and domain_ids:
        add({"type": "note", "spec_version": "2.1", "id": f"note--{uuid.uuid4()}", "created": now, "modified": now,
             "abstract": f"Sinais da superfície — {org['name']}", "content": "\n".join(sigs), "object_refs": domain_ids})

    refs = [o["id"] for o in objs] or [domain_name(org.get("name") or "n/a")]
    objs.append({"type": "report", "spec_version": "2.1", "id": f"report--{uuid.uuid4()}", "created": now, "modified": now,
                 "name": f"Superfície de domínios e IPs — {org['name']}", "report_types": ["threat-report"],
                 "published": now, "object_refs": refs})
    return {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objs}


# --------------------------------------------------------------- logo (acessa o site do cliente)
_LOGO_DIR_NAME = "logos"
_ICON_RE = re.compile(r'<link[^>]+rel=["\']([^"\']*icon[^"\']*)["\'][^>]*>', re.I)
_HREF_RE = re.compile(r'href=["\']([^"\']+)["\']', re.I)


def fetch_logo(cfg, org, static_dir):
    """Busca o favicon/logo no PRÓPRIO site do cliente e guarda localmente. Devolve o caminho servido ou None.
    Esta é a única função que contata o alvo (autorizado pela escolha do usuário de usar a logo do site)."""
    domains = [d.strip() for d in (org["domains"] or "").split(",") if d.strip()]
    if not domains:
        return None
    logo_dir = os.path.join(static_dir, _LOGO_DIR_NAME)
    os.makedirs(logo_dir, exist_ok=True)
    with _http(cfg) as http:
        for domain in domains:
            for base in (f"https://{domain}", f"https://www.{domain}"):
                try:
                    url, data = _find_icon(http, base)
                    if data:
                        ext = _img_ext(url, data)
                        fname = f"org-{org['id']}{ext}"
                        with open(os.path.join(logo_dir, fname), "wb") as f:
                            f.write(data)
                        return f"/static/{_LOGO_DIR_NAME}/{fname}"
                except Exception:
                    continue
    return None


def _find_icon(http, base):
    icon_url = base.rstrip("/") + "/favicon.ico"
    try:
        r = http.get(base, timeout=12)
        if r.status_code < 400 and r.text:
            m = _ICON_RE.search(r.text)
            if m:
                href = _HREF_RE.search(m.group(0))
                if href:
                    icon_url = httpx.URL(str(r.url)).join(href.group(1).strip())
    except Exception:
        pass
    ir = http.get(str(icon_url), timeout=12)
    if ir.status_code < 400 and ir.content and "image" in ir.headers.get("content-type", "") and len(ir.content) > 60:
        return str(icon_url), ir.content
    return None, None


def _img_ext(url, data):
    u = str(url).lower()
    if data[:4] == b"\x89PNG":
        return ".png"
    if data[:3] == b"GIF":
        return ".gif"
    if data[:2] == b"\xff\xd8":
        return ".jpg"
    if data[:5].lower() == b"<?xml" or b"<svg" in data[:200].lower() or u.endswith(".svg"):
        return ".svg"
    if u.endswith(".png"):
        return ".png"
    return ".ico"

"""Coletores de dados. Cada um expõe run(cfg) -> (itens_processados, mensagem)."""
import httpx

from .. import netguard
from . import epss, exploits, infostealers, iocs, kev, misp, news, nvd, orgs, ransomlook, ransomware, status, threats

REGISTRY = {
    "ransomware": ("Vítimas de ransomware (ransomware.live)", ransomware.run),
    "ransomlook": ("Vítimas de ransomware (RansomLook)", ransomlook.run),
    "kev": ("CISA KEV - vulnerabilidades exploradas", kev.run),
    "nvd": ("NVD - novas CVEs", nvd.run),
    "epss": ("FIRST EPSS - probabilidade de exploração", epss.run),
    "exploits": ("Exploits públicos (Exploit-DB, Metasploit)", exploits.run),
    "threats": ("Diretório de ameaças (MISP Galaxy, Malpedia, MITRE ATT&CK)", threats.run),
    "news": ("Notícias (RSS/Atom)", news.run),
    "iocs": ("IOCs (abuse.ch, C2IntelFeeds, TweetFeed, ViriBack, blocklists)", iocs.run),
    "infostealers": ("Infostealers (Hudson Rock Cavalier)", infostealers.run),
    "orgs": ("Organizações monitoradas (menções na imprensa)", orgs.run),
    "status": ("Status de serviços (páginas de status, conexão, imprensa, IODA)", status.run),
    "misp": ("MISP (eventos e atributos da sua instância)", misp.run),
}


def client(cfg: dict) -> httpx.Client:
    http = cfg.get("http", {})
    kwargs = {
        "timeout": http.get("timeout_seconds", 60),
        "headers": {"User-Agent": http.get("user_agent", "CTI-Watch-Local/1.0")},
        "follow_redirects": True,
        "event_hooks": netguard.HOOKS,  # bloqueia SSRF (sonda/feeds de serviços personalizados)
    }
    if http.get("proxy"):
        kwargs["proxy"] = http["proxy"]
    return httpx.Client(**kwargs)

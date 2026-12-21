"""Configuração: data/config.json, criado a partir dos padrões abaixo na primeira execução."""
import copy
import json
import threading
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
CONFIG_PATH = DATA_DIR / "config.json"

DEFAULT_CONFIG = {
    "server": {"host": "127.0.0.1", "port": 8000},
    "retention_days": 400,
    "http": {"timeout_seconds": 60, "user_agent": "CTI-Watch-Local/1.0", "proxy": ""},
    "ui": {
        "title": "CTI Watch Local",
        "theme": "dark",
        "refresh_seconds": 60,
        "focus_countries": ["BR"],
        "page_size": 50,
    },
    "collectors": {
        "ransomware": {
            "enabled": True,
            "interval_minutes": 60,
            "url": "",  # vazio = arquivos anuais do ransomware.live, com o histórico completo como reserva
            "days": 365,
        },
        "ransomlook": {
            "enabled": True,
            "interval_minutes": 30,
            "url": "https://www.ransomlook.io/api/recent",
        },
        "kev": {
            "enabled": True,
            "interval_minutes": 360,
            "url": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        },
        "nvd": {
            "enabled": True,
            "interval_minutes": 120,
            "api_key": "",
            "days": 7,
            "min_cvss": 0,
            "backfill_kev": 40,  # CVEs do KEV sem CVSS consultadas por execução
            "backfill_refs": 40,  # CVEs antigas sem referências (advisory/exploit) consultadas por execução
        },
        "exploits": {
            "enabled": True,
            "interval_minutes": 1440,
            "sources": {"exploitdb": True, "metasploit": True},
        },
        "threats": {
            "enabled": True,
            "interval_minutes": 10080,
            "sources": {"misp_threat_actor": True, "misp_ransomware": True, "malpedia": True, "mitre_attack": True},
        },
        "epss": {"enabled": True, "interval_minutes": 720},
        "news": {
            "enabled": True,
            "interval_minutes": 30,
            "max_items_per_feed": 50,
            "feeds": [
                {"name": "BleepingComputer", "url": "https://www.bleepingcomputer.com/feed/", "enabled": True},
                {"name": "The Hacker News", "url": "https://feeds.feedburner.com/TheHackersNews", "enabled": True},
                {"name": "Krebs on Security", "url": "https://krebsonsecurity.com/feed/", "enabled": True},
                {"name": "SecurityWeek", "url": "https://www.securityweek.com/feed/", "enabled": True},
                {"name": "Dark Reading", "url": "https://www.darkreading.com/rss.xml", "enabled": True},
                {"name": "The Record", "url": "https://therecord.media/feed", "enabled": True},
                {"name": "CISA Advisories", "url": "https://www.cisa.gov/cybersecurity-advisories/all.xml", "enabled": False},
                {"name": "CERT.br / CAIS RNP", "url": "https://www.rnp.br/feeds/cais.xml", "enabled": False},
            ],
        },
        "iocs": {
            "enabled": True,
            "interval_minutes": 60,
            "abusech_auth_key": "",
            "days": 3,
            "max_per_source": 20000,
            "sources": {
                "feodo": True, "threatfox": True, "urlhaus": True, "malwarebazaar": True,
                "c2intel": True, "dshield": True, "blocklist_de": True, "cins": True,
                "et_compromised": True, "spamhaus_drop": True,
                "tweetfeed": True, "viriback": True, "tor_exits": True,
            },
        },
        "orgs": {
            "enabled": True,
            "interval_minutes": 120,
            "first_days": 30,         # janela da primeira busca na imprensa de uma organização nova
        },
        "infostealers": {
            "enabled": True,
            "interval_minutes": 1440,
            "domains": [],            # domínios da sua organização; o domínio é enviado ao Hudson Rock
        },
        "status": {
            "enabled": True,
            "interval_minutes": 5,
            "news_interval_minutes": 15,  # busca de relatos na imprensa (Google News) por serviço
            "news_hours": 6,              # relatos considerados recentes
            "slow_ms": 10000,              # teste de conexão acima disso = lento
            "alert_level": 2,             # 2 = alerta a partir de "instável"; 3 = só "fora do ar"
            "notify_recovery": True,
        },
        "misp": {
            "enabled": False,         # coleta automática (o envio funciona com URL e chave preenchidas)
            "interval_minutes": 60,
            "url": "",                # ex.: https://misp.suaempresa.com.br
            "api_key": "",            # Event Actions > Automation, ou Perfil > Auth keys
            "verify_tls": True,       # desligue só para instâncias com certificado autoassinado
            "days": 7,                # eventos/atributos alterados nos últimos N dias
            "to_ids_only": True,      # só atributos marcados para detecção (IDS)
            "published_only": False,
            "tags": [],               # filtra eventos por tag (vazio = todos), ex.: ["tlp:green"]
            "max_attributes": 20000,
            "push": {
                "distribution": 0,    # 0 sua organização, 1 comunidade, 2 comunidades conectadas, 3 todas
                "threat_level_id": 2, # 1 alto, 2 médio, 3 baixo, 4 indefinido
                "analysis": 0,        # 0 inicial, 1 em andamento, 2 concluída
                "tags": ["tlp:amber"],
                "group_tag": False,   # acrescenta a tag ransomware-group:"<grupo>" nos eventos de vítimas
                "publish": False,     # publicar o evento logo após criar
                "max_iocs": 1000,
            },
        },
    },
    # links extras cadastrados na aba Recursos (somam-se à lista de static/resources.json)
    "resources": {"custom": []},
    "notifications": {
        "enabled": False,
        "webhook_type": "generic",
        "webhook_url": "",
    },
    # superfície de domínios/IPs (clientes em destaque). OTX passive DNS exige chave gratuita (otx.alienvault.com);
    # sem ela, a descoberta de subdomínios usa só crt.sh e HackerTarget.
    "surface": {"otx_api_key": ""},
}

_lock = threading.Lock()


def _merge(base, override):
    """Mescla recursivamente override em base (mantém chaves novas dos padrões)."""
    out = copy.deepcopy(base)
    for k, v in (override or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _merge(out[k], v)
        else:
            out[k] = v
    return out


def load() -> dict:
    with _lock:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        if not CONFIG_PATH.exists():
            CONFIG_PATH.write_text(json.dumps(DEFAULT_CONFIG, indent=2, ensure_ascii=False), encoding="utf-8")
            return copy.deepcopy(DEFAULT_CONFIG)
        try:
            user = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            user = {}
        return _merge(DEFAULT_CONFIG, user)


def save(cfg: dict) -> dict:
    merged = _merge(DEFAULT_CONFIG, cfg)
    with _lock:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        tmp = CONFIG_PATH.with_suffix(".tmp")
        tmp.write_text(json.dumps(merged, indent=2, ensure_ascii=False), encoding="utf-8")
        tmp.replace(CONFIG_PATH)
    return merged

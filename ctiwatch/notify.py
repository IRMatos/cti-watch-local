"""Envio de alertas para webhooks (genérico, Discord, Slack, Microsoft Teams, Telegram)."""
import logging

import httpx

log = logging.getLogger("ctiwatch.notify")

LABELS = {"victims": "Ransomware", "cves": "Vulnerabilidade", "news": "Notícia", "iocs": "IOC",
          "status": "Status de serviço", "infostealers": "Infostealers"}


def _payload(kind: str, text: str, alerts: list):
    if kind == "discord":
        return {"content": text[:1900]}
    if kind == "slack":
        return {"text": text}
    if kind == "teams":
        return {"@type": "MessageCard", "@context": "http://schema.org/extensions",
                "summary": "CTI Watch Local", "title": "CTI Watch Local - novos alertas", "text": text.replace("\n", "<br>")}
    return {"source": "cti-watch-local", "text": text, "alerts": alerts}


def send_text(cfg: dict, text: str, alerts: list | None = None):
    n = cfg.get("notifications", {})
    url = (n.get("webhook_url") or "").strip()
    if not url:
        raise RuntimeError("webhook_url não configurada")
    kind = n.get("webhook_type", "generic")
    if kind == "telegram":
        # webhook_url = https://api.telegram.org/bot<TOKEN>/sendMessage?chat_id=<ID>
        r = httpx.post(url, json={"text": text[:4000]}, timeout=20)
    else:
        r = httpx.post(url, json=_payload(kind, text, alerts or []), timeout=20)
    r.raise_for_status()


def send_alerts(cfg: dict, alerts: list):
    if not cfg.get("notifications", {}).get("enabled"):
        return
    grouped = {}  # o mesmo item que casou com vários termos vai numa linha só
    for a in alerts:
        g = grouped.setdefault((a["type"], a["title"].replace(" cita a organização", "")), [])
        if a["term"] not in g:
            g.append(a["term"])
    lines = [f"🔔 {len(grouped)} novo(s) alerta(s) do CTI Watch:"]
    for (typ, title), terms in list(grouped.items())[:25]:
        lines.append(f"• [{LABELS.get(typ, typ)}] {', '.join(repr(t) for t in terms)} → {title}")
    if len(grouped) > 25:
        lines.append(f"... e mais {len(grouped) - 25}")
    try:
        send_text(cfg, "\n".join(lines), alerts)
    except Exception as exc:
        log.warning("Falha ao enviar notificação: %s", exc)

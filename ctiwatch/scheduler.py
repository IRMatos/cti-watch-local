"""Agendador em thread: roda cada coletor conforme o intervalo configurado."""
import logging
import threading
import time
from datetime import datetime, timezone

from . import config, db, watchlist
from .collectors import REGISTRY

log = logging.getLogger("ctiwatch.scheduler")

_running: set[str] = set()
_again: set[str] = set()  # pedidos feitos durante uma execução: roda de novo ao terminar (ex.: várias empresas cadastradas seguidas)
_lock = threading.Lock()
_stop = threading.Event()


def is_running(name: str) -> bool:
    return name in _running


_scan_lock = threading.Lock()
_scan_again = False


def _scan_watchlist(cfg):
    """Uma varredura da watchlist por vez: com vários coletores terminando juntos (na inicialização), os pedidos que
    chegam durante uma varredura viram uma única repetição no fim, em vez de varreduras paralelas disputando o banco."""
    global _scan_again
    with _lock:
        if _scan_lock.locked():
            _scan_again = True
            return
        _scan_lock.acquire()
    try:
        while True:
            with _lock:
                _scan_again = False
            try:
                watchlist.scan(cfg, send_notifications=True)
            except Exception:
                log.exception("Falha ao processar watchlist")
            with _lock:
                if not _scan_again:
                    _scan_lock.release()
                    return
    except BaseException:
        if _scan_lock.locked():
            _scan_lock.release()
        raise


def run_collector(name: str) -> bool:
    """Executa um coletor (bloqueante). Retorna False se já estava rodando."""
    with _lock:
        if name in _running:
            return False
        _running.add(name)
    cfg = config.load()
    started = time.time()
    try:
        items, msg = REGISTRY[name][1](cfg)
        status = "ok"
        log.info("[%s] %s", name, msg)
    except Exception as exc:
        items, msg, status = 0, f"{exc.__class__.__name__}: {exc}", "erro"
        log.exception("[%s] falhou", name)
    finally:
        with _lock:
            _running.discard(name)
    db.execute(
        """INSERT INTO collector_runs(name,last_run,last_status,last_message,items,duration) VALUES(?,?,?,?,?,?)
           ON CONFLICT(name) DO UPDATE SET last_run=excluded.last_run, last_status=excluded.last_status,
           last_message=excluded.last_message, items=excluded.items, duration=excluded.duration""",
        (name, db.now_iso(), status, msg[:1000], items, round(time.time() - started, 1)),
    )
    if status == "ok":
        db.execute("UPDATE collector_runs SET last_ok = last_run WHERE name = ?", (name,))
    if status == "ok" and name in ("kev", "nvd", "epss"):
        with db.connect() as conn:
            db.recompute_priority(conn)
    if status == "ok" and name in ("kev", "nvd") and cfg["collectors"].get("epss", {}).get("enabled", True):
        run_async("epss")  # enriquece as CVEs recém-coletadas
    if status == "ok" and name not in ("status", "infostealers"):  # esses geram os próprios alertas
        _scan_watchlist(cfg)
    with _lock:
        again = name in _again
        _again.discard(name)
    if again:
        run_async(name)
    return True


def run_async(name: str) -> bool:
    with _lock:
        if name in _running:
            _again.add(name)
            return False
    threading.Thread(target=run_collector, args=(name,), daemon=True).start()
    return True


def _due(name: str, ccfg: dict) -> bool:
    if not ccfg.get("enabled", True) or is_running(name):
        return False
    last = db.one("SELECT last_run, last_status FROM collector_runs WHERE name=?", (name,))
    if not last or not last["last_run"]:
        return True
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    elapsed = (now - datetime.fromisoformat(last["last_run"])).total_seconds()
    interval = max(5, float(ccfg.get("interval_minutes", 60)))
    if last["last_status"] == "erro":
        interval = min(interval, 30)  # após falha, tenta de novo em até 30 min
    return elapsed >= interval * 60


def _loop():
    last_purge = 0.0
    while not _stop.is_set():
        try:
            cfg = config.load()
            started = 0
            for name in REGISTRY:
                if _due(name, cfg["collectors"].get(name, {})):
                    if started:
                        _stop.wait(3)  # na inicialização quase todos estão atrasados: espaça para não brigarem pelo banco
                    run_async(name)
                    started += 1
            if time.time() - last_purge > 6 * 3600:
                db.purge(int(cfg.get("retention_days", 180)), int(cfg.get("news_retention_days", 30)))
                last_purge = time.time()
        except Exception:
            log.exception("Erro no agendador")
        _stop.wait(30)


def start():
    _stop.clear()
    threading.Thread(target=_loop, daemon=True, name="scheduler").start()


def stop():
    _stop.set()

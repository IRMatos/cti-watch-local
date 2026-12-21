"""Inicia o CTI Watch Local: python run.py"""
import webbrowser
import threading

import uvicorn

from ctiwatch import config

if __name__ == "__main__":
    cfg = config.load()
    host, port = cfg["server"]["host"], int(cfg["server"]["port"])
    url = f"http://{'localhost' if host in ('0.0.0.0', '127.0.0.1') else host}:{port}"
    print(f"CTI Watch Local em {url}  (Ctrl+C para sair)")
    threading.Timer(1.5, lambda: webbrowser.open(url)).start()
    uvicorn.run("ctiwatch.main:app", host=host, port=port, log_level="info")

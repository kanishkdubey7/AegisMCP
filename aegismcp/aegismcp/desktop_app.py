import os
import sys
import threading
import time
import urllib.request
from pathlib import Path

if sys.stdout is None:
    sys.stdout = open(os.devnull, "w")
if sys.stderr is None:
    sys.stderr = open(os.devnull, "w")

if getattr(sys, "frozen", False):
    BASE_DIR = Path(sys._MEIPASS)
else:
    BASE_DIR = Path(r"C:\aegismcp")
    sys.path.insert(0, str(BASE_DIR / "backend"))

import uvicorn
import webview
from fastapi.staticfiles import StaticFiles
from main import app

DIST_DIR = BASE_DIR / "frontend" / "dist"
if DIST_DIR.exists():
    app.mount("/", StaticFiles(directory=str(DIST_DIR), html=True), name="ui")


class BackgroundServer(uvicorn.Server):
    def install_signal_handlers(self):
        pass


def start_backend():
    config = uvicorn.Config(app, host="127.0.0.1", port=8000, log_config=None)
    server = BackgroundServer(config)
    server.run()


if __name__ == "__main__":
    t = threading.Thread(target=start_backend, daemon=True)
    t.start()

    for _ in range(60):
        try:
            urllib.request.urlopen("http://127.0.0.1:8000/api/logs", timeout=1)
            break
        except Exception:
            time.sleep(0.2)

    webview.create_window(
        "AegisMCP Security Center",
        "http://127.0.0.1:8000",
        width=1220,
        height=820,
        min_size=(960, 640),
    )
    webview.start()
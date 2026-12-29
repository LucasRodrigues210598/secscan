"""Inicia o backend e abre o SecScan como janela de app. Chamado pelo SecScan.bat."""
import os
import socket
import subprocess
import sys
import time
import urllib.request
import webbrowser
from pathlib import Path

ROOT = Path(__file__).resolve().parent
BACKEND = ROOT / "backend"
PY = BACKEND / "venv" / "Scripts" / "python.exe"
PYW = BACKEND / "venv" / "Scripts" / "pythonw.exe"
PORT = int(os.environ.get("SECSCAN_PORT", "8710"))
URL = f"http://127.0.0.1:{PORT}"
LOG = ROOT / "launcher.log"
PID_FILE = ROOT / "server.pid"

BROWSERS = [
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
]


def log(msg):
    with open(LOG, "a", encoding="utf-8") as fh:
        fh.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')}  {msg}\n")


def healthy():
    try:
        with urllib.request.urlopen(f"{URL}/health", timeout=1.5) as resp:
            return resp.status == 200
    except Exception:
        return False


def port_open():
    with socket.socket() as sock:
        sock.settimeout(0.4)
        return sock.connect_ex(("127.0.0.1", PORT)) == 0


def start_server():
    if not PY.exists():
        raise RuntimeError(f"Ambiente Python não encontrado em {PY}")
    detached = 0x00000008 | 0x00000200  # DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
    with open(LOG, "a", encoding="utf-8") as fh:
        proc = subprocess.Popen(
            [str(PY), "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(PORT)],
            cwd=str(BACKEND), stdout=fh, stderr=fh, creationflags=detached,
        )
    PID_FILE.write_text(str(proc.pid), encoding="ascii")
    for _ in range(60):
        time.sleep(0.5)
        if healthy():
            return proc.pid
    raise RuntimeError("O backend não respondeu em 30s. Veja launcher.log.")


def open_window():
    for path in BROWSERS:
        if os.path.exists(path):
            subprocess.Popen([path, f"--app={URL}", "--window-size=1440,940"])
            return path
    webbrowser.open(URL)
    return "navegador padrão"


def main():
    try:
        if port_open() and not healthy():
            raise RuntimeError(f"A porta {PORT} já está em uso por outro programa.")
        if not healthy():
            pid = start_server()
            log(f"backend iniciado pid={pid}")
        else:
            log("backend já estava no ar")
        browser = open_window()
        log(f"janela aberta com {browser}")
    except Exception as exc:
        log(f"ERRO: {exc}")
        try:
            import ctypes
            ctypes.windll.user32.MessageBoxW(
                None,
                f"O SecScan não abriu.\n\n{exc}\n\nDetalhes em launcher.log",
                "SecScan",
                0x10,
            )
        except Exception:
            pass
        sys.exit(1)


if __name__ == "__main__":
    main()

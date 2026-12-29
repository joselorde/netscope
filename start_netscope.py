import os
import secrets
import socket
import sys
import threading
import time
import webbrowser
from pathlib import Path

if not getattr(sys, "frozen", False):
    ROOT = Path(__file__).resolve().parent
    sys.path.insert(0, str(ROOT / "backend"))


def find_available_port(host: str, preferred: int) -> int:
    for port in (preferred, preferred + 1, preferred + 2, 0):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                s.bind((host, port))
                return s.getsockname()[1]
            except OSError:
                continue
    return preferred


def open_browser(url: str) -> None:
    time.sleep(1.3)
    webbrowser.open(url)


if __name__ == "__main__":
    host = os.environ.get("NETSCOPE_HOST", "127.0.0.1")
    preferred_port = int(os.environ.get("NETSCOPE_PORT", "8765"))
    port = find_available_port(host, preferred_port)
    session_token = os.environ.get("NETSCOPE_SESSION_TOKEN") or secrets.token_urlsafe(32)
    os.environ["NETSCOPE_SESSION_TOKEN"] = session_token
    os.environ["NETSCOPE_ACTIVE_HOST"] = host
    os.environ["NETSCOPE_ACTIVE_PORT"] = str(port)

    import uvicorn
    from app.main import app

    base_url = f"http://{host}:{port}"
    auth_url = f"{base_url}/#token={session_token}"

    print("=" * 54)
    print("  NetScope — Network Intelligence & Diagnostics")
    print(f"  Running at: {base_url} (authenticated local session)")
    print("  Close this window or press Ctrl+C to stop.")
    print("=" * 54)

    if os.environ.get("NETSCOPE_NO_BROWSER") != "1":
        threading.Thread(target=open_browser, args=(auth_url,), daemon=True).start()

    uvicorn.run(app, host=host, port=port, reload=False, log_level="warning")

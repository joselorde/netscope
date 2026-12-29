import json
import os
import statistics
import threading
import time
import urllib.request
from datetime import datetime
from typing import Any, Dict, List

from . import db

_lock = threading.Lock()
_stop_event = threading.Event()
_state: Dict[str, Any] = {
    "running": False,
    "phase": "idle",
    "isp": "",
    "public_ip": "",
    "city": "",
    "server": "Cloudflare Edge",
    "ping_ms": None,
    "jitter_ms": None,
    "download_mbps": 0.0,
    "upload_mbps": 0.0,
    "current_mbps": 0.0,
    "download_samples": [],
    "upload_samples": [],
    "error": "",
    "started_at": "",
    "finished_at": "",
}


def _load_history() -> List[Dict[str, Any]]:
    try:
        raw = db.get_settings().get("speedtest_history", [])
        if isinstance(raw, list):
            return raw
        data = json.loads(raw) if isinstance(raw, str) else []
        return data if isinstance(data, list) else []
    except Exception:
        return []


def _save_history_entry(entry: Dict[str, Any]) -> None:
    try:
        hist = _load_history()
        hist.insert(0, entry)
        db.save_settings({"speedtest_history": hist[:50]})
    except Exception:
        pass


def get_status() -> Dict[str, Any]:
    with _lock:
        snap = dict(_state)
        snap["download_samples"] = list(_state["download_samples"])
        snap["upload_samples"] = list(_state["upload_samples"])
    snap["history"] = _load_history()
    return snap


def _fetch_meta() -> Dict[str, str]:
    info = {"isp": "ISP Local", "public_ip": "", "city": "", "server": "Cloudflare Edge"}
    # Try Cloudflare meta first (fast, HTTPS, returns colo + ip + city + asOrganization)
    try:
        req = urllib.request.Request(
            "https://speed.cloudflare.com/meta",
            headers={"User-Agent": "NetScope/2.0"},
        )
        with urllib.request.urlopen(req, timeout=4) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="ignore"))
            info["public_ip"] = str(data.get("clientIp") or "")
            info["isp"] = str(data.get("asOrganization") or info["isp"])
            city = str(data.get("city") or "")
            country = str(data.get("country") or "")
            info["city"] = f"{city}, {country}".strip(", ") if city else country
            colo = str(data.get("colo") or "")
            if colo:
                info["server"] = f"Cloudflare ({colo})"
            return info
    except Exception:
        pass
    return info


def _measure_ping() -> tuple[float, float]:
    rtts: List[float] = []
    url = "https://speed.cloudflare.com/__down?bytes=0"
    for i in range(9):
        if _stop_event.is_set():
            break
        t0 = time.perf_counter()
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "NetScope/2.0", "Cache-Control": "no-cache"})
            with urllib.request.urlopen(req, timeout=4) as resp:
                resp.read()
            ms = (time.perf_counter() - t0) * 1000.0
            # Discard the very first TLS handshake warmup sample if we have others
            if i > 0:
                rtts.append(ms)
        except Exception:
            pass
        time.sleep(0.06)

    if not rtts:
        return 0.0, 0.0
    ping_ms = round(min(rtts) if len(rtts) < 3 else statistics.median(rtts), 1)
    diffs = [abs(rtts[i] - rtts[i - 1]) for i in range(1, len(rtts))]
    jitter_ms = round(statistics.mean(diffs), 1) if diffs else 0.0
    return ping_ms, jitter_ms


def _measure_download(duration_s: float = 6.5, streams: int = 4) -> float:
    total_bytes = [0]
    b_lock = threading.Lock()
    t_start = time.perf_counter()
    done_flag = threading.Event()

    def worker():
        url = "https://speed.cloudflare.com/__down?bytes=25000000"
        while not done_flag.is_set() and not _stop_event.is_set():
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "NetScope/2.0"})
                with urllib.request.urlopen(req, timeout=8) as resp:
                    while not done_flag.is_set() and not _stop_event.is_set():
                        chunk = resp.read(131072)
                        if not chunk:
                            break
                        with b_lock:
                            total_bytes[0] += len(chunk)
            except Exception:
                time.sleep(0.1)

    threads = [threading.Thread(target=worker, daemon=True) for _ in range(streams)]
    for t in threads:
        t.start()

    last_bytes = 0
    last_ts = t_start
    samples: List[float] = []

    while (time.perf_counter() - t_start) < duration_s and not _stop_event.is_set():
        time.sleep(0.25)
        now = time.perf_counter()
        with b_lock:
            cur_b = total_bytes[0]
        dt = max(0.05, now - last_ts)
        inst_mbps = round(((cur_b - last_bytes) * 8.0) / (dt * 1_000_000.0), 1)
        avg_mbps = round((cur_b * 8.0) / (max(0.1, now - t_start) * 1_000_000.0), 1)
        last_bytes = cur_b
        last_ts = now
        if inst_mbps > 0:
            samples.append(inst_mbps)
        with _lock:
            _state["current_mbps"] = inst_mbps if inst_mbps > 0 else avg_mbps
            _state["download_mbps"] = avg_mbps
            _state["download_samples"] = samples[-36:]

    done_flag.set()
    for t in threads:
        t.join(timeout=1.5)

    elapsed = max(0.1, time.perf_counter() - t_start)
    final_mbps = round((total_bytes[0] * 8.0) / (elapsed * 1_000_000.0), 1)
    # Use top-half median if available (avoids TCP slow-start drag)
    if len(samples) >= 6:
        steady = samples[len(samples) // 3 :]
        final_mbps = round(statistics.mean(steady), 1)
    with _lock:
        _state["download_mbps"] = final_mbps
        _state["current_mbps"] = final_mbps
    return final_mbps


def _measure_upload(duration_s: float = 6.5, streams: int = 3) -> float:
    total_bytes = [0]
    b_lock = threading.Lock()
    t_start = time.perf_counter()
    done_flag = threading.Event()
    payload = os.urandom(1_048_576)  # 1 MB per POST chunk

    def worker():
        url = "https://speed.cloudflare.com/__up"
        while not done_flag.is_set() and not _stop_event.is_set():
            try:
                req = urllib.request.Request(
                    url,
                    data=payload,
                    method="POST",
                    headers={
                        "User-Agent": "NetScope/2.0",
                        "Content-Type": "application/octet-stream",
                    },
                )
                with urllib.request.urlopen(req, timeout=8) as resp:
                    resp.read()
                with b_lock:
                    total_bytes[0] += len(payload)
            except Exception:
                time.sleep(0.15)

    threads = [threading.Thread(target=worker, daemon=True) for _ in range(streams)]
    for t in threads:
        t.start()

    last_bytes = 0
    last_ts = t_start
    samples: List[float] = []

    while (time.perf_counter() - t_start) < duration_s and not _stop_event.is_set():
        time.sleep(0.3)
        now = time.perf_counter()
        with b_lock:
            cur_b = total_bytes[0]
        dt = max(0.05, now - last_ts)
        inst_mbps = round(((cur_b - last_bytes) * 8.0) / (dt * 1_000_000.0), 1)
        avg_mbps = round((cur_b * 8.0) / (max(0.1, now - t_start) * 1_000_000.0), 1)
        last_bytes = cur_b
        last_ts = now
        val = inst_mbps if inst_mbps > 0 else avg_mbps
        if val > 0:
            samples.append(val)
        with _lock:
            _state["current_mbps"] = val
            _state["upload_mbps"] = avg_mbps
            _state["upload_samples"] = samples[-36:]

    done_flag.set()
    for t in threads:
        t.join(timeout=2.0)

    elapsed = max(0.1, time.perf_counter() - t_start)
    final_mbps = round((total_bytes[0] * 8.0) / (elapsed * 1_000_000.0), 1)
    with _lock:
        _state["upload_mbps"] = final_mbps
        _state["current_mbps"] = final_mbps
    return final_mbps


def _run_worker() -> None:
    try:
        meta = _fetch_meta()
        with _lock:
            _state.update(meta)
            _state["phase"] = "ping"

        ping_ms, jitter_ms = _measure_ping()
        with _lock:
            _state["ping_ms"] = ping_ms
            _state["jitter_ms"] = jitter_ms
            if _stop_event.is_set():
                _state["phase"] = "idle"
                _state["running"] = False
                return
            _state["phase"] = "download"

        dl = _measure_download()
        if _stop_event.is_set():
            with _lock:
                _state["phase"] = "idle"
                _state["running"] = False
            return

        with _lock:
            _state["phase"] = "upload"
            _state["current_mbps"] = 0.0

        ul = _measure_upload()
        finished = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with _lock:
            _state["phase"] = "done"
            _state["running"] = False
            _state["finished_at"] = finished
            _state["current_mbps"] = dl
            entry = {
                "timestamp": finished,
                "isp": _state["isp"],
                "public_ip": _state["public_ip"],
                "city": _state["city"],
                "server": _state["server"],
                "ping_ms": ping_ms,
                "jitter_ms": jitter_ms,
                "download_mbps": dl,
                "upload_mbps": ul,
            }
        _save_history_entry(entry)
    except Exception as exc:
        with _lock:
            _state["phase"] = "error"
            _state["error"] = str(exc)
            _state["running"] = False


def start_speedtest() -> Dict[str, Any]:
    with _lock:
        if _state["running"]:
            return {"started": False, "message": "Speedtest já em curso"}
        _stop_event.clear()
        _state.update(
            {
                "running": True,
                "phase": "ping",
                "ping_ms": None,
                "jitter_ms": None,
                "download_mbps": 0.0,
                "upload_mbps": 0.0,
                "current_mbps": 0.0,
                "download_samples": [],
                "upload_samples": [],
                "error": "",
                "started_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "finished_at": "",
            }
        )
    threading.Thread(target=_run_worker, daemon=True).start()
    return {"started": True}


def stop_speedtest() -> Dict[str, Any]:
    _stop_event.set()
    with _lock:
        _state["running"] = False
        _state["phase"] = "idle"
    return {"stopped": True}

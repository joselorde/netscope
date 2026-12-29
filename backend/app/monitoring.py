import platform
import re
import socket
import subprocess
import time
from datetime import datetime
from typing import Any, Dict, List

import psutil

_last_io: Dict[str, Any] = {"ts": 0.0, "counters": {}}


def get_live_traffic() -> Dict[str, Any]:
    global _last_io
    now = time.perf_counter()
    counters = psutil.net_io_counters(pernic=True)
    prev_ts = _last_io["ts"]
    prev_c = _last_io["counters"]
    dt = max(0.1, now - prev_ts) if prev_ts > 0 else 1.0

    interfaces = []
    total_rx_bps = 0.0
    total_tx_bps = 0.0

    for name, c in counters.items():
        if prev_ts > 0 and name in prev_c:
            rx_bps = max(0.0, (c.bytes_recv - prev_c[name].bytes_recv) / dt)
            tx_bps = max(0.0, (c.bytes_sent - prev_c[name].bytes_sent) / dt)
        else:
            rx_bps = 0.0
            tx_bps = 0.0
        total_rx_bps += rx_bps
        total_tx_bps += tx_bps
        interfaces.append(
            {
                "name": name,
                "rx_kbps": round(rx_bps / 1024.0, 2),
                "tx_kbps": round(tx_bps / 1024.0, 2),
                "bytes_recv_mb": round(c.bytes_recv / (1024 * 1024), 2),
                "bytes_sent_mb": round(c.bytes_sent / (1024 * 1024), 2),
                "packets_recv": c.packets_recv,
                "packets_sent": c.packets_sent,
                "errin": c.errin,
                "errout": c.errout,
                "dropin": c.dropin,
                "dropout": c.dropout,
            }
        )

    _last_io = {"ts": now, "counters": counters}
    interfaces.sort(key=lambda x: -(x["rx_kbps"] + x["tx_kbps"]))

    return {
        "timestamp": datetime.now().strftime("%H:%M:%S"),
        "total_rx_kbps": round(total_rx_bps / 1024.0, 2),
        "total_tx_kbps": round(total_tx_bps / 1024.0, 2),
        "interfaces": interfaces,
    }


def get_active_connections(limit: int = 120) -> List[Dict[str, Any]]:
    pid_names: Dict[int, str] = {}
    for p in psutil.process_iter(["pid", "name"]):
        try:
            pid_names[p.info["pid"]] = p.info["name"] or ""
        except Exception:
            pass

    rows: List[Dict[str, Any]] = []
    try:
        for c in psutil.net_connections(kind="inet"):
            laddr = f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else ""
            raddr = f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else ""
            proto = "TCP" if c.type == socket.SOCK_STREAM else "UDP"
            rows.append(
                {
                    "pid": c.pid or 0,
                    "process": pid_names.get(c.pid or 0, "System"),
                    "protocol": proto,
                    "local": laddr,
                    "remote": raddr,
                    "status": c.status or "-",
                }
            )
    except Exception:
        pass

    # Prioritize ESTABLISHED then LISTEN
    order = {"ESTABLISHED": 0, "LISTEN": 1, "SYN_SENT": 2, "TIME_WAIT": 3}
    rows.sort(key=lambda r: (order.get(r["status"], 9), r["process"].lower()))
    return rows[:limit]


def get_wifi_analysis() -> Dict[str, Any]:
    current: Dict[str, Any] = {}
    networks: List[Dict[str, Any]] = []

    try:
        out = subprocess.check_output(
            ["netsh", "wlan", "show", "interfaces"],
            stderr=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            errors="ignore",
            timeout=5,
        )
        for line in out.splitlines():
            if ":" in line:
                k, v = [x.strip() for x in line.split(":", 1)]
                kl = k.lower()
                if kl == "ssid" and "bssid" not in kl:
                    current["ssid"] = v
                elif kl == "bssid":
                    current["bssid"] = v
                elif "signal" in kl or "sinal" in kl:
                    current["signal"] = v
                elif "channel" in kl or "canal" in kl:
                    current["channel"] = v
                elif "radio" in kl or "rádio" in kl:
                    current["radio"] = v
                elif "receive rate" in kl or "receção" in kl or "recebimento" in kl:
                    current["rx_rate"] = v
                elif "transmit rate" in kl or "transmissão" in kl:
                    current["tx_rate"] = v
                elif "state" in kl or "estado" in kl:
                    current["state"] = v
    except Exception:
        pass

    try:
        out = subprocess.check_output(
            ["netsh", "wlan", "show", "networks", "mode=bssid"],
            stderr=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            errors="ignore",
            timeout=6,
        )
        cur_ssid = ""
        cur_auth = ""
        cur_bssid: Dict[str, Any] = {}
        for line in out.splitlines():
            s = line.strip()
            if re.match(r"^SSID\s+\d+\s*:", s, re.IGNORECASE):
                if cur_bssid:
                    networks.append(cur_bssid)
                    cur_bssid = {}
                cur_ssid = s.split(":", 1)[1].strip() or "(Hidden)"
            elif ("authentication" in s.lower() or "autenticação" in s.lower()) and ":" in s:
                cur_auth = s.split(":", 1)[1].strip()
            elif re.match(r"^BSSID\s+\d+\s*:", s, re.IGNORECASE):
                if cur_bssid:
                    networks.append(cur_bssid)
                cur_bssid = {"ssid": cur_ssid, "auth": cur_auth, "bssid": s.split(":", 1)[1].strip(), "signal_pct": 0, "channel": 0, "radio": ""}
            elif cur_bssid and ":" in s:
                k, v = [x.strip() for x in s.split(":", 1)]
                kl = k.lower()
                if "signal" in kl or "sinal" in kl:
                    m = re.search(r"(\d+)", v)
                    cur_bssid["signal_pct"] = int(m.group(1)) if m else 0
                elif "channel" in kl or "canal" in kl:
                    m = re.search(r"(\d+)", v)
                    cur_bssid["channel"] = int(m.group(1)) if m else 0
                elif "radio" in kl or "rádio" in kl:
                    cur_bssid["radio"] = v
        if cur_bssid:
            networks.append(cur_bssid)
    except Exception:
        pass

    channel_counts: Dict[int, int] = {}
    for n in networks:
        ch = n.get("channel", 0)
        if ch:
            channel_counts[ch] = channel_counts.get(ch, 0) + 1

    channel_usage = [{"channel": ch, "count": cnt, "band": "2.4 GHz" if ch <= 14 else "5 GHz"} for ch, cnt in sorted(channel_counts.items())]
    networks.sort(key=lambda x: -x.get("signal_pct", 0))

    return {
        "available": bool(current or networks),
        "current": current,
        "networks": networks,
        "channel_usage": channel_usage,
    }


def get_local_pc_diagnostics() -> Dict[str, Any]:
    cpu_per_core = psutil.cpu_percent(interval=0.2, percpu=True)
    cpu_pct = round(sum(cpu_per_core) / len(cpu_per_core), 1) if cpu_per_core else psutil.cpu_percent(interval=0.1)
    freq = psutil.cpu_freq()
    mem = psutil.virtual_memory()
    swap = psutil.swap_memory()
    net = psutil.net_io_counters()
    boot_ts = psutil.boot_time()
    uptime_sec = int(time.time() - boot_ts)

    disks = []
    for part in psutil.disk_partitions(all=False):
        try:
            u = psutil.disk_usage(part.mountpoint)
            disks.append(
                {
                    "device": part.device,
                    "mountpoint": part.mountpoint,
                    "fstype": part.fstype,
                    "total_gb": round(u.total / (1024**3), 1),
                    "used_gb": round(u.used / (1024**3), 1),
                    "free_gb": round(u.free / (1024**3), 1),
                    "percent": u.percent,
                }
            )
        except Exception:
            pass

    procs = []
    for p in psutil.process_iter(["pid", "name", "cpu_percent", "memory_info", "status"]):
        try:
            info = p.info
            mem_mb = round((info["memory_info"].rss if info["memory_info"] else 0) / (1024 * 1024), 1)
            procs.append(
                {
                    "pid": info["pid"],
                    "name": info["name"] or "",
                    "cpu_percent": round(info["cpu_percent"] or 0.0, 1),
                    "memory_mb": mem_mb,
                    "status": info["status"] or "",
                }
            )
        except Exception:
            pass
    procs.sort(key=lambda x: -x["memory_mb"])

    return {
        "timestamp": datetime.now().strftime("%H:%M:%S"),
        "hostname": socket.gethostname(),
        "os": f"{platform.system()} {platform.release()}",
        "os_version": platform.version(),
        "architecture": platform.machine(),
        "processor": platform.processor(),
        "cpu_cores_physical": psutil.cpu_count(logical=False) or 0,
        "cpu_cores_logical": psutil.cpu_count(logical=True) or 0,
        "cpu_percent": cpu_pct,
        "cpu_per_core": [{"core": f"C{i}", "percent": round(v, 1)} for i, v in enumerate(cpu_per_core)],
        "cpu_freq_mhz": round(freq.current, 0) if freq else 0,
        "memory": {
            "total_gb": round(mem.total / (1024**3), 2),
            "used_gb": round(mem.used / (1024**3), 2),
            "available_gb": round(mem.available / (1024**3), 2),
            "percent": mem.percent,
        },
        "swap": {"total_gb": round(swap.total / (1024**3), 2), "used_gb": round(swap.used / (1024**3), 2), "percent": swap.percent},
        "net_totals": {"sent_mb": round(net.bytes_sent / (1024 * 1024), 1), "recv_mb": round(net.bytes_recv / (1024 * 1024), 1)},
        "uptime_hours": round(uptime_sec / 3600.0, 1),
        "boot_time": datetime.fromtimestamp(boot_ts).strftime("%Y-%m-%d %H:%M:%S"),
        "disks": disks,
        "top_processes": procs[:25],
    }

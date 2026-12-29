import json
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

if getattr(sys, "frozen", False):
    DATA_DIR = Path(sys.executable).resolve().parent / "data"
else:
    DATA_DIR = Path(__file__).resolve().parent.parent / "data"
DATA_DIR.mkdir(parents=True, exist_ok=True)
DB_PATH = DATA_DIR / "netscope.db"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(str(DB_PATH), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    conn = get_conn()
    cur = conn.cursor()
    cur.executescript(
        """
        CREATE TABLE IF NOT EXISTS devices (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_key TEXT UNIQUE NOT NULL,
            ip TEXT NOT NULL,
            mac TEXT DEFAULT '',
            hostname TEXT DEFAULT '',
            vendor TEXT DEFAULT '',
            device_type TEXT DEFAULT 'unknown',
            criticality TEXT DEFAULT 'normal',
            alias TEXT DEFAULT '',
            comment TEXT DEFAULT '',
            favorite INTEGER DEFAULT 0,
            status TEXT DEFAULT 'online',
            response_ms REAL DEFAULT NULL,
            open_ports TEXT DEFAULT '[]',
            services TEXT DEFAULT '[]',
            shares TEXT DEFAULT '[]',
            os_hint TEXT DEFAULT '',
            subnet TEXT DEFAULT '',
            first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL,
            is_new INTEGER DEFAULT 1
        );

        CREATE TABLE IF NOT EXISTS scan_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            subnet TEXT NOT NULL,
            started_at TEXT NOT NULL,
            finished_at TEXT NOT NULL,
            total_scanned INTEGER DEFAULT 0,
            online_hosts INTEGER DEFAULT 0,
            new_hosts INTEGER DEFAULT 0,
            security_score INTEGER DEFAULT 100,
            summary_json TEXT DEFAULT '{}'
        );

        CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS wol_targets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            ip TEXT DEFAULT '',
            mac TEXT UNIQUE NOT NULL,
            broadcast TEXT DEFAULT '255.255.255.255',
            port INTEGER DEFAULT 9,
            notes TEXT DEFAULT '',
            last_woken TEXT DEFAULT '',
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS audit_snapshots (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            label TEXT NOT NULL,
            notes TEXT DEFAULT '',
            created_at TEXT NOT NULL,
            security_score INTEGER DEFAULT 100,
            grade TEXT DEFAULT 'A',
            online_hosts INTEGER DEFAULT 0,
            findings_count INTEGER DEFAULT 0,
            sha256 TEXT DEFAULT '',
            payload_json TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            action TEXT NOT NULL,
            target TEXT DEFAULT '',
            status TEXT DEFAULT 'ok',
            detail TEXT DEFAULT ''
        );
        """
    )
    # Safe migration if existing DB lacks criticality column
    cols = [r[1] for r in cur.execute("PRAGMA table_info(devices)").fetchall()]
    if "criticality" not in cols:
        cur.execute("ALTER TABLE devices ADD COLUMN criticality TEXT DEFAULT 'normal'")
    conn.commit()
    conn.close()


def _row_to_device(row: sqlite3.Row) -> Dict[str, Any]:
    d = dict(row)
    for field in ("open_ports", "services", "shares"):
        try:
            d[field] = json.loads(d.get(field) or "[]")
        except Exception:
            d[field] = []
    d["favorite"] = bool(d.get("favorite", 0))
    d["is_new"] = bool(d.get("is_new", 0))
    d["criticality"] = d.get("criticality") or "normal"
    return d


def upsert_device(device: Dict[str, Any]) -> Dict[str, Any]:
    conn = get_conn()
    cur = conn.cursor()
    mac = (device.get("mac") or "").upper().strip()
    ip = (device.get("ip") or "").strip()
    device_key = mac if mac and mac != "00:00:00:00:00:00" else f"IP:{ip}"
    now = utc_now()

    cur.execute("SELECT * FROM devices WHERE device_key = ?", (device_key,))
    existing = cur.fetchone()

    open_ports_json = json.dumps(device.get("open_ports", []))
    services_json = json.dumps(device.get("services", []))
    shares_json = json.dumps(device.get("shares", []))

    if existing:
        cur.execute(
            """
            UPDATE devices
            SET ip = ?, mac = ?, hostname = ?, vendor = ?, device_type = ?,
                status = ?, response_ms = ?, open_ports = ?, services = ?, shares = ?,
                os_hint = ?, subnet = ?, last_seen = ?, is_new = 0
            WHERE device_key = ?
            """,
            (
                ip,
                mac or existing["mac"],
                device.get("hostname") or existing["hostname"],
                device.get("vendor") or existing["vendor"],
                device.get("device_type") or existing["device_type"],
                device.get("status", "online"),
                device.get("response_ms"),
                open_ports_json,
                services_json,
                shares_json,
                device.get("os_hint") or existing["os_hint"],
                device.get("subnet") or existing["subnet"],
                now,
                device_key,
            ),
        )
        is_new = False
    else:
        cur.execute(
            """
            INSERT INTO devices (
                device_key, ip, mac, hostname, vendor, device_type, criticality, alias, comment,
                favorite, status, response_ms, open_ports, services, shares, os_hint,
                subnet, first_seen, last_seen, is_new
            ) VALUES (?, ?, ?, ?, ?, ?, 'normal', '', '', 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
            """,
            (
                device_key,
                ip,
                mac,
                device.get("hostname", ""),
                device.get("vendor", ""),
                device.get("device_type", "unknown"),
                device.get("status", "online"),
                device.get("response_ms"),
                open_ports_json,
                services_json,
                shares_json,
                device.get("os_hint", ""),
                device.get("subnet", ""),
                now,
                now,
            ),
        )
        is_new = True

    conn.commit()
    cur.execute("SELECT * FROM devices WHERE device_key = ?", (device_key,))
    res = _row_to_device(cur.fetchone())
    res["is_new"] = is_new
    conn.close()
    return res


def mark_subnet_offline(subnet: str, online_keys: List[str]) -> None:
    conn = get_conn()
    cur = conn.cursor()
    if online_keys:
        placeholders = ",".join("?" for _ in online_keys)
        cur.execute(
            f"UPDATE devices SET status = 'offline' WHERE subnet = ? AND device_key NOT IN ({placeholders})",
            [subnet, *online_keys],
        )
    else:
        cur.execute("UPDATE devices SET status = 'offline' WHERE subnet = ?", (subnet,))
    conn.commit()
    conn.close()


def list_devices(only_favorites: bool = False) -> List[Dict[str, Any]]:
    conn = get_conn()
    cur = conn.cursor()
    if only_favorites:
        cur.execute("SELECT * FROM devices WHERE favorite = 1 ORDER BY status DESC, ip ASC")
    else:
        cur.execute("SELECT * FROM devices ORDER BY favorite DESC, status DESC, ip ASC")
    rows = [_row_to_device(r) for r in cur.fetchall()]
    conn.close()
    return rows


def update_device_meta(
    device_id: int,
    alias: Optional[str] = None,
    comment: Optional[str] = None,
    favorite: Optional[bool] = None,
    device_type: Optional[str] = None,
    criticality: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT * FROM devices WHERE id = ?", (device_id,))
    row = cur.fetchone()
    if not row:
        conn.close()
        return None

    new_alias = row["alias"] if alias is None else alias
    new_comment = row["comment"] if comment is None else comment
    new_fav = row["favorite"] if favorite is None else (1 if favorite else 0)
    new_type = row["device_type"] if device_type is None else device_type
    new_crit = (row["criticality"] or "normal") if criticality is None else criticality

    cur.execute(
        "UPDATE devices SET alias = ?, comment = ?, favorite = ?, device_type = ?, criticality = ? WHERE id = ?",
        (new_alias, new_comment, new_fav, new_type, new_crit, device_id),
    )
    conn.commit()
    cur.execute("SELECT * FROM devices WHERE id = ?", (device_id,))
    res = _row_to_device(cur.fetchone())
    conn.close()
    return res


def delete_device(device_id: int) -> bool:
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("DELETE FROM devices WHERE id = ?", (device_id,))
    deleted = cur.rowcount > 0
    conn.commit()
    conn.close()
    return deleted


def record_scan_history(
    subnet: str,
    started_at: str,
    finished_at: str,
    total_scanned: int,
    online_hosts: int,
    new_hosts: int,
    security_score: int,
    summary: Dict[str, Any],
) -> int:
    conn = get_conn()
    cur = conn.cursor()
    cur.execute(
        """
        INSERT INTO scan_history (
            subnet, started_at, finished_at, total_scanned, online_hosts,
            new_hosts, security_score, summary_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (subnet, started_at, finished_at, total_scanned, online_hosts, new_hosts, security_score, json.dumps(summary)),
    )
    conn.commit()
    scan_id = cur.lastrowid
    conn.close()
    return scan_id


def list_scan_history(limit: int = 30) -> List[Dict[str, Any]]:
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT * FROM scan_history ORDER BY id DESC LIMIT ?", (limit,))
    rows = []
    for r in cur.fetchall():
        d = dict(r)
        try:
            d["summary"] = json.loads(d.pop("summary_json") or "{}")
        except Exception:
            d["summary"] = {}
        rows.append(d)
    conn.close()
    return rows


def get_settings() -> Dict[str, Any]:
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT key, value FROM settings")
    res = {}
    for row in cur.fetchall():
        try:
            res[row["key"]] = json.loads(row["value"])
        except Exception:
            res[row["key"]] = row["value"]
    conn.close()
    return res


def save_settings(updates: Dict[str, Any]) -> Dict[str, Any]:
    conn = get_conn()
    cur = conn.cursor()
    for k, v in updates.items():
        cur.execute(
            "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (k, json.dumps(v)),
        )
    conn.commit()
    conn.close()
    return get_settings()


def record_audit_log(action: str, target: str = "", status: str = "ok", detail: str = "") -> None:
    try:
        conn = get_conn()
        cur = conn.cursor()
        cur.execute(
            "INSERT INTO audit_log (created_at, action, target, status, detail) VALUES (?, ?, ?, ?, ?)",
            (utc_now(), action[:80], target[:120], status[:32], detail[:300]),
        )
        cur.execute("DELETE FROM audit_log WHERE id NOT IN (SELECT id FROM audit_log ORDER BY id DESC LIMIT 500)")
        conn.commit()
        conn.close()
    except Exception:
        pass


def list_audit_log(limit: int = 100) -> List[Dict[str, Any]]:
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (max(1, min(500, int(limit))),))
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows

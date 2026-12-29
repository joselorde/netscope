import ipaddress
import os
import re
import shutil
import socket
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import db, infra, scanner

_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")
_WQL_SAFE_RE = re.compile(
    r"^SELECT\s+[A-Za-z0-9_,\s*]+\s+FROM\s+Win32_[A-Za-z0-9_]+(?:\s+WHERE\s+[A-Za-z0-9_\s='\".,-]+)?$",
    re.IGNORECASE,
)



def _require_windows() -> None:
    """Windows-only tools (explorer, shutdown, PowerShell/WMI) are disabled on Linux (netscope-9)."""
    if os.name != "nt":
        raise ValueError("Funcionalidade disponível apenas no NetScope para Windows.")

def _validate_ip(value: str) -> str:
    target = (value or "").strip()
    try:
        return str(ipaddress.ip_address(target))
    except ValueError:
        raise ValueError("Endereço IP inválido.")


def _validate_host(value: str) -> str:
    target = (value or "").strip()
    if not target or len(target) > 253 or target.startswith("-"):
        raise ValueError("Host/IP inválido.")
    try:
        return str(ipaddress.ip_address(target))
    except ValueError:
        if _HOSTNAME_RE.match(target):
            return target
        raise ValueError("Host/IP contém caracteres não permitidos.")


def _validate_wql(wql: str) -> str:
    q = (wql or "").strip()
    if not q or len(q) > 300:
        raise ValueError("Consulta WQL inválida.")
    if any(tok in q for tok in (";", "$", "`", "|", "&", "\n", "\r")):
        raise ValueError("Consulta WQL contém caracteres proibidos.")
    if not _WQL_SAFE_RE.match(q):
        raise ValueError("Apenas consultas WQL SELECT só de leitura sobre classes Win32_* são permitidas.")
    return q


def list_wol_targets() -> List[Dict[str, Any]]:
    conn = db.get_conn()
    cur = conn.cursor()
    cur.execute("SELECT * FROM wol_targets ORDER BY name ASC")
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows


def add_wol_target(name: str, mac: str, ip: str = "", broadcast: str = "255.255.255.255", port: int = 9, notes: str = "") -> Dict[str, Any]:
    clean_mac = mac.strip().upper().replace("-", ":")
    if len(re.sub(r"[^0-9A-F]", "", clean_mac)) != 12:
        raise ValueError(f"Endereço MAC inválido: {mac}")
    conn = db.get_conn()
    cur = conn.cursor()
    now = db.utc_now()
    cur.execute(
        """
        INSERT INTO wol_targets (name, ip, mac, broadcast, port, notes, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(mac) DO UPDATE SET
            name = excluded.name,
            ip = CASE WHEN excluded.ip != '' THEN excluded.ip ELSE wol_targets.ip END,
            broadcast = excluded.broadcast,
            port = excluded.port,
            notes = CASE WHEN excluded.notes != '' THEN excluded.notes ELSE wol_targets.notes END
        """,
        (name or ip or clean_mac, ip, clean_mac, broadcast or "255.255.255.255", int(port or 9), notes, now),
    )
    conn.commit()
    cur.execute("SELECT * FROM wol_targets WHERE mac = ?", (clean_mac,))
    row = dict(cur.fetchone())
    conn.close()
    return row


def delete_wol_target(target_id: int) -> bool:
    conn = db.get_conn()
    cur = conn.cursor()
    cur.execute("DELETE FROM wol_targets WHERE id = ?", (target_id,))
    ok = cur.rowcount > 0
    conn.commit()
    conn.close()
    return ok


def wake_wol_target(target_id: int) -> Dict[str, Any]:
    conn = db.get_conn()
    cur = conn.cursor()
    cur.execute("SELECT * FROM wol_targets WHERE id = ?", (target_id,))
    row = cur.fetchone()
    if not row:
        conn.close()
        raise ValueError("Alvo WoL não encontrado")
    t = dict(row)
    res = scanner.send_wol(t["mac"], t.get("broadcast") or "255.255.255.255", int(t.get("port") or 9))
    now = db.utc_now()
    cur.execute("UPDATE wol_targets SET last_woken = ? WHERE id = ?", (now, target_id))
    conn.commit()
    conn.close()
    return {**res, "id": target_id, "name": t["name"], "last_woken": now}


def launch_local_tool(tool: str, ip: str, port: Optional[int] = None, custom_cmd: str = "") -> Dict[str, Any]:
    _require_windows()
    target = _validate_ip(ip)
    if port is not None:
        port = int(port)
        if not (1 <= port <= 65535):
            raise ValueError("Porta inválida (1-65535).")
    if custom_cmd and custom_cmd.strip():
        raise ValueError("Execução de comandos arbitrários desativada por segurança; utilize apenas ferramentas integradas.")

    tool_l = (tool or "").strip().lower()
    if tool_l == "explorer":
        subprocess.Popen(["explorer.exe", f"\\\\{target}"])
        db.record_audit_log("launch_tool", target, "ok", "explorer")
        return {"launched": True, "command": f"explorer \\\\{target}"}
    if tool_l == "rdp":
        addr = f"{target}:{port}" if port and port != 3389 else target
        subprocess.Popen(["mstsc.exe", f"/v:{addr}"])
        db.record_audit_log("launch_tool", target, "ok", "rdp")
        return {"launched": True, "command": f"mstsc /v:{addr}"}
    if tool_l == "ssh":
        ssh_bin = shutil.which("ssh") or r"C:\Windows\System32\OpenSSH\ssh.exe"
        if not Path(ssh_bin).is_file():
            raise ValueError("Cliente OpenSSH (ssh.exe) não encontrado.")
        cmd = [ssh_bin]
        if port and port != 22:
            cmd.extend(["-p", str(port)])
        cmd.append(target)
        subprocess.Popen(cmd, creationflags=getattr(subprocess, "CREATE_NEW_CONSOLE", 0))
        db.record_audit_log("launch_tool", target, "ok", "ssh")
        return {"launched": True, "command": " ".join(cmd)}
    if tool_l == "telnet":
        telnet_bin = shutil.which("telnet")
        if not telnet_bin:
            raise ValueError("Cliente telnet.exe não encontrado.")
        cmd = [telnet_bin, target, str(port or 23)]
        subprocess.Popen(cmd, creationflags=getattr(subprocess, "CREATE_NEW_CONSOLE", 0))
        db.record_audit_log("launch_tool", target, "ok", "telnet")
        return {"launched": True, "command": " ".join(cmd)}
    if tool_l == "ftp":
        subprocess.Popen(["explorer.exe", f"ftp://{target}"])
        db.record_audit_log("launch_tool", target, "ok", "ftp")
        return {"launched": True, "command": f"ftp://{target}"}
    raise ValueError(f"Ferramenta não suportada: {tool}")


def remote_shutdown(ip: str, action: str = "shutdown", timeout_sec: int = 30, force: bool = False, comment: str = "") -> Dict[str, Any]:
    _require_windows()
    target = _validate_ip(ip)
    safe_comment = re.sub(r"[\r\n\x00]", " ", (comment or "")).strip()[:120]
    if action == "abort":
        cmd = ["shutdown", "/a", "/m", f"\\\\{target}"]
    elif action == "reboot":
        cmd = ["shutdown", "/r", "/m", f"\\\\{target}", "/t", str(max(0, min(3600, int(timeout_sec))))]
        if force:
            cmd.append("/f")
        if safe_comment:
            cmd.extend(["/c", safe_comment])
    else:
        cmd = ["shutdown", "/s", "/m", f"\\\\{target}", "/t", str(max(0, min(3600, int(timeout_sec))))]
        if force:
            cmd.append("/f")
        if safe_comment:
            cmd.extend(["/c", safe_comment])
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="ignore", timeout=8)
    db.record_audit_log(f"remote_{action}", target, "ok" if proc.returncode == 0 else "error")
    return {"ok": proc.returncode == 0, "command": " ".join(cmd), "stdout": proc.stdout.strip(), "stderr": proc.stderr.strip()}


def run_remote_wmi(host: str, queries: List[Dict[str, str]], username: str = "", password: str = "") -> Dict[str, Any]:
    _require_windows()
    target = _validate_host(host)
    use_cred = bool(username.strip())
    cred_init = (
        "$sec = ConvertTo-SecureString $env:NS_WMI_PASS -AsPlainText -Force; "
        "$cred = New-Object System.Management.Automation.PSCredential($env:NS_WMI_USER, $sec); "
        if use_cred
        else ""
    )
    cred_flag = " -Credential $cred" if use_cred else ""
    env = os.environ.copy()
    if use_cred:
        env["NS_WMI_USER"] = username.strip()
        env["NS_WMI_PASS"] = password
    results: List[Dict[str, Any]] = []
    for q in queries:
        name = str(q.get("name", "Query"))[:80]
        wql = _validate_wql(q.get("wql", ""))
        safe_wql = wql.replace("'", "''")
        ps = (
            f"{cred_init}"
            f"$r = Get-WmiObject -ComputerName '{target}' -Query '{safe_wql}'{cred_flag} -ErrorAction Stop; "
            f"($r | Select-Object * -ExcludeProperty '__*' | ConvertTo-Json -Compress)"
        )
        try:
            proc = subprocess.run(["powershell", "-NoProfile", "-Command", ps], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="ignore", timeout=10)
            if proc.returncode == 0 and proc.stdout.strip():
                results.append({"name": name, "wql": wql, "ok": True, "value": proc.stdout.strip()[:500]})
            else:
                results.append({"name": name, "wql": wql, "ok": False, "value": (proc.stderr.strip() or "Sem resposta / acesso negado")[:240]})
        except Exception as e:
            results.append({"name": name, "wql": wql, "ok": False, "value": str(e)})
    db.record_audit_log("lookup_wmi", target, "ok", f"{len(results)} queries")
    return {"host": target, "results": results}


def run_workstation_lookup(host: str, options: List[str], username: str = "", password: str = "") -> Dict[str, Any]:
    _require_windows()
    target = host.strip()
    if not target:
        raise ValueError("Host/IP é obrigatório")
    mapping = {
        "lan_group": ("Grupo LAN / Domínio", "SELECT Domain, Workgroup FROM Win32_ComputerSystem"),
        "windows_version": ("Versão do Windows", "SELECT Caption, Version, BuildNumber, OSArchitecture FROM Win32_OperatingSystem"),
        "users": ("Contas de Utilizador", "SELECT Name, Disabled, LocalAccount FROM Win32_UserAccount WHERE LocalAccount=True"),
        "logged_on": ("Utilizador Ativo", "SELECT UserName FROM Win32_ComputerSystem"),
        "remote_time": ("Data e Hora Remota", "SELECT LocalDateTime FROM Win32_OperatingSystem"),
        "disks": ("Unidades de Disco", "SELECT DeviceID, Size, FreeSpace, FileSystem FROM Win32_LogicalDisk WHERE DriveType=3"),
        "uptime": ("Uptime (Último Arranque)", "SELECT LastBootUpTime FROM Win32_OperatingSystem"),
        "roles": ("Modelo & Papel do Servidor", "SELECT Manufacturer, Model, DomainRole FROM Win32_ComputerSystem"),
    }
    queries = [{"name": mapping[o][0], "wql": mapping[o][1]} for o in options if o in mapping]
    if not queries:
        queries = [{"name": v[0], "wql": v[1]} for v in mapping.values()]
    return run_remote_wmi(target, queries, username=username, password=password)


def run_remote_file_check(host: str, file_path: str, username: str = "", password: str = "") -> Dict[str, Any]:
    _require_windows()
    target = _validate_host(host)
    fp = (file_path or "").strip()
    if not fp or "\x00" in fp or ".." in fp:
        raise ValueError("Caminho do ficheiro inválido.")
    m = re.match(r"^([a-zA-Z]):\\(.*)$", fp)
    if m:
        unc = f"\\\\{target}\\{m.group(1)}$\\{m.group(2)}"
    elif fp.startswith(f"\\\\{target}\\"):
        unc = fp
    elif not fp.startswith("\\\\"):
        unc = f"\\\\{target}\\{fp}"
    else:
        raise ValueError("Caminho UNC deve apontar para o host especificado.")

    mounted_ipc = False
    try:
        if username.strip():
            # Pass password via stdin to avoid exposing it on process CLI
            subprocess.run(
                ["net", "use", f"\\\\{target}\\IPC$", "*", f"/user:{username.strip()}"],
                input=f"{password}\n",
                text=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=6,
            )
            mounted_ipc = True
        p = Path(unc)
        if not p.exists():
            return {"host": target, "unc": unc, "exists": False, "error": "Ficheiro não encontrado ou acesso negado à partilha administrativa."}
        st = p.stat()
        env = os.environ.copy()
        env["NS_UNC_PATH"] = unc
        ps = "(Get-Item -LiteralPath $env:NS_UNC_PATH).VersionInfo | Select-Object FileVersion, ProductName, CompanyName | ConvertTo-Json -Compress"
        proc = subprocess.run(["powershell", "-NoProfile", "-Command", ps], env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=6)
        db.record_audit_log("remote_file_check", target, "ok")
        return {"host": target, "unc": unc, "exists": True, "size_bytes": st.st_size, "modified": st.st_mtime, "version_info": proc.stdout.strip()}
    except Exception as e:
        return {"host": target, "unc": unc, "exists": False, "error": str(e)}
    finally:
        if mounted_ipc:
            try:
                subprocess.run(["net", "use", f"\\\\{target}\\IPC$", "/delete", "/y"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
            except Exception:
                pass


def query_custom_snmp(host: str, items: List[Dict[str, str]], port: int = 161) -> Dict[str, Any]:
    target = host.strip()
    if not target:
        raise ValueError("Host é obrigatório")
    out: List[Dict[str, Any]] = []
    by_comm: Dict[str, List[Dict[str, str]]] = {}
    for it in items:
        comm = (it.get("community") or "public").strip()
        by_comm.setdefault(comm, []).append(it)
    for comm, group in by_comm.items():
        oids = [g["oid"].strip() for g in group if g.get("oid")]
        if not oids:
            continue
        packet = infra._build_snmp_get(comm, oids)
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(2.5)
        try:
            sock.sendto(packet, (target, int(port)))
            resp, _ = sock.recvfrom(4096)
            decoded = infra._decode_snmp_response(resp)
            for g in group:
                oid = g["oid"].strip().lstrip(".")
                val = decoded.get(oid)
                out.append({"name": g.get("name", oid), "community": comm, "oid": oid, "ok": val is not None, "value": str(val) if val is not None else "No value"})
        except Exception as e:
            for g in group:
                out.append({"name": g.get("name", g.get("oid", "")), "community": comm, "oid": g.get("oid", ""), "ok": False, "value": f"Timeout / erro: {e}"})
        finally:
            try:
                sock.close()
            except Exception:
                pass
    return {"host": target, "results": out}


def clear_stored_data(full_reset: bool = False) -> Dict[str, Any]:
    conn = db.get_conn()
    cur = conn.cursor()
    cur.execute("DELETE FROM devices")
    cur.execute("DELETE FROM scan_history")
    if full_reset:
        cur.execute("DELETE FROM audit_snapshots")
        cur.execute("DELETE FROM wol_targets")
        cur.execute("DELETE FROM settings")
        cur.execute("DELETE FROM audit_log")
    conn.commit()
    conn.close()
    if not full_reset:
        db.record_audit_log("clear_data", "devices+scan_history", "ok")
    return {"cleared": True, "full_reset": bool(full_reset)}

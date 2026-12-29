import ipaddress
import os
import re
import shlex
import shutil
import socket
import subprocess
import time
import xml.etree.ElementTree as ET
from datetime import datetime
from typing import Any, Dict, List, Optional

from . import db, oui, scanner, security

_TARGET_HOST_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")
_PORT_SPEC_RE = re.compile(r"^[0-9,\-]{1,64}$")
_SAFE_NMAP_FLAGS = {
    "-T1", "-T2", "-T3", "-T4", "-F", "-sV", "-sT", "-sS", "-sU", "-sn", "-Pn",
    "-O", "-v", "--version-light", "--open",
}


def _validate_nmap_targets(raw: str) -> List[str]:
    targets = [t.strip() for t in re.split(r"[\s,;]+", raw) if t.strip()]
    if not targets:
        raise ValueError("Target is required")
    for t in targets:
        if t.startswith("-"):
            raise ValueError(f"Alvo inválido: {t}")
        try:
            net = ipaddress.ip_network(t, strict=False)
        except ValueError:
            net = None
        if net is not None:
            scanner.ensure_scan_allowed(net)
            continue
        # nmap octet ranges (192.168.1.1-50) are validated as address ranges, not hostnames.
        if scanner.validate_nmap_octet_range(t):
            continue
        if not _TARGET_HOST_RE.match(t):
            raise ValueError(f"Alvo contém caracteres não permitidos: {t}")
        # Hostnames must resolve only to allowed internal addresses (netscope-1/netscope-12).
        scanner.resolve_allowed_host(t)
    return targets


def _validate_nmap_args(args_str: str) -> List[str]:
    tokens = shlex.split(args_str) if args_str.strip() else []
    validated: List[str] = []
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok in _SAFE_NMAP_FLAGS:
            validated.append(tok)
            i += 1
        elif tok == "-p" and i + 1 < len(tokens) and _PORT_SPEC_RE.match(tokens[i + 1]):
            validated.extend([tok, tokens[i + 1]])
            i += 2
        elif tok == "--top-ports" and i + 1 < len(tokens) and tokens[i + 1].isdigit() and 1 <= int(tokens[i + 1]) <= 1000:
            validated.extend([tok, tokens[i + 1]])
            i += 2
        else:
            raise ValueError(f"Flag Nmap não permitida por política de segurança: {tok}")
    return validated

ZENMAP_PROFILES: Dict[str, Dict[str, str]] = {
    "intense": {"label": "Intense scan (safe, no NSE)", "args": "-T4 -sV -O -v"},
    "intense_udp": {"label": "Intense scan plus UDP (safe)", "args": "-sS -sU -T4 -sV -O -v"},
    "intense_all": {"label": "Intense scan, all TCP ports (safe)", "args": "-p 1-65535 -T4 -sV -O -v"},
    "quick": {"label": "Quick scan", "args": "-T4 -F"},
    "quick_plus": {"label": "Quick scan plus", "args": "-sV -T4 -O -F --version-light"},
    "ping": {"label": "Ping scan", "args": "-sn"},
    "regular": {"label": "Regular scan", "args": ""},
    "vuln": {"label": "Service & version audit (safe)", "args": "-sV -T4 --version-light"},
}

_saved_scans: List[Dict[str, Any]] = []


def find_nmap_binary() -> Optional[str]:
    p = shutil.which("nmap")
    if p:
        return p
    for cand in (r"C:\Program Files (x86)\Nmap\nmap.exe", r"C:\Program Files\Nmap\nmap.exe"):
        if os.path.isfile(cand):
            return cand
    return None


def _parse_nmap_xml(xml_text: str) -> List[Dict[str, Any]]:
    hosts: List[Dict[str, Any]] = []
    try:
        root = ET.fromstring(xml_text)
        for h in root.findall("host"):
            status_el = h.find("status")
            state = status_el.get("state", "up") if status_el is not None else "up"
            ip = mac = vendor = ""
            for addr in h.findall("address"):
                atype = addr.get("addrtype", "")
                if atype in ("ipv4", "ipv6") and not ip:
                    ip = addr.get("addr", "")
                elif atype == "mac":
                    mac = addr.get("addr", "").upper()
                    vendor = addr.get("vendor", "") or oui.lookup_vendor(mac)
            hn_el = h.find("hostnames/hostname")
            hostname = hn_el.get("name", "") if hn_el is not None else ""
            os_el = h.find("os/osmatch")
            os_name = f"{os_el.get('name', '')} ({os_el.get('accuracy', '')}%)" if os_el is not None else ""
            ports: List[Dict[str, Any]] = []
            for p_el in h.findall("ports/port"):
                st_el = p_el.find("state")
                svc_el = p_el.find("service")
                p_state = st_el.get("state", "") if st_el is not None else ""
                if p_state in ("open", "open|filtered"):
                    ports.append(
                        {
                            "port": int(p_el.get("portid", "0")),
                            "protocol": p_el.get("protocol", "tcp"),
                            "state": p_state,
                            "service": svc_el.get("name", "") if svc_el is not None else "",
                            "version": " ".join(x for x in [svc_el.get("product", "") if svc_el is not None else "", svc_el.get("version", "") if svc_el is not None else ""] if x).strip(),
                        }
                    )
            if ip:
                hosts.append({"ip": ip, "mac": mac, "vendor": vendor, "hostname": hostname, "state": state, "os": os_name, "ports": ports})
    except Exception:
        pass
    return hosts


def run_zenmap_scan(target: str, profile: str = "quick", custom_args: str = "") -> Dict[str, Any]:
    target = target.strip()
    if not target:
        raise ValueError("Target is required")
    t0 = time.perf_counter()
    nmap_bin = find_nmap_binary()
    prof_info = ZENMAP_PROFILES.get(profile, ZENMAP_PROFILES["quick"])
    args_str = custom_args.strip() if profile == "custom" else (custom_args.strip() or prof_info["args"])
    targets = _validate_nmap_targets(target)
    extra_args = _validate_nmap_args(args_str)
    command_display = f"nmap {' '.join(extra_args)} {' '.join(targets)}".strip()
    raw_output = ""
    hosts: List[Dict[str, Any]] = []
    engine = "builtin"

    if nmap_bin:
        engine = "nmap"
        cmd = [nmap_bin, *extra_args, "-oX", "-", *targets]
        try:
            proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="ignore", timeout=240)
            hosts = _parse_nmap_xml(proc.stdout)
            lines = [f"Starting NetScope / Nmap ({nmap_bin}) at {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", f"Command: {command_display}", ""]
            for h in hosts:
                lines.append(f"Nmap scan report for {h['hostname'] + ' (' + h['ip'] + ')' if h['hostname'] else h['ip']}")
                lines.append(f"Host is {h['state']}.")
                if h["mac"]:
                    lines.append(f"MAC Address: {h['mac']} ({h['vendor'] or 'Unknown'})")
                if h["os"]:
                    lines.append(f"OS details: {h['os']}")
                if h["ports"]:
                    lines.append("PORT      STATE  SERVICE         VERSION")
                    for p in h["ports"]:
                        lines.append(f"{str(p['port']) + '/' + p['protocol']:<9} {p['state']:<6} {p['service']:<15} {p['version']}")
                lines.append("")
            lines.append(f"Nmap done: {len(hosts)} host(s) up in {round(time.perf_counter() - t0, 2)}s")
            raw_output = "\n".join(lines)
        except Exception as e:
            raw_output = f"Nmap execution failed ({e}), falling back to built-in engine...\n"
            nmap_bin = None

    if not nmap_bin:
        engine = "builtin"
        seen_ips = set()
        for t in targets:
            is_single = "/" not in t and "-" not in t
            if is_single:
                ins = security.inspect_host_vulnerabilities(t)
                ports = [{"port": s["port"], "protocol": "tcp", "state": "open", "service": s["name"].lower(), "version": s.get("banner", "")} for s in ins.get("services", [])]
                if ins.get("alive") and ins["ip"] not in seen_ips:
                    seen_ips.add(ins["ip"])
                    hosts.append({"ip": ins["ip"], "mac": ins.get("mac", ""), "vendor": ins.get("vendor", ""), "hostname": ins.get("hostname", ""), "state": "up", "os": ins.get("os_hint", ""), "ports": ports})
            else:
                ports_list = [] if profile == "ping" else (security.EXTENDED_PORTS if profile in ("intense", "vuln") else scanner.DEFAULT_PORTS)
                res = scanner.run_network_scan(t, ports=ports_list, scan_shares=False, grab_banners=(profile != "ping"))
                for d in res.get("devices", []):
                    if d["ip"] in seen_ips:
                        continue
                    seen_ips.add(d["ip"])
                    ports = [{"port": s["port"], "protocol": "tcp", "state": "open", "service": s["name"].lower(), "version": s.get("banner", "")} for s in d.get("services", [])]
                    hosts.append({"ip": d["ip"], "mac": d.get("mac", ""), "vendor": d.get("vendor", ""), "hostname": d.get("hostname", ""), "state": "up", "os": d.get("os_hint", ""), "ports": ports})
        lines = [f"Starting NetScope Zen-Engine at {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", f"Profile: {prof_info['label']}  |  Command: {command_display}", ""]
        for h in hosts:
            lines.append(f"Scan report for {h['hostname'] + ' (' + h['ip'] + ')' if h['hostname'] else h['ip']}")
            if h["ports"]:
                for p in h["ports"]:
                    lines.append(f"  {p['port']}/tcp  open  {p['service']}  {p['version']}")
            lines.append("")
        lines.append(f"Scan done: {len(hosts)} host(s) up in {round(time.perf_counter() - t0, 2)}s")
        raw_output += "\n".join(lines)

    services_map: Dict[str, List[Dict[str, Any]]] = {}
    for h in hosts:
        for p in h["ports"]:
            svc_key = f"{p['service'] or 'unknown'} ({p['port']}/{p['protocol']})"
            services_map.setdefault(svc_key, []).append({"ip": h["ip"], "hostname": h["hostname"], **p})

    scan_record = {
        "id": len(_saved_scans) + 1,
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "target": target,
        "profile": prof_info["label"],
        "command": command_display,
        "engine": engine,
        "duration_s": round(time.perf_counter() - t0, 2),
        "hosts_count": len(hosts),
        "hosts": hosts,
        "services": [{"name": k, "entries": v} for k, v in sorted(services_map.items())],
        "raw_output": raw_output,
    }
    _saved_scans.insert(0, scan_record)
    if len(_saved_scans) > 25:
        _saved_scans.pop()
    return scan_record


def list_zenmap_scans() -> List[Dict[str, Any]]:
    return [{k: s[k] for k in ("id", "timestamp", "target", "profile", "command", "engine", "duration_s", "hosts_count")} for s in _saved_scans]


def get_zenmap_scan(scan_id: int) -> Optional[Dict[str, Any]]:
    return next((s for s in _saved_scans if s["id"] == scan_id), None)


def compare_zenmap_scans(scan_a_id: int, scan_b_id: int) -> Dict[str, Any]:
    a = get_zenmap_scan(scan_a_id)
    b = get_zenmap_scan(scan_b_id)
    if not a or not b:
        raise ValueError("Ambos os scans têm de existir para comparar.")
    a_hosts = {h["ip"]: h for h in a["hosts"]}
    b_hosts = {h["ip"]: h for h in b["hosts"]}
    added_hosts = [b_hosts[ip] for ip in sorted(set(b_hosts) - set(a_hosts))]
    removed_hosts = [a_hosts[ip] for ip in sorted(set(a_hosts) - set(b_hosts))]
    port_changes = []
    for ip in sorted(set(a_hosts) & set(b_hosts)):
        pa = {p["port"] for p in a_hosts[ip]["ports"]}
        pb = {p["port"] for p in b_hosts[ip]["ports"]}
        opened, closed = sorted(pb - pa), sorted(pa - pb)
        if opened or closed:
            port_changes.append({"ip": ip, "opened_ports": opened, "closed_ports": closed})
    return {
        "scan_a": {"id": a["id"], "target": a["target"], "timestamp": a["timestamp"]},
        "scan_b": {"id": b["id"], "target": b["target"], "timestamp": b["timestamp"]},
        "added_hosts": added_hosts,
        "removed_hosts": removed_hosts,
        "port_changes": port_changes,
    }

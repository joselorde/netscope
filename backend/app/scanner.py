import itertools
import os
import sys
import asyncio
import ipaddress
import re
import socket
import struct
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Callable, Dict, List, Optional, Tuple

import psutil

from . import db, oui

DEFAULT_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 161,
    443, 445, 515, 548, 554, 631, 1433, 3306, 3389,
    5000, 5001, 5900, 8000, 8080, 8443, 9100,
]

PORT_NAMES = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    135: "MSRPC",
    139: "NetBIOS",
    143: "IMAP",
    161: "SNMP",
    443: "HTTPS",
    445: "SMB",
    515: "LPD",
    548: "AFP",
    554: "RTSP",
    631: "IPP",
    1433: "MSSQL",
    3306: "MySQL",
    3389: "RDP",
    5000: "UPnP/NAS",
    5001: "NAS-SSL",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8000: "HTTP-Alt",
    8080: "HTTP-Proxy",
    8291: "Winbox",
    8443: "HTTPS-Alt",
    9100: "JetDirect",
}


def get_local_interfaces() -> List[Dict[str, Any]]:
    interfaces = []
    addrs = psutil.net_if_addrs()
    stats = psutil.net_if_stats()
    gateways = _get_default_gateways()

    for name, addr_list in addrs.items():
        st = stats.get(name)
        ipv4 = ""
        netmask = ""
        ipv6 = ""
        mac = ""
        for a in addr_list:
            if a.family == socket.AF_INET and not a.address.startswith("127."):
                ipv4 = a.address
                netmask = a.netmask or "255.255.255.0"
            elif a.family == socket.AF_INET6 and not a.address.startswith("::1"):
                if not ipv6:
                    ipv6 = a.address.split("%")[0]
            elif getattr(psutil, "AF_LINK", -1) == a.family or a.family == -1:
                mac = a.address.replace("-", ":").upper()

        subnet = ""
        if ipv4 and netmask:
            try:
                net = ipaddress.IPv4Network(f"{ipv4}/{netmask}", strict=False)
                subnet = str(net)
            except Exception:
                subnet = f"{ipv4}/24"

        interfaces.append(
            {
                "name": name,
                "ipv4": ipv4,
                "netmask": netmask,
                "ipv6": ipv6,
                "mac": mac,
                "subnet": subnet,
                "is_up": bool(st.isup) if st else False,
                "speed_mbps": st.speed if st else 0,
                "mtu": st.mtu if st else 0,
                "gateway": gateways.get(ipv4, ""),
            }
        )
    # Put active IPv4 interfaces first
    interfaces.sort(key=lambda x: (not x["is_up"], not bool(x["ipv4"]), x["name"]))
    return interfaces


def _get_default_gateways() -> Dict[str, str]:
    gws: Dict[str, str] = {}
    try:
        out = subprocess.check_output(
            ["route", "print", "-4"],
            stderr=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            errors="ignore",
            timeout=5,
        )
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 4 and parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0":
                gw, iface_ip = parts[2], parts[3]
                if iface_ip not in gws:
                    gws[iface_ip] = gw
    except Exception:
        pass
    return gws


# Scan targets are limited to internal ranges (configurable) and to bounded network sizes (netscope-1).
MAX_SCAN_ADDRESSES = 4096
_DEFAULT_ALLOWED_CIDRS = "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10"


def allowed_scan_networks() -> List[Any]:
    raw = os.environ.get("NETSCOPE_ALLOWED_CIDRS", _DEFAULT_ALLOWED_CIDRS)
    nets = []
    for item in raw.split(","):
        item = item.strip()
        if not item:
            continue
        try:
            nets.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            continue
    return nets


def ensure_scan_allowed(value: Any, check_size: bool = True) -> None:
    """Raises ValueError when an address or network is outside the allowed internal ranges.

    check_size=False is for callers that only probe a small, capped slice of the network.
    """
    if isinstance(value, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
        if check_size and value.num_addresses > MAX_SCAN_ADDRESSES:
            raise ValueError(f"Rede demasiado grande ({value.num_addresses} endereços; máximo {MAX_SCAN_ADDRESSES}).")
        ok = any(value.version == n.version and value.subnet_of(n) for n in allowed_scan_networks())
    else:
        ip = ipaddress.ip_address(value)
        ok = any(ip.version == n.version and ip in n for n in allowed_scan_networks())
    if not ok:
        raise ValueError(f"Alvo fora das redes internas permitidas: {value}")


def _parse_single_target(part: str, remaining: int) -> List[str]:
    part = part.strip()
    if not part or remaining <= 0:
        return []
    if part.startswith("-"):
        raise ValueError(f"Alvo inválido: {part}")
    if "-" in part and "/" not in part:
        left, right = [x.strip() for x in part.split("-", 1)]
        start_ip = ipaddress.IPv4Address(left)
        if "." in right:
            end_ip = ipaddress.IPv4Address(right)
        else:
            prefix = ".".join(left.split(".")[:3])
            end_ip = ipaddress.IPv4Address(f"{prefix}.{right}")
        if int(end_ip) < int(start_ip):
            start_ip, end_ip = end_ip, start_ip
        if int(end_ip) - int(start_ip) + 1 > MAX_SCAN_ADDRESSES:
            raise ValueError(f"Intervalo demasiado grande (máximo {MAX_SCAN_ADDRESSES} endereços).")
        # The whole range must sit inside one allowed network, not just its two ends.
        if not any(start_ip.version == n.version and start_ip in n and end_ip in n for n in allowed_scan_networks()):
            raise ValueError(f"Alvo fora das redes internas permitidas: {part}")
        hosts = []
        curr = int(start_ip)
        limit = min(int(end_ip), curr + remaining - 1)
        while curr <= limit:
            hosts.append(str(ipaddress.IPv4Address(curr)))
            curr += 1
        return hosts
    if "/" in part:
        net = ipaddress.ip_network(part, strict=False)
        ensure_scan_allowed(net)
        # Never materialise the whole network: take at most `remaining` hosts lazily.
        return [str(ip) for ip in itertools.islice(net.hosts(), remaining)]
    ip = ipaddress.ip_address(part)
    ensure_scan_allowed(ip)
    return [str(ip)]


def resolve_allowed_host(name: str) -> List[str]:
    """Resolves a hostname; every address it resolves to must be inside the allowed ranges."""
    try:
        infos = socket.getaddrinfo(name, None)
    except OSError:
        raise ValueError(f"Não foi possível resolver o alvo: {name}")
    out: List[str] = []
    for info in infos:
        addr = info[4][0]
        ensure_scan_allowed(addr)
        if addr not in out:
            out.append(addr)
    return out


_NMAP_OCTET_RANGE_RE = re.compile(r"^(\d{1,3}(?:-\d{1,3})?)\.(\d{1,3}(?:-\d{1,3})?)\.(\d{1,3}(?:-\d{1,3})?)\.(\d{1,3}(?:-\d{1,3})?)$")


def validate_nmap_octet_range(target: str) -> bool:
    """Validates nmap octet-range syntax (e.g. 192.168.1.1-50, 192.168.1-2.1-254).

    Returns False when the text is not octet-range syntax; raises ValueError when it is but the
    covered addresses are too many or not all inside one allowed network.
    """
    m = _NMAP_OCTET_RANGE_RE.match(target)
    if not m:
        return False
    lows, highs, count = [], [], 1
    for g in m.groups():
        a, _, b = g.partition("-")
        lo, hi = int(a), int(b or a)
        if lo > 255 or hi > 255 or hi < lo:
            raise ValueError(f"Intervalo de octetos inválido: {target}")
        lows.append(lo)
        highs.append(hi)
        count *= hi - lo + 1
    if count > MAX_SCAN_ADDRESSES:
        raise ValueError(f"Intervalo demasiado grande ({count} endereços; máximo {MAX_SCAN_ADDRESSES}).")
    first = ipaddress.IPv4Address(".".join(map(str, lows)))
    last = ipaddress.IPv4Address(".".join(map(str, highs)))
    if not any(first in n and last in n for n in allowed_scan_networks() if n.version == 4):
        raise ValueError(f"Alvo fora das redes internas permitidas: {target}")
    return True


def validate_target_spec(target: str) -> None:
    """Validates every part of a target list without expanding it; raises ValueError."""
    parts = [p for p in re.split(r"[,;\s]+", (target or "").strip()) if p.strip()]
    if not parts:
        raise ValueError("Alvo em falta.")
    for part in parts:
        _parse_single_target(part, 1)


def parse_target_range(target: str, max_hosts: int = 1024) -> List[str]:
    target = (target or "").strip()
    if not target:
        return []
    parts = [p for p in re.split(r"[,;\s]+", target) if p.strip()]
    seen = set()
    hosts: List[str] = []
    for part in parts:
        remaining = max_hosts - len(hosts)
        if remaining <= 0:
            break
        for ip in _parse_single_target(part, remaining):
            if ip not in seen:
                seen.add(ip)
                hosts.append(ip)
                if len(hosts) >= max_hosts:
                    break
    return hosts


def get_system_arp_map() -> Dict[str, Dict[str, str]]:
    """Parse system ARP/neighbor table on Linux (`ip neigh`) and Windows (`arp -a`)."""
    result: Dict[str, Dict[str, str]] = {}
    if sys.platform != "win32":
        try:
            out = subprocess.check_output(
                ["ip", "-4", "neigh", "show"],
                stderr=subprocess.DEVNULL,
                text=True,
                encoding="utf-8",
                errors="ignore",
                timeout=5,
            )
            for line in out.splitlines():
                m = re.match(r"^(\d+\.\d+\.\d+\.\d+)\s+dev\s+(\S+)\s+lladdr\s+([0-9a-fA-F:]{17})\s+(\S+)", line.strip())
                if m:
                    ip, iface, mac, state = m.groups()
                    mac = mac.upper()
                    if mac != "FF:FF:FF:FF:FF:FF" and not ip.startswith(("224.", "239.")) and not ip.endswith(".255"):
                        result[ip] = {"ip": ip, "mac": mac, "type": state.lower(), "interface": iface}
            if result:
                return result
        except Exception:
            pass
    try:
        out = subprocess.check_output(
            ["arp", "-a"],
            stderr=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            errors="ignore",
            timeout=5,
        )
        current_iface = ""
        for line in out.splitlines():
            line = line.strip()
            if not line:
                continue
            m_linux = re.search(r"\((\d+\.\d+\.\d+\.\d+)\)\s+at\s+([0-9a-fA-F:]{17})", line)
            if m_linux:
                ip, mac = m_linux.group(1), m_linux.group(2).upper()
                if mac != "FF:FF:FF:FF:FF:FF":
                    result[ip] = {"ip": ip, "mac": mac, "type": "dynamic", "interface": ""}
                continue
            m_iface = re.search(r"(\d+\.\d+\.\d+\.\d+)\s+---\s+(0x[0-9a-fA-F]+)", line)
            if m_iface:
                current_iface = m_iface.group(1)
                continue
            parts = line.split()
            if len(parts) >= 3 and re.match(r"^\d+\.\d+\.\d+\.\d+$", parts[0]):
                ip = parts[0]
                mac = parts[1].replace("-", ":").upper()
                entry_type = parts[2]
                if mac != "FF:FF:FF:FF:FF:FF" and not ip.startswith("224.") and not ip.startswith("239.") and not ip.endswith(".255"):
                    result[ip] = {"ip": ip, "mac": mac, "type": entry_type, "interface": current_iface}
    except Exception:
        pass
    return result


def ping_host(ip: str, timeout_ms: int = 450) -> Tuple[bool, Optional[float]]:
    start = time.perf_counter()
    # A target starting with '-' would be parsed as a ping option (netscope-8).
    if not ip or str(ip).startswith("-"):
        return False, None
    try:
        if sys.platform == "win32":
            cmd = ["ping", "-n", "1", "-w", str(timeout_ms), ip]
        else:
            cmd = ["ping", "-c", "1", "-W", str(max(1, int((timeout_ms + 999) // 1000))), ip]
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            errors="ignore",
            timeout=max(1.5, timeout_ms / 1000.0 + 1.0),
        )
        if proc.returncode == 0 and ("TTL=" in proc.stdout or "ttl=" in proc.stdout):
            m = re.search(r"(?:time|tempo)[=<]\s*(\d+(?:\.\d+)?)\s*ms", proc.stdout, re.IGNORECASE)
            rtt = float(m.group(1)) if m else round((time.perf_counter() - start) * 1000.0, 1)
            return True, rtt
    except Exception:
        pass
    return False, None


def tcp_probe(ip: str, port: int, timeout: float = 0.35, grab_banner: bool = False) -> Tuple[bool, str]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        if sock.connect_ex((ip, port)) == 0:
            banner = ""
            if grab_banner:
                try:
                    if port in (80, 8000, 8080, 5000):
                        sock.sendall(f"HEAD / HTTP/1.0\r\nHost: {ip}\r\n\r\n".encode())
                    sock.settimeout(0.5)
                    data = sock.recv(512)
                    banner = data.decode("utf-8", errors="ignore").strip().splitlines()[0][:120] if data else ""
                except Exception:
                    pass
            return True, banner
    except Exception:
        pass
    finally:
        try:
            sock.close()
        except Exception:
            pass
    return False, ""


def resolve_hostname(ip: str) -> str:
    try:
        host, _, _ = socket.gethostbyaddr(ip)
        return host
    except Exception:
        return ""


def enumerate_smb_shares(ip: str) -> List[str]:
    shares: List[str] = []
    try:
        proc = subprocess.run(
            ["net", "view", f"\\\\{ip}"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            errors="ignore",
            timeout=2.5,
        )
        if proc.returncode == 0:
            in_table = False
            for line in proc.stdout.splitlines():
                if line.strip().startswith("---"):
                    in_table = True
                    continue
                if in_table:
                    if not line.strip() or "command completed" in line.lower() or "comando conclu" in line.lower():
                        break
                    parts = line.split()
                    if parts:
                        shares.append(parts[0])
    except Exception:
        pass
    return shares


def send_wol(mac: str, broadcast_ip: str = "255.255.255.255", port: int = 9) -> Dict[str, Any]:
    clean = re.sub(r"[^0-9a-fA-F]", "", mac)
    if len(clean) != 12:
        raise ValueError(f"Invalid MAC address: {mac}")
    mac_bytes = bytes.fromhex(clean)
    magic_packet = b"\xff" * 6 + mac_bytes * 16
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        s.sendto(magic_packet, (broadcast_ip, port))
    return {"sent": True, "mac": mac.upper(), "broadcast": broadcast_ip, "port": port}


def _scan_single_host(
    ip: str,
    ports: List[int],
    arp_map: Dict[str, Dict[str, str]],
    gateway_ips: set,
    scan_shares: bool,
    grab_banners: bool,
) -> Optional[Dict[str, Any]]:
    alive, rtt = ping_host(ip, timeout_ms=350)
    in_arp = ip in arp_map

    # If ping failed and not in ARP, quick TCP probe on common ports (80, 443, 445, 22, 3389)
    if not alive and not in_arp:
        for quick_p in (80, 443, 445, 22, 3389):
            ok, _ = tcp_probe(ip, quick_p, timeout=0.18, grab_banner=False)
            if ok:
                alive = True
                break
        if not alive:
            return None

    # Refresh ARP entry if ping succeeded
    mac = arp_map.get(ip, {}).get("mac", "")
    hostname = resolve_hostname(ip)

    open_ports: List[int] = []
    services: List[Dict[str, Any]] = []

    if ports:
        with ThreadPoolExecutor(max_workers=min(24, len(ports))) as pexec:
            futs = {pexec.submit(tcp_probe, ip, p, 0.25, grab_banners): p for p in ports}
            for fut in as_completed(futs):
                p = futs[fut]
                try:
                    ok, banner = fut.result()
                    if ok:
                        open_ports.append(p)
                        services.append(
                            {
                                "port": p,
                                "name": PORT_NAMES.get(p, f"TCP/{p}"),
                                "banner": banner,
                            }
                        )
                except Exception:
                    pass
        open_ports.sort()
        services.sort(key=lambda s: s["port"])

    shares: List[str] = []
    if scan_shares and (445 in open_ports or 139 in open_ports):
        shares = enumerate_smb_shares(ip)

    vendor = oui.lookup_vendor(mac)
    os_hint = ""
    if 3389 in open_ports or 445 in open_ports or 135 in open_ports:
        os_hint = "Windows"
    elif 548 in open_ports or "apple" in vendor.lower():
        os_hint = "macOS / iOS"
    elif 22 in open_ports and 445 not in open_ports:
        os_hint = "Linux / Unix"

    device_type = oui.classify_device(ip, hostname, vendor, open_ports, is_gateway=(ip in gateway_ips))

    return {
        "ip": ip,
        "mac": mac,
        "hostname": hostname,
        "vendor": vendor,
        "device_type": device_type,
        "status": "online",
        "response_ms": rtt,
        "open_ports": open_ports,
        "services": services,
        "shares": shares,
        "os_hint": os_hint,
    }


def run_network_scan(
    target: str,
    ports: Optional[List[int]] = None,
    scan_shares: bool = True,
    grab_banners: bool = True,
    progress_cb: Optional[Callable[[Dict[str, Any]], None]] = None,
) -> Dict[str, Any]:
    started_at = db.utc_now()
    hosts = parse_target_range(target)
    if not hosts:
        raise ValueError("No valid target hosts in range")

    ports_to_scan = ports if ports is not None else DEFAULT_PORTS
    ifaces = get_local_interfaces()
    gateway_ips = {i["gateway"] for i in ifaces if i.get("gateway")}
    local_ips = {i["ipv4"]: i["mac"] for i in ifaces if i.get("ipv4")}

    # Try Scapy ARP sweep first to warm up ARP cache if available
    arp_map = get_system_arp_map()
    try:
        from scapy.all import ARP, Ether, srp  # type: ignore

        if "/" in target and len(hosts) <= 512:
            ans, _ = srp(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=target), timeout=1.5, verbose=0)
            for _, rcv in ans:
                arp_map[rcv.psrc] = {
                    "ip": rcv.psrc,
                    "mac": rcv.hwsrc.upper(),
                    "type": "dynamic",
                    "interface": "",
                }
    except Exception:
        pass

    found: List[Dict[str, Any]] = []
    completed = 0
    total = len(hosts)

    if progress_cb:
        progress_cb({"phase": "scanning", "completed": 0, "total": total, "found": 0, "target": target})

    with ThreadPoolExecutor(max_workers=48) as executor:
        futures = {
            executor.submit(_scan_single_host, ip, ports_to_scan, arp_map, gateway_ips, scan_shares, grab_banners): ip
            for ip in hosts
        }
        for fut in as_completed(futures):
            completed += 1
            try:
                res = fut.result()
                if res:
                    # Fill MAC for local host itself
                    if not res["mac"] and res["ip"] in local_ips:
                        res["mac"] = local_ips[res["ip"]]
                        res["vendor"] = oui.lookup_vendor(res["mac"])
                    found.append(res)
            except Exception:
                pass
            if progress_cb and (completed % 8 == 0 or completed == total):
                progress_cb(
                    {
                        "phase": "scanning",
                        "completed": completed,
                        "total": total,
                        "found": len(found),
                        "target": target,
                    }
                )

    # Refresh ARP cache once more to fill any MACs discovered via ping
    fresh_arp = get_system_arp_map()
    online_keys: List[str] = []
    persisted: List[Dict[str, Any]] = []
    new_count = 0

    for item in found:
        if not item["mac"] and item["ip"] in fresh_arp:
            item["mac"] = fresh_arp[item["ip"]]["mac"]
            item["vendor"] = oui.lookup_vendor(item["mac"])
            item["device_type"] = oui.classify_device(
                item["ip"], item["hostname"], item["vendor"], item["open_ports"], item["ip"] in gateway_ips
            )
        item["subnet"] = target
        saved = db.upsert_device(item)
        persisted.append(saved)
        online_keys.append(saved["device_key"])
        if saved.get("is_new"):
            new_count += 1

    db.mark_subnet_offline(target, online_keys)

    from .security import evaluate_network_security

    audit = evaluate_network_security(persisted)
    finished_at = db.utc_now()

    scan_id = db.record_scan_history(
        subnet=target,
        started_at=started_at,
        finished_at=finished_at,
        total_scanned=total,
        online_hosts=len(persisted),
        new_hosts=new_count,
        security_score=audit["score"],
        summary={"findings_count": len(audit["findings"]), "ports_scanned": len(ports_to_scan)},
    )

    persisted.sort(key=lambda d: [int(x) for x in d["ip"].split(".")] if d["ip"].count(".") == 3 else [999])

    result = {
        "scan_id": scan_id,
        "subnet": target,
        "started_at": started_at,
        "finished_at": finished_at,
        "total_scanned": total,
        "online_hosts": len(persisted),
        "new_hosts": new_count,
        "security_score": audit["score"],
        "devices": persisted,
    }
    if progress_cb:
        progress_cb({"phase": "done", "completed": total, "total": total, "found": len(persisted), "target": target})
    return result

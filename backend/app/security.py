import re
import socket
import ssl
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from typing import Any, Dict, List

import psutil

from . import db, diagnostics, infra, oui, scanner

EXTENDED_PORTS: List[int] = [
    20, 21, 22, 23, 25, 53, 67, 69, 80, 88, 110, 111, 123, 135, 137, 139,
    143, 161, 389, 443, 445, 465, 514, 515, 548, 554, 587, 631, 636, 873,
    993, 995, 1433, 1521, 1723, 1883, 2049, 2375, 3000, 3128, 3306, 3389,
    4443, 5000, 5001, 5060, 5432, 5672, 5900, 5901, 5985, 5986, 6379, 6443,
    8000, 8008, 8080, 8081, 8291, 8443, 8888, 9000, 9100, 9200, 27017,
]

EXTENDED_PORT_NAMES: Dict[int, str] = {
    **scanner.PORT_NAMES,
    20: "FTP-Data", 67: "DHCP", 69: "TFTP", 88: "Kerberos", 111: "RPCBind",
    123: "NTP", 137: "NetBIOS-NS", 389: "LDAP", 465: "SMTPS", 514: "Syslog",
    587: "SMTP-Sub", 636: "LDAPS", 873: "Rsync", 993: "IMAPS", 995: "POP3S",
    1521: "OracleDB", 1723: "PPTP", 1883: "MQTT", 2049: "NFS", 2375: "Docker-API",
    3000: "Web-App", 3128: "Squid-Proxy", 4443: "HTTPS-Alt", 5060: "SIP",
    5672: "RabbitMQ", 5901: "VNC-1", 5985: "WinRM-HTTP", 5986: "WinRM-HTTPS",
    6443: "Kubernetes", 8008: "HTTP-Alt", 8081: "HTTP-Alt", 8888: "HTTP-Alt",
    9000: "Portainer/PHP", 9200: "Elasticsearch", 27017: "MongoDB",
}


def _check_tls_cert(ip: str, port: int = 443) -> Dict[str, Any]:
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((ip, port), timeout=1.8) as sock:
            with ctx.wrap_socket(sock, server_hostname=ip) as ssock:
                cert = ssock.getpeercert(binary_form=False) or {}
                not_after = cert.get("notAfter")
                days_left = None
                expired = False
                if not_after:
                    exp = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    days_left = (exp - datetime.now(timezone.utc)).days
                    expired = days_left < 0
                subject = dict(x[0] for x in cert.get("subject", [])) if cert.get("subject") else {}
                issuer = dict(x[0] for x in cert.get("issuer", [])) if cert.get("issuer") else {}
                return {
                    "port": port, "checked": True, "expired": expired, "days_left": days_left,
                    "self_signed": bool(subject and subject == issuer),
                    "common_name": subject.get("commonName", ""),
                    "issuer": issuer.get("organizationName") or issuer.get("commonName", ""),
                    "protocol": ssock.version() or "",
                }
    except Exception:
        return {"port": port, "checked": False, "expired": False, "days_left": None, "self_signed": False}


def _check_ftp_anonymous(ip: str, port: int = 21) -> Dict[str, Any]:
    try:
        with socket.create_connection((ip, port), timeout=2.0) as s:
            s.settimeout(2.0)
            banner = s.recv(512).decode("utf-8", errors="ignore").strip()
            s.sendall(b"USER anonymous\r\n")
            resp1 = s.recv(512).decode("utf-8", errors="ignore").strip()
            if resp1.startswith("230"):
                return {"anonymous_allowed": True, "banner": banner, "detail": resp1}
            if resp1.startswith("331"):
                s.sendall(b"PASS guest@netscope.local\r\n")
                resp2 = s.recv(512).decode("utf-8", errors="ignore").strip()
                return {"anonymous_allowed": resp2.startswith("230"), "banner": banner, "detail": resp2}
            return {"anonymous_allowed": False, "banner": banner, "detail": resp1}
    except Exception:
        return {"anonymous_allowed": False, "banner": "", "detail": ""}


def _check_redis_unauth(ip: str, port: int = 6379) -> bool:
    try:
        with socket.create_connection((ip, port), timeout=1.5) as s:
            s.settimeout(1.5)
            s.sendall(b"PING\r\n")
            return "+PONG" in s.recv(128).decode("utf-8", errors="ignore")
    except Exception:
        return False


def _check_http_info(ip: str, port: int) -> Dict[str, str]:
    use_ssl = port in (443, 4443, 5001, 8443)
    try:
        raw_sock = socket.create_connection((ip, port), timeout=1.8)
        if use_ssl:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            sock = ctx.wrap_socket(raw_sock, server_hostname=ip)
        else:
            sock = raw_sock
        with sock:
            sock.settimeout(1.8)
            sock.sendall(f"GET / HTTP/1.0\r\nHost: {ip}\r\nUser-Agent: NetScope/2.0\r\n\r\n".encode())
            data = sock.recv(4096).decode("utf-8", errors="ignore")
            srv_m = re.search(r"^Server:\s*(.+)$", data, re.IGNORECASE | re.MULTILINE)
            title_m = re.search(r"<title[^>]*>(.*?)</title>", data, re.IGNORECASE | re.DOTALL)
            return {
                "server": srv_m.group(1).strip()[:80] if srv_m else "",
                "title": re.sub(r"\s+", " ", title_m.group(1)).strip()[:100] if title_m else "",
            }
    except Exception:
        return {"server": "", "title": ""}


def _remediation_for_port(port: int) -> Dict[str, Any]:
    remediations: Dict[int, Dict[str, Any]] = {
        23: {
            "steps_pt": ["Desative Telnet imediatamente.", "Ative SSH (porta 22) com autenticação forte.", "Bloqueie TCP 23 na firewall."],
            "steps_en": ["Disable Telnet immediately.", "Use SSH (port 22) with strong auth.", "Block TCP 23 on firewall."],
            "commands": [
                {"label": "Windows Firewall (PowerShell)", "cmd": 'New-NetFirewallRule -DisplayName "Block Telnet" -Direction Inbound -Protocol TCP -LocalPort 23 -Action Block'},
                {"label": "Desativar Telnet Server", "cmd": "Stop-Service TlntSvr -ErrorAction SilentlyContinue; Set-Service TlntSvr -StartupType Disabled"},
            ],
        },
        21: {
            "steps_pt": ["Substitua FTP por SFTP ou FTPS.", "Desative login anónimo e restrinja por IP."],
            "steps_en": ["Replace FTP with SFTP or FTPS.", "Disable anonymous login."],
            "commands": [{"label": "Bloquear FTP 21 (PowerShell)", "cmd": 'New-NetFirewallRule -DisplayName "Block FTP 21" -Direction Inbound -Protocol TCP -LocalPort 21 -Action Block'}],
        },
        3389: {
            "steps_pt": ["Ative NLA (Network Level Authentication).", "Restrinja RDP à VLAN de gestão / VPN.", "Nunca exponha 3389 à rede semipública."],
            "steps_en": ["Enforce NLA.", "Restrict RDP to admin VLAN / VPN.", "Never expose 3389 to semi-public segments."],
            "commands": [
                {"label": "Ativar NLA no RDP (PowerShell)", "cmd": 'Set-ItemProperty -Path "HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp" -Name "UserAuthentication" -Value 1'},
                {"label": "Desativar RDP", "cmd": 'Set-ItemProperty -Path "HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server" -Name "fDenyTSConnections" -Value 1'},
            ],
        },
        445: {
            "steps_pt": ["Desative SMBv1 para prevenir ransomware.", "Remova permissões 'Everyone / Todos' das partilhas.", "Ative SMB Signing e isole servidores críticos em VLAN dedicada."],
            "steps_en": ["Disable SMBv1.", "Remove 'Everyone' permissions from shares.", "Enable SMB Signing and isolate critical servers in dedicated VLAN."],
            "commands": [
                {"label": "Desativar SMBv1 (PowerShell Admin)", "cmd": "Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force"},
                {"label": "Listar partilhas locais", "cmd": "Get-SmbShare | Select-Object Name, Path, Description"},
            ],
        },
        5900: {
            "steps_pt": ["Defina password forte ou desative VNC.", "Aceda apenas via túnel SSH ou VPN."],
            "steps_en": ["Set strong VNC password or disable it.", "Tunnel VNC over SSH/VPN."],
            "commands": [{"label": "Bloquear VNC 5900", "cmd": 'New-NetFirewallRule -DisplayName "Block VNC 5900" -Direction Inbound -Protocol TCP -LocalPort 5900 -Action Block'}],
        },
        161: {
            "steps_pt": ["Altere community strings padrão ('public'/'private').", "Migre para SNMPv3 (authPriv)."],
            "steps_en": ["Change default community strings.", "Migrate to SNMPv3 (authPriv)."],
            "commands": [],
        },
        6379: {
            "steps_pt": ["Defina 'requirepass' e vincule a 127.0.0.1.", "Bloqueie porta 6379 na firewall."],
            "steps_en": ["Set requirepass and bind to 127.0.0.1.", "Block port 6379 on firewall."],
            "commands": [{"label": "Bloquear Redis 6379", "cmd": 'New-NetFirewallRule -DisplayName "Block Redis 6379" -Direction Inbound -Protocol TCP -LocalPort 6379 -Action Block'}],
        },
    }
    return remediations.get(
        port,
        {
            "steps_pt": [f"Confirme se a porta {port} é necessária.", f"Restrinja a porta {port} apenas a IPs autorizados na firewall."],
            "steps_en": [f"Verify port {port} is required.", f"Restrict port {port} to authorized IPs."],
            "commands": [{"label": f"Bloquear porta {port} (PowerShell)", "cmd": f'New-NetFirewallRule -DisplayName "Block TCP {port}" -Direction Inbound -Protocol TCP -LocalPort {port} -Action Block'}],
        },
    )


def evaluate_network_security(devices: List[Dict[str, Any]]) -> Dict[str, Any]:
    score = 100
    findings: List[Dict[str, Any]] = []

    ip_counts = Counter(d.get("ip") for d in devices if d.get("ip"))
    mac_counts = Counter(d.get("mac") for d in devices if d.get("mac"))

    for ip, cnt in ip_counts.items():
        if cnt > 1:
            score -= 15
            findings.append(
                {
                    "severity": "critical", "category": "network_conflict", "ip": ip, "criticality": "critical",
                    "title": f"IP Duplicado detetado ({ip})", "title_en": f"Duplicate IP detected ({ip})",
                    "recommendation": "Verifique reservas DHCP ou atribuições estáticas duplicadas.",
                    "recommendation_en": "Check DHCP reservations or duplicate static IPs.",
                    "steps_pt": ["Verifique concessões DHCP.", "Atribua IP estático único."],
                    "steps_en": ["Check DHCP leases.", "Assign unique static IP."],
                    "commands": [{"label": "Ver tabela ARP", "cmd": f"arp -a {ip}"}], "penalty": 15,
                }
            )

    for mac, cnt in mac_counts.items():
        if cnt > 1 and mac != "00:00:00:00:00:00":
            score -= 10
            findings.append(
                {
                    "severity": "high", "category": "network_conflict", "ip": mac, "criticality": "normal",
                    "title": f"MAC Duplicado na rede ({mac})", "title_en": f"Duplicate MAC on network ({mac})",
                    "recommendation": "Pode indicar clonagem de MAC ou loop de switch.",
                    "recommendation_en": "May indicate MAC spoofing or switch loop.",
                    "steps_pt": ["Verifique VMs clonadas.", "Confirme STP ativo nos switches."],
                    "steps_en": ["Check cloned VMs.", "Verify STP on switches."],
                    "commands": [], "penalty": 10,
                }
            )

    risky_rules = [
        (23, "critical", 15, "Telnet aberto (porta 23)", "Open Telnet (port 23)", "Desative Telnet e use SSH.", "Disable Telnet and use SSH."),
        (21, "high", 10, "FTP não encriptado (porta 21)", "Unencrypted FTP (port 21)", "Substitua por SFTP/FTPS.", "Replace with SFTP/FTPS."),
        (3389, "medium", 6, "RDP exposto (porta 3389)", "Exposed RDP (port 3389)", "Restrinja RDP por VPN/VLAN e ative NLA.", "Restrict RDP via VPN/VLAN and enforce NLA."),
        (5900, "high", 8, "VNC exposto (porta 5900)", "Exposed VNC (port 5900)", "Proteja VNC atrás de VPN/SSH.", "Protect VNC behind VPN/SSH."),
        (445, "low", 3, "Partilha SMB ativa (porta 445)", "SMB Share active (port 445)", "Desative SMBv1 e restrinja partilhas.", "Disable SMBv1 and restrict shares."),
        (161, "low", 3, "SNMP acessível (porta 161)", "SNMP accessible (port 161)", "Evite community padrão e prefira SNMPv3.", "Avoid default community and prefer SNMPv3."),
        (3306, "high", 8, "Base de dados MySQL exposta (3306)", "Exposed MySQL (3306)", "Restrinja acesso a servidores autorizados.", "Restrict access to authorized hosts."),
        (1433, "high", 8, "Base de dados MSSQL exposta (1433)", "Exposed MSSQL (1433)", "Restrinja acesso a servidores autorizados.", "Restrict access to authorized hosts."),
        (6379, "critical", 12, "Redis exposto (6379)", "Exposed Redis (6379)", "Ative autenticação e bind local.", "Enable auth and local bind."),
        (2375, "critical", 15, "Docker API sem TLS exposta (2375)", "Docker API without TLS (2375)", "Desative TCP 2375 ou ative mTLS.", "Disable TCP 2375 or enable mTLS."),
    ]

    for dev in devices:
        if dev.get("status") == "offline":
            continue
        ip = dev.get("ip", "")
        crit = (dev.get("criticality") or "normal").lower()
        is_crit_asset = crit == "critical"
        ports = set(dev.get("open_ports") or [])

        for port, sev, pen, t_pt, t_en, r_pt, r_en in risky_rules:
            if port in ports:
                rem = _remediation_for_port(port)
                # Escalate severity & penalty on Critical / Lab assets!
                eff_sev = "critical" if (is_crit_asset and sev in ("high", "medium", "low") and port in (21, 445, 3389, 5900, 3306, 1433)) else sev
                eff_pen = pen + (5 if is_crit_asset else 0)
                score -= eff_pen
                findings.append(
                    {
                        "severity": eff_sev,
                        "category": "open_port",
                        "ip": ip,
                        "hostname": dev.get("alias") or dev.get("hostname") or ip,
                        "criticality": crit,
                        "port": port,
                        "title": f"[ATIVO CRÍTICO] {t_pt}" if is_crit_asset else t_pt,
                        "title_en": f"[CRITICAL ASSET] {t_en}" if is_crit_asset else t_en,
                        "recommendation": r_pt,
                        "recommendation_en": r_en,
                        "steps_pt": rem["steps_pt"],
                        "steps_en": rem["steps_en"],
                        "commands": rem["commands"],
                        "penalty": eff_pen,
                    }
                )

        if 80 in ports and 443 not in ports:
            score -= 2
            findings.append(
                {
                    "severity": "info", "category": "encryption", "ip": ip,
                    "hostname": dev.get("alias") or dev.get("hostname") or ip, "criticality": crit, "port": 80,
                    "title": "Interface Web apenas em HTTP (sem HTTPS)", "title_en": "HTTP-only web interface (no HTTPS)",
                    "recommendation": "Considere ativar HTTPS no equipamento.", "recommendation_en": "Consider enabling HTTPS.",
                    "steps_pt": ["Ative HTTPS/TLS no painel de administração."], "steps_en": ["Enable HTTPS/TLS in admin panel."],
                    "commands": [], "penalty": 2,
                }
            )

    score = max(0, min(100, score))
    sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings.sort(key=lambda f: sev_order.get(f["severity"], 9))
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"
    counts = Counter(f["severity"] for f in findings)

    return {
        "score": score, "grade": grade, "checked_at": datetime.now().strftime("%H:%M:%S"),
        "devices_evaluated": len([d for d in devices if d.get("status") != "offline"]),
        "counts": {k: counts.get(k, 0) for k in ("critical", "high", "medium", "low", "info")},
        "findings": findings,
    }


def run_active_reaudit() -> Dict[str, Any]:
    devices = db.list_devices()
    prev_score = evaluate_network_security(devices)["score"]
    if not devices:
        for ip, entry in list(scanner.get_system_arp_map().items())[:25]:
            db.upsert_device({"ip": ip, "mac": entry["mac"], "vendor": oui.lookup_vendor(entry["mac"]), "status": "online", "open_ports": [], "services": [], "shares": []})
        devices = db.list_devices()

    risky_probe_ports = [21, 22, 23, 80, 139, 161, 443, 445, 1433, 2375, 3306, 3389, 5900, 6379, 8080, 8443]

    def _recheck_dev(dev: Dict[str, Any]) -> None:
        ip = dev["ip"]
        alive, rtt = scanner.ping_host(ip, timeout_ms=350)
        open_ports: List[int] = []
        services: List[Dict[str, Any]] = []
        if alive:
            for p in risky_probe_ports:
                ok, banner = scanner.tcp_probe(ip, p, timeout=0.22, grab_banner=False)
                if ok:
                    open_ports.append(p)
                    services.append({"port": p, "name": EXTENDED_PORT_NAMES.get(p, f"TCP/{p}"), "banner": banner})
        else:
            for p in (80, 443, 445, 3389, 22):
                ok, _ = scanner.tcp_probe(ip, p, timeout=0.2, grab_banner=False)
                if ok:
                    alive = True
                    open_ports.append(p)
                    services.append({"port": p, "name": EXTENDED_PORT_NAMES.get(p, f"TCP/{p}"), "banner": ""})
        if alive:
            db.upsert_device({**dev, "status": "online", "response_ms": rtt if rtt is not None else dev.get("response_ms"), "open_ports": sorted(set(open_ports)), "services": services})
        else:
            db.upsert_device({**dev, "status": "offline"})

    with ThreadPoolExecutor(max_workers=20) as ex:
        list(ex.map(_recheck_dev, devices))

    audit = evaluate_network_security(db.list_devices())
    audit["hosts_probed"] = len(devices)
    audit["previous_score"] = prev_score
    audit["score_delta"] = audit["score"] - prev_score
    return audit


def inspect_host_vulnerabilities(ip: str) -> Dict[str, Any]:
    target = ip.strip()
    if not target:
        raise ValueError("IP address is required")
    t0 = time.perf_counter()
    alive, rtt = scanner.ping_host(target, timeout_ms=500)
    hostname = scanner.resolve_hostname(target)
    mac = scanner.get_system_arp_map().get(target, {}).get("mac", "")
    vendor = oui.lookup_vendor(mac)

    open_ports: List[int] = []
    services: List[Dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=32) as ex:
        futs = {ex.submit(scanner.tcp_probe, target, p, 0.35, True): p for p in EXTENDED_PORTS}
        for fut in as_completed(futs):
            p = futs[fut]
            try:
                ok, banner = fut.result()
                if ok:
                    open_ports.append(p)
                    services.append({"port": p, "name": EXTENDED_PORT_NAMES.get(p, f"TCP/{p}"), "banner": banner})
            except Exception:
                pass
    open_ports.sort()
    services.sort(key=lambda s: s["port"])

    http_infos = []
    for p in open_ports:
        if p in (80, 443, 3000, 4443, 5000, 5001, 8000, 8008, 8080, 8081, 8443, 8888, 9000):
            info = _check_http_info(target, p)
            if info["server"] or info["title"]:
                http_infos.append({"port": p, **info})
                for s in services:
                    if s["port"] == p and not s["banner"]:
                        s["banner"] = f"{info['title']} ({info['server']})".strip(" ()")

    shares = [{"name": sh, "unc": f"\\\\{target}\\{sh}", "public": not sh.endswith("$")} for sh in (scanner.enumerate_smb_shares(target) if (445 in open_ports or 139 in open_ports) else [])]
    rdp_info = {"open": 3389 in open_ports, "connect_cmd": f"mstsc /v:{target}" if 3389 in open_ports else ""}
    ftp_info = _check_ftp_anonymous(target, 21) if 21 in open_ports else {"anonymous_allowed": False, "banner": "", "detail": ""}
    snmp_exposed = []
    for comm in ("public", "private"):
        res = infra.query_snmp(target, community=comm, port=161, timeout=1.0)
        if res.get("reachable"):
            snmp_exposed.append({"community": comm, "sysDescr": res["data"].get("sysDescr", ""), "sysName": res["data"].get("sysName", "")})
    redis_unauth = _check_redis_unauth(target, 6379) if 6379 in open_ports else False
    tls_certs = [c for p in (443, 8443, 4443, 5001) if p in open_ports for c in [_check_tls_cert(target, p)] if c.get("checked")]

    vulns: List[Dict[str, Any]] = []
    if 23 in open_ports:
        vulns.append({"severity": "critical", "port": 23, "title": "Telnet aberto (credenciais em texto limpo)", "title_en": "Open Telnet", **_remediation_for_port(23)})
    if ftp_info.get("anonymous_allowed"):
        vulns.append({"severity": "critical", "port": 21, "title": "FTP permite login ANÓNIMO!", "title_en": "Anonymous FTP allowed!", **_remediation_for_port(21)})
    elif 21 in open_ports:
        vulns.append({"severity": "high", "port": 21, "title": "FTP aberto sem encriptação", "title_en": "Unencrypted FTP", **_remediation_for_port(21)})
    if redis_unauth:
        vulns.append({"severity": "critical", "port": 6379, "title": "Redis acessível SEM autenticação!", "title_en": "Unauthenticated Redis!", **_remediation_for_port(6379)})
    if 2375 in open_ports:
        vulns.append({"severity": "critical", "port": 2375, "title": "Docker API exposta sem TLS", "title_en": "Exposed Docker API", **_remediation_for_port(2375)})
    if any(s["public"] for s in shares):
        vulns.append({"severity": "medium", "port": 445, "title": f"{len([s for s in shares if s['public']])} partilha(s) SMB visíveis/públicas", "title_en": f"{len([s for s in shares if s['public']])} public SMB share(s)", **_remediation_for_port(445)})
    if rdp_info["open"]:
        vulns.append({"severity": "medium", "port": 3389, "title": "RDP (3389) aberto", "title_en": "RDP (3389) open", **_remediation_for_port(3389)})
    if 5900 in open_ports or 5901 in open_ports:
        vulns.append({"severity": "high", "port": 5900, "title": "VNC aberto (5900/5901)", "title_en": "VNC open", **_remediation_for_port(5900)})
    if snmp_exposed:
        comms = ", ".join(s["community"] for s in snmp_exposed)
        vulns.append({"severity": "high", "port": 161, "title": f"SNMP responde a community padrão ({comms})", "title_en": f"SNMP default community ({comms})", **_remediation_for_port(161)})
    for p, db_name in ((3306, "MySQL"), (1433, "MSSQL"), (5432, "PostgreSQL"), (27017, "MongoDB"), (9200, "Elasticsearch")):
        if p in open_ports:
            vulns.append({"severity": "high", "port": p, "title": f"Base de dados {db_name} exposta ({p})", "title_en": f"{db_name} exposed ({p})", **_remediation_for_port(p)})

    os_hint = "Windows" if any(p in open_ports for p in (135, 139, 445, 3389, 5985)) else "Linux / Unix" if 22 in open_ports else ""
    device_type = oui.classify_device(target, hostname, vendor, open_ports)
    db.upsert_device({"ip": target, "mac": mac, "hostname": hostname, "vendor": vendor, "device_type": device_type, "status": "online" if (alive or open_ports) else "offline", "response_ms": rtt, "open_ports": open_ports, "services": services, "shares": [s["name"] for s in shares], "os_hint": os_hint})

    return {
        "ip": target, "alive": alive or bool(open_ports), "response_ms": rtt, "hostname": hostname, "mac": mac,
        "vendor": vendor, "os_hint": os_hint, "device_type": device_type, "checked_at": datetime.now().strftime("%H:%M:%S"),
        "duration_s": round(time.perf_counter() - t0, 2), "ports_scanned": len(EXTENDED_PORTS), "open_ports": open_ports,
        "services": services, "http_infos": http_infos, "shares": shares, "rdp": rdp_info, "ftp": ftp_info,
        "snmp_exposed": snmp_exposed, "redis_unauth": redis_unauth, "tls_certs": tls_certs, "vulnerabilities": vulns,
    }


def run_slowness_diagnostic() -> Dict[str, Any]:
    stages: List[Dict[str, Any]] = []
    cpu = psutil.cpu_percent(interval=0.4)
    mem = psutil.virtual_memory().percent
    pc_status = "ok" if cpu < 80 and mem < 85 else "warning"
    stages.append({"stage": "local_pc", "label": "PC Local", "label_en": "Local PC", "status": pc_status, "metric": f"CPU {cpu:.0f}% • RAM {mem:.0f}%", "detail": "Recursos normais." if pc_status == "ok" else "CPU ou RAM elevados.", "detail_en": "Healthy." if pc_status == "ok" else "High CPU/RAM."})

    gw = next((i["gateway"] for i in scanner.get_local_interfaces() if i.get("is_up") and i.get("gateway")), "")
    if gw:
        ping_gw = diagnostics.run_ping(gw, count=3, interval=0.25)
        avg = ping_gw["avg_ms"]
        lan_status = "ok" if avg is not None and avg < 15 and ping_gw["loss_pct"] == 0 else "warning" if avg is not None else "error"
        stages.append({"stage": "lan_gateway", "label": f"Rede Local ({gw})", "label_en": f"LAN Gateway ({gw})", "status": lan_status, "metric": f"{avg} ms • {ping_gw['loss_pct']}% perda" if avg is not None else "Sem resposta", "detail": "Ligação ao router estável." if lan_status == "ok" else "Latência/perda na LAN.", "detail_en": "Stable." if lan_status == "ok" else "LAN latency/loss."})
    else:
        stages.append({"stage": "lan_gateway", "label": "Rede Local", "label_en": "Local Network", "status": "warning", "metric": "N/D", "detail": "Gateway não detetado.", "detail_en": "No gateway."})

    t0 = time.perf_counter()
    try:
        socket.gethostbyname("cloudflare.com")
        dns_ms = round((time.perf_counter() - t0) * 1000, 1)
        stages.append({"stage": "dns", "label": "Resolução DNS", "label_en": "DNS Resolution", "status": "ok" if dns_ms < 80 else "warning", "metric": f"{dns_ms} ms", "detail": "DNS rápido." if dns_ms < 80 else "DNS lento.", "detail_en": "Fast DNS." if dns_ms < 80 else "Slow DNS."})
    except Exception as e:
        stages.append({"stage": "dns", "label": "Resolução DNS", "label_en": "DNS Resolution", "status": "error", "metric": "Falha", "detail": str(e), "detail_en": str(e)})

    ping_inet = diagnostics.run_ping("1.1.1.1", count=3, interval=0.25)
    inet_avg = ping_inet["avg_ms"]
    inet_status = "ok" if inet_avg is not None and inet_avg < 60 and ping_inet["loss_pct"] == 0 else "warning" if inet_avg is not None else "error"
    stages.append({"stage": "internet", "label": "Internet (1.1.1.1)", "label_en": "Internet (1.1.1.1)", "status": inet_status, "metric": f"{inet_avg} ms • {ping_inet['loss_pct']}% perda" if inet_avg is not None else "Sem ligação", "detail": "Internet estável." if inet_status == "ok" else "Latência elevada no ISP.", "detail_en": "Stable." if inet_status == "ok" else "High ISP latency."})

    overall = "error" if any(s["status"] == "error" for s in stages) else "warning" if any(s["status"] == "warning" for s in stages) else "ok"
    return {"overall": overall, "stages": stages}

import hashlib
import ipaddress
import itertools
import json
import socket
import ssl
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import dns.query
import dns.resolver
import dns.zone

from . import db, diagnostics, scanner, security


# ==================== 1. AUDIT SNAPSHOTS (BEFORE vs AFTER) ====================

def create_snapshot(label: str, notes: str = "") -> Dict[str, Any]:
    devices = db.list_devices()
    audit = security.evaluate_network_security(devices)
    online = [d for d in devices if d.get("status") != "offline"]
    payload = {
        "devices": devices,
        "audit": audit,
        "created_utc": db.utc_now(),
    }
    payload_str = json.dumps(payload, sort_keys=True, ensure_ascii=False)
    digest = hashlib.sha256(payload_str.encode("utf-8")).hexdigest()

    conn = db.get_conn()
    cur = conn.cursor()
    now = db.utc_now()
    cur.execute(
        """
        INSERT INTO audit_snapshots (label, notes, created_at, security_score, grade, online_hosts, findings_count, sha256, payload_json)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            label.strip() or f"Auditoria {datetime.now().strftime('%Y-%m-%d %H:%M')}",
            notes.strip(),
            now,
            audit["score"],
            audit["grade"],
            len(online),
            len(audit["findings"]),
            digest,
            payload_str,
        ),
    )
    conn.commit()
    snap_id = cur.lastrowid
    conn.close()
    return {
        "id": snap_id,
        "label": label.strip() or f"Auditoria {datetime.now().strftime('%Y-%m-%d %H:%M')}",
        "notes": notes.strip(),
        "created_at": now,
        "security_score": audit["score"],
        "grade": audit["grade"],
        "online_hosts": len(online),
        "findings_count": len(audit["findings"]),
        "sha256": digest,
    }


def list_snapshots() -> List[Dict[str, Any]]:
    conn = db.get_conn()
    cur = conn.cursor()
    cur.execute(
        "SELECT id, label, notes, created_at, security_score, grade, online_hosts, findings_count, sha256 FROM audit_snapshots ORDER BY id DESC"
    )
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows


def delete_snapshot(snap_id: int) -> bool:
    conn = db.get_conn()
    cur = conn.cursor()
    cur.execute("DELETE FROM audit_snapshots WHERE id = ?", (snap_id,))
    ok = cur.rowcount > 0
    conn.commit()
    conn.close()
    return ok


def get_snapshot_full(snap_id: int) -> Optional[Dict[str, Any]]:
    conn = db.get_conn()
    cur = conn.cursor()
    cur.execute("SELECT * FROM audit_snapshots WHERE id = ?", (snap_id,))
    row = cur.fetchone()
    conn.close()
    if not row:
        return None
    d = dict(row)
    d["payload"] = json.loads(d.pop("payload_json"))
    return d


def compare_snapshots(before_id: int, after_id: int) -> Dict[str, Any]:
    a = get_snapshot_full(before_id)
    b = get_snapshot_full(after_id)
    if not a or not b:
        raise ValueError("Ambos os snapshots têm de existir para comparar.")

    fa = a["payload"]["audit"]["findings"]
    fb = b["payload"]["audit"]["findings"]

    def _fkey(f: Dict[str, Any]) -> str:
        return f"{f.get('ip')}|{f.get('port', '')}|{f.get('category')}|{f.get('title')}"

    map_a = {_fkey(f): f for f in fa}
    map_b = {_fkey(f): f for f in fb}

    resolved = [map_a[k] for k in sorted(set(map_a) - set(map_b))]
    new_issues = [map_b[k] for k in sorted(set(map_b) - set(map_a))]
    persistent = [map_b[k] for k in sorted(set(map_a) & set(map_b))]

    # Port changes per IP
    devs_a = {d["ip"]: set(d.get("open_ports") or []) for d in a["payload"]["devices"]}
    devs_b = {d["ip"]: set(d.get("open_ports") or []) for d in b["payload"]["devices"]}
    port_diffs = []
    for ip in sorted(set(devs_a) | set(devs_b)):
        pa = devs_a.get(ip, set())
        pb = devs_b.get(ip, set())
        closed = sorted(pa - pb)
        opened = sorted(pb - pa)
        if closed or opened:
            port_diffs.append({"ip": ip, "closed_ports": closed, "opened_ports": opened})

    return {
        "before": {k: a[k] for k in ("id", "label", "created_at", "security_score", "grade", "online_hosts", "findings_count", "sha256")},
        "after": {k: b[k] for k in ("id", "label", "created_at", "security_score", "grade", "online_hosts", "findings_count", "sha256")},
        "score_delta": b["security_score"] - a["security_score"],
        "resolved_count": len(resolved),
        "new_count": len(new_issues),
        "persistent_count": len(persistent),
        "resolved_findings": resolved,
        "new_findings": new_issues,
        "persistent_findings": persistent,
        "port_diffs": port_diffs,
    }


# ==================== 2. VLAN / FIREWALL SEGMENTATION MATRIX ====================

def run_segmentation_check(zones: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Test cross-segment reachability from the current host to sensitive zones/IPs.
    zones: [{"name": "Lab Servidores", "targets": "192.168.10.5, 192.168.10.6", "ports": [22, 445, 3389, 1433, 3306], "expected_isolated": True}]
    """
    results: List[Dict[str, Any]] = []
    default_ports = [22, 80, 443, 445, 3389, 1433, 3306, 5900]

    for z in zones:
        zname = (z.get("name") or "Zone").strip()
        expected_iso = bool(z.get("expected_isolated", True))
        ports = z.get("ports") or default_ports
        raw_targets = [t.strip() for t in str(z.get("targets", "")).replace(";", ",").split(",") if t.strip()]

        # Only internal (allow-listed) targets are probed; anything else is reported as rejected.
        ips: List[str] = []
        rejected: List[Dict[str, str]] = []
        for rt in raw_targets:
            try:
                if "/" in rt:
                    net = ipaddress.ip_network(rt, strict=False)
                    # At most 32 hosts are probed, so a large allowed network is fine here.
                    scanner.ensure_scan_allowed(net, check_size=False)
                    ips.extend(str(h) for h in itertools.islice(net.hosts(), 32))
                    continue
                try:
                    ips.extend(scanner.parse_target_range(rt, max_hosts=32))
                except ValueError:
                    if any(c.isalpha() for c in rt):
                        ips.extend(scanner.resolve_allowed_host(diagnostics._validate_diag_host(rt)))
                    else:
                        raise
            except ValueError as e:
                rejected.append({"target": rt[:120], "reason": str(e)})

        zone_hosts: List[Dict[str, Any]] = []
        exposed_count = 0

        def _probe_target(ip: str) -> Dict[str, Any]:
            alive, rtt = scanner.ping_host(ip, timeout_ms=350)
            open_p: List[int] = []
            for p in ports:
                ok, _ = scanner.tcp_probe(ip, int(p), timeout=0.3, grab_banner=False)
                if ok:
                    open_p.append(int(p))
            reachable = alive or len(open_p) > 0
            compliant = (not reachable) if expected_iso else reachable
            return {
                "ip": ip,
                "ping_ok": alive,
                "rtt_ms": rtt,
                "open_ports": open_p,
                "reachable": reachable,
                "compliant": compliant,
            }

        with ThreadPoolExecutor(max_workers=16) as ex:
            for res in ex.map(_probe_target, ips[:32]):
                if res["reachable"] and expected_iso:
                    exposed_count += 1
                zone_hosts.append(res)

        if not zone_hosts:
            status = "not_tested"  # nothing valid to probe: never report it as isolated
        elif expected_iso:
            status = "isolated" if exposed_count == 0 else "breach"
        else:
            status = "reachable"
        results.append(
            {
                "zone": zname,
                "expected_isolated": expected_iso,
                "total_tested": len(zone_hosts),
                "exposed_count": exposed_count,
                "status": status,
                "hosts": zone_hosts,
                "rejected": rejected,
            }
        )

    return {
        "checked_at": datetime.now().strftime("%H:%M:%S"),
        "zones": results,
    }


# ==================== 3. DEEP TLS, HTTP HEADERS & DNS SECURITY AUDIT ====================

def audit_tls_and_http(host: str, port: int = 443) -> Dict[str, Any]:
    target = host.strip()
    if not target:
        raise ValueError("Host é obrigatório")
    port = int(port)

    findings: List[Dict[str, str]] = []
    tls_info: Dict[str, Any] = {"supported": False}
    http_headers: Dict[str, str] = {}

    # TLS check
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((target, port), timeout=3.0) as raw:
            with ctx.wrap_socket(raw, server_hostname=target) as ssock:
                ver = ssock.version() or ""
                cipher = ssock.cipher()
                cert = ssock.getpeercert(binary_form=False) or {}
                not_after = cert.get("notAfter", "")
                days_left = None
                if not_after:
                    exp = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    days_left = (exp - datetime.now(timezone.utc)).days
                subject = dict(x[0] for x in cert.get("subject", [])) if cert.get("subject") else {}
                issuer = dict(x[0] for x in cert.get("issuer", [])) if cert.get("issuer") else {}
                self_signed = bool(subject and subject == issuer)

                tls_info = {
                    "supported": True,
                    "version": ver,
                    "cipher": cipher[0] if cipher else "",
                    "bits": cipher[2] if cipher else 0,
                    "common_name": subject.get("commonName", ""),
                    "issuer": issuer.get("organizationName") or issuer.get("commonName", ""),
                    "expires": not_after,
                    "days_left": days_left,
                    "self_signed": self_signed,
                }
                if ver in ("TLSv1", "TLSv1.1", "SSLv3"):
                    findings.append({"severity": "critical", "title": f"Protocolo TLS obsoleto ({ver})", "detail": "Desative TLS 1.0/1.1 e exija TLS 1.2 ou 1.3."})
                if days_left is not None and days_left < 0:
                    findings.append({"severity": "critical", "title": "Certificado SSL/TLS expirado!", "detail": f"Expirou há {abs(days_left)} dias."})
                elif days_left is not None and days_left < 30:
                    findings.append({"severity": "medium", "title": f"Certificado expira em breve ({days_left} dias)", "detail": "Agende a renovação do certificado."})
                if self_signed:
                    findings.append({"severity": "low", "title": "Certificado auto-assinado", "detail": "Utilize um certificado assinado por CA interna ou Let's Encrypt."})

                # Also fetch HTTP headers over TLS
                ssock.sendall(f"HEAD / HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n".encode())
                raw_resp = ssock.recv(4096).decode("utf-8", errors="ignore")
                for line in raw_resp.splitlines()[1:]:
                    if ":" in line:
                        k, v = line.split(":", 1)
                        http_headers[k.strip().lower()] = v.strip()
    except Exception as e:
        # Fallback plain HTTP
        try:
            with socket.create_connection((target, port), timeout=2.5) as s:
                s.sendall(f"HEAD / HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n".encode())
                raw_resp = s.recv(4096).decode("utf-8", errors="ignore")
                for line in raw_resp.splitlines()[1:]:
                    if ":" in line:
                        k, v = line.split(":", 1)
                        http_headers[k.strip().lower()] = v.strip()
                findings.append({"severity": "medium", "title": "Serviço responde apenas em HTTP sem encriptação", "detail": "Ative HTTPS nesta porta ou redirecione para 443."})
        except Exception:
            tls_info["error"] = str(e)

    # Check missing security headers
    expected_headers = [
        ("strict-transport-security", "medium", "Falta cabeçalho HSTS (Strict-Transport-Security)"),
        ("x-frame-options", "low", "Falta cabeçalho X-Frame-Options (proteção contra Clickjacking)"),
        ("x-content-type-options", "low", "Falta cabeçalho X-Content-Type-Options: nosniff"),
        ("content-security-policy", "info", "Falta cabeçalho Content-Security-Policy (CSP)"),
    ]
    if http_headers:
        for hname, sev, title in expected_headers:
            if hname not in http_headers:
                findings.append({"severity": sev, "title": title, "detail": f"Configure {hname} no servidor web/reverse proxy."})
        if "server" in http_headers:
            findings.append({"severity": "info", "title": f"Cabeçalho Server exposto: {http_headers['server']}", "detail": "Considere ocultar a versão exata do servidor web."})

    return {
        "host": target,
        "port": port,
        "tls": tls_info,
        "http_headers": http_headers,
        "findings": findings,
    }


def audit_dns_security(domain: str) -> Dict[str, Any]:
    dom = domain.strip().lower()
    if not dom:
        raise ValueError("Domínio é obrigatório")

    resolver = dns.resolver.Resolver()
    resolver.lifetime = 3.5

    spf = ""
    dmarc = ""
    dnssec = False
    ns_list: List[str] = []
    mx_list: List[str] = []
    axfr_exposed: List[str] = []
    findings: List[Dict[str, str]] = []

    try:
        for r in resolver.resolve(dom, "TXT"):
            txt = str(r).strip('"')
            if txt.lower().startswith("v=spf1"):
                spf = txt
    except Exception:
        pass

    try:
        for r in resolver.resolve(f"_dmarc.{dom}", "TXT"):
            txt = str(r).strip('"')
            if txt.lower().startswith("v=dmarc1"):
                dmarc = txt
    except Exception:
        pass

    try:
        ans = resolver.resolve(dom, "DNSKEY")
        dnssec = len(ans) > 0
    except Exception:
        dnssec = False

    try:
        ns_list = [str(r).rstrip(".") for r in resolver.resolve(dom, "NS")]
    except Exception:
        pass

    try:
        mx_list = [str(r).rstrip(".") for r in resolver.resolve(dom, "MX")]
    except Exception:
        pass

    # Safe AXFR zone transfer exposure check on authoritative NS
    for ns in ns_list[:3]:
        try:
            ns_ip = socket.gethostbyname(ns)
            z = dns.zone.from_xfr(dns.query.xfr(ns_ip, dom, timeout=2.0, lifetime=2.5))
            if z and len(z.nodes) > 0:
                axfr_exposed.append(ns)
        except Exception:
            pass

    if not spf:
        findings.append({"severity": "high", "title": "Registo SPF em falta", "detail": "Sem SPF, atacantes podem falsificar emails (spoofing) em nome do domínio."})
    if not dmarc:
        findings.append({"severity": "high", "title": "Registo DMARC em falta", "detail": "Adicione um registo TXT _dmarc com política p=quarantine ou p=reject."})
    elif "p=none" in dmarc.lower():
        findings.append({"severity": "medium", "title": "DMARC apenas em modo monitorização (p=none)", "detail": "Evolua a política para p=quarantine ou p=reject."})
    if not dnssec:
        findings.append({"severity": "low", "title": "DNSSEC não detetado", "detail": "Ative DNSSEC no registrar/DNS para prevenir DNS spoofing."})
    if axfr_exposed:
        findings.append({"severity": "critical", "title": f"Transferência de Zona (AXFR) aberta em: {', '.join(axfr_exposed)}", "detail": "Restrinja AXFR apenas a servidores DNS secundários autorizados."})

    return {
        "domain": dom,
        "spf": spf or None,
        "dmarc": dmarc or None,
        "dnssec": dnssec,
        "nameservers": ns_list,
        "mx": mx_list,
        "axfr_exposed": axfr_exposed,
        "findings": findings,
    }


# ==================== 4. RESILIENCE WATCHDOG (SLA / UPTIME / JITTER) ====================

class WatchdogManager:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._targets: Dict[str, Dict[str, Any]] = {}
        self._outages: List[Dict[str, Any]] = []
        self._interval = 3.0

    def _ensure_defaults_unlocked(self) -> None:
        if self._targets:
            return
        ifaces = scanner.get_local_interfaces()
        gw = next((i["gateway"] for i in ifaces if i.get("is_up") and i.get("gateway")), "")
        defaults = []
        if gw:
            defaults.append((gw, "Gateway LAN"))
        defaults.append(("1.1.1.1", "Cloudflare DNS / Internet"))
        defaults.append(("8.8.8.8", "Google DNS"))
        for host, label in defaults:
            self._targets[host] = self._new_entry(host, label)

    @staticmethod
    def _new_entry(host: str, label: str) -> Dict[str, Any]:
        return {
            "host": host,
            "label": label or host,
            "sent": 0,
            "received": 0,
            "uptime_pct": 100.0,
            "last_rtt": None,
            "avg_rtt": None,
            "jitter_ms": 0.0,
            "status": "pending",
            "down_since": None,
            "history": [],
        }

    MAX_TARGETS = 64

    def add_target(self, host: str, label: str = "") -> Dict[str, Any]:
        h = host.strip()
        if not h:
            raise ValueError("Host/IP é obrigatório")
        # Same validation as the diagnostics endpoints: no option-like or malformed targets (netscope-8).
        h = diagnostics._validate_diag_host(h)
        label = (label or "")[:80]
        with self._lock:
            if h not in self._targets and len(self._targets) >= self.MAX_TARGETS:
                raise ValueError(f"Limite de {self.MAX_TARGETS} alvos atingido")
            if h not in self._targets:
                self._targets[h] = self._new_entry(h, label or h)
            return self.status_unlocked()

    def remove_target(self, host: str) -> Dict[str, Any]:
        with self._lock:
            self._targets.pop(host, None)
            return self.status_unlocked()

    def _loop(self) -> None:
        while True:
            with self._lock:
                if not self._running:
                    break
                hosts = list(self._targets.keys())
                interval = self._interval

            for h in hosts:
                ok, rtt = scanner.ping_host(h, timeout_ms=900)
                now_str = datetime.now().strftime("%H:%M:%S")
                with self._lock:
                    t = self._targets.get(h)
                    if not t:
                        continue
                    t["sent"] += 1
                    if ok:
                        t["received"] += 1
                        prev_rtt = t["last_rtt"]
                        t["last_rtt"] = rtt
                        # Rolling avg & jitter
                        hist_rtts = [p["rtt"] for p in t["history"] if p["rtt"] is not None]
                        if rtt is not None:
                            hist_rtts.append(rtt)
                        if hist_rtts:
                            t["avg_rtt"] = round(sum(hist_rtts) / len(hist_rtts), 2)
                        if prev_rtt is not None and rtt is not None:
                            diff = abs(rtt - prev_rtt)
                            t["jitter_ms"] = round((t["jitter_ms"] * 0.7) + (diff * 0.3), 2)
                        if t["status"] == "down" and t["down_since"]:
                            self._outages.insert(
                                0,
                                {
                                    "host": h,
                                    "label": t["label"],
                                    "started_at": t["down_since"],
                                    "recovered_at": now_str,
                                    "status": "recovered",
                                },
                            )
                            t["down_since"] = None
                        t["status"] = "up"
                    else:
                        if t["status"] != "down":
                            t["down_since"] = now_str
                            self._outages.insert(
                                0,
                                {
                                    "host": h,
                                    "label": t["label"],
                                    "started_at": now_str,
                                    "recovered_at": None,
                                    "status": "ongoing",
                                },
                            )
                        t["status"] = "down"
                        t["last_rtt"] = None

                    t["uptime_pct"] = round((t["received"] / t["sent"]) * 100.0, 2) if t["sent"] else 100.0
                    t["history"] = (t["history"] + [{"time": now_str, "rtt": rtt, "ok": ok}])[-30:]
                    self._outages = self._outages[:60]

            time.sleep(interval)

    def start(self, interval: float = 3.0) -> Dict[str, Any]:
        with self._lock:
            self._ensure_defaults_unlocked()
            self._interval = max(1.0, min(30.0, float(interval)))
            if not self._running:
                self._running = True
                self._thread = threading.Thread(target=self._loop, daemon=True)
                self._thread.start()
            return self.status_unlocked()

    def stop(self) -> Dict[str, Any]:
        with self._lock:
            self._running = False
            return self.status_unlocked()

    def status_unlocked(self) -> Dict[str, Any]:
        self._ensure_defaults_unlocked()
        return {
            "running": self._running,
            "interval": self._interval,
            "targets": list(self._targets.values()),
            "outages": self._outages,
        }

    def status(self) -> Dict[str, Any]:
        with self._lock:
            return self.status_unlocked()


watchdog = WatchdogManager()


_stress_lock = threading.Lock()


def run_resilience_stress(host: str, port: int = 80, concurrency: int = 10, rounds: int = 2) -> Dict[str, Any]:
    """Safe bounded TCP concurrency & latency-under-load stability test (private/loopback targets only)."""
    target = host.strip()
    if not target:
        raise ValueError("Host/IP é obrigatório")
    try:
        resolved = socket.gethostbyname(target)
        ip_obj = ipaddress.ip_address(resolved)
    except Exception:
        raise ValueError("Não foi possível resolver um endereço IP válido para o alvo.")
    if not (ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local):
        raise ValueError("O teste de resiliência apenas é permitido sobre redes privadas (RFC 1918) ou loopback.")
    port = int(port)
    if not (1 <= port <= 65535):
        raise ValueError("Porta inválida (1-65535).")
    if not _stress_lock.acquire(blocking=False):
        raise ValueError("Já existe um teste de resiliência em curso.")
    try:
        return _run_resilience_stress_locked(target, port, concurrency, rounds)
    finally:
        _stress_lock.release()


def _run_resilience_stress_locked(target: str, port: int, concurrency: int, rounds: int) -> Dict[str, Any]:
    concurrency = max(1, min(25, int(concurrency)))
    rounds = max(1, min(5, int(rounds)))

    rtts: List[float] = []
    failed = 0
    total = concurrency * rounds

    def _one_conn(_: int) -> Optional[float]:
        t0 = time.perf_counter()
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(2.5)
        try:
            s.connect((target, port))
            return round((time.perf_counter() - t0) * 1000.0, 2)
        except Exception:
            return None
        finally:
            try:
                s.close()
            except Exception:
                pass

    for _ in range(rounds):
        with ThreadPoolExecutor(max_workers=concurrency) as ex:
            for r in ex.map(_one_conn, range(concurrency)):
                if r is not None:
                    rtts.append(r)
                else:
                    failed += 1

    rtts.sort()
    p95 = rtts[int(len(rtts) * 0.95) - 1] if rtts else None
    success_rate = round(((total - failed) / total) * 100.0, 1) if total else 0.0
    return {
        "host": target,
        "port": port,
        "total_connections": total,
        "succeeded": total - failed,
        "failed": failed,
        "success_rate_pct": success_rate,
        "min_ms": rtts[0] if rtts else None,
        "avg_ms": round(sum(rtts) / len(rtts), 2) if rtts else None,
        "p95_ms": p95,
        "max_ms": rtts[-1] if rtts else None,
        "verdict": "Estável" if success_rate >= 95 and (p95 or 0) < 250 else "Degradado / Instável",
    }

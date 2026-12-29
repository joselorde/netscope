import ipaddress
import shutil
import sys
import re
import socket
import subprocess
import tempfile
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

import dns.resolver
import dns.reversename

from . import oui, scanner

_DIAG_HOST_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")


def _validate_diag_host(value: str) -> str:
    target = (value or "").strip()
    if not target or target.startswith("-") or target.startswith("/"):
        raise ValueError("Hostname/IP inválido.")
    try:
        return str(ipaddress.ip_address(target))
    except ValueError:
        if _DIAG_HOST_RE.match(target):
            return target
        raise ValueError("Hostname/IP contém caracteres não permitidos.")


def dns_lookup(hostname: str, record_types: Optional[List[str]] = None) -> Dict[str, Any]:
    target = hostname.strip()
    if not target:
        raise ValueError("Hostname is required")

    resolver = dns.resolver.Resolver()
    resolver.lifetime = 4.0
    servers = list(resolver.nameservers)
    results: List[Dict[str, Any]] = []

    # Check if IP address -> reverse PTR lookup
    is_ip = False
    try:
        ipaddress.ip_address(target)
        is_ip = True
    except ValueError:
        pass

    if is_ip:
        t0 = time.perf_counter()
        try:
            rev = dns.reversename.from_address(target)
            ans = resolver.resolve(rev, "PTR")
            ms = round((time.perf_counter() - t0) * 1000, 1)
            for r in ans:
                results.append({"type": "PTR", "value": str(r), "ttl": ans.rrset.ttl, "ms": ms})
        except Exception as e:
            results.append({"type": "PTR", "value": f"No PTR record ({e})", "ttl": 0, "ms": round((time.perf_counter() - t0) * 1000, 1), "error": True})
    else:
        types = record_types or ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA"]
        for rtype in types:
            t0 = time.perf_counter()
            try:
                ans = resolver.resolve(target, rtype)
                ms = round((time.perf_counter() - t0) * 1000, 1)
                for r in ans:
                    results.append({"type": rtype, "value": str(r), "ttl": ans.rrset.ttl, "ms": ms})
            except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers, dns.exception.Timeout):
                pass
            except Exception:
                pass

    # Per-server timing (just like pfSense DNS Lookup)
    server_timings = []
    for srv in servers[:4]:
        r2 = dns.resolver.Resolver(configure=False)
        r2.nameservers = [srv]
        r2.lifetime = 2.5
        t0 = time.perf_counter()
        try:
            qname = dns.reversename.from_address(target) if is_ip else target
            qtype = "PTR" if is_ip else "A"
            r2.resolve(qname, qtype)
            server_timings.append({"server": srv, "ms": round((time.perf_counter() - t0) * 1000, 1), "status": "ok"})
        except Exception:
            server_timings.append({"server": srv, "ms": round((time.perf_counter() - t0) * 1000, 1), "status": "no_answer"})

    return {
        "hostname": target,
        "is_ip": is_ip,
        "records": results,
        "servers": server_timings,
    }


def get_arp_table(search: str = "", filter_field: str = "all") -> List[Dict[str, Any]]:
    raw = scanner.get_system_arp_map()
    ifaces = {i["ipv4"]: i["name"] for i in scanner.get_local_interfaces() if i.get("ipv4")}
    rows: List[Dict[str, Any]] = []

    for ip, entry in raw.items():
        mac = entry["mac"]
        iface_ip = entry.get("interface", "")
        iface_name = ifaces.get(iface_ip, iface_ip or "LAN")
        vendor = oui.lookup_vendor(mac)
        row = {
            "interface": iface_name,
            "interface_ip": iface_ip,
            "ip": ip,
            "mac": mac,
            "vendor": vendor,
            "hostname": "",
            "status": entry.get("type", "dynamic"),
            "link_type": "ethernet",
        }
        rows.append(row)

    # Filter using safe substring (or bounded regex <= 64 chars without nested quantifiers)
    q = (search or "").strip()[:120]
    if q:
        use_regex = False
        pat = None
        if len(q) <= 64 and not re.search(r"(\([^)]*[+*][^)]*\)[+*])", q):
            try:
                pat = re.compile(q, re.IGNORECASE)
                use_regex = True
            except re.error:
                pat = None
                use_regex = False

        filtered = []
        for r in rows:
            if filter_field == "ip":
                haystack = r["ip"]
            elif filter_field == "mac":
                haystack = r["mac"]
            elif filter_field == "interface":
                haystack = r["interface"]
            elif filter_field == "vendor":
                haystack = r["vendor"]
            else:
                haystack = f"{r['interface']} {r['ip']} {r['mac']} {r['vendor']} {r['status']}"
            if (use_regex and pat and pat.search(haystack)) or (not use_regex and q.lower() in haystack.lower()):
                filtered.append(r)
        rows = filtered

    rows.sort(key=lambda r: [int(x) for x in r["ip"].split(".")] if r["ip"].count(".") == 3 else [999])
    return rows


def delete_arp_entry(ip: str) -> Dict[str, Any]:
    ipaddress.ip_address(ip)
    proc = subprocess.run(["arp", "-d", ip], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=5)
    return {"ok": proc.returncode == 0, "stdout": proc.stdout.strip(), "stderr": proc.stderr.strip()}


def run_ping(
    hostname: str,
    ip_protocol: str = "IPv4",
    source_address: str = "",
    count: int = 4,
    interval: float = 1.0,
) -> Dict[str, Any]:
    target = _validate_diag_host(hostname)
    if source_address and source_address.lower() not in ("auto", "any", ""):
        source_address = str(ipaddress.ip_address(source_address.strip()))
    count = max(1, min(20, int(count)))
    interval = max(0.2, min(5.0, float(interval)))

    replies: List[Dict[str, Any]] = []
    raw_lines: List[str] = []
    rtts: List[float] = []

    for seq in range(1, count + 1):
        # Platform-specific flags (netscope-9): on Linux "-n"/"-w" mean numeric output / deadline.
        if sys.platform == "win32":
            cmd = ["ping", "-n", "1", "-w", "2000"]
        else:
            cmd = ["ping", "-c", "1", "-W", "2"]
        if ip_protocol.upper() == "IPV6":
            cmd.append("-6")
        else:
            cmd.append("-4")
        if source_address and source_address.lower() not in ("auto", "any", ""):
            cmd.extend(["-S" if sys.platform == "win32" else "-I", source_address])
        cmd.append(target)

        t0 = time.perf_counter()
        try:
            proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="ignore", timeout=4)
            out = proc.stdout.strip()
            line_match = ""
            for ln in out.splitlines():
                if "TTL=" in ln or "ttl=" in ln or "time" in ln.lower() or "tempo" in ln.lower() or "timed out" in ln.lower() or "esgotado" in ln.lower() or "unreachable" in ln.lower():
                    line_match = ln.strip()
                    break
            if proc.returncode == 0 and ("TTL=" in out or "ttl=" in out):
                m = re.search(r"[=<]\s*(\d+(?:\.\d+)?)\s*ms", out, re.IGNORECASE)
                rtt = float(m.group(1)) if m else round((time.perf_counter() - t0) * 1000, 1)
                ttl_m = re.search(r"TTL=(\d+)", out, re.IGNORECASE)
                ttl = int(ttl_m.group(1)) if ttl_m else None
                rtts.append(rtt)
                replies.append({"seq": seq, "ok": True, "rtt_ms": rtt, "ttl": ttl, "raw": line_match or f"Reply from {target}: time={rtt}ms"})
                raw_lines.append(line_match or f"Reply from {target}: time={rtt}ms")
            else:
                replies.append({"seq": seq, "ok": False, "rtt_ms": None, "ttl": None, "raw": line_match or "Request timed out."})
                raw_lines.append(line_match or "Request timed out.")
        except Exception as e:
            replies.append({"seq": seq, "ok": False, "rtt_ms": None, "ttl": None, "raw": str(e)})
            raw_lines.append(str(e))

        if seq < count:
            time.sleep(interval)

    received = len(rtts)
    loss_pct = round(((count - received) / count) * 100.0, 1)
    return {
        "hostname": target,
        "ip_protocol": ip_protocol,
        "source_address": source_address or "auto",
        "sent": count,
        "received": received,
        "loss_pct": loss_pct,
        "min_ms": round(min(rtts), 2) if rtts else None,
        "avg_ms": round(sum(rtts) / len(rtts), 2) if rtts else None,
        "max_ms": round(max(rtts), 2) if rtts else None,
        "replies": replies,
        "raw_output": "\n".join(raw_lines),
    }


def run_traceroute(
    hostname: str,
    ip_protocol: str = "IPv4",
    source_address: str = "",
    max_hops: int = 18,
    reverse_lookup: bool = False,
) -> Dict[str, Any]:
    target = _validate_diag_host(hostname)
    max_hops = max(1, min(40, int(max_hops)))

    if sys.platform == "win32":
        cmd = ["tracert", "-h", str(max_hops), "-w", "1500"]
        if not reverse_lookup:
            cmd.append("-d")
    else:
        if not shutil.which("traceroute"):
            raise ValueError("traceroute não está instalado neste servidor.")
        cmd = ["traceroute", "-m", str(max_hops), "-w", "2", "-q", "1"]
        if not reverse_lookup:
            cmd.append("-n")
    if ip_protocol.upper() == "IPV6":
        cmd.append("-6")
    else:
        cmd.append("-4")
    cmd.append(target)

    proc = subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="ignore",
        timeout=min(60, max_hops * 3 + 5),
    )

    hops: List[Dict[str, Any]] = []
    for line in proc.stdout.splitlines():
        m = re.match(r"^\s*(\d+)\s+(.+)$", line)
        if not m:
            continue
        hop_num = int(m.group(1))
        rest = m.group(2).strip()
        # Decimal RTTs ("0.412 ms" on Linux, "<1 ms" on Windows).
        rtts = [float(x) for x in re.findall(r"<?(\d+(?:\.\d+)?)\s*ms", rest)]
        ip_m = re.search(r"(\d+\.\d+\.\d+\.\d+|[0-9a-fA-F:]{4,}:[0-9a-fA-F:]+)", rest)
        hop_ip = ip_m.group(1) if ip_m else "*"
        if sys.platform == "win32":
            host_m = re.search(r"ms\s+([a-zA-Z0-9._-]+)\s+\[", rest)
        else:
            # Linux traceroute without -n: "gw.lan (192.168.1.1)  0.412 ms".
            host_m = re.match(r"^([a-zA-Z0-9._-]+)\s+\(", rest)
        hop_host = host_m.group(1) if host_m else ""
        hops.append(
            {
                "hop": hop_num,
                "ip": hop_ip,
                "hostname": hop_host,
                "rtts": rtts,
                "avg_ms": round(sum(rtts) / len(rtts), 1) if rtts else None,
                "timeout": hop_ip == "*",
                "raw": line.strip(),
            }
        )

    return {
        "hostname": target,
        "ip_protocol": ip_protocol,
        "max_hops": max_hops,
        "reverse_lookup": reverse_lookup,
        "hops": hops,
        "raw_output": proc.stdout,
    }


def test_port(
    hostname: str,
    port: int,
    source_port: Optional[int] = None,
    show_remote_text: bool = False,
    source_address: str = "",
    ip_protocol: str = "IPv4",
    timeout: float = 4.0,
) -> Dict[str, Any]:
    target = hostname.strip()
    if not target:
        raise ValueError("Hostname is required")
    port = int(port)
    if port < 1 or port > 65535:
        raise ValueError("Port must be between 1 and 65535")

    family = socket.AF_INET6 if ip_protocol.upper() == "IPV6" else socket.AF_INET
    t0 = time.perf_counter()
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)

    try:
        if source_address and source_address.lower() not in ("any", "auto", ""):
            sock.bind((source_address, int(source_port) if source_port else 0))
        elif source_port:
            sock.bind(("", int(source_port)))

        infos = socket.getaddrinfo(target, port, family, socket.SOCK_STREAM)
        resolved_ip = infos[0][4][0]
        sock.connect(infos[0][4])
        connect_ms = round((time.perf_counter() - t0) * 1000, 2)

        remote_text = ""
        if show_remote_text:
            sock.settimeout(2.5)
            try:
                data = sock.recv(2048)
                if not data and port in (80, 8080, 8000, 5000):
                    sock.sendall(f"HEAD / HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n".encode())
                    data = sock.recv(2048)
                remote_text = data.decode("utf-8", errors="replace") if data else "(No banner returned by remote host)"
            except socket.timeout:
                if port in (80, 8080, 8000, 5000):
                    try:
                        sock.sendall(f"HEAD / HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n".encode())
                        data = sock.recv(2048)
                        remote_text = data.decode("utf-8", errors="replace") if data else "(No banner returned)"
                    except Exception:
                        remote_text = "(Timed out waiting for remote text)"
                else:
                    remote_text = "(Timed out waiting for remote text)"

        return {
            "open": True,
            "hostname": target,
            "resolved_ip": resolved_ip,
            "port": port,
            "service": scanner.PORT_NAMES.get(port, ""),
            "connect_ms": connect_ms,
            "remote_text": remote_text,
            "message": f"Connection to {target} ({resolved_ip}) port {port} succeeded in {connect_ms} ms.",
        }
    except Exception as e:
        return {
            "open": False,
            "hostname": target,
            "resolved_ip": "",
            "port": port,
            "service": scanner.PORT_NAMES.get(port, ""),
            "connect_ms": round((time.perf_counter() - t0) * 1000, 2),
            "remote_text": "",
            "message": f"Connection to {target} port {port} failed: {e}",
        }
    finally:
        try:
            sock.close()
        except Exception:
            pass


# -------------------- pfSense-style Packet Capture --------------------

class PacketCaptureManager:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._running = False
        self._sniffer = None
        self._raw_packets: List[Any] = []
        self._parsed_packets: List[Dict[str, Any]] = []
        self._started_at: Optional[str] = None
        self._stopped_at: Optional[str] = None
        self._bpf_filter: str = ""
        self._interface: str = ""
        self._error: str = ""
        self._max_packets: int = 1000

    def list_capture_interfaces(self) -> List[Dict[str, Any]]:
        res = []
        try:
            from scapy.all import get_working_ifaces  # type: ignore

            for iface in get_working_ifaces():
                ip = getattr(iface, "ip", "") or ""
                name = getattr(iface, "name", "") or getattr(iface, "description", "")
                desc = getattr(iface, "description", name)
                mac = getattr(iface, "mac", "") or ""
                if name:
                    res.append({"id": name, "label": f"{name} ({ip})" if ip else name, "description": desc, "ip": ip, "mac": mac})
        except Exception:
            for i in scanner.get_local_interfaces():
                res.append({"id": i["name"], "label": f"{i['name']} ({i['ipv4']})" if i["ipv4"] else i["name"], "description": i["name"], "ip": i["ipv4"], "mac": i["mac"]})
        return res

    @staticmethod
    def build_bpf(opts: Dict[str, Any]) -> str:
        preset = opts.get("filter_preset", "everything")
        if preset == "everything":
            return ""
        if preset == "only_untagged":
            return "not vlan"
        if preset == "only_tagged":
            return "vlan"

        parts: List[str] = []
        host_ip = (opts.get("host_ip") or "").strip()
        if host_ip:
            tokens = host_ip.split()
            exprs = [f"net {t}" if "/" in t else f"host {t}" for t in tokens]
            parts.append("(" + " or ".join(exprs) + ")")

        host_mac = (opts.get("host_mac") or "").strip()
        if host_mac:
            tokens = host_mac.split()
            parts.append("(" + " or ".join(f"ether host {t}" for t in tokens) + ")")

        proto = (opts.get("protocol") or "").strip().lower()
        if proto:
            tokens = proto.split()
            exprs = [f"ip proto {t}" if t.isdigit() else t for t in tokens]
            parts.append("(" + " or ".join(exprs) + ")")

        port = (opts.get("port") or "").strip()
        if port:
            tokens = [t for t in port.split() if t.isdigit()]
            if tokens:
                parts.append("(" + " or ".join(f"port {t}" for t in tokens) + ")")

        ethertype = (opts.get("ethertype") or "").strip()
        if ethertype:
            tokens = ethertype.split()
            exprs = [t if t in ("arp", "ip", "ip6", "rarp") else f"ether proto {t}" for t in tokens]
            parts.append("(" + " or ".join(exprs) + ")")

        vlan_tag = (opts.get("vlan_tag") or "").strip()
        tagged_mode = opts.get("tagged_mode", "exclude_all")
        if tagged_mode == "include_any" and vlan_tag:
            tokens = [t for t in vlan_tag.split() if t.isdigit()]
            if tokens:
                parts.append("(" + " or ".join(f"vlan {t}" for t in tokens) + ")")

        return " and ".join(parts)

    def _summarize_pkt(self, pkt: Any, idx: int) -> Dict[str, Any]:
        ts = datetime.fromtimestamp(float(getattr(pkt, "time", time.time()))).strftime("%H:%M:%S.%f")[:-3]
        src = ""
        dst = ""
        proto = "ETH"
        sport = ""
        dport = ""
        info = pkt.summary()

        try:
            if pkt.haslayer("IP"):
                src = pkt["IP"].src
                dst = pkt["IP"].dst
                proto = "IP"
            elif pkt.haslayer("IPv6"):
                src = pkt["IPv6"].src
                dst = pkt["IPv6"].dst
                proto = "IPv6"
            elif pkt.haslayer("ARP"):
                src = pkt["ARP"].psrc
                dst = pkt["ARP"].pdst
                proto = "ARP"
            elif pkt.haslayer("Ether"):
                src = pkt["Ether"].src
                dst = pkt["Ether"].dst

            if pkt.haslayer("TCP"):
                proto = "TCP"
                sport = str(pkt["TCP"].sport)
                dport = str(pkt["TCP"].dport)
            elif pkt.haslayer("UDP"):
                proto = "UDP"
                sport = str(pkt["UDP"].sport)
                dport = str(pkt["UDP"].dport)
            elif pkt.haslayer("ICMP"):
                proto = "ICMP"
            if pkt.haslayer("DNS"):
                proto = "DNS"
        except Exception:
            pass

        return {
            "no": idx,
            "time": ts,
            "src": src,
            "dst": dst,
            "sport": sport,
            "dport": dport,
            "protocol": proto,
            "length": len(pkt),
            "info": info[:220],
        }

    def start(self, opts: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            if self._running:
                self.stop_unlocked()

            self._raw_packets = []
            self._parsed_packets = []
            self._error = ""
            self._interface = opts.get("interface") or ""
            self._bpf_filter = self.build_bpf(opts)
            count = int(opts.get("packet_count") or 1000)
            self._max_packets = 5000 if count <= 0 else min(5000, count)
            promisc = bool(opts.get("promiscuous", True))

            try:
                from scapy.all import AsyncSniffer, conf  # type: ignore

                conf.sniff_promisc = promisc

                def _on_pkt(pkt: Any) -> None:
                    with self._lock:
                        if len(self._raw_packets) >= self._max_packets:
                            self._running = False
                            return
                        idx = len(self._raw_packets) + 1
                        self._raw_packets.append(pkt)
                        self._parsed_packets.append(self._summarize_pkt(pkt, idx))
                        if len(self._raw_packets) >= self._max_packets:
                            self._running = False
                            self._stopped_at = datetime.now().isoformat()

                kwargs: Dict[str, Any] = {
                    "prn": _on_pkt,
                    "store": False,
                    "count": self._max_packets,
                }
                if self._interface:
                    kwargs["iface"] = self._interface
                if self._bpf_filter:
                    kwargs["filter"] = self._bpf_filter

                self._sniffer = AsyncSniffer(**kwargs)
                self._sniffer.start()
                self._running = True
                self._started_at = datetime.now().isoformat()
                self._stopped_at = None
            except Exception as e:
                self._running = False
                self._error = f"Packet capture failed (ensure Npcap is installed & run as Administrator): {e}"

            return self.status_unlocked()

    def stop_unlocked(self) -> None:
        if self._sniffer is not None:
            try:
                self._sniffer.stop()
            except Exception:
                pass
            self._sniffer = None
        self._running = False
        self._stopped_at = datetime.now().isoformat()

    def stop(self) -> Dict[str, Any]:
        with self._lock:
            self.stop_unlocked()
            return self.status_unlocked()

    def status_unlocked(self, limit: int = 300) -> Dict[str, Any]:
        return {
            "running": self._running,
            "interface": self._interface,
            "bpf_filter": self._bpf_filter,
            "captured_count": len(self._raw_packets),
            "max_packets": self._max_packets,
            "started_at": self._started_at,
            "stopped_at": self._stopped_at,
            "error": self._error,
            "packets": self._parsed_packets[-limit:],
        }

    def status(self, limit: int = 300) -> Dict[str, Any]:
        with self._lock:
            return self.status_unlocked(limit=limit)

    def export_pcap_bytes(self) -> bytes:
        with self._lock:
            if not self._raw_packets:
                return b""
            from scapy.utils import wrpcap  # type: ignore

            with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as tf:
                tmp_path = Path(tf.name)
            try:
                wrpcap(str(tmp_path), self._raw_packets)
                return tmp_path.read_bytes()
            finally:
                try:
                    tmp_path.unlink(missing_ok=True)
                except Exception:
                    pass

    def get_packet_detail(self, no: int) -> Dict[str, Any]:
        with self._lock:
            idx = no - 1
            if idx < 0 or idx >= len(self._raw_packets):
                raise ValueError("Packet not found")
            pkt = self._raw_packets[idx]
            summary = self._parsed_packets[idx]
            layers: List[Dict[str, Any]] = []
            curr = pkt
            while curr is not None:
                fields = [{"name": str(k), "value": (v[:48].hex() + ("..." if len(v) > 48 else "")) if isinstance(v, bytes) else str(v)[:180]} for k, v in (getattr(curr, "fields", {}) or {}).items()]
                layers.append({"name": curr.name, "fields": fields})
                curr = curr.payload if getattr(curr, "payload", None) and curr.payload.name != "NoPayload" else None
            raw_bytes = bytes(pkt)
            hex_lines = [
                f"{off:04x}  {' '.join(f'{b:02x}' for b in raw_bytes[off:off+16]):<47}  {''.join(chr(b) if 32 <= b < 127 else '.' for b in raw_bytes[off:off+16])}"
                for off in range(0, min(len(raw_bytes), 4096), 16)
            ]
            return {"summary": summary, "layers": layers, "hex_dump": "\n".join(hex_lines), "total_bytes": len(raw_bytes)}

    def get_stream(self, no: int) -> Dict[str, Any]:
        with self._lock:
            idx = no - 1
            if idx < 0 or idx >= len(self._raw_packets):
                raise ValueError("Packet not found")
            ref = self._parsed_packets[idx]
            a, b = (ref["src"], ref["sport"]), (ref["dst"], ref["dport"])
            chunks = []
            for i, p_sum in enumerate(self._parsed_packets):
                pair = ((p_sum["src"], p_sum["sport"]), (p_sum["dst"], p_sum["dport"]))
                if pair == (a, b) or pair == (b, a):
                    raw_pkt = self._raw_packets[i]
                    if raw_pkt.haslayer("Raw"):
                        payload = bytes(raw_pkt["Raw"].load)
                        if payload:
                            chunks.append({"no": p_sum["no"], "dir": "client" if pair == (a, b) else "server", "src": f"{p_sum['src']}:{p_sum['sport']}", "dst": f"{p_sum['dst']}:{p_sum['dport']}", "text": payload.decode("utf-8", errors="replace")[:2000], "bytes": len(payload)})
            return {"protocol": ref["protocol"], "endpoint_a": f"{a[0]}:{a[1]}", "endpoint_b": f"{b[0]}:{b[1]}", "chunks": chunks[:200]}

    def get_stats(self) -> Dict[str, Any]:
        with self._lock:
            proto_counts: Dict[str, Dict[str, int]] = {}
            convs: Dict[str, Dict[str, Any]] = {}
            total_bytes = 0
            for p in self._parsed_packets:
                pr, ln = p["protocol"], int(p["length"] or 0)
                total_bytes += ln
                proto_counts.setdefault(pr, {"protocol": pr, "packets": 0, "bytes": 0})
                proto_counts[pr]["packets"] += 1
                proto_counts[pr]["bytes"] += ln
                if p["src"] and p["dst"]:
                    key = " ↔ ".join(sorted([p["src"], p["dst"]]))
                    convs.setdefault(key, {"conversation": key, "packets": 0, "bytes": 0})
                    convs[key]["packets"] += 1
                    convs[key]["bytes"] += ln
            return {
                "total_packets": len(self._parsed_packets), "total_bytes": total_bytes,
                "protocols": sorted(proto_counts.values(), key=lambda x: -x["packets"]),
                "conversations": sorted(convs.values(), key=lambda x: -x["bytes"])[:25],
            }

    def load_pcap_bytes(self, data: bytes, filename: str = "uploaded.pcap") -> Dict[str, Any]:
        from scapy.utils import rdpcap  # type: ignore

        with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as tf:
            tf.write(data)
            tmp_path = Path(tf.name)
        try:
            pkts = rdpcap(str(tmp_path))
            with self._lock:
                self.stop_unlocked()
                self._raw_packets = list(pkts)[:5000]
                self._parsed_packets = [self._summarize_pkt(p, i + 1) for i, p in enumerate(self._raw_packets)]
                self._interface = f"File: {filename}"
                self._bpf_filter = ""
                self._error = ""
                self._started_at = datetime.now().isoformat()
                self._stopped_at = datetime.now().isoformat()
                return self.status_unlocked(limit=500)
        finally:
            try:
                tmp_path.unlink(missing_ok=True)
            except Exception:
                pass


capture_manager = PacketCaptureManager()

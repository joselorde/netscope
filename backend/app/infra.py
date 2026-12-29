import re
import socket
import struct
import subprocess
from typing import Any, Dict, List, Tuple


# Lightweight pure-Python SNMP v2c GET encoder/decoder (zero external dependency!)
def _encode_length(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    encoded = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(encoded)]) + encoded


def _encode_oid(oid_str: str) -> bytes:
    parts = [int(x) for x in oid_str.strip(".").split(".")]
    out = bytearray([parts[0] * 40 + parts[1]])
    for val in parts[2:]:
        if val == 0:
            out.append(0)
        else:
            chunks = []
            while val > 0:
                chunks.append(val & 0x7F)
                val >>= 7
            chunks.reverse()
            for i, c in enumerate(chunks):
                out.append(c | (0x80 if i < len(chunks) - 1 else 0))
    return b"\x06" + _encode_length(len(out)) + bytes(out)


def _encode_int(val: int) -> bytes:
    if val == 0:
        b = b"\x00"
    else:
        b = val.to_bytes((val.bit_length() + 8) // 8, "big", signed=True)
    return b"\x02" + _encode_length(len(b)) + b


def _encode_str(val: str) -> bytes:
    b = val.encode("utf-8")
    return b"\x04" + _encode_length(len(b)) + b


def _build_snmp_get(community: str, oids: List[str], req_id: int = 1001) -> bytes:
    varbinds = b""
    for oid in oids:
        vb_inner = _encode_oid(oid) + b"\x05\x00"
        varbinds += b"\x30" + _encode_length(len(vb_inner)) + vb_inner
    vb_seq = b"\x30" + _encode_length(len(varbinds)) + varbinds
    pdu_inner = _encode_int(req_id) + _encode_int(0) + _encode_int(0) + vb_seq
    pdu = b"\xa0" + _encode_length(len(pdu_inner)) + pdu_inner
    msg_inner = _encode_int(1) + _encode_str(community) + pdu  # version 1 = SNMPv2c
    return b"\x30" + _encode_length(len(msg_inner)) + msg_inner


def _read_tlv(data: bytes, offset: int) -> Tuple[int, bytes, int]:
    tag = data[offset]
    offset += 1
    length = data[offset]
    offset += 1
    if length & 0x80:
        n = length & 0x7F
        length = int.from_bytes(data[offset : offset + n], "big")
        offset += n
    val = data[offset : offset + length]
    return tag, val, offset + length


def _decode_oid(raw: bytes) -> str:
    if not raw:
        return ""
    out = [raw[0] // 40, raw[0] % 40]
    val = 0
    for b in raw[1:]:
        val = (val << 7) | (b & 0x7F)
        if not (b & 0x80):
            out.append(val)
            val = 0
    return ".".join(str(x) for x in out)


def _decode_snmp_response(data: bytes) -> Dict[str, Any]:
    _, seq_val, _ = _read_tlv(data, 0)
    off = 0
    _, _, off = _read_tlv(seq_val, off)  # version
    _, _, off = _read_tlv(seq_val, off)  # community
    _, pdu_val, _ = _read_tlv(seq_val, off)  # GetResponse PDU

    poff = 0
    _, _, poff = _read_tlv(pdu_val, poff)  # req_id
    _, _, poff = _read_tlv(pdu_val, poff)  # error_status
    _, _, poff = _read_tlv(pdu_val, poff)  # error_index
    _, vbs_val, _ = _read_tlv(pdu_val, poff)

    results: Dict[str, Any] = {}
    voff = 0
    while voff < len(vbs_val):
        _, vb, voff = _read_tlv(vbs_val, voff)
        boff = 0
        _, oid_raw, boff = _read_tlv(vb, boff)
        vtag, vraw, _ = _read_tlv(vb, boff)
        oid_str = _decode_oid(oid_raw)
        if vtag == 0x04:  # OctetString
            results[oid_str] = vraw.decode("utf-8", errors="replace").strip()
        elif vtag in (0x02, 0x41, 0x42, 0x43):  # Integer, Counter, Gauge, TimeTicks
            results[oid_str] = int.from_bytes(vraw, "big", signed=(vtag == 0x02))
        elif vtag == 0x06:  # OID
            results[oid_str] = _decode_oid(vraw)
        elif vtag in (0x80, 0x81, 0x82):
            results[oid_str] = None
        else:
            results[oid_str] = vraw.hex()
    return results


SNMP_STANDARD_OIDS = {
    "1.3.6.1.2.1.1.1.0": "sysDescr",
    "1.3.6.1.2.1.1.3.0": "sysUpTime",
    "1.3.6.1.2.1.1.4.0": "sysContact",
    "1.3.6.1.2.1.1.5.0": "sysName",
    "1.3.6.1.2.1.1.6.0": "sysLocation",
    "1.3.6.1.2.1.2.1.0": "ifNumber",
}


def query_snmp(host: str, community: str = "public", port: int = 161, timeout: float = 2.5) -> Dict[str, Any]:
    target = host.strip()
    if not target:
        raise ValueError("Host is required")
    packet = _build_snmp_get(community, list(SNMP_STANDARD_OIDS.keys()))
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(packet, (target, int(port)))
        resp, _ = sock.recvfrom(4096)
        decoded = _decode_snmp_response(resp)
        mapped: Dict[str, Any] = {}
        for oid, name in SNMP_STANDARD_OIDS.items():
            val = decoded.get(oid)
            if name == "sysUpTime" and isinstance(val, int):
                hours = round(val / 360000.0, 2)
                mapped[name] = f"{hours} hours ({val} ticks)"
            else:
                mapped[name] = val
        return {"reachable": True, "host": target, "community": community, "data": mapped}
    except Exception as e:
        return {"reachable": False, "host": target, "community": community, "error": str(e), "data": {}}
    finally:
        try:
            sock.close()
        except Exception:
            pass


def detect_dhcp_servers() -> Dict[str, Any]:
    """Inspect active Windows DHCP servers and probe for Rogue DHCP servers."""
    servers: List[Dict[str, Any]] = []
    seen = set()

    try:
        out = subprocess.check_output(
            ["ipconfig", "/all"],
            stderr=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            errors="ignore",
            timeout=5,
        )
        cur_adapter = ""
        for line in out.splitlines():
            if not line.startswith(" ") and ":" in line:
                cur_adapter = line.strip().rstrip(":")
            if "dhcp server" in line.lower() or "servidor dhcp" in line.lower():
                m = re.search(r"(\d+\.\d+\.\d+\.\d+)", line)
                if m and m.group(1) not in seen:
                    seen.add(m.group(1))
                    servers.append({"ip": m.group(1), "adapter": cur_adapter, "source": "ipconfig", "status": "known"})
    except Exception:
        pass

    rogue_warning = len(servers) > 1
    return {
        "servers": servers,
        "count": len(servers),
        "rogue_suspected": rogue_warning,
        "message": (
            f"Atenção: foram detetados {len(servers)} servidores DHCP ativos!"
            if rogue_warning
            else "Apenas um servidor DHCP ativo detetado na configuração atual."
            if len(servers) == 1
            else "Nenhum servidor DHCP detetado nas interfaces ativas."
        ),
        "message_en": (
            f"Warning: {len(servers)} active DHCP servers detected!"
            if rogue_warning
            else "Single active DHCP server detected on current interfaces."
            if len(servers) == 1
            else "No DHCP server detected on active interfaces."
        ),
    }

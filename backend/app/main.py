import asyncio
import os
import secrets
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from fastapi import FastAPI, File, HTTPException, Query, Request, UploadFile, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from . import ai_advisor, audit_v2, db, diagnostics, exports, infra, monitoring, remote_tools, scanner, security, speedtest_mod, zenmap

db.init_db()

SESSION_TOKEN = os.environ.get("NETSCOPE_SESSION_TOKEN") or secrets.token_urlsafe(32)
os.environ["NETSCOPE_SESSION_TOKEN"] = SESSION_TOKEN
_ACTIVE_HOST = os.environ.get("NETSCOPE_ACTIVE_HOST", "127.0.0.1")
_ACTIVE_PORT = os.environ.get("NETSCOPE_ACTIVE_PORT", "8765")
_ALLOWED_ORIGINS = [
    f"http://{_ACTIVE_HOST}:{_ACTIVE_PORT}",
    f"http://127.0.0.1:{_ACTIVE_PORT}",
    f"http://localhost:{_ACTIVE_PORT}",
    "http://127.0.0.1:5173",
    "http://localhost:5173",
]
_ALLOWED_HOSTNAMES = {"127.0.0.1", "localhost", "::1", "testserver", _ACTIVE_HOST}
_MAX_PCAP_BYTES = 25 * 1024 * 1024
_PCAP_MAGICS = (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d", b"\x0a\x0d\x0d\x0a")
_WS_TICKET_TTL_SEC = 15.0
_ws_tickets: Dict[str, float] = {}
_ws_tickets_lock = threading.Lock()

app = FastAPI(title="NetScope v2.0.1 API", version="2.0.1")

app.add_middleware(
    CORSMiddleware,
    allow_origins=_ALLOWED_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "X-NetScope-Token", "X-Confirm-Action"],
)


def _is_valid_host(host_header: str) -> bool:
    if not host_header:
        return False
    parsed = urlparse(f"http://{host_header.strip()}")
    return (parsed.hostname or "").lower() in _ALLOWED_HOSTNAMES


def _is_valid_token(provided: Optional[str]) -> bool:
    if not provided:
        return False
    return secrets.compare_digest(provided.strip(), SESSION_TOKEN)


def _require_confirm(request: Request) -> None:
    if (request.headers.get("x-confirm-action") or "").strip().lower() != "true":
        raise HTTPException(status_code=403, detail="Confirmação explícita obrigatória (cabeçalho X-Confirm-Action: true).")


def _issue_ws_ticket() -> str:
    now = time.monotonic()
    ticket = secrets.token_urlsafe(24)
    with _ws_tickets_lock:
        expired = [k for k, exp in _ws_tickets.items() if exp <= now]
        for k in expired:
            _ws_tickets.pop(k, None)
        _ws_tickets[ticket] = now + _WS_TICKET_TTL_SEC
    return ticket


def _consume_ws_ticket(ticket: Optional[str]) -> bool:
    if not ticket:
        return False
    now = time.monotonic()
    with _ws_tickets_lock:
        exp = _ws_tickets.pop(ticket.strip(), None)
    return exp is not None and exp > now


def _apply_security_headers(response: Response) -> Response:
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        # The built UI has no inline scripts or handlers: scripts only from the same origin (frontend-4).
        "script-src 'self'; "
        "object-src 'none'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data: blob:; "
        "connect-src 'self' ws://127.0.0.1:* ws://localhost:*; "
        "frame-ancestors 'none'; base-uri 'self'"
    )
    return response


@app.middleware("http")
async def security_middleware(request: Request, call_next):
    host_hdr = request.headers.get("host", "")
    if not _is_valid_host(host_hdr):
        return _apply_security_headers(JSONResponse(status_code=403, content={"detail": "Host header não autorizado."}))

    origin_hdr = request.headers.get("origin")
    if origin_hdr:
        op = urlparse(origin_hdr)
        if (op.hostname or "").lower() not in _ALLOWED_HOSTNAMES:
            return _apply_security_headers(JSONResponse(status_code=403, content={"detail": "Origem cross-site bloqueada."}))

    path = request.url.path
    if request.method != "OPTIONS" and path.startswith("/api/") and path != "/api/health":
        hdr_token = request.headers.get("x-netscope-token")
        if not _is_valid_token(hdr_token):
            return _apply_security_headers(
                JSONResponse(status_code=401, content={"detail": "Sessão não autenticada. Token local inválido ou em falta."})
            )

    response = await call_next(request)
    return _apply_security_headers(response)

_scan_state: Dict[str, Any] = {
    "running": False, "phase": "idle", "completed": 0, "total": 0, "found": 0, "target": "", "last_result": None, "error": "",
}
_scan_lock = threading.Lock()


# -------------------- Pydantic Models --------------------

class ScanRequest(BaseModel):
    target: str
    ports: Optional[List[int]] = None
    scan_shares: bool = True
    grab_banners: bool = True

class DeviceMetaUpdate(BaseModel):
    alias: Optional[str] = None
    comment: Optional[str] = None
    favorite: Optional[bool] = None
    device_type: Optional[str] = None
    criticality: Optional[str] = None

class WolRequest(BaseModel):
    mac: str
    broadcast: str = "255.255.255.255"
    port: int = 9

class DnsRequest(BaseModel):
    hostname: str
    record_types: Optional[List[str]] = None

class PingRequest(BaseModel):
    hostname: str
    ip_protocol: str = "IPv4"
    source_address: str = ""
    count: int = 4
    interval: float = 1.0

class TracerouteRequest(BaseModel):
    hostname: str
    ip_protocol: str = "IPv4"
    source_address: str = ""
    max_hops: int = 18
    reverse_lookup: bool = False

class TestPortRequest(BaseModel):
    hostname: str
    port: int
    source_port: Optional[int] = None
    show_remote_text: bool = False
    source_address: str = ""
    ip_protocol: str = "IPv4"

class CaptureStartRequest(BaseModel):
    interface: str = ""
    filter_preset: str = "everything"
    packet_count: int = 1000
    packet_length: int = 0
    promiscuous: bool = True
    name_lookup: bool = False
    host_ip: str = ""
    host_mac: str = ""
    protocol: str = ""
    port: str = ""
    ethertype: str = ""
    tagged_mode: str = "exclude_all"
    vlan_tag: str = ""

class SnmpRequest(BaseModel):
    host: str
    community: str = "public"
    port: int = 161

class InspectHostRequest(BaseModel):
    ip: str

class WolTargetCreate(BaseModel):
    name: str
    mac: str
    ip: str = ""
    broadcast: str = "255.255.255.255"
    port: int = 9
    notes: str = ""

class LaunchToolRequest(BaseModel):
    tool: str
    ip: str
    port: Optional[int] = None
    custom_cmd: str = ""

class RemoteShutdownRequest(BaseModel):
    ip: str
    action: str = "shutdown"
    timeout_sec: int = 30
    force: bool = False
    comment: str = ""

class RemoteWmiRequest(BaseModel):
    host: str
    queries: List[Dict[str, str]]
    username: str = ""
    password: str = ""

class WorkstationLookupRequest(BaseModel):
    host: str
    options: List[str] = []
    username: str = ""
    password: str = ""

class RemoteFileRequest(BaseModel):
    host: str
    file_path: str
    username: str = ""
    password: str = ""

class CustomSnmpRequest(BaseModel):
    host: str
    items: List[Dict[str, str]]
    port: int = 161

class ZenmapScanRequest(BaseModel):
    target: str
    profile: str = "quick"
    custom_args: str = ""

class ZenmapCompareRequest(BaseModel):
    scan_a: int
    scan_b: int

class AiConfigRequest(BaseModel):
    provider: str = "ollama"
    model: str = "llama3.1"
    api_key: str = ""
    base_url: str = ""

class AiChatRequest(BaseModel):
    prompt: Optional[str] = None
    message: Optional[str] = None
    history: List[Dict[str, str]] = []
    include_context: bool = False
    anonymize_context: bool = True
    lang: str = "pt"

class SnapshotCreateRequest(BaseModel):
    label: str = ""
    notes: str = ""

class SnapshotCompareRequest(BaseModel):
    before_id: int
    after_id: int

class SegmentationRequest(BaseModel):
    zones: List[Dict[str, Any]]

class TlsAuditRequest(BaseModel):
    host: str
    port: int = 443

class DnsAuditRequest(BaseModel):
    domain: str

class WatchdogTargetRequest(BaseModel):
    host: str
    label: str = ""

class StressRequest(BaseModel):
    host: str
    port: int = 80
    concurrency: int = 10
    rounds: int = 2


# -------------------- Core Scanner & Inventory --------------------

@app.get("/api/health")
def api_health() -> Dict[str, Any]:
    return {"status": "ok", "app": "NetScope", "version": "2.0.1"}

@app.post("/api/ws-ticket")
def api_ws_ticket() -> Dict[str, Any]:
    return {"ticket": _issue_ws_ticket(), "ttl_seconds": int(_WS_TICKET_TTL_SEC)}

@app.get("/api/interfaces")
def api_interfaces() -> List[Dict[str, Any]]:
    return scanner.get_local_interfaces()

@app.get("/api/devices")
def api_devices(only_favorites: bool = False) -> List[Dict[str, Any]]:
    return db.list_devices(only_favorites=only_favorites)

@app.patch("/api/devices/{device_id}")
def api_update_device(device_id: int, payload: DeviceMetaUpdate) -> Dict[str, Any]:
    updated = db.update_device_meta(device_id, alias=payload.alias, comment=payload.comment, favorite=payload.favorite, device_type=payload.device_type, criticality=payload.criticality)
    if not updated:
        raise HTTPException(status_code=404, detail="Device not found")
    return updated

@app.delete("/api/devices/{device_id}")
def api_delete_device(device_id: int) -> Dict[str, Any]:
    if not db.delete_device(device_id):
        raise HTTPException(status_code=404, detail="Device not found")
    return {"deleted": True}

@app.post("/api/scan/start")
def api_start_scan(req: ScanRequest) -> Dict[str, Any]:
    # Validate before starting: bounded target size, internal ranges, bounded port list (netscope-1/7).
    try:
        scanner.validate_target_spec(req.target)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    if req.ports is not None:
        if len(req.ports) > 1024 or any((not isinstance(p, int)) or p < 1 or p > 65535 for p in req.ports):
            raise HTTPException(status_code=400, detail="Lista de portas inválida (máximo 1024 portas entre 1 e 65535).")
    with _scan_lock:
        if _scan_state["running"]:
            return {"started": False, "message": "Scan already in progress", "state": _scan_state}
        _scan_state.update({"running": True, "phase": "starting", "completed": 0, "total": 0, "found": 0, "target": req.target, "error": ""})

    def _worker() -> None:
        def _cb(p: Dict[str, Any]) -> None:
            with _scan_lock:
                _scan_state.update(p)
        try:
            res = scanner.run_network_scan(target=req.target, ports=req.ports, scan_shares=req.scan_shares, grab_banners=req.grab_banners, progress_cb=_cb)
            with _scan_lock:
                _scan_state.update({"last_result": res, "running": False, "phase": "done"})
        except Exception as e:
            with _scan_lock:
                _scan_state.update({"running": False, "phase": "error", "error": str(e)})

    threading.Thread(target=_worker, daemon=True).start()
    return {"started": True, "target": req.target}

@app.get("/api/scan/status")
def api_scan_status() -> Dict[str, Any]:
    with _scan_lock:
        return {k: _scan_state[k] for k in ("running", "phase", "completed", "total", "found", "target", "error")}

@app.get("/api/scan/history")
def api_scan_history() -> List[Dict[str, Any]]:
    return db.list_scan_history(limit=30)

@app.post("/api/wol")
def api_wol(req: WolRequest) -> Dict[str, Any]:
    try:
        return scanner.send_wol(req.mac, req.broadcast, req.port)
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


# -------------------- Diagnostics & Wireshark Analyzer --------------------

@app.post("/api/diagnostics/dns")
def api_diag_dns(req: DnsRequest) -> Dict[str, Any]:
    try:
        return diagnostics.dns_lookup(req.hostname, req.record_types)
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

@app.get("/api/diagnostics/arp")
def api_diag_arp(search: str = "", filter_field: str = "all") -> List[Dict[str, Any]]:
    return diagnostics.get_arp_table(search=search, filter_field=filter_field)

@app.delete("/api/diagnostics/arp/{ip}")
def api_diag_arp_delete(ip: str, request: Request) -> Dict[str, Any]:
    _require_confirm(request)
    try:
        res = diagnostics.delete_arp_entry(ip)
        db.record_audit_log("delete_arp", ip, "ok" if res.get("ok") else "error")
        return res
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

@app.post("/api/diagnostics/ping")
def api_diag_ping(req: PingRequest) -> Dict[str, Any]:
    try:
        return diagnostics.run_ping(req.hostname, req.ip_protocol, req.source_address, req.count, req.interval)
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

@app.post("/api/diagnostics/traceroute")
def api_diag_traceroute(req: TracerouteRequest) -> Dict[str, Any]:
    try:
        return diagnostics.run_traceroute(req.hostname, req.ip_protocol, req.source_address, req.max_hops, req.reverse_lookup)
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

@app.post("/api/diagnostics/test-port")
def api_diag_test_port(req: TestPortRequest) -> Dict[str, Any]:
    try:
        return diagnostics.test_port(req.hostname, req.port, req.source_port, req.show_remote_text, req.source_address, req.ip_protocol)
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

@app.get("/api/diagnostics/capture/interfaces")
def api_capture_interfaces() -> List[Dict[str, Any]]:
    return diagnostics.capture_manager.list_capture_interfaces()

@app.post("/api/diagnostics/capture/start")
def api_capture_start(req: CaptureStartRequest) -> Dict[str, Any]:
    return diagnostics.capture_manager.start(req.model_dump())

@app.post("/api/diagnostics/capture/stop")
def api_capture_stop() -> Dict[str, Any]:
    return diagnostics.capture_manager.stop()

@app.get("/api/diagnostics/capture/status")
def api_capture_status(limit: int = 300) -> Dict[str, Any]:
    return diagnostics.capture_manager.status(limit=limit)

@app.get("/api/diagnostics/capture/download")
def api_capture_download(fmt: str = Query("pcap", pattern="^(pcap|csv|json)$")) -> Response:
    if fmt == "pcap":
        data = diagnostics.capture_manager.export_pcap_bytes()
        if not data:
            raise HTTPException(status_code=404, detail="No captured packets available")
        return Response(content=data, media_type="application/vnd.tcpdump.pcap", headers={"Content-Disposition": "attachment; filename=netscope-capture.pcap"})
    pkts = diagnostics.capture_manager.status(limit=5000)["packets"]
    if fmt == "csv":
        return Response(content=exports.export_csv(pkts, ["no", "time", "src", "sport", "dst", "dport", "protocol", "length", "info"]), media_type="text/csv; charset=utf-8", headers={"Content-Disposition": "attachment; filename=netscope-capture.csv"})
    return Response(content=exports.export_json(pkts), media_type="application/json", headers={"Content-Disposition": "attachment; filename=netscope-capture.json"})

@app.get("/api/diagnostics/capture/packet/{no}")
def api_capture_packet_detail(no: int) -> Dict[str, Any]:
    try:
        return diagnostics.capture_manager.get_packet_detail(no)
    except Exception as e:
        raise HTTPException(status_code=404, detail=str(e))

@app.get("/api/diagnostics/capture/stream/{no}")
def api_capture_stream(no: int) -> Dict[str, Any]:
    try:
        return diagnostics.capture_manager.get_stream(no)
    except Exception as e:
        raise HTTPException(status_code=404, detail=str(e))

@app.get("/api/diagnostics/capture/stats")
def api_capture_stats() -> Dict[str, Any]:
    return diagnostics.capture_manager.get_stats()

@app.post("/api/diagnostics/capture/upload")
async def api_capture_upload(file: UploadFile = File(...)) -> Dict[str, Any]:
    try:
        chunks: List[bytes] = []
        total = 0
        while True:
            chunk = await file.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > _MAX_PCAP_BYTES:
                raise HTTPException(status_code=413, detail="Ficheiro PCAP excede o limite máximo de 25 MB.")
            chunks.append(chunk)
        raw = b"".join(chunks)
        if len(raw) < 4 or raw[:4] not in _PCAP_MAGICS:
            raise HTTPException(status_code=400, detail="Ficheiro inválido: cabeçalho PCAP/PCAPNG não reconhecido.")
        return diagnostics.capture_manager.load_pcap_bytes(raw, file.filename or "uploaded.pcap")
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


# -------------------- Security, Monitoring, Infra, WoL, Lookup --------------------

@app.post("/api/scanner/inspect-host")
def api_inspect_host(req: InspectHostRequest) -> Dict[str, Any]:
    try:
        return security.inspect_host_vulnerabilities(req.ip)
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

@app.get("/api/security/audit")
def api_security_audit() -> Dict[str, Any]:
    return security.evaluate_network_security(db.list_devices())

@app.post("/api/security/reaudit")
def api_security_reaudit() -> Dict[str, Any]:
    return security.run_active_reaudit()

@app.get("/api/security/slowness")
def api_slowness() -> Dict[str, Any]:
    return security.run_slowness_diagnostic()

@app.get("/api/monitoring/traffic")
def api_traffic() -> Dict[str, Any]:
    return monitoring.get_live_traffic()

@app.get("/api/monitoring/connections")
def api_connections() -> List[Dict[str, Any]]:
    return monitoring.get_active_connections()

@app.get("/api/monitoring/wifi")
def api_wifi() -> Dict[str, Any]:
    return monitoring.get_wifi_analysis()

@app.get("/api/monitoring/pc")
def api_pc() -> Dict[str, Any]:
    return monitoring.get_local_pc_diagnostics()

@app.post("/api/infra/snmp")
def api_infra_snmp(req: SnmpRequest) -> Dict[str, Any]:
    return infra.query_snmp(req.host, req.community, req.port)

@app.get("/api/infra/dhcp")
def api_infra_dhcp() -> Dict[str, Any]:
    return infra.detect_dhcp_servers()

@app.get("/api/wol/targets")
def api_wol_targets() -> List[Dict[str, Any]]:
    return remote_tools.list_wol_targets()

@app.post("/api/wol/targets")
def api_wol_add(req: WolTargetCreate) -> Dict[str, Any]:
    try:
        return remote_tools.add_wol_target(req.name, req.mac, req.ip, req.broadcast, req.port, req.notes)
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

@app.delete("/api/wol/targets/{target_id}")
def api_wol_delete(target_id: int) -> Dict[str, Any]:
    if not remote_tools.delete_wol_target(target_id):
        raise HTTPException(status_code=404, detail="Target not found")
    return {"deleted": True}

@app.post("/api/wol/targets/{target_id}/wake")
def api_wol_wake(target_id: int) -> Dict[str, Any]:
    try:
        return remote_tools.wake_wol_target(target_id)
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

@app.post("/api/tools/launch")
def api_tools_launch(req: LaunchToolRequest, request: Request) -> Dict[str, Any]:
    _require_confirm(request)
    try:
        return remote_tools.launch_local_tool(req.tool, req.ip, req.port, req.custom_cmd)
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

@app.post("/api/tools/shutdown")
def api_tools_shutdown(req: RemoteShutdownRequest, request: Request) -> Dict[str, Any]:
    _require_confirm(request)
    try:
        return remote_tools.remote_shutdown(req.ip, req.action, req.timeout_sec, req.force, req.comment)
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

@app.post("/api/lookup/wmi")
def api_lookup_wmi(req: RemoteWmiRequest) -> Dict[str, Any]:
    try:
        return remote_tools.run_remote_wmi(req.host, req.queries, req.username, req.password)
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

@app.post("/api/lookup/workstation")
def api_lookup_workstation(req: WorkstationLookupRequest) -> Dict[str, Any]:
    try:
        return remote_tools.run_workstation_lookup(req.host, req.options, req.username, req.password)
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

@app.post("/api/lookup/remote-file")
def api_lookup_remote_file(req: RemoteFileRequest) -> Dict[str, Any]:
    try:
        return remote_tools.run_remote_file_check(req.host, req.file_path, req.username, req.password)
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

@app.post("/api/lookup/snmp-custom")
def api_lookup_snmp_custom(req: CustomSnmpRequest) -> Dict[str, Any]:
    try:
        return remote_tools.query_custom_snmp(req.host, req.items, req.port)
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

# Secrets and AI provider configuration are managed only through /api/ai/config (netscope-2).
_RESERVED_SETTINGS = {"ai_config"}


def _public_settings(data: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in data.items() if k not in _RESERVED_SETTINGS}


@app.get("/api/settings")
def api_get_settings() -> Dict[str, Any]:
    return _public_settings(db.get_settings())

@app.post("/api/settings")
def api_save_settings(payload: Dict[str, Any]) -> Dict[str, Any]:
    reserved = sorted(k for k in payload if k in _RESERVED_SETTINGS)
    if reserved:
        raise HTTPException(status_code=400, detail=f"Chaves reservadas não podem ser alteradas por aqui: {', '.join(reserved)}")
    return _public_settings(db.save_settings(payload))

@app.post("/api/settings/clear-data")
def api_clear_data(request: Request, full_reset: bool = False) -> Dict[str, Any]:
    _require_confirm(request)
    return remote_tools.clear_stored_data(full_reset=full_reset)

@app.get("/api/audit-log")
def api_audit_log(limit: int = 100) -> List[Dict[str, Any]]:
    return db.list_audit_log(limit=limit)


# -------------------- Zenmap & AI Advisor --------------------

@app.get("/api/zenmap/info")
def api_zenmap_info() -> Dict[str, Any]:
    return {"nmap_installed": bool(zenmap.find_nmap_binary()), "profiles": zenmap.ZENMAP_PROFILES}

@app.post("/api/zenmap/scan")
def api_zenmap_scan(req: ZenmapScanRequest) -> Dict[str, Any]:
    try:
        return zenmap.run_zenmap_scan(req.target, req.profile, req.custom_args)
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

@app.get("/api/zenmap/scans")
def api_zenmap_scans() -> List[Dict[str, Any]]:
    return zenmap.list_zenmap_scans()

@app.get("/api/zenmap/scans/{scan_id}")
def api_zenmap_scan_detail(scan_id: int) -> Dict[str, Any]:
    s = zenmap.get_zenmap_scan(scan_id)
    if not s:
        raise HTTPException(status_code=404, detail="Scan not found")
    return s

@app.post("/api/zenmap/compare")
def api_zenmap_compare(req: ZenmapCompareRequest) -> Dict[str, Any]:
    try:
        return zenmap.compare_zenmap_scans(req.scan_a, req.scan_b)
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

@app.get("/api/ai/config")
def api_ai_get_config() -> Dict[str, Any]:
    return ai_advisor.get_ai_config()

@app.post("/api/ai/config")
def api_ai_save_config(req: AiConfigRequest) -> Dict[str, Any]:
    try:
        return ai_advisor.save_ai_config(req.provider, req.model, req.api_key, req.base_url)
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

@app.get("/api/ai/context")
def api_ai_context(anonymize: bool = True) -> Dict[str, Any]:
    return {"context": ai_advisor.build_network_context(anonymize=anonymize)}

@app.get("/api/ai/models")
def api_ai_models() -> Dict[str, Any]:
    return ai_advisor.list_available_models()

@app.post("/api/ai/chat")
def api_ai_chat(req: AiChatRequest) -> Dict[str, Any]:
    text = (req.prompt or req.message or "").strip()
    if not text:
        raise HTTPException(status_code=400, detail="Mensagem vazia.")
    try:
        return ai_advisor.ask_ai(text, req.history, req.include_context, req.anonymize_context)
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


# -------------------- v2.0: Snapshots (Before/After), VLAN, TLS/DNS, Watchdog SLA --------------------

@app.get("/api/v2/snapshots")
def api_v2_list_snapshots() -> List[Dict[str, Any]]:
    return audit_v2.list_snapshots()

@app.post("/api/v2/snapshots")
def api_v2_create_snapshot(req: SnapshotCreateRequest) -> Dict[str, Any]:
    return audit_v2.create_snapshot(req.label, req.notes)

@app.delete("/api/v2/snapshots/{snap_id}")
def api_v2_delete_snapshot(snap_id: int) -> Dict[str, Any]:
    if not audit_v2.delete_snapshot(snap_id):
        raise HTTPException(status_code=404, detail="Snapshot not found")
    return {"deleted": True}

@app.post("/api/v2/snapshots/compare")
def api_v2_compare_snapshots(req: SnapshotCompareRequest) -> Dict[str, Any]:
    try:
        return audit_v2.compare_snapshots(req.before_id, req.after_id)
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

@app.post("/api/v2/vlan-check")
def api_v2_vlan_check(req: SegmentationRequest) -> Dict[str, Any]:
    return audit_v2.run_segmentation_check(req.zones)

@app.post("/api/v2/audit-tls")
def api_v2_audit_tls(req: TlsAuditRequest) -> Dict[str, Any]:
    try:
        return audit_v2.audit_tls_and_http(req.host, req.port)
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

@app.post("/api/v2/audit-dns")
def api_v2_audit_dns(req: DnsAuditRequest) -> Dict[str, Any]:
    try:
        return audit_v2.audit_dns_security(req.domain)
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

@app.get("/api/v2/watchdog/status")
def api_v2_watchdog_status() -> Dict[str, Any]:
    return audit_v2.watchdog.status()

@app.post("/api/v2/watchdog/start")
def api_v2_watchdog_start(interval: float = 3.0) -> Dict[str, Any]:
    return audit_v2.watchdog.start(interval=interval)

@app.post("/api/v2/watchdog/stop")
def api_v2_watchdog_stop() -> Dict[str, Any]:
    return audit_v2.watchdog.stop()

@app.post("/api/v2/watchdog/targets")
def api_v2_watchdog_add(req: WatchdogTargetRequest) -> Dict[str, Any]:
    try:
        return audit_v2.watchdog.add_target(req.host, req.label)
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

@app.delete("/api/v2/watchdog/targets/{host}")
def api_v2_watchdog_remove(host: str) -> Dict[str, Any]:
    return audit_v2.watchdog.remove_target(host)

@app.post("/api/v2/resilience/stress")
def api_v2_stress(req: StressRequest, request: Request) -> Dict[str, Any]:
    _require_confirm(request)
    try:
        res = audit_v2.run_resilience_stress(req.host, req.port, req.concurrency, req.rounds)
        db.record_audit_log("resilience_stress", f"{req.host}:{req.port}", "ok")
        return res
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


# -------------------- Exports & Forensic Reports --------------------

@app.get("/api/export/forensic-report")
def api_export_forensic_report(fmt: str = Query("html", pattern="^(html|csv)$")) -> Response:
    devices = db.list_devices()
    audit = security.evaluate_network_security(devices)
    dhcp = infra.detect_dhcp_servers()
    case_meta = db.get_settings().get("case_meta", {})
    if fmt == "csv":
        rows = [
            {
                "severity": f.get("severity", ""), "criticality": f.get("criticality", "normal"),
                "ip": f.get("ip", ""), "hostname": f.get("hostname", ""), "port": f.get("port", ""),
                "issue": f.get("title", ""), "recommendation": f.get("recommendation", ""),
                "resolution_steps": " | ".join(f.get("steps_pt") or []),
                "remediation_cmd": " ; ".join(c.get("cmd", "") for c in (f.get("commands") or [])),
                "penalty_pts": f.get("penalty", 0),
            }
            for f in audit.get("findings", [])
        ]
        return Response(content=exports.export_csv(rows, ["severity", "criticality", "ip", "hostname", "port", "issue", "recommendation", "resolution_steps", "remediation_cmd", "penalty_pts"]), media_type="text/csv; charset=utf-8", headers={"Content-Disposition": "attachment; filename=netscope-auditoria-forense.csv"})
    return Response(content=exports.export_forensic_audit_html(devices, audit, dhcp, case_meta), media_type="text/html; charset=utf-8", headers={"Content-Disposition": "inline; filename=netscope-auditoria-forense.html"})

@app.get("/api/export/before-after-report")
def api_export_before_after(before_id: int, after_id: int) -> Response:
    try:
        diff = audit_v2.compare_snapshots(before_id, after_id)
        case_meta = db.get_settings().get("case_meta", {})
        return Response(content=exports.export_before_after_html(diff, case_meta), media_type="text/html; charset=utf-8", headers={"Content-Disposition": "inline; filename=netscope-antes-depois.html"})
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

@app.get("/api/export/{dataset}")
def api_export(dataset: str, fmt: str = Query("csv", pattern="^(csv|json|xml|html)$")) -> Response:
    if dataset == "devices":
        rows = db.list_devices()
        cols = ["ip", "mac", "hostname", "alias", "criticality", "vendor", "device_type", "status", "response_ms", "open_ports", "shares", "os_hint", "comment", "last_seen"]
        title = "Inventário de Dispositivos de Rede"
    elif dataset == "arp":
        rows = diagnostics.get_arp_table()
        cols = ["interface", "ip", "mac", "vendor", "status", "link_type"]
        title = "Tabela ARP"
    elif dataset == "security":
        audit = security.evaluate_network_security(db.list_devices())
        rows = audit["findings"]
        cols = ["severity", "criticality", "category", "ip", "hostname", "port", "title", "recommendation", "penalty"]
        title = f"Auditoria de Segurança (Score {audit['score']}/100)"
    elif dataset == "history":
        rows = db.list_scan_history(limit=100)
        cols = ["id", "subnet", "started_at", "finished_at", "total_scanned", "online_hosts", "new_hosts", "security_score"]
        title = "Histórico de Scans"
    else:
        raise HTTPException(status_code=400, detail="Unknown dataset")

    filename = f"netscope-{dataset}.{fmt}"
    if fmt == "csv":
        return Response(content=exports.export_csv(rows, cols), media_type="text/csv; charset=utf-8", headers={"Content-Disposition": f"attachment; filename={filename}"})
    if fmt == "json":
        return Response(content=exports.export_json(rows), media_type="application/json", headers={"Content-Disposition": f"attachment; filename={filename}"})
    if fmt == "xml":
        return Response(content=exports.export_xml(f"netscope_{dataset}", "item", rows), media_type="application/xml", headers={"Content-Disposition": f"attachment; filename={filename}"})
    return Response(content=exports.export_html_report(title, rows, cols), media_type="text/html; charset=utf-8", headers={"Content-Disposition": f"attachment; filename={filename}"})


@app.get("/api/speedtest/status")
def api_speedtest_status() -> Dict[str, Any]:
    return speedtest_mod.get_status()


@app.post("/api/speedtest/start")
def api_speedtest_start() -> Dict[str, Any]:
    return speedtest_mod.start_speedtest()


@app.post("/api/speedtest/stop")
def api_speedtest_stop() -> Dict[str, Any]:
    return speedtest_mod.stop_speedtest()


@app.websocket("/ws/traffic")
async def ws_traffic(ws: WebSocket) -> None:
    origin = ws.headers.get("origin", "")
    if origin:
        op = urlparse(origin)
        if (op.hostname or "").lower() not in _ALLOWED_HOSTNAMES:
            await ws.close(code=1008)
            return
    if not _consume_ws_ticket(ws.query_params.get("ticket")):
        await ws.close(code=1008)
        return
    await ws.accept()
    try:
        while True:
            await ws.send_json(monitoring.get_live_traffic())
            await asyncio.sleep(1.5)
    except (WebSocketDisconnect, Exception):
        pass


# -------------------- Serve Built Frontend --------------------

if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
    STATIC_DIR = Path(sys._MEIPASS) / "static"
else:
    STATIC_DIR = Path(__file__).resolve().parent.parent / "static"

_STATIC_ROOT = STATIC_DIR.resolve()

_SPA_CACHE_CONTROL = "no-cache"
_ASSET_CACHE_CONTROL = "public, max-age=31536000, immutable"


class _ImmutableStaticFiles(StaticFiles):
    """Hashed build assets: safe to cache forever."""

    async def get_response(self, path: str, scope) -> Response:
        response = await super().get_response(path, scope)
        if response.status_code in (200, 304):
            response.headers["Cache-Control"] = _ASSET_CACHE_CONTROL
        return response


if STATIC_DIR.exists():
    assets_dir = STATIC_DIR / "assets"
    if assets_dir.exists():
        app.mount("/assets", _ImmutableStaticFiles(directory=str(assets_dir)), name="assets")

    @app.get("/{full_path:path}")
    def serve_spa(full_path: str) -> Response:
        if full_path.startswith("api/"):
            raise HTTPException(status_code=404, detail="Not found")
        if ".." in full_path or "\\" in full_path or "\x00" in full_path:
            raise HTTPException(status_code=404, detail="Not found")
        try:
            target = (_STATIC_ROOT / full_path).resolve()
            if target.is_relative_to(_STATIC_ROOT) and target.is_file():
                # Non-hashed root files (index.html, favicon, ...) must be revalidated.
                return FileResponse(str(target), headers={"Cache-Control": _SPA_CACHE_CONTROL})
        except Exception:
            raise HTTPException(status_code=404, detail="Not found")
        return FileResponse(str(_STATIC_ROOT / "index.html"), headers={"Cache-Control": _SPA_CACHE_CONTROL})

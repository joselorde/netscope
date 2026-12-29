import base64
import ctypes
import ctypes.wintypes
import ipaddress
import json
import os
import re
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List

from . import db, diagnostics, infra, security


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError(f"Redirecionamento HTTP ({code}) bloqueado por política anti-SSRF.")


_SAFE_OPENER = urllib.request.build_opener(_NoRedirectHandler())


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [("cbData", ctypes.wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _dpapi_protect(secret: str) -> str:
    if not secret:
        return ""
    if os.name != "nt":
        return secret
    try:
        raw = secret.encode("utf-8")
        buf = ctypes.create_string_buffer(raw, len(raw))
        blob_in = _DATA_BLOB(len(raw), buf)
        blob_out = _DATA_BLOB()
        if ctypes.windll.crypt32.CryptProtectData(ctypes.byref(blob_in), "NetScope", None, None, None, 0, ctypes.byref(blob_out)):
            try:
                enc = ctypes.string_at(blob_out.pbData, blob_out.cbData)
                return "dpapi:" + base64.b64encode(enc).decode("ascii")
            finally:
                ctypes.windll.kernel32.LocalFree(blob_out.pbData)
    except Exception:
        pass
    return secret


def _dpapi_unprotect(stored: str) -> str:
    if not stored:
        return ""
    if not stored.startswith("dpapi:"):
        return stored
    if os.name != "nt":
        return ""
    try:
        raw = base64.b64decode(stored[6:])
        buf = ctypes.create_string_buffer(raw, len(raw))
        blob_in = _DATA_BLOB(len(raw), buf)
        blob_out = _DATA_BLOB()
        if ctypes.windll.crypt32.CryptUnprotectData(ctypes.byref(blob_in), None, None, None, None, 0, ctypes.byref(blob_out)):
            try:
                return ctypes.string_at(blob_out.pbData, blob_out.cbData).decode("utf-8", errors="replace")
            finally:
                ctypes.windll.kernel32.LocalFree(blob_out.pbData)
    except Exception:
        return ""
    return ""


def _is_forbidden_external_ip(ip_str: str) -> bool:
    ip_obj = ipaddress.ip_address(ip_str)
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped:
        ip_obj = ip_obj.ipv4_mapped
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def _assert_external_host_safe(host: str, port: int = 443, resolve_dns: bool = True) -> None:
    try:
        # Direct IP literal check (IPv4 or IPv6)
        if _is_forbidden_external_ip(host):
            raise ValueError("Endereços IP privados, loopback ou reservados são bloqueados para provedores externos.")
        return
    except ValueError as exc:
        if "bloqueados" in str(exc):
            raise
    if host in ("localhost", "localhost.localdomain") or host.endswith(".local") or host.endswith(".internal"):
        raise ValueError("Hostnames locais/internos são bloqueados para provedores externos.")
    if not resolve_dns:
        return
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError(f"Não foi possível resolver o DNS de {host}: {exc}")
    if not infos:
        raise ValueError(f"Nenhum endereço IP resolvido para {host}.")
    for _, _, _, _, sockaddr in infos:
        addr = sockaddr[0].split("%")[0]
        if _is_forbidden_external_ip(addr):
            raise ValueError(f"Resolução DNS de {host} aponta para endereço interno/reservado (proteção SSRF).")


def validate_base_url(provider: str, base_url: str, resolve_dns: bool = False) -> str:
    url = (base_url or "").strip()
    if not url:
        return ""
    parsed = urllib.parse.urlparse(url)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()
    port = parsed.port or (443 if scheme == "https" else 80)
    if provider == "ollama":
        if scheme not in ("http", "https"):
            raise ValueError("URL Ollama deve usar http:// ou https://.")
        allowed_ol = {"127.0.0.1", "localhost", "::1"} | {h.strip().lower() for h in os.environ.get("NETSCOPE_OLLAMA_ALLOWED_HOST", "").split(",") if h.strip()}
        # Any scheme: the Ollama host must be loopback or explicitly allow-listed (netscope-3).
        if host not in allowed_ol:
            raise ValueError("Host Ollama não autorizado (apenas loopback ou NETSCOPE_OLLAMA_ALLOWED_HOST).")
        return url.rstrip("/")
    if scheme != "https" or not host:
        raise ValueError("base_url para provedores externos deve usar estritamente https://.")
    _assert_external_host_safe(host, port=port, resolve_dns=resolve_dns)
    return url.rstrip("/")

SYSTEM_PROMPT = """Você é o Assistente de Segurança de Redes e Auditoria Defensiva integrado no NetScope v2.0.
O utilizador é um administrador de sistemas / auditor de segurança a analisar a sua própria rede interna (PCs, servidores Windows/Linux, laboratórios críticos e segmentos semipúblicos).
O seu papel é:
1. Interpretar os resultados reais dos scans fornecidos no contexto (IPs, criticidade dos ativos, portas abertas, partilhas SMB, RDP, Telnet, FTP, bases de dados expostas, SNMP, score de segurança).
2. Identificar riscos críticos de exposição (servidores de Laboratório acessíveis em redes semipúblicas, partilhas abertas, contas Administrator sem password, protocolos legados).
3. Propor soluções defensivas concretas, obrigações/políticas de segurança (segmentação por VLAN/Firewall, GPO de passwords e LAPS, SMB Signing, desativação de SMBv1, RDP via VPN/NLA) e comandos PowerShell/Windows prontos a aplicar.
4. Quando pedido, redigir relatórios executivos claros para a direção.
Responda no idioma do utilizador (Português ou Inglês) em Markdown estruturado e acionável. Foque-se exclusivamente em diagnóstico defensivo, mitigação, hardening e conformidade."""


def build_network_context(anonymize: bool = True) -> str:
    devices = db.list_devices()
    audit = security.evaluate_network_security(devices)
    dhcp = infra.detect_dhcp_servers()
    arp_count = len(diagnostics.get_arp_table())
    online = [d for d in devices if d.get("status") != "offline"]
    ip_map: Dict[str, str] = {}
    for idx, d in enumerate(online[:60], start=1):
        if d.get("ip"):
            ip_map[d["ip"]] = f"HOST-{idx:02d}"

    dev_lines = []
    for idx, d in enumerate(online[:60], start=1):
        ports = ",".join(str(p) for p in (d.get("open_ports") or [])) or "nenhuma"
        shares = ",".join(d.get("shares") or []) or "nenhuma"
        crit = (d.get("criticality") or "normal").upper()
        if anonymize:
            ip_lbl = ip_map.get(d.get("ip", ""), f"HOST-{idx:02d}")
            name = f"NODE-{idx:02d}"
            mac_lbl = f"MAC-{idx:02d}" if d.get("mac") else "-"
            shares_lbl = f"{len(d.get('shares') or [])} partilha(s)" if d.get("shares") else "nenhuma"
        else:
            ip_lbl = d.get("ip", "")
            name = d.get("alias") or d.get("hostname") or ip_lbl
            mac_lbl = d.get("mac") or "-"
            shares_lbl = shares
        dev_lines.append(
            f"- [{crit}] {ip_lbl} ({name}) | MAC: {mac_lbl} | Vendor: {d.get('vendor') or '-'} | OS: {d.get('os_hint') or '-'} | Portas: [{ports}] | Shares SMB: [{shares_lbl}]"
        )
    finding_lines = [
        f"- [{f['severity'].upper()}] {ip_map.get(f['ip'], 'HOST-XX') if anonymize else f['ip']} (porta {f.get('port', '-')}): {f['title']} -> {f['recommendation']}"
        for f in audit.get("findings", [])[:40]
    ]
    dhcp_lbl = f"{dhcp['count']} servidor(es)" if anonymize else f"{dhcp['count']} ({', '.join(s['ip'] for s in dhcp.get('servers', []))})"
    mode_tag = "ANONIMIZADO" if anonymize else "COMPLETO (LOCAL)"
    return (
        f"=== RESUMO ATUAL DA REDE (NetScope v2.0 · {mode_tag}) ===\n"
        f"Dispositivos Online: {len(online)} / Total: {len(devices)} | Entradas ARP: {arp_count}\n"
        f"Score de Segurança: {audit['score']}/100 (Nota {audit['grade']})\n"
        f"Alertas: Critical={audit['counts']['critical']}, High={audit['counts']['high']}, Medium={audit['counts']['medium']}, Low={audit['counts']['low']}\n"
        f"Servidores DHCP: {dhcp_lbl}\n\n"
        f"=== DISPOSITIVOS ONLINE ===\n" + ("\n".join(dev_lines) if dev_lines else "(Nenhum dispositivo analisado ainda.)")
        + "\n\n=== ALERTAS DE SEGURANÇA ===\n" + ("\n".join(finding_lines) if finding_lines else "(Sem alertas registados.)")
    )


def _normalize_model(provider: str, model: str) -> str:
    m = (model or "").strip()
    if provider == "gemini":
        m = re.sub(r"^models/", "", m, flags=re.IGNORECASE)
        m = re.sub(r"\s+", "-", m).lower()
        return m or "gemini-3.8-flash"
    return m


def get_ai_config() -> Dict[str, Any]:
    s = db.get_settings()
    cfg = s.get("ai_config", {})
    key = _dpapi_unprotect(cfg.get("api_key", ""))
    return {
        "provider": cfg.get("provider", "ollama"),
        "model": cfg.get("model", "llama3.1"),
        "base_url": cfg.get("base_url", ""),
        "has_api_key": bool(key),
        "api_key_masked": (key[:6] + "..." + key[-4:]) if len(key) > 12 else ("***" if key else ""),
    }


def save_ai_config(provider: str, model: str, api_key: str = "", base_url: str = "") -> Dict[str, Any]:
    s = db.get_settings()
    existing = s.get("ai_config", {})
    prov = provider.strip().lower() or "ollama"
    safe_url = validate_base_url(prov, base_url)
    # Clear previous API key if provider or base_url changed to prevent key exfiltration
    endpoint_changed = (prov != existing.get("provider")) or (safe_url != existing.get("base_url", ""))
    if api_key.strip():
        stored_key = _dpapi_protect(api_key.strip())
    elif endpoint_changed:
        stored_key = ""
    else:
        stored_key = existing.get("api_key", "")
    db.save_settings(
        {
            "ai_config": {
                "provider": prov,
                "model": _normalize_model(prov, model) or ("llama3.1" if prov == "ollama" else "gemini-3.8-flash"),
                "api_key": stored_key,
                "base_url": safe_url,
            }
        }
    )
    db.record_audit_log("ai_config_save", prov, "ok", safe_url or "default")
    return get_ai_config()


def list_available_models() -> Dict[str, Any]:
    s = db.get_settings()
    cfg = s.get("ai_config", {})
    provider = cfg.get("provider", "ollama")
    api_key = _dpapi_unprotect(cfg.get("api_key", ""))
    base_url = validate_base_url(provider, cfg.get("base_url", ""))

    if provider == "gemini" and api_key:
        req = urllib.request.Request("https://generativelanguage.googleapis.com/v1beta/models", headers={"x-goog-api-key": api_key}, method="GET")
        try:
            with _SAFE_OPENER.open(req, timeout=15) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
            models = []
            skip_tokens = ("embedding", "imagen", "veo", "tts", "aqa", "audio", "robotics", "computer-use")
            for item in data.get("models", []):
                methods = item.get("supportedGenerationMethods") or []
                if "generateContent" in methods:
                    mid = item.get("name", "").replace("models/", "")
                    if mid and not any(tok in mid.lower() for tok in skip_tokens):
                        models.append({"id": mid, "label": item.get("displayName") or mid})
            models.sort(key=lambda x: (not x["id"].startswith("gemini-3.8"), not x["id"].startswith("gemini-3"), not x["id"].startswith("gemini-4"), x["id"]))
            return {"provider": provider, "connected": True, "models": models}
        except Exception as e:
            return {"provider": provider, "connected": False, "models": [], "error": str(e)}

    if provider == "openai" and api_key:
        if base_url:
            validate_base_url("openai", base_url, resolve_dns=True)
        url = (base_url.rstrip("/") if base_url else "https://api.openai.com/v1") + "/models"
        req = urllib.request.Request(url, headers={"Authorization": f"Bearer {api_key}"}, method="GET")
        try:
            with _SAFE_OPENER.open(req, timeout=15) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
            models = [{"id": m["id"], "label": m["id"]} for m in data.get("data", []) if "gpt" in m.get("id", "") or m.get("id", "").startswith("o")]
            models.sort(key=lambda x: x["id"])
            return {"provider": provider, "connected": True, "models": models}
        except Exception as e:
            return {"provider": provider, "connected": False, "models": [], "error": str(e)}

    if provider == "ollama":
        url = (base_url.rstrip("/") if base_url else "http://127.0.0.1:11434") + "/api/tags"
        try:
            with _SAFE_OPENER.open(urllib.request.Request(url, method="GET"), timeout=8) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
            return {"provider": provider, "connected": True, "models": [{"id": m["name"], "label": m["name"]} for m in data.get("models", [])]}
        except Exception as e:
            return {"provider": provider, "connected": False, "models": [], "error": str(e)}

    if provider == "anthropic" and api_key:
        return {"provider": provider, "connected": True, "models": [{"id": "claude-3-5-sonnet-latest", "label": "Claude 3.5 Sonnet"}, {"id": "claude-3-5-haiku-latest", "label": "Claude 3.5 Haiku"}]}

    return {"provider": provider, "connected": False, "models": []}


def _env_int(name: str, default: int, low: int, high: int) -> int:
    try:
        return max(low, min(high, int(os.environ.get(name, default))))
    except ValueError:
        return default


# Local models on modest GPUs need minutes for a full audit; the network context alone is ~4k tokens.
OLLAMA_TIMEOUT = _env_int("NETSCOPE_OLLAMA_TIMEOUT", 600, 30, 1800)
OLLAMA_NUM_CTX = _env_int("NETSCOPE_OLLAMA_NUM_CTX", 8192, 2048, 131072)


def _http_post_json(url: str, payload: Dict[str, Any], headers: Dict[str, str], timeout: int = 90, provider: str = "ollama") -> Dict[str, Any]:
    if provider != "ollama":
        validate_base_url(provider, url, resolve_dns=True)
    data = json.dumps(payload).encode("utf-8")
    last_err: Exception = ValueError("Erro desconhecido")
    for attempt in range(2):
        req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json", **headers}, method="POST")
        try:
            with _SAFE_OPENER.open(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8", errors="replace"))
        except urllib.error.HTTPError as e:
            err_body = e.read().decode("utf-8", errors="replace")
            if e.code == 503 and attempt == 0:
                time.sleep(2.0)
                continue
            try:
                msg = json.loads(err_body).get("error", {}).get("message") or err_body[:300]
            except Exception:
                msg = err_body[:300]
            raise ValueError(f"HTTP {e.code}: {msg}")
        except Exception as e:
            last_err = e
            reason = getattr(e, "reason", e)
            if isinstance(e, (TimeoutError, socket.timeout)) or isinstance(reason, (TimeoutError, socket.timeout)):
                # Repeating a request that already used the whole time budget only doubles the wait.
                raise ValueError(
                    f"O modelo não respondeu em {timeout} s. Pedidos com contexto da rede são longos para modelos locais; "
                    "tente sem contexto, um pedido mais curto, ou aumente NETSCOPE_OLLAMA_TIMEOUT."
                )
            if attempt == 0:
                time.sleep(1.5)
                continue
            raise ValueError(f"Falha na ligação ao provedor IA: {e}")
    raise ValueError(str(last_err))


def ask_ai(prompt: str, history: List[Dict[str, str]] = None, include_context: bool = False, anonymize_context: bool = True) -> Dict[str, Any]:
    s = db.get_settings()
    cfg = s.get("ai_config", {})
    provider = cfg.get("provider", "ollama")
    model = _normalize_model(provider, cfg.get("model", "llama3.1"))
    api_key = _dpapi_unprotect(cfg.get("api_key", ""))
    base_url = validate_base_url(provider, cfg.get("base_url", ""))

    if provider != "ollama" and not api_key:
        raise ValueError("API Key não configurada. Guarde a sua API Key acima.")

    # Enforce anonymization for cloud providers; allow full local context for local Ollama
    effective_anonymize = True if provider != "ollama" else bool(anonymize_context)
    ctx = build_network_context(anonymize=effective_anonymize) if include_context else ""
    full_user_msg = f"{ctx}\n\n=== PEDIDO DO UTILIZADOR ===\n{prompt}" if ctx else prompt
    history = history or []

    if provider == "gemini":
        safe_model = urllib.parse.quote(model, safe="-._")
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{safe_model}:generateContent"
        contents = [{"role": "user" if m.get("role") == "user" else "model", "parts": [{"text": m.get("content", "")}]} for m in history[-8:]]
        contents.append({"role": "user", "parts": [{"text": full_user_msg}]})
        res = _http_post_json(
            url,
            {"system_instruction": {"parts": [{"text": SYSTEM_PROMPT}]}, "contents": contents, "generationConfig": {"temperature": 0.3, "maxOutputTokens": 4096}},
            {"x-goog-api-key": api_key},
            provider=provider,
        )
        text = "".join(p.get("text", "") for p in (res.get("candidates") or [{}])[0].get("content", {}).get("parts", []))
        if not text:
            raise ValueError("Resposta vazia recebida da API Gemini.")
        return {"provider": provider, "model": model, "reply": text}

    if provider == "openai":
        url = (base_url.rstrip("/") if base_url else "https://api.openai.com/v1") + "/chat/completions"
        messages = [{"role": "system", "content": SYSTEM_PROMPT}, *[{"role": m.get("role", "user"), "content": m.get("content", "")} for m in history[-8:]], {"role": "user", "content": full_user_msg}]
        res = _http_post_json(url, {"model": model or "gpt-4o-mini", "messages": messages, "temperature": 0.3}, {"Authorization": f"Bearer {api_key}"}, provider=provider)
        return {"provider": provider, "model": model, "reply": res["choices"][0]["message"]["content"]}

    if provider == "anthropic":
        messages = [*[{"role": m.get("role", "user"), "content": m.get("content", "")} for m in history[-8:]], {"role": "user", "content": full_user_msg}]
        res = _http_post_json("https://api.anthropic.com/v1/messages", {"model": model or "claude-3-5-sonnet-latest", "max_tokens": 4096, "system": SYSTEM_PROMPT, "messages": messages}, {"x-api-key": api_key, "anthropic-version": "2023-06-01"}, provider=provider)
        text = "".join(b.get("text", "") for b in res.get("content", []) if b.get("type") == "text")
        return {"provider": provider, "model": model, "reply": text}

    if provider == "ollama":
        url = (base_url.rstrip("/") if base_url else "http://127.0.0.1:11434") + "/api/chat"
        messages = [{"role": "system", "content": SYSTEM_PROMPT}, *[{"role": m.get("role", "user"), "content": m.get("content", "")} for m in history[-8:]], {"role": "user", "content": full_user_msg}]
        res = _http_post_json(
            url,
            {"model": model or "llama3.1", "messages": messages, "stream": False, "options": {"num_ctx": OLLAMA_NUM_CTX}},
            {},
            timeout=OLLAMA_TIMEOUT,
        )
        return {"provider": provider, "model": model, "reply": res.get("message", {}).get("content", "")}

    raise ValueError(f"Provedor IA desconhecido: {provider}")

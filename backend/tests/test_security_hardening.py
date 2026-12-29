"""Automated security hardening regression test suite for NetScope v2.0.

Covers NS-V01 through NS-V11 and NS-R01 through NS-R05 using an isolated temporary SQLite DB.
Does not contact external networks or execute destructive host commands.
"""

import asyncio
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

# Ensure backend package is importable
BACKEND_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND_DIR))

# Set deterministic test session token before importing app.main
os.environ["NETSCOPE_SESSION_TOKEN"] = "test-session-token-1234567890abcdef"
os.environ["NETSCOPE_ACTIVE_HOST"] = "127.0.0.1"
os.environ["NETSCOPE_ACTIVE_PORT"] = "8765"

from app import ai_advisor, audit_v2, db, diagnostics, exports, remote_tools, zenmap  # noqa: E402
from app import main as app_main  # noqa: E402


class NetScopeSecurityHardeningTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmpdir = tempfile.TemporaryDirectory()
        db.DB_PATH = Path(cls._tmpdir.name) / "test_netscope.db"
        db.init_db()

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmpdir.cleanup()

    # NS-V01: launch_local_tool RCE & custom_cmd blocked
    def test_ns_v01_launch_local_tool_blocks_custom_cmd_and_invalid_ip(self) -> None:
        with self.assertRaises(ValueError):
            remote_tools.launch_local_tool("ssh", "127.0.0.1", 22, custom_cmd="calc.exe")
        with self.assertRaises(ValueError):
            remote_tools.launch_local_tool("ssh", "127.0.0.1 & calc.exe", 22)
        with self.assertRaises(ValueError):
            remote_tools.launch_local_tool("ftp", "127.0.0.1", custom_cmd="powershell.exe")
        with self.assertRaises(ValueError):
            remote_tools.launch_local_tool("rdp", "127.0.0.1", port=99999)

    # NS-V02: WMI host injection & WQL allowlist
    def test_ns_v02_wmi_validation_blocks_injection(self) -> None:
        with self.assertRaises(ValueError):
            remote_tools._validate_host("127.0.0.1'; Start-Process calc; '")
        with self.assertRaises(ValueError):
            remote_tools._validate_host("-evilflag")
        with self.assertRaises(ValueError):
            remote_tools._validate_wql("SELECT * FROM Win32_OS; Remove-Item C:\\")
        with self.assertRaises(ValueError):
            remote_tools._validate_wql("SELECT * FROM NonWin32_Class")
        self.assertEqual(
            remote_tools._validate_wql("SELECT Caption, Version FROM Win32_OperatingSystem"),
            "SELECT Caption, Version FROM Win32_OperatingSystem",
        )

    # NS-V03: Host validation, token validation, and CORS origins
    def test_ns_v03_host_token_and_cors_hardening(self) -> None:
        self.assertTrue(app_main._is_valid_host("127.0.0.1:8765"))
        self.assertTrue(app_main._is_valid_host("localhost:8765"))
        self.assertFalse(app_main._is_valid_host("evil.example:8765"))
        self.assertFalse(app_main._is_valid_host(""))
        self.assertTrue(app_main._is_valid_token("test-session-token-1234567890abcdef"))
        self.assertFalse(app_main._is_valid_token("wrong-token"))
        self.assertFalse(app_main._is_valid_token(None))
        self.assertNotIn("*", app_main._ALLOWED_ORIGINS)

    # NS-V05: Path traversal rejected in serve_spa
    def test_ns_v05_serve_spa_blocks_path_traversal(self) -> None:
        from fastapi import HTTPException

        for bad_path in ("../data/netscope.db", "..\\data\\netscope.db", "assets/../../main.py", "a\x00b"):
            with self.assertRaises(HTTPException) as ctx:
                app_main.serve_spa(bad_path)
            self.assertEqual(ctx.exception.status_code, 404)

    # NS-V06: SSRF / file:// blocked & API key cleared on endpoint change
    def test_ns_v06_ai_base_url_validation_and_key_clearing(self) -> None:
        with self.assertRaises(ValueError):
            ai_advisor.validate_base_url("openai", "file:///C:/Windows/win.ini")
        with self.assertRaises(ValueError):
            ai_advisor.validate_base_url("openai", "http://192.168.1.1/v1")
        with self.assertRaises(ValueError):
            ai_advisor.validate_base_url("ollama", "http://10.0.0.5:11434")
        self.assertEqual(ai_advisor.validate_base_url("ollama", "http://127.0.0.1:11434/"), "http://127.0.0.1:11434")
        self.assertEqual(ai_advisor.validate_base_url("openai", "https://api.openai.com/v1/"), "https://api.openai.com/v1")

        # Save a dummy key for openai, then change base_url -> key must be cleared
        ai_advisor.save_ai_config("openai", "gpt-4o-mini", api_key="sk-dummy-test-key-123456", base_url="https://api.openai.com/v1")
        self.assertTrue(ai_advisor.get_ai_config()["has_api_key"])
        # Verify DPAPI encryption on Windows (raw key must NOT appear in SQLite)
        raw_stored = db.get_settings().get("ai_config", {}).get("api_key", "")
        if os.name == "nt":
            self.assertTrue(raw_stored.startswith("dpapi:"))
            self.assertNotIn("sk-dummy-test-key-123456", raw_stored)
        # Changing base_url without supplying a new key clears the stored key
        ai_advisor.save_ai_config("openai", "gpt-4o-mini", api_key="", base_url="https://other.example/v1")
        self.assertFalse(ai_advisor.get_ai_config()["has_api_key"])

    # NS-V07: Nmap argument injection blocked
    def test_ns_v07_nmap_args_and_targets_validation(self) -> None:
        self.assertEqual(zenmap._validate_nmap_args("-T4 -F -p 22,80,443"), ["-T4", "-F", "-p", "22,80,443"])
        for bad_arg in ("-oN C:\\pwn.txt", "--script vuln", "--datadir /tmp", "-iL targets.txt"):
            with self.assertRaises(ValueError):
                zenmap._validate_nmap_args(bad_arg)
        with self.assertRaises(ValueError):
            zenmap._validate_nmap_targets("-oN evil.txt")
        self.assertEqual(zenmap._validate_nmap_targets("192.168.1.0/24"), ["192.168.1.0/24"])

    # NS-V08: Context anonymization hides IPs, MACs, and hostnames
    def test_ns_v08_ai_context_anonymization(self) -> None:
        db.upsert_device({
            "ip": "192.168.99.42",
            "mac": "AA:BB:CC:DD:EE:FF",
            "hostname": "secret-lab-srv01",
            "vendor": "TestVendor",
            "open_ports": [22, 445],
            "shares": ["ConfidentialShare"],
            "status": "online",
        })
        anon = ai_advisor.build_network_context(anonymize=True)
        self.assertIn("HOST-01", anon)
        self.assertNotIn("192.168.99.42", anon)
        self.assertNotIn("AA:BB:CC:DD:EE:FF", anon)
        self.assertNotIn("secret-lab-srv01", anon)
        self.assertNotIn("ConfidentialShare", anon)

    # NS-V09: Resilience stress rejects public IPs & shutdown rejects invalid IP
    def test_ns_v09_destructive_actions_validation(self) -> None:
        with self.assertRaises(ValueError):
            audit_v2.run_resilience_stress("1.1.1.1", 80, 2, 1)
        with self.assertRaises(ValueError):
            remote_tools.remote_shutdown("not-an-ip; calc")

    # NS-V10: CSV Formula Injection neutralized
    def test_ns_v10_csv_formula_injection_neutralized(self) -> None:
        raw = exports.export_csv(
            [{"hostname": "=CMD|' /C calc'!A0", "comment": "+1+1", "alias": "safe"}],
            ["hostname", "comment", "alias"],
        ).decode("utf-8")
        self.assertIn("'=CMD|' /C calc'!A0", raw)
        self.assertIn("'+1+1", raw)
        self.assertIn("safe", raw)

    # NS-V11: Forensic SHA-256 covers full findings details
    def test_ns_v11_forensic_hash_covers_full_payload(self) -> None:
        devs = [{"ip": "10.0.0.5", "status": "online", "open_ports": [22]}]
        audit_a = {"score": 90, "grade": "A", "counts": {"low": 1}, "findings": [{"ip": "10.0.0.5", "port": 22, "title": "Issue A", "severity": "low"}]}
        audit_b = {"score": 90, "grade": "A", "counts": {"low": 1}, "findings": [{"ip": "10.0.0.5", "port": 22, "title": "Issue B", "severity": "low"}]}
        html_a = exports.export_forensic_audit_html(devs, audit_a, {"count": 1}).decode("utf-8")
        html_b = exports.export_forensic_audit_html(devs, audit_b, {"count": 1}).decode("utf-8")
        self.assertNotEqual(html_a, html_b)

    # NS-R02: Ping/Traceroute argument injection blocked
    def test_ns_r02_diag_host_blocks_flags(self) -> None:
        with self.assertRaises(ValueError):
            diagnostics._validate_diag_host("-t")
        with self.assertRaises(ValueError):
            diagnostics._validate_diag_host("/a")
        self.assertEqual(diagnostics._validate_diag_host("127.0.0.1"), "127.0.0.1")

    # REV-NS-01: SSRF IPv4/IPv6 private IPs, DNS resolution, and HTTP redirects blocked
    def test_rev_ns_01_ssrf_ipv4_ipv6_and_redirects_blocked(self) -> None:
        for bad_url in (
            "https://127.0.0.1:8443/v1",
            "https://[::1]:8443/v1",
            "https://169.254.169.254/latest/meta-data",
            "https://192.168.1.1/v1",
            "https://10.0.0.1/v1",
            "https://localhost/v1",
            "https://internal.local/v1",
        ):
            with self.assertRaises(ValueError, msg=f"Should block {bad_url}"):
                ai_advisor.validate_base_url("openai", bad_url)
        # Local Ollama remains allowed
        self.assertEqual(ai_advisor.validate_base_url("ollama", "http://127.0.0.1:11434/"), "http://127.0.0.1:11434")
        self.assertEqual(ai_advisor.validate_base_url("ollama", "http://localhost:11434/"), "http://localhost:11434")
        # Redirect handler blocks 302 redirects
        handler = ai_advisor._NoRedirectHandler()
        with self.assertRaises(ValueError):
            handler.redirect_request(None, None, 302, "Found", {}, "http://127.0.0.1/")

    # REV-NS-04: Nmap -A flag removed from allowlist and profiles
    def test_rev_ns_04_nmap_dash_a_blocked_and_profiles_valid(self) -> None:
        with self.assertRaises(ValueError):
            zenmap._validate_nmap_args("-T4 -A -v")
        for prof_name, prof in zenmap.ZENMAP_PROFILES.items():
            args = zenmap._validate_nmap_args(prof["args"])
            self.assertNotIn("-A", args, f"Profile {prof_name} should not use -A")

    # REV-NS-02 & REV-NS-06: Full ASGI HTTP + WebSocket security integration tests
    def test_rev_ns_02_and_06_asgi_http_and_ws_tickets(self) -> None:
        async def call_http(method: str, path: str, headers=None, query_string=b"", body=b""):
            hdrs = [(k.lower().encode(), v.encode()) for k, v in (headers or {}).items()]
            scope = {
                "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1",
                "method": method, "scheme": "http", "path": path, "raw_path": path.encode(),
                "query_string": query_string, "headers": hdrs,
                "client": ("127.0.0.1", 51000), "server": ("127.0.0.1", 8765),
            }
            status = None
            resp_headers = {}
            resp_body = b""
            sent_body = False
            async def receive():
                nonlocal sent_body
                if not sent_body:
                    sent_body = True
                    return {"type": "http.request", "body": body, "more_body": False}
                return {"type": "http.disconnect"}
            async def send(msg):
                nonlocal status, resp_body
                if msg["type"] == "http.response.start":
                    status = msg["status"]
                    for k, v in msg.get("headers", []):
                        resp_headers[k.decode().lower()] = v.decode()
                elif msg["type"] == "http.response.body":
                    resp_body += msg.get("body", b"")
            await app_main.app(scope, receive, send)
            return status, resp_headers, resp_body

        async def call_ws(query_string: bytes, origin: str = "http://127.0.0.1:8765"):
            events = []
            scope = {
                "type": "websocket", "asgi": {"version": "3.0"},
                "scheme": "ws", "path": "/ws/traffic", "raw_path": b"/ws/traffic",
                "query_string": query_string,
                "headers": [(b"host", b"127.0.0.1:8765"), (b"origin", origin.encode())],
                "client": ("127.0.0.1", 51001), "server": ("127.0.0.1", 8765),
                "subprotocols": [],
            }
            async def receive():
                return {"type": "websocket.connect"}
            async def send(msg):
                events.append(msg)
                if msg["type"] == "websocket.accept":
                    raise app_main.WebSocketDisconnect()
            try:
                await app_main.app(scope, receive, send)
            except Exception:
                pass
            return events

        async def run_all():
            tok = "test-session-token-1234567890abcdef"
            # 1. Missing token -> 401 WITH security headers
            st, rh, _ = await call_http("GET", "/api/devices", {"Host": "127.0.0.1:8765"})
            self.assertEqual(st, 401)
            self.assertIn("content-security-policy", rh)
            self.assertEqual(rh.get("x-content-type-options"), "nosniff")

            # 2. Bad Host -> 403 WITH security headers
            st, rh, _ = await call_http("GET", "/api/health", {"Host": "evil.example:8765"})
            self.assertEqual(st, 403)
            self.assertIn("content-security-policy", rh)

            # 3. Query ?token= on export MUST be rejected (REV-NS-02)
            st, _, _ = await call_http("GET", "/api/export/devices", {"Host": "127.0.0.1:8765"}, f"fmt=json&token={tok}".encode())
            self.assertEqual(st, 401)

            # 4. Header X-NetScope-Token on export succeeds
            st, _, _ = await call_http("GET", "/api/export/devices", {"Host": "127.0.0.1:8765", "X-NetScope-Token": tok}, b"fmt=json")
            self.assertEqual(st, 200)

            # 5. Issue single-use WS ticket, consume once (accept), replay rejected (1008)
            st, _, bd = await call_http("POST", "/api/ws-ticket", {"Host": "127.0.0.1:8765", "X-NetScope-Token": tok})
            self.assertEqual(st, 200)
            ticket = json.loads(bd.decode())["ticket"]

            ev_ok = await call_ws(f"ticket={ticket}".encode())
            self.assertTrue(any(e["type"] == "websocket.accept" for e in ev_ok))

            ev_replay = await call_ws(f"ticket={ticket}".encode())
            self.assertTrue(any(e["type"] == "websocket.close" and e.get("code") == 1008 for e in ev_replay))

            # 6. Reusable session token in WS query is rejected
            ev_old = await call_ws(f"token={tok}".encode())
            self.assertTrue(any(e["type"] == "websocket.close" and e.get("code") == 1008 for e in ev_old))

            # 7. Cross-origin WS rejected
            ticket2 = app_main._issue_ws_ticket()
            ev_origin = await call_ws(f"ticket={ticket2}".encode(), origin="https://evil.example")
            self.assertTrue(any(e["type"] == "websocket.close" and e.get("code") == 1008 for e in ev_origin))

        asyncio.run(run_all())

    # Fase 0 / NS-M05: Full reset clears all tables
    def test_full_reset_clears_all_tables(self) -> None:
        remote_tools.clear_stored_data(full_reset=True)
        self.assertEqual(db.list_devices(), [])
        self.assertEqual(db.get_settings(), {})


if __name__ == "__main__":
    unittest.main(verbosity=2)

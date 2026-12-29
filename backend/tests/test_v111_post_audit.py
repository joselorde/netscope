"""Regression tests for the SENTINEL v1.1.1 post-audit fixes in NetScope.

No external network access: hostname resolution is stubbed and no probe is sent.
"""

import os
import sys
import unittest
from pathlib import Path
from unittest import mock

BACKEND_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND_DIR))
os.environ.setdefault("NETSCOPE_SESSION_TOKEN", "test-session-token-1234567890abcdef")
os.environ.pop("NETSCOPE_ALLOWED_CIDRS", None)

from app import ai_advisor, audit_v2, diagnostics, scanner, zenmap  # noqa: E402
from app import main as app_main  # noqa: E402


class ScanTargetLimits(unittest.TestCase):
    def test_cidr_size_and_allowlist(self) -> None:
        self.assertEqual(len(scanner.parse_target_range("192.168.1.0/24")), 254)
        for bad in ("10.0.0.0/8", "8.8.8.8", "::/64", "-sV", "127.0.0.1"):
            with self.assertRaises(ValueError, msg=bad):
                scanner.parse_target_range(bad)

    def test_range_must_stay_inside_one_allowed_network(self) -> None:
        self.assertEqual(len(scanner.parse_target_range("192.168.1.1-20")), 20)
        with self.assertRaises(ValueError):
            scanner.parse_target_range("172.31.255.250-172.32.0.5")  # crosses into public space
        with self.assertRaises(ValueError):
            scanner.parse_target_range("10.0.0.1-10.0.32.1")  # more than 4096 addresses

    def test_validate_target_spec_checks_every_part(self) -> None:
        scanner.validate_target_spec("192.168.1.10, 10.1.1.1")
        with self.assertRaises(ValueError):
            scanner.validate_target_spec("192.168.1.10, 8.8.8.8")
        with self.assertRaises(ValueError):
            scanner.validate_target_spec("   ")

    def test_ping_refuses_option_like_target(self) -> None:
        self.assertEqual(scanner.ping_host("-s65000"), (False, None))

    def test_nmap_targets(self) -> None:
        zenmap._validate_nmap_targets("192.168.1.1-50")
        zenmap._validate_nmap_targets("192.168.1-2.1-254")
        with self.assertRaises(ValueError):
            zenmap._validate_nmap_targets("8.8.8.1-20")
        with self.assertRaises(ValueError):
            zenmap._validate_nmap_targets("10.0-255.0-255.1")
        with mock.patch("socket.getaddrinfo", return_value=[(2, 1, 6, "", ("192.168.1.5", 0))]):
            zenmap._validate_nmap_targets("nas.lan")
        with mock.patch("socket.getaddrinfo", return_value=[(2, 1, 6, "", ("93.184.216.34", 0))]):
            with self.assertRaises(ValueError):
                zenmap._validate_nmap_targets("example.com")


class SegmentationTargets(unittest.TestCase):
    def test_disallowed_targets_are_rejected_not_probed(self) -> None:
        probed = []

        def fake_ping(ip, timeout_ms=350):
            probed.append(ip)
            return False, None

        with mock.patch.object(scanner, "ping_host", side_effect=fake_ping), mock.patch.object(
            scanner, "tcp_probe", return_value=(False, None)
        ), mock.patch("socket.getaddrinfo", return_value=[(2, 1, 6, "", ("93.184.216.34", 0))]):
            res = audit_v2.run_segmentation_check(
                [{"name": "Z", "targets": "8.8.8.8, example.com", "ports": [22], "expected_isolated": True}]
            )
        zone = res["zones"][0]
        self.assertEqual(probed, [])
        self.assertEqual(zone["status"], "not_tested")
        self.assertEqual(len(zone["rejected"]), 2)

    def test_large_allowed_network_is_capped_at_32(self) -> None:
        with mock.patch.object(scanner, "ping_host", return_value=(False, None)), mock.patch.object(
            scanner, "tcp_probe", return_value=(False, None)
        ):
            res = audit_v2.run_segmentation_check([{"name": "Z", "targets": "10.0.0.0/16", "ports": [22]}])
        self.assertEqual(res["zones"][0]["total_tested"], 32)
        self.assertEqual(res["zones"][0]["status"], "isolated")


class SettingsAndOllama(unittest.TestCase):
    def test_ai_config_hidden_and_reserved(self) -> None:
        with mock.patch.object(app_main.db, "get_settings", return_value={"ai_config": {"api_key": "x"}, "theme": "dark"}):
            self.assertEqual(app_main.api_get_settings(), {"theme": "dark"})
        with self.assertRaises(app_main.HTTPException) as ctx:
            app_main.api_save_settings({"ai_config": {}})
        self.assertEqual(ctx.exception.status_code, 400)

    def test_ollama_host_allowlist_any_scheme(self) -> None:
        with mock.patch.dict(os.environ, {"NETSCOPE_OLLAMA_ALLOWED_HOST": "192.168.1.111"}):
            ai_advisor.validate_base_url("ollama", "http://192.168.1.111:11434")
            ai_advisor.validate_base_url("ollama", "http://127.0.0.1:11434")
            with self.assertRaises(ValueError):
                ai_advisor.validate_base_url("ollama", "https://evil.example.com")


class LinuxTraceroute(unittest.TestCase):
    def test_linux_output_parsing(self) -> None:
        out = (
            "traceroute to 192.168.1.1 (192.168.1.1), 18 hops max\n"
            " 1  gw.lan (192.168.1.1)  0.412 ms\n"
            " 2  *\n"
        )
        fake = mock.Mock(stdout=out, returncode=0)
        with mock.patch.object(diagnostics.sys, "platform", "linux"), mock.patch.object(
            diagnostics.shutil, "which", return_value="/usr/sbin/traceroute"
        ), mock.patch.object(diagnostics.subprocess, "run", return_value=fake):
            res = diagnostics.run_traceroute("192.168.1.1", reverse_lookup=True)
        h1, h2 = res["hops"]
        self.assertEqual(h1["rtts"], [0.412])
        self.assertEqual(h1["ip"], "192.168.1.1")
        self.assertEqual(h1["hostname"], "gw.lan")
        self.assertTrue(h2["timeout"])


if __name__ == "__main__":
    unittest.main()

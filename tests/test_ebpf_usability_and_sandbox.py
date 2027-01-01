#!/usr/bin/env python3
"""
Behavioral regression tests for Phases 1–3 overhaul:
  - Passive zero-packet ASN/provider classification & CLI never-collapse guard
  - Realistic non-epoch integrity sentinels (atime == mtime, no 1970 tell)
  - dpkg-verified apt-post-invoke-sync + symlink-attack refusal
  - poller.py battery-adaptive cadence & idle digest deduplication
  - usbguard-ctl.sh validate-policy zero-lockout guard
  - sandbox-run.sh --ai telemetry/display isolation
  - ebpf_client.py non-root default socket skip (anti-TAMPER_SNIFF)
"""
from __future__ import annotations

import hashlib
import importlib.machinery
import importlib.util
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
CONKY_DIR = REPO_ROOT / "config" / "conky"
POLLER_DIR = REPO_ROOT / "config" / "plasma" / "securitypanel"
APT_SYNC_BIN = REPO_ROOT / "config" / "system" / "usr" / "local" / "lib" / "dotfiles" / "apt-post-invoke-sync"
USBGUARD_CTL = REPO_ROOT / "scripts" / "usbguard-ctl.sh"
SANDBOX_SH = REPO_ROOT / "scripts" / "sandbox-run.sh"

for p in (str(CONKY_DIR), str(POLLER_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

import ebpf_client  # noqa: E402
import integrity  # noqa: E402
import netstat  # noqa: E402
import poller  # noqa: E402
import proc_forensics as pf  # noqa: E402


def _load_apt_sync():
    loader = importlib.machinery.SourceFileLoader("apt_post_invoke_sync", str(APT_SYNC_BIN))
    spec = importlib.util.spec_from_loader("apt_post_invoke_sync", loader)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestPassiveAsnAndCliNeverCollapse(unittest.TestCase):
    def test_passive_provider_classification_zero_packets(self) -> None:
        self.assertIn("Cloudflare", pf.classify_remote_endpoint("1.1.1.1") or "")
        self.assertIn("Discord-Edge", pf.classify_remote_endpoint("162.159.133.234") or "")
        self.assertIn("GitHub", pf.classify_remote_endpoint("140.82.121.4") or "")
        self.assertIn("Quad9", pf.classify_remote_endpoint("9.9.9.9") or "")
        self.assertIn("Mullvad", pf.classify_remote_endpoint("193.138.218.74") or "")
        self.assertIn("LAN/RFC1918", pf.classify_remote_endpoint("192.168.1.50") or "")
        self.assertIn("CGNAT/Tailscale", pf.classify_remote_endpoint("100.64.12.34") or "")
        # IPv4-mapped IPv6 and native IPv6
        self.assertIn("Cloudflare", pf.classify_remote_endpoint("::ffff:1.1.1.1") or "")
        self.assertIn("Cloudflare", pf.classify_remote_endpoint("2606:4700:4700::1111") or "")
        self.assertIsNone(pf.classify_remote_endpoint("not-an-ip"))

    def test_cli_interpreters_never_collapse_in_workstation_mode(self) -> None:
        for tool in ("python3", "curl", "wget", "node", "bash", "nc", "socat", "ssh"):
            self.assertIn(tool, netstat.NEVER_COLLAPSE_CLIS)

        with tempfile.TemporaryDirectory() as td:
            fake_conns = [
                {
                    "proto": "TCP", "dir": "→ OUT", "lport": f"5100{i}",
                    "raddr": f"140.82.112.{i}:443", "full_remote": f"140.82.112.{i}:443",
                    "local": f"192.168.1.10:5100{i}", "rip": f"140.82.112.{i}",
                    "rport": "443", "proc": "python3", "pid": "42424",
                    "sent": 100, "recv": 200, "key": f"TCP:5100{i}-140.82.112.{i}:443",
                }
                for i in (1, 2, 3)
            ]
            fake_corr = {
                "app": "python3", "root_pid": 42424,
                "exe": "/usr/bin/python3.13", "backing_exe": "/usr/bin/python3.13",
                "verified": True, "app_info": None,
            }
            with mock.patch.object(netstat, "parse_ss", side_effect=[fake_conns, [], []]), \
                 mock.patch.object(netstat, "_listening_ports", return_value=set()), \
                 mock.patch.object(pf, "get_verified_appimage_mounts", return_value={}), \
                 mock.patch.object(pf, "verify_process_identity", return_value={"ok": True}), \
                 mock.patch.object(pf, "correlate_process_app", return_value=fake_corr), \
                 mock.patch.object(pf, "describe_pid", return_value={}), \
                 mock.patch.object(ebpf_client, "get_status", return_value={}), \
                 mock.patch.dict(os.environ, {"DOTFILES_PERSIST_DIR": td}):
                res = netstat.collect(state_dir=td, mode="workstation")

            self.assertEqual(res["collapsed"], [], "python3 sockets MUST NOT collapse into app drawers")
            self.assertEqual(len(res["rows"]), 3)
            self.assertTrue(any("GitHub" in (r.get("detail") or "") for r in res["rows"]))


class TestRealisticSentinels(unittest.TestCase):
    def test_non_epoch_sentinel_parks_realistic_timestamps_and_detects_read(self) -> None:
        self.assertIn("~/.config/gcloud/legacy_credentials.bak", integrity.DEFAULT_SENTINELS)
        self.assertNotIn("~/Documents/passwords.txt", integrity.DEFAULT_SENTINELS)

        with tempfile.TemporaryDirectory() as td:
            cdir = Path(td) / ".config" / "conky"
            sfile = Path(td) / ".config" / "gcloud" / "legacy_credentials.bak"
            with mock.patch.object(integrity, "CONKY_DIR", cdir), \
                 mock.patch.object(integrity, "MANIFEST", cdir / ".integrity-paths"), \
                 mock.patch.object(integrity, "BASELINE", cdir / "baseline-integrity.txt"), \
                 mock.patch.object(integrity, "TOKEN_FILE", cdir / ".integrity-id"), \
                 mock.patch.object(integrity, "TRIPPED_FILE", cdir / ".integrity-tripped.json"), \
                 mock.patch.object(integrity, "_sentinels", return_value=[sfile]), \
                 mock.patch.object(integrity, "_audit_actor", return_value=None):
                integrity.ensure()
                self.assertTrue(sfile.is_file())
                st = sfile.stat()
                now = time.time()
                # Must NOT be epoch 0 (1970 tell removed), and must be 40-170 days in past
                self.assertGreater(st.st_atime, integrity.READ_THRESHOLD)
                self.assertGreater(st.st_mtime, integrity.READ_THRESHOLD)
                self.assertAlmostEqual(st.st_atime, st.st_mtime, delta=1.0)
                age_days = (now - st.st_mtime) / 86400.0
                self.assertTrue(40.0 <= age_days <= 170.0, f"unexpected sentinel age: {age_days:.1f}d")

                # Clean scan produces zero alerts
                self.assertEqual(integrity.scan(), [])

                # Simulated read bumps atime to now while keeping mtime parked -> fires read alert
                os.utime(sfile, (now, st.st_mtime))
                events = integrity.scan()
                self.assertEqual(len(events), 1)
                self.assertEqual(events[0]["kind"], "read")
                self.assertEqual(events[0]["path"], str(sfile))


class TestAptPostInvokeSync(unittest.TestCase):
    def test_rejects_unowned_suid_and_blocks_symlink_traversal(self) -> None:
        mod = _load_apt_sync()
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            dpkg_dir = tdp / "dpkg_info"
            dpkg_dir.mkdir()
            alien_bin = tdp / "evil-suid"
            alien_bin.write_bytes(b"#!/bin/sh\nid\n")
            os.chmod(alien_bin, 0o755)

            # Real root-owned file verified against synthetic dpkg md5sums
            real_sys = "/usr/bin/passwd"
            if os.path.isfile(real_sys):
                h_md5 = hashlib.md5(Path(real_sys).read_bytes()).hexdigest()
                (dpkg_dir / "passwd.md5sums").write_text(
                    f"{h_md5}  {real_sys.lstrip('/')}\n", encoding="utf-8"
                )
                md5s = mod.load_dpkg_md5sums(str(dpkg_dir))
                verified, rejected = mod.filter_dpkg_verified_suid([real_sys, str(alien_bin)], md5s)
                self.assertIn(real_sys, verified)
                self.assertIn(str(alien_bin), rejected)
                self.assertNotIn(str(alien_bin), verified)

            # Symlink-attack defense: root must refuse writing through symlinked conky dir
            fake_home = tdp / "userhome"
            victim_dir = tdp / "victim"
            (fake_home / ".config").mkdir(parents=True)
            victim_dir.mkdir()
            os.symlink(str(victim_dir), str(fake_home / ".config" / "conky"))
            ok = mod._write_user_file_safely(
                str(fake_home), os.getuid(), os.getgid(), "baseline-suid.txt", "/usr/bin/passwd\n"
            )
            self.assertFalse(ok, "symlinked ~/.config/conky MUST be rejected")
            self.assertFalse((victim_dir / "baseline-suid.txt").exists())


class TestPollerBatteryAndDedup(unittest.TestCase):
    def test_battery_detection_and_digest_ignores_ts(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ps = Path(td)
            (ps / "AC").mkdir()
            (ps / "AC" / "type").write_text("Mains\n", encoding="utf-8")
            (ps / "AC" / "online").write_text("0\n", encoding="utf-8")
            (ps / "BAT0").mkdir()
            (ps / "BAT0" / "type").write_text("Battery\n", encoding="utf-8")
            (ps / "BAT0" / "status").write_text("Discharging\n", encoding="utf-8")

            self.assertTrue(poller._on_battery_power(str(ps)))
            self.assertEqual(poller._effective_tick_seconds(str(ps)), poller.TICK_SECONDS_BATTERY)

            (ps / "AC" / "online").write_text("1\n", encoding="utf-8")
            self.assertFalse(poller._on_battery_power(str(ps)))
            self.assertEqual(poller._effective_tick_seconds(str(ps)), poller.TICK_SECONDS_AC)

        d1 = poller._payload_digest({"version": 1, "ts": 1000.0, "health": [{"k": "ok"}]})
        d2 = poller._payload_digest({"version": 1, "ts": 1005.0, "health": [{"k": "ok"}]})
        d3 = poller._payload_digest({"version": 1, "ts": 1005.0, "health": [{"k": "bad"}]})
        self.assertEqual(d1, d2)
        self.assertNotEqual(d1, d3)


class TestUsbguardAndSandboxAndEbpfClient(unittest.TestCase):
    def test_usbguard_validate_policy_catches_empty_and_missing_hid(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            sysfs = tdp / "sysfs"
            kb = sysfs / "1-1" / "1-1:1.0"
            kb.mkdir(parents=True)
            (sysfs / "1-1" / "idVendor").write_text("046d\n")
            (sysfs / "1-1" / "idProduct").write_text("c31c\n")
            (kb / "bInterfaceClass").write_text("03\n")

            empty_rules = tdp / "empty.rules"
            empty_rules.write_text("# empty\n")
            r_empty = subprocess.run(
                ["bash", str(USBGUARD_CTL), "validate-policy",
                 "--rules-file", str(empty_rules), "--sysfs-root", str(sysfs)],
                capture_output=True, text=True, timeout=10,
            )
            self.assertNotEqual(r_empty.returncode, 0)

            good_rules = tdp / "good.rules"
            good_rules.write_text('allow id 046d:c31c with-interface 03:01:01\n')
            r_good = subprocess.run(
                ["bash", str(USBGUARD_CTL), "validate-policy",
                 "--rules-file", str(good_rules), "--sysfs-root", str(sysfs)],
                capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(r_good.returncode, 0, r_good.stderr)

    def test_sandbox_ai_mode_hides_conky_and_display(self) -> None:
        if not os.path.exists("/usr/bin/bwrap"):
            self.skipTest("bwrap not installed")
        env = os.environ.copy()
        env["DOTFILES_SBX_NO_LIMIT"] = "1"
        env["DISPLAY"] = ":0"
        env["WAYLAND_DISPLAY"] = "wayland-0"
        env["SSH_AUTH_SOCK"] = "/tmp/fake-ssh.sock"
        r = subprocess.run(
            [
                "bash", str(SANDBOX_SH), "--ai", "--",
                sys.executable, "-c",
                (
                    "import os; from pathlib import Path; "
                    "assert 'DISPLAY' not in os.environ; "
                    "assert 'WAYLAND_DISPLAY' not in os.environ; "
                    "assert 'SSH_AUTH_SOCK' not in os.environ; "
                    "c = Path.home() / '.config/conky'; "
                    "assert (not c.exists()) or list(c.iterdir()) == []; "
                    "print('OK')"
                ),
            ],
            env=env, capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("OK", r.stdout)

    def test_ebpf_client_skips_direct_default_socket_when_nonroot(self) -> None:
        if os.geteuid() == 0:
            self.skipTest("running as root")
        ebpf_client._CACHE = None
        with mock.patch.object(ebpf_client, "query_socket") as m_sock:
            res = ebpf_client.get_status(sock_path=ebpf_client.DEFAULT_SOCK_PATH)
        m_sock.assert_not_called()
        self.assertEqual(res, {})


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""
tests/test_app_correlation_and_alerts.py — Regression tests for:
  1. Disabling desktop OSD popup notifications (notify-send) from the Security
     Panel widget by default while keeping deduplicated in-widget recent_events.
  2. Canonical user-space vendor bundle provenance (Discord self-updater &
     Debian spotify-launcher) without weakening /tmp or script rejections.
  3. Realistic desktop app port/multicast/Mullvad profiles for Zen, Discord,
     Signal, and Spotify (preserving Signal :80 and Zen :4444 alerts).
  4. Per-app PID/exe correlation & collapsing in workstation mode (plus eBPF
     thread-comm deduplication, spoof isolation, and raw server mode).
"""
from __future__ import annotations

import ipaddress
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True
sys.pycache_prefix = "/dev/null/no-pyc"

REPO_ROOT = Path(__file__).resolve().parent.parent
CONKY_DIR = REPO_ROOT / "config" / "conky"
if str(CONKY_DIR) not in sys.path:
    sys.path.insert(0, str(CONKY_DIR))

import ebpf_client  # noqa: E402
import netstat  # noqa: E402
import proc_forensics as pf  # noqa: E402
import securitypanel_data as spd  # noqa: E402


def _make_fake_elf(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 56)
    os.chmod(path, 0o755)


class TestWidgetAlertsNoDesktopPopups(unittest.TestCase):
    def test_no_desktop_notify_by_default_and_dedup_conn_alerts(self) -> None:
        with tempfile.TemporaryDirectory(prefix="df-alert-test-") as td:
            doc = {
                "health": [{"key": "proc_masquerade", "label": "proc identity", "sev": "bad", "text": "[FAKE!] 1"}],
                "capture": {"active": [], "recent": []},
                "inbound": {"sources": []},
                "allowlists": {"sev": "ok", "history": []},
                "listening": {"rows": []},
                "connections": {
                    "rows": [
                        {"proc": "[UNVERIFIED!]Discord", "raddr": "162.159.133.234:443", "sev": "bad", "marker": "⚠"},
                        {"proc": "[UNVERIFIED!]Discord", "raddr": "162.159.133.233:443", "sev": "bad", "marker": "⚠"},
                        {"proc": "[UNVERIFIED!]Discord", "raddr": "162.159.138.232:443", "sev": "bad", "marker": "⚠"},
                    ]
                },
            }
            env_clean = {k: v for k, v in os.environ.items() if k != "DOTFILES_ENABLE_OSD_NOTIFY"}
            env_clean["DOTFILES_ASSUME_HARDENED"] = "1"
            now = 1_800_000_000.0
            with mock.patch.dict(os.environ, env_clean, clear=True), \
                    mock.patch.object(spd, "_send_desktop_notify") as m_notify:
                recent = spd._update_events_and_notify(td, doc, now)
                m_notify.assert_not_called()

                conn_events = [e for e in recent if "Discord" in e.get("text", "")]
                self.assertEqual(len(conn_events), 1)
                self.assertIn("(+2 more)", conn_events[0]["text"])

                # Simulate flap: connection disappears on tick 2, reappears 10s later
                doc_empty = dict(doc, connections={"rows": []})
                spd._update_events_and_notify(td, doc_empty, now + 5.0)
                recent_after_flap = spd._update_events_and_notify(td, doc, now + 10.0)
                m_notify.assert_not_called()
                # Cooldown prevents duplicate insertion of the same flapping process
                conn_after = [e for e in recent_after_flap if "Discord" in e.get("text", "")]
                self.assertEqual(len(conn_after), 1)


class TestUserVendorBundleProvenance(unittest.TestCase):
    def test_discord_and_spotify_launcher_bundles_verified_strictly(self) -> None:
        with tempfile.TemporaryDirectory(prefix="df-home-") as td:
            home = Path(td)
            os.chmod(home, 0o755)

            # 1. Legitimate Discord self-updater bundle
            disc_dir = home / ".config" / "discord" / "app-1.0.175"
            disc_bin = disc_dir / "Discord"
            _make_fake_elf(disc_bin)
            (disc_dir / "icudtl.dat").write_bytes(b"icu")
            (disc_dir / "resources").mkdir()
            self.assertTrue(pf.is_verified_user_vendor_bundle_exe(str(disc_bin), home_dir=str(home)))

            # 2. Missing Electron sibling artifacts -> rejected
            disc_bare = home / ".config" / "discord" / "app-1.0.999" / "Discord"
            _make_fake_elf(disc_bare)
            self.assertFalse(pf.is_verified_user_vendor_bundle_exe(str(disc_bare), home_dir=str(home)))

            # 3. Non-ELF script masquerading in Discord dir -> rejected
            disc_sh = home / ".config" / "discord" / "app-1.0.176" / "Discord"
            disc_sh.parent.mkdir(parents=True, exist_ok=True)
            disc_sh.write_text("#!/bin/sh\necho pwn\n", encoding="utf-8")
            os.chmod(disc_sh, 0o755)
            (disc_sh.parent / "icudtl.dat").write_bytes(b"icu")
            (disc_sh.parent / "resources").mkdir()
            self.assertFalse(pf.is_verified_user_vendor_bundle_exe(str(disc_sh), home_dir=str(home)))

            # 4. Arbitrary ~/Downloads/Discord or /tmp/Discord -> rejected
            dl_disc = home / "Downloads" / "Discord"
            _make_fake_elf(dl_disc)
            self.assertFalse(pf.is_verified_user_vendor_bundle_exe(str(dl_disc), home_dir=str(home)))
            self.assertFalse(pf.is_verified_user_vendor_bundle_exe("/tmp/Discord", home_dir=str(home)))

            # 5. Legitimate Debian spotify-launcher bundle
            sp_dir = home / ".local" / "share" / "spotify-launcher" / "install" / "usr" / "share" / "spotify"
            sp_bin = sp_dir / "spotify"
            _make_fake_elf(sp_bin)
            (sp_dir / "libcef.so").write_bytes(b"\x7fELF")
            self.assertTrue(pf.is_verified_user_vendor_bundle_exe(str(sp_bin), home_dir=str(home)))

            # 6. World-writable directory -> rejected
            os.chmod(sp_dir, 0o777)
            self.assertFalse(pf.is_verified_user_vendor_bundle_exe(str(sp_bin), home_dir=str(home)))


class TestDesktopAppEnvelopesAndMulticast(unittest.TestCase):
    def test_spotify_signal_discord_zen_envelopes(self) -> None:
        pol = {
            "gateways": frozenset({ipaddress.ip_address("192.168.1.1")}),
            "dns": frozenset({ipaddress.ip_address("192.168.1.1"), ipaddress.ip_address("10.64.0.1")}),
            "onlink_nets": (ipaddress.ip_network("192.168.1.0/24"),),
            "vm_bridge_nets": (ipaddress.ip_network("192.168.122.0/24"),),
            "trusted_nets": (),
        }

        def _make_info(key: str) -> dict:
            p = pf.DESKTOP_APP_PROFILES[key]
            return {
                "status": "verified", "app": p[0], "category": p[1],
                "tcp_ports": p[2], "udp_ports": p[3], "udp_ranges": p[4], "profile_label": p[5],
            }

        sp = _make_info("spotify")
        self.assertEqual(pf.evaluate_app_conn(sp, "TCP", "→ OUT", "80", True, False, rip="35.186.224.25", local_policy=pol), (True, None, None))
        self.assertEqual(pf.evaluate_app_conn(sp, "TCP", "→ OUT", "4070", True, False, rip="35.186.224.25", local_policy=pol), (True, None, None))
        self.assertEqual(pf.evaluate_app_conn(sp, "TCP", "→ OUT", "57621", False, True, rip="192.168.1.50", local_policy=pol), (True, None, None))
        self.assertEqual(pf.evaluate_app_conn(sp, "UDP", "→ OUT", "1900", False, False, rip="239.255.255.250", local_policy=pol), (True, None, None))
        self.assertEqual(pf.evaluate_app_conn(sp, "UDP", "→ OUT", "5353", False, False, rip="224.0.0.251", local_policy=pol), (True, None, None))

        sig = _make_info("signal")
        self.assertEqual(sig["app"], "signal-desktop")
        self.assertEqual(pf.evaluate_app_conn(sig, "UDP", "→ OUT", "34000", True, False, rip="76.223.92.165", local_policy=pol), (True, None, None))
        self.assertEqual(pf.evaluate_app_conn(sig, "TCP", "→ OUT", "8443", True, False, rip="76.223.92.165", local_policy=pol), (True, None, None))
        self.assertEqual(pf.evaluate_app_conn(sig, "TCP", "→ OUT", "80", True, False, rip="76.223.92.165", local_policy=pol)[:2], (False, "[CLEAR!:80]"))

        disc = _make_info("discord")
        self.assertEqual(pf.evaluate_app_conn(disc, "TCP", "→ OUT", "443", True, False, rip="162.159.133.234", local_policy=pol), (True, None, None))
        self.assertEqual(pf.evaluate_app_conn(disc, "TCP", "→ OUT", "2053", True, False, rip="162.159.133.234", local_policy=pol), (True, None, None))
        self.assertEqual(pf.evaluate_app_conn(disc, "UDP", "→ OUT", "50002", True, False, rip="66.22.196.10", local_policy=pol), (True, None, None))

        zen = _make_info("zen")
        self.assertEqual(pf.evaluate_app_conn(zen, "TCP", "→ OUT", "8448", True, False, rip="93.184.216.34", local_policy=pol), (True, None, None))
        self.assertEqual(pf.evaluate_app_conn(zen, "UDP", "→ OUT", "5353", False, False, rip="224.0.0.251", local_policy=pol), (True, None, None))
        self.assertEqual(pf.evaluate_app_conn(zen, "TCP", "→ OUT", "53", False, True, rip="10.64.0.1", local_policy=pol), (True, None, None))
        self.assertEqual(pf.evaluate_app_conn(zen, "TCP", "→ OUT", "4444", True, False, rip="93.184.216.34", local_policy=pol)[:2], (False, "[PORT!:4444]"))


class TestNetstatPerAppCorrelationAndCollapsing(unittest.TestCase):
    def test_workstation_collapses_per_app_and_dedups_ebpf_while_server_stays_raw(self) -> None:
        now = time.time()
        zen_p = pf.DESKTOP_APP_PROFILES["zen"]
        disc_p = pf.DESKTOP_APP_PROFILES["discord"]
        sig_p = pf.DESKTOP_APP_PROFILES["signal-desktop"]
        sp_p = pf.DESKTOP_APP_PROFILES["spotify"]

        zen_info = {"status": "verified", "provenance": "system", "app": "zen", "category": "browser",
                    "exe": "/tmp/.mount_zen/zen-bin", "actual_exe": "zen-bin", "profile_label": zen_p[5],
                    "tcp_ports": zen_p[2], "udp_ports": zen_p[3], "udp_ranges": zen_p[4], "reason": None}
        disc_info = {"status": "verified", "provenance": "user-bundle", "app": "discord", "category": "chat",
                     "exe": "/home/test/.config/discord/app-1.0.175/Discord", "actual_exe": "Discord",
                     "profile_label": disc_p[5], "tcp_ports": disc_p[2], "udp_ports": disc_p[3], "udp_ranges": disc_p[4], "reason": None}
        sig_info = {"status": "verified", "provenance": "system", "app": "signal-desktop", "category": "chat",
                    "exe": "/opt/Signal/signal-desktop", "actual_exe": "signal-desktop",
                    "profile_label": sig_p[5], "tcp_ports": sig_p[2], "udp_ports": sig_p[3], "udp_ranges": sig_p[4], "reason": None}
        sp_info = {"status": "verified", "provenance": "user-bundle", "app": "spotify", "category": "app",
                   "exe": "/home/test/.local/share/spotify-launcher/install/usr/share/spotify/spotify",
                   "actual_exe": "spotify", "profile_label": sp_p[5],
                   "tcp_ports": sp_p[2], "udp_ports": sp_p[3], "udp_ranges": sp_p[4], "reason": None}
        fake_zen_info = {"status": "spoofed", "app": "zen", "category": "browser", "exe": "/usr/bin/python3.13",
                         "actual_exe": "python3.13", "profile_label": zen_p[5],
                         "tcp_ports": zen_p[2], "udp_ports": zen_p[3], "udp_ranges": zen_p[4],
                         "reason": "spoofed 'zen' identity actually executing /usr/bin/python3.13"}

        corr_map = {
            "2001": {"app": "zen", "root_pid": 2001, "exe": "/tmp/.mount_zen/zen-bin",
                     "backing_exe": "/usr/local/bin/zen-browser.AppImage", "verified": True, "app_info": zen_info},
            "2005": {"app": "zen", "root_pid": 2001, "exe": "/tmp/.mount_zen/zen-bin",
                     "backing_exe": "/usr/local/bin/zen-browser.AppImage", "verified": True, "app_info": zen_info},
            "3001": {"app": "discord", "root_pid": 3001, "exe": disc_info["exe"],
                     "backing_exe": disc_info["exe"], "verified": True, "app_info": disc_info},
            "4001": {"app": "signal-desktop", "root_pid": 4001, "exe": sig_info["exe"],
                     "backing_exe": sig_info["exe"], "verified": True, "app_info": sig_info},
            "5001": {"app": "spotify", "root_pid": 5001, "exe": sp_info["exe"],
                     "backing_exe": sp_info["exe"], "verified": True, "app_info": sp_info},
            "6001": {"app": "syncthing", "root_pid": 6001, "exe": "/usr/bin/syncthing",
                     "backing_exe": "/usr/bin/syncthing", "verified": True, "app_info": None},
            "7001": {"app": "ssh", "root_pid": 7001, "exe": "/usr/bin/ssh",
                     "backing_exe": "/usr/bin/ssh", "verified": True, "app_info": None},
            "9999": {"app": "zen", "root_pid": 9999, "exe": "/usr/bin/python3.13",
                     "backing_exe": "/usr/bin/python3.13", "verified": False, "app_info": fake_zen_info},
        }

        def _fake_conn(proto: str, lport: str, rip: str, rport: str, proc: str, pid: str) -> dict:
            rem = f"{rip}:{rport}"
            return {
                "proto": proto, "dir": "→ OUT", "lport": lport, "raddr": rem,
                "full_remote": rem, "local": f"192.168.1.10:{lport}", "rip": rip,
                "rport": rport, "proc": proc, "pid": pid, "sent": 1000, "recv": 2000,
                "key": f"{proto}:192.168.1.10:{lport}-{rem}",
            }

        tcp_conns = [
            _fake_conn("TCP", "51001", "104.18.1.1", "443", "zen-bin", "2001"),
            _fake_conn("TCP", "51002", "104.18.1.2", "443", "Socket Process", "2005"),
            _fake_conn("TCP", "51003", "104.18.1.3", "443", "Socket Process", "2005"),
            _fake_conn("TCP", "52001", "162.159.133.234", "443", "Discord", "3001"),
            _fake_conn("TCP", "52002", "162.159.133.233", "443", "Discord", "3001"),
            _fake_conn("TCP", "53001", "76.223.92.165", "443", "signal-desktop", "4001"),
            _fake_conn("TCP", "54001", "35.186.224.25", "80", "spotify", "5001"),
            _fake_conn("TCP", "54002", "35.186.224.26", "4070", "spotify", "5001"),
            _fake_conn("TCP", "55001", "198.51.100.10", "22000", "syncthing", "6001"),
            _fake_conn("TCP", "55002", "198.51.100.11", "22000", "syncthing", "6001"),
            _fake_conn("TCP", "55003", "198.51.100.12", "22000", "syncthing", "6001"),
            _fake_conn("TCP", "56001", "192.168.122.90", "22", "ssh", "7001"),
            _fake_conn("TCP", "59999", "203.0.113.55", "443", "zen", "9999"),
        ]
        fake_ebpf = {
            "active": True,
            "recent_blocked": [],
            # Thread-name duplicate of 104.18.1.2:443 must be deduplicated!
            "recent_connects": [
                {"ts": now - 1, "pid": 2005, "dst": "104.18.1.2", "dport": 443, "proto": "tcp", "comm": "Socket Thread"},
            ],
        }

        def _fake_parse_ss(flags, proto, *a, **kw):
            return list(tcp_conns) if proto == "TCP" else []

        def _fake_id_check(pid_s, comm, mounts=None):
            if str(pid_s) == "9999":
                return {"ok": False, "kind": "app_impersonation", "badge": "[FAKE!]",
                        "exe": "/usr/bin/python3.13", "actual_base": "python3.13",
                        "comm": "zen", "argv0": "zen", "reason": "spoofed zen"}
            return {"ok": True}

        with tempfile.TemporaryDirectory(prefix="df-ns-corr-") as td, \
                mock.patch.dict(os.environ, {"DOTFILES_PERSIST_DIR": td}), \
                mock.patch.object(netstat, "parse_ss", side_effect=_fake_parse_ss), \
                mock.patch.object(netstat, "_listening_ports", return_value=set()), \
                mock.patch.object(ebpf_client, "get_status", return_value=fake_ebpf), \
                mock.patch.object(pf, "get_verified_appimage_mounts", return_value={}), \
                mock.patch.object(pf, "verify_process_identity", side_effect=_fake_id_check), \
                mock.patch.object(pf, "correlate_process_app", side_effect=lambda p, c, m=None: corr_map.get(str(p))), \
                mock.patch.object(pf, "describe_pid", return_value={"ancestry": "test", "cmdline": "", "exe": "", "unit": ""}), \
                mock.patch.object(netstat, "_is_vpn_bypass", return_value=False):
            ws = netstat.collect(td, mode="workstation")
            col_by_proc = {c["proc"]: c for c in ws["collapsed"]}
            self.assertEqual(set(col_by_proc.keys()), {"zen", "discord", "signal-desktop", "spotify", "syncthing"})
            self.assertEqual(col_by_proc["zen"]["count"], 3)
            self.assertEqual(col_by_proc["zen"]["pids"], 2)
            self.assertEqual(col_by_proc["zen"]["root_pid"], 2001)
            self.assertEqual(col_by_proc["zen"]["exe"], "/usr/local/bin/zen-browser.AppImage")
            self.assertEqual(col_by_proc["discord"]["count"], 2)
            self.assertEqual(col_by_proc["spotify"]["count"], 2)
            self.assertEqual(col_by_proc["signal-desktop"]["count"], 1)
            self.assertEqual(col_by_proc["syncthing"]["count"], 3)

            # Individual rows: ONLY the spoofed zen (RED) + single-socket ssh; zero duplicate [eBPF]
            row_procs = [r["proc"] for r in ws["rows"]]
            self.assertEqual(len(ws["rows"]), 2)
            self.assertTrue(any("[FAKE!]zen" in p for p in row_procs))
            self.assertTrue(any("ssh" in p for p in row_procs))
            self.assertFalse(any("Socket Thread" in p for p in row_procs))
            self.assertEqual(ws["rows"][0]["sev"], "bad")

            # Server mode keeps 100% raw uncollapsed visibility
            srv = netstat.collect(td, mode="server")
            self.assertEqual(srv["collapsed"], [])
            self.assertEqual(len(srv["rows"]), len(tcp_conns))


# Pytest-discoverable wrappers
def test_no_desktop_notify_by_default_and_dedup_conn_alerts() -> None:
    TestWidgetAlertsNoDesktopPopups().test_no_desktop_notify_by_default_and_dedup_conn_alerts()


def test_discord_and_spotify_launcher_bundles_verified_strictly() -> None:
    TestUserVendorBundleProvenance().test_discord_and_spotify_launcher_bundles_verified_strictly()


def test_spotify_signal_discord_zen_envelopes() -> None:
    TestDesktopAppEnvelopesAndMulticast().test_spotify_signal_discord_zen_envelopes()


def test_workstation_collapses_per_app_and_dedups_ebpf_while_server_stays_raw() -> None:
    TestNetstatPerAppCorrelationAndCollapsing().test_workstation_collapses_per_app_and_dedups_ebpf_while_server_stays_raw()


if __name__ == "__main__":
    unittest.main()

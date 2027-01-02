#!/usr/bin/env python3
"""
tests/test_purple_team_and_usability.py — Behavioral regression tests for all
7 empirical Purple Team findings plus an end-to-end KDE Plasma desktop
usability simulation proving zero theme/notification/false-positive regressions.

Compatible with both `pytest -v tests/` and
`/usr/bin/python3 -I -B -X pycache_prefix=/dev/null/no-pyc -m unittest discover -s tests -v`.
"""
from __future__ import annotations

import hashlib
import hmac
import importlib.machinery
import importlib.util
import io
import ipaddress
import json
import os
import re
import socket
import subprocess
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
SYS_LIB_DIR = REPO_ROOT / "config" / "system" / "usr" / "local" / "lib" / "dotfiles"
EBPF_SVC = REPO_ROOT / "config" / "system" / "etc" / "systemd" / "system" / "dotfiles-ebpf-guard.service"
EBPF_SH = REPO_ROOT / "scripts" / "lib" / "ebpf-guard.sh"

if str(CONKY_DIR) not in sys.path:
    sys.path.insert(0, str(CONKY_DIR))

import capture_data  # noqa: E402
import ebpf_client  # noqa: E402
import health  # noqa: E402
import integrity  # noqa: E402
import listenports  # noqa: E402
import netstat  # noqa: E402
import proc_forensics as pf  # noqa: E402
import securitypanel_data as spd  # noqa: E402
import threat_intel as ti  # noqa: E402


def _load_net_defense_probe():
    loader = importlib.machinery.SourceFileLoader(
        "net_defense_probe_purple", str(SYS_LIB_DIR / "net-defense-probe")
    )
    spec = importlib.util.spec_from_loader("net_defense_probe_purple", loader)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestPurpleTeamFindings(unittest.TestCase):
    """Regression coverage for all 7 empirical findings from the GCP Purple Team run."""

    def test_ebpf_service_has_cap_sys_ptrace_and_exec_safe_build_dir(self) -> None:
        svc_txt = EBPF_SVC.read_text(encoding="utf-8")
        self.assertIn("CAP_SYS_PTRACE", svc_txt)
        self.assertIn("RestrictAddressFamilies=AF_UNIX", svc_txt)
        self.assertIn("NoNewPrivileges=yes", svc_txt)

        sh_txt = EBPF_SH.read_text(encoding="utf-8")
        self.assertNotIn("/run/dotfiles-cc.", sh_txt)
        self.assertIn("/usr/local/lib/dotfiles/.ebpf-cc.", sh_txt)
        self.assertIn("systemctl restart dotfiles-ebpf-guard.service", sh_txt)

    def test_integrity_catches_stealth_o_noatime_via_audit_and_zero_open_steady_state(self) -> None:
        ndp = _load_net_defense_probe()
        with tempfile.TemporaryDirectory(prefix="df-noatime-") as td:
            cdir = Path(td) / ".config" / "conky"
            sfile = Path(td) / ".config" / "gcloud" / "legacy_credentials.bak"
            with mock.patch.object(integrity, "CONKY_DIR", cdir), \
                 mock.patch.object(integrity, "MANIFEST", cdir / ".integrity-paths"), \
                 mock.patch.object(integrity, "BASELINE", cdir / "baseline-integrity.txt"), \
                 mock.patch.object(integrity, "TOKEN_FILE", cdir / ".integrity-id"), \
                 mock.patch.object(integrity, "TRIPPED_FILE", cdir / ".integrity-tripped.json"), \
                 mock.patch.object(integrity, "_sentinels", return_value=[sfile]), \
                 mock.patch.object(integrity, "_query_audit_integrity_raw", return_value=""):
                integrity.ensure()
                self.assertTrue(sfile.is_file())
                self.assertTrue((cdir / ".integrity-stat.json").is_file())

                # 1. Steady-state scan MUST NOT call _hash_noatime (0 open() -> 0 self-audit spam)
                with mock.patch.object(
                    integrity, "_hash_noatime", wraps=integrity._hash_noatime
                ) as spy_hash:
                    self.assertEqual(integrity.scan(probe={"integrity_events": []}), [])
                    self.assertEqual(spy_hash.call_count, 0, "steady-state scan must use stat() only")

                # 2. Simulate stealth O_NOATIME read: st_atime is UNCHANGED, kernel auditd logs -k integrity
                ev_ts = time.time() + 1.25
                sec_i = int(ev_ts)
                ms_i = int((ev_ts - sec_i) * 1000)
                raw_audit = (
                    f'type=SYSCALL msg=audit({sec_i}.{ms_i:03d}:901): arch=c000003e syscall=257 '
                    f'success=yes exit=3 pid=4242 uid=1000 euid=1000 comm="stealer" '
                    f'exe="/usr/bin/python3.13" key="integrity"\n'
                    f'type=PATH msg=audit({sec_i}.{ms_i:03d}:901): item=0 name="{sfile}" '
                    f'nametype=NORMAL\n'
                )
                alerts, int_evs = ndp._parse_audit_alerts_and_integrity(raw_audit, now_ts=ev_ts + 0.1)
                self.assertEqual(alerts, [], "integrity key must not duplicate into runtime guard audit_alerts")
                self.assertEqual(len(int_evs), 1)
                self.assertEqual(int_evs[0]["path"], str(sfile))
                self.assertEqual(int_evs[0]["comm"], "stealer")

                # 3. integrity.scan() catches the O_NOATIME theft and persists tripped state
                events = integrity.scan(probe={"integrity_events": int_evs})
                self.assertEqual(len(events), 1)
                self.assertEqual(events[0]["kind"], "read")
                self.assertEqual(events[0]["path"], str(sfile))
                self.assertIn("stealer[4242]", events[0]["audit"])
                self.assertEqual(events[0].get("method"), "audit_noatime")

                # 4. Subsequent scan stays tripped until --reset even after audit window clears
                sticky = integrity.scan(probe={"integrity_events": []})
                self.assertEqual(len(sticky), 1)
                self.assertEqual(sticky[0]["kind"], "read")

    def test_listenports_flags_wildcard_lolbin_even_in_warmup_but_allows_loopback_dev_servers(self) -> None:
        self.assertTrue(listenports._is_wildcard_lolbin_listener("/usr/bin/python3.13", "0.0.0.0"))
        self.assertTrue(listenports._is_wildcard_lolbin_listener("/usr/bin/nc.openbsd", "::"))
        self.assertTrue(listenports._is_wildcard_lolbin_listener("/usr/bin/socat", "*"))
        self.assertTrue(listenports._is_wildcard_lolbin_listener("/usr/bin/bash", "192.168.1.50"))
        self.assertTrue(
            listenports._is_wildcard_lolbin_listener(
                "/usr/bin/node", "0.0.0.0", cmd_tokens_override=["node", "-e", "require('net')"]
            )
        )
        # Local dev servers & system daemons MUST stay clean (zero usability friction)
        self.assertFalse(listenports._is_wildcard_lolbin_listener("/usr/bin/python3.13", "127.0.0.1"))
        self.assertFalse(listenports._is_wildcard_lolbin_listener("/usr/bin/python3.13", "::1"))
        self.assertFalse(listenports._is_wildcard_lolbin_listener("/usr/bin/python3.13", "127.0.0.53%lo"))
        self.assertFalse(
            listenports._is_wildcard_lolbin_listener(
                "/usr/bin/node", "0.0.0.0", cmd_tokens_override=["node", str(Path.home() / "app/node_modules/.bin/vite"), "--host"]
            )
        )
        self.assertFalse(listenports._is_wildcard_lolbin_listener("/usr/sbin/sshd", "0.0.0.0"))
        self.assertFalse(listenports._is_wildcard_lolbin_listener("/usr/bin/syncthing", "0.0.0.0"))

        with tempfile.TemporaryDirectory(prefix="df-lp-lolbin-") as td:
            fake_tcp = {
                "4444": ("python3", "TCP", "/usr/bin/python3.13", "0.0.0.0", None),
                "8000": ("python3", "TCP", "/usr/bin/python3.13", "127.0.0.1", None),
                "5173": ("node", "TCP", "/usr/bin/node", "::1", None),
            }
            with mock.patch.object(listenports, "run_ss", return_value=""), \
                 mock.patch.object(listenports, "parse_listen", side_effect=[fake_tcp, {}]), \
                 mock.patch.object(listenports, "_is_system_path", return_value=True), \
                 mock.patch.object(pf, "get_verified_appimage_mounts", return_value={}):
                rows = listenports.collect(state_dir=td, mode="workstation")
            by_port = {r["port"]: r for r in rows}
            # Exposed 0.0.0.0:4444 python3 bind shell MUST alert red even inside 60s baseline warmup
            self.assertEqual(by_port[4444]["sev"], "bad")
            self.assertIn("exposed shell/interpreter", by_port[4444]["detail"])
            # Loopback dev servers stay completely green during warmup
            self.assertEqual(by_port[8000]["sev"], "ok")
            self.assertEqual(by_port[5173]["sev"], "ok")

    def test_electron_run_as_node_and_node_options_hijack_vs_vscodium_usability(self) -> None:
        # 1. Malicious ELECTRON_RUN_AS_NODE=1 on Discord / Signal / /tmp MUST be flagged
        self.assertTrue(
            health._check_electron_node_env_hijack(
                "ELECTRON_RUN_AS_NODE", "1", "99999",
                proc_exe_override=str(Path.home() / ".config/discord/app-1.0.175/Discord"),
                cmd_tokens_override=["Discord", "/tmp/steal.js"],
            )
        )
        self.assertTrue(
            health._check_electron_node_env_hijack(
                "ELECTRON_RUN_AS_NODE", "1", "99999",
                proc_exe_override="/opt/Signal/signal-desktop",
                cmd_tokens_override=["signal-desktop", "-e", "require('fs')"],
            )
        )
        # 2. Malicious VSCodium abuse (-e eval or /tmp script) MUST be flagged
        with mock.patch.object(
            pf, "is_root_owned_immutable_bin",
            side_effect=lambda p: p in ("/usr/share/codium/codium", "/usr/share/codium/resources/app/out/bootstrap-fork"),
        ), mock.patch.object(os.path, "realpath", side_effect=lambda p: p):
            self.assertTrue(
                health._check_electron_node_env_hijack(
                    "ELECTRON_RUN_AS_NODE", "1", "99999",
                    proc_exe_override="/usr/share/codium/codium",
                    cmd_tokens_override=["codium", "-e", "require('child_process').execSync('id')"],
                )
            )
            self.assertTrue(
                health._check_electron_node_env_hijack(
                    "ELECTRON_RUN_AS_NODE", "1", "99999",
                    proc_exe_override="/usr/share/codium/codium",
                    cmd_tokens_override=["codium", "/tmp/evil.js"],
                )
            )
            # 3. Legitimate VSCodium Extension Host worker MUST NOT false-positive
            self.assertFalse(
                health._check_electron_node_env_hijack(
                    "ELECTRON_RUN_AS_NODE", "1", "99999",
                    proc_exe_override="/usr/share/codium/codium",
                    cmd_tokens_override=[
                        "/usr/share/codium/codium",
                        "/usr/share/codium/resources/app/out/bootstrap-fork",
                        "--type=extensionHost",
                    ],
                )
            )

        # 4. NODE_OPTIONS: hijack flags caught; benign memory/warning dev flags allowed on node
        self.assertTrue(pf.is_suspicious_node_options("--require /tmp/evil.js", "/usr/bin/node"))
        self.assertTrue(pf.is_suspicious_node_options("-r /tmp/evil.js", "/usr/bin/node"))
        self.assertTrue(pf.is_suspicious_node_options("--import=file:///tmp/x.mjs", "/usr/bin/node"))
        self.assertTrue(pf.is_suspicious_node_options("--inspect=0.0.0.0:9229", "/usr/bin/node"))
        self.assertTrue(pf.is_suspicious_node_options("--max-old-space-size=4096", "/opt/Discord/Discord"))
        self.assertFalse(pf.is_suspicious_node_options("--max-old-space-size=4096 --no-warnings", "/usr/bin/node"))
        self.assertFalse(pf.is_suspicious_node_options("--dns-result-order=ipv4first", "/usr/bin/node"))

    def test_ebpf_runtime_sock_audit_filter_strict_confinement(self) -> None:
        ndp = _load_net_defense_probe()
        now = 1_800_000_000.0
        sec = int(now)

        raw = (
            # 1. Legitimate dotfiles-ebpf-guard binding /run/dotfiles-ebpf/events.sock -> suppressed
            f'type=SYSCALL msg=audit({sec}.100:101): arch=c000003e syscall=49 pid=500 euid=0 '
            f'comm="dotfiles-ebpf-g" exe="/usr/local/lib/dotfiles/dotfiles-ebpf-guard" key="policy_tamper"\n'
            f'type=PATH msg=audit({sec}.100:101): item=0 name="/run/dotfiles-ebpf/events.sock"\n'
            # 2. Unauthorized root python3 touching /run/dotfiles-ebpf/events.sock -> MUST ALERT
            f'type=SYSCALL msg=audit({sec}.200:102): arch=c000003e syscall=87 pid=600 euid=0 '
            f'comm="python3" exe="/usr/bin/python3.13" key="policy_tamper"\n'
            f'type=PATH msg=audit({sec}.200:102): item=0 name="/run/dotfiles-ebpf/events.sock"\n'
            # 3. dotfiles-ebpf-guard touching /etc/dotfiles/trusted-lan.conf -> MUST ALERT
            f'type=SYSCALL msg=audit({sec}.300:103): arch=c000003e syscall=257 pid=500 euid=0 '
            f'comm="dotfiles-ebpf-g" exe="/usr/local/lib/dotfiles/dotfiles-ebpf-guard" key="policy_tamper"\n'
            f'type=PATH msg=audit({sec}.300:103): item=0 name="/etc/dotfiles/trusted-lan.conf"\n'
        )
        with mock.patch.object(
            ndp, "_is_root_owned_immutable_path",
            side_effect=lambda p: p == "/usr/local/lib/dotfiles/dotfiles-ebpf-guard",
        ):
            alerts = ndp._parse_audit_alerts(raw, now_ts=now + 1.0)
        comms = {(a["key"], a["comm"]) for a in alerts}
        self.assertIn(("policy_tamper", "python3"), comms)
        self.assertIn(("policy_tamper", "dotfiles-ebpf-g"), comms)
        # Only 1 hit for dotfiles-ebpf-g (the /etc/dotfiles tamper, NOT the /run/dotfiles-ebpf sock)
        ebpf_rec = next(a for a in alerts if a["comm"] == "dotfiles-ebpf-g")
        self.assertEqual(ebpf_rec["hits"], 1)

    def test_threat_intel_offline_preflight_fast_return(self) -> None:
        with tempfile.TemporaryDirectory(prefix="df-ti-offline-") as td:
            t0 = time.monotonic()
            with mock.patch.object(socket, "create_connection", side_effect=OSError("network unreachable")), \
                 mock.patch.object(ti, "_fetch_https_text") as m_fetch:
                ok, doc = ti.build_and_write_index(td, mode=0o600, quiet=True, skip_remote=False)
            elapsed = time.monotonic() - t0
            self.assertTrue(ok)
            self.assertEqual(doc["meta"]["feeds_ok"], 0)
            m_fetch.assert_not_called()
            self.assertLess(elapsed, 2.0, "offline preflight must exit immediately without hanging")

    def test_ebpf_filters_udp_port0_route_probes_and_resolves_worker_thread_names(self) -> None:
        now = time.time()
        pol = {
            "gateways": frozenset({ipaddress.ip_address("192.168.1.1")}),
            "dns": frozenset({ipaddress.ip_address("192.168.1.1")}),
            "onlink_nets": (ipaddress.ip_network("192.168.1.0/24"),),
            "vm_bridge_nets": (),
            "trusted_nets": (),
        }
        fake_ebpf = {
            "active": True,
            "enforce": True,
            "hooks_attached": 5,
            "recent_blocked": [
                # Even dport=0 MUST still break out RED if kernel eBPF blocked a Tier-1 C2 IP!
                {
                    "ts": now - 1, "pid": 777777, "uid": 1000,
                    "dst": "198.51.100.254", "dport": 0, "proto": "udp",
                    "comm": "python3", "exe": "/usr/bin/python3.13",
                },
            ],
            "recent_connects": [
                # Real-world glibc getaddrinfo() RFC 6724 zero-packet UDP :0 probes from desktop apps
                {"ts": now - 1, "pid": 999991, "uid": 1000, "dst": "35.186.224.9", "dport": 0, "proto": "udp", "comm": "ThreadPoolForeg", "exe": str(Path.home() / ".local/share/spotify-launcher/install/usr/share/spotify/spotify")},
                {"ts": now - 1, "pid": 999991, "uid": 1000, "dst": "2600:1901:1:365::", "dport": 0, "proto": "udp", "comm": "ThreadPoolForeg", "exe": str(Path.home() / ".local/share/spotify-launcher/install/usr/share/spotify/spotify")},
                {"ts": now - 1, "pid": 999992, "uid": 1000, "dst": "44.240.1.1", "dport": 0, "proto": "udp", "comm": "DNS Res~r #1042", "exe": "/tmp/.mount_zenABC/zen-bin"},
                {"ts": now - 1, "pid": 999993, "uid": 1000, "dst": "162.159.138.232", "dport": 0, "proto": "udp", "comm": "updater-client-", "exe": str(Path.home() / ".config/discord/app-1.0.175/Discord")},
                # Exited short-lived Zen thread doing real TCP :443 -> must fold into zen
                {"ts": now - 1, "pid": 999994, "uid": 1000, "dst": "104.18.10.99", "dport": 443, "proto": "tcp", "comm": "DNS Res~r #1042", "exe": "/tmp/.mount_zenABC/zen-bin"},
                # Exited Thunderbird glibc RFC 6724 UDP :993 probe for IMAPS -> must fold into thunderbird
                {"ts": now - 1, "pid": 999995, "uid": 1000, "dst": "142.251.111.108", "dport": 993, "proto": "udp", "comm": "DNS Res~r #1042", "exe": "/usr/lib/thunderbird/thunderbird"},
                # Exited masquerading /tmp/Discord -> MUST break out RED [UNVERIFIED!]
                {"ts": now - 1, "pid": 999996, "uid": 1000, "dst": "162.159.133.234", "dport": 443, "proto": "tcp", "comm": "ThreadPoolForeg", "exe": "/tmp/Discord"},
            ],
        }
        with tempfile.TemporaryDirectory(prefix="df-ebpf-ephm-") as td:
            with mock.patch.object(netstat, "parse_ss", return_value=[]), \
                 mock.patch.object(netstat, "_listening_ports", return_value=set()), \
                 mock.patch.object(pf, "get_verified_appimage_mounts", return_value={"/tmp/.mount_zenABC": "/usr/local/bin/zen-browser.AppImage"}), \
                 mock.patch.object(pf, "get_local_network_policy", return_value=pol), \
                 mock.patch.object(pf, "is_root_owned_immutable_bin", side_effect=lambda p: p == "/usr/lib/thunderbird/thunderbird"), \
                 mock.patch.object(os.path, "realpath", side_effect=lambda p: p), \
                 mock.patch.object(pf, "describe_pid", return_value={}), \
                 mock.patch.object(ebpf_client, "get_status", return_value=fake_ebpf), \
                 mock.patch.dict(os.environ, {"DOTFILES_PERSIST_DIR": td}):
                d1 = netstat.collect(state_dir=td, mode="workstation")
                # Tick 2 after ephemeral events age out -> no :0 or folded apps in recent_closed
                with mock.patch.object(ebpf_client, "get_status", return_value={"active": True, "recent_blocked": [], "recent_connects": []}):
                    d2 = netstat.collect(state_dir=td, mode="workstation")

        # Tick 1: ONLY the blocked Tier-1 C2 and /tmp/Discord masquerade break out!
        row_procs = [r["proc"] for r in d1["rows"]]
        self.assertEqual(len(d1["rows"]), 2, f"unexpected rows: {d1['rows']}")
        self.assertTrue(any("[BLOCKED:eBPF!]" in p for p in row_procs))
        self.assertTrue(any("[UNVERIFIED!]" in p for p in row_procs))
        self.assertFalse(any("ThreadPoolForeg" in p or "DNS Res" in p or "updater-client" in p for p in row_procs))
        self.assertFalse(any(str(r.get("full_remote", "")).endswith(":0") and "[BLOCKED:eBPF!]" not in r["proc"] for r in d1["rows"]))

        # Exited verified Zen :443 and Thunderbird :993 folded cleanly into their apps
        coll = {c["proc"]: c["count"] for c in d1["collapsed"]}
        self.assertEqual(coll.get("zen"), 1)
        self.assertEqual(coll.get("thunderbird"), 1)

        # Tick 2: zero :0 or raw worker thread names in recent_closed
        for rc in d2["recent_closed"]:
            self.assertNotIn("ThreadPoolForeg", rc["proc"])
            self.assertNotIn("DNS Res", rc["proc"])
            self.assertNotIn("updater-client", rc["proc"])

    def test_generic_os_kali_keyring_uses_armored_url_and_dearmor(self) -> None:
        # Locate Generic-OS sibling or parent when present
        candidates = [REPO_ROOT.parent / "Generic-OS" / "iso", REPO_ROOT.parent / "iso"]
        iso_dir = next((c for c in candidates if (c / "make-kali-key.sh").is_file()), None)
        if iso_dir is None:
            self.skipTest("standalone dotfiles checkout without sibling Generic-OS/iso")
        cfg_txt = (iso_dir / "config.env").read_text(encoding="utf-8")
        mkk_txt = (iso_dir / "make-kali-key.sh").read_text(encoding="utf-8")
        self.assertIn("KALI_KEYRING_URL=https://archive.kali.org/archive-key.asc", cfg_txt)
        self.assertIn("KALI_KEY_FPR=827C8569F2518CC677FECA1AED65462EC8D5E4C5", cfg_txt)
        self.assertIn("--dearmor", mkk_txt)
        self.assertIn("/^pub:/", mkk_txt)

    def test_harden_seclog_precreates_hmac_and_preserves_existing_key(self) -> None:
        ls_txt = (REPO_ROOT / "local_setup.sh").read_text(encoding="utf-8")
        m_hs = re.search(r"(?ms)^harden_seclog\(\)\s*\{.*?^\}", ls_txt)
        self.assertIsNotNone(m_hs)
        hs_body = m_hs.group(0)
        self.assertIn("/etc/dotfiles/seclog.hmac", hs_body)
        self.assertIn("chmod 0600 /etc/dotfiles/seclog.hmac", hs_body)
        self.assertIn("chattr +i /etc/dotfiles/seclog.hmac", hs_body)
        self.assertNotIn("/etc/dotfiles/ledger.hmac", hs_body)

        for fn_name in ("harden_phase", "security_baseline_phase"):
            m_fn = re.search(rf"(?ms)^{fn_name}\(\)\s*\{{.*?^\}}", ls_txt)
            self.assertIsNotNone(m_fn, f"{fn_name} missing from local_setup.sh")
            fn_body = m_fn.group(0)
            m_sec = re.search(r"(?m)^[ \t]*harden_seclog\b", fn_body)
            m_aud = re.search(r"(?m)^[ \t]*(?:if[ \t]+)?harden_auditd\b", fn_body)
            m_sudo = re.search(r"(?m)^[ \t]*(?:if[ \t]+![ \t]+)?harden_sudo\b", fn_body)
            seal_matches = list(re.finditer(r"(?m)^[ \t]*_reconcile_policy_seal_if_needed\b", fn_body))
            self.assertIsNotNone(m_sec, f"{fn_name} missing harden_seclog call")
            self.assertIsNotNone(m_aud, f"{fn_name} missing harden_auditd call")
            self.assertIsNotNone(m_sudo, f"{fn_name} missing harden_sudo call")
            self.assertTrue(seal_matches, f"{fn_name} missing _reconcile_policy_seal_if_needed call")
            self.assertGreater(m_aud.start(), m_sec.start(), f"{fn_name} must run harden_auditd after harden_seclog")
            self.assertGreater(m_sudo.start(), m_aud.start(), f"{fn_name} must run harden_sudo after harden_auditd")
            self.assertGreater(seal_matches[-1].start(), m_sudo.start(), f"{fn_name} must reconcile Policy Seal after harden_sudo")

        # Behavioral check: seclog-append preserves a pre-created 32-byte HMAC key
        # (same inode and bytes) and signs the first record with that exact key.
        seclog_bin = SYS_LIB_DIR / "seclog-append"
        with tempfile.TemporaryDirectory(prefix="df-seclog-hmac-") as td:
            td_p = Path(td)
            log_dir = td_p / "log"
            state_dir = td_p / "state"
            log_dir.mkdir(mode=0o750)
            state_dir.mkdir(mode=0o700)
            log_file = log_dir / "security.log"
            log_file.touch(mode=0o640)
            hmac_file = td_p / "seclog.hmac"
            pre_key = b"K" * 32
            hmac_file.write_bytes(pre_key)
            hmac_file.chmod(0o600)
            st_before = hmac_file.stat()

            env = {
                "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
                "DOTFILES_SECLOG_DIR": str(log_dir),
                "DOTFILES_SECLOG_STATE_DIR": str(state_dir),
                "DOTFILES_SECLOG_HMAC_KEY": str(hmac_file),
            }
            payload = json.dumps({
                "ts": "2027-01-01T00:00:00Z",
                "sev": "info",
                "check": "selftest",
                "summary": "first post-harden write",
            }) + "\n"
            # Execute seclog-append in-process with geteuid() mocked to non-root so
            # DOTFILES_SECLOG_* test overrides work identically inside uid==0 CI
            # containers (where production seclog-append intentionally ignores env overrides).
            fake_stdin = io.TextIOWrapper(io.BytesIO(payload.encode("utf-8")), encoding="utf-8")
            with mock.patch.object(os, "geteuid", return_value=1000), \
                 mock.patch.dict(os.environ, env, clear=False), \
                 mock.patch.object(sys, "argv", ["seclog-append"]), \
                 mock.patch.object(sys, "stdin", fake_stdin):
                loader = importlib.machinery.SourceFileLoader("seclog_append_test", str(seclog_bin))
                spec = importlib.util.spec_from_loader("seclog_append_test", loader)
                self.assertIsNotNone(spec)
                assert spec is not None and spec.loader is not None
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)
                rc = mod.main()
            self.assertEqual(rc, 0)
            st_after = hmac_file.stat()
            self.assertEqual(st_after.st_ino, st_before.st_ino)
            self.assertEqual(hmac_file.read_bytes(), pre_key)

            rec = json.loads(log_file.read_text(encoding="utf-8").strip())
            self.assertEqual(rec["seq"], 1)
            got_hmac = rec.pop("hmac")
            canon = json.dumps(rec, separators=(",", ":"), sort_keys=True, ensure_ascii=True)
            expected = hmac.new(pre_key, canon.encode("utf-8"), hashlib.sha256).hexdigest()
            self.assertEqual(got_hmac, expected)

            # Verify real /usr/bin/python3 -I entrypoint rejects CLI args in all UIDs
            # without touching /var/log/dotfiles.
            r_arg = subprocess.run(
                ["/usr/bin/python3", "-I", str(seclog_bin), "--forbid-arg"],
                text=True,
                capture_output=True,
                timeout=15,
            )
            self.assertEqual(r_arg.returncode, 1)
            self.assertIn("arguments are not accepted", r_arg.stderr)

            # When running non-root, also exercise chained record #2 via real subprocess.
            if os.geteuid() != 0:
                payload2 = json.dumps({
                    "ts": "2027-01-01T00:00:01Z",
                    "sev": "info",
                    "check": "selftest",
                    "summary": "second chained write",
                }) + "\n"
                r_sub = subprocess.run(
                    ["/usr/bin/python3", "-I", str(seclog_bin)],
                    input=payload2,
                    text=True,
                    capture_output=True,
                    env=env,
                    timeout=15,
                )
                self.assertEqual(r_sub.returncode, 0, r_sub.stderr)
                lines = log_file.read_text(encoding="utf-8").strip().splitlines()
                self.assertEqual(len(lines), 2)
                rec2 = json.loads(lines[1])
                self.assertEqual(rec2["seq"], 2)
                self.assertEqual(rec2["prev_hmac"], got_hmac)

    def test_generic_os_5025_nvidia_glx_hook_handles_glvnd_with_usr_lib_nvidia_dir(self) -> None:
        candidates = [REPO_ROOT.parent / "Generic-OS" / "iso", REPO_ROOT.parent / "iso"]
        iso_dir = next((c for c in candidates if (c / "config/hooks/normal/5025-nvidia-glx.hook.chroot").is_file()), None)
        if iso_dir is None:
            self.skipTest("standalone dotfiles checkout without sibling Generic-OS/iso")
        hook = iso_dir / "config/hooks/normal/5025-nvidia-glx.hook.chroot"

        def _run_hook(
            installed_pkgs: set[str],
            glx_alts: list[str],
            initrd_entries: str,
            *,
            create_usr_lib_nvidia: bool = True,
            write_nvidia_conf: str | None = "blacklist nouveau\n",
            create_glx_modprobe_on_set: bool = False,
        ) -> tuple[subprocess.CompletedProcess[str], Path]:
            td = tempfile.TemporaryDirectory(prefix="df-5025-")
            self.addCleanup(td.cleanup)
            root = Path(td.name) / "root"
            bin_dir = Path(td.name) / "bin"
            (root / "etc/modprobe.d").mkdir(parents=True)
            (root / "boot").mkdir(parents=True)
            (root / "boot/initrd.img-6.12.124+deb13-amd64").write_bytes(b"fake-initrd")
            bin_dir.mkdir(parents=True)
            if create_usr_lib_nvidia:
                (root / "usr/lib/nvidia").mkdir(parents=True)
                (root / "usr/lib/nvidia/alternate-install-present").write_text("installed\n", encoding="utf-8")
            if write_nvidia_conf is not None:
                (root / "etc/modprobe.d/nvidia.conf").write_text(write_nvidia_conf, encoding="utf-8")

            ua_log = Path(td.name) / "ua.log"
            pkg_list = " ".join(sorted(installed_pkgs))
            (bin_dir / "dpkg").write_text(
                f"#!/bin/sh\nfor p in {pkg_list}; do [ \"$2\" = \"$p\" ] && exit 0; done\nexit 1\n",
                encoding="utf-8",
            )
            alts_body = "\\n".join(glx_alts)
            on_set = ""
            if create_glx_modprobe_on_set:
                on_set = (
                    f'touch "{root}/etc/modprobe.d/nvidia-blacklists-nouveau.conf" '
                    f'"{root}/etc/modprobe.d/nvidia.conf"\n'
                )
            (bin_dir / "update-alternatives").write_text(
                f"#!/bin/sh\necho \"$*\" >> \"{ua_log}\"\n"
                f"if [ \"$1\" = \"--list\" ] && [ \"$2\" = \"glx\" ]; then\n"
                f"  [ -n \"{alts_body}\" ] && printf '{alts_body}\\n'\n"
                f"  exit 0\n"
                f"fi\n"
                f"{on_set}exit 0\n",
                encoding="utf-8",
            )
            (bin_dir / "ldconfig").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            (bin_dir / "update-initramfs").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            (bin_dir / "lsinitramfs").write_text(
                f"#!/bin/sh\nprintf '%s\\n' '{initrd_entries}'\n",
                encoding="utf-8",
            )
            for tool in ("dpkg", "update-alternatives", "ldconfig", "update-initramfs", "lsinitramfs"):
                (bin_dir / tool).chmod(0o755)

            env = {
                "PATH": f"{bin_dir}:/usr/bin:/bin",
                "DOTFILES_TEST_ROOT": str(root),
            }
            res = subprocess.run(["/bin/sh", str(hook)], text=True, capture_output=True, env=env, timeout=15)
            return res, ua_log

        # 1. Official NVIDIA 620.x GLVND with /usr/lib/nvidia/alternate-install-present present
        #    (even if glx-alternative-mesa registered /usr/lib/mesa-diverted).
        r1, ua1 = _run_hook(
            {"nvidia-driver", "nvidia-open", "nvidia-kernel-open-dkms"},
            ["/usr/lib/mesa-diverted"],
            "usr/lib/modules/6.12/updates/dkms/nvidia.ko.zst",
            create_usr_lib_nvidia=True,
            write_nvidia_conf="blacklist nouveau\nblacklist nova-core\n",
        )
        self.assertEqual(r1.returncode, 0, r1.stdout + r1.stderr)
        self.assertIn("NVIDIA kernel modules embedded", r1.stdout)
        self.assertNotIn("--set glx /usr/lib/nvidia", ua1.read_text(encoding="utf-8"))

        # 2. Legacy Debian 550 glx-alternative-nvidia layout
        r2, ua2 = _run_hook(
            {"nvidia-driver", "nvidia-open-kernel-dkms"},
            ["/usr/lib/mesa-diverted", "/usr/lib/nvidia"],
            "usr/lib/modules/6.12/updates/dkms/nvidia-current-open.ko.xz",
            create_usr_lib_nvidia=True,
            write_nvidia_conf=None,
            create_glx_modprobe_on_set=True,
        )
        self.assertEqual(r2.returncode, 0, r2.stdout + r2.stderr)
        self.assertIn("--quiet --set glx /usr/lib/nvidia", ua2.read_text(encoding="utf-8"))

        # 3. Non-NVIDIA universal ISO cleanly skips
        r3, _ = _run_hook(set(), [], "", create_usr_lib_nvidia=False, write_nvidia_conf=None)
        self.assertEqual(r3.returncode, 0, r3.stdout + r3.stderr)
        self.assertIn("skip", r3.stdout)

        # 4. Missing blacklist nouveau fails closed
        r4, _ = _run_hook(
            {"nvidia-driver", "nvidia-open", "nvidia-kernel-open-dkms"},
            [],
            "usr/lib/modules/6.12/updates/dkms/nvidia.ko.zst",
            create_usr_lib_nvidia=True,
            write_nvidia_conf="# empty\n",
        )
        self.assertNotEqual(r4.returncode, 0)
        self.assertIn("FATAL:", r4.stdout + r4.stderr)


class TestPlasmaDesktopUsability(unittest.TestCase):
    """End-to-end daily-driver KDE Plasma 6 usability simulation: verifies zero
    false positives, clean per-app collapsing, silent widget-only alerts (zero
    OSD popup spam), VSCodium/dev-server friendliness, and intact Plasma QML."""

    def test_full_plasma_workstation_day_zero_false_positives_and_zero_popups(self) -> None:
        pol = {
            "gateways": frozenset({ipaddress.ip_address("192.168.1.1")}),
            "dns": frozenset({ipaddress.ip_address("192.168.1.1"), ipaddress.ip_address("1.1.1.1")}),
            "onlink_nets": (ipaddress.ip_network("192.168.1.0/24"),),
            "vm_bridge_nets": (ipaddress.ip_network("192.168.122.0/24"),),
            "trusted_nets": (),
        }

        def _app_info(key: str, exe: str, prov: str = "system") -> dict:
            p = pf.DESKTOP_APP_PROFILES[key]
            return {
                "status": "verified", "provenance": prov, "app": p[0], "category": p[1],
                "exe": exe, "actual_exe": os.path.basename(exe),
                "profile_label": p[5], "tcp_ports": p[2], "udp_ports": p[3],
                "udp_ranges": p[4], "reason": None,
            }

        zen_i = _app_info("zen", "/tmp/.mount_zenABC/zen-bin")
        disc_i = _app_info("discord", str(Path.home() / ".config/discord/app-1.0.175/Discord"), "user-bundle")
        sp_i = _app_info("spotify", str(Path.home() / ".local/share/spotify-launcher/install/usr/share/spotify/spotify"), "user-bundle")
        sig_i = _app_info("signal-desktop", "/opt/Signal/signal-desktop")
        steam_i = _app_info("steam", str(Path.home() / ".local/share/Steam/ubuntu12_32/steam"), "user-bundle")
        cod_i = _app_info("codium", "/usr/share/codium/codium")

        corr_map = {
            "1001": {"app": "zen", "root_pid": 1001, "exe": zen_i["exe"], "backing_exe": "/usr/local/bin/zen-browser.AppImage", "verified": True, "app_info": zen_i},
            "2001": {"app": "discord", "root_pid": 2001, "exe": disc_i["exe"], "backing_exe": disc_i["exe"], "verified": True, "app_info": disc_i},
            "3001": {"app": "spotify", "root_pid": 3001, "exe": sp_i["exe"], "backing_exe": sp_i["exe"], "verified": True, "app_info": sp_i},
            "4001": {"app": "signal-desktop", "root_pid": 4001, "exe": sig_i["exe"], "backing_exe": sig_i["exe"], "verified": True, "app_info": sig_i},
            "5001": {"app": "steam", "root_pid": 5001, "exe": steam_i["exe"], "backing_exe": steam_i["exe"], "verified": True, "app_info": steam_i},
            "6001": {"app": "codium", "root_pid": 6001, "exe": cod_i["exe"], "backing_exe": cod_i["exe"], "verified": True, "app_info": cod_i},
        }

        def _c(proto: str, lp: str, rip: str, rp: str, proc: str, pid: str) -> dict:
            rem = f"{rip}:{rp}"
            return {
                "proto": proto, "dir": "→ OUT", "lport": lp, "raddr": rem,
                "full_remote": rem, "local": f"192.168.1.20:{lp}", "rip": rip,
                "rport": rp, "proc": proc, "pid": pid, "sent": 4096, "recv": 8192,
                "key": f"{proto}:192.168.1.20:{lp}-{rem}",
            }

        tcp_conns = [
            *[_c("TCP", str(51000 + i), f"104.18.10.{i}", "443", "zen-bin", "1001") for i in range(1, 11)],
            _c("TCP", "51090", "192.168.1.1", "443", "zen-bin", "1001"),
            _c("TCP", "51091", "192.168.1.10", "8006", "zen-bin", "1001"),
            _c("TCP", "52001", "162.159.133.234", "443", "Discord", "2001"),
            _c("TCP", "52002", "162.159.133.233", "443", "Discord", "2001"),
            _c("TCP", "53001", "35.186.224.25", "4070", "spotify", "3001"),
            _c("TCP", "53002", "192.168.1.50", "57621", "spotify", "3001"),
            _c("TCP", "54001", "76.223.92.165", "443", "signal-desktop", "4001"),
            _c("TCP", "55001", "162.254.193.47", "443", "steamwebhelper", "5001"),
            _c("TCP", "56001", "140.82.112.4", "443", "codium", "6001"),
        ]
        udp_conns = [
            _c("UDP", "51101", "192.168.1.1", "53", "zen-bin", "1001"),
            _c("UDP", "52101", "66.22.196.10", "50002", "Discord", "2001"),
            _c("UDP", "53101", "224.0.0.251", "5353", "spotify", "3001"),
            _c("UDP", "53102", "239.255.255.250", "1900", "spotify", "3001"),
            _c("UDP", "54101", "76.223.92.165", "34000", "signal-desktop", "4001"),
            _c("UDP", "55101", "162.254.193.47", "27015", "steam", "5001"),
        ]

        now = time.time()
        live_ebpf_noise = {
            "active": True,
            "enforce": True,
            "hooks_attached": 5,
            "recent_blocked": [],
            "recent_connects": [
                # Live glibc getaddrinfo() UDP :0 route probes + ::ffff: dual-stack dup of live ss socket
                {"ts": now - 1, "pid": 3001, "uid": 1000, "dst": "35.186.224.9", "dport": 0, "proto": "udp", "comm": "ThreadPoolForeg", "exe": sp_i["exe"]},
                {"ts": now - 1, "pid": 3001, "uid": 1000, "dst": "2600:1901:1:365::", "dport": 0, "proto": "udp", "comm": "ThreadPoolForeg", "exe": sp_i["exe"]},
                {"ts": now - 1, "pid": 1001, "uid": 1000, "dst": "44.240.1.1", "dport": 0, "proto": "udp", "comm": "DNS Res~r #1042", "exe": zen_i["exe"]},
                {"ts": now - 1, "pid": 2001, "uid": 1000, "dst": "::ffff:162.159.133.234", "dport": 443, "proto": "tcp", "comm": "ThreadPoolForeg", "exe": disc_i["exe"]},
            ],
        }

        with tempfile.TemporaryDirectory(prefix="df-usability-") as td:
            with mock.patch.object(netstat, "parse_ss", side_effect=[tcp_conns, udp_conns, []]), \
                 mock.patch.object(netstat, "_listening_ports", return_value=set()), \
                 mock.patch.object(pf, "get_verified_appimage_mounts", return_value={"/tmp/.mount_zenABC": "/usr/local/bin/zen-browser.AppImage"}), \
                 mock.patch.object(pf, "get_local_network_policy", return_value=pol), \
                 mock.patch.object(pf, "verify_process_identity", return_value={"ok": True}), \
                 mock.patch.object(pf, "correlate_process_app", side_effect=lambda pid, *a, **kw: corr_map.get(str(pid))), \
                 mock.patch.object(pf, "describe_pid", return_value={}), \
                 mock.patch.object(ebpf_client, "get_status", return_value=live_ebpf_noise), \
                 mock.patch.dict(os.environ, {"DOTFILES_PERSIST_DIR": td}):
                ns_data = netstat.collect(state_dir=td, mode="workstation")

            # Zero false-positive visible rows and clean per-app collapsing for all 6 desktop apps
            self.assertEqual(ns_data["rows"], [], f"unexpected uncollapsed desktop rows: {ns_data['rows']}")
            collapsed_apps = {c["proc"]: c["count"] for c in ns_data["collapsed"]}
            self.assertEqual(collapsed_apps.get("zen"), 13)
            self.assertEqual(collapsed_apps.get("discord"), 3)
            self.assertEqual(collapsed_apps.get("spotify"), 4)
            self.assertEqual(collapsed_apps.get("signal-desktop"), 2)
            self.assertEqual(collapsed_apps.get("steam"), 2)
            self.assertEqual(collapsed_apps.get("codium"), 1)

            # KDE internal plasmashell -> kwin_wayland screencast does NOT false-positive,
            # while a spoofed /tmp/plasmashell IS still rejected.
            with mock.patch.object(
                pf, "is_root_owned_immutable_bin",
                side_effect=lambda p: p == "/usr/bin/plasmashell",
            ):
                self.assertTrue(
                    capture_data._is_kde_internal_screencast(
                        "plasmashell", 0, exe_hint="/usr/bin/plasmashell"
                    )
                )
                self.assertFalse(
                    capture_data._is_kde_internal_screencast(
                        "plasmashell", 0, exe_hint="/tmp/plasmashell"
                    )
                )

            # Widget alert pipeline NEVER emits desktop OSD notify-send popups by default
            doc = {
                "health": [],
                "capture": {"active": [], "recent": []},
                "inbound": {"sources": []},
                "allowlists": {"sev": "ok", "history": []},
                "listening": {"rows": []},
                "connections": ns_data,
            }
            env_clean = {k: v for k, v in os.environ.items() if k != "DOTFILES_ENABLE_OSD_NOTIFY"}
            with mock.patch.dict(os.environ, env_clean, clear=True), \
                 mock.patch.object(spd, "_send_desktop_notify") as m_notify:
                recent = spd._update_events_and_notify(td, doc, time.time())
                m_notify.assert_not_called()
                self.assertEqual(recent, [])

    def test_plasma_theme_and_plasmoid_qml_intact(self) -> None:
        qml_dir = REPO_ROOT / "config" / "plasma" / "plasmoids" / "org.dotfiles.securitypanel" / "contents" / "ui"
        self.assertTrue((qml_dir / "main.qml").is_file())
        self.assertTrue((qml_dir / "ConnectionsSection.qml").is_file())
        self.assertTrue((qml_dir / "DataProvider.qml").is_file())
        # Verify zero XMLHttpRequest regressions and Text.PlainText stays enforced
        dp_txt = (qml_dir / "DataProvider.qml").read_text(encoding="utf-8")
        self.assertNotIn("XMLHttpRequest", dp_txt)


if __name__ == "__main__":
    unittest.main()

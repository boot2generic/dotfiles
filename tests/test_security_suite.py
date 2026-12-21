#!/usr/bin/env python3
"""
tests/test_security_suite.py — Security & telemetry regression suite for dotfiles.

Compatible with BOTH `pytest -v tests/` (GitHub Actions CI) AND
`/usr/bin/python3 -I -B -X pycache_prefix=/dev/null/no-pyc -m unittest discover -s tests -v`
(zero-dependency local execution on Debian 13).
"""
from __future__ import annotations

import importlib.machinery
import importlib.util
import ipaddress
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
sys.pycache_prefix = "/dev/null/no-pyc"

REPO_ROOT = Path(__file__).resolve().parent.parent
CONKY_DIR = REPO_ROOT / "config" / "conky"
SYS_LIB_DIR = REPO_ROOT / "config" / "system" / "usr" / "local" / "lib" / "dotfiles"

if str(CONKY_DIR) not in sys.path:
    sys.path.insert(0, str(CONKY_DIR))

import ebpf_client  # noqa: E402
import health  # noqa: E402
import proc_forensics as pf  # noqa: E402
import seclog  # noqa: E402
import threat_intel as ti  # noqa: E402


def _load_script_module(name: str, path: Path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestProcForensicsProvenance(unittest.TestCase):
    def test_root_immutable_binary_checks(self) -> None:
        self.assertTrue(pf.is_root_owned_immutable_bin("/usr/bin/python3"))
        self.assertFalse(pf.is_root_owned_immutable_bin("/tmp/nonexistent-binary-xyz"))
        self.assertIn("/usr/share/", pf.TRUSTED_SYSTEM_PREFIXES)
        self.assertTrue(pf._group_write_safe_for_root(0, "/usr/share/discord", 0o40775))
        self.assertFalse(pf._group_write_safe_for_root(1000, "/usr/share/discord", 0o40775))
        self.assertFalse(pf._group_write_safe_for_root(0, "/usr/share/discord", 0o40777))

    def test_flatpak_negative_outside_container(self) -> None:
        self.assertFalse(pf._is_verified_flatpak_exe(os.getpid(), "/app/extra/discord/Discord"))

    def test_appimage_fd_reference_binding(self) -> None:
        self.assertTrue(
            pf._tokens_reference_appimage(
                ["squashfuse", "/proc/self/fd/4", "/tmp/.mount_zen"],
                "/usr/local/bin/zen-browser.AppImage",
                {3, 4},
                147726,
            )
        )
        self.assertFalse(
            pf._tokens_reference_appimage(
                ["squashfuse", "/proc/self/fd/9", "/tmp/.mount_zen"],
                "/usr/local/bin/zen-browser.AppImage",
                {3, 4},
                147726,
            )
        )

    def test_anti_masquerading_detection(self) -> None:
        r_kt = pf.verify_process_identity(
            None,
            _test_proc={"comm": "[kworker/0:1]", "argv": ["[kworker/0:1]"], "exe": "/tmp/x", "is_verified_exe": False},
        )
        self.assertEqual(r_kt["badge"], "[SPOOF:KTHREAD!]")

        r_fake = pf.verify_process_identity(
            None,
            _test_proc={"comm": "zen", "argv": ["zen"], "exe": "/usr/bin/python3.13", "is_verified_exe": True},
        )
        self.assertEqual(r_fake["badge"], "[FAKE!]")

        r_spoof = pf.verify_process_identity(
            None,
            _test_proc={"comm": "sshd", "argv": ["/usr/sbin/sshd"], "exe": "/tmp/implant", "is_verified_exe": False},
        )
        self.assertEqual(r_spoof["badge"], "[SPOOF!]")

        r_argv = pf.verify_process_identity(
            None,
            _test_proc={
                "comm": "python3",
                "argv": ["/usr/bin/curl"],
                "exe": "/usr/bin/python3.13",
                "is_verified_exe": True,
                "argv0_is_other_elf": True,
            },
        )
        self.assertEqual(r_argv["badge"], "[SPOOF!]")

        r_ok = pf.verify_process_identity(
            None,
            _test_proc={"comm": "zen", "argv": ["/tmp/.mount_zen/zen"], "exe": "/tmp/.mount_zen/zen", "is_verified_exe": True},
        )
        self.assertTrue(r_ok["ok"])

    def test_desktop_app_envelope_and_lan_rules(self) -> None:
        pol = {
            "gateways": frozenset({ipaddress.ip_address("192.168.1.1")}),
            "dns": frozenset({ipaddress.ip_address("192.168.1.1")}),
            "onlink_nets": (ipaddress.ip_network("192.168.1.0/24"),),
            "vm_bridge_nets": (ipaddress.ip_network("192.168.122.0/24"),),
            "trusted_nets": (ipaddress.ip_network("10.99.88.0/24"),),
        }
        zen_prof = pf.DESKTOP_APP_PROFILES["zen"]
        zen = {
            "status": "verified",
            "app": zen_prof[0],
            "category": zen_prof[1],
            "profile_label": zen_prof[5],
            "tcp_ports": zen_prof[2],
            "udp_ports": zen_prof[3],
            "udp_ranges": zen_prof[4],
        }
        # Expected local web / DNS / gateway traffic folds cleanly
        self.assertEqual(pf.evaluate_app_conn(zen, "TCP", "→ OUT", "443", False, True, rip="192.168.1.1", local_policy=pol), (True, None, None))
        self.assertEqual(pf.evaluate_app_conn(zen, "TCP", "→ OUT", "53", False, True, rip="192.168.1.1", local_policy=pol), (True, None, None))
        self.assertEqual(pf.evaluate_app_conn(zen, "TCP", "→ OUT", "8006", False, True, rip="192.168.1.10", local_policy=pol), (True, None, None))
        self.assertEqual(pf.evaluate_app_conn(zen, "TCP", "→ OUT", "8443", True, False, rip="93.184.216.34", local_policy=pol), (True, None, None))
        self.assertEqual(pf.evaluate_app_conn(zen, "UDP", "→ OUT", "51234", True, False, rip="93.184.216.34", local_policy=pol), (True, None, None))

        # Pivot, unknown LAN, suspicious port, and unverified/hijacked apps ALWAYS break out
        self.assertEqual(pf.evaluate_app_conn(zen, "TCP", "→ OUT", "445", False, True, rip="192.168.1.50", local_policy=pol)[:2], (False, "[PIVOT!]"))
        self.assertEqual(pf.evaluate_app_conn(zen, "TCP", "→ OUT", "22", False, True, rip="192.168.1.25", local_policy=pol)[:2], (False, "[PIVOT!]"))
        self.assertEqual(pf.evaluate_app_conn(zen, "TCP", "→ OUT", "443", False, True, rip="10.50.60.70", local_policy=pol)[:2], (False, "[LAN?]"))
        self.assertEqual(pf.evaluate_app_conn(zen, "TCP", "→ OUT", "4444", True, False, rip="93.184.216.34", local_policy=pol)[:2], (False, "[PORT!:4444]"))
        self.assertEqual(
            pf.evaluate_app_conn({"status": "unverified", "app": "discord", "exe": "/tmp/Discord"}, "TCP", "→ OUT", "443", True, False)[:2],
            (False, "[UNVERIFIED!]"),
        )
        self.assertEqual(
            pf.evaluate_app_conn({"status": "hijacked", "app": "discord", "exe": "/opt/Discord/Discord", "reason": "ELECTRON_RUN_AS_NODE"}, "TCP", "→ OUT", "443", True, False)[:2],
            (False, "[HIJACK!]"),
        )


class TestThreatIntelAntiPoisoning(unittest.TestCase):
    def test_validate_network_rejects_private_and_broad(self) -> None:
        self.assertFalse(ti.validate_network(ipaddress.ip_network("0.0.0.0/0"), allow_doc=False))
        self.assertFalse(ti.validate_network(ipaddress.ip_network("192.168.0.0/16"), allow_doc=False))
        self.assertFalse(ti.validate_network(ipaddress.ip_network("10.0.0.0/8"), allow_doc=False))
        self.assertFalse(ti.validate_network(ipaddress.ip_network("127.0.0.1/32"), allow_doc=False))
        self.assertTrue(ti.validate_network(ipaddress.ip_network("162.243.103.246/32"), allow_doc=False))

    def test_compile_index_protects_core_dns(self) -> None:
        idx = ti.compile_index_dict(
            {"feodo": [ipaddress.ip_network("1.1.1.1/32"), ipaddress.ip_network("162.243.103.246/32")]},
            feeds_ok=1,
            feeds_total=1,
        )
        self.assertNotIn("1.1.1.1", idx["exact"])
        self.assertIn("162.243.103.246", idx["exact"])


class TestFirstPartyEbpfGuard(unittest.TestCase):
    def test_ebpf_guard_c_compiles_and_passes_selftest(self) -> None:
        gcc = shutil.which("gcc")
        self.assertIsNotNone(gcc, "gcc must be installed to compile dotfiles-ebpf-guard.c")
        src = SYS_LIB_DIR / "dotfiles-ebpf-guard.c"
        self.assertTrue(src.is_file())
        with tempfile.TemporaryDirectory(prefix="dotfiles-ebpf-test-") as td:
            out_bin = Path(td) / "dotfiles-ebpf-guard"
            r_cc = subprocess.run(
                [
                    gcc, "-O2", "-Wall", "-Wextra", "-Werror",
                    "-fPIE", "-pie", "-Wl,-z,relro,-z,now",
                    str(src), "-o", str(out_bin),
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=30,
            )
            self.assertEqual(r_cc.returncode, 0, f"gcc failed: {r_cc.stderr}")
            r_st = subprocess.run(
                [str(out_bin), "--selftest"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=15,
            )
            self.assertEqual(r_st.returncode, 0, f"--selftest failed: {r_st.stderr}")
            self.assertIn("selftest OK", r_st.stdout)
            self.assertIn("TAMPER_SNIFF", r_st.stderr)

    def test_health_check_ebpf_guard_verdicts(self) -> None:
        now = int(time.time())
        r_ok = health.check_ebpf_guard(
            ebpf_override={
                "active": True, "enforce": True, "hooks_attached": 3,
                "ioc_v4": 420, "ioc_v6": 12, "connects_total": 100,
                "execs_total": 50, "blocked_total": 0, "sniff_total": 0,
                "recent_blocked": [], "recent_susp_execs": [], "sniff_attempts": [],
            }
        )
        self.assertEqual(r_ok["_status"], health.OK)
        self.assertIn("enforcing", r_ok["text"])

        r_sniff = health.check_ebpf_guard(
            ebpf_override={
                "active": True, "enforce": True, "hooks_attached": 3,
                "sniff_attempts": [{"ts": now, "pid": 9999, "uid": 1000, "comm": "socat", "exe": "/usr/bin/socat", "reason": "non-python owner peer blocked"}],
                "recent_blocked": [], "recent_susp_execs": [],
            }
        )
        self.assertEqual(r_sniff["_status"], health.BAD)
        self.assertIn("SNIFF ATTEMPT", r_sniff["text"])

        r_blk = health.check_ebpf_guard(
            ebpf_override={
                "active": True, "enforce": True, "hooks_attached": 3,
                "sniff_attempts": [], "recent_susp_execs": [],
                "recent_blocked": [{"ts": now, "pid": 4242, "uid": 1000, "dst": "162.243.103.246", "dport": 443, "proto": "tcp", "comm": "curl", "exe": "/usr/bin/curl"}],
            }
        )
        self.assertEqual(r_blk["_status"], health.BAD)
        self.assertIn("BLOCKED C2", r_blk["text"])

        r_exec = health.check_ebpf_guard(
            ebpf_override={
                "active": True, "enforce": True, "hooks_attached": 3,
                "sniff_attempts": [], "recent_blocked": [],
                "recent_susp_execs": [{"ts": now, "pid": 5151, "uid": 1000, "comm": "dropper", "exe": "/dev/shm/dropper"}],
            }
        )
        self.assertEqual(r_exec["_status"], health.BAD)
        self.assertIn("ephemeral tmp exec", r_exec["text"])

    def test_ebpf_client_graceful_on_missing_socket(self) -> None:
        self.assertIsNone(ebpf_client.query_socket("/tmp/nonexistent-dotfiles-ebpf.sock"))


class TestSanitizationAndRootDelegation(unittest.TestCase):
    def test_conky_and_terminal_sanitization(self) -> None:
        self.assertEqual(pf.conky_escape("${exec pwn}\n#comment"), "$${exec pwn} \\#comment")
        cleaned = seclog._sanitize_term("safe\x1b[31mred\x1b]0;title\x07ok")
        self.assertNotIn("\x1b", cleaned)
        self.assertIn("safe", cleaned)

    def test_net_defense_probe_rejects_unprivileged_proc_forensics(self) -> None:
        ndp = _load_script_module("net_defense_probe_test", SYS_LIB_DIR / "net-defense-probe")
        with tempfile.TemporaryDirectory(prefix="dotfiles-ndp-test-") as td:
            fake_pf = Path(td) / "proc_forensics.py"
            fake_pf.write_text("POISONED = True\n", encoding="utf-8")
            # Must refuse loading user-owned file
            self.assertIsNone(ndp._load_verified_root_proc_forensics(str(fake_pf)))
        # Ensure root-dir chain check rejects /tmp (world-writable sticky dir)
        self.assertFalse(ndp._is_root_dir_chain_safe("/tmp"))


if __name__ == "__main__":
    unittest.main()

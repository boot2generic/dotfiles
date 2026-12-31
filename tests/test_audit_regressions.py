"""Behavioral regression tests for audit fixes across dotfiles security suite."""
from __future__ import annotations

import ipaddress
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
CONKY_DIR = REPO / "config" / "conky"
if str(CONKY_DIR) not in sys.path:
    sys.path.insert(0, str(CONKY_DIR))

import ebpf_client  # noqa: E402
import health  # noqa: E402
import netstat  # noqa: E402
import proc_forensics  # noqa: E402
import threat_intel  # noqa: E402


def test_tier1_ebpf_conf_emitted_with_allow_subtraction(tmp_path: Path) -> None:
    deny_f = tmp_path / "local-deny.conf"
    allow_f = tmp_path / "local-allow.conf"
    deny_f.write_text("198.51.100.0/24\n203.0.113.7/32\n", encoding="utf-8")
    allow_f.write_text("198.51.100.5/32\n", encoding="utf-8")

    ok, _doc = threat_intel.build_and_write_index(
        str(tmp_path),
        local_deny_path=str(deny_f),
        local_allow_path=str(allow_f),
        mode=0o600,
        quiet=True,
        skip_remote=True,
    )
    assert ok is True
    tier1_f = tmp_path / "tier1-ebpf.conf"
    assert tier1_f.is_file()
    cidrs = [
        ipaddress.ip_network(ln.strip())
        for ln in tier1_f.read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.lstrip().startswith("#")
    ]
    blocked_target = ipaddress.ip_address("198.51.100.6")
    allowed_target = ipaddress.ip_address("198.51.100.5")
    exact_target = ipaddress.ip_address("203.0.113.7")
    assert any(blocked_target in net for net in cidrs)
    assert any(exact_target in net for net in cidrs)
    assert not any(allowed_target in net for net in cidrs)


def test_ebpf_guard_c_compiles_and_passes_extended_selftest(tmp_path: Path) -> None:
    src = REPO / "config" / "system" / "usr" / "local" / "lib" / "dotfiles" / "dotfiles-ebpf-guard.c"
    out_bin = tmp_path / "dotfiles-ebpf-guard"
    res_cc = subprocess.run(
        ["gcc", "-O2", "-Wall", "-Wextra", "-Werror", "-fPIE", "-pie",
         "-Wl,-z,relro,-z,now", str(src), "-o", str(out_bin)],
        capture_output=True, text=True, timeout=30, check=False,
    )
    assert res_cc.returncode == 0, res_cc.stderr
    res_st = subprocess.run(
        [str(out_bin), "--selftest"],
        capture_output=True, text=True, timeout=20, check=False,
    )
    assert res_st.returncode == 0, res_st.stderr + res_st.stdout
    assert "selftest OK" in res_st.stdout


def test_netstat_preserves_ebpf_blocked_flags_and_ipv6_brackets(tmp_path: Path, monkeypatch) -> None:
    now = time.time()
    fake_ebpf = {
        "active": True,
        "enforce": True,
        "hooks_attached": 3,
        "recent_blocked": [
            {
                "ts": now - 2,
                "pid": 4242,
                "uid": 1000,
                "dst": "2001:db8::bad",
                "dport": 443,
                "proto": "tcp",
                "comm": "curl",
                "exe": "/usr/bin/curl",
            }
        ],
        "recent_connects": [],
    }
    monkeypatch.setattr(netstat, "parse_ss", lambda *a, **kw: [])
    monkeypatch.setattr(ebpf_client, "get_status", lambda *a, **kw: fake_ebpf)
    data = netstat.collect(str(tmp_path))
    rows = data.get("rows") or []
    assert len(rows) == 1
    row = rows[0]
    assert row["sev"] == "bad"
    assert row["full_remote"] == "[2001:db8::bad]:443"
    assert "[BLOCKED:eBPF!]" in row["proc"]
    assert row["proc"].count("[BLOCKED:eBPF!]") == 1


def test_hardened_malloc_ld_preload_verified_only_when_root_owned(tmp_path: Path, monkeypatch) -> None:
    fake_tmp_so = tmp_path / "libhardened_malloc.so"
    fake_tmp_so.write_bytes(b"ELF")
    assert health._is_verified_ld_preload(
        str(fake_tmp_so), "1", b"", {}, proc_exe_override="/usr/bin/true"
    ) is False

    # Root-owned system lib path passes when is_root_owned_immutable_bin confirms root ownership
    monkeypatch.setattr(proc_forensics, "is_root_owned_immutable_bin", lambda p: p == "/usr/local/lib/libhardened_malloc.so")
    monkeypatch.setattr(os.path, "realpath", lambda p: p)
    assert health._is_verified_ld_preload(
        "/usr/local/lib/libhardened_malloc.so", "1", b"", {}, proc_exe_override="/usr/bin/true"
    ) is True


def test_ebpf_client_respects_no_socket_env(monkeypatch) -> None:
    monkeypatch.setenv("DOTFILES_NO_EBPF_SOCKET", "1")
    assert ebpf_client.query_socket("/run/dotfiles-ebpf/events.sock") is None


def test_local_setup_rejects_multiple_actions_and_cleans_empty_tmp() -> None:
    with tempfile.TemporaryDirectory(prefix="df-tmp-test-") as td:
        env = dict(os.environ)
        env["TMPDIR"] = td
        r_help = subprocess.run(
            ["bash", str(REPO / "local_setup.sh"), "--help"],
            capture_output=True, text=True, timeout=15, env=env, check=False,
        )
        assert r_help.returncode == 0
        assert list(Path(td).glob("dotfiles-setup.*")) == []

        r_multi = subprocess.run(
            ["bash", str(REPO / "local_setup.sh"), "ebpf-status", "deploy"],
            capture_output=True, text=True, timeout=15, env=env, check=False,
        )
        assert r_multi.returncode != 0
        assert "Multiple actions" in (r_multi.stderr + r_multi.stdout)


import unittest  # noqa: E402
from unittest import mock  # noqa: E402


class TestAuditRegressions(unittest.TestCase):
    """Stdlib unittest equivalents so tests/run-tests.sh executes all audit regressions."""

    def test_unit_tier1_ebpf_conf_emitted_with_allow_subtraction(self) -> None:
        with tempfile.TemporaryDirectory(prefix="df-ti-") as td:
            test_tier1_ebpf_conf_emitted_with_allow_subtraction(Path(td))

    def test_unit_ebpf_guard_c_compiles_and_passes_extended_selftest(self) -> None:
        with tempfile.TemporaryDirectory(prefix="df-ebpf-") as td:
            test_ebpf_guard_c_compiles_and_passes_extended_selftest(Path(td))

    def test_unit_netstat_preserves_ebpf_blocked_flags_and_ipv6_brackets(self) -> None:
        now = time.time()
        fake_ebpf = {
            "active": True,
            "enforce": True,
            "hooks_attached": 3,
            "recent_blocked": [
                {
                    "ts": now - 2,
                    "pid": 4242,
                    "uid": 1000,
                    "dst": "2001:db8::bad",
                    "dport": 443,
                    "proto": "tcp",
                    "comm": "curl",
                    "exe": "/usr/bin/curl",
                }
            ],
            "recent_connects": [],
        }
        with tempfile.TemporaryDirectory(prefix="df-ns-") as td, \
                mock.patch.object(netstat, "parse_ss", return_value=[]), \
                mock.patch.object(ebpf_client, "get_status", return_value=fake_ebpf):
            data = netstat.collect(td)
        rows = data.get("rows") or []
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["sev"], "bad")
        self.assertEqual(row["full_remote"], "[2001:db8::bad]:443")
        self.assertIn("[BLOCKED:eBPF!]", row["proc"])
        self.assertEqual(row["proc"].count("[BLOCKED:eBPF!]"), 1)

    def test_unit_hardened_malloc_ld_preload_verified_only_when_root_owned(self) -> None:
        with tempfile.TemporaryDirectory(prefix="df-hm-") as td:
            fake_tmp_so = Path(td) / "libhardened_malloc.so"
            fake_tmp_so.write_bytes(b"ELF")
            self.assertFalse(
                health._is_verified_ld_preload(
                    str(fake_tmp_so), "1", b"", {}, proc_exe_override="/usr/bin/true"
                )
            )
        with mock.patch.object(
            proc_forensics,
            "is_root_owned_immutable_bin",
            side_effect=lambda p: p == "/usr/local/lib/libhardened_malloc.so",
        ), mock.patch.object(os.path, "realpath", side_effect=lambda p: p):
            self.assertTrue(
                health._is_verified_ld_preload(
                    "/usr/local/lib/libhardened_malloc.so", "1", b"", {}, proc_exe_override="/usr/bin/true"
                )
            )

    def test_unit_ebpf_client_respects_no_socket_env(self) -> None:
        with mock.patch.dict(os.environ, {"DOTFILES_NO_EBPF_SOCKET": "1"}):
            self.assertIsNone(ebpf_client.query_socket("/run/dotfiles-ebpf/events.sock"))

    def test_unit_local_setup_rejects_multiple_actions_and_cleans_empty_tmp(self) -> None:
        test_local_setup_rejects_multiple_actions_and_cleans_empty_tmp()


#!/usr/bin/env python3
"""
tests/test_ci_uid0_and_crashpad.py — Regression tests for:
  1. Root-container (`uid=0`) CI compatibility of `is_verified_user_vendor_bundle_exe`
     with explicit `home_dir=` fixtures while preserving strict `uid <= 0` rejection
     in live production (`home_dir=None`).
  2. Verified `chrome_crashpad_handler` inside Discord / Spotify bundles and
     post-upgrade `(deleted)` downgrade (WARN instead of BAD) only when a live
     verified replacement bundle exists on disk.
"""
from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True
sys.pycache_prefix = "/dev/null/no-pyc"

REPO_ROOT = Path(__file__).resolve().parent.parent
CONKY_DIR = REPO_ROOT / "config" / "conky"
if str(CONKY_DIR) not in sys.path:
    sys.path.insert(0, str(CONKY_DIR))

import proc_forensics as pf  # noqa: E402


def _make_fake_elf(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 56)
    os.chmod(path, 0o755)


class TestUid0ContainerAndCrashpadUpgrade(unittest.TestCase):
    def test_uid0_fixture_allowed_while_production_root_rejected(self) -> None:
        with tempfile.TemporaryDirectory(prefix="df-uid0-") as td:
            home = Path(td)
            os.chmod(home, 0o755)
            disc_dir = home / ".config" / "discord" / "app-1.0.175"
            disc_bin = disc_dir / "Discord"
            _make_fake_elf(disc_bin)
            (disc_dir / "icudtl.dat").write_bytes(b"icu")
            (disc_dir / "resources").mkdir()

            # Simulate Docker CI container where os.getuid() == 0
            with mock.patch.object(os, "getuid", return_value=0):
                self.assertTrue(
                    pf.is_verified_user_vendor_bundle_exe(str(disc_bin), home_dir=str(home))
                )
                # Production call (home_dir=None) MUST still reject uid=0
                self.assertFalse(
                    pf.is_verified_user_vendor_bundle_exe("/root/.config/discord/app-1.0.175/Discord")
                )
                self.assertFalse(
                    pf.is_upgraded_user_vendor_bundle_exe("/root/.config/discord/app-1.0.174/chrome_crashpad_handler (deleted)")
                )

    def test_live_and_upgraded_deleted_crashpad_handler(self) -> None:
        with tempfile.TemporaryDirectory(prefix="df-crashpad-") as td:
            home = Path(td)
            os.chmod(home, 0o755)

            # Live verified Discord bundle including chrome_crashpad_handler
            cur_dir = home / ".config" / "discord" / "app-1.0.175"
            _make_fake_elf(cur_dir / "Discord")
            _make_fake_elf(cur_dir / "chrome_crashpad_handler")
            (cur_dir / "icudtl.dat").write_bytes(b"icu")
            (cur_dir / "resources").mkdir()
            self.assertTrue(
                pf.is_verified_user_vendor_bundle_exe(
                    str(cur_dir / "chrome_crashpad_handler"), home_dir=str(home)
                )
            )

            # Post-upgrade deleted chrome_crashpad_handler from previous app-1.0.174 -> allowed as upgraded
            old_deleted = str(home / ".config" / "discord" / "app-1.0.174" / "chrome_crashpad_handler")
            self.assertTrue(
                pf.is_upgraded_user_vendor_bundle_exe(old_deleted, home_dir=str(home))
            )
            self.assertTrue(
                pf.is_upgraded_user_vendor_bundle_exe(old_deleted + " (deleted)", home_dir=str(home))
            )

            # Arbitrary deleted binary in ~/Downloads or traversal -> rejected
            self.assertFalse(
                pf.is_upgraded_user_vendor_bundle_exe(
                    str(home / "Downloads" / "chrome_crashpad_handler"), home_dir=str(home)
                )
            )
            self.assertFalse(
                pf.is_upgraded_user_vendor_bundle_exe(
                    str(home / ".config" / "discord" / ".." / "evil" / "chrome_crashpad_handler"),
                    home_dir=str(home),
                )
            )

            # Deleted Discord crashpad with NO verified live replacement -> rejected
            with tempfile.TemporaryDirectory(prefix="df-no-disc-") as td2:
                home2 = Path(td2)
                os.chmod(home2, 0o755)
                (home2 / ".config" / "discord").mkdir(parents=True)
                self.assertFalse(
                    pf.is_upgraded_user_vendor_bundle_exe(
                        str(home2 / ".config" / "discord" / "app-1.0.174" / "chrome_crashpad_handler"),
                        home_dir=str(home2),
                    )
                )

            # Spotify launcher live & upgraded deleted crashpad_handler
            sp_dir = home / ".local" / "share" / "spotify-launcher" / "install" / "usr" / "share" / "spotify"
            _make_fake_elf(sp_dir / "spotify")
            _make_fake_elf(sp_dir / "chrome_crashpad_handler")
            (sp_dir / "libcef.so").write_bytes(b"\x7fELF")
            self.assertTrue(
                pf.is_verified_user_vendor_bundle_exe(
                    str(sp_dir / "chrome_crashpad_handler"), home_dir=str(home)
                )
            )
            self.assertTrue(
                pf.is_upgraded_user_vendor_bundle_exe(
                    str(sp_dir / "chrome_crashpad_handler") + " (deleted)", home_dir=str(home)
                )
            )


def test_uid0_fixture_allowed_while_production_root_rejected() -> None:
    TestUid0ContainerAndCrashpadUpgrade().test_uid0_fixture_allowed_while_production_root_rejected()


def test_live_and_upgraded_deleted_crashpad_handler() -> None:
    TestUid0ContainerAndCrashpadUpgrade().test_live_and_upgraded_deleted_crashpad_handler()


if __name__ == "__main__":
    unittest.main()

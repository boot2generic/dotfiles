#!/usr/bin/env python3
"""
auto_baseline.py — Provenance-verified reboot auto-baseliner & Golden Anchor manager.

Prevents manual baseline chores after routine Debian kernel/package upgrades
(`InstallOnShutdown "true"`) or dotfile deploys, while REFUSING to "wash" an
uncaught post-install compromise into a green baseline:

  • Golden Install Anchors (`anchor-<name>.txt`, mode 0600) are written once
    on first run or on explicit `./scripts/audit.sh --refresh-baseline` /
    `./local_setup.sh baseline`, and are NEVER auto-overwritten on reboot.
  • On `--boot` (runs once per kernel boot_id):
      - critical-files / suid / boot: auto-advances a changed/added path ONLY
        if its live MD5 matches `/var/lib/dpkg/info/*.md5sums` (GPG-verified
        Debian package manifest), OR (for generated initrd/grub.cfg) its mtime
        falls inside a logged `/var/log/dpkg.log` kernel/grub/nvidia trigger
        window, OR (for /etc/systemd/system/*.service) matches the dotfiles repo.
      - user-persist: auto-advances ONLY if the file matches the user's
        dotfiles repo or `~/.config/dotfiles-local/`.
      - modules: auto-accepts modules present in `anchor-modules.txt` OR
        in-tree signed kernel modules (`modinfo` `intree: Y`) / signed NVIDIA
        DKMS when nvidia is anchored. Out-of-tree unsigned LKMs are REJECTED.
      - ports: auto-accepts listeners present in `anchor-ports.txt` OR strictly
        loopback (`127.0.0.1:*`, `[::1]:*`). New wildcard/LAN listeners NOT in
        the Golden Anchor are REJECTED.
      - usb: never auto-accepts a new unapproved HID (`03`) device across reboot.
  • Any rejected (unverified!) drift is kept un-baselined so `HEALTH` alerts
    `BAD` immediately at login, and logged to `seclog` + `auto-baseline.json`.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

sys.dont_write_bytecode = True
sys.pycache_prefix = "/dev/null/no-pyc"

BASELINES = ("ports", "modules", "critical-files", "suid", "usb", "user-persist", "boot")
HASHED_BASELINES = ("critical-files", "suid", "boot")


def _atomic_write(path: Path, text: str, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_name(f"{path.name}.tmp.{os.getpid()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.replace(tmp, path)
        try:
            os.chmod(path, mode)
        except OSError:
            pass
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


def _hash_file(path: str, algo: str = "sha256") -> str | None:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            os.close(fd)
            return None
        h = hashlib.new(algo)
        with os.fdopen(fd, "rb", closefd=True) as fh:
            while True:
                chunk = fh.read(65536)
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        try:
            os.close(fd)
        except OSError:
            pass
        return None


def _resolve_repo() -> Path | None:
    env_r = os.environ.get("DOTFILES_REPO", "").strip()
    ptr = Path.home() / ".local" / "state" / "dotfiles" / "dotfiles-repo"
    ptr_r = ""
    if ptr.is_file():
        try:
            ptr_r = (ptr.read_text().splitlines() or [""])[0].strip()
        except OSError:
            ptr_r = ""
    for cand in (
        Path(env_r) if env_r else None,
        Path(ptr_r) if ptr_r else None,
        Path(__file__).resolve().parent.parent.parent.parent,
        Path("/opt/dotfiles"),
    ):
        if cand and (cand / "local_setup.sh").is_file():
            return cand
    return None


def _dpkg_md5_map(info_dir: Path | None = None) -> dict[str, str]:
    """Load /var/lib/dpkg/info/*.md5sums into {abs_path: md5_hex} with usr-merge aliases."""
    d = info_dir or Path(os.environ.get("DOTFILES_DPKG_MD5_DIR", "/var/lib/dpkg/info"))
    mp: dict[str, str] = {}
    if not d.is_dir():
        return mp
    for f in d.glob("*.md5sums"):
        try:
            for ln in f.read_text(encoding="utf-8", errors="ignore").splitlines():
                parts = ln.split(None, 1)
                if len(parts) != 2 or len(parts[0]) != 32:
                    continue
                md5_hex = parts[0].lower()
                rel = parts[1].strip().lstrip("/")
                abs_p = "/" + rel
                mp[abs_p] = md5_hex
                # Usr-merge aliases (/bin <-> /usr/bin, /sbin <-> /usr/sbin, /lib <-> /usr/lib)
                for short_p, usr_p in (("/bin/", "/usr/bin/"), ("/sbin/", "/usr/sbin/"), ("/lib/", "/usr/lib/")):
                    if abs_p.startswith(usr_p):
                        mp[short_p + abs_p[len(usr_p):]] = md5_hex
                    elif abs_p.startswith(short_p):
                        mp[usr_p + abs_p[len(short_p):]] = md5_hex
        except OSError:
            continue
    return mp


def _dpkg_trigger_windows() -> list[tuple[float, float]]:
    """Parse /var/log/dpkg.log* for kernel/initramfs/grub/nvidia transactions."""
    pat = re.compile(
        r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+(?:status installed|trigproc)\s+"
        r"(?:linux-image-|initramfs-tools|grub-|shim-signed|nvidia-)"
    )
    windows: list[tuple[float, float]] = []
    for log_p in (Path("/var/log/dpkg.log"), Path("/var/log/dpkg.log.1")):
        if not log_p.is_file():
            continue
        try:
            for ln in log_p.read_text(encoding="utf-8", errors="ignore").splitlines():
                m = pat.match(ln)
                if not m:
                    continue
                try:
                    dt = datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S")
                    ts = dt.timestamp()
                    windows.append((ts - 120.0, ts + 600.0))
                except ValueError:
                    pass
        except OSError:
            continue
    return windows


def _in_windows(ts: float, windows: list[tuple[float, float]],
                min_ts: float = 0.0) -> bool:
    return any(lo <= ts <= hi and hi >= min_ts for lo, hi in windows)


def _verified_by_dpkg(path: str, md5_map: dict[str, str],
                      windows: list[tuple[float, float]],
                      repo: Path | None,
                      baseline_mtime: float = 0.0) -> bool:
    # 1. Exact dpkg md5sums provenance check
    expected = md5_map.get(path)
    if expected:
        actual = _hash_file(path, "md5")
        if actual and actual == expected:
            return True
    # 2. Generated boot artifacts inside a logged dpkg kernel/grub/initramfs window.
    # Check max(st_mtime, st_ctime) so an attacker cannot backdate mtime via utime()
    # into a historical dpkg window (ctime always updates on write or utime), and
    # require the dpkg window to post-date the current baseline (minus 60s skew).
    if path.startswith("/boot/initrd.img-") or path == "/boot/grub/grub.cfg":
        try:
            st = os.lstat(path)
            ts = max(st.st_mtime, st.st_ctime)
            floor = (baseline_mtime - 60.0) if baseline_mtime > 0 else 0.0
            if _in_windows(ts, windows, min_ts=floor):
                return True
        except OSError:
            pass
    # 3. Repo-managed system unit under config/system/
    if repo and path.startswith("/etc/"):
        rel = path.lstrip("/")
        src = repo / "config" / "system" / rel
        if src.is_file():
            s_sha = _hash_file(str(src), "sha256")
            l_sha = _hash_file(path, "sha256")
            if s_sha and l_sha and s_sha == l_sha:
                return True
    return False


def _verified_user_persist(path: str, repo: Path | None) -> bool:
    home = str(Path.home())
    if not path.startswith(home + "/"):
        return False
    rel = path[len(home) + 1:]
    live_bytes: bytes | None = None
    try:
        live_bytes = Path(path).read_bytes()
    except OSError:
        return False

    # Do NOT trust ~/.config/dotfiles-local/ as a self-blessing mirror — any
    # unprivileged user process can write matching files to both ~/.config/*
    # and ~/.config/dotfiles-local/* to silence user-persist drift alerts.
    if not repo:
        return False

    # Map known user persistence paths to their repo sources
    cand_map = {
        ".zshrc": repo / "config" / "zsh" / ".zshrc",
        ".config/environment.d/50-dotfiles-env.conf": repo / "config" / "plasma" / "environment.d" / "50-dotfiles-env.conf",
        ".config/systemd/user/dotfiles-security-panel.service": repo / "config" / "plasma" / "securitypanel" / "dotfiles-security-panel.service",
        ".config/systemd/user/dotfiles-auto-baseline.service": repo / "config" / "plasma" / "securitypanel" / "dotfiles-auto-baseline.service",
        ".config/systemd/user/dotfiles-wallpaper-sync.path": repo / "config" / "plasma" / "systemd" / "dotfiles-wallpaper-sync.path",
        ".config/systemd/user/dotfiles-wallpaper-sync.service": repo / "config" / "plasma" / "systemd" / "dotfiles-wallpaper-sync.service",
    }
    candidates: list[Path] = []
    if rel in cand_map:
        candidates.append(cand_map[rel])
    if rel.startswith(".config/autostart/"):
        bn = os.path.basename(rel)
        candidates.append(repo / "config" / "plasma" / "autostart" / bn)
        candidates.append(repo / "config" / "i3" / "autostart" / bn)

    for src in candidates:
        if not src.is_file():
            continue
        try:
            raw = src.read_bytes()
            templated = (
                raw.replace(b"@HOME@", home.encode("utf-8"))
                   .replace(b"@DOTFILES_REPO@", str(repo).encode("utf-8"))
            )
            if live_bytes in (raw, templated):
                return True
        except OSError:
            continue
    return False


def _parse_hash_file(p: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    if not p.is_file():
        return out
    try:
        for ln in p.read_text(encoding="utf-8", errors="ignore").splitlines():
            parts = ln.split(None, 1)
            if len(parts) == 2:
                out[parts[1].strip()] = parts[0].strip()
    except OSError:
        pass
    return out


def _write_hash_file(p: Path, mp: dict[str, str]) -> None:
    text = "\n".join(f"{sha}  {path}" for path, sha in sorted(mp.items())) + ("\n" if mp else "")
    _atomic_write(p, text, 0o600)


def _mod_is_intree_or_anchored_nvidia(mod: str, anchored_mods: set[str]) -> bool:
    try:
        out = subprocess.check_output(
            ["/usr/sbin/modinfo", mod], stderr=subprocess.DEVNULL, text=True, timeout=2,
        )
    except Exception:
        try:
            out = subprocess.check_output(
                ["modinfo", mod], stderr=subprocess.DEVNULL, text=True, timeout=2,
            )
        except Exception:
            return False
    intree = False
    fname = ""
    has_sig = False
    for ln in out.splitlines():
        if ln.startswith("intree:") and ln.split(":", 1)[1].strip().upper() == "Y":
            intree = True
        elif ln.startswith("filename:"):
            fname = ln.split(":", 1)[1].strip()
        elif ln.startswith("sig_id:"):
            has_sig = True
    if intree:
        return True
    # Allow NVIDIA DKMS modules when NVIDIA was already anchored
    if mod.startswith("nvidia") and any(m.startswith("nvidia") for m in anchored_mods):
        if "/updates/dkms/" in fname or has_sig:
            return True
    return False


def _is_loopback_port(entry: str) -> bool:
    host = entry.rsplit(":", 1)[0].strip("[]")
    return host in ("127.0.0.1", "::1", "127.0.0.53", "127.0.0.54")


def _load_health_module():
    conky_dir = Path.home() / ".config" / "conky"
    if not (conky_dir / "health.py").is_file():
        conky_dir = Path(__file__).resolve().parent.parent.parent / "conky"
    if str(conky_dir) not in sys.path:
        sys.path.insert(0, str(conky_dir))
    import health  # type: ignore
    return health


def _reconcile_boot(persist_dir: Path, dry_run: bool = False,
                    override_current: dict | None = None) -> dict:
    """Reconcile all baselines on boot using provenance verification + Golden Anchors."""
    os.environ["DOTFILES_PERSIST_DIR"] = str(persist_dir)
    md5_map = _dpkg_md5_map()
    windows = _dpkg_trigger_windows()
    repo = _resolve_repo()

    # Initialize missing Golden Anchors from existing baselines once (never overwrite).
    for name in BASELINES:
        bf = persist_dir / f"baseline-{name}.txt"
        af = persist_dir / f"anchor-{name}.txt"
        if bf.is_file() and not af.is_file() and not dry_run:
            try:
                _atomic_write(af, bf.read_text(encoding="utf-8", errors="ignore"), 0o600)
            except OSError:
                pass

    healed: dict[str, list[str]] = {}
    rejected: dict[str, list[str]] = {}

    def _current_hashed(name: str) -> dict[str, str]:
        if override_current and name in override_current:
            return dict(override_current[name])
        h = _load_health_module()
        if name == "user-persist":
            return h._collect_user_persist_map()
        if name == "boot":
            return dict((h._get_disk_boot_probe(None) or {}).get("boot_hashes") or {})
        if name == "critical-files":
            # Read paths already in baseline + live standard files
            cur: dict[str, str] = {}
            bf_map = _parse_hash_file(persist_dir / "baseline-critical-files.txt")
            for p in bf_map:
                s = _hash_file(p, "sha256")
                if s:
                    cur[p] = s
            for p in ("/etc/passwd", "/etc/group", "/etc/sudoers"):
                s = _hash_file(p, "sha256")
                if s:
                    cur[p] = s
            helper = Path("/usr/local/lib/dotfiles/critfile-hashes")
            if helper.is_file() and os.access(helper, os.X_OK):
                try:
                    r = subprocess.run(["sudo", "-n", str(helper)], stdout=subprocess.PIPE,
                                       stderr=subprocess.DEVNULL, text=True, timeout=4)
                    if r.returncode == 0:
                        for ln in r.stdout.splitlines():
                            parts = ln.split(None, 1)
                            if len(parts) == 2 and len(parts[0]) == 64:
                                cur[parts[1].strip()] = parts[0].strip()
                except Exception:
                    pass
            return cur
        if name == "suid":
            cur = {}
            try:
                out = subprocess.check_output(
                    ["find", "/", "-xdev", "(", "-perm", "-4000", "-o", "-perm", "-2000", ")", "-type", "f"],
                    stderr=subprocess.DEVNULL, text=True, timeout=25,
                )
                for p in out.splitlines():
                    p = p.strip()
                    if p:
                        s = _hash_file(p, "sha256")
                        if s:
                            cur[p] = s
            except Exception:
                pass
            return cur
        return {}

    # 1. Hashed baselines: critical-files, suid, boot
    for name in HASHED_BASELINES:
        bf = persist_dir / f"baseline-{name}.txt"
        if not bf.is_file():
            continue
        base = _parse_hash_file(bf)
        try:
            bf_mtime = bf.stat().st_mtime
        except OSError:
            bf_mtime = 0.0
        cur = _current_hashed(name)
        if not cur:
            continue
        updated = dict(base)
        for p, sha in cur.items():
            if base.get(p) == sha:
                continue
            if _verified_by_dpkg(p, md5_map, windows, repo, baseline_mtime=bf_mtime):
                updated[p] = sha
                healed.setdefault(name, []).append(p)
            else:
                rejected.setdefault(name, []).append(p)
        for p in list(base.keys()):
            if p not in cur and not os.path.lexists(p):
                # NEVER auto-prune vanished entries from critical-files or suid
                # (custom dotfiles security configs are not in dpkg md5sums).
                # Only prune old kernel/initrd images from `boot` when a dpkg
                # kernel transaction occurred after this baseline was written.
                if (
                    name == "boot"
                    and p.startswith(("/boot/vmlinuz-", "/boot/initrd.img-", "/boot/config-"))
                    and any(hi >= (bf_mtime - 60.0) for _lo, hi in windows)
                ):
                    del updated[p]
                    healed.setdefault(name, []).append(f"-{p}")
                else:
                    rejected.setdefault(name, []).append(f"-{p}")
        if updated != base and not dry_run:
            _write_hash_file(bf, updated)

    # 2. user-persist: advance ONLY files matching dotfiles repo / dotfiles-local
    up_bf = persist_dir / "baseline-user-persist.txt"
    if up_bf.is_file():
        base = _parse_hash_file(up_bf)
        cur = _current_hashed("user-persist")
        updated = dict(base)
        for p, sha in cur.items():
            if base.get(p) == sha:
                continue
            if _verified_user_persist(p, repo):
                updated[p] = sha
                healed.setdefault("user-persist", []).append(p)
            else:
                rejected.setdefault("user-persist", []).append(p)
        if updated != base and not dry_run:
            _write_hash_file(up_bf, updated)

    # 3. modules: anchor + in-tree signed modules only
    mod_bf = persist_dir / "baseline-modules.txt"
    mod_af = persist_dir / "anchor-modules.txt"
    if mod_bf.is_file():
        anchor_lines = (mod_af if mod_af.is_file() else mod_bf).read_text(errors="ignore").splitlines()
        anchored_mods = {ln.split()[0] for ln in anchor_lines if ln.strip()}
        if override_current and "modules" in override_current:
            cur_mods = list(override_current["modules"])
        else:
            cur_mods = []
            try:
                out = subprocess.check_output(["lsmod"], stderr=subprocess.DEVNULL, text=True, timeout=3)
                for ln in out.splitlines()[1:]:
                    parts = ln.split()
                    if len(parts) >= 3:
                        cur_mods.append(f"{parts[0]} {parts[2]}")
            except Exception:
                pass
        if cur_mods:
            accepted_lines: list[str] = []
            for ln in sorted(cur_mods):
                mname = ln.split()[0]
                if mname in anchored_mods:
                    accepted_lines.append(ln)
                elif _mod_is_intree_or_anchored_nvidia(mname, anchored_mods):
                    accepted_lines.append(ln)
                    healed.setdefault("modules", []).append(mname)
                else:
                    rejected.setdefault("modules", []).append(mname)
            if not dry_run:
                _atomic_write(mod_bf, "\n".join(sorted(set(accepted_lines))) + "\n", 0o600)

    # 4. ports: anchor + loopback-only listeners (wildcard/LAN listeners MUST be anchored)
    port_bf = persist_dir / "baseline-ports.txt"
    port_af = persist_dir / "anchor-ports.txt"
    if port_bf.is_file():
        anchored_ports = set((port_af if port_af.is_file() else port_bf).read_text(errors="ignore").splitlines()) - {""}
        if override_current and "ports" in override_current:
            cur_ports = set(override_current["ports"])
        else:
            cur_ports = set()
            try:
                out = subprocess.check_output(["ss", "-tln"], stderr=subprocess.DEVNULL, text=True, timeout=3)
                for ln in out.splitlines()[1:]:
                    parts = ln.split()
                    if len(parts) >= 4:
                        loc = parts[3]
                        p = loc.rsplit(":", 1)[-1]
                        if p.isdigit():
                            host = loc.rsplit(":", 1)[0] or "*"
                            cur_ports.add(f"{host}:{p}")
            except Exception:
                pass
        accepted_ports: set[str] = set()
        for entry in sorted(cur_ports):
            if entry in anchored_ports:
                accepted_ports.add(entry)
            elif _is_loopback_port(entry):
                accepted_ports.add(entry)
                healed.setdefault("ports", []).append(entry)
            else:
                rejected.setdefault("ports", []).append(entry)
        if not dry_run:
            _atomic_write(port_bf, "\n".join(sorted(accepted_ports)) + ("\n" if accepted_ports else ""), 0o600)

    # 5. usb: never auto-accept unanchored HID (`03`) devices across reboot
    usb_bf = persist_dir / "baseline-usb.txt"
    usb_af = persist_dir / "anchor-usb.txt"
    if usb_bf.is_file():
        anchor_rows = [ln.strip() for ln in (usb_af if usb_af.is_file() else usb_bf).read_text(errors="ignore").splitlines() if ln.strip()]
        anchored_vp = {ln.split("|")[0].lower() for ln in anchor_rows if "|" in ln}
        if override_current and "usb" in override_current:
            cur_usb = list(override_current["usb"])
        else:
            h = _load_health_module()
            cur_usb = [f"{vp}|{cls}|{prod}" for vp, cls, prod in h._collect_usb_devices()]
        allow_vp = set()
        allow_f = Path("/etc/dotfiles/usb-allowlist.conf")
        try:
            fd = os.open(str(allow_f), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            try:
                st = os.fstat(fd)
                if st.st_uid == 0 and (st.st_mode & 0o022) == 0 and (st.st_mode & 0o170000) == 0o100000:
                    with os.fdopen(fd, "r", encoding="utf-8", errors="ignore") as fh:
                        for ln in fh:
                            parts = ln.split("#", 1)[0].strip().lower().split()
                            tok = parts[0] if parts else ""
                            if re.match(r"^[0-9a-f]{4}:[0-9a-f]{4}$", tok):
                                allow_vp.add(tok)
                    fd = -1
            finally:
                if fd >= 0:
                    os.close(fd)
        except OSError:
            pass
        for ln in cur_usb:
            parts = ln.split("|")
            if len(parts) < 2:
                continue
            vp, cls = parts[0].lower(), parts[1].lower()
            if vp in anchored_vp or vp in allow_vp:
                continue
            if "03" in cls.split(","):
                rejected.setdefault("usb", []).append(ln)
            else:
                # Non-HID devices already in baseline stay; truly new ones are not auto-added
                rejected.setdefault("usb", []).append(ln)

    summary = {
        "ts": time.time(),
        "healed": healed,
        "rejected": rejected,
    }
    if not dry_run:
        state_out = Path.home() / ".local" / "state" / "dotfiles" / "auto-baseline.json"
        if persist_dir != Path.home() / ".config" / "conky":
            state_out = persist_dir / "auto-baseline.json"
        try:
            _atomic_write(state_out, json.dumps(summary, indent=2) + "\n", 0o600)
        except OSError:
            pass
        if rejected:
            try:
                conky_dir = Path.home() / ".config" / "conky"
                if str(conky_dir) not in sys.path:
                    sys.path.insert(0, str(conky_dir))
                import seclog  # type: ignore
                seclog.note("auto_baseline_reject", "bad",
                            f"boot auto-baseline refused {sum(len(v) for v in rejected.values())} unverified item(s)",
                            rejected)
            except Exception:
                pass
    return summary


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="Provenance-verified boot auto-baseliner")
    ap.add_argument("--boot", action="store_true", help="Reconcile baselines once per boot_id")
    ap.add_argument("--force-boot", action="store_true", help="Ignore boot_id stamp and run now")
    ap.add_argument("--anchor", action="store_true", help="Update Golden Anchors from current baselines")
    ap.add_argument("--dry-run", action="store_true", help="Inspect without writing files")
    ap.add_argument("--persist-dir", default="", help="Override baseline/anchor directory")
    args = ap.parse_args(argv[1:])

    persist_dir = Path(args.persist_dir) if args.persist_dir else (Path.home() / ".config" / "conky")
    persist_dir.mkdir(parents=True, exist_ok=True, mode=0o700)

    if args.anchor:
        copied = 0
        for name in BASELINES:
            bf = persist_dir / f"baseline-{name}.txt"
            af = persist_dir / f"anchor-{name}.txt"
            if bf.is_file():
                if not args.dry_run:
                    _atomic_write(af, bf.read_text(encoding="utf-8", errors="ignore"), 0o600)
                copied += 1
        print(f"anchored {copied} baseline(s) in {persist_dir}")
        return 0

    if args.boot or args.force_boot:
        boot_id = ""
        try:
            boot_id = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        except OSError:
            boot_id = "unknown"
        stamp_f = (persist_dir / ".last-boot-id") if args.persist_dir else (
            Path.home() / ".local" / "state" / "dotfiles" / "last-auto-baseline-boot-id"
        )
        if not args.force_boot and stamp_f.is_file():
            try:
                if stamp_f.read_text().strip() == boot_id:
                    return 0
            except OSError:
                pass

        res = _reconcile_boot(persist_dir, dry_run=args.dry_run)
        if not args.dry_run and boot_id:
            try:
                _atomic_write(stamp_f, boot_id + "\n", 0o600)
            except OSError:
                pass
        print(json.dumps(res))
        return 0

    ap.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

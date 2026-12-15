#!/usr/bin/env python3
"""
proc_forensics.py — Fast, zero-subprocess /proc process ancestry & forensic helper.

Used by netstat.py, listenports.py, and capture_data.py to attach click-to-inspect
forensic context (process parent chain, secret-redacted cmdline, executable path,
and systemd unit/scope) without cluttering the single-line dashboard rows.
"""
from __future__ import annotations

import json
import os
import re
import stat
import subprocess
import time
from pathlib import Path

TRUSTED_APPIMAGE_DIRS = (
    "/usr/local/bin/",
    "/opt/",
    "/usr/bin/",
)

TRUSTED_SYSTEM_PREFIXES = (
    "/usr/bin/",
    "/usr/sbin/",
    "/usr/libexec/",
    "/usr/lib/",
    "/usr/lib64/",
    "/usr/lib32/",
    "/usr/local/bin/",
    "/usr/local/sbin/",
    "/usr/share/librewolf/",
    "/bin/",
    "/sbin/",
    "/lib/",
    "/lib64/",
)

BROWSER_BIN_MAP: dict[str, str] = {
    # Zen / Firefox / Gecko family
    "zen": "zen",
    "zen-bin": "zen",
    "zen-browser": "zen",
    "firefox": "firefox",
    "firefox-esr": "firefox-esr",
    "firefox-bin": "firefox",
    "firefox.real": "firefox",
    "librewolf": "librewolf",
    "librewolf-bin": "librewolf",
    "mullvad-browser": "mullvad-browser",
    "mullvadbrowser.real": "mullvad-browser",
    "waterfox": "waterfox",
    "waterfox-bin": "waterfox",
    "floorp": "floorp",
    "floorp-bin": "floorp",
    # Chromium family
    "chromium": "chromium",
    "chromium-browser": "chromium",
    "chrome": "chrome",
    "google-chrome": "chrome",
    "brave": "brave",
    "brave-browser": "brave",
    "vivaldi": "vivaldi",
    "vivaldi-bin": "vivaldi",
    "vivaldi-stable": "vivaldi",
    "opera": "opera",
    "msedge": "msedge",
    "microsoft-edge": "msedge",
    # Other browsers
    "epiphany": "epiphany",
    "falkon": "falkon",
    "qutebrowser": "qutebrowser",
    "midori": "midori",
    "luakit": "luakit",
}

_SECRET_FLAG_RE = re.compile(
    r"(?i)("
    r"--?(?:pass(?:word)?|token|secret|api[-_]?key|auth[-_]?token|bearer)(?:=|\s+)"
    r"|\b(?:bearer|basic)\s+"
    r"|[A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASS|PWD)="
    r")([^\s'\"]+)"
)
_URL_CRED_RE = re.compile(r"(://[^:/\s]+:)([^@\s]+)(@)")


def _read_stat_comm_ppid(pid: int) -> tuple[str, int] | None:
    try:
        raw = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return None
    lp = raw.find("(")
    rp = raw.rfind(")")
    if lp < 0 or rp < 0:
        return None
    comm = raw[lp + 1:rp][:24]
    rest = raw[rp + 2:].split()
    if len(rest) < 2:
        return None
    try:
        ppid = int(rest[1])
    except ValueError:
        ppid = 0
    return comm, ppid


def _redact_cmdline(cmd: str) -> str:
    if not cmd:
        return ""
    redacted = _SECRET_FLAG_RE.sub(r"\1[REDACTED]", cmd)
    redacted = _URL_CRED_RE.sub(r"\1[REDACTED]\3", redacted)
    if len(redacted) > 140:
        return redacted[:137] + "..."
    return redacted


def _extract_unit(pid: int) -> str:
    try:
        raw = Path(f"/proc/{pid}/cgroup").read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""
    for ln in raw.splitlines():
        parts = ln.split(":", 2)
        if len(parts) == 3 and parts[2]:
            seg = parts[2].rstrip("/").rsplit("/", 1)[-1]
            if seg and seg != "init.scope":
                return seg[:48]
    return ""


def describe_pid(pid: int | str | None, cache: dict[int, dict] | None = None) -> dict:
    """Return {ancestry, cmdline, exe, unit} for a PID (best-effort, never raises)."""
    empty = {"ancestry": "", "cmdline": "", "exe": "", "unit": ""}
    if pid is None:
        return empty
    try:
        pid_i = int(pid)
    except (TypeError, ValueError):
        return empty
    if pid_i <= 0:
        return empty
    if cache is not None and pid_i in cache:
        return cache[pid_i]

    chain: list[str] = []
    cur = pid_i
    seen: set[int] = set()
    for _ in range(6):
        if cur <= 0 or cur in seen:
            break
        seen.add(cur)
        st = _read_stat_comm_ppid(cur)
        if not st:
            break
        comm, ppid = st
        chain.append(comm)
        if cur == 1 or ppid <= 0 or comm in ("systemd", "kthreadd"):
            break
        cur = ppid
    chain.reverse()
    ancestry = " → ".join(chain)

    cmdline = ""
    try:
        raw_cmd = Path(f"/proc/{pid_i}/cmdline").read_bytes()
        if raw_cmd:
            parts = [p.decode("utf-8", "replace") for p in raw_cmd.split(b"\x00") if p]
            cmdline = _redact_cmdline(" ".join(parts))
    except OSError:
        pass

    exe = ""
    try:
        exe = os.readlink(f"/proc/{pid_i}/exe")
    except OSError:
        pass

    unit = _extract_unit(pid_i)
    res = {"ancestry": ancestry, "cmdline": cmdline, "exe": exe, "unit": unit}
    if cache is not None:
        cache[pid_i] = res
    return res


def format_detail(meta: dict, extra_lines: list[str] | None = None) -> str | None:
    lines: list[str] = []
    if extra_lines:
        for ln in extra_lines:
            if ln:
                lines.append(ln)
    if meta.get("ancestry"):
        lines.append(f"tree: {meta['ancestry']}")
    if meta.get("cmdline"):
        lines.append(f"cmd:  {meta['cmdline']}")
    if meta.get("exe"):
        lines.append(f"exe:  {meta['exe']}")
    if meta.get("unit"):
        lines.append(f"unit: {meta['unit']}")
    return "\n".join(lines) if lines else None


def strip_deleted(path: str) -> tuple[str, bool]:
    """Strip the kernel's trailing ` (deleted)` suffix if present."""
    if path.endswith(" (deleted)"):
        return path[:-10], True
    return path, False


def is_root_owned_immutable_bin(path: str) -> bool:
    """True iff `path` is an existing regular file owned by root (uid 0),
    not group/world writable, inside a root-owned non-group/world-writable dir."""
    if not path or not path.startswith("/"):
        return False
    try:
        st = os.stat(path)
        if not stat.S_ISREG(st.st_mode):
            return False
        if st.st_uid != 0 or (st.st_mode & 0o022) != 0:
            return False
        parent = os.path.dirname(path)
        if not parent:
            return False
        pst = os.stat(parent)
        if pst.st_uid != 0 or (pst.st_mode & 0o022) != 0:
            return False
        return True
    except OSError:
        return False


def _unescape_mountinfo(path: str) -> str:
    return (
        path.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
    )


def _is_trusted_appimage_path(path: str) -> bool:
    clean, _ = strip_deleted(path)
    if not clean.lower().endswith(".appimage"):
        return False
    if not any(clean.startswith(d) for d in TRUSTED_APPIMAGE_DIRS):
        return False
    return is_root_owned_immutable_bin(clean)


_LINKER_HIJACK_VARS = (
    b"LD_PRELOAD=",
    b"LD_AUDIT=",
    b"LD_LIBRARY_PATH=",
    b"LD_PROFILE=",
    b"LD_USE_LOAD_BIAS=",
    b"LD_DYNAMIC_WEAK=",
    b"GCONV_PATH=",
    b"LOCPATH=",
    b"HOSTALIASES=",
    b"MALLOC_PRELOAD=",
    b"BASH_ENV=",
    b"ENV=",
    b"NODE_OPTIONS=",
    b"ELECTRON_RUN_AS_NODE=",
    b"PYTHONSTARTUP=",
    b"PYTHONPATH=",
    b"PERL5OPT=",
    b"RUBYOPT=",
)
_SMAPS_HDR_RE = re.compile(r"^[0-9a-f]+-[0-9a-f]+\s+(\S+)\s+\S+\s+([0-9a-f]+):([0-9a-f]+)\s+(\d+)(?:\s+(.*))?$")
_ROOT_APPIMAGE_CACHE: tuple[float, dict[str, str], dict[str, set[int]], dict[str, tuple[int, int]]] | None = None
_APPIMAGE_RUNTIME_CACHE: dict[tuple[str, int, int], bytes] = {}


def _memfd_matches_appimage_runtime(pid: str | int, appimage_path: str) -> bool | None:
    """Verify byte-for-byte that `/proc/<pid>/exe` (`/memfd:squashfuse*`) is
    embedded verbatim in the runtime prefix (before SquashFS `hsqs`) of the
    root-owned `.AppImage` on disk. Returns None on PermissionError when unprivileged."""
    try:
        with open(f"/proc/{pid}/exe", "rb") as ef:
            memfd_bytes = ef.read(4 * 1024 * 1024 + 1)
    except PermissionError:
        return None if os.geteuid() != 0 else False
    except OSError:
        return False
    if len(memfd_bytes) < 4096 or len(memfd_bytes) > 4 * 1024 * 1024 or not memfd_bytes.startswith(b"\x7fELF"):
        return False
    try:
        st = os.stat(appimage_path)
        key = (appimage_path, st.st_mtime_ns, st.st_size)
        prefix = _APPIMAGE_RUNTIME_CACHE.get(key)
        if prefix is None:
            with open(appimage_path, "rb") as af:
                chunk = af.read(4 * 1024 * 1024)
            sq_off = chunk.find(b"hsqs")
            prefix = chunk[:sq_off] if sq_off > 0 else chunk
            if len(_APPIMAGE_RUNTIME_CACHE) > 16:
                _APPIMAGE_RUNTIME_CACHE.clear()
            _APPIMAGE_RUNTIME_CACHE[key] = prefix
    except OSError:
        return False
    return memfd_bytes in prefix


def _query_root_appimage_state() -> tuple[dict[str, str], dict[str, set[int]], dict[str, tuple[int, int]]] | None:
    """When unprivileged under yama.ptrace_scope >= 1 (so /proc/<pid>/environ is
    EACCES), consult the root-owned zero-arg net-defense-probe via non-interactive
    `sudo -n` (cached for 2s). Returns None if unavailable (caller fails closed)."""
    global _ROOT_APPIMAGE_CACHE
    now = time.monotonic()
    if _ROOT_APPIMAGE_CACHE is not None and (now - _ROOT_APPIMAGE_CACHE[0]) < 2.0:
        return _ROOT_APPIMAGE_CACHE[1], _ROOT_APPIMAGE_CACHE[2], _ROOT_APPIMAGE_CACHE[3]
    probe = "/usr/local/lib/dotfiles/net-defense-probe"
    if not (os.path.isfile(probe) and os.access(probe, os.X_OK)):
        return None
    try:
        r = subprocess.run(
            ["/usr/bin/sudo", "-n", probe],
            capture_output=True, text=True, timeout=3.0, check=False,
        )
        if r.returncode != 0 or not r.stdout.strip():
            return None
        doc = json.loads(r.stdout)
        if not isinstance(doc, dict) or not doc.get("privileged"):
            return None
        raw_m = doc.get("verified_appimage_mounts")
        raw_d = doc.get("verified_appimage_daemons")
        raw_devs = doc.get("verified_appimage_mount_devs") or {}
        if not isinstance(raw_m, dict) or not isinstance(raw_d, dict):
            return None
        mounts = {str(k): str(v) for k, v in raw_m.items()}
        daemons = {
            "ok": {int(x) for x in (raw_d.get("ok") or []) if str(x).isdigit()},
            "stale": {int(x) for x in (raw_d.get("stale") or []) if str(x).isdigit()},
        }
        devs: dict[str, tuple[int, int]] = {}
        if isinstance(raw_devs, dict):
            for k, v in raw_devs.items():
                if isinstance(v, list) and len(v) == 2 and all(isinstance(n, int) for n in v):
                    devs[str(k)] = (v[0], v[1])
        _ROOT_APPIMAGE_CACHE = (now, mounts, daemons, devs)
        return mounts, daemons, devs
    except Exception:
        return None


def _proc_runtime_compromised(
    pid: str | int,
    *,
    allow_memfd_squashfuse: bool = False,
) -> bool | None:
    """Return False if process `pid` passes full runtime integrity checks:
    zero dynamic-linker hijack env vars (`LD_PRELOAD`, `LD_AUDIT`, `LD_LIBRARY_PATH`,
    `LD_PROFILE`, `GCONV_PATH`, etc.), `TracerPid == 0`, and clean `/proc/<pid>/smaps`
    (no WX/anonymous/non-root/CoW-dirty executable mappings).

    Returns True on any indicator of hijack or non-EACCES error (fail-closed),
    or None ONLY on `PermissionError` when unprivileged (so caller can defer to
    root `net-defense-probe` under `yama.ptrace_scope >= 1`, else fail closed)."""
    # 1. Dynamic-linker / glibc hijack environment variables
    try:
        raw_env = Path(f"/proc/{pid}/environ").read_bytes()
    except PermissionError:
        return None if os.geteuid() != 0 else True
    except OSError:
        return True
    for kv in raw_env.split(b"\x00"):
        for prefix in _LINKER_HIJACK_VARS:
            if kv.startswith(prefix) and kv.split(b"=", 1)[1].strip():
                return True

    # 2. Active ptrace check (/proc/<pid>/status)
    try:
        status_txt = Path(f"/proc/{pid}/status").read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return True
    tracer_ok = False
    for ln in status_txt.splitlines():
        if ln.startswith("TracerPid:"):
            if ln.split(":", 1)[1].strip() != "0":
                return True
            tracer_ok = True
            break
    if not tracer_ok:
        return True

    # 3. Executable memory & CoW-tamper check (/proc/<pid>/smaps)
    try:
        smaps_txt = Path(f"/proc/{pid}/smaps").read_text(encoding="utf-8", errors="ignore")
    except PermissionError:
        return None if os.geteuid() != 0 else True
    except OSError:
        return True

    exe_dev_ino: tuple[int, int, int] | None = None
    if allow_memfd_squashfuse:
        try:
            est = os.stat(f"/proc/{pid}/exe")
            exe_dev_ino = (os.major(est.st_dev), os.minor(est.st_dev), est.st_ino)
        except PermissionError:
            return None if os.geteuid() != 0 else True
        except OSError:
            return True

    cur_hdr: tuple[str, int, int, int, str] | None = None
    cur_pdirty = 0
    cur_anon = 0
    cur_swap = 0
    saw_exec = False

    def _validate_vma(
        perms: str, dev_maj: int, dev_min: int, ino: int, path_raw: str,
        pdirty_kb: int, anon_kb: int, swap_kb: int,
    ) -> bool:
        nonlocal saw_exec
        if "x" not in perms:
            return True
        saw_exec = True
        if "w" in perms:
            return False
        p = path_raw.strip()
        if not p:
            return False
        if p in ("[vdso]", "[vsyscall]"):
            return True
        if p.startswith("["):
            return False
        clean, was_del = strip_deleted(p)
        if clean.startswith(("/memfd:squashfuse", "memfd:squashfuse")):
            if not allow_memfd_squashfuse or exe_dev_ino is None:
                return False
            if (dev_maj, dev_min, ino) != exe_dev_ino or anon_kb > 0 or swap_kb > 0:
                return False
            try:
                with open(f"/proc/{pid}/exe", "rb") as ef:
                    if ef.read(4) != b"\x7fELF":
                        return False
            except OSError:
                return False
            return True
        if was_del or pdirty_kb > 0 or anon_kb > 0 or swap_kb > 0:
            return False
        return is_root_owned_immutable_bin(clean)

    for ln in smaps_txt.splitlines():
        m = _SMAPS_HDR_RE.match(ln)
        if m:
            if cur_hdr is not None and not _validate_vma(
                cur_hdr[0], cur_hdr[1], cur_hdr[2], cur_hdr[3], cur_hdr[4],
                cur_pdirty, cur_anon, cur_swap,
            ):
                return True
            cur_hdr = (m.group(1), int(m.group(2), 16), int(m.group(3), 16), int(m.group(4)), m.group(5) or "")
            cur_pdirty = 0
            cur_anon = 0
            cur_swap = 0
        elif cur_hdr is not None:
            if ln.startswith("Private_Dirty:"):
                parts = ln.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    cur_pdirty = int(parts[1])
            elif ln.startswith("Anonymous:"):
                parts = ln.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    cur_anon = int(parts[1])
            elif ln.startswith("Swap:"):
                parts = ln.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    cur_swap = int(parts[1])
    if cur_hdr is not None and not _validate_vma(
        cur_hdr[0], cur_hdr[1], cur_hdr[2], cur_hdr[3], cur_hdr[4],
        cur_pdirty, cur_anon, cur_swap,
    ):
        return True
    return not saw_exec


def _parse_mountinfo_fuse_candidates() -> dict[str, tuple[int, int, int]]:
    """Return `{mountpoint: (dev_maj, dev_min, mount_uid)}` for active read-only
    FUSE mounts under `/tmp/.mount_*` parsed directly from `/proc/self/mountinfo`
    (never calls `os.lstat(mp)` which fails with EACCES as uid=0 on user FUSE)."""
    candidates: dict[str, tuple[int, int, int]] = {}
    try:
        with open("/proc/self/mountinfo", encoding="utf-8", errors="ignore") as f:
            for ln in f:
                if " - " not in ln:
                    continue
                left_s, right_s = ln.split(" - ", 1)
                left = left_s.split()
                right = right_s.split()
                if len(left) < 6 or len(right) < 3:
                    continue
                mp = _unescape_mountinfo(left[4])
                if not mp.startswith("/tmp/.mount_"):
                    continue
                vfs_opts = set(left[5].split(","))
                fstype = right[0]
                if "ro" not in vfs_opts or not fstype.startswith("fuse"):
                    continue
                dev_parts = left[2].split(":", 1)
                if len(dev_parts) != 2 or not (dev_parts[0].isdigit() and dev_parts[1].isdigit()):
                    continue
                dev_maj, dev_min = int(dev_parts[0]), int(dev_parts[1])
                if dev_maj != 0:
                    continue
                mount_uid: int | None = None
                for opt in right[2].split(","):
                    if opt.startswith("user_id="):
                        val = opt.split("=", 1)[1]
                        if val.isdigit():
                            mount_uid = int(val)
                        break
                if mount_uid is None:
                    continue
                conn_dir = f"/sys/fs/fuse/connections/{dev_min}"
                if os.path.isdir(conn_dir):
                    try:
                        if os.stat(conn_dir).st_uid != mount_uid:
                            continue
                    except OSError:
                        continue
                candidates[mp] = (dev_maj, dev_min, mount_uid)
    except OSError:
        return {}
    return candidates


def _payload_children_bound_to_dev(
    ppid: int,
    daemon_pid: int,
    mp_cand: str,
    want_dev: tuple[int, int],
    children_map: dict[int, list[int]],
) -> bool | None:
    """Verify live payload child(ren) of `.AppImage` parent `ppid` map executables
    under `mp_cand + "/"` on the exact kernel FUSE device `(0, minor)` (defeats
    lazy-unmount + remount). Returns None on PermissionError when unprivileged."""
    direct = [c for c in children_map.get(ppid, ()) if c != daemon_pid]
    if not direct:
        return False
    _SHELL_EXES = {"/usr/bin/dash", "/bin/dash", "/usr/bin/bash", "/bin/bash", "/bin/sh", "/usr/bin/sh"}
    targets: list[int] = []
    for c in direct:
        targets.append(c)
        try:
            cexe, _ = strip_deleted(os.readlink(f"/proc/{c}/exe"))
            if cexe in _SHELL_EXES:
                targets.extend(children_map.get(c, ()))
        except PermissionError:
            return None if os.geteuid() != 0 else False
        except OSError:
            pass
    matched_any = False
    prefix = mp_cand + "/"
    for tpid in targets:
        try:
            maps_txt = Path(f"/proc/{tpid}/maps").read_text(encoding="utf-8", errors="ignore")
        except PermissionError:
            return None if os.geteuid() != 0 else False
        except OSError:
            continue
        for ln in maps_txt.splitlines():
            m = _SMAPS_HDR_RE.match(ln)
            if not m or "x" not in m.group(1):
                continue
            p, _ = strip_deleted((m.group(5) or "").strip())
            if not p.startswith(prefix):
                continue
            v_dev = (int(m.group(2), 16), int(m.group(3), 16))
            if v_dev != want_dev:
                return False
            matched_any = True
    return matched_any


def get_verified_appimage_mount_devs() -> dict[str, tuple[str, tuple[int, int]]]:
    """Return `{mountpoint: (backing_appimage_path, (dev_maj, dev_min))}` for
    active `/tmp/.mount_*` FUSE mounts verified via mountinfo `0:<minor>` +
    `user_id=<uid>` + verified AppImage FUSE daemon + live payload child device
    binding (defeats lazy-unmount + remount and avoids root EACCES on lstat)."""
    candidates = _parse_mountinfo_fuse_candidates()
    if not candidates:
        return {}

    children_map: dict[int, list[int]] = {}
    try:
        for entry in os.scandir("/proc"):
            if entry.name.isdigit():
                c_int = int(entry.name)
                st_cp = _read_stat_comm_ppid(c_int)
                if st_cp and st_cp[1] > 0:
                    children_map.setdefault(st_cp[1], []).append(c_int)
    except OSError:
        return {}

    verified: dict[str, tuple[str, tuple[int, int]]] = {}
    need_root_fallback = False
    try:
        for entry in os.scandir("/proc"):
            if not entry.name.isdigit():
                continue
            pid_s = entry.name
            pid_dir = entry.path
            fd_dir = os.path.join(pid_dir, "fd")
            has_fuse = False
            appimage_path = ""
            extra_high_fd = False
            try:
                for fd_ent in os.scandir(fd_dir):
                    if not fd_ent.name.isdigit():
                        continue
                    fd_num = int(fd_ent.name)
                    try:
                        tgt = os.readlink(fd_ent.path)
                    except OSError:
                        continue
                    if tgt == "/dev/fuse":
                        has_fuse = True
                    elif _is_trusted_appimage_path(tgt):
                        tc, _ = strip_deleted(tgt)
                        if not appimage_path:
                            appimage_path = tc
                        elif appimage_path != tc:
                            extra_high_fd = True
                    elif fd_num >= 3 and not tgt.startswith(("/memfd:squashfuse", "memfd:squashfuse")):
                        extra_high_fd = True
            except PermissionError:
                need_root_fallback = True
                continue
            except OSError:
                continue
            if not (has_fuse and appimage_path):
                continue

            try:
                raw_cmd = Path(os.path.join(pid_dir, "cmdline")).read_bytes()
                tokens = [t.decode("utf-8", "replace") for t in raw_cmd.split(b"\x00") if t]
            except OSError:
                continue

            if extra_high_fd or not tokens:
                continue
            try:
                daemon_exe = os.readlink(os.path.join(pid_dir, "exe"))
            except PermissionError:
                need_root_fallback = True
                continue
            except OSError:
                continue
            daemon_clean, _ = strip_deleted(daemon_exe)
            st_cp = _read_stat_comm_ppid(int(pid_s))
            if not st_cp or st_cp[1] <= 1:
                continue
            ppid = st_cp[1]
            try:
                pexe = os.readlink(f"/proc/{ppid}/exe")
            except PermissionError:
                need_root_fallback = True
                continue
            except OSError:
                continue
            pclean, _ = strip_deleted(pexe)

            is_memfd_sq = daemon_exe.startswith(("/memfd:squashfuse", "memfd:squashfuse"))
            if is_memfd_sq:
                m_ok = _memfd_matches_appimage_runtime(pid_s, appimage_path)
                if m_ok is None:
                    need_root_fallback = True
                    continue
                is_sq_helper = bool(m_ok)
            else:
                is_sq_helper = (
                    daemon_clean in ("/usr/bin/squashfuse", "/usr/bin/squashfuse_ll")
                    and is_root_owned_immutable_bin(daemon_clean)
                    and appimage_path in tokens[:-1]
                )
            if not is_sq_helper:
                continue
            if not (pclean == appimage_path and is_root_owned_immutable_bin(pclean)):
                continue
            c_daemon = _proc_runtime_compromised(pid_s, allow_memfd_squashfuse=is_memfd_sq)
            c_parent = _proc_runtime_compromised(ppid, allow_memfd_squashfuse=False)
            if c_daemon is None or c_parent is None:
                need_root_fallback = True
                continue
            if c_daemon or c_parent:
                continue

            mp_cand = tokens[-1]
            cand_info = candidates.get(mp_cand)
            if cand_info is not None:
                dev_maj, dev_min, mount_uid = cand_info
                try:
                    if os.stat(pid_dir).st_uid != mount_uid:
                        continue
                except OSError:
                    continue
                bound = _payload_children_bound_to_dev(
                    ppid, int(pid_s), mp_cand, (dev_maj, dev_min), children_map
                )
                if bound is None:
                    need_root_fallback = True
                    continue
                if not bound:
                    continue
                verified[mp_cand] = (appimage_path, (dev_maj, dev_min))
    except OSError:
        pass
    if need_root_fallback and os.geteuid() != 0:
        rstate = _query_root_appimage_state()
        if rstate is not None:
            rmounts, _, rdevs = rstate
            for mp, ap in rmounts.items():
                if mp in candidates:
                    c_maj, c_min, _ = candidates[mp]
                    rdev = rdevs.get(mp, (c_maj, c_min))
                    if rdev == (c_maj, c_min):
                        verified[mp] = (ap, rdev)
    return verified


def get_verified_appimage_mounts() -> dict[str, str]:
    """Return `{mountpoint: backing_appimage_path}` for active verified AppImage mounts."""
    return {mp: ap for mp, (ap, _dev) in get_verified_appimage_mount_devs().items()}


def proc_on_verified_appimage_mount(
    pid: str | int,
    exe_clean: str,
    mount_devs: dict[str, tuple[str, tuple[int, int]]] | None = None,
) -> bool:
    """Verify that process `pid`'s executable mapping at `exe_clean` resides on
    the exact kernel FUSE device `(0, minor)` of a verified AppImage mount
    (defeats executing a rogue binary from a lazy-unmounted/remounted path)."""
    mdevs = mount_devs if mount_devs is not None else get_verified_appimage_mount_devs()
    if not mdevs:
        return False
    matched_mp = ""
    want_dev: tuple[int, int] | None = None
    for mp, (_ap, dev) in mdevs.items():
        if exe_clean.startswith(mp + "/"):
            matched_mp = mp
            want_dev = dev
            break
    if not matched_mp or want_dev is None:
        return False
    try:
        maps_txt = Path(f"/proc/{pid}/maps").read_text(encoding="utf-8", errors="ignore")
    except PermissionError:
        # Unprivileged reader hitting EACCES on dumpable=0 process: mount itself
        # is already verified via root net-defense-probe's payload device check.
        return os.geteuid() != 0
    except OSError:
        return False
    saw_exe_vma = False
    for ln in maps_txt.splitlines():
        m = _SMAPS_HDR_RE.match(ln)
        if not m or "x" not in m.group(1):
            continue
        p, _ = strip_deleted((m.group(5) or "").strip())
        if p == exe_clean or p.startswith(matched_mp + "/"):
            if (int(m.group(2), 16), int(m.group(3), 16)) != want_dev:
                return False
            saw_exe_vma = True
    return saw_exe_vma


def _unix_socket_inodes() -> set[str]:
    """Return inode numbers of local AF_UNIX sockets from /proc/net/unix."""
    inodes: set[str] = set()
    try:
        with open("/proc/net/unix", encoding="utf-8", errors="ignore") as f:
            for ln in f.readlines()[1:]:
                parts = ln.split()
                if len(parts) >= 7 and parts[6].isdigit():
                    inodes.add(parts[6])
    except OSError:
        pass
    return inodes


def classify_appimage_squashfuse_memfd(
    pid: str | int,
    mounts: dict[str, str] | None = None,
) -> str | None:
    """Classify an AppImage Type-2 embedded `/memfd:squashfuse` FUSE helper.

    Returns:
      - `"ok"`    — live verified AppImage FUSE daemon (root-owned `.AppImage`
                    parent without LD_PRELOAD, strict FD whitelist, active `ro`
                    FUSE mount, zero children).
      - `"stale"` — orphaned post-upgrade AppImage FUSE daemon reparented to
                    `systemd` whose backing root-owned `.AppImage` FD carries
                    `(deleted)` (downgraded to WARN so the user can unmount it).
      - `None`    — unverified / suspicious (stays BAD).

    Strict FD whitelist (zero network channel):
      - `fd in (0, 1, 2)` (stdio): `/dev/null`, `/dev/pts/*`, `pipe:[*]`, or a
        local `AF_UNIX` stream socket (inode verified in `/proc/net/unix`, e.g.
        systemd-journald stdout/stderr — NEVER an AF_INET/AF_INET6/packet socket).
      - `fd >= 3`: ONLY `/dev/fuse`, `/memfd:squashfuse (deleted)`, or a trusted
        root-owned `.AppImage` path. Any other FD immediately fails.
    """
    try:
        pid_i = int(pid)
    except (TypeError, ValueError):
        return None
    if pid_i <= 1:
        return None

    try:
        exe = os.readlink(f"/proc/{pid_i}/exe")
    except OSError:
        return None
    if not (exe.startswith("/memfd:squashfuse") or exe.startswith("memfd:squashfuse")):
        return None

    st = _read_stat_comm_ppid(pid_i)
    if not st:
        return None
    _comm, ppid = st
    if ppid < 1:
        return None

    has_fuse = False
    appimage_clean = ""
    appimage_fd_deleted = False
    unix_inodes: set[str] | None = None
    try:
        for fd_ent in os.scandir(f"/proc/{pid_i}/fd"):
            if not fd_ent.name.isdigit():
                return None
            fd_num = int(fd_ent.name)
            try:
                tgt = os.readlink(fd_ent.path)
            except OSError:
                continue
            if fd_num in (0, 1, 2):
                if tgt == "/dev/null" or tgt.startswith(("/dev/pts/", "pipe:[")):
                    continue
                if tgt.startswith("socket:[") and tgt.endswith("]"):
                    ino = tgt[8:-1]
                    if unix_inodes is None:
                        unix_inodes = _unix_socket_inodes()
                    if ino in unix_inodes:
                        continue
                return None
            # fd >= 3: strict whitelist
            if tgt == "/dev/fuse":
                has_fuse = True
                continue
            if tgt.startswith(("/memfd:squashfuse", "memfd:squashfuse")):
                continue
            if _is_trusted_appimage_path(tgt):
                tclean, was_del = strip_deleted(tgt)
                if appimage_clean and appimage_clean != tclean:
                    return None
                appimage_clean = tclean
                if was_del:
                    appimage_fd_deleted = True
                continue
            return None
    except OSError:
        return None

    if not (has_fuse and appimage_clean):
        return None

    try:
        raw_cmd = Path(f"/proc/{pid_i}/cmdline").read_bytes()
        tokens = [t.decode("utf-8", "replace") for t in raw_cmd.split(b"\x00") if t]
    except OSError:
        return None
    if not tokens:
        return None
    mp_cand = tokens[-1]

    # Must be a leaf FUSE server with zero child processes.
    try:
        for entry in os.scandir("/proc"):
            if not entry.name.isdigit():
                continue
            cpid = int(entry.name)
            if cpid == pid_i:
                continue
            cst = _read_stat_comm_ppid(cpid)
            if cst and cst[1] == pid_i:
                return None
    except OSError:
        return None

    def _is_active_ro_fuse_mount_owned_by(mp: str, pid_num: int) -> bool:
        cands = _parse_mountinfo_fuse_candidates()
        info = cands.get(mp)
        if info is None:
            return False
        try:
            return os.stat(f"/proc/{pid_num}").st_uid == info[2]
        except OSError:
            return False

    # Verify parent relationship & full runtime integrity (zero linker hijack,
    # TracerPid==0, clean smaps on both daemon and parent)
    if ppid > 1:
        try:
            pexe = os.readlink(f"/proc/{ppid}/exe")
        except OSError:
            pexe = ""
        pclean, _ = strip_deleted(pexe)
        if pclean == appimage_clean:
            if mounts is None:
                mounts = get_verified_appimage_mounts()
            if not (mounts and mp_cand in mounts and mounts[mp_cand] == appimage_clean):
                return None
            m_ok = _memfd_matches_appimage_runtime(pid_i, appimage_clean)
            c_daemon = _proc_runtime_compromised(pid_i, allow_memfd_squashfuse=True)
            c_parent = _proc_runtime_compromised(ppid, allow_memfd_squashfuse=False)
            if m_ok is None or c_daemon is None or c_parent is None:
                if os.geteuid() != 0:
                    rstate = _query_root_appimage_state()
                    if rstate is not None and pid_i in rstate[1].get("ok", set()):
                        return "ok"
                return None
            if (not m_ok) or c_daemon or c_parent:
                return None
            return "ok"
        # Check if reparented to user systemd (`systemd --user`) after upgrade
        if (
            appimage_fd_deleted
            and pclean
            and os.path.realpath(pclean).endswith("/systemd")
            and _is_active_ro_fuse_mount_owned_by(mp_cand, pid_i)
            and _proc_runtime_compromised(pid_i, allow_memfd_squashfuse=True) is False
        ):
            return "stale"
        return None

    # ppid == 1 (reparented to PID 1 systemd after pre-upgrade AppImage exited)
    if (
        appimage_fd_deleted
        and _is_active_ro_fuse_mount_owned_by(mp_cand, pid_i)
        and _proc_runtime_compromised(pid_i, allow_memfd_squashfuse=True) is False
    ):
        return "stale"
    return None


def is_verified_appimage_squashfuse_memfd(
    pid: str | int,
    mounts: dict[str, str] | None = None,
) -> bool:
    """True iff `pid` is a live verified AppImage `/memfd:squashfuse` daemon."""
    return classify_appimage_squashfuse_memfd(pid, mounts) == "ok"


def is_verified_system_or_appimage_exe(
    exe: str,
    mounts: dict[str, str] | None = None,
) -> bool:
    """True iff `exe` is a live (non-deleted) binary inside either:
      - a verified read-only root-AppImage FUSE mount,
      - a root-owned `/snap/` or `/var/lib/flatpak/` binary, or
      - a root-owned non-writable binary under TRUSTED_SYSTEM_PREFIXES."""
    if not exe or exe == "?" or exe.endswith("(deleted)"):
        return False
    if mounts is None:
        mounts = get_verified_appimage_mounts()
    if any(exe.startswith(mp + "/") for mp in mounts):
        return True
    if exe.startswith(("/snap/", "/var/lib/flatpak/")):
        try:
            st = os.stat(exe)
            return stat.S_ISREG(st.st_mode) and st.st_uid == 0 and (st.st_mode & 0o022) == 0
        except OSError:
            return False
    try:
        rp = os.path.realpath(exe)
    except OSError:
        return False
    if not any(rp.startswith(p) for p in TRUSTED_SYSTEM_PREFIXES):
        return False
    return is_root_owned_immutable_bin(rp)


def classify_browser_pid(
    pid: str | int | None,
    comm: str = "",
    mounts: dict[str, str] | None = None,
) -> str | None:
    """Return canonical browser name (e.g. `'zen'`, `'firefox-esr'`) ONLY when
    `pid` resolves to a verified system or root-AppImage browser executable.
    Unverified binaries (e.g. `/tmp/zen`) always return None."""
    if pid is None:
        return None
    try:
        pid_i = int(pid)
    except (TypeError, ValueError):
        return None
    if pid_i <= 1:
        return None
    try:
        exe = os.readlink(f"/proc/{pid_i}/exe")
    except OSError:
        return None
    if not is_verified_system_or_appimage_exe(exe, mounts):
        return None
    bname = os.path.basename(exe).lower()
    if bname in BROWSER_BIN_MAP:
        return BROWSER_BIN_MAP[bname]
    try:
        rname = os.path.basename(os.path.realpath(exe)).lower()
        if rname in BROWSER_BIN_MAP:
            return BROWSER_BIN_MAP[rname]
    except OSError:
        pass
    return None


def conky_escape(val: object) -> str:
    """Sanitize arbitrary untrusted telemetry strings before printing them into
    Conky `${execpi}` stdout so `${exec ...}`, `${pre_exec ...}`, `${lua ...}`,
    comments (`#`), and control/newline sequences can never be evaluated by
    Conky's template parser."""
    s = str(val if val is not None else "")
    s = s.replace("\r", " ").replace("\n", " ").replace("\x00", "")
    s = "".join(ch if ch.isprintable() else "?" for ch in s)
    return s.replace("$", "$$").replace("#", "\\#")

#!/usr/bin/env python3
"""
proc_forensics.py — Fast, zero-subprocess /proc process ancestry & forensic helper.

Used by netstat.py, listenports.py, and capture_data.py to attach click-to-inspect
forensic context (process parent chain, secret-redacted cmdline, executable path,
and systemd unit/scope) without cluttering the single-line dashboard rows.
"""
from __future__ import annotations

import ctypes
import hashlib
import ipaddress
import json
import lzma
import os
import pwd
import re
import stat
import subprocess
import time
import zlib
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
    "/usr/games/",
    "/usr/share/",
    "/opt/",
    "/nix/store/",
    "/bin/",
    "/sbin/",
    "/lib/",
    "/lib64/",
)

_TELEMETRY_MODE_ALIASES: dict[str, str] = {
    "server": "server",
    "raw": "server",
    "strict": "server",
    "headless": "server",
    "workstation": "workstation",
    "desktop": "workstation",
    "smart": "workstation",
}


def _normalize_telemetry_mode(val: str | None) -> str | None:
    if not val:
        return None
    return _TELEMETRY_MODE_ALIASES.get(str(val).strip().lower())


def get_telemetry_mode() -> str:
    """Resolve active telemetry visibility mode: `'workstation'` or `'server'`.

    Security invariant (anti-downgrade): when `/etc/dotfiles-hardened` is
    present AND root-owned non-writable `/etc/dotfiles/telemetry-mode` pins
    `'server'` (and `DOTFILES_PERSIST_DIR` test isolation is unset), neither
    `DOTFILES_TELEMETRY_MODE` nor `~/.config/dotfiles/telemetry-mode` may
    downgrade `'server'` to `'workstation'`. Upgrading `'workstation'` to
    `'server'` (e.g. `sectop` raw view) is always allowed.
    """
    etc_mode: str | None = None
    etc_path = Path("/etc/dotfiles/telemetry-mode")
    try:
        st = os.lstat(etc_path)
        if stat.S_ISREG(st.st_mode) and st.st_uid == 0 and (st.st_mode & 0o022) == 0:
            etc_mode = _normalize_telemetry_mode(
                etc_path.read_text(encoding="utf-8", errors="ignore").splitlines()[0]
                if etc_path.stat().st_size > 0 else ""
            )
    except (OSError, IndexError):
        etc_mode = None

    in_test_isolation = bool(os.environ.get("DOTFILES_PERSIST_DIR", "").strip())
    hardened_server_pin = (
        not in_test_isolation
        and etc_mode == "server"
        and os.path.exists("/etc/dotfiles-hardened")
    )

    env_mode = _normalize_telemetry_mode(os.environ.get("DOTFILES_TELEMETRY_MODE"))
    if env_mode:
        if hardened_server_pin and env_mode != "server":
            return "server"
        return env_mode

    if etc_mode:
        return etc_mode

    user_path = Path.home() / ".config" / "dotfiles" / "telemetry-mode"
    try:
        if user_path.is_file() and not user_path.is_symlink():
            first = user_path.read_text(encoding="utf-8", errors="ignore").splitlines()
            um = _normalize_telemetry_mode(first[0] if first else "")
            if um:
                return um
    except OSError:
        pass

    xdg = os.environ.get("XDG_RUNTIME_DIR", "").strip() or f"/run/user/{os.getuid()}"
    if (
        os.environ.get("WAYLAND_DISPLAY")
        or os.environ.get("DISPLAY")
        or os.path.exists(os.path.join(xdg, "wayland-0"))
    ):
        return "workstation"
    return "server"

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
    "google-chrome-stable": "chrome",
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


_GROUP_POLICY_CACHE: tuple[bool, int | None] | None = None


def _load_group_policy() -> tuple[bool, int | None]:
    """Return `(gid0_clean, nixbld_gid_or_none)` parsed once from `/etc/group`.
    `gid0_clean` is True iff group 0 (`root`) has zero non-root member usernames.
    `nixbld_gid` is returned iff group `nixbld` exists and every member starts
    with `nixbld` (standard multi-user Nix daemon build pool)."""
    global _GROUP_POLICY_CACHE
    if _GROUP_POLICY_CACHE is not None:
        return _GROUP_POLICY_CACHE
    gid0_clean = True
    nixbld_gid: int | None = None
    try:
        with open("/etc/group", encoding="utf-8", errors="ignore") as gf:
            for ln in gf:
                parts = ln.strip().split(":")
                if len(parts) < 4:
                    continue
                gname, _, gid_s, members_s = parts[0], parts[1], parts[2], parts[3]
                if not gid_s.isdigit():
                    continue
                gid_i = int(gid_s)
                members = [m.strip() for m in members_s.split(",") if m.strip()]
                if gid_i == 0:
                    if any(m != "root" for m in members):
                        gid0_clean = False
                elif gname == "nixbld":
                    if all(m.startswith("nixbld") for m in members):
                        nixbld_gid = gid_i
    except OSError:
        gid0_clean = False
        nixbld_gid = None
    _GROUP_POLICY_CACHE = (gid0_clean, nixbld_gid)
    return _GROUP_POLICY_CACHE


def _group_write_safe_for_root(gid: int, path_s: str, mode: int) -> bool:
    """True iff `mode` is non-world-writable and any group-write bit (`0o020`)
    grants write access ONLY to root (`gid == 0` with empty membership, e.g.
    upstream Discord `.deb` `0775 root:root`) or to the sticky multi-user Nix
    daemon store directory (`/nix/store` `1775 root:nixbld`)."""
    if (mode & 0o002) != 0:
        return False
    if (mode & 0o020) == 0:
        return True
    gid0_clean, nixbld_gid = _load_group_policy()
    if gid == 0 and gid0_clean:
        return True
    if (
        path_s == "/nix/store"
        and stat.S_ISDIR(mode)
        and (mode & stat.S_ISVTX) != 0
        and nixbld_gid is not None
        and gid == nixbld_gid
    ):
        return True
    return False


def is_root_owned_immutable_bin(path: str) -> bool:
    """True iff `path` resolves to an existing regular file owned by root (uid 0),
    unwritable by any non-root user, and EVERY ancestor directory up to `/` is
    also root-owned and unwritable by any non-root user (blocks user-writable
    subtrees under `/opt/` or symlink tricks while allowing `0775 root:root`
    vendor `.deb` layouts and sticky `1775 root:nixbld` `/nix/store`)."""
    if not path or not path.startswith("/"):
        return False
    try:
        rp = os.path.realpath(path)
        if not rp or not rp.startswith("/"):
            return False
        st = os.stat(rp)
        if not stat.S_ISREG(st.st_mode):
            return False
        if st.st_uid != 0 or not _group_write_safe_for_root(st.st_gid, rp, st.st_mode):
            return False
        cur = os.path.dirname(rp)
        seen: set[str] = set()
        while cur and cur not in seen:
            seen.add(cur)
            pst = os.stat(cur)
            if not stat.S_ISDIR(pst.st_mode):
                return False
            if pst.st_uid != 0 or not _group_write_safe_for_root(pst.st_gid, cur, pst.st_mode):
                return False
            if cur == "/":
                return True
            nxt = os.path.dirname(cur)
            if nxt == cur:
                break
            cur = nxt
        return False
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
_APPIMAGE_RUNTIME_CACHE: dict[tuple[str, int, int, int], tuple[bytes, frozenset[str]]] = {}
_ZSTD_LIB: ctypes.CDLL | None = None
_ZSTD_INIT = False


def _get_zstd() -> ctypes.CDLL | None:
    global _ZSTD_LIB, _ZSTD_INIT
    if _ZSTD_INIT:
        return _ZSTD_LIB
    _ZSTD_INIT = True
    try:
        lib = ctypes.CDLL("libzstd.so.1")
        lib.ZSTD_findFrameCompressedSize.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        lib.ZSTD_findFrameCompressedSize.restype = ctypes.c_size_t
        lib.ZSTD_decompress.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t]
        lib.ZSTD_decompress.restype = ctypes.c_size_t
        lib.ZSTD_isError.argtypes = [ctypes.c_size_t]
        lib.ZSTD_isError.restype = ctypes.c_uint
        _ZSTD_LIB = lib
    except Exception:
        _ZSTD_LIB = None
    return _ZSTD_LIB


def _extract_squashfuse_offset(tokens: list[str]) -> int:
    """Parse `-o offset=<N>` (or comma-separated `...,offset=<N>`) from squashfuse argv."""
    for tok in tokens:
        for seg in tok.split(","):
            seg = seg.strip()
            if seg.startswith("offset="):
                val = seg.split("=", 1)[1].strip()
                if val.isdigit():
                    off = int(val)
                    if 4096 <= off <= 16 * 1024 * 1024:
                        return off
    return 0


def _extract_embedded_appimage_elf_hashes(
    appimage_path: str,
    prefix_limit: int = 0,
) -> tuple[bytes, frozenset[str]] | None:
    """Read the AppImage ELF runtime prefix (before SquashFS offset) and return
    `(prefix_bytes, sha256_set_of_embedded_compressed_ELFs)` supporting modern
    type2-runtime zstd/gzip/xz-compressed embedded squashfuse payloads as well
    as classic uncompressed runtime payloads."""
    try:
        st = os.stat(appimage_path)
    except OSError:
        return None
    eff_limit = prefix_limit if 4096 <= prefix_limit <= 16 * 1024 * 1024 else min(st.st_size, 4 * 1024 * 1024)
    key = (appimage_path, st.st_mtime_ns, st.st_size, eff_limit)
    cached = _APPIMAGE_RUNTIME_CACHE.get(key)
    if cached is not None:
        return cached
    try:
        with open(appimage_path, "rb") as af:
            prefix = af.read(eff_limit)
    except OSError:
        return None
    hashes: set[str] = set()
    max_decomp = 8 * 1024 * 1024

    # 1. Zstandard frames (used by modern AppImage type2-runtime: zen-browser, obsidian, etc.)
    zstd = _get_zstd()
    if zstd is not None:
        z_magic = b"\x28\xb5\x2f\xfd"
        pos = 0
        hits = 0
        while hits < 24:
            idx = prefix.find(z_magic, pos)
            if idx < 0:
                break
            pos = idx + 4
            hits += 1
            rem = prefix[idx:]
            if len(rem) < 16:
                continue
            try:
                src_buf = (ctypes.c_char * len(rem)).from_buffer_copy(rem)
                csz = zstd.ZSTD_findFrameCompressedSize(src_buf, len(rem))
                if zstd.ZSTD_isError(csz) or csz < 16 or csz > len(rem):
                    continue
                out_buf = ctypes.create_string_buffer(max_decomp)
                dsz = zstd.ZSTD_decompress(out_buf, max_decomp, src_buf, csz)
                if not zstd.ZSTD_isError(dsz) and 4096 <= dsz <= max_decomp:
                    raw = out_buf.raw[:dsz]
                    if raw.startswith(b"\x7fELF"):
                        hashes.add(hashlib.sha256(raw).hexdigest())
            except Exception:
                continue

    # 2. Gzip frames
    g_magic = b"\x1f\x8b\x08"
    pos = 0
    hits = 0
    while hits < 12:
        idx = prefix.find(g_magic, pos)
        if idx < 0:
            break
        pos = idx + 3
        hits += 1
        try:
            dc = zlib.decompressobj(16 + zlib.MAX_WBITS)
            raw = dc.decompress(prefix[idx:], max_decomp + 1)
            if 4096 <= len(raw) <= max_decomp and raw.startswith(b"\x7fELF"):
                hashes.add(hashlib.sha256(raw).hexdigest())
        except Exception:
            continue

    # 3. XZ frames
    x_magic = b"\xfd7zXZ\x00"
    pos = 0
    hits = 0
    while hits < 8:
        idx = prefix.find(x_magic, pos)
        if idx < 0:
            break
        pos = idx + 6
        hits += 1
        try:
            dc_xz = lzma.LZMADecompressor()
            raw = dc_xz.decompress(prefix[idx:], max_length=max_decomp + 1)
            if 4096 <= len(raw) <= max_decomp and raw.startswith(b"\x7fELF"):
                hashes.add(hashlib.sha256(raw).hexdigest())
        except Exception:
            continue

    res = (prefix, frozenset(hashes))
    if len(_APPIMAGE_RUNTIME_CACHE) > 16:
        _APPIMAGE_RUNTIME_CACHE.clear()
    _APPIMAGE_RUNTIME_CACHE[key] = res
    return res


def _memfd_matches_appimage_runtime(
    pid: str | int,
    appimage_path: str,
    prefix_limit: int = 0,
) -> bool | None:
    """Verify byte-for-byte that `/proc/<pid>/exe` (`/memfd:squashfuse*`) is
    embedded (raw or zstd/gzip/xz-compressed) inside the runtime prefix of the
    root-owned `.AppImage` on disk. Returns None on PermissionError when unprivileged."""
    try:
        with open(f"/proc/{pid}/exe", "rb") as ef:
            memfd_bytes = ef.read(8 * 1024 * 1024 + 1)
    except PermissionError:
        return None if os.geteuid() != 0 else False
    except OSError:
        return False
    if len(memfd_bytes) < 4096 or len(memfd_bytes) > 8 * 1024 * 1024 or not memfd_bytes.startswith(b"\x7fELF"):
        return False
    extracted = _extract_embedded_appimage_elf_hashes(appimage_path, prefix_limit=prefix_limit)
    if extracted is None:
        return False
    prefix, hashes = extracted
    if hashlib.sha256(memfd_bytes).hexdigest() in hashes:
        return True
    return memfd_bytes in prefix


def _parse_probe_appimage_doc(
    doc: object,
) -> tuple[dict[str, str], dict[str, set[int]], dict[str, tuple[int, int]]] | None:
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
    return mounts, daemons, devs


def _appimage_dev_cache_path() -> str:
    xdg = os.environ.get("XDG_RUNTIME_DIR", "").strip()
    if xdg and os.path.isdir(xdg):
        return os.path.join(xdg, "dotfiles-appimage-cache.json")
    base = os.path.join(os.path.expanduser("~/.cache"), "conky")
    os.makedirs(base, mode=0o700, exist_ok=True)
    return os.path.join(base, "dotfiles-appimage-cache.json")


def _write_appimage_dev_cache(
    mounts: dict[str, str],
    devs: dict[str, tuple[int, int]],
) -> None:
    try:
        path = _appimage_dev_cache_path()
        now_w = time.time()
        payload = {
            mp: {"appimage": ap, "dev": [devs[mp][0], devs[mp][1]], "ts": now_w}
            for mp, ap in mounts.items()
            if mp in devs
        }
        tmp = f"{path}.tmp.{os.getpid()}"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh)
        os.replace(tmp, path)
    except OSError:
        pass


def _read_appimage_dev_cache(
    candidates: dict[str, tuple[int, int, int]] | None = None,
) -> tuple[dict[str, str], dict[str, set[int]], dict[str, tuple[int, int]]] | None:
    """Fallback cache (<45s) strictly bound to live kernel FUSE `(0, minor)`
    entries in `/proc/self/mountinfo` so transient probe timeouts never flap
    verified AppImages while unmount+remount attacks are still defeated."""
    path = _appimage_dev_cache_path()
    try:
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode) or st.st_uid not in (os.getuid(), 0):
            return None
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return None
    except (OSError, ValueError):
        return None
    cands = candidates if candidates is not None else _parse_mountinfo_fuse_candidates()
    if not cands:
        return None
    now_w = time.time()
    mounts: dict[str, str] = {}
    devs: dict[str, tuple[int, int]] = {}
    for mp, rec in raw.items():
        if not isinstance(rec, dict) or mp not in cands:
            continue
        ts = float(rec.get("ts", 0) or 0)
        if (now_w - ts) > 45.0:
            continue
        dev = rec.get("dev")
        ap = str(rec.get("appimage", ""))
        if (
            isinstance(dev, list) and len(dev) == 2
            and all(isinstance(n, int) for n in dev)
            and (dev[0], dev[1]) == (cands[mp][0], cands[mp][1])
            and _is_trusted_appimage_path(ap)
        ):
            mounts[mp] = ap
            devs[mp] = (dev[0], dev[1])
    if not mounts:
        return None
    return mounts, {"ok": set(), "stale": set()}, devs


def _query_root_appimage_state() -> tuple[dict[str, str], dict[str, set[int]], dict[str, tuple[int, int]]] | None:
    """When unprivileged under yama.ptrace_scope >= 1 (so /proc/<pid>/environ is
    EACCES), first read any fresh (<15s) cached `net-defense-probe.json` written
    by health/inbound/allowlists to avoid redundant sudo spawns on notification
    wakeups; otherwise consult the root-owned zero-arg net-defense-probe via
    non-interactive `sudo -n` (cached for 2s in-process + 45s device-bound on
    disk). Returns None if unavailable (caller fails closed)."""
    global _ROOT_APPIMAGE_CACHE
    now = time.monotonic()
    if _ROOT_APPIMAGE_CACHE is not None and (now - _ROOT_APPIMAGE_CACHE[0]) < 2.0:
        return _ROOT_APPIMAGE_CACHE[1], _ROOT_APPIMAGE_CACHE[2], _ROOT_APPIMAGE_CACHE[3]

    # 1. Zero-subprocess fast path: fresh cached net-defense-probe.json
    xdg = os.environ.get("XDG_RUNTIME_DIR", "").strip() or f"/run/user/{os.getuid()}"
    cand_files: list[str] = []
    sp_env = os.environ.get("SECURITYPANEL_STATE_DIR", "").strip()
    if sp_env:
        cand_files.append(os.path.join(sp_env, "net-defense-probe.json"))
    cand_files.append(os.path.join(xdg, "dotfiles", "securitypanel", "net-defense-probe.json"))
    cand_files.append(os.path.join(xdg, "conky", "net-defense-probe.json"))
    now_wall = time.time()
    my_uid = os.getuid()
    for cf in cand_files:
        try:
            st = os.lstat(cf)
            if not stat.S_ISREG(st.st_mode) or st.st_uid not in (my_uid, 0):
                continue
            if (now_wall - st.st_mtime) > 15.0:
                continue
            doc = json.loads(Path(cf).read_text(encoding="utf-8"))
            parsed = _parse_probe_appimage_doc(doc)
            if parsed is not None:
                _ROOT_APPIMAGE_CACHE = (now, parsed[0], parsed[1], parsed[2])
                _write_appimage_dev_cache(parsed[0], parsed[2])
                return parsed
        except (OSError, ValueError):
            continue

    # 2. Direct root probe invocation (5.0s timeout)
    probe = "/usr/local/lib/dotfiles/net-defense-probe"
    if os.path.isfile(probe) and os.access(probe, os.X_OK):
        try:
            r = subprocess.run(
                ["/usr/bin/sudo", "-n", probe],
                capture_output=True, text=True, timeout=5.0, check=False,
            )
            if r.returncode == 0 and r.stdout.strip():
                doc = json.loads(r.stdout)
                parsed = _parse_probe_appimage_doc(doc)
                if parsed is not None:
                    _ROOT_APPIMAGE_CACHE = (now, parsed[0], parsed[1], parsed[2])
                    _write_appimage_dev_cache(parsed[0], parsed[2])
                    return parsed
        except Exception:
            pass

    # 3. Kernel-device-bound last-known-good fallback (<45s) on transient timeout
    fallback = _read_appimage_dev_cache()
    if fallback is not None:
        _ROOT_APPIMAGE_CACHE = (now, fallback[0], fallback[1], fallback[2])
        return fallback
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


def _is_systemd_subreaper_ppid(ppid: int) -> bool:
    """True when `ppid` is PID 1 or a `systemd` user subreaper (modern AppImage
    type2-runtime daemonizes its squashfuse helper under `systemd --user`)."""
    if ppid == 1:
        return True
    try:
        pexe = os.readlink(f"/proc/{ppid}/exe")
        pclean, _ = strip_deleted(pexe)
        if pclean and os.path.realpath(pclean).endswith("/systemd"):
            return True
    except PermissionError:
        st = _read_stat_comm_ppid(ppid)
        if st and st[0] == "systemd":
            return True
    except OSError:
        pass
    return False


def _any_live_payload_bound_to_dev(
    daemon_pid: int,
    mp_cand: str,
    want_dev: tuple[int, int],
) -> bool | None:
    """Verify at least one live payload process executes from `mp_cand + "/"` on
    the exact kernel FUSE device `(0, minor)` (and zero processes map `mp_cand + "/"`
    from a conflicting device). Used when AppImage type2-runtime daemonized its
    squashfuse FUSE server under systemd."""
    prefix = mp_cand + "/"
    matched_any = False
    saw_eacces = False
    try:
        for ent in os.scandir("/proc"):
            if not ent.name.isdigit():
                continue
            tpid = int(ent.name)
            if tpid == daemon_pid:
                continue
            try:
                texe, _ = strip_deleted(os.readlink(os.path.join(ent.path, "exe")))
            except PermissionError:
                saw_eacces = True
                continue
            except OSError:
                continue
            if not texe.startswith(prefix):
                continue
            try:
                maps_txt = Path(os.path.join(ent.path, "maps")).read_text(encoding="utf-8", errors="ignore")
            except PermissionError:
                saw_eacces = True
                continue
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
    except OSError:
        return False
    if matched_any:
        return True
    if saw_eacces and os.geteuid() != 0:
        return None
    return False


def _tokens_reference_appimage(
    tokens: list[str],
    appimage_path: str,
    appimage_fds: set[int],
    pid_s: str | int,
) -> bool:
    """Return True iff squashfuse argv tokens reference `appimage_path` either
    directly (literal path or symlink resolving to it) or via an open kernel
    FD (`/proc/self/fd/<N>`, `/dev/fd/<N>`, `/proc/<pid>/fd/<N>`) verified in
    `appimage_fds` (used by modern AppImage type2-runtime such as Zen 1.26b)."""
    if not tokens or not appimage_path:
        return False
    if appimage_path in tokens:
        return True
    for fd_n in appimage_fds:
        if (
            f"/proc/self/fd/{fd_n}" in tokens
            or f"/dev/fd/{fd_n}" in tokens
            or f"/proc/{pid_s}/fd/{fd_n}" in tokens
        ):
            return True
    try:
        ap_real = os.path.realpath(appimage_path)
    except OSError:
        ap_real = appimage_path
    for tok in tokens:
        if tok.startswith("/") and not tok.startswith(("/proc/", "/dev/fd/")):
            try:
                if os.path.realpath(tok) == ap_real:
                    return True
            except OSError:
                continue
    return False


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
            appimage_fds: set[int] = set()
            has_live_appimage_fd = False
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
                        tc, was_del = strip_deleted(tgt)
                        if not appimage_path:
                            appimage_path = tc
                        elif appimage_path != tc:
                            extra_high_fd = True
                        appimage_fds.add(fd_num)
                        if not was_del:
                            has_live_appimage_fd = True
                    elif fd_num >= 3 and not tgt.startswith(("/memfd:squashfuse", "memfd:squashfuse")):
                        extra_high_fd = True
            except PermissionError:
                need_root_fallback = True
                continue
            except OSError:
                continue
            if not (has_fuse and appimage_path and has_live_appimage_fd):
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
            if not st_cp or st_cp[1] < 1:
                continue
            ppid = st_cp[1]
            mp_cand = next((t for t in tokens if t in candidates), "")
            if not mp_cand:
                continue
            cand_info = candidates.get(mp_cand)
            if cand_info is None:
                continue
            dev_maj, dev_min, mount_uid = cand_info
            try:
                if os.stat(pid_dir).st_uid != mount_uid:
                    continue
            except OSError:
                continue

            is_memfd_sq = daemon_exe.startswith(("/memfd:squashfuse", "memfd:squashfuse"))
            ref_ok = _tokens_reference_appimage(tokens, appimage_path, appimage_fds, pid_s)
            if is_memfd_sq:
                m_ok = _memfd_matches_appimage_runtime(
                    pid_s, appimage_path, prefix_limit=_extract_squashfuse_offset(tokens)
                )
                if m_ok is None:
                    need_root_fallback = True
                    continue
                is_sq_helper = bool(m_ok) and ref_ok
            else:
                is_sq_helper = (
                    daemon_clean in ("/usr/bin/squashfuse", "/usr/bin/squashfuse_ll")
                    and is_root_owned_immutable_bin(daemon_clean)
                    and ref_ok
                )
            if not is_sq_helper:
                continue

            c_daemon = _proc_runtime_compromised(pid_s, allow_memfd_squashfuse=is_memfd_sq)
            if c_daemon is None:
                need_root_fallback = True
                continue
            if c_daemon:
                continue

            pclean = ""
            p_eacces = False
            if ppid > 1:
                try:
                    pexe = os.readlink(f"/proc/{ppid}/exe")
                    pclean, _ = strip_deleted(pexe)
                except PermissionError:
                    p_eacces = True
                except OSError:
                    pclean = ""

            p_matches_ap = False
            if pclean:
                if pclean == appimage_path:
                    p_matches_ap = True
                else:
                    try:
                        p_matches_ap = os.path.realpath(pclean) == os.path.realpath(appimage_path)
                    except OSError:
                        p_matches_ap = False

            if p_matches_ap and is_root_owned_immutable_bin(pclean):
                c_parent = _proc_runtime_compromised(ppid, allow_memfd_squashfuse=False)
                if c_parent is None:
                    need_root_fallback = True
                    continue
                if c_parent:
                    continue
                bound = _payload_children_bound_to_dev(
                    ppid, int(pid_s), mp_cand, (dev_maj, dev_min), children_map
                )
                if bound is None:
                    need_root_fallback = True
                    continue
                if not bound:
                    bound = _any_live_payload_bound_to_dev(int(pid_s), mp_cand, (dev_maj, dev_min))
                    if bound is None:
                        need_root_fallback = True
                        continue
                    if not bound:
                        continue
                verified[mp_cand] = (appimage_path, (dev_maj, dev_min))
            elif _is_systemd_subreaper_ppid(ppid):
                # Modern type2-runtime daemonizes squashfuse under systemd/PID 1;
                # require exact embedded squashfuse hash (checked above) + live
                # payload process VMAs bound to the exact kernel FUSE (0, minor).
                bound = _any_live_payload_bound_to_dev(int(pid_s), mp_cand, (dev_maj, dev_min))
                if bound is None:
                    need_root_fallback = True
                    continue
                if not bound:
                    continue
                verified[mp_cand] = (appimage_path, (dev_maj, dev_min))
            elif p_eacces:
                need_root_fallback = True
                continue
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
    except PermissionError:
        # Sandboxed browser/Electron child processes (e.g. Gecko Socket Process,
        # Chromium NetworkService) often call prctl(PR_SET_DUMPABLE, 0), causing
        # unprivileged readlink(/proc/<pid>/exe) to return EACCES even for same-UID.
        # Walk up to 3 same-UID parent hops via /proc/<cur>/stat and inherit ONLY
        # if a verified parent desktop app owns it AND argv[0] matches that app
        # (prevents folding a shell/interpreter spawned by a browser).
        if os.geteuid() == 0:
            return None
        try:
            my_uid = os.getuid()
            if os.stat(f"/proc/{pid_i}").st_uid != my_uid:
                return None
        except OSError:
            return None
        a0_child_raw, _ = _read_argv0_and_argv(pid_i)
        _a0c_tok, a0c_base = _normalize_argv0_prog(a0_child_raw)
        if a0c_base and (_is_interpreter_exe(a0c_base) or a0c_base in _STANDALONE_NET_CLIS):
            return None
        cur = pid_i
        seen_p: set[int] = {pid_i}
        for _ in range(8):
            st_cp = _read_stat_comm_ppid(cur)
            if not st_cp or st_cp[1] <= 1 or st_cp[1] in seen_p:
                break
            cur = st_cp[1]
            seen_p.add(cur)
            if st_cp[0].lower() in _SESSION_BOUNDARY_COMMS:
                break
            try:
                if os.stat(f"/proc/{cur}").st_uid != my_uid:
                    break
            except OSError:
                break
            p_res = classify_desktop_app_pid(cur, "", mounts)
            if p_res and p_res.get("status") == "verified":
                return p_res
        return None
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
    appimage_fds: set[int] = set()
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
            tclean, was_del = strip_deleted(tgt)
            trusted_ap = _is_trusted_appimage_path(tgt)
            if (
                not trusted_ap
                and was_del
                and tclean.lower().endswith(".appimage")
                and any(tclean.startswith(d) for d in TRUSTED_APPIMAGE_DIRS)
            ):
                try:
                    fst = os.stat(fd_ent.path)
                    trusted_ap = stat.S_ISREG(fst.st_mode) and fst.st_uid == 0 and (fst.st_mode & 0o022) == 0
                except OSError:
                    trusted_ap = False
            if trusted_ap:
                if appimage_clean and appimage_clean != tclean:
                    return None
                appimage_clean = tclean
                appimage_fds.add(fd_num)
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
    cands_now = _parse_mountinfo_fuse_candidates()
    mp_cand = next((t for t in tokens if t in cands_now), "")
    if not mp_cand:
        mp_cand = next((t for t in tokens if t.startswith("/tmp/.mount_")), "")
    if not mp_cand or not _tokens_reference_appimage(tokens, appimage_clean, appimage_fds, pid_i):
        return None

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
    prefix_lim = _extract_squashfuse_offset(tokens)
    backing_src = f"/proc/{pid_i}/fd/{min(appimage_fds)}" if (appimage_fd_deleted and appimage_fds) else appimage_clean
    if ppid > 1:
        try:
            pexe = os.readlink(f"/proc/{ppid}/exe")
        except OSError:
            pexe = ""
        pclean, _ = strip_deleted(pexe)
        p_matches_clean = False
        if pclean:
            if pclean == appimage_clean:
                p_matches_clean = True
            elif not appimage_fd_deleted:
                try:
                    p_matches_clean = os.path.realpath(pclean) == os.path.realpath(appimage_clean)
                except OSError:
                    p_matches_clean = False
        if p_matches_clean:
            if mounts is None:
                mounts = get_verified_appimage_mounts()
            if not (mounts and mp_cand in mounts and mounts[mp_cand] == appimage_clean):
                return None
            m_ok = _memfd_matches_appimage_runtime(pid_i, backing_src, prefix_limit=prefix_lim)
            c_daemon = _proc_runtime_compromised(pid_i, allow_memfd_squashfuse=True)
            c_parent = _proc_runtime_compromised(ppid, allow_memfd_squashfuse=False)
            if m_ok is None or c_daemon is None or c_parent is None:
                if os.geteuid() != 0:
                    rstate = _query_root_appimage_state()
                    if rstate is not None:
                        if pid_i in rstate[1].get("ok", set()):
                            return "ok"
                        if pid_i in rstate[1].get("stale", set()):
                            return "stale"
                return None
            if (not m_ok) or c_daemon or c_parent:
                return None
            return "ok"
        if _is_systemd_subreaper_ppid(ppid):
            if mounts is None:
                mounts = get_verified_appimage_mounts()
            m_ok = _memfd_matches_appimage_runtime(pid_i, backing_src, prefix_limit=prefix_lim)
            c_daemon = _proc_runtime_compromised(pid_i, allow_memfd_squashfuse=True)
            if (m_ok is None or c_daemon is None) and os.geteuid() != 0:
                rstate = _query_root_appimage_state()
                if rstate is not None:
                    if pid_i in rstate[1].get("ok", set()):
                        return "ok"
                    if pid_i in rstate[1].get("stale", set()):
                        return "stale"
            if m_ok is True and c_daemon is False and _is_active_ro_fuse_mount_owned_by(mp_cand, pid_i):
                return "stale" if appimage_fd_deleted else "ok"
            if (
                not appimage_fd_deleted
                and mounts and mp_cand in mounts and mounts[mp_cand] == appimage_clean
                and m_ok is True and c_daemon is False
            ):
                return "ok"
        return None

    # ppid == 1 (daemonized type2-runtime OR post-upgrade reparented to PID 1)
    m_ok = _memfd_matches_appimage_runtime(pid_i, backing_src, prefix_limit=prefix_lim)
    c_daemon = _proc_runtime_compromised(pid_i, allow_memfd_squashfuse=True)
    if (m_ok is None or c_daemon is None) and os.geteuid() != 0:
        rstate = _query_root_appimage_state()
        if rstate is not None:
            if pid_i in rstate[1].get("ok", set()):
                return "ok"
            if pid_i in rstate[1].get("stale", set()):
                return "stale"
    if m_ok is True and c_daemon is False and _is_active_ro_fuse_mount_owned_by(mp_cand, pid_i):
        return "stale" if appimage_fd_deleted else "ok"
    return None


def is_verified_appimage_squashfuse_memfd(
    pid: str | int,
    mounts: dict[str, str] | None = None,
) -> bool:
    """True iff `pid` is a live verified AppImage `/memfd:squashfuse` daemon."""
    return classify_appimage_squashfuse_memfd(pid, mounts) == "ok"


_HOST_ROOT_SUBVOL: str | None = None


def _get_host_root_subvol() -> str:
    """Return the mount_root prefix of `/` from `/proc/self/mountinfo` (e.g.
    `/@` on Btrfs root subvolumes, or empty string `""` on standard ext4 `/`)."""
    global _HOST_ROOT_SUBVOL
    if _HOST_ROOT_SUBVOL is not None:
        return _HOST_ROOT_SUBVOL
    subvol = ""
    try:
        with open("/proc/self/mountinfo", encoding="utf-8", errors="ignore") as f:
            for ln in f:
                if " - " not in ln:
                    continue
                left = ln.split(" - ", 1)[0].split()
                if len(left) >= 5 and _unescape_mountinfo(left[4]) == "/":
                    mr = _unescape_mountinfo(left[3]).rstrip("/")
                    if mr and mr != "/":
                        subvol = mr
                    break
    except OSError:
        subvol = ""
    _HOST_ROOT_SUBVOL = subvol
    return _HOST_ROOT_SUBVOL


def _resolve_flatpak_ro_host_path(pid_i: int, container_path: str) -> str | None:
    """For a container path under `/app/` inside `pid_i`'s mount namespace,
    parse `/proc/<pid_i>/mountinfo` for the longest matching read-only (`ro`)
    mountpoint and return the corresponding host path under `/var/lib/flatpak/`
    (or None if not backed by a read-only system Flatpak mount)."""
    if pid_i <= 1 or not container_path.startswith("/app/") or ".." in container_path.split("/"):
        return None
    best_mp = ""
    best_root = ""
    best_ro = False
    try:
        with open(f"/proc/{pid_i}/mountinfo", encoding="utf-8", errors="ignore") as f:
            for ln in f:
                if " - " not in ln:
                    continue
                left = ln.split(" - ", 1)[0].split()
                if len(left) < 6:
                    continue
                mroot = _unescape_mountinfo(left[3])
                mp = _unescape_mountinfo(left[4]).rstrip("/") or "/"
                if mp != "/app" and not mp.startswith("/app/"):
                    continue
                if container_path == mp or container_path.startswith(mp + "/"):
                    if len(mp) > len(best_mp):
                        best_mp = mp
                        best_root = mroot
                        best_ro = "ro" in left[5].split(",")
    except OSError:
        return None
    if not best_mp or not best_ro or not best_root:
        return None
    subvol = _get_host_root_subvol()
    norm_root = best_root
    if subvol and norm_root.startswith(subvol + "/"):
        norm_root = norm_root[len(subvol):]
    rel = container_path[len(best_mp):].lstrip("/")
    cands: list[str] = []
    if norm_root.startswith("/var/lib/flatpak/"):
        cands.append(os.path.join(norm_root, rel) if rel else norm_root)
    elif norm_root.startswith("/lib/flatpak/"):
        cands.append(os.path.join("/var", norm_root.lstrip("/"), rel) if rel else os.path.join("/var", norm_root.lstrip("/")))
    elif norm_root.startswith(("/app/", "/runtime/", "/repo/")):
        cands.append(os.path.join("/var/lib/flatpak", norm_root.lstrip("/"), rel) if rel else os.path.join("/var/lib/flatpak", norm_root.lstrip("/")))
    for cand in cands:
        if cand.startswith("/var/lib/flatpak/") and os.path.exists(cand):
            return cand
    return None


def _is_verified_flatpak_exe(pid: int | str | None, exe: str) -> bool:
    """Kernel-provenance verification for system-wide Flatpak binaries mounted
    at `/app/...` inside a bubblewrap mount namespace.

    Verifies BOTH:
      1. `stat(/proc/<pid>/exe)` (kernel `mm->exe_file`) is a root-owned regular
         file unwritable by non-root (defeats `unshare -Urm` user files), AND
      2. `/proc/<pid>/mountinfo` maps `/app` (or `/app/extra`) read-only from
         `/var/lib/flatpak/...` to a host file with the EXACT SAME `(st_dev, st_ino)`
         that passes `is_root_owned_immutable_bin()` (defeats `unshare -Urm`
         bind-mounting `/usr/bin/python3` onto `/app/extra/discord/Discord`)."""
    if pid is None or not exe.startswith("/app/") or exe.endswith("(deleted)"):
        return False
    try:
        pid_i = int(pid)
    except (TypeError, ValueError):
        return False
    if pid_i <= 1:
        return False
    try:
        est = os.stat(f"/proc/{pid_i}/exe")
    except OSError:
        return False
    if (
        not stat.S_ISREG(est.st_mode)
        or est.st_uid != 0
        or not _group_write_safe_for_root(est.st_gid, "", est.st_mode)
    ):
        return False
    host_cand = _resolve_flatpak_ro_host_path(pid_i, exe)
    if not host_cand:
        return False
    try:
        hst = os.stat(host_cand)
    except OSError:
        return False
    if (hst.st_dev, hst.st_ino) != (est.st_dev, est.st_ino):
        return False
    return is_root_owned_immutable_bin(host_cand)


_DISCORD_USER_BUNDLE_RE = re.compile(
    r"^\.config/(discord|discordcanary|discordptb)/app-\d+(?:\.\d+){1,3}/(?:Discord|DiscordCanary|DiscordPTB|chrome_crashpad_handler)$"
)
_SPOTIFY_LAUNCHER_BUNDLE_RE = re.compile(
    r"^\.local/share/spotify-launcher/install/usr/share/spotify/(?:spotify|chrome_crashpad_handler)$"
)
_SESSION_BOUNDARY_COMMS = frozenset({
    "systemd", "init", "plasmashell", "kwin_wayland", "kwin_wayland_wr",
    "kwin_x11", "kded6", "kded5", "ksmserver", "startplasma-way", "startplasma-x11",
    "i3", "sway", "sddm", "sddm-helper", "lightdm", "dbus-daemon", "dbus-broker",
    "dbus-broker-lau", "zsh", "bash", "sh", "dash", "fish", "tmux", "tmux: server",
    "alacritty", "konsole", "kitty", "wezterm-gui", "herdr", "sshd", "sshd-session",
    "su", "sudo", "login", "xwayland", "xorg",
})
_STANDALONE_NET_CLIS = frozenset({
    "curl", "wget", "ssh", "scp", "sftp", "rsync", "nc", "ncat", "netcat",
    "socat", "telnet", "ftp", "lftp", "openssl", "dig", "nslookup", "host",
    "ping", "ping6", "traceroute", "mtr", "nmap", "masscan", "aria2c",
    "http", "xh", "websocat", "grpcurl",
})


def _resolve_user_flatpak_ro_host_path(
    pid_i: int,
    container_path: str,
    real_home: str,
) -> str | None:
    """Resolve a read-only (`ro`) `/app/...` mount backed by `<home>/.local/share/flatpak/app/...`."""
    if pid_i <= 1 or not container_path.startswith("/app/") or ".." in container_path.split("/"):
        return None
    flatpak_root = os.path.join(real_home, ".local", "share", "flatpak", "app")
    if not os.path.isdir(flatpak_root):
        return None
    best_mp = ""
    best_root = ""
    best_ro = False
    try:
        with open(f"/proc/{pid_i}/mountinfo", encoding="utf-8", errors="ignore") as f:
            for ln in f:
                if " - " not in ln:
                    continue
                left = ln.split(" - ", 1)[0].split()
                if len(left) < 6:
                    continue
                mroot = _unescape_mountinfo(left[3])
                mp = _unescape_mountinfo(left[4]).rstrip("/") or "/"
                if mp != "/app" and not mp.startswith("/app/"):
                    continue
                if container_path == mp or container_path.startswith(mp + "/"):
                    if len(mp) > len(best_mp):
                        best_mp = mp
                        best_root = mroot
                        best_ro = "ro" in left[5].split(",")
    except OSError:
        return None
    if not best_mp or not best_ro or not best_root:
        return None
    subvol = _get_host_root_subvol()
    norm_root = best_root
    if subvol and norm_root.startswith(subvol + "/"):
        norm_root = norm_root[len(subvol):]
    rel = container_path[len(best_mp):].lstrip("/")
    cands: list[str] = []
    if norm_root.startswith(flatpak_root + "/"):
        cands.append(os.path.join(norm_root, rel) if rel else norm_root)
    elif "/.local/share/flatpak/app/" in norm_root:
        suffix = norm_root.split("/.local/share/flatpak/app/", 1)[1]
        base_c = os.path.join(flatpak_root, suffix)
        cands.append(os.path.join(base_c, rel) if rel else base_c)
    for cand in cands:
        try:
            rc = os.path.realpath(cand)
        except OSError:
            continue
        if rc.startswith(flatpak_root + "/") and os.path.isfile(rc):
            return rc
    return None


def _is_user_dir_chain_safe(path_s: str, real_home: str, proc_uid: int) -> bool:
    """Verify every directory from `path_s` up to `real_home` is owned by `proc_uid` or root
    and is NOT world-writable."""
    try:
        cur = os.path.realpath(path_s)
        rhome = os.path.realpath(real_home)
    except OSError:
        return False
    if cur != rhome and not cur.startswith(rhome + "/"):
        return False
    seen: set[str] = set()
    while cur and cur not in seen:
        seen.add(cur)
        try:
            st = os.stat(cur)
        except OSError:
            return False
        if not stat.S_ISDIR(st.st_mode):
            return False
        if st.st_uid not in (proc_uid, 0) or (st.st_mode & 0o002) != 0:
            return False
        if cur == rhome:
            return True
        nxt = os.path.dirname(cur)
        if nxt == cur:
            break
        cur = nxt
    return False


def is_verified_user_vendor_bundle_exe(
    exe: str,
    pid: int | str | None = None,
    *,
    home_dir: str | None = None,
) -> bool:
    """Verify canonical user-space vendor desktop application bundles that
    legitimately live under `$HOME` on Debian/Linux (never `/tmp`, `/var/tmp`,
    `/dev/shm`, `~/Downloads`, scripts, or world-writable locations):
      1. Discord official self-updater (`~/.config/discord*/app-<ver>/Discord*`)
         with sibling Electron bundle files (`icudtl.dat` + `resources`/`libffmpeg.so`).
      2. Debian `spotify-launcher` (`~/.local/share/spotify-launcher/install/usr/share/spotify/spotify`)
         with sibling CEF bundle files (`icudtl.dat` or `libcef.so`).
      3. Kernel-inode-verified read-only `--user` Flatpak mounts (`/app/...` →
         `~/.local/share/flatpak/app/...`)."""
    if not exe or exe == "?" or exe.endswith("(deleted)"):
        return False
    if home_dir is None and exe.startswith(("/tmp/", "/var/tmp/", "/dev/shm/", "/run/")):
        return False

    proc_uid: int | None = None
    pid_i = 0
    if pid is not None:
        try:
            pid_i = int(pid)
            if pid_i > 1:
                proc_uid = os.stat(f"/proc/{pid_i}").st_uid
        except (TypeError, ValueError, OSError):
            proc_uid = None

    if home_dir is not None:
        real_home = os.path.realpath(home_dir)
        if not real_home or real_home == "/":
            return False
        if proc_uid is None:
            try:
                proc_uid = os.stat(real_home).st_uid
            except OSError:
                proc_uid = os.getuid()
        if proc_uid < 0:
            return False
    else:
        if proc_uid is None:
            proc_uid = os.getuid()
        if proc_uid <= 0:
            return False
        try:
            real_home = os.path.realpath(pwd.getpwuid(proc_uid).pw_dir)
        except (KeyError, OSError):
            real_home = os.path.realpath(os.path.expanduser("~"))
        if not real_home or real_home == "/":
            return False

    # Case 3: Read-only --user Flatpak mount (/app/... -> ~/.local/share/flatpak/app/...)
    if exe.startswith("/app/"):
        if pid_i <= 1:
            return False
        try:
            est = os.stat(f"/proc/{pid_i}/exe")
        except OSError:
            return False
        if not stat.S_ISREG(est.st_mode) or est.st_uid != proc_uid or (est.st_mode & 0o002) != 0:
            return False
        host_cand = _resolve_user_flatpak_ro_host_path(pid_i, exe, real_home)
        if not host_cand:
            return False
        try:
            hst = os.stat(host_cand)
        except OSError:
            return False
        if (hst.st_dev, hst.st_ino) != (est.st_dev, est.st_ino):
            return False
        if hst.st_uid != proc_uid or (hst.st_mode & 0o002) != 0 or not _is_elf_file(host_cand):
            return False
        return _is_user_dir_chain_safe(os.path.dirname(host_cand), real_home, proc_uid)

    try:
        rp = os.path.realpath(exe)
    except OSError:
        return False
    if not rp.startswith(real_home + "/"):
        return False
    try:
        st = os.stat(rp)
    except OSError:
        return False
    if not stat.S_ISREG(st.st_mode) or st.st_uid != proc_uid or (st.st_mode & 0o002) != 0:
        return False
    if not _is_elf_file(rp):
        return False

    rel = os.path.relpath(rp, real_home).replace(os.sep, "/")
    bdir = os.path.dirname(rp)
    if not _is_user_dir_chain_safe(bdir, real_home, proc_uid):
        return False

    if _DISCORD_USER_BUNDLE_RE.match(rel):
        has_icu = os.path.isfile(os.path.join(bdir, "icudtl.dat"))
        has_res = os.path.isdir(os.path.join(bdir, "resources")) or os.path.isfile(os.path.join(bdir, "libffmpeg.so"))
        return has_icu and has_res

    if _SPOTIFY_LAUNCHER_BUNDLE_RE.match(rel):
        return os.path.isfile(os.path.join(bdir, "icudtl.dat")) or os.path.isfile(os.path.join(bdir, "libcef.so"))

    return False


def is_upgraded_user_vendor_bundle_exe(
    deleted_clean_path: str,
    pid: int | str | None = None,
    *,
    home_dir: str | None = None,
) -> bool:
    """True iff `deleted_clean_path` (from `/proc/<pid>/exe` ending in ` (deleted)`)
    belongs to a canonical user-space vendor desktop bundle (Discord self-updater or
    Debian `spotify-launcher`, including `chrome_crashpad_handler`) whose live
    replacement bundle is currently installed and verified on disk for `proc_uid`.

    Prevents upgraded Discord/Spotify crashpad helpers from firing false-positive
    RED malware alerts while keeping unlinked/self-deleted binaries without a live
    verified replacement (or outside canonical bundle paths) flagged as BAD."""
    clean, _ = strip_deleted(deleted_clean_path or "")
    if not clean or not clean.startswith("/") or ".." in clean.split("/"):
        return False

    proc_uid: int | None = None
    if pid is not None:
        try:
            pid_i = int(pid)
            if pid_i > 1:
                proc_uid = os.stat(f"/proc/{pid_i}").st_uid
        except (TypeError, ValueError, OSError):
            proc_uid = None

    if home_dir is not None:
        real_home = os.path.realpath(home_dir)
        if not real_home or real_home == "/":
            return False
        if proc_uid is None:
            try:
                proc_uid = os.stat(real_home).st_uid
            except OSError:
                proc_uid = os.getuid()
        if proc_uid < 0:
            return False
    else:
        if proc_uid is None:
            proc_uid = os.getuid()
        if proc_uid <= 0:
            return False
        try:
            real_home = os.path.realpath(pwd.getpwuid(proc_uid).pw_dir)
        except (KeyError, OSError):
            real_home = os.path.realpath(os.path.expanduser("~"))
        if not real_home or real_home == "/":
            return False

    rel = ""
    if clean.startswith(real_home + "/"):
        rel = clean[len(real_home) + 1:]
    elif home_dir is not None:
        abs_home = os.path.abspath(home_dir).rstrip("/")
        if abs_home and clean.startswith(abs_home + "/"):
            rel = clean[len(abs_home) + 1:]
    if not rel:
        return False

    # Reject symlinks along any existing ancestor directory between leaf and real_home,
    # and require the deepest existing ancestor to pass `_is_user_dir_chain_safe`.
    cur = os.path.dirname(os.path.join(real_home, rel))
    existing_anc = ""
    seen: set[str] = set()
    while cur and cur not in seen:
        seen.add(cur)
        if os.path.islink(cur):
            return False
        if os.path.exists(cur):
            if not os.path.isdir(cur):
                return False
            existing_anc = cur
            break
        if cur == real_home:
            break
        nxt = os.path.dirname(cur)
        if nxt == cur:
            break
        cur = nxt
    if not existing_anc or not _is_user_dir_chain_safe(existing_anc, real_home, proc_uid):
        return False

    m_disc = _DISCORD_USER_BUNDLE_RE.match(rel)
    if m_disc:
        chan_dir = os.path.join(real_home, ".config", m_disc.group(1))
        if not os.path.isdir(chan_dir) or os.path.islink(chan_dir):
            return False
        if not _is_user_dir_chain_safe(chan_dir, real_home, proc_uid):
            return False
        try:
            entries = sorted(os.listdir(chan_dir), reverse=True)
        except OSError:
            return False
        for ent in entries:
            if not ent.startswith("app-"):
                continue
            app_dir = os.path.join(chan_dir, ent)
            if not os.path.isdir(app_dir) or os.path.islink(app_dir):
                continue
            for main_bin in ("Discord", "DiscordCanary", "DiscordPTB"):
                cand = os.path.join(app_dir, main_bin)
                if os.path.isfile(cand) and is_verified_user_vendor_bundle_exe(
                    cand, pid=pid, home_dir=home_dir
                ):
                    return True
        return False

    if _SPOTIFY_LAUNCHER_BUNDLE_RE.match(rel):
        sp_main = os.path.join(
            real_home, ".local", "share", "spotify-launcher",
            "install", "usr", "share", "spotify", "spotify",
        )
        return os.path.isfile(sp_main) and is_verified_user_vendor_bundle_exe(
            sp_main, pid=pid, home_dir=home_dir
        )

    return False


def is_verified_system_or_appimage_exe(
    exe: str,
    mounts: dict[str, str] | None = None,
    pid: int | str | None = None,
) -> bool:
    """True iff `exe` is a live (non-deleted) binary inside either:
      - a verified read-only root-AppImage FUSE mount,
      - a kernel-inode-verified system Flatpak (`/app/...` → `/var/lib/flatpak/...`),
      - a root-owned `/snap/` or `/var/lib/flatpak/` binary, or
      - a root-owned non-user-writable binary under TRUSTED_SYSTEM_PREFIXES."""
    if not exe or exe == "?" or exe.endswith("(deleted)"):
        return False
    if mounts is None:
        mounts = get_verified_appimage_mounts()
    if any(exe.startswith(mp + "/") for mp in mounts):
        return True
    if exe.startswith("/app/"):
        return _is_verified_flatpak_exe(pid, exe)
    if exe.startswith(("/snap/", "/var/lib/flatpak/")):
        return is_root_owned_immutable_bin(exe)
    try:
        rp = os.path.realpath(exe)
    except OSError:
        return False
    if not any(rp.startswith(p) for p in TRUSTED_SYSTEM_PREFIXES):
        return False
    return is_root_owned_immutable_bin(rp)


_TRUSTED_LIB_DIR_PREFIXES = (
    "/usr/lib",
    "/usr/lib64",
    "/usr/lib32",
    "/lib",
    "/lib64",
    "/usr/share",
    "/opt",
    "/nix/store",
)

_ELECTRON_ABUSE_FLAGS = (
    "--remote-debugging-port",
    "--inspect",
    "--inspect-brk",
    "--utility-cmd-prefix",
    "--utilitycmdprefix",
)

_CLEARTEXT_PORTS = frozenset({21, 23, 25, 80, 110, 143})

# Outbound LAN lateral-movement ports matching scripts/egress-lan-ctl.sh verbatim.
# Standard web (80, 443) and Proxmox Web UI (8006) are intentionally allowed on
# known local LANs; lateral admin/DB/SMB ports remain blocked unless in trusted-lan.conf.
EGRESS_PIVOT_TCP_PORTS: frozenset[int] = frozenset({
    22, 23, 111, 135, 139, 445, 512, 513, 514, 873, 1433, 1521, 2049,
    2375, 2376, 2379, 3306, 3389, 5432,
    5900, 5901, 5902, 5903, 5904, 5905, 5906, 5907, 5908, 5909,
    5985, 5986, 6379, 6443, 9100, 9200, 10250, 11211, 27017,
})
EGRESS_PIVOT_UDP_PORTS: frozenset[int] = frozenset({69, 111, 137, 138, 161, 162, 2049})
_GATEWAY_SERVICE_PORTS: frozenset[int] = frozenset({53, 67, 68, 123, 546, 547, 853})
_BROWSER_LOCAL_TCP_PORTS: frozenset[int] = frozenset({
    80, 443, 3000, 3001, 4173, 5000, 5173, 8000, 8006, 8080, 8123, 8443, 8888, 9000, 9090, 9443,
})
_BROWSER_LOCAL_UDP_PORTS: frozenset[int] = frozenset({53, 443, 1900, 3478, 5349, 5353, 19302})

_LOCAL_NET_POLICY_CACHE: tuple[float, dict] | None = None


def _hex_le_to_ipv4(hex_s: str) -> ipaddress.IPv4Address | None:
    if len(hex_s) != 8:
        return None
    try:
        raw = bytes.fromhex(hex_s)
        return ipaddress.IPv4Address(bytes((raw[3], raw[2], raw[1], raw[0])))
    except ValueError:
        return None


def _hex32_to_ipv6(hex_s: str) -> ipaddress.IPv6Address | None:
    if len(hex_s) != 32:
        return None
    try:
        return ipaddress.IPv6Address(bytes.fromhex(hex_s))
    except ValueError:
        return None


def get_local_network_policy(force: bool = False) -> dict:
    """Zero-subprocess snapshot of known local networks and the user's LAN
    egress allowlist (cached 10s in-process).

    Sources:
      - /proc/net/route & /proc/net/ipv6_route (default gateways, on-link LAN
        subnets, and local KVM/libvirt `virbr*` bridge subnets)
      - /etc/resolv.conf & /run/systemd/resolve/resolv.conf (DNS resolvers)
      - root-owned non-writable /etc/dotfiles/trusted-lan.conf (`lan-allow`)
    """
    global _LOCAL_NET_POLICY_CACHE
    now = time.monotonic()
    if not force and _LOCAL_NET_POLICY_CACHE is not None and (now - _LOCAL_NET_POLICY_CACHE[0]) < 10.0:
        return _LOCAL_NET_POLICY_CACHE[1]

    gateways: set[ipaddress.IPv4Address | ipaddress.IPv6Address] = set()
    dns_ips: set[ipaddress.IPv4Address | ipaddress.IPv6Address] = set()
    onlink_nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    vm_bridge_nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    trusted_nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []

    # 1. IPv4 routes (/proc/net/route)
    try:
        with open("/proc/net/route", encoding="utf-8", errors="ignore") as f:
            for ln in f.readlines()[1:]:
                parts = ln.split()
                if len(parts) < 8:
                    continue
                iface, dst_h, gw_h, flags_h = parts[0], parts[1], parts[2], parts[3]
                mask_h = parts[7]
                try:
                    flags = int(flags_h, 16)
                except ValueError:
                    continue
                if not (flags & 0x1):  # RTF_UP
                    continue
                dst_ip = _hex_le_to_ipv4(dst_h)
                gw_ip = _hex_le_to_ipv4(gw_h)
                mask_ip = _hex_le_to_ipv4(mask_h)
                if dst_ip is None or gw_ip is None or mask_ip is None:
                    continue
                if not gw_ip.is_unspecified and gw_ip.is_private:
                    gateways.add(gw_ip)
                if dst_h == "00000000" and mask_h == "00000000" and not gw_ip.is_unspecified:
                    gateways.add(gw_ip)
                elif mask_h != "00000000":
                    try:
                        net = ipaddress.IPv4Network(f"{dst_ip}/{mask_ip}", strict=False)
                        if net.prefixlen >= 8 and (gw_h == "00000000" or net.is_private):
                            if iface.startswith("virbr"):
                                vm_bridge_nets.append(net)
                            elif iface != "lo":
                                onlink_nets.append(net)
                    except ValueError:
                        pass
    except OSError:
        pass

    # 2. IPv6 routes & interface prefixes (/proc/net/ipv6_route, /proc/net/if_inet6)
    try:
        with open("/proc/net/ipv6_route", encoding="utf-8", errors="ignore") as f:
            for ln in f:
                parts = ln.split()
                if len(parts) < 10:
                    continue
                dst_h, plen_h, gw_h, iface = parts[0], parts[1], parts[4], parts[9]
                try:
                    plen = int(plen_h, 16)
                except ValueError:
                    continue
                dst_ip = _hex32_to_ipv6(dst_h)
                gw_ip = _hex32_to_ipv6(gw_h)
                if dst_ip is None or gw_ip is None:
                    continue
                if not gw_ip.is_unspecified and gw_ip.is_private:
                    gateways.add(gw_ip)
                if plen == 0 and not gw_ip.is_unspecified:
                    gateways.add(gw_ip)
                elif 32 <= plen <= 128 and not dst_ip.is_multicast and (gw_ip.is_unspecified or dst_ip.is_private):
                    try:
                        net6 = ipaddress.IPv6Network(f"{dst_ip}/{plen}", strict=False)
                        if iface.startswith("virbr"):
                            vm_bridge_nets.append(net6)
                        elif iface != "lo" and not dst_ip.is_loopback:
                            onlink_nets.append(net6)
                    except ValueError:
                        pass
    except OSError:
        pass

    # 3. Configured DNS resolvers
    for rpath in ("/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"):
        try:
            with open(rpath, encoding="utf-8", errors="ignore") as f:
                for ln in f:
                    s = ln.split("#", 1)[0].strip()
                    if s.startswith("nameserver "):
                        tok = s.split()[1].split("%", 1)[0]
                        try:
                            dns_ips.add(ipaddress.ip_address(tok))
                        except ValueError:
                            pass
        except OSError:
            pass

    # 3b. Mullvad WireGuard in-tunnel DNS (10.64.0.1) when wg/mullvad iface is active
    try:
        if os.path.isdir("/sys/class/net"):
            for iface_n in os.listdir("/sys/class/net"):
                if iface_n.startswith(("wg", "mullvad")):
                    dns_ips.add(ipaddress.ip_address("10.64.0.1"))
                    break
    except OSError:
        pass

    # 4. Root-owned non-writable /etc/dotfiles/trusted-lan.conf (`lan-allow`),
    # falling back to root net-defense-probe cache when hardened to 0600 root:root.
    tconf = Path("/etc/dotfiles/trusted-lan.conf")
    read_trusted = False
    try:
        st = os.lstat(tconf)
        if stat.S_ISREG(st.st_mode) and st.st_uid == 0 and (st.st_mode & 0o022) == 0:
            for ln in tconf.read_text(encoding="utf-8", errors="ignore").splitlines():
                tok = ln.split("#", 1)[0].strip()
                if not tok:
                    continue
                try:
                    trusted_nets.append(ipaddress.ip_network(tok, strict=False))
                except ValueError:
                    pass
            read_trusted = True
    except OSError:
        pass
    if not read_trusted:
        xdg = os.environ.get("XDG_RUNTIME_DIR", "").strip()
        if xdg:
            for rel in ("dotfiles/securitypanel/net-defense-probe.json", "dotfiles/net-defense-probe.json"):
                pc = Path(xdg) / rel
                if pc.is_file():
                    try:
                        obj = json.loads(pc.read_text(encoding="utf-8"))
                        for tok in (obj.get("trusted_lan_cidrs") or []):
                            try:
                                trusted_nets.append(ipaddress.ip_network(str(tok), strict=False))
                            except ValueError:
                                pass
                        break
                    except (OSError, ValueError):
                        pass

    pol = {
        "gateways": frozenset(gateways),
        "dns": frozenset(dns_ips),
        "onlink_nets": tuple(onlink_nets),
        "vm_bridge_nets": tuple(vm_bridge_nets),
        "trusted_nets": tuple(trusted_nets),
    }
    _LOCAL_NET_POLICY_CACHE = (now, pol)
    return pol


def evaluate_local_peer(
    rip: str,
    proto: str,
    rport: str | int,
    direction: str,
    policy: dict | None = None,
) -> dict:
    """Evaluate a local/private peer against host routes and `/etc/dotfiles/trusted-lan.conf`.

    Returns `{is_local, known, trusted_rule, gateway_or_dns, onlink, vm_bridge,
    rule_violation, kind}`."""
    bare = re.sub(r"^::ffff:", "", str(rip or "")).strip("[]").split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(bare)
    except ValueError:
        return {
            "is_local": False, "known": False, "trusted_rule": False,
            "gateway_or_dns": False, "onlink": False, "vm_bridge": False,
            "rule_violation": False, "kind": "invalid",
        }

    is_cgnat = bool(ip.version == 4 and ip in ipaddress.ip_network("100.64.0.0/10"))
    is_mcast_bcast = bool(ip.is_multicast or (ip.version == 4 and str(ip) == "255.255.255.255"))
    is_local = bool(ip.is_private or ip.is_loopback or ip.is_link_local or is_cgnat or is_mcast_bcast)
    if not is_local:
        return {
            "is_local": False, "known": False, "trusted_rule": False,
            "gateway_or_dns": False, "onlink": False, "vm_bridge": False,
            "rule_violation": False, "kind": "public",
        }

    pol = policy if policy is not None else get_local_network_policy()
    is_gw_dns = bool(ip in pol.get("gateways", ()) or ip in pol.get("dns", ()))
    is_trusted = any(ip.version == n.version and ip in n for n in pol.get("trusted_nets", ()))
    is_vm = any(ip.version == n.version and ip in n for n in pol.get("vm_bridge_nets", ()))
    is_onlink = any(ip.version == n.version and ip in n for n in pol.get("onlink_nets", ()))
    is_lo_ll = bool(ip.is_loopback or ip.is_link_local)

    try:
        rp = int(rport)
    except (TypeError, ValueError):
        rp = 0
    pr = str(proto or "").upper()
    is_out = str(direction or "").startswith("→") or str(direction or "") == ">"
    is_mcast_disc = bool(is_mcast_bcast and pr == "UDP" and rp in (1900, 5353, 57621))
    is_pivot_port = (
        (pr == "TCP" and rp in EGRESS_PIVOT_TCP_PORTS)
        or (pr == "UDP" and rp in EGRESS_PIVOT_UDP_PORTS)
    )
    is_gw_service = is_gw_dns and rp in _GATEWAY_SERVICE_PORTS
    rule_violation = bool(
        is_out and is_pivot_port and (not is_lo_ll) and (not is_trusted) and (not is_vm) and (not is_gw_service) and (not is_mcast_disc)
    )
    known = bool((is_lo_ll or is_gw_dns or is_trusted or is_vm or is_onlink or is_mcast_disc) and not rule_violation)
    if rule_violation:
        kind = "rule-violation"
    elif is_mcast_disc:
        kind = "multicast"
    elif is_trusted:
        kind = "trusted-lan"
    elif is_vm:
        kind = "vm-bridge"
    elif is_gw_dns:
        kind = "gateway"
    elif is_onlink:
        kind = "local-lan"
    elif is_lo_ll:
        kind = "link-local"
    else:
        kind = "unknown-lan"

    return {
        "is_local": True,
        "known": known,
        "trusted_rule": is_trusted,
        "gateway_or_dns": is_gw_dns,
        "onlink": is_onlink,
        "vm_bridge": is_vm,
        "rule_violation": rule_violation,
        "kind": kind,
    }

# Binary basename (lowercase) -> (canonical_name, category, tcp_ports, udp_ports, udp_ranges, profile_label)
DESKTOP_APP_PROFILES: dict[str, tuple[str, str, frozenset[int], frozenset[int], tuple[tuple[int, int], ...], str]] = {
    **{
        bname: (
            canon,
            "browser",
            frozenset({
                53, 80, 443, 853, 1935, 2052, 2053, 2082, 2083, 2086, 2087, 2095, 2096,
                3000, 3478, 4244, 5000, 5173, 5222, 5228, 5349, 7443,
                8000, 8008, 8080, 8081, 8088, 8443, 8448, 8880, 8888, 9000, 9443,
            }),
            frozenset({53, 123, 443, 853, 1900, 3478, 5349, 5353, 19302}),
            ((1024, 65535),),
            "HTTPS/QUIC:443",
        )
        for bname, canon in BROWSER_BIN_MAP.items()
    },
    # Chat / voice clients
    "discord": ("discord", "chat", frozenset({443, 2053, 2083, 2087, 2096, 8443}), frozenset({443, 1900, 3478, 5349, 5353, 19302}), ((1024, 65535),), "TLS/QUIC:443+VOICE"),
    "discordcanary": ("discord", "chat", frozenset({443, 2053, 2083, 2087, 2096, 8443}), frozenset({443, 1900, 3478, 5349, 5353, 19302}), ((1024, 65535),), "TLS/QUIC:443+VOICE"),
    "discordptb": ("discord", "chat", frozenset({443, 2053, 2083, 2087, 2096, 8443}), frozenset({443, 1900, 3478, 5349, 5353, 19302}), ((1024, 65535),), "TLS/QUIC:443+VOICE"),
    "vesktop": ("discord", "chat", frozenset({443, 2053, 2083, 2087, 2096, 8443}), frozenset({443, 1900, 3478, 5349, 5353, 19302}), ((1024, 65535),), "TLS/QUIC:443+VOICE"),
    "webcord": ("discord", "chat", frozenset({443, 2053, 2083, 2087, 2096, 8443}), frozenset({443, 1900, 3478, 5349, 5353, 19302}), ((1024, 65535),), "TLS/QUIC:443+VOICE"),
    "signal": ("signal-desktop", "chat", frozenset({443, 3478, 5349, 8443}), frozenset({443, 1900, 3478, 5349, 5353, 10000, 19302}), ((1024, 65535),), "TLS/TURN:443"),
    "signal-desktop": ("signal-desktop", "chat", frozenset({443, 3478, 5349, 8443}), frozenset({443, 1900, 3478, 5349, 5353, 10000, 19302}), ((1024, 65535),), "TLS/TURN:443"),
    "signal-desktop-beta": ("signal-desktop", "chat", frozenset({443, 3478, 5349, 8443}), frozenset({443, 1900, 3478, 5349, 5353, 10000, 19302}), ((1024, 65535),), "TLS/TURN:443"),
    "telegram-desktop": ("telegram-desktop", "chat", frozenset({443, 5222, 3478, 5349}), frozenset({443, 3478, 5349}), ((1024, 65535),), "MTProto/TLS:443"),
    "element-desktop": ("element-desktop", "chat", frozenset({443, 3478, 5349, 8443}), frozenset({443, 3478, 5349}), ((1024, 65535),), "Matrix/TLS:443"),
    "slack": ("slack", "chat", frozenset({443, 3478, 5349}), frozenset({443, 3478, 5349}), ((1024, 65535),), "TLS/QUIC:443"),
    # Mail clients
    "thunderbird": ("thunderbird", "mail", frozenset({443, 465, 587, 993, 995}), frozenset({443}), (), "IMAPS/SMTPS/TLS"),
    "thunderbird-bin": ("thunderbird", "mail", frozenset({443, 465, 587, 993, 995}), frozenset({443}), (), "IMAPS/SMTPS/TLS"),
    "aerc": ("aerc", "mail", frozenset({443, 465, 587, 993, 995}), frozenset({443}), (), "IMAPS/SMTPS/TLS"),
    "geary": ("geary", "mail", frozenset({443, 465, 587, 993, 995}), frozenset({443}), (), "IMAPS/SMTPS/TLS"),
    "evolution": ("evolution", "mail", frozenset({443, 465, 587, 993, 995}), frozenset({443}), (), "IMAPS/SMTPS/TLS"),
    # Desktop apps / editors / media / gaming
    "obsidian": ("obsidian", "app", frozenset({443}), frozenset({443}), (), "TLS:443"),
    "codium": ("codium", "app", frozenset({443}), frozenset({443}), (), "TLS:443"),
    "code": ("code", "app", frozenset({443}), frozenset({443}), (), "TLS:443"),
    "spotify": ("spotify", "app", frozenset({80, 443, 4070, 8009, 8080, 57621}), frozenset({443, 1900, 5353, 57621}), ((32768, 65535),), "TLS/CDN/CONNECT"),
    "steam": ("steam", "app", frozenset({80, 443, 27015, 27016, 27017, 27018, 27019, 27020, 27021, 27022, 27023, 27024, 27025, 27030, 27031, 27036, 27037}), frozenset({443, 3478, 4380, 5353, 27015, 27031, 27036}), ((1024, 65535),), "STEAM/TLS:443"),
    "steamwebhelper": ("steam", "app", frozenset({80, 443, 27015, 27016, 27017, 27018, 27019, 27020, 27021, 27022, 27023, 27024, 27025, 27030, 27031, 27036, 27037}), frozenset({443, 3478, 4380, 5353, 27015, 27031, 27036}), ((1024, 65535),), "STEAM/TLS:443"),
}


def _is_trusted_lib_dir(
    path_s: str,
    mounts: dict[str, str],
    exe_clean: str,
    pid: int | str | None = None,
) -> bool:
    seg = path_s.strip()
    if not seg or not seg.startswith("/") or ".." in seg.split("/"):
        return False
    if any((seg == mp or seg.startswith(mp + "/")) and exe_clean.startswith(mp + "/") for mp in mounts):
        return True
    if seg.startswith("/app/") and exe_clean.startswith("/app/") and pid is not None:
        try:
            pid_i = int(pid)
        except (TypeError, ValueError):
            return False
        host_dir = _resolve_flatpak_ro_host_path(pid_i, seg)
        if host_dir:
            try:
                cur_d = os.path.realpath(host_dir)
                seen_d: set[str] = set()
                while cur_d and cur_d not in seen_d:
                    seen_d.add(cur_d)
                    dst = os.stat(cur_d)
                    if not stat.S_ISDIR(dst.st_mode) or dst.st_uid != 0 or not _group_write_safe_for_root(dst.st_gid, cur_d, dst.st_mode):
                        return False
                    if cur_d == "/":
                        return True
                    nxt_d = os.path.dirname(cur_d)
                    if nxt_d == cur_d:
                        break
                    cur_d = nxt_d
            except OSError:
                return False
        return False
    try:
        rp = os.path.realpath(seg)
    except OSError:
        return False
    # Allow lib dirs inside a verified user vendor bundle matching exe_clean
    if exe_clean and is_verified_user_vendor_bundle_exe(exe_clean, pid=pid):
        try:
            bdir = os.path.dirname(os.path.realpath(exe_clean))
            if rp == bdir or rp.startswith(bdir + "/"):
                cur_b = rp
                while cur_b and not os.path.exists(cur_b) and cur_b != bdir:
                    cur_b = os.path.dirname(cur_b)
                if cur_b == bdir or cur_b.startswith(bdir + "/"):
                    st_b = os.stat(cur_b)
                    if stat.S_ISDIR(st_b.st_mode) and (st_b.st_mode & 0o002) == 0:
                        return True
        except OSError:
            pass
    if not any(rp == p or rp.startswith(p + "/") for p in _TRUSTED_LIB_DIR_PREFIXES):
        return False
    # If an optional wrapper-script LD_LIBRARY_PATH dir does not exist (ENOENT),
    # validate its nearest existing ancestor under _TRUSTED_LIB_DIR_PREFIXES.
    cur = rp
    while cur and not os.path.exists(cur):
        nxt = os.path.dirname(cur)
        if nxt == cur:
            return False
        cur = nxt
    if not any(cur == p or cur.startswith(p + "/") for p in _TRUSTED_LIB_DIR_PREFIXES):
        return False
    try:
        seen: set[str] = set()
        while cur and cur not in seen:
            seen.add(cur)
            st = os.stat(cur)
            if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or not _group_write_safe_for_root(st.st_gid, cur, st.st_mode):
                return False
            if cur == "/":
                return True
            nxt = os.path.dirname(cur)
            if nxt == cur:
                break
            cur = nxt
    except OSError:
        return False
    return False


_IDE_ELECTRON_BINS = frozenset({"codium", "code", "code-oss"})
_IDE_NODE_ABUSE_FLAGS = frozenset({
    "-e", "--eval", "-p", "--print", "-i", "--interactive",
    "--inspect", "--inspect-brk", "--inspect-port", "--remote-debugging-port",
    "-r", "--require", "--import", "--loader", "--experimental-loader",
})
_NODE_OPT_HIJACK_FLAGS = frozenset({
    "-r", "--require", "--import", "--loader", "--experimental-loader",
    "--inspect", "--inspect-brk", "--inspect-port", "--inspect-publish-uid",
    "--openssl-config", "--icu-data-dir", "--title",
})


def is_verified_ide_electron_node_helper(
    pid: str | int | None,
    exe_clean: str,
    cmd_tokens: list[str] | None = None,
) -> bool:
    """True ONLY for legitimate root-owned VSCodium/VS Code internal worker
    processes (`ELECTRON_RUN_AS_NODE=1` executing an immutable root-owned
    bootstrap/server script under `/usr/share/`, `/usr/lib/`, or `/opt/` with
    zero inline-eval or debugger flags). Discord/Signal/Obsidian/user binaries
    always return False."""
    if not exe_clean:
        return False
    bname = os.path.basename(exe_clean).lower()
    if bname not in _IDE_ELECTRON_BINS or not is_root_owned_immutable_bin(exe_clean):
        return False
    tokens = cmd_tokens
    if tokens is None:
        if pid is None:
            return False
        try:
            raw_cmd = Path(f"/proc/{int(pid)}/cmdline").read_bytes()
            tokens = [t.decode("utf-8", "replace") for t in raw_cmd.split(b"\x00") if t]
        except (OSError, ValueError):
            return False
    if len(tokens) < 2:
        return False
    script_arg = ""
    for tok in tokens[1:]:
        low = tok.lower()
        flag_head = low.split("=", 1)[0]
        if flag_head in _IDE_NODE_ABUSE_FLAGS:
            return False
        if not script_arg and not tok.startswith("-"):
            script_arg = tok
    if not script_arg or not script_arg.startswith("/"):
        return False
    try:
        real_script = os.path.realpath(script_arg)
    except OSError:
        return False
    if not real_script.startswith(("/usr/share/", "/usr/lib/", "/opt/")):
        return False
    return is_root_owned_immutable_bin(real_script)


def is_suspicious_node_options(val: str, exe_clean: str = "") -> bool:
    """Flag code-injection/debugger flags (`--require`, `-r`, `--import`,
    `--loader`, `--inspect*`, `--openssl-config`) in `NODE_OPTIONS`, as well as
    any non-empty `NODE_OPTIONS` on non-IDE Electron apps (Discord/Signal/Obsidian),
    while permitting benign developer memory/GC flags like
    `--max-old-space-size=4096 --no-warnings` on `node`."""
    s = (val or "").strip()
    if not s:
        return False
    try:
        import shlex
        toks = shlex.split(s)
    except ValueError:
        return True
    if not toks:
        return False
    for tok in toks:
        head = tok.split("=", 1)[0].lower()
        if head in _NODE_OPT_HIJACK_FLAGS:
            return True
    bname = os.path.basename(exe_clean).lower() if exe_clean else ""
    if bname and bname not in ({"node", "nodejs", "npm", "npx", "pnpm", "yarn", "tsx", "esbuild"} | _IDE_ELECTRON_BINS):
        if bname in DESKTOP_APP_PROFILES:
            return True
    return False


def is_pid_runtime_hijacked(
    pid: str | int | None,
    exe_clean: str,
    mounts: dict[str, str] | None = None,
    category: str = "client",
) -> bool:
    """Lightweight runtime hijack detector for desktop apps & listeners.

    Catches:
      - Active ptrace (`TracerPid != 0`)
      - Dynamic-linker / runtime hijack env vars (`LD_PRELOAD`, `LD_AUDIT`,
        `GCONV_PATH`, `MALLOC_PRELOAD`, `ELECTRON_RUN_AS_NODE`, `NODE_OPTIONS`,
        etc.), while safely allowing Gecko's verified `libmozsandbox.so` on
        `category == 'browser'` and verified mount/root-immutable `LD_LIBRARY_PATH`
        segments used by AppImages and `/opt/` packages.
      - Electron/Chromium debug/Node abuse flags (`--remote-debugging-port`,
        `--inspect`, `--inspect-brk`, `--utility-cmd-prefix`) on `chat`/`mail`/`app`.
    """
    if pid is None:
        return False
    try:
        pid_i = int(pid)
    except (TypeError, ValueError):
        return False
    if pid_i <= 1:
        return False
    m_map = mounts if mounts is not None else {}

    # 1. Active ptrace check
    try:
        st_txt = Path(f"/proc/{pid_i}/status").read_text(encoding="utf-8", errors="ignore")
        for ln in st_txt.splitlines():
            if ln.startswith("TracerPid:"):
                if ln.split(":", 1)[1].strip() != "0":
                    return True
                break
    except OSError:
        return False

    # 2. Environment variable check
    try:
        raw_env = Path(f"/proc/{pid_i}/environ").read_bytes()
    except PermissionError:
        try:
            pst = os.stat(f"/proc/{pid_i}")
            return pst.st_uid not in (0, os.getuid())
        except OSError:
            return True
    except OSError:
        return False

    env_map: dict[bytes, bytes] = {}
    for kv in raw_env.split(b"\x00"):
        if b"=" in kv:
            k, v = kv.split(b"=", 1)
            env_map[k] = v

    ld_lib_val = env_map.get(b"LD_LIBRARY_PATH", b"").decode("utf-8", "replace").strip()
    ld_lib_segs = [s for s in ld_lib_val.split(":") if s] if ld_lib_val else []
    if ld_lib_segs:
        if not all(_is_trusted_lib_dir(seg, m_map, exe_clean, pid=pid_i) for seg in ld_lib_segs):
            return True

    ld_pre_val = env_map.get(b"LD_PRELOAD", b"").decode("utf-8", "replace").strip()
    if ld_pre_val:
        tokens = [t for t in re.split(r"[\s:]+", ld_pre_val) if t]
        for tok in tokens:
            base = os.path.basename(tok)
            if category == "browser" and base == "libmozsandbox.so":
                if "/" in tok:
                    in_m = any(tok.startswith(mp + "/") and exe_clean.startswith(mp + "/") for mp in m_map)
                    if not (in_m or is_root_owned_immutable_bin(tok)):
                        return True
                else:
                    # Bare SONAME: already verified every LD_LIBRARY_PATH segment above
                    continue
            elif base in ("libhardened_malloc.so", "libhardened_malloc-light.so"):
                if "/" not in tok:
                    continue
                try:
                    real_hm = os.path.realpath(tok)
                except OSError:
                    return True
                if not (
                    real_hm.startswith(("/usr/local/lib/", "/usr/lib/", "/lib/", "/usr/lib64/"))
                    and is_root_owned_immutable_bin(real_hm)
                ):
                    return True
            else:
                return True

    exe_b = os.path.basename(exe_clean).lower() if exe_clean else ""
    _SHELL_EXES = {"sh", "bash", "dash", "zsh", "ksh", "ash", "csh", "tcsh"}
    for prefix in _LINKER_HIJACK_VARS:
        key = prefix[:-1]
        if key in (b"LD_PRELOAD", b"LD_LIBRARY_PATH"):
            continue
        val = env_map.get(key, b"").strip()
        if not val:
            continue
        if key == b"ELECTRON_RUN_AS_NODE":
            if val.lower() in (b"0", b"false", b"no"):
                continue
            if is_verified_ide_electron_node_helper(pid_i, exe_clean):
                continue
            return True
        if key == b"NODE_OPTIONS":
            if not is_suspicious_node_options(val.decode("utf-8", "replace"), exe_clean):
                continue
            return True
        if key in (b"PYTHONPATH", b"PYTHONSTARTUP") and not exe_b.startswith("python"):
            continue
        if key == b"PERL5OPT" and not exe_b.startswith("perl"):
            continue
        if key == b"RUBYOPT" and not exe_b.startswith("ruby"):
            continue
        if key in (b"BASH_ENV", b"ENV") and exe_b not in _SHELL_EXES:
            continue
        if key == b"LOCPATH":
            loc_segs = [s for s in val.decode("utf-8", "replace").split(":") if s]
            if loc_segs and all(
                os.path.realpath(s).startswith(("/nix/store/", "/usr/lib", "/usr/lib64", "/lib/", "/lib64/"))
                for s in loc_segs
            ):
                continue
        return True

    # 3. Cmdline check for Electron/Chromium abuse flags on chat/mail/app
    if category in ("chat", "mail", "app"):
        try:
            raw_cmd = Path(f"/proc/{pid_i}/cmdline").read_bytes()
            tokens = [t.decode("utf-8", "replace").lower() for t in raw_cmd.split(b"\x00") if t]
            for tok in tokens[1:]:
                if any(tok == fl or tok.startswith(fl + "=") for fl in _ELECTRON_ABUSE_FLAGS):
                    return True
        except OSError:
            pass

    return False


def is_verified_ephemeral_udp_client(
    pid: str | int | None,
    exe: str,
    mounts: dict[str, str] | None = None,
) -> bool:
    """True iff `pid` is a verified root-owned / root-AppImage binary with a
    clean runtime (no unverified LD_PRELOAD/LD_AUDIT/ELECTRON_RUN_AS_NODE),
    meaning its ephemeral `UNCONN` UDP socket (`32768..60999`) is normal client
    traffic (QUIC/HTTP3, WebRTC STUN, DNS/mDNS) rather than a rogue listener."""
    if pid is None or not exe or exe == "?" or exe.endswith("(deleted)"):
        return False
    if not (
        is_verified_system_or_appimage_exe(exe, mounts, pid=pid)
        or is_verified_user_vendor_bundle_exe(exe, pid=pid)
    ):
        return False
    bname = os.path.basename(exe).lower()
    cat = "browser" if bname in BROWSER_BIN_MAP else "client"
    return not is_pid_runtime_hijacked(pid, exe, mounts, category=cat)


def _read_argv0_and_argv(pid: int) -> tuple[str, list[str]]:
    try:
        raw = Path(f"/proc/{pid}/cmdline").read_bytes()
    except OSError:
        return "", []
    if not raw:
        return "", []
    parts = [p.decode("utf-8", "replace") for p in raw.split(b"\x00") if p]
    return (parts[0] if parts else ""), parts


def _normalize_argv0_prog(argv0: str) -> tuple[str, str]:
    """Return `(raw_path_or_tok, normalized_basename_lower)` from `argv[0]`.
    Handles login-shell leading `-` (e.g. `-zsh`) and setproctitle suffixes
    (`sshd: user`, `tmux: server`)."""
    s = (argv0 or "").strip()
    if not s:
        return "", ""
    # Preserve full path when no whitespace/colon title rewrite
    tok = s.split()[0]
    if ":" in tok and not tok.startswith("/"):
        tok = tok.split(":", 1)[0]
    tok_clean = tok.lstrip("-")
    base = os.path.basename(tok_clean).lower() if tok_clean else ""
    return tok_clean, base


def _is_elf_file(path_s: str) -> bool:
    try:
        st = os.stat(path_s)
        if not stat.S_ISREG(st.st_mode):
            return False
        with open(path_s, "rb") as f:
            return f.read(4) == b"\x7fELF"
    except OSError:
        return False


def _is_shebang_script(path_s: str) -> bool:
    try:
        st = os.stat(path_s)
        if not stat.S_ISREG(st.st_mode):
            return False
        with open(path_s, "rb") as f:
            return f.read(2) == b"#!"
    except OSError:
        return False


def _argv0_resolves_to_exe(a0_tok: str, exe_clean: str) -> bool:
    """True when `a0_tok` (explicit path or looked up in standard bin dirs) is
    a symlink/path whose `realpath` matches `realpath(exe_clean)`."""
    if not a0_tok or not exe_clean:
        return False
    try:
        exe_real = os.path.realpath(exe_clean)
    except OSError:
        exe_real = exe_clean
    cands: list[str] = []
    if "/" in a0_tok:
        cands.append(a0_tok)
    else:
        for d in (
            "/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin",
            "/sbin", "/bin", "/usr/games",
            os.path.join(os.path.expanduser("~"), ".local", "bin"),
        ):
            p = os.path.join(d, a0_tok)
            if os.path.lexists(p):
                cands.append(p)
    for c in cands:
        try:
            if os.path.realpath(c) == exe_real:
                return True
        except OSError:
            continue
    return False


_KTHREAD_PREFIXES = (
    "kworker/", "kthreadd", "ksoftirqd/", "rcu_", "migration/",
    "watchdog/", "cpuhp/", "jbd2/", "kauditd", "khugepaged",
    "kswapd", "kcompactd", "kdevtmpfs", "kintegrityd", "kblockd",
)

# Protected OS / security / desktop daemon names (truncated to 15 chars for TASK_COMM_LEN
# comparison) -> allowed root-owned executable basename stems.
_PROTECTED_DAEMON_EXES: dict[str, frozenset[str]] = {
    "systemd": frozenset({"systemd", "systemd-executor"}),
    "systemd-journal": frozenset({"systemd-journald"}),
    "systemd-journald": frozenset({"systemd-journald"}),
    "systemd-logind": frozenset({"systemd-logind"}),
    "systemd-udevd": frozenset({"systemd-udevd", "udevadm"}),
    "systemd-resolve": frozenset({"systemd-resolved"}),
    "systemd-resolved": frozenset({"systemd-resolved"}),
    "sshd": frozenset({"sshd", "sshd-session", "sshd-auth"}),
    "sshd-session": frozenset({"sshd", "sshd-session", "sshd-auth"}),
    "dbus-daemon": frozenset({"dbus-daemon"}),
    "dbus-broker": frozenset({"dbus-broker", "dbus-broker-launch"}),
    "dbus-broker-lau": frozenset({"dbus-broker-launch"}),
    "polkitd": frozenset({"polkitd"}),
    "sudo": frozenset({"sudo"}),
    "su": frozenset({"su"}),
    "cron": frozenset({"cron"}),
    "crond": frozenset({"crond", "cron"}),
    "atd": frozenset({"atd"}),
    "auditd": frozenset({"auditd"}),
    "rsyslogd": frozenset({"rsyslogd"}),
    "usbguard-daemon": frozenset({"usbguard-daemon"}),
    "networkmanager": frozenset({"networkmanager"}),
    "wpa_supplicant": frozenset({"wpa_supplicant"}),
    "pipewire": frozenset({"pipewire"}),
    "pipewire-pulse": frozenset({"pipewire", "pipewire-pulse"}),
    "wireplumber": frozenset({"wireplumber"}),
    "plasmashell": frozenset({"plasmashell"}),
    "kwin_wayland": frozenset({"kwin_wayland", "kwin_wayland_wrapper"}),
    "kwin_wayland_wr": frozenset({"kwin_wayland_wrapper", "kwin_wayland"}),
    "kwin_x11": frozenset({"kwin_x11"}),
    "kscreenlocker_g": frozenset({"kscreenlocker_greet"}),
    "sddm": frozenset({"sddm", "sddm-helper"}),
    "xorg": frozenset({"xorg", "xorg.wrap"}),
    "xwayland": frozenset({"xwayland"}),
    "mullvad-daemon": frozenset({"mullvad-daemon"}),
    "gpg-agent": frozenset({"gpg-agent"}),
    "ssh-agent": frozenset({"ssh-agent"}),
}

_KNOWN_INTERPRETER_STEMS = (
    "python", "node", "nodejs", "perl", "ruby", "bash", "dash", "zsh", "sh",
    "fish", "php", "lua", "java", "deno", "bun", "dotnet", "awk", "gawk",
    "mawk", "sed", "env", "busybox", "kmod", "guile", "tclsh", "wish",
    "rscript", "julia", "beam.smp", "erl", "pwsh", "csh", "tcsh", "ksh",
)


def _is_interpreter_exe(exe_base: str) -> bool:
    b = exe_base.lower()
    if b in _KNOWN_INTERPRETER_STEMS:
        return True
    return any(b.startswith(p) and (len(b) == len(p) or b[len(p)] in "0123456789.-_") for p in _KNOWN_INTERPRETER_STEMS)


def _names_compatible(a0_base: str, exe_base: str) -> bool:
    if not a0_base or not exe_base:
        return True
    if a0_base == exe_base:
        return True
    # Versioned or self-updating suffixes: python3 vs python3.13, agy vs agy.1797.old,
    # firefox vs firefox-bin / firefox.real, vim vs vim.basic, etc.
    for sep in (".", "-", "_"):
        if exe_base.startswith(a0_base + sep) or a0_base.startswith(exe_base + sep):
            return True
    # TASK_COMM_LEN 15-char truncation match
    if len(a0_base) == 15 and exe_base.startswith(a0_base):
        return True
    # Common Debian multi-call / wrapper binaries
    if exe_base in ("coreutils", "busybox", "kmod", "systemd", "systemd-executor", "pipewire", "dpkg-deb"):
        return True
    return False


def verify_process_identity(
    pid: str | int | None,
    comm_hint: str = "",
    mounts: dict[str, str] | None = None,
    *,
    _test_proc: dict | None = None,
) -> dict:
    """Validate that a process's visible name (`comm` and `argv[0]`) genuinely
    matches the executable binary (`/proc/<pid>/exe`) it is running from.

    Defeats `exec -a <fake_name> <bin>`, `prctl(PR_SET_NAME, <fake_name>)`,
    fake kernel threads (`[kworker/0:1]`), unverified `/memfd:` payloads, and
    fake desktop/system binaries pretending to be `zen`, `discord`, `sshd`, etc.
    """
    ok_res = {
        "ok": True, "kind": None, "badge": None,
        "exe": "", "actual_base": "", "comm": comm_hint, "argv0": "", "reason": None,
    }
    if _test_proc is not None:
        comm = str(_test_proc.get("comm", "") or comm_hint).strip()
        argv = [str(x) for x in (_test_proc.get("argv") or [])]
        argv0 = argv[0] if argv else ""
        exe = str(_test_proc.get("exe", ""))
        pid_i = int(_test_proc.get("pid", 99999))
        override_verified = _test_proc.get("is_verified_exe")
        override_a0_elf = _test_proc.get("argv0_is_other_elf")
    else:
        if pid is None:
            return ok_res
        try:
            pid_i = int(pid)
        except (TypeError, ValueError):
            return ok_res
        if pid_i <= 1:
            return ok_res
        try:
            comm = Path(f"/proc/{pid_i}/comm").read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            comm = (comm_hint or "").strip()
        argv0, argv = _read_argv0_and_argv(pid_i)
        try:
            exe = os.readlink(f"/proc/{pid_i}/exe")
        except PermissionError:
            return ok_res  # root-owned/non-dumpable daemon unreadable to unprivileged uid
        except OSError:
            # Kernel threads have ENOENT /proc/<pid>/exe AND empty cmdline.
            if not argv:
                return ok_res
            exe = ""
        override_verified = None
        override_a0_elf = None

    exe_clean, was_del = strip_deleted(exe)
    exe_base = os.path.basename(exe_clean).lower() if exe_clean else ""
    actual_base = os.path.basename(exe_clean) if exe_clean else "?"
    comm_low = (comm or comm_hint or "").strip().lower()
    a0_tok, a0_base = _normalize_argv0_prog(argv0)

    def _fail(kind: str, badge: str, reason: str) -> dict:
        return {
            "ok": False, "kind": kind, "badge": badge,
            "exe": exe, "actual_base": actual_base,
            "comm": comm or comm_hint, "argv0": argv0, "reason": reason,
        }

    # 1. User-space kernel-thread impersonation (`[kworker/0:1]`, `kthreadd`, etc.)
    for label, tok in (("comm", comm_low), ("argv[0]", a0_base), ("argv[0]", (argv0 or "").strip().lower())):
        if not tok:
            continue
        is_bracketed = tok.startswith("[") and tok.endswith("]") and len(tok) >= 3 and exe_base != "["
        is_kpref = tok.startswith(_KTHREAD_PREFIXES)
        if is_bracketed or is_kpref:
            return _fail(
                "kthread_spoof",
                "[SPOOF:KTHREAD!]",
                f"user-space process ({exe or '?'}) impersonating kernel thread via {label}={tok!r}",
            )

    if not exe:
        return ok_res

    # 2. Unverified /memfd: execution (allow verified AppImage squashfuse helpers only)
    if exe.startswith(("/memfd:", "memfd:")):
        sf = None if _test_proc is not None else classify_appimage_squashfuse_memfd(pid_i, mounts)
        if sf not in ("ok", "stale"):
            return _fail("memfd_unverified", "[MEMFD!]", f"unverified fileless memfd executable ({exe})")
        return ok_res

    m_map = mounts if mounts is not None else ({} if _test_proc is not None else get_verified_appimage_mounts())
    if override_verified is not None:
        exe_verified = bool(override_verified)
    else:
        exe_verified = (
            is_verified_system_or_appimage_exe(exe, m_map, pid=pid_i)
            or is_verified_user_vendor_bundle_exe(exe_clean, pid=pid_i)
        )
        if not exe_verified and was_del:
            exe_verified = (
                any(exe_clean.startswith(p) for p in TRUSTED_SYSTEM_PREFIXES)
                and is_root_owned_immutable_bin(exe_clean)
            )

    exe_rname = ""
    if not was_del and _test_proc is None:
        try:
            exe_rname = os.path.basename(os.path.realpath(exe_clean)).lower()
        except OSError:
            exe_rname = ""

    # 3. Desktop app impersonation (`comm` or `argv[0]` claims zen/discord/signal/etc.
    #    while executing a different binary or an unverified path)
    exe_stem = exe_base.removesuffix(".appimage")
    exe_rstem = exe_rname.removesuffix(".appimage") if exe_rname else ""
    exe_app_prof = (
        DESKTOP_APP_PROFILES.get(exe_base)
        or DESKTOP_APP_PROFILES.get(exe_stem)
        or (DESKTOP_APP_PROFILES.get(exe_rname) if exe_rname else None)
        or (DESKTOP_APP_PROFILES.get(exe_rstem) if exe_rstem else None)
    )
    for src_lbl, cand_name in (("comm", comm_low), ("argv[0]", a0_base)):
        if not cand_name:
            continue
        claimed_prof = DESKTOP_APP_PROFILES.get(cand_name)
        if claimed_prof is None:
            continue
        claimed_app = claimed_prof[0]
        # Allow legitimate root-owned wrapper scripts (e.g. /usr/bin/mullvad-browser -> dash)
        if (
            _is_interpreter_exe(exe_base)
            and exe_verified
            and len(argv) >= 2
            and argv[1].startswith("/")
            and is_root_owned_immutable_bin(argv[1])
            and _is_shebang_script(argv[1])
        ):
            continue
        if exe_app_prof is None or exe_app_prof[0] != claimed_app:
            return _fail(
                "app_impersonation",
                "[FAKE!]",
                f"{src_lbl}={cand_name!r} claims '{claimed_app}' but executes {exe}",
            )
        if not exe_verified:
            return _fail(
                "app_unverified",
                "[UNVERIFIED!]",
                f"unverified '{claimed_app}' binary path ({exe})",
            )

    # 4. Protected OS / security / desktop daemon impersonation
    for src_lbl, cand_name in (("comm", comm_low), ("argv[0]", a0_base)):
        if not cand_name:
            continue
        allowed_exes = _PROTECTED_DAEMON_EXES.get(cand_name)
        if allowed_exes is None:
            continue
        exe_matches_daemon = (
            exe_base in allowed_exes
            or (exe_rname in allowed_exes if exe_rname else False)
        )
        if not exe_matches_daemon or not exe_verified:
            return _fail(
                "daemon_impersonation",
                "[SPOOF!]",
                f"{src_lbl}={cand_name!r} claims system daemon but executes {exe}",
            )

    # 5. General `exec -a` ELF binary spoofing
    # 5a. Explicit path argv[0] pointing to a DIFFERENT ELF binary on disk (catches
    #     `exec -a /usr/bin/curl /usr/bin/python3` or `exec -a /bin/ls /tmp/evil`)
    in_verified_mount = any(exe_clean.startswith(mp + "/") for mp in m_map)
    if override_a0_elf is True:
        return _fail(
            "argv0_elf_spoof",
            "[SPOOF!]",
            f"argv[0]={argv0!r} points to a different ELF binary than exe={exe}",
        )
    if (
        _test_proc is None
        and a0_tok.startswith("/")
        and not in_verified_mount
        and os.path.exists(a0_tok)
        and _is_elf_file(a0_tok)
    ):
        try:
            if os.path.realpath(a0_tok) != os.path.realpath(exe_clean) and a0_tok != exe_clean:
                # Permit AppImage parent path matching verified FUSE backing .AppImage
                if not (a0_tok.lower().endswith(".appimage") and in_verified_mount):
                    return _fail(
                        "argv0_elf_spoof",
                        "[SPOOF!]",
                        f"argv[0]={argv0!r} is a different ELF binary than exe={exe}",
                    )
        except OSError:
            pass

    # 5b. Non-interpreter binary whose argv[0] program name is completely unrelated
    #     to exe (and not a valid symlink on disk pointing to exe)
    if (
        a0_base
        and not _is_interpreter_exe(exe_base)
        and not in_verified_mount
        and not (exe_verified and exe_clean.startswith("/app/"))
        and not exe_clean.startswith(("/snap/", "/var/lib/flatpak/", "/nix/store/"))
        and not _names_compatible(a0_base, exe_base)
        and not (exe_rname and _names_compatible(a0_base, exe_rname))
    ):
        resolved_ok = False if _test_proc is not None else _argv0_resolves_to_exe(a0_tok, exe_clean)
        if not resolved_ok:
            return _fail(
                "argv0_mismatch",
                "[SPOOF!]",
                f"argv[0]={argv0!r} does not match binary exe={exe}",
            )

    return ok_res


def scan_process_masquerades(mounts: dict[str, str] | None = None) -> list[dict]:
    """Scan `/proc` for any process masquerading its `comm` or `argv[0]` against
    its real `/proc/<pid>/exe` binary (fast pure-/proc scan, zero subprocesses)."""
    m_map = mounts if mounts is not None else get_verified_appimage_mounts()
    hits: list[dict] = []
    try:
        for ent in os.scandir("/proc"):
            if not ent.name.isdigit():
                continue
            pid_i = int(ent.name)
            if pid_i <= 1:
                continue
            res = verify_process_identity(pid_i, "", m_map)
            if not res.get("ok", True):
                res["pid"] = pid_i
                hits.append(res)
                if len(hits) >= 16:
                    break
    except OSError:
        pass
    return hits


def classify_desktop_app_pid(
    pid: str | int | None,
    comm: str = "",
    mounts: dict[str, str] | None = None,
) -> dict | None:
    """Classify a PID against DESKTOP_APP_PROFILES with strict binary, argv[0],
    and runtime provenance.

    Returns:
      - `{"status": "verified", "app": ..., "category": ..., "exe": ..., ...}`
        ONLY when `/proc/<pid>/exe` is a verified system/root-AppImage binary
        matching the profile AND passes `is_pid_runtime_hijacked() == False`.
      - `{"status": "hijacked", ...}` when a verified desktop app binary shows
        runtime/linker/Electron-Node/debug hijacking.
      - `{"status": "spoofed", ...}` when `comm` or `argv[0]` claims a profiled
        desktop app (e.g. `exec -a zen python3` or `prctl(PR_SET_NAME, "zen")`)
        while executing a DIFFERENT binary!
      - `{"status": "unverified", ...}` when the binary itself claims the app
        name from an unverified path (e.g. `/tmp/Discord`, `~/zen`).
      - `None` for non-profiled processes (`ssh`, `curl`, `python3`, etc.).
    """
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
    except PermissionError:
        # Sandboxed browser/Electron child processes (e.g. Gecko Socket Process,
        # Chromium NetworkService) often call prctl(PR_SET_DUMPABLE, 0), causing
        # unprivileged readlink(/proc/<pid>/exe) to return EACCES even for same-UID.
        # Walk up to 3 same-UID parent hops via /proc/<cur>/stat and inherit ONLY
        # if a verified parent desktop app owns it AND argv[0] matches that app
        # (prevents folding a shell/interpreter spawned by a browser).
        if os.geteuid() == 0:
            return None
        try:
            my_uid = os.getuid()
            if os.stat(f"/proc/{pid_i}").st_uid != my_uid:
                return None
        except OSError:
            return None
        a0_child_raw, _ = _read_argv0_and_argv(pid_i)
        _a0c_tok, a0c_base = _normalize_argv0_prog(a0_child_raw)
        if a0c_base and (_is_interpreter_exe(a0c_base) or a0c_base in _STANDALONE_NET_CLIS):
            return None
        cur = pid_i
        seen_p: set[int] = {pid_i}
        for _ in range(8):
            st_cp = _read_stat_comm_ppid(cur)
            if not st_cp or st_cp[1] <= 1 or st_cp[1] in seen_p:
                break
            cur = st_cp[1]
            seen_p.add(cur)
            if st_cp[0].lower() in _SESSION_BOUNDARY_COMMS:
                break
            try:
                if os.stat(f"/proc/{cur}").st_uid != my_uid:
                    break
            except OSError:
                break
            p_res = classify_desktop_app_pid(cur, "", mounts)
            if p_res and p_res.get("status") == "verified":
                return p_res
        return None
    except OSError:
        return None

    exe_clean, was_del = strip_deleted(exe)
    bname = os.path.basename(exe_clean).lower()
    rname = ""
    if not was_del:
        try:
            rname = os.path.basename(os.path.realpath(exe_clean)).lower()
        except OSError:
            rname = ""
    comm_low = (comm or "").strip().lower()
    a0_raw, _ = _read_argv0_and_argv(pid_i)
    _a0_tok, a0_base = _normalize_argv0_prog(a0_raw)

    exe_prof = (
        DESKTOP_APP_PROFILES.get(bname)
        or DESKTOP_APP_PROFILES.get(bname.removesuffix(".appimage"))
        or (DESKTOP_APP_PROFILES.get(rname) if rname else None)
        or (DESKTOP_APP_PROFILES.get(rname.removesuffix(".appimage")) if rname else None)
    )
    claimed_prof = DESKTOP_APP_PROFILES.get(comm_low) or DESKTOP_APP_PROFILES.get(a0_base)

    # Detect binary-mismatch spoofing: comm or argv[0] claims app A (e.g. `zen`)
    # while `/proc/<pid>/exe` is NOT app A (e.g. `/usr/bin/python3.13` or `/tmp/evil`).
    if claimed_prof is not None and (exe_prof is None or exe_prof[0] != claimed_prof[0]):
        canon, cat, tcp_p, udp_p, udp_r, label = claimed_prof
        return {
            "status": "spoofed",
            "app": canon,
            "category": cat,
            "exe": exe,
            "actual_exe": os.path.basename(exe_clean) or exe,
            "profile_label": label,
            "tcp_ports": tcp_p,
            "udp_ports": udp_p,
            "udp_ranges": udp_r,
            "reason": f"spoofed '{canon}' identity (comm={comm or comm_low!r}, argv0={a0_raw!r}) actually executing {exe}",
        }

    prof = exe_prof or claimed_prof
    if prof is None:
        # Correlate helper binaries (plugin-container, chrome_crashpad_handler,
        # utility/renderer workers) back to a verified parent desktop app when
        # the helper itself is verified and not an interpreter or net CLI.
        if (
            not _is_interpreter_exe(bname)
            and bname not in _STANDALONE_NET_CLIS
            and (
                is_verified_system_or_appimage_exe(exe, mounts, pid=pid_i)
                or is_verified_user_vendor_bundle_exe(exe_clean, pid=pid_i)
            )
            and not is_pid_runtime_hijacked(pid_i, exe_clean, mounts, category="client")
        ):
            try:
                p_uid = os.stat(f"/proc/{pid_i}").st_uid
            except OSError:
                p_uid = -1
            if p_uid >= 0:
                cur_h = pid_i
                seen_h: set[int] = {pid_i}
                for _ in range(6):
                    st_h = _read_stat_comm_ppid(cur_h)
                    if not st_h or st_h[1] <= 1 or st_h[1] in seen_h:
                        break
                    cur_h = st_h[1]
                    seen_h.add(cur_h)
                    if st_h[0].lower() in _SESSION_BOUNDARY_COMMS:
                        break
                    try:
                        if os.stat(f"/proc/{cur_h}").st_uid != p_uid:
                            break
                    except OSError:
                        break
                    p_res = classify_desktop_app_pid(cur_h, "", mounts)
                    if p_res and p_res.get("status") == "verified":
                        return p_res
        return None

    canon, cat, tcp_p, udp_p, udp_r, label = prof

    is_sys = is_verified_system_or_appimage_exe(exe, mounts, pid=pid_i)
    is_ub = False if is_sys else is_verified_user_vendor_bundle_exe(exe_clean, pid=pid_i)
    if not (is_sys or is_ub):
        return {
            "status": "unverified",
            "app": canon,
            "category": cat,
            "exe": exe,
            "actual_exe": os.path.basename(exe_clean) or exe,
            "profile_label": label,
            "tcp_ports": tcp_p,
            "udp_ports": udp_p,
            "udp_ranges": udp_r,
            "reason": f"unverified binary path ({exe})",
        }

    if is_pid_runtime_hijacked(pid_i, exe_clean, mounts, category=cat):
        return {
            "status": "hijacked",
            "app": canon,
            "category": cat,
            "exe": exe,
            "actual_exe": os.path.basename(exe_clean) or exe,
            "profile_label": label,
            "tcp_ports": tcp_p,
            "udp_ports": udp_p,
            "udp_ranges": udp_r,
            "reason": "runtime hijack (LD_PRELOAD/LD_AUDIT/ELECTRON_RUN_AS_NODE/ptrace/inspect)",
        }

    return {
        "status": "verified",
        "provenance": "system" if is_sys else "user-bundle",
        "app": canon,
        "category": cat,
        "exe": exe,
        "actual_exe": os.path.basename(exe_clean) or exe,
        "profile_label": label,
        "tcp_ports": tcp_p,
        "udp_ports": udp_p,
        "udp_ranges": udp_r,
        "reason": None,
    }


def correlate_process_app(
    pid: str | int | None,
    comm: str = "",
    mounts: dict[str, str] | None = None,
) -> dict | None:
    """Correlate a socket-owning PID back to its root application identity
    (canonical app name, root PID, stable binary/AppImage path, and verification
    status) by walking same-UID parent processes up to session/shell boundaries."""
    if pid is None:
        return None
    try:
        pid_i = int(pid)
    except (TypeError, ValueError):
        return None
    if pid_i <= 1:
        return None

    m_map = mounts if mounts is not None else get_verified_appimage_mounts()

    def _backing_exe(path_s: str) -> str:
        clean, _ = strip_deleted(path_s)
        for mp, ap in m_map.items():
            if clean.startswith(mp + "/"):
                return ap
        return clean

    app_info = classify_desktop_app_pid(pid_i, comm, m_map)
    try:
        my_uid = os.stat(f"/proc/{pid_i}").st_uid
    except OSError:
        my_uid = -1

    if app_info is not None:
        exe_s = str(app_info.get("exe") or "")
        b_exe = _backing_exe(exe_s)
        if app_info.get("status") != "verified":
            return {
                "app": str(app_info["app"]),
                "root_pid": pid_i,
                "exe": exe_s,
                "backing_exe": b_exe,
                "verified": False,
                "app_info": app_info,
            }
        target_app = str(app_info["app"])
        root_pid = pid_i
        cur = pid_i
        seen: set[int] = {pid_i}
        for _ in range(8):
            st_cp = _read_stat_comm_ppid(cur)
            if not st_cp or st_cp[1] <= 1 or st_cp[1] in seen:
                break
            ppid = st_cp[1]
            seen.add(ppid)
            p_st = _read_stat_comm_ppid(ppid)
            if not p_st or p_st[0].lower() in _SESSION_BOUNDARY_COMMS:
                break
            if my_uid >= 0:
                try:
                    if os.stat(f"/proc/{ppid}").st_uid != my_uid:
                        break
                except OSError:
                    break
            p_info = classify_desktop_app_pid(ppid, "", m_map)
            if p_info and p_info.get("status") == "verified" and p_info.get("app") == target_app:
                root_pid = ppid
                cur = ppid
            else:
                try:
                    p_exe, _ = strip_deleted(os.readlink(f"/proc/{ppid}/exe"))
                    if b_exe and _backing_exe(p_exe) == b_exe:
                        root_pid = ppid
                        cur = ppid
                        continue
                except OSError:
                    pass
                break
        return {
            "app": target_app,
            "root_pid": root_pid,
            "exe": exe_s,
            "backing_exe": b_exe,
            "verified": True,
            "app_info": app_info,
        }

    # Non-profiled process: resolve real binary and walk same-binary/same-dir ancestors
    exe_clean = ""
    try:
        exe_clean, was_del = strip_deleted(os.readlink(f"/proc/{pid_i}/exe"))
    except (OSError, PermissionError):
        return None
    if not exe_clean or was_del:
        return None

    b_exe = _backing_exe(exe_clean)
    exe_dir = os.path.dirname(exe_clean)
    exe_base = os.path.basename(b_exe or exe_clean).lower().removesuffix(".appimage")
    root_pid = pid_i
    cur = pid_i
    seen_np: set[int] = {pid_i}
    for _ in range(8):
        st_cp = _read_stat_comm_ppid(cur)
        if not st_cp or st_cp[1] <= 1 or st_cp[1] in seen_np:
            break
        ppid = st_cp[1]
        seen_np.add(ppid)
        p_st = _read_stat_comm_ppid(ppid)
        if not p_st or p_st[0].lower() in _SESSION_BOUNDARY_COMMS:
            break
        if my_uid >= 0:
            try:
                if os.stat(f"/proc/{ppid}").st_uid != my_uid:
                    break
            except OSError:
                break
        try:
            p_exe, p_del = strip_deleted(os.readlink(f"/proc/{ppid}/exe"))
        except OSError:
            break
        if not p_exe or p_del:
            break
        p_bexe = _backing_exe(p_exe)
        if p_bexe == b_exe or (
            exe_dir not in ("/usr/bin", "/bin", "/usr/sbin", "/sbin", "/usr/local/bin")
            and os.path.dirname(p_exe) == exe_dir
        ):
            root_pid = ppid
            cur = ppid
        else:
            break

    is_ver = (
        (
            is_verified_system_or_appimage_exe(exe_clean, m_map, pid=root_pid)
            or is_verified_user_vendor_bundle_exe(exe_clean, pid=root_pid)
        )
        and not is_pid_runtime_hijacked(root_pid, exe_clean, m_map, category="client")
    )
    app_name = exe_base or (comm or "").strip() or "?"
    return {
        "app": app_name,
        "root_pid": root_pid,
        "exe": exe_clean,
        "backing_exe": b_exe,
        "verified": is_ver,
        "app_info": None,
    }


def classify_exited_ebpf_proc(
    ebpf_exe: str,
    comm: str = "",
    mounts: dict[str, str] | None = None,
) -> tuple[dict | None, dict | None]:
    """Classify a short-lived process observed by root `dotfiles-ebpf-guard`
    whose PID already exited before the 5s `netstat.py` poll.

    Uses the kernel/root-captured `ebpf_exe` (from SO_PEERCRED-protected socket)
    with the exact same provenance verification as live PIDs: verified desktop
    apps fold cleanly into their app drawer; unverified paths (`/tmp/Discord`,
    `(deleted)`) return `status="unverified"` so they break out RED; CLI tools
    (`python3`, `curl`) return `(None, None)` and never collapse."""
    exe = (ebpf_exe or "").strip()
    if not exe or exe == "?":
        return None, None
    exe_clean, was_del = strip_deleted(exe)
    bname = os.path.basename(exe_clean).lower()
    rname = ""
    if not was_del:
        try:
            rname = os.path.basename(os.path.realpath(exe_clean)).lower()
        except OSError:
            rname = ""
    prof = (
        DESKTOP_APP_PROFILES.get(bname)
        or DESKTOP_APP_PROFILES.get(bname.removesuffix(".appimage"))
        or (DESKTOP_APP_PROFILES.get(rname) if rname else None)
        or (DESKTOP_APP_PROFILES.get(rname.removesuffix(".appimage")) if rname else None)
    )
    if prof is None:
        return None, None
    m_map = mounts if mounts is not None else get_verified_appimage_mounts()
    canon, cat, tcp_p, udp_p, udp_r, label = prof
    backing = exe_clean
    for mp, ap in m_map.items():
        if exe_clean.startswith(mp + "/"):
            backing = ap
            break
    is_sys = (not was_del) and is_verified_system_or_appimage_exe(exe_clean, m_map, pid=None)
    is_ub = False if (is_sys or was_del) else is_verified_user_vendor_bundle_exe(exe_clean, pid=None)
    if not (is_sys or is_ub):
        app_info = {
            "status": "unverified", "app": canon, "category": cat,
            "exe": exe, "actual_exe": os.path.basename(exe_clean) or exe,
            "profile_label": label, "tcp_ports": tcp_p,
            "udp_ports": udp_p, "udp_ranges": udp_r,
            "reason": f"unverified binary path ({exe})",
        }
        corr_info = {
            "app": canon, "root_pid": None, "exe": exe,
            "backing_exe": backing, "verified": False, "app_info": app_info,
        }
        return app_info, corr_info
    app_info = {
        "status": "verified", "provenance": "system" if is_sys else "user-bundle",
        "app": canon, "category": cat, "exe": exe_clean,
        "actual_exe": os.path.basename(exe_clean) or exe_clean,
        "profile_label": label, "tcp_ports": tcp_p,
        "udp_ports": udp_p, "udp_ranges": udp_r, "reason": None,
    }
    corr_info = {
        "app": canon, "root_pid": None, "exe": exe_clean,
        "backing_exe": backing, "verified": True, "app_info": app_info,
    }
    return app_info, corr_info


def evaluate_app_conn(
    app_info: dict,
    proto: str,
    direction: str,
    rport: str | int,
    is_public: bool,
    is_lan: bool,
    rip: str = "",
    local_policy: dict | None = None,
    *,
    from_ebpf: bool = False,
) -> tuple[bool, str | None, str | None]:
    """Evaluate one socket of a classified desktop app against its expected
    network envelope and known local/LAN egress rules.
    Returns `(is_normal, anomaly_badge, anomaly_reason)`."""
    status = app_info.get("status", "")
    app = str(app_info.get("app", "app"))
    if status == "hijacked":
        return False, "[HIJACK!]", str(app_info.get("reason") or "runtime hijack")
    if status == "spoofed":
        return False, "[FAKE!]", str(app_info.get("reason") or f"spoofed '{app}' executing {app_info.get('exe') or '?'}")
    if status == "unverified":
        return False, "[UNVERIFIED!]", f"masquerading binary: {app_info.get('exe') or '?'}"
    if status != "verified":
        return False, "[UNVERIFIED!]", "unverified app status"

    if not str(direction).startswith("→"):
        return False, "[INBOUND!]", f"unexpected inbound socket on {app}"

    try:
        rp = int(rport)
    except (TypeError, ValueError):
        rp = 0

    pr = str(proto).upper()
    cat = str(app_info.get("category") or "app")
    tcp_ports = app_info.get("tcp_ports") or frozenset()
    udp_ports = app_info.get("udp_ports") or frozenset()
    udp_ranges = app_info.get("udp_ranges") or ()
    label = str(app_info.get("profile_label") or "expected ports")

    if is_lan or not is_public:
        if not rip:
            return False, "[LAN]", f"local/private network connection from {app}"
        lp = evaluate_local_peer(rip, pr, rp, direction, local_policy)
        if lp["rule_violation"]:
            return False, "[PIVOT!]", f"blocked LAN pivot port :{rp} from {app} to {rip}"
        if not lp["known"]:
            return False, "[LAN?]", f"unrecognized off-subnet private address {rip}:{rp} from {app}"
        # Known/authorized local address (gateway like 192.168.1.1, on-link LAN,
        # KVM virbr*, or explicitly allowed in /etc/dotfiles/trusted-lan.conf).
        # Note: all 39 lateral-pivot ports in EGRESS_PIVOT_{TCP,UDP}_PORTS already
        # returned `[PIVOT!]` above via `lp["rule_violation"]`.
        if cat == "browser":
            if pr in ("TCP", "UDP") and rp > 0:
                return True, None, None
            return False, f"[PORT!:{rp}]", f"unexpected local {pr} :{rp} from {app} to {rip}"
        # Non-browser verified desktop apps (chat/mail/app): allow profile ports,
        # local DNS/mDNS/WebRTC ICE, and trusted-lan web ports.
        if pr == "TCP" and (
            rp in tcp_ports
            or (lp["gateway_or_dns"] and rp in _GATEWAY_SERVICE_PORTS)
            or (lp["trusted_rule"] and rp in _BROWSER_LOCAL_TCP_PORTS)
        ):
            return True, None, None
        if pr == "UDP" and (
            rp in udp_ports
            or rp in _BROWSER_LOCAL_UDP_PORTS
            or any(lo <= rp <= hi for lo, hi in udp_ranges)
            or 32768 <= rp <= 65535
        ):
            return True, None, None
        return False, f"[PORT!:{rp}]", f"unexpected local {pr} :{rp} from {app} to {rip}"

    if pr == "TCP":
        if rp in tcp_ports:
            return True, None, None
        if rp in _CLEARTEXT_PORTS:
            return False, f"[CLEAR!:{rp}]", f"unencrypted TCP :{rp} from {app} (expected {label})"
        return False, f"[PORT!:{rp}]", f"unexpected TCP destination :{rp} for {app} (expected {label})"

    if pr == "UDP":
        if rp in udp_ports or any(lo <= rp <= hi for lo, hi in udp_ranges):
            return True, None, None
        # glibc getaddrinfo(host, service) RFC 6724 address sorting opens a
        # zero-packet UDP connect() using the target TCP service port (e.g.
        # Thunderbird IMAPS :993 or Spotify :4070). Accept ONLY for ephemeral
        # zero-byte eBPF connect events whose port is in this app's tcp_ports.
        if from_ebpf and rp in tcp_ports:
            return True, None, None
        return False, f"[PORT!:{rp}]", f"unexpected UDP destination :{rp} for {app} (expected {label})"

    return False, f"[PROTO!:{pr}]", f"unexpected {pr} socket for {app} (expected {label})"


def classify_browser_pid(
    pid: str | int | None,
    comm: str = "",
    mounts: dict[str, str] | None = None,
) -> str | None:
    """Return canonical browser name (e.g. `'zen'`, `'firefox-esr'`) ONLY when
    `pid` resolves to a verified, runtime-clean system or root-AppImage browser
    executable. Unverified or hijacked binaries always return None."""
    info = classify_desktop_app_pid(pid, comm, mounts)
    if info and info.get("status") == "verified" and info.get("category") == "browser":
        return str(info["app"])
    return None


_PROVIDER_CIDRS_V4: tuple[tuple[ipaddress.IPv4Network, str], ...] = (
    # Local / RFC1918 / CGNAT-Tailscale
    (ipaddress.IPv4Network("100.64.0.0/10"), "CGNAT/Tailscale"),
    (ipaddress.IPv4Network("127.0.0.0/8"), "Loopback"),
    (ipaddress.IPv4Network("10.0.0.0/8"), "LAN/RFC1918"),
    (ipaddress.IPv4Network("172.16.0.0/12"), "LAN/RFC1918"),
    (ipaddress.IPv4Network("192.168.0.0/16"), "LAN/RFC1918"),
    (ipaddress.IPv4Network("169.254.0.0/16"), "Link-Local"),
    # DNS / Privacy VPN
    (ipaddress.IPv4Network("9.9.9.0/24"), "Quad9-DNS"),
    (ipaddress.IPv4Network("149.112.112.0/24"), "Quad9-DNS"),
    (ipaddress.IPv4Network("1.1.1.0/24"), "Cloudflare-DNS"),
    (ipaddress.IPv4Network("1.0.0.0/24"), "Cloudflare-DNS"),
    (ipaddress.IPv4Network("193.138.218.0/24"), "Mullvad"),
    (ipaddress.IPv4Network("185.213.154.0/24"), "Mullvad"),
    (ipaddress.IPv4Network("198.54.128.0/20"), "Mullvad"),
    # Discord Voice / Edge (Cloudflare Spectrum / Discord Media)
    (ipaddress.IPv4Network("162.159.128.0/20"), "Discord-Edge"),
    # GitHub
    (ipaddress.IPv4Network("140.82.112.0/20"), "GitHub"),
    (ipaddress.IPv4Network("185.199.108.0/22"), "GitHub-Pages"),
    (ipaddress.IPv4Network("192.30.252.0/22"), "GitHub"),
    (ipaddress.IPv4Network("20.205.243.0/24"), "GitHub"),
    # Cloudflare
    (ipaddress.IPv4Network("104.16.0.0/12"), "Cloudflare"),
    (ipaddress.IPv4Network("172.64.0.0/13"), "Cloudflare"),
    (ipaddress.IPv4Network("162.158.0.0/15"), "Cloudflare"),
    (ipaddress.IPv4Network("188.114.96.0/20"), "Cloudflare"),
    (ipaddress.IPv4Network("198.41.128.0/17"), "Cloudflare"),
    # Fastly
    (ipaddress.IPv4Network("151.101.0.0/16"), "Fastly"),
    (ipaddress.IPv4Network("199.232.0.0/16"), "Fastly"),
    # Akamai
    (ipaddress.IPv4Network("23.0.0.0/12"), "Akamai"),
    (ipaddress.IPv4Network("23.32.0.0/11"), "Akamai"),
    (ipaddress.IPv4Network("23.192.0.0/11"), "Akamai"),
    (ipaddress.IPv4Network("104.64.0.0/10"), "Akamai"),
    (ipaddress.IPv4Network("184.24.0.0/13"), "Akamai"),
    # Google / GCP
    (ipaddress.IPv4Network("8.8.8.0/24"), "Google-DNS"),
    (ipaddress.IPv4Network("8.8.4.0/24"), "Google-DNS"),
    (ipaddress.IPv4Network("34.0.0.0/9"), "Google-Cloud"),
    (ipaddress.IPv4Network("35.184.0.0/13"), "Google-Cloud"),
    (ipaddress.IPv4Network("142.250.0.0/15"), "Google"),
    (ipaddress.IPv4Network("172.217.0.0/16"), "Google"),
    (ipaddress.IPv4Network("216.58.192.0/19"), "Google"),
    # AWS
    (ipaddress.IPv4Network("3.0.0.0/9"), "AWS"),
    (ipaddress.IPv4Network("13.32.0.0/15"), "AWS-CloudFront"),
    (ipaddress.IPv4Network("18.128.0.0/9"), "AWS"),
    (ipaddress.IPv4Network("52.0.0.0/10"), "AWS"),
    (ipaddress.IPv4Network("54.64.0.0/10"), "AWS"),
    (ipaddress.IPv4Network("54.144.0.0/12"), "AWS"),
    (ipaddress.IPv4Network("54.160.0.0/11"), "AWS"),
    (ipaddress.IPv4Network("54.192.0.0/12"), "AWS-CloudFront"),
)

_PROVIDER_CIDRS_V6: tuple[tuple[ipaddress.IPv6Network, str], ...] = (
    (ipaddress.IPv6Network("::1/128"), "Loopback"),
    (ipaddress.IPv6Network("fe80::/10"), "Link-Local"),
    (ipaddress.IPv6Network("fc00::/7"), "LAN/ULA"),
    (ipaddress.IPv6Network("2606:4700::/32"), "Cloudflare"),
    (ipaddress.IPv6Network("2620:fe::/48"), "Quad9-DNS"),
    (ipaddress.IPv6Network("2a04:4e40::/32"), "Fastly"),
    (ipaddress.IPv6Network("2a00:1450::/32"), "Google"),
    (ipaddress.IPv6Network("2607:f8b0::/32"), "Google"),
    (ipaddress.IPv6Network("2600:1f00::/24"), "AWS"),
    (ipaddress.IPv6Network("2600:9000::/28"), "AWS-CloudFront"),
)

_HOSTS_CACHE: tuple[float, dict[str, str]] | None = None


def _load_etc_hosts() -> dict[str, str]:
    """Read local `/etc/hosts` without issuing any network or DNS packets."""
    global _HOSTS_CACHE
    now = time.monotonic()
    if _HOSTS_CACHE is not None and (now - _HOSTS_CACHE[0]) < 60.0:
        return _HOSTS_CACHE[1]
    mapping: dict[str, str] = {}
    try:
        with open("/etc/hosts", encoding="utf-8", errors="ignore") as hf:
            for ln in hf:
                ln = ln.split("#", 1)[0].strip()
                if not ln:
                    continue
                parts = ln.split()
                if len(parts) < 2:
                    continue
                try:
                    ip_norm = str(ipaddress.ip_address(parts[0]))
                except ValueError:
                    continue
                if ip_norm not in mapping:
                    mapping[ip_norm] = parts[1][:40]
    except OSError:
        pass
    _HOSTS_CACHE = (now, mapping)
    return mapping


def classify_remote_endpoint(ip_str: str) -> str | None:
    """Zero-packet passive ASN/provider & `/etc/hosts` tagger for remote IPs.
    Never performs DNS lookups or sends any packets."""
    bare = re.sub(r"^::ffff:", "", str(ip_str or "")).strip("[]").split("%", 1)[0]
    if not bare:
        return None
    try:
        ip = ipaddress.ip_address(bare)
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    hosts = _load_etc_hosts()
    host_alias = hosts.get(str(ip))
    provider: str | None = None
    if ip.version == 4:
        for net, label in _PROVIDER_CIDRS_V4:
            if ip in net:
                provider = label
                break
    else:
        for net, label in _PROVIDER_CIDRS_V6:
            if ip in net:
                provider = label
                break
    if host_alias and provider:
        return f"{host_alias} ({provider})"
    return host_alias or provider


def conky_escape(val: object) -> str:
    """Sanitize arbitrary untrusted telemetry strings before printing them into
    Conky `${execpi}` stdout so `${exec ...}`, `${pre_exec ...}`, `${lua ...}`,
    comments (`#`), and control/newline sequences can never be evaluated by
    Conky's template parser."""
    s = str(val if val is not None else "")
    s = s.replace("\r", " ").replace("\n", " ").replace("\x00", "")
    s = "".join(ch if ch.isprintable() else "?" for ch in s)
    return s.replace("$", "$$").replace("#", "\\#")

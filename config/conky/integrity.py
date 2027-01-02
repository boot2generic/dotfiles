#!/usr/bin/env python3
"""
File-integrity sentinels.

Maintains a small set of "sentinel" files that no legitimate application
should ever read or modify.  Any access is a high-signal compromise
indicator (something enumerating $HOME for credentials).  When one is
touched the conky `file integrity` row goes red AND a security-log event
is written *including the process responsible* where it can be
determined.

NAMING (deliberate): every on-system identifier — filenames, aliases,
the conky label, the audit key, security-log entries, and these files'
own contents — reads as ordinary file-integrity monitoring.  Someone
enumerating the host (grep, listing ~/.config, reading ~/.zshrc,
`cat`-ing a file) sees a routine integrity control plus realistic-looking
credentials, with no indication of the true purpose.  The repo README
explains the intent for the operator; the on-system surface gives nothing
away.

──────────────────────────────────────────────────────────────────────
Detection (always-on, unprivileged — run from health.py every cycle)
──────────────────────────────────────────────────────────────────────
  • MODIFY  — sha256 of the contents changed.  Always reliable.
  • DELETE  — the file vanished.
  • READ    — detected via an atime trick: each cycle we park the file's
              access-time at the epoch, so on a normal `relatime` mount
              the next read bumps atime and we catch it (we read our own
              copy for hashing with O_NOATIME so we never trip ourselves).
              On `noatime`, or for a reader that also uses O_NOATIME, pure
              reads can't be seen this way — that's what the hardened
              audit watch is for.

Process attribution (the "who touched it" the operator asked for):
  • Best-effort, any mode: scan /proc/*/fd for a process holding the file
    open at detection time (catches editors / long readers / a backup
    pass / an mmap, but a one-shot `cat` is usually gone by the poll).
  • Authoritative, hardened: the audit watch (key below) records every
    access with comm/exe/pid/uid; on a trip we query it (sudo -n
    ausearch, allow-listed) and embed the most recent actor in the event.

State (all names bland, blends with the other baseline-*.txt):
  ~/.config/conky/.integrity-paths        — one sentinel path per line
  ~/.config/conky/baseline-integrity.txt  — path<TAB>sha256
  ~/.config/conky/.integrity-id           — unique token embedded in the
                                            sentinels (grep logs/captures
                                            for it to spot exfiltration)

CLI:
  python3 integrity.py            ensure sentinels exist + scan + print
  python3 integrity.py --status   list sentinels and their state
  python3 integrity.py --reset    regenerate ALL sentinels + re-baseline
                                  (clears a tripped state — investigate
                                  FIRST; this overwrites the files)
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

sys.dont_write_bytecode = True
sys.pycache_prefix = "/dev/null/no-pyc"

CONKY_DIR = Path.home() / ".config" / "conky"
MANIFEST = CONKY_DIR / ".integrity-paths"
BASELINE = CONKY_DIR / "baseline-integrity.txt"
TOKEN_FILE = CONKY_DIR / ".integrity-id"
TRIPPED_FILE = CONKY_DIR / ".integrity-tripped.json"

# Audit key used by the hardened watch (see local_setup.sh).  Bland on
# purpose — "integrity" reads as ordinary FIM, not a trap.
AUDIT_KEY = "integrity"

# Default sentinels across realistic cloud/SSH credential backup paths.
# Chosen so no routine tool auto-reads them: aws-cli reads `credentials` not
# `.bak`; ssh ignores `id_rsa_old`; gcloud reads active SQLite DBs not
# `legacy_credentials.bak`. Existing user `.integrity-paths` manifests are
# preserved untouched across upgrades.
DEFAULT_SENTINELS = [
    "~/.aws/credentials.bak",
    "~/.ssh/id_rsa_old",
    "~/.config/gcloud/legacy_credentials.bak",
]

# Legacy threshold for pre-upgrade sentinels whose mtime/atime were parked at
# epoch 0. Modern sentinels park BOTH atime and mtime at a realistic deterministic
# past timestamp (45-160 days ago, `atime == mtime`) so an attacker checking
# `stat` does not see an obvious 1970-01-01 canary tell, while `relatime` still
# bumps `atime` to `now` on any real read (`atime > mtime + 2s`).
SENTINEL_ATIME_NS = 0
READ_THRESHOLD = 86400
REALISTIC_MIN_AGE_DAYS = 45
REALISTIC_SPAN_DAYS = 115
ATIME_BUMP_EPSILON_S = 2.0


def _expand(p: str) -> Path:
    return Path(os.path.expanduser(p.strip()))


# ── Unique token (embedded in the sentinels; grep-able exfil tracer) ──
def _token() -> str:
    try:
        if TOKEN_FILE.exists():
            t = TOKEN_FILE.read_text().strip()
            if t:
                return t
    except OSError:
        pass
    # Looks like an ordinary 40-char secret/token, not a marker.
    t = base64.urlsafe_b64encode(os.urandom(30)).decode().rstrip("=")
    # tmp+rename: a kill mid-write would leave a partial token file,
    # the next run would rotate the token, and every sentinel's
    # content would then mismatch → mass "modified" events.
    tmp = TOKEN_FILE.with_name(f"{TOKEN_FILE.name}.tmp.{os.getpid()}")
    try:
        CONKY_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(CONKY_DIR, 0o700)
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(t + "\n")
        os.replace(tmp, TOKEN_FILE)
    except OSError:
        try:
            os.unlink(tmp)
        except OSError:
            pass
    return t


# ── Sentinel contents — look like REAL credentials, with no tell.  The
# unique token is embedded as a plausible secret value (so exfiltration
# can be traced), never as a comment that would betray the file. ──────
def _gen_content(path: Path, token: str) -> str:
    name = path.name.lower()
    full = str(path).lower()
    if "gcloud" in full:
        return (
            "{\n"
            '  "client_id": "764086051850-6qr4p6gpi6hn506pt8ejuq83di341hur.apps.googleusercontent.com",\n'
            f'  "client_secret": "{token}",\n'
            '  "refresh_token": "1//03x9kLmNoPqRsTuVwXyZ0123456789abcdef",\n'
            '  "type": "authorized_user"\n'
            "}\n"
        )
    if "aws" in full or "credential" in name:
        return (
            "[default]\n"
            "aws_access_key_id = AKIAZXCV5R7Q2W8N4T1B\n"  # hygiene: ignore
            f"aws_secret_access_key = {token}\n"
            "region = us-east-1\n"
            "output = json\n"
        )
    if "id_rsa" in name or "id_ed" in name or "/.ssh/" in full or name.endswith(".pem"):
        body = "\n".join([
            "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAA",
            "AAtzc2gtZWQyNTUxOQAAACDeADBEEFc0FFEEdEADbeefC0FFEE1234567890aB",
            token,
            "cDeFgHiJkLmNoPqRsTuVwXyZ0123456789AAAAAGZ1bGwtZGlzay1iYWNrdXAA",
        ])
        return (
            "-----BEGIN OPENSSH PRIVATE KEY-----\n"  # hygiene: ignore
            f"{body}\n"
            "-----END OPENSSH PRIVATE KEY-----\n"
        )
    # Generic credential list — plausible personal notes.
    return (
        "# accounts\n"
        "email      personal       me@example.com    S3cur3-Em@il-2024!\n"
        "bank       online         examplebank       Tr0ub4dor&3-bank\n"
        f"github     token          personal         {token}\n"
        "router     admin          192.168.1.1       admin / N3tg3ar!2023\n"
    )


# ── Filesystem helpers ───────────────────────────────────────
def _hash_noatime(path: Path) -> str | None:
    """sha256 the content WITHOUT bumping atime (O_NOATIME) so our own
    integrity read never looks like an access.  Falls back to a normal
    read if O_NOATIME is unavailable (caller stats atime BEFORE this and
    re-parks atime after, so it stays correct either way)."""
    flags = os.O_RDONLY | getattr(os, "O_NOATIME", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        try:
            fd = os.open(path, os.O_RDONLY)
        except OSError:
            return None
    h = hashlib.sha256()
    try:
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            h.update(chunk)
    except OSError:
        return None
    finally:
        os.close(fd)
    return h.hexdigest()


def _realistic_park_ns(path: Path, now: float | None = None) -> int:
    """Return a deterministic, organic-looking past timestamp (45-160 days ago,
    at least > READ_THRESHOLD past epoch) so sentinels blend with real dotfiles
    instead of showing a telltale 1970-01-01 epoch atime."""
    t_now = time.time() if now is None else float(now)
    digest = hashlib.sha256(f"{path}:{_token()}".encode("utf-8", "ignore")).digest()
    offset_days = REALISTIC_MIN_AGE_DAYS + (int.from_bytes(digest[:4], "big") % REALISTIC_SPAN_DAYS)
    offset_secs = int.from_bytes(digest[4:8], "big") % 86400
    ts = max(float(READ_THRESHOLD + 86400), t_now - (offset_days * 86400 + offset_secs))
    return int(ts * 1_000_000_000)


def _rearm(path: Path, mtime_ns: int | None = None) -> None:
    """Park atime == mtime at a realistic past timestamp (>24h ago) so Linux
    `relatime` STILL updates `atime` on the very next read, without exposing
    an epoch-0 canary tell."""
    park_ns = mtime_ns if (mtime_ns is not None and mtime_ns > READ_THRESHOLD * 1_000_000_000) else _realistic_park_ns(path)
    now_ns = int(time.time() * 1_000_000_000)
    # Ensure parked mtime is at least 48h in the past so relatime always triggers on read
    if (now_ns - park_ns) < 2 * 86400 * 1_000_000_000:
        park_ns = _realistic_park_ns(path)
    try:
        os.utime(path, ns=(park_ns, park_ns))
    except OSError:
        pass


def _create(path: Path, token: str) -> bool:
    try:
        parent = path.parent
        parent.mkdir(parents=True, exist_ok=True)
        if parent.name in (".ssh", "gcloud", ".aws"):
            try:
                os.chmod(parent, 0o700)
            except OSError:
                pass
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(_gen_content(path, token))
        _rearm(path, _realistic_park_ns(path))
        return True
    except FileExistsError:
        return False
    except OSError:
        return False


# ── Process attribution ──────────────────────────────────────
def _proc_openers(path: Path) -> list[str]:
    """Processes holding the file open RIGHT NOW (best-effort, any mode).
    A one-shot read is usually closed by poll time; this catches editors,
    `tail -f`, a backup pass mid-read, or an mmap."""
    try:
        target = os.path.realpath(path)
    except OSError:
        return []
    hits: list[str] = []
    try:
        for pid_dir in Path("/proc").iterdir():
            if not pid_dir.name.isdigit():
                continue
            fddir = pid_dir / "fd"
            try:
                for fd in fddir.iterdir():
                    try:
                        if os.path.realpath(fd) == target:
                            comm = (pid_dir / "comm").read_text().strip()
                            hits.append(f"{comm}({pid_dir.name})")
                            break
                    except OSError:
                        continue
            except OSError:
                continue
            if len(hits) >= 5:
                break
    except OSError:
        pass
    return hits


def _audit_actor(path: Path) -> str | None:
    """Authoritative attribution from the kernel audit trail (hardened).
    Returns 'comm[pid] uid=N' for the most recent access of `path` under
    the integrity watch, or None when auditd/sudo isn't available.
    Uses a fixed-arg ausearch invocation matching the exact narrow
    sudoers rule (no wildcard flags that could pass --input <file>),
    and filters by path in Python."""
    out = ""
    for ausearch_bin in ("/usr/sbin/ausearch", "/usr/bin/ausearch"):
        if not os.path.exists(ausearch_bin):
            continue
        try:
            r = subprocess.run(
                ["sudo", "-n", ausearch_bin, "--input-logs", "-i",
                 "-k", AUDIT_KEY, "-ts", "recent"],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                text=True, timeout=4,
            )
            if r.returncode == 0 and r.stdout:
                out = r.stdout
                break
        except Exception:
            continue
    if not out:
        return None
    target_paths = {str(path)}
    try:
        target_paths.add(os.path.realpath(path))
    except OSError:
        pass
    # ausearch separates events with "----" lines. Keep only events that
    # reference this sentinel path (or its basename if relative).
    matched_syscalls: list[str] = []
    for block in out.split("----"):
        if not any(tp in block for tp in target_paths):
            continue
        for ln in block.splitlines():
            if "type=SYSCALL" in ln:
                matched_syscalls.append(ln)
    if not matched_syscalls:
        return None
    last = matched_syscalls[-1]        # ausearch prints oldest → newest
    def grab(pat: str) -> str:
        m = re.search(pat, last)
        return m.group(1) if m else ""
    comm = grab(r'\bcomm="?([^"\s]+)"?')
    pid = grab(r'\bpid=(\d+)')
    uid = grab(r'\buid=(\d+)')         # \b avoids matching auid/euid/...
    exe = grab(r'\bexe="?([^"\s]+)"?')
    if not (comm or exe):
        return None
    actor = comm or exe
    bits = actor
    if pid:
        bits += f"[{pid}]"
    if uid:
        bits += f" uid={uid}"
    return bits


def _actor(path: Path) -> dict:
    """Combined attribution for a trip event."""
    info: dict = {}
    openers = _proc_openers(path)
    if openers:
        info["open_now"] = openers
    au = _audit_actor(path)
    if au:
        info["audit"] = au
    if not info:
        info["actor"] = "unknown (enable hardening for audit attribution)"
    return info


# ── Manifest + baseline ──────────────────────────────────────
def _sentinels() -> list[Path]:
    try:
        if MANIFEST.exists():
            return [_expand(ln) for ln in MANIFEST.read_text().splitlines()
                    if ln.strip() and not ln.lstrip().startswith("#")]
    except OSError:
        pass
    try:
        CONKY_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(CONKY_DIR, 0o700)
        tmp = MANIFEST.with_name(f"{MANIFEST.name}.tmp.{os.getpid()}")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(
                "# Monitored file-integrity paths — one per line.\n"
                + "\n".join(DEFAULT_SENTINELS) + "\n"
            )
        os.replace(tmp, MANIFEST)
    except OSError:
        pass
    return [_expand(p) for p in DEFAULT_SENTINELS]


def _load_baseline() -> dict[str, str]:
    out: dict[str, str] = {}
    try:
        for ln in BASELINE.read_text().splitlines():
            parts = ln.split("\t", 1)
            if len(parts) == 2:
                out[parts[0]] = parts[1].strip()
    except OSError:
        pass
    return out


def _save_baseline(base: dict[str, str]) -> None:
    # tmp+rename: this runs on every poll whose baseline changed —
    # exactly the window where the poller's timeout-kill lands.
    # A truncated baseline re-seeds missing entries silently next
    # tick (self-healing, but worth not churning).
    tmp = BASELINE.with_name(f"{BASELINE.name}.tmp.{os.getpid()}")
    try:
        CONKY_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(CONKY_DIR, 0o700)
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            for p in sorted(base):
                f.write(f"{p}\t{base[p]}\n")
        os.replace(tmp, BASELINE)
    except OSError:
        try:
            os.unlink(tmp)
        except OSError:
            pass


def _load_tripped() -> dict[str, dict]:
    try:
        data = json.loads(TRIPPED_FILE.read_text())
        if isinstance(data, dict):
            return data
    except (OSError, ValueError):
        pass
    return {}


def _save_tripped(tripped: dict[str, dict]) -> None:
    if not tripped:
        try:
            TRIPPED_FILE.unlink()
        except OSError:
            pass
        return
    tmp = TRIPPED_FILE.with_name(f"{TRIPPED_FILE.name}.tmp.{os.getpid()}")
    try:
        CONKY_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(CONKY_DIR, 0o700)
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(tripped, f, separators=(",", ":"))
        os.replace(tmp, TRIPPED_FILE)
    except OSError:
        try:
            os.unlink(tmp)
        except OSError:
            pass


def _stat_file() -> Path:
    """Resolve dynamically from CONKY_DIR so tests patching CONKY_DIR stay isolated."""
    return CONKY_DIR / ".integrity-stat.json"


def _load_stat_cache() -> dict[str, dict]:
    try:
        data = json.loads(_stat_file().read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return data
    except (OSError, ValueError):
        pass
    return {}


def _save_stat_cache(cache: dict[str, dict]) -> None:
    sf = _stat_file()
    tmp = sf.with_name(f"{sf.name}.tmp.{os.getpid()}")
    try:
        CONKY_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(CONKY_DIR, 0o700)
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(cache, f, separators=(",", ":"))
        os.replace(tmp, sf)
    except OSError:
        try:
            os.unlink(tmp)
        except OSError:
            pass


def _record_armed_stat(path: Path, cache: dict[str, dict]) -> None:
    """Capture kernel-enforced stat metadata right after arming/rearming so
    steady-state scans only call stat() (zero open() -> zero self audit events)."""
    try:
        st = path.stat()
    except OSError:
        return
    cache[str(path)] = {
        "ino": st.st_ino,
        "size": st.st_size,
        "mtime_ns": st.st_mtime_ns,
        "ctime_ns": st.st_ctime_ns,
        "armed_ts": time.time(),
    }


def _query_audit_integrity_raw() -> str:
    """Query kernel audit integrity watch once per scan (CLI fallback when
    net-defense-probe payload is not supplied)."""
    if not (
        os.path.exists("/etc/dotfiles-hardened")
        or os.path.exists("/etc/audit/rules.d/dotfiles-integrity.rules")
    ):
        return ""
    for ausearch_bin in ("/usr/sbin/ausearch", "/usr/bin/ausearch"):
        if not os.path.exists(ausearch_bin):
            continue
        try:
            r = subprocess.run(
                ["sudo", "-n", ausearch_bin, "--input-logs", "-i",
                 "-k", AUDIT_KEY, "-ts", "recent"],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                text=True, timeout=4,
            )
            if r.returncode == 0 and r.stdout:
                return r.stdout
        except Exception:
            continue
    return ""


def _parse_ausearch_integrity_events(raw: str) -> list[dict]:
    """Parse `ausearch --input-logs -i -k integrity -ts recent` blocks into
    `{path, comm, exe, pid, uid, ts}` records."""
    if not raw:
        return []
    out: list[dict] = []
    for block in raw.split("----"):
        ts_val = 0.0
        comm = ""
        exe = ""
        pid = 0
        uid: int | None = None
        paths: list[str] = []
        for ln in block.splitlines():
            if "type=SYSCALL" in ln:
                mts = re.search(r"msg=audit\((\d{2}/\d{2}/\d{4}|\d{4}-\d{2}-\d{2})\s+(\d{2}:\d{2}:\d{2})(?:\.(\d+))?:\d+\)", ln)
                if mts:
                    d_s, t_s, ms_s = mts.group(1), mts.group(2), mts.group(3) or "0"
                    fmt = "%m/%d/%Y %H:%M:%S" if "/" in d_s else "%Y-%m-%d %H:%M:%S"
                    try:
                        ts_val = time.mktime(time.strptime(f"{d_s} {t_s}", fmt)) + float(f"0.{ms_s}")
                    except ValueError:
                        ts_val = 0.0
                mc = re.search(r'\bcomm="?([^"\s]+)"?', ln)
                me = re.search(r'\bexe="?([^"\s]+)"?', ln)
                mp = re.search(r"\bpid=(\d+)", ln)
                mu = re.search(r"\buid=(\d+)", ln)
                if mc:
                    comm = mc.group(1)
                if me:
                    exe = me.group(1)
                if mp:
                    pid = int(mp.group(1))
                if mu:
                    uid = int(mu.group(1))
            elif "type=PATH" in ln:
                mn = re.search(r'\bname="?([^"\s]+)"?', ln)
                if mn and mn.group(1) != "(null)":
                    paths.append(mn.group(1))
        if ts_val > 0.0 and paths:
            for p_s in paths:
                out.append({
                    "path": p_s, "comm": comm or "(unknown)", "exe": exe,
                    "pid": pid, "uid": uid, "ts": ts_val,
                })
    return out


def _match_audit_integrity_event(
    path: Path,
    armed_ts: float,
    audit_events: list[dict],
) -> dict | None:
    """Return the latest kernel `-k integrity` audit event targeting `path`
    strictly AFTER `armed_ts` (catches same-UID `O_NOATIME` and `noatime` reads)."""
    if not audit_events:
        return None
    targets = {str(path)}
    try:
        targets.add(os.path.realpath(path))
    except OSError:
        pass
    best: dict | None = None
    best_ts = armed_ts + 0.05
    for ev in audit_events:
        try:
            ev_ts = float(ev.get("ts", 0.0))
        except (TypeError, ValueError):
            continue
        if ev_ts <= best_ts:
            continue
        ev_p = str(ev.get("path") or "")
        if not ev_p:
            continue
        if ev_p in targets:
            best = ev
            best_ts = ev_ts
            continue
        try:
            if os.path.isabs(ev_p) and os.path.realpath(ev_p) in targets:
                best = ev
                best_ts = ev_ts
        except OSError:
            pass
    return best


def _format_audit_actor(ev: dict) -> str:
    actor = str(ev.get("comm") or "") or str(ev.get("exe") or "(unknown)")
    pid = ev.get("pid")
    uid = ev.get("uid")
    bits = actor
    if pid:
        bits += f"[{pid}]"
    if uid is not None:
        bits += f" uid={uid}"
    return bits


# ── Public API (used by health.py) ──────────────────────────
def ensure() -> None:
    """Create sentinels that have NEVER been set up + baseline them.  A
    sentinel that IS in the baseline but now MISSING was *deleted* — we
    must NOT recreate it here (that would mask the deletion); scan()
    reports it and the operator re-arms explicitly."""
    token = _token()
    base = _load_baseline()
    stat_cache = _load_stat_cache()
    changed = False
    stat_changed = False
    for p in _sentinels():
        sp = str(p)
        if not p.exists():
            if sp not in base:
                if _create(p, token):
                    sha = _hash_noatime(p)
                    if sha:
                        base[sp] = sha
                        changed = True
                        _record_armed_stat(p, stat_cache)
                        stat_changed = True
        elif sp not in base:
            sha = _hash_noatime(p)
            if sha:
                base[sp] = sha
                changed = True
                _record_armed_stat(p, stat_cache)
                stat_changed = True
        elif sp not in stat_cache:
            _record_armed_stat(p, stat_cache)
            stat_changed = True
    if changed:
        _save_baseline(base)
    if stat_changed:
        _save_stat_cache(stat_cache)


def count() -> int:
    return sum(1 for p in _sentinels() if p.exists())


def scan(probe: dict | None = None) -> list[dict]:
    """Check every sentinel; return trip events (empty == clean).  Each
    event: {path, kind: read|modified|deleted, [atime], + attribution}.
    Persists read trips in TRIPPED_FILE so a one-shot read stays red on
    the panel until the operator investigates and runs `--reset`.

    Zero-open steady state: once armed, untouched sentinels are polled via
    `stat()` only (never calling `open()` or `utime()`), so any post-arming
    kernel `auditd -k integrity` event unconditionally catches stealth
    `O_NOATIME` and `noatime` reads without self-tripping."""
    base = _load_baseline()
    stat_cache = _load_stat_cache()
    tripped = _load_tripped()
    tripped_changed = False
    events: list[dict] = []
    changed_base = False
    stat_changed = False

    audit_events: list[dict] | None = None
    if isinstance(probe, dict) and isinstance(probe.get("integrity_events"), list):
        audit_events = list(probe.get("integrity_events") or [])

    for p in _sentinels():
        sp = str(p)
        if not p.exists():
            if sp in base:
                ev = {"path": sp, "kind": "deleted"}
                ev.update(_actor(p))
                events.append(ev)
            continue
        try:
            st = p.stat()              # stat does NOT bump atime or trigger audit -p rwa
        except OSError:
            continue
        atime = st.st_atime
        known = base.get(sp)
        meta = stat_cache.get(sp)
        atime_tripped = (
            (st.st_mtime >= READ_THRESHOLD and atime > (st.st_mtime + ATIME_BUMP_EPSILON_S))
            or (st.st_mtime < READ_THRESHOLD and atime > READ_THRESHOLD)
        )
        meta_changed = (
            meta is None
            or st.st_ino != meta.get("ino")
            or st.st_size != meta.get("size")
            or st.st_mtime_ns != meta.get("mtime_ns")
            or st.st_ctime_ns != meta.get("ctime_ns")
        )

        # Only open() the file to re-hash when newly baselined, stat metadata
        # drifted (write/truncate/chmod/utime updates kernel ctime_ns), or atime tripped.
        if known is None or meta_changed or atime_tripped:
            sha = _hash_noatime(p)
            if sha is None:
                continue
        else:
            sha = known

        if known is None:
            base[sp] = sha
            changed_base = True
            _rearm(p, st.st_mtime_ns)
            _record_armed_stat(p, stat_cache)
            stat_changed = True
            continue

        if sha != known:
            ev = {"path": sp, "kind": "modified"}
            ev.update(_actor(p))
            events.append(ev)
            _rearm(p, st.st_mtime_ns)
            _record_armed_stat(p, stat_cache)
            stat_changed = True
            continue

        if atime_tripped:
            ev = {"path": sp, "kind": "read",
                  "atime": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                         time.gmtime(atime))}
            ev.update(_actor(p))
            tripped[sp] = ev
            tripped_changed = True
            events.append(ev)
            _rearm(p, st.st_mtime_ns)
            _record_armed_stat(p, stat_cache)
            stat_changed = True
            continue

        if sp in tripped:
            # Previously read and not yet cleared via --reset.
            events.append(tripped[sp])
            continue

        # Stealth O_NOATIME / noatime detection via kernel auditd (-k integrity):
        # runs unconditionally even when st_atime did not change.
        if audit_events is None:
            audit_events = _parse_ausearch_integrity_events(_query_audit_integrity_raw())
        armed_ts = float((meta or {}).get("armed_ts", 0.0))
        if armed_ts > 0.0 and audit_events:
            hit = _match_audit_integrity_event(p, armed_ts, audit_events)
            if hit is not None:
                ev_ts = float(hit.get("ts", time.time()))
                ev = {
                    "path": sp,
                    "kind": "read",
                    "atime": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ev_ts)),
                    "audit": _format_audit_actor(hit),
                    "method": "audit_noatime",
                }
                openers = _proc_openers(p)
                if openers:
                    ev["open_now"] = openers
                tripped[sp] = ev
                tripped_changed = True
                events.append(ev)
                if isinstance(meta, dict):
                    meta["armed_ts"] = max(time.time(), ev_ts)
                    stat_changed = True
                continue

        # Re-park only if mtime is too recent (<48h) or metadata cache needed sync.
        now_ns = int(time.time() * 1_000_000_000)
        if (now_ns - st.st_mtime_ns) < 2 * 86400 * 1_000_000_000:
            _rearm(p, st.st_mtime_ns)
            _record_armed_stat(p, stat_cache)
            stat_changed = True
        elif meta_changed:
            _record_armed_stat(p, stat_cache)
            stat_changed = True

    if changed_base:
        _save_baseline(base)
    if stat_changed:
        _save_stat_cache(stat_cache)
    if tripped_changed:
        _save_tripped(tripped)
    return events


def reset() -> dict:
    """Regenerate ALL sentinels to fresh content + re-baseline (clears a
    tripped state).  Overwrites — investigate before running."""
    token = _token()
    base: dict[str, str] = {}
    stat_cache: dict[str, dict] = {}
    regenerated = []
    for p in _sentinels():
        try:
            p.parent.mkdir(parents=True, exist_ok=True)
            if p.parent.name == ".ssh":
                try:
                    os.chmod(p.parent, 0o700)
                except OSError:
                    pass
            fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(_gen_content(p, token))
            _rearm(p, _realistic_park_ns(p))
            sha = _hash_noatime(p)
            if sha:
                base[str(p)] = sha
                _record_armed_stat(p, stat_cache)
                regenerated.append(str(p))
        except OSError:
            pass
    _save_baseline(base)
    _save_stat_cache(stat_cache)
    _save_tripped({})
    return {"regenerated": regenerated}


# ── CLI ──────────────────────────────────────────────────────
def main(argv: list[str]) -> int:
    args = argv[1:]
    if args and args[0] == "--ensure":
        ensure()
        return 0
    if args and args[0] == "--reset":
        res = reset()
        print(f"re-baselined {len(res['regenerated'])} monitored file(s)")
        for p in res["regenerated"]:
            print(f"  • {p}")
        return 0
    if args and args[0] == "--status":
        base = _load_baseline()
        for p in _sentinels():
            state = "missing" if not p.exists() else "armed"
            print(f"  [{state:<7}] {p}")
        return 0
    ensure()
    ev = scan()
    if not ev:
        print(f"all {count()} monitored files intact")
        return 0
    for e in ev:
        extra = e.get("audit") or (", ".join(e.get("open_now", [])) or e.get("actor", ""))
        print(f"ALERT [{e['kind']}] {e['path']}"
              + (f" @ {e.get('atime')}" if e.get("atime") else "")
              + (f"  by {extra}" if extra else ""))
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

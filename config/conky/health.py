#!/usr/bin/env python3
"""
Conky health / anomaly indicators.

Prints one line per check, colour-coded via conky's ${color5} (red /
problem) and ${color2} (green / nominal).  Lines are conky template
strings — conky parses them at exec time.

Design philosophy: this panel should be **mostly green** on a healthy
system.  Anything red means "look at this".  Don't add metrics here
that are interesting-but-fine in normal operation; they belong in the
regular SYSTEM/CPU/etc. blocks.  This panel is for things you'd want
to know about even when you weren't looking.

Each check is its own function so a single bad check can't break the
others (broad try/except wraps each).  Output is fixed-width-ish so
the conky panel doesn't reflow when one line goes red.

Checks (ordered by severity / how-much-you-want-to-know-immediately):
  1. systemd failed units              — services that crashed
  2. SMART pre-fail                    — disk telling you it's dying
  3. Filesystem usage > 85%            — about to fill up
  4. Memory pressure (PSI)             — system under memory stress
  5. Recent OOM kills                  — kernel had to kill processes
  6. Kernel taint flags                — proprietary/unsigned modules,
                                         crashes, hardware errors
  7. Failed sudo attempts (24h)        — possible attempted compromise
  8. Successful sudo (24h)             — surprise privileged invocations
  9. Critical-file drift               — /etc/{passwd,group,shadow,sudoers},
                                         authorized_keys, systemd units
 10. SUID/SGID binary drift            — new/modified setuid binaries
 11. Daemon→shell parent anomaly       — post-exploit reverse-shell pattern
 12. Pending firmware updates (LVFS)   — Lenovo/Dell/Gigabyte firmware
 13. NTP drift > 1 s                   — clock issues affect TLS, logs
 14. DoT (DNS-over-TLS) state          — encrypted DNS engaged / fallback
 15. Pending reboot for kernel update  — `linux-image-*` upgraded but
                                         still running the old kernel

Data-layer split (2026-09): each check_* now returns a structured row via
_row() instead of a rendered conky string, and main() is
print(render_conky(collect())).  collect() runs all checks in CHECKS order
and returns rows of {key, label, sev, text, detail, _status, _cont}; the
Plasma security-panel aggregator (securitypanel_data.py) imports collect()
with its own state_dir so the widget carries a self-contained state tree
(drift baselines / mullvad toggle / fwupd cache under the panel's dir)
instead of the i3 panel's ~/.config/conky/.  `python3 health.py` is
byte-identical to the pre-split script — line() is unchanged and the same
(label, status, detail) tuples are fed back through it.  Side effects
(seclog.note) still run inside the checks, so the security log behaves
exactly as before.
"""
from __future__ import annotations
import hashlib, json, os, re, shutil, stat, subprocess, sys, tempfile, time
from collections import Counter
from pathlib import Path

sys.dont_write_bytecode = True
sys.pycache_prefix = "/dev/null/no-pyc"
_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

# seclog: the persistent security event log + tamper watcher.  Imported
# best-effort — a missing/broken seclog.py must never take the panel
# down, so every call site tolerates `seclog is None`.
try:
    import seclog  # same dir (~/.config/conky) is on sys.path[0]
except Exception:
    seclog = None   # type: ignore

try:
    import proc_forensics as _pf
except Exception:
    _pf = None      # type: ignore

try:
    import threat_intel as _ti
except Exception:
    _ti = None      # type: ignore

try:
    import ebpf_client as _ebpf
except Exception:
    _ebpf = None    # type: ignore

# ── Colour helpers (conky template strings) ─────────────────
OK    = "${color2}"   # green
WARN  = "${color3}"   # yellow
BAD   = "${color5}"   # red
DIM   = "${color4}"   # dim grey label
RESET = "${color}"

# Map a seclog level string to the conky colour constant above, so the
# integrity row colours consistently with every other health row.
_SEV_COLOR = {"ok": OK, "warn": WARN, "bad": BAD, "dim": DIM, "info": OK}

# Reverse map: colour constant → severity TOKEN for the JSON.  Every
# check row's `_status` is one of OK/WARN/BAD/DIM (or a _SEV_COLOR value,
# which is always one of those four), so this covers all cases.  Used by
# collect() to emit the contract's sev vocabulary.
_SEV_TOKEN = {OK: "ok", WARN: "warn", BAD: "bad", DIM: "dim"}


def _seclog_note(check: str, sev: str, summary: str, detail: object = None,
                 dedup: object = None) -> None:
    """Forward a check's verdict to the security event log.  `sev` is a
    conky colour constant (OK/WARN/BAD/DIM); translate it to seclog's
    level vocabulary.  `dedup` (optional) is a stable key for counter-type
    checks so a ticking count doesn't re-log every cycle.  No-op when
    seclog is unavailable."""
    if seclog is None:
        return
    level = {OK: "ok", WARN: "warn", BAD: "bad", DIM: "dim"}.get(sev, "ok")
    # DIM rows are "couldn't determine", not security states — don't log.
    if level == "dim":
        return
    try:
        seclog.note(check, level, summary, detail, dedup=dedup)
    except Exception:
        pass


# World-readable marker written by `local_setup.sh harden` (removed by
# unharden).  The narrow sudoers file is root-only, so this is the
# user-readable source of truth for "am I hardened?".
HARDENED_MARKER = Path("/etc/dotfiles-hardened")


# ── 0a. Hardening posture (the at-a-glance "am I secure?" headline) ──
def check_hardening_status() -> dict:
    """Green when the system is in HARDENED mode, yellow in INSTALL mode.

    This is the affirmative signal the panel otherwise lacks: all-green
    elsewhere means 'nothing detected as bad', but THIS row means
    'protections are actively engaged'.
    """
    if not HARDENED_MARKER.exists():
        return _row("hardening", WARN, "install mode (run: harden)")
    measures = ""
    try:
        for ln in HARDENED_MARKER.read_text().splitlines():
            if ln.startswith("measures="):
                measures = ln.split("=", 1)[1]
                break
    except OSError:
        pass
    # Keep it short for the panel; the full list is in `status`.
    n = len([m for m in measures.split(",") if m]) if measures else 0
    u2f_active = False
    try:
        pam_sudo = Path("/etc/pam.d/sudo")
        if pam_sudo.is_file() and "dotfiles-pam-u2f" in pam_sudo.read_text(errors="ignore"):
            u2f_active = True
    except OSError:
        pass
    suffix = "+U2F" if u2f_active else ""
    text = f"hardened ({n} measures{suffix})" if n else f"hardened{suffix}"
    cont = [f"measures: {measures}"] if measures else []
    if not u2f_active:
        cont.append("PAM U2F sudo: not armed (run `./local_setup.sh yubikey-enroll` with YubiKey)")
    return _row("hardening", OK, text, cont=cont,
                cmd="./local_setup.sh status" if u2f_active else "./local_setup.sh yubikey-enroll",
                auto_cont=False)


# ── 0b. Disk encryption (LUKS) ──────────────────────────────
def check_disk_encryption() -> dict:
    """WARN when / is not backed by a dm-crypt (LUKS) device.

    `lsblk -nso TYPE <src>` walks the device and its parents; a `crypt`
    line anywhere in that chain means the root filesystem sits on LUKS.
    No sudo needed.
    """
    src = _run(["findmnt", "-no", "SOURCE", "/"]).strip()
    if not src:
        return _row("disk crypto", DIM, "unknown")
    types = _run(["lsblk", "-nso", "TYPE", src])
    if not types:
        return _row("disk crypto", DIM, "lsblk failed")
    if "crypt" in types.split():
        return _row("disk crypto", OK, "LUKS active on /")
    return _row("disk crypto", WARN, "/ unencrypted (see security.md)")

LINE_WIDTH = 36   # fits within conky panel maximum_width=460


def line(label: str, status: str, detail: str = "") -> str:
    """Render one health row.  `status` colours the marker + the value."""
    marker = f"{status}●{RESET}"
    label_pad = f"{DIM}{label:<18}{RESET}"
    detail_str = f"{status}{detail}{RESET}" if detail else ""
    return f"{marker} {label_pad}{detail_str}"


def _row(label: str, status: str, text: str = "",
         cont: list[str] | None = None, cmd: str | None = None,
         auto_cont: bool = True) -> dict:
    """Structured row returned by every check.
    `cont` carries forensic detail lines for the QML click-to-expand drawer;
    `auto_cont` controls whether i3 conky prints those lines inline (kept
    False on verbose drift lists so fixed-height conky never overflows).
    `cmd` carries an optional exact CLI triage/re-baseline command."""
    return {"label": label, "_status": status, "text": text,
            "_cont": cont if cont is not None else [],
            "_auto_cont": auto_cont,
            "cmd": cmd}


def _run(cmd: list[str], timeout: int = 3) -> str:
    """Best-effort subprocess wrapper — never raises, always returns str."""
    try:
        return subprocess.check_output(
            cmd, stderr=subprocess.DEVNULL, text=True, timeout=timeout
        )
    except Exception:
        return ""


# ── Per-panel state locations ────────────────────────────────
def _persist_dir() -> Path:
    """Persistent baseline directory (~/.config/conky, mode 0700).
    Honors DOTFILES_PERSIST_DIR when set (isolated unit testing)."""
    override = os.environ.get("DOTFILES_PERSIST_DIR", "").strip()
    d = Path(override) if override else (Path.home() / ".config" / "conky")
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(d, 0o700)
    except OSError:
        pass
    return d


def _ephemeral_dir(state_dir: str | None = None) -> Path:
    """Ephemeral runtime cache directory (tmpfs under /run/user/<uid>).
    Holds short-lived caches like fwupd and sudo-denial cooldowns."""
    if state_dir is not None:
        d = Path(state_dir)
    else:
        xdg = os.environ.get("XDG_RUNTIME_DIR") or f"/run/user/{os.getuid()}"
        d = Path(xdg) / "conky"
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    return d


def _atomic_write_text(path: Path, text: str, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_name(f"{path.name}.tmp.{os.getpid()}.{time.monotonic_ns()}")
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(tmp, flags, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        os.replace(tmp, path)
    except OSError:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _sha256_file(path: str) -> str | None:
    """Hash a file in-process (no per-file sha256sum fork).
    Returns hex digest, or None on OSError/PermissionError."""
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def _fwupd_cache(state_dir: str | None = None) -> Path:
    """Ephemeral 1-hour fwupd answer cache under the runtime dir."""
    return _ephemeral_dir(state_dir) / "fwupd"


# ── 1. systemd failed units ──────────────────────────────────
def check_failed_services() -> dict:
    out = _run(["systemctl", "--failed", "--no-legend", "--plain"])
    lines = [ln for ln in out.splitlines() if ln.strip()]
    n = len(lines)
    if n == 0:
        return _row("services", OK, "all running")
    # Show the first failed unit name; full list is one `systemctl --failed` away.
    parts = lines[0].split()
    first = parts[0] if parts else "?"
    cont = [ln.split()[0] for ln in lines[:10] if ln.split()]
    return _row("services", BAD,
                f"{n} failed ({first[:18]}…)" if n > 1 else f"failed: {first[:22]}",
                cont=cont, cmd="systemctl --failed", auto_cont=False)


# ── 3. Filesystem usage ──────────────────────────────────────
def check_fs() -> dict:
    """Any local filesystem >85% triggers a warning."""
    out = _run(["df", "--output=pcent,target,fstype", "-x", "tmpfs",
                "-x", "devtmpfs", "-x", "squashfs", "-x", "overlay",
                "--local"])
    full = []
    for ln in out.splitlines()[1:]:
        m = re.match(r"\s*(\d+)%\s+(\S+)\s+(\S+)", ln)
        if not m:
            continue
        pct, mount, fs = m.group(1, 2, 3)
        # Read-only AppImage mounts (fuse.squashfuse at /tmp/.mount_*) are
        # ALWAYS 100% by nature — they're not disk pressure.  Skip any
        # fuse* fstype and the /.mount_* mountpoints they use, else the
        # panel shows a permanent false-red "disk space" row.
        if fs.startswith("fuse") or "/.mount_" in mount:
            continue
        if int(pct) >= 85:
            full.append(f"{mount}={pct}%")
    if not full:
        return _row("disk space", OK, "all <85%")
    return _row("disk space", BAD if any(int(f.split('=')[1][:-1]) >= 95
                                         for f in full) else WARN,
                ", ".join(full[:2]))


# ── 4. Memory pressure (PSI) ─────────────────────────────────
def check_psi_memory() -> dict:
    """Linux pressure-stall info: /proc/pressure/memory has lines like
       some avg10=0.00 avg60=0.00 avg300=0.00 total=0
       full avg10=0.00 ...
    avg10 > 5 means processes spent 5%+ of the last 10s waiting on
    memory — meaningful pressure.
    """
    p = Path("/proc/pressure/memory")
    if not p.exists():
        return _row("mem pressure", DIM, "no PSI")
    try:
        text = p.read_text()
    except OSError:
        return _row("mem pressure", DIM, "unreadable")
    m = re.search(r"some\s+avg10=([\d.]+)", text)
    if not m:
        return _row("mem pressure", DIM, "no avg10")
    avg10 = float(m.group(1))
    if avg10 >= 10:
        return _row("mem pressure", BAD, f"avg10={avg10:.1f}%")
    if avg10 >= 5:
        return _row("mem pressure", WARN, f"avg10={avg10:.1f}%")
    return _row("mem pressure", OK, f"avg10={avg10:.1f}%")


# ── 5. OOM kills (recent) ────────────────────────────────────
def check_oom() -> dict:
    """`journalctl -b` since boot for OOM-killer events."""
    out = _run(["journalctl", "-b", "-k", "--no-pager", "-q",
                "--grep=Out of memory|Killed process"])
    n = sum(1 for ln in out.splitlines() if "out of memory" in ln.lower()
                                          or "killed process" in ln.lower())
    if n == 0:
        return _row("OOM kills", OK, "none this boot")
    return _row("OOM kills", BAD, f"{n} this boot")


# ── 6. Kernel taint ──────────────────────────────────────────
_TAINT_BITS = (
    (0,  "P", "proprietary module",          "dkms"),
    (1,  "F", "module force-loaded",         "bad"),
    (2,  "S", "SMP-unsafe hardware",         "bad"),
    (3,  "R", "module force-unloaded",       "bad"),
    (4,  "M", "machine check exception",     "bad"),
    (5,  "B", "bad memory page",             "bad"),
    (6,  "U", "user-requested taint",        "warn"),
    (7,  "D", "kernel Oops / BUG",           "bad"),
    (8,  "A", "ACPI table overridden",       "warn"),
    (9,  "W", "warn_on (non-fatal driver warning)", "warn"),
    (10, "C", "staging driver loaded",       "warn"),
    (11, "I", "platform/ACPI fw workaround", "ok"),
    (12, "O", "out-of-tree DKMS module",     "dkms"),
    (13, "E", "unsigned module",             "dkms"),
    (14, "L", "soft lockup occurred",        "bad"),
    (15, "K", "kernel live-patched",         "ok"),
    (16, "X", "auxiliary taint",             "warn"),
    (17, "T", "randstruct kernel build",     "ok"),
    (18, "N", "in-kernel KUnit test",        "warn"),
)


def _has_expected_dkms_module() -> bool:
    """True when an expected DKMS/GPU out-of-tree driver (e.g. nvidia) is loaded."""
    try:
        for ln in Path("/proc/modules").read_text(errors="ignore").splitlines():
            mod = ln.split(None, 1)[0].lower()
            if mod.startswith(("nvidia", "vbox", "v4l2loopback", "zfs")):
                return True
    except OSError:
        pass
    try:
        dkms_dir = Path("/var/lib/dkms")
        if dkms_dir.is_dir() and any(dkms_dir.iterdir()):
            return True
    except OSError:
        pass
    return False


def check_kernel_taint(taint_val: int | None = None,
                       has_dkms: bool | None = None) -> dict:
    """Decode /proc/sys/kernel/tainted across all 19 Linux taint bits.

    Severity mapping:
      • BAD  — F (force-load), S (SMP-unsafe), R (force-rmmod), M (MCE hw),
               B (bad page), D (Oops/BUG), L (soft lockup).
      • WARN — U, A, W (WARN_ON), C (staging), X, N, or P/O/E when no expected
               DKMS/GPU driver is present.
      • OK   — clean (0), benign platform bits (I/K/T), or DKMS-backed P/O/E.
    """
    if taint_val is None:
        p = Path("/proc/sys/kernel/tainted")
        if not p.exists():
            return _row("kernel taint", DIM, "n/a")
        try:
            v = int(p.read_text().strip())
        except (OSError, ValueError):
            return _row("kernel taint", DIM, "unreadable")
    else:
        v = int(taint_val)
    if v == 0:
        return _row("kernel taint", OK, "clean")

    dkms_ok = _has_expected_dkms_module() if has_dkms is None else bool(has_dkms)
    bad_bits: list[tuple[str, str]] = []
    warn_bits: list[tuple[str, str]] = []
    dkms_bits: list[tuple[str, str]] = []
    ok_bits: list[tuple[str, str]] = []
    cont: list[str] = [f"tainted bitmask = {v} (0x{v:x})"]
    known_mask = 0
    for bit, ltr, desc, tier in _TAINT_BITS:
        known_mask |= (1 << bit)
        if v & (1 << bit):
            cont.append(f"[{ltr}] bit {bit}: {desc}")
            if tier == "bad":
                bad_bits.append((ltr, desc))
            elif tier == "warn":
                warn_bits.append((ltr, desc))
            elif tier == "dkms":
                dkms_bits.append((ltr, desc))
            else:
                ok_bits.append((ltr, desc))
    unknown = v & ~known_mask
    if unknown:
        cont.append(f"[?] unknown bits: 0x{unknown:x}")
        warn_bits.append(("?", "unknown bit"))

    all_letters = ",".join(
        l for l, _ in (bad_bits + warn_bits + dkms_bits + ok_bits)
    )
    if bad_bits:
        bad_summary = ",".join(f"{l}:{d.split()[0]}" for l, d in bad_bits[:3])
        return _row(
            "kernel taint", BAD, f"={v} [{bad_summary}]",
            cont=cont,
            cmd="sudo dmesg | grep -iE 'taint|oops|bug:|mce|lockup|warn'",
            auto_cont=False,
        )
    if warn_bits:
        warn_summary = ",".join(f"{l}:{d.split()[0]}" for l, d in warn_bits[:3])
        return _row(
            "kernel taint", WARN, f"={v} [{warn_summary}]",
            cont=cont,
            cmd="sudo dmesg | grep -iE 'taint|warn|acpi|staging'",
            auto_cont=False,
        )
    if dkms_bits and not dkms_ok:
        return _row(
            "kernel taint", WARN, f"={v} oot [{all_letters}]",
            cont=cont,
            cmd="lsmod; grep -H . /sys/module/*/taint 2>/dev/null",
            auto_cont=False,
        )
    label = f"dkms/fw [{all_letters}]" if dkms_bits else f"fw-workaround [{all_letters}]"
    return _row(
        "kernel taint", OK, label,
        cont=cont,
        cmd="cat /proc/sys/kernel/tainted; grep -H . /sys/module/*/taint 2>/dev/null",
        auto_cont=False,
    )


# ── 7. Failed sudo attempts (24h) ────────────────────────────
_FAILED_SUDO_ACK_PATH = Path("/var/lib/dotfiles/failed-sudo-ack.ts")


def _read_failed_sudo_ack_ts(ack_path: Path = _FAILED_SUDO_ACK_PATH) -> float:
    """Read root-owned immutable ack epoch; ignore if missing or non-root."""
    try:
        st = os.stat(ack_path)
        if (st.st_mode & 0o170000) != 0o100000:
            return 0.0
        if st.st_uid != 0 or (st.st_mode & 0o022) != 0:
            return 0.0
        pst = os.stat(ack_path.parent)
        if pst.st_uid != 0 or (pst.st_mode & 0o022) != 0:
            return 0.0
        return float(ack_path.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return 0.0


def check_failed_sudo(journal_out: str | None = None,
                      ack_ts_override: float | None = None) -> dict:
    if journal_out is None:
        out = _run(["journalctl", "--since=24 hours ago", "-q", "--no-pager",
                    "-o", "short-unix", "_COMM=sudo",
                    "--grep=authentication failure|incorrect password"],
                   timeout=4)
    else:
        out = journal_out
    ack_ts = _read_failed_sudo_ack_ts() if ack_ts_override is None else float(ack_ts_override)
    unacked = 0
    acked = 0
    for ln in out.splitlines():
        if not ln.strip():
            continue
        ts = 0.0
        try:
            ts = float(ln.split(None, 1)[0])
        except (ValueError, IndexError):
            ts = time.time()
        if ack_ts > 0.0 and ts <= ack_ts:
            acked += 1
        else:
            unacked += 1

    if unacked == 0:
        msg = "0 in 24h" if acked == 0 else f"0 unacked ({acked} acked 24h)"
        _seclog_note("failed_sudo", OK, msg)
        return _row("failed sudo 24h", OK, "0" if acked == 0 else f"0 ({acked} acked)")

    sev = BAD if unacked >= 5 else WARN
    # Counter — dedup on severity bucket so the rolling count doesn't
    # re-log every cycle (only a OK→WARN→BAD transition writes an event).
    _seclog_note("failed_sudo", sev, f"{unacked} failed sudo attempts in 24h",
                 {"count": unacked, "acked": acked}, dedup="failed_sudo")
    cont = [
        f"unacked in 24h: {unacked} (acknowledged: {acked})",
        "Review timestamps/TTY: ./local_setup.sh forensic-scan",
        "Ack reviewed typos (PAM-gated): ./local_setup.sh sudo-ack",
    ]
    detail = f"{unacked}" if acked == 0 else f"{unacked} (+{acked} ack)"
    return _row("failed sudo 24h", sev, detail, cont=cont,
                cmd="./local_setup.sh sudo-ack", auto_cont=False)


# ── 8. Pending firmware updates (LVFS) ───────────────────────
def check_fwupd(state_dir: str | None = None) -> dict:
    """Slow-ish (~1-2s) — only run every Nth invocation via cache.

    Conky's update_interval is 5s but health.py's execpi runs at the
    cycle conky chooses for it.  fwupdmgr makes a network call; we
    cache the answer for 1 hour to keep conky responsive.
    """
    cache = _fwupd_cache(state_dir)
    if cache.exists() and time.time() - cache.stat().st_mtime < 3600:
        try:
            n = int(cache.read_text().strip())
        except (OSError, ValueError):
            n = -1
    else:
        out = _run(["fwupdmgr", "get-updates", "--json"], timeout=10)
        # Cheap parse: count "Releases" entries.  Failures (no LVFS
        # remote, no devices) print "no updatable devices found"
        # → we treat as 0 but cache the answer.
        n = out.count('"AppstreamId"') if out else 0
        try:
            _atomic_write_text(cache, str(n), 0o600)
        except OSError:
            pass
    if n < 0:
        return _row("firmware (LVFS)", DIM, "unknown")
    if n == 0:
        return _row("firmware (LVFS)", OK, "up to date")
    return _row("firmware (LVFS)", WARN, f"{n} pending")


# ── 9. NTP drift ────────────────────────────────────────────
def check_ntp() -> dict:
    """timedatectl shows 'System clock synchronized: yes' and the
    active service.  Parse key=value explicitly so property order from
    systemd never swaps NTP and NTPSynchronized.
    """
    out = _run(["timedatectl", "show", "-p", "NTPSynchronized", "-p", "NTP"])
    kv: dict[str, str] = {}
    for ln in out.splitlines():
        if "=" in ln:
            k, v = ln.split("=", 1)
            kv[k.strip()] = v.strip()
    if "NTP" not in kv or "NTPSynchronized" not in kv:
        return _row("NTP sync", DIM, "n/a")
    ntp_enabled = kv["NTP"] == "yes"
    ntp_synced  = kv["NTPSynchronized"] == "yes"
    if not ntp_enabled:
        return _row("NTP sync", WARN, "service off")
    if not ntp_synced:
        return _row("NTP sync", BAD, "not synced")
    return _row("NTP sync", OK, "synced")


# ── 9b. DNS-over-TLS (DoT) state ────────────────────────────
def check_dot() -> dict:
    """Report whether systemd-resolved has DoT engaged on the link
    carrying the default route.

    Parsing strategy: `resolvectl status` prints a per-link
    `Protocols:` line where each protocol gets a `+` (active) or `-`
    (inactive) prefix, e.g.
        Protocols: +DefaultRoute +LLMNR +mDNS +DNSOverTLS DNSSEC=...
    The link we care about is the one carrying the default route --
    on a roaming laptop that may be wifi today, ethernet tomorrow.
    We pick it from `ip route show default`.

    Three states the user actually wants surfaced:
      OK   "active on <iface>"     -- +DNSOverTLS on the live link
      WARN "fallback (plain DNS)"  -- resolved is running but the link
                                      shows -DNSOverTLS (upstream blocks
                                      TCP/853, captive portal, etc.)
      DIM  "not configured"        -- resolved isn't installed / not
                                      active; user hasn't run --harden
    """
    # Cheap gate first: if resolved isn't running, no point shelling out
    # to resolvectl.  is-active returns 0 for "active", non-zero for
    # everything else; _run() returns "" on non-zero exit which is fine.
    state = _run(["systemctl", "is-active", "systemd-resolved"]).strip()
    if state != "active":
        return _row("DoT", DIM, "not configured")

    # Find the link carrying the default route -- that's the one whose
    # DoT state actually matters for the user's outbound traffic.
    route = _run(["ip", "-o", "route", "show", "default"])
    # Format: "default via <gw> dev <iface> ..."  Be defensive about
    # whitespace and missing fields rather than indexing blindly.
    iface = ""
    toks = route.split()
    if "dev" in toks:
        i = toks.index("dev")
        if i + 1 < len(toks):
            iface = toks[i + 1]
    if not iface:
        return _row("DoT", DIM, "no default route")

    # Mullvad / WireGuard VPN tunnels route DNS inside the encrypted
    # tunnel (e.g. 10.64.0.1 over wg0-mullvad), so systemd-resolved
    # intentionally sends plain UDP/53 through the WireGuard tunnel
    # rather than DoT.  Surface that honestly as OK instead of WARN.
    if iface.startswith(("wg", "mullvad")):
        return _row("DoT", OK, "in-tunnel (WireGuard)")

    out = _run(["resolvectl", "status", iface])
    if not out:
        # Check if Mullvad's WireGuard DNS is active globally even when
        # default route is still on the physical interface (policy routing).
        gout = _run(["resolvectl", "status"])
        if "10.64.0.1" in gout or "wg-mullvad" in gout or "wg0-mullvad" in gout:
            return _row("DoT", OK, "in-tunnel (WireGuard)")
        return _row("DoT", WARN, f"no resolved data for {iface}")

    # Policy-routed Mullvad WireGuard keeps the default route on eth/wlan
    # while binding DNS to the wg* link (10.64.0.1).
    gout = _run(["resolvectl", "status"])
    if ("10.64.0.1" in gout) and ("wg-mullvad" in gout or "wg0-mullvad" in gout or "mullvad" in gout):
        return _row("DoT", OK, "in-tunnel (WireGuard)")

    # Isolate the per-LINK block.  `resolvectl status <iface>` prints a
    # Global (config-level) block BEFORE the link block, and breaking on
    # the FIRST Protocols line (the old behaviour) read Global's.  The
    # DoT state we want is the link's.  If no link header is present
    # (shouldn't happen — we already got data for this iface) fall back
    # to the whole output.
    lines = out.splitlines()
    section = lines
    for i, ln in enumerate(lines):
        if ln.strip().startswith("Link ") and "(" in ln:
            section = lines[i:]
            break
    proto_line = ""
    for j, ln in enumerate(section):
        s = ln.strip()
        if s.startswith("Protocols:"):
            proto_line = s
            # The field can wrap to the next line on narrow terminals
            # (a bare `key=value` continuation, no colon).
            if j + 1 < len(section):
                nxt = section[j + 1].strip()
                if nxt and "=" in nxt and ":" not in nxt:
                    proto_line += " " + nxt
            break
    if not proto_line:
        return _row("DoT", DIM, "no Protocols line")

    # Two output generations: classic `+DNSOverTLS` / `-DNSOverTLS`
    # tokens (older systemd) and the `DNSOverTLS=<mode>` field that
    # modern systemd (trixie: 257) emits instead.
    if "+DNSOverTLS" in proto_line:
        return _row("DoT", OK, f"active on {iface}")
    if "-DNSOverTLS" in proto_line:
        # Configured but upstream-disabled (plain-DNS fallback).  This
        # is the threat-model-relevant warning state.
        return _row("DoT", WARN, "fallback (plain)")
    m = re.search(r"DNSOverTLS=(\S+)", proto_line)
    if m:
        if m.group(1) in ("yes", "strict", "opportunistic"):
            return _row("DoT", OK, f"active on {iface}")
        return _row("DoT", WARN, "fallback (plain)")
    # Protocols line exists but no DNSOverTLS token at all -- very old
    # resolved, or build without DoT support.
    return _row("DoT", DIM, "n/a (old resolved)")


# ── 9c. Local IP Threat-Intelligence feeds ───────────────────
def check_threat_intel() -> dict:
    """Report status & freshness of the locally compiled IP/CIDR threat-intel
    index (Feodo C2, Spamhaus DROP, Emerging Threats, CINS, Blocklist.de, Tor)."""
    if _ti is None:
        return _row("threat intel", DIM, "module unavailable")
    st = _ti.index_status()
    if not st.get("loaded"):
        sev = WARN if HARDENED_MARKER.exists() else DIM
        return _row(
            "threat intel", sev, "not synced (run threat-intel update)",
            cmd="./local_setup.sh threat-intel update", auto_cont=False,
        )
    ex = int(st.get("exact_count", 0) or 0)
    cd = int(st.get("cidr_count", 0) or 0)
    f_ok = int(st.get("feeds_ok", 0) or 0)
    f_tot = int(st.get("feeds_total", 8) or 8)
    age_s = st.get("age_s")
    age_h = int(age_s // 3600) if isinstance(age_s, (int, float)) else 0
    ex_s = f"{ex / 1000.0:.1f}k" if ex >= 1000 else str(ex)
    cont = [
        f"index: {st.get('path')} ({'root-owned' if st.get('root_owned') else 'user-space'})",
        f"entries: {ex} IPs + {cd} CIDRs ({f_ok}/{f_tot} remote feeds)",
    ]
    for fk, cnt in sorted((st.get("per_feed_counts") or {}).items()):
        cont.append(f"  {fk:<14} {cnt}")
    if st.get("stale"):
        return _row(
            "threat intel", WARN, f"stale ({age_h}h old) — update feeds",
            cont=cont, cmd="./local_setup.sh threat-intel update", auto_cont=False,
        )
    return _row(
        "threat intel", OK, f"{ex_s} IPs + {cd} CIDRs ({f_ok}/{f_tot} feeds)",
        cont=cont, cmd="./local_setup.sh threat-intel status", auto_cont=False,
    )


# ── 10. Pending reboot for kernel update ─────────────────────
def check_reboot_required() -> dict:
    """Compare the running kernel to the latest installed.  If there's
    a newer linux-image-* package than what `uname -r` says, a reboot
    is pending."""
    running = _run(["uname", "-r"]).strip()
    if not running:
        return _row("kernel reboot", DIM, "n/a")
    out = _run(["bash", "-c",
                "ls -1 /boot/vmlinuz-* 2>/dev/null | "
                "sed 's|.*/vmlinuz-||' | sort -V | tail -1"])
    latest = out.strip()
    if not latest:
        return _row("kernel reboot", DIM, "no /boot")
    if latest == running:
        return _row("kernel reboot", OK, f"running latest ({running})")
    return _row("kernel reboot", WARN, f"reboot for {latest}")


# ── 11. Listening-port drift ─────────────────────────────────
def check_port_drift(state_dir: str | None = None) -> dict:
    """Compare current TCP listeners against a baseline file.

    On first run, capture the current set as the baseline and report
    "baseline set".  On subsequent runs, alert on any diff (added or
    removed ports).  This catches:
      • Backdoors that open a new listener (added port).
      • Services you forgot to stop after a research session
        (Jupyter on :8888, dev server on :3000 still up next morning).
      • Services that died unexpectedly (removed port).
    Baseline lives at ~/.config/conky/baseline-ports.txt — to ack a
    legitimate change, just delete it.  The next run rebuilds it
    silently.
    """
    base = _persist_dir() / "baseline-ports.txt"

    # Fast path: collect TCP listening ports + binding address.
    # `ss -tln` (no -p, no sudo) is plenty for the diff — we only
    # need port numbers, not process names.
    out = _run(["ss", "-tln"])
    current: set[str] = set()
    for ln in out.splitlines()[1:]:
        parts = ln.split()
        if len(parts) < 4:
            continue
        local = parts[3]
        port = local.rsplit(":", 1)[-1]
        if port.isdigit():
            # Tag with bind address so 127.0.0.1:5900 vs 0.0.0.0:5900
            # show up as different — going from loopback to all-ifaces
            # is a real anomaly even on the same port.
            host = local.rsplit(":", 1)[0] or "*"
            current.add(f"{host}:{port}")

    if not base.exists():
        try:
            _atomic_write_text(base, "\n".join(sorted(current)) + "\n", 0o600)
        except OSError:
            return _row("port drift", DIM, "baseline write fail")
        return _row("port drift", DIM, f"baseline set ({len(current)})")

    try:
        baseline = set(base.read_text().splitlines()) - {""}
    except OSError:
        return _row("port drift", DIM, "baseline unreadable")

    added   = current - baseline
    removed = baseline - current
    if not added and not removed:
        _seclog_note("port_drift", OK, f"matches baseline ({len(current)})")
        return _row("port drift", OK, f"matches baseline ({len(current)})")

    bits = []
    if added:
        bits.append(f"+{len(added)} {sorted(added)[0][-12:]}")
    if removed:
        bits.append(f"-{len(removed)} {sorted(removed)[0][-12:]}")
    sev = BAD if added else WARN     # adds are scarier than removes
    detail = {"added": sorted(added), "removed": sorted(removed)}
    _seclog_note("port_drift", sev, " ".join(bits), detail)
    cont = ([f"+ {p}" for p in sorted(added)[:10]]
            + [f"- {p}" for p in sorted(removed)[:10]])
    return _row("port drift", sev, " ".join(bits), cont=cont,
                cmd="./scripts/audit.sh --refresh-baseline ports",
                auto_cont=False)


# ── 12. Mullvad VPN expected-but-down ────────────────────────
def check_mullvad(state_dir: str | None = None) -> dict:
    """Only checked when ~/.config/conky/mullvad-expected exists.

    Make this an opt-in check rather than always-on, because not every
    session wants the VPN up (e.g., debugging local network issues, on
    a captive portal, etc.).  Toggle with:
        touch ~/.config/conky/mullvad-expected     # enable
        rm    ~/.config/conky/mullvad-expected     # disable
    """
    flag = _persist_dir() / "mullvad-expected"
    if not flag.exists():
        return _row("mullvad VPN", DIM, "not monitored")
    if not _run(["which", "mullvad"]).strip():
        return _row("mullvad VPN", DIM, "not installed")

    # `mullvad status` first line:
    #   "Connected to <relay>"           → good
    #   "Disconnected"                   → bad (we're expecting up)
    #   "Connecting..." / "Disconnecting"→ transient, treat as warn
    #   "Blocked"                        → kill-switch active, treat as warn
    out = _run(["mullvad", "status"], timeout=4).strip().lower()
    if not out:
        return _row("mullvad VPN", BAD, "no response")
    first = out.splitlines()[0]
    if first.startswith("connected"):
        # Surface the relay short-name so the user can tell which exit
        # they're on at a glance.
        relay = ""
        m = re.search(r"connected to ([^\s,]+)", first)
        if m:
            relay = m.group(1)[:18]
        return _row("mullvad VPN", OK, f"connected {relay}")
    if first.startswith("disconnected"):
        return _row("mullvad VPN", BAD, "disconnected")
    return _row("mullvad VPN", WARN, first)


# ── 13. High-CPU process spike ───────────────────────────────
def check_high_cpu(ps_out: str | None = None, ncpu: int | None = None) -> dict:
    """Snapshot of current top CPU consumer normalized against total machine
    logical CPU capacity (os.cpu_count()).

    A single busy VM thread (e.g. qemu-system-x86 at 100% of 1 core on a
    24/32-thread workstation = 3-4% total CPU) is normal workload, not a
    security alert.  Reports WARN (never BAD) only when a single process
    sustains >= 60% of total machine CPU capacity.
    """
    out = _run(["ps", "-eo", "%cpu,pid,comm", "--sort=-%cpu",
                "--no-headers"]) if ps_out is None else ps_out
    if not out:
        return _row("CPU hog", DIM, "ps failed")
    cpus = max(1, (os.cpu_count() or 1) if ncpu is None else int(ncpu))
    top: list[tuple[float, str, str]] = []
    for ln in out.splitlines()[:5]:
        parts = ln.split(None, 2)
        if len(parts) < 3:
            continue
        try:
            pct = float(parts[0])
        except ValueError:
            continue
        pid = parts[1].strip()
        if not pid.isdigit():
            continue
        comm = parts[2].strip()[:14]
        top.append((pct, comm, pid))
    if not top:
        return _row("CPU hog", DIM, "no procs")
    pct, comm, pid = top[0]
    sys_pct = pct / cpus
    cores = pct / 100.0
    cont = [
        f"{c:<14} {p / cpus:4.0f}% sys ({p / 100.0:.1f}c) pid={i}"
        for p, c, i in top
    ]
    if sys_pct >= 60.0:
        return _row("CPU hog", WARN, f"{comm} {sys_pct:.0f}% ({cores:.1f}c) pid={pid}",
                    cont=cont, cmd=f"ps -fp {pid}", auto_cont=False)
    return _row("CPU hog", OK, f"top {comm} {sys_pct:.0f}% ({cores:.1f}c)",
                cont=cont, auto_cont=False)


# ── 14b. Process-name vs. binary identity anti-masquerading ──
def check_proc_masquerade() -> dict:
    """Validate that running processes' visible names (`comm` and `argv[0]`)
    genuinely match their `/proc/<pid>/exe` binaries (defeats `exec -a`,
    `prctl(PR_SET_NAME)`, fake kernel threads, and app/daemon impersonation)."""
    if _pf is None or not hasattr(_pf, "scan_process_masquerades"):
        return _row("proc identity", DIM, "module unavailable")
    hits = _pf.scan_process_masquerades()
    if not hits:
        _seclog_note("proc_masquerade", OK, "all process names match binaries")
        return _row("proc identity", OK, "verified (comm/argv0 == exe)")
    first = hits[0]
    f_pid = first.get("pid", "?")
    f_comm = first.get("comm") or "?"
    f_exe = first.get("actual_base") or first.get("exe") or "?"
    f_badge = first.get("badge") or "[SPOOF!]"
    cont = [
        f"{h.get('badge', '[SPOOF!]')} pid={h.get('pid', '?')} comm={h.get('comm')!r} → exe={h.get('exe', '?')} ({h.get('reason', '')})"
        for h in hits[:8]
    ]
    summary = f"{len(hits)} spoofed: {f_comm}←{f_exe} [{f_pid}]"
    _seclog_note("proc_masquerade", BAD, summary, {"hits": hits[:10]})
    return _row(
        "proc identity", BAD, f"{f_badge} {len(hits)}: {f_comm}←{f_exe}",
        cont=cont, cmd=f"ls -l /proc/{f_pid}/exe; tr '\\0' ' ' < /proc/{f_pid}/cmdline; echo",
        auto_cont=False,
    )


# ── 14. Suspicious-path processes ────────────────────────────
def check_suspicious_paths() -> dict:
    """Flag processes whose executable lives somewhere malware likes.

    Common post-exploit / dropper indicators:
      • exe under /tmp, /var/tmp, /dev/shm  — writable by anyone, often
        used to drop payloads from a constrained exploit primitive.
      • /proc/<pid>/exe symlink ends in `(deleted)` — the binary on
        disk was unlinked after the process started, a textbook
        in-memory-only payload pattern (defeats simple `find / -name`
        searches).
      • Processes not under any cgroup unit — most legit user/system
        processes are accounted to a slice/scope.  A rogue process
        spawned via direct fork() from cron or an exploited daemon
        may end up in the root cgroup.

    Allowlist for known false positives:
      • Snap / Flatpak / AppImage / Firefox content procs whose paths
        legitimately include /tmp or /var/tmp (FUSE mounts, app
        containers).
      • Browsers explicitly cleaning up after themselves often appear
        with `(deleted)` exe for a brief window during update.

    We list at most one offender — `cat /proc/<pid>/{exe,comm}` is the
    next step a human would take.  Iterates /proc once; ~50 ms even on
    boxes with thousands of PIDs.
    """
    # Anchored root-owned container/browser binary prefixes ONLY — never match
    # unanchored substrings, never allow user-writable `/tmp/runtime-`, and
    # NEVER exempt `memfd:` or `(deleted)` executables before classification.
    ALLOW_PREFIXES = (
        "/snap/", "/var/lib/flatpak/", "/app/", "/usr/lib/firefox/", "/usr/lib/chromium/",
    )
    SUSPECT_PREFIXES = ("/tmp/", "/var/tmp/", "/dev/shm/")
    # "(deleted)" exe paths from a SYSTEM_PREFIXES location, where the
    # root-owned non-writable replacement file is still present on disk
    # RIGHT NOW, are a benign post-upgrade artefact (apt or github-release
    # atomically replaced the binary while the process kept running on the
    # old inode).  Genuine malware that self-deletes removes the file.
    SYSTEM_PREFIXES = ("/usr/bin/", "/usr/sbin/", "/usr/libexec/",
                       "/usr/lib/", "/usr/local/bin/", "/usr/local/sbin/",
                       "/usr/share/", "/opt/", "/nix/store/",
                       "/bin/", "/sbin/", "/lib/")

    def _shorten_path(p: str, max_len: int) -> str:
        """Truncate a path from the LEFT (keep the tail = filename +
        parent dir), prefixed with `…` to make the truncation obvious.
        Filenames carry the most diagnostic value — `/very/deep/.../X`
        tells the user more than `/very/deep/long/...` ever could."""
        if len(p) <= max_len:
            return p
        return "…" + p[-(max_len - 1):]

    mount_devs = _pf.get_verified_appimage_mount_devs() if _pf else {}
    mounts = {mp: ap for mp, (ap, _dev) in mount_devs.items()}

    # Each hit is a (severity, detail) tuple.  We track WARN vs BAD
    # so a 3-deep "post-upgrade restart-needed" backlog doesn't paint
    # the panel red while a single in-/tmp/-malware exe does.
    hits: list[tuple[str, str]] = []
    try:
        proc_root = Path("/proc")
        for pid_dir in proc_root.iterdir():
            if not pid_dir.name.isdigit():
                continue
            try:
                exe = os.readlink(pid_dir / "exe")
            except (OSError, PermissionError):
                continue   # kernel thread, vanished, or no perm
            if mounts and any(exe.startswith(mp + "/") for mp in mounts):
                exe_c = exe[:-len(" (deleted)")] if exe.endswith(" (deleted)") else exe
                if not _pf or _pf.proc_on_verified_appimage_mount(pid_dir.name, exe_c, mount_devs):
                    continue
            if exe.startswith("/memfd:") or exe.startswith("memfd:"):
                sf_state = (
                    _pf.classify_appimage_squashfuse_memfd(pid_dir.name, mounts)
                    if _pf else None
                )
                if sf_state == "ok":
                    continue
                pid = pid_dir.name
                if sf_state == "stale":
                    hits.append((WARN, f"[{pid}] (stale AppImage FUSE — unmount)"))
                    if len(hits) >= 8:
                        break
                    continue
                exe_clean = exe[:-len(" (deleted)")] if exe.endswith(" (deleted)") else exe
                hits.append((BAD, f"[{pid}] (memfd!) {exe_clean}"))
                if len(hits) >= 8:
                    break
                continue
            if exe.endswith(" (deleted)"):
                # Strip the " (deleted)" suffix so we can render the
                # actual path; signal "deleted" with a "(del)" trailer.
                exe_path = exe[:-len(" (deleted)")]
                pid = pid_dir.name
                # Classify: system-location + root-owned replacement still
                # on disk = benign "package/AppImage upgraded, restart me"
                # (WARN).  Anywhere else, OR file gone/user-writable = BAD.
                from_system = any(exe_path.startswith(p) for p in SYSTEM_PREFIXES)
                still_on_disk = False
                if from_system:
                    if _pf:
                        still_on_disk = _pf.is_root_owned_immutable_bin(exe_path)
                    else:
                        try:
                            st = os.stat(exe_path)
                            still_on_disk = st.st_uid == 0 and (st.st_mode & 0o022) == 0
                        except OSError:
                            pass
                upgraded_user_bundle = bool(
                    not (from_system and still_on_disk)
                    and _pf
                    and hasattr(_pf, "is_upgraded_user_vendor_bundle_exe")
                    and _pf.is_upgraded_user_vendor_bundle_exe(exe_path, pid=pid)
                )
                sev = WARN if ((from_system and still_on_disk) or upgraded_user_bundle) else BAD
                hits.append((sev, f"[{pid}] (del) {exe_path}"))
                if len(hits) >= 8:
                    break
                continue
            if exe.startswith(ALLOW_PREFIXES):
                # Only exempt anchored root-owned non-writable binaries (and
                # kernel-inode-verified system Flatpak /app/... binaries).
                if _pf and _pf.is_verified_system_or_appimage_exe(exe, mounts, pid=pid_dir.name):
                    continue
                if not exe.startswith("/app/"):
                    try:
                        st = os.stat(exe)
                        if st.st_uid == 0 and (st.st_mode & 0o022) == 0:
                            continue
                    except OSError:
                        pass
            if any(exe.startswith(p) for p in SUSPECT_PREFIXES):
                pid = pid_dir.name
                hits.append((BAD, f"[{pid}] {exe}"))
                if len(hits) >= 8:
                    break
    except OSError:
        return _row("suspicious exe", DIM, "/proc unreadable")
    if not hits:
        _seclog_note("suspicious_exe", OK, "none")
        return _row("suspicious exe", OK, "none")
    # Surface the worst hit first; ties broken by iteration order (stable).
    hits.sort(key=lambda h: 0 if h[0] is BAD else 1)
    worst_sev = hits[0][0]
    n = len(hits)
    _seclog_note("suspicious_exe", worst_sev, f"{n} suspicious exe path(s)",
                 {"hits": [d for _s, d in hits[:8]]})
    if n == 1:
        return _row("suspicious exe", worst_sev, hits[0][1],
                    cont=[hits[0][1]], cmd="ps -ef | grep -E 'tmp|shm|memfd'",
                    auto_cont=False)

    MAX_ROWS = 5
    cont: list[str] = []
    for sev, detail in hits[:MAX_ROWS]:
        cont.append(detail)
    if n > MAX_ROWS:
        cont.append(f"…and {n - MAX_ROWS} more")
    return _row("suspicious exe", worst_sev, f"{n} found:", cont=cont,
                cmd="ls -l /proc/*/exe 2>/dev/null | grep -E 'deleted|memfd|/tmp|/dev/shm'",
                auto_cont=True)


# ── 15. Hidden PIDs (rootkit indicator) ──────────────────────
def check_hidden_pids() -> dict:
    """PIDs present in /proc but NOT in `ps -e` output.

    Classic userspace process-hider rootkits (libprocesshider, Reptile's
    user-mode component, etc.) intercept libc's readdir() so /bin/ps
    skips listed PIDs while /proc itself still has them.  Comparing
    sets catches that.

    Race-condition handling (three-snapshot pattern):
        proc_a → ps → proc_b → ps wasn't enough.  Earlier we saw
        false positives where a transient PID (e.g., a quick
        `subprocess.Popen` from another tool) was present in BOTH
        /proc reads but died before `ps` ran — flagged as hidden
        when it was just an unlucky moment of mortality.  Solution:
        require the PID to appear in /proc BEFORE ps AND in /proc
        AFTER ps.  Anything that dies during ps's ~10ms execution
        won't be in the "after" snapshot, so it's excluded.
        True rootkit-hidden PIDs are persistent — they survive both
        snapshots trivially.
    """
    def read_proc_pids() -> set[str]:
        try:
            return {p.name for p in Path("/proc").iterdir()
                    if p.name.isdigit()}
        except OSError:
            return set()

    proc_before = read_proc_pids()
    if not proc_before:
        return _row("hidden PIDs", DIM, "/proc unreadable")
    # Tiny gap so a short-lived helper that spawns RIGHT before ps
    # also has a chance to be observed in proc_before — without this
    # sleep, a Python subprocess that fork+execs and exits in <1ms
    # could miss the snapshot.
    time.sleep(0.02)

    out = _run(["ps", "-eo", "pid="])
    if not out:
        return _row("hidden PIDs", DIM, "ps failed")
    ps_pids = {ln.strip() for ln in out.splitlines() if ln.strip()}

    # Re-read /proc AFTER ps — any PID that died between proc_before and
    # ps will be missing here too, so the intersection only retains
    # PIDs that were genuinely alive across the entire ps run.
    proc_after = read_proc_pids()
    persistently_alive = proc_before & proc_after

    hidden = persistently_alive - ps_pids
    n = len(hidden)
    if n == 0:
        _seclog_note("hidden_pids", OK, "none")
        return _row("hidden PIDs", OK, "none")
    # Sample one hidden PID; the user can `ls /proc/<pid>/{exe,comm,cmdline}`
    sample = sorted(hidden, key=int)[0]
    _seclog_note("hidden_pids", BAD, f"{n} hidden PID(s)",
                 {"pids": sorted(hidden, key=int)[:20]})
    return _row("hidden PIDs", BAD, f"{n} (e.g. {sample})")


# ── 16. Critical-file drift ──────────────────────────────────
def check_critical_file_drift(state_dir: str | None = None) -> dict:
    """SHA-256 inventory of files that should almost never change.

    Auth/authz crown jewels: /etc/passwd, /etc/group, /etc/shadow,
    /etc/sudoers (+ drop-ins), authorized_keys, every systemd unit
    you've installed locally, and every cron.d job.  Any change here
    without user knowledge is a textbook persistence indicator —
    fresh sudoers entry, ssh key added, hostile systemd unit dropped
    into /etc/systemd/system/, etc.

    Baseline at ~/.config/conky/baseline-critical-files.txt; delete
    to re-baseline after a legit change (apt upgrade, ssh-copy-id).
    `/etc/shadow` needs sudo -n; we tolerate sudo denial silently
    (the line just gets dropped from the snapshot, so its presence
    in the diff stays consistent across runs).
    """
    base = _persist_dir() / "baseline-critical-files.txt"

    # Build the candidate file list.  Globs are expanded HERE not in
    # the shell so a malicious filename can't smuggle metachars in.
    paths: list[str] = ["/etc/passwd", "/etc/group", "/etc/sudoers"]
    try:
        for p in Path("/etc/sudoers.d").iterdir():
            if p.is_file():
                paths.append(str(p))
    except OSError:
        pass
    ak = Path.home() / ".ssh" / "authorized_keys"
    if ak.exists():
        paths.append(str(ak))
    try:
        for p in Path("/etc/systemd/system").rglob("*.service"):
            if p.is_file():
                paths.append(str(p))
    except OSError:
        pass
    try:
        for p in Path("/etc/cron.d").iterdir():
            if p.is_file():
                paths.append(str(p))
    except OSError:
        pass

    current: dict[str, str] = {}
    unreadable_existing: set[str] = set()
    for path in paths:
        sha = _sha256_file(path)
        if sha:
            current[path] = sha
        elif os.path.lexists(path):
            unreadable_existing.add(path)

    # Root-only auth files (/etc/shadow, /etc/gshadow, /etc/sudoers,
    # /etc/sudoers.d/*): query our narrow zero-arg helper via sudo -n.
    # Cache sudo denial for 300s so an unhardened/non-sudo box doesn't
    # spam auth/sudo journal errors every 30s.
    helper = Path("/usr/local/lib/dotfiles/critfile-hashes")
    deny_stamp = _ephemeral_dir(state_dir) / "critfiles-sudo-denied"
    helper_ok = False
    if helper.is_file() and os.access(helper, os.X_OK):
        denied_recently = False
        try:
            if deny_stamp.exists() and (time.time() - deny_stamp.stat().st_mtime) < 300:
                denied_recently = True
        except OSError:
            pass
        if not denied_recently:
            try:
                r = subprocess.run(
                    ["sudo", "-n", str(helper)],
                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                    text=True, timeout=4,
                )
                if r.returncode == 0 and r.stdout:
                    helper_ok = True
                    for ln in r.stdout.splitlines():
                        parts = ln.split(None, 1)
                        if len(parts) == 2 and len(parts[0]) == 64:
                            p_str = parts[1].strip()
                            current[p_str] = parts[0].strip()
                            unreadable_existing.discard(p_str)
                else:
                    try:
                        _atomic_write_text(deny_stamp, str(int(time.time())), 0o600)
                    except OSError:
                        pass
            except Exception:
                pass
    if not helper_ok:
        for rp in ("/etc/shadow", "/etc/gshadow", "/etc/sudoers"):
            if rp not in current and os.path.lexists(rp):
                unreadable_existing.add(rp)

    if not current:
        return _row("critfile drift", DIM, "no files hashed")

    if not base.exists():
        try:
            _atomic_write_text(
                base,
                "\n".join(f"{sha}  {p}" for p, sha in sorted(current.items())) + "\n",
                0o600,
            )
        except OSError:
            return _row("critfile drift", DIM, "baseline write fail")
        return _row("critfile drift", DIM, f"baseline set ({len(current)})")

    try:
        baseline: dict[str, str] = {}
        for ln in base.read_text().splitlines():
            parts = ln.split(None, 1)
            if len(parts) == 2:
                baseline[parts[1].strip()] = parts[0].strip()
    except OSError:
        return _row("critfile drift", DIM, "baseline unreadable")

    added   = set(current) - set(baseline)
    # Never report a previously-baselined root-only file as "removed" just
    # because it returned PermissionError (e.g. after narrowing sudo before
    # critfile-hashes is active): if os.path.lexists(p) is still True or it
    # is in unreadable_existing, skip it from `removed`.
    removed = {p for p in (set(baseline) - set(current))
               if p not in unreadable_existing and not os.path.lexists(p)}
    changed = {p for p in set(current) & set(baseline)
               if current[p] != baseline[p]}

    if not added and not removed and not changed:
        _seclog_note("critfile_drift", OK, f"matches baseline ({len(current)})")
        return _row("critfile drift", OK, f"matches baseline ({len(current)})")

    # Any change in these files is BAD — they almost never change
    # without explicit user action (apt-postinst on /etc/passwd is rare
    # and worth seeing too).
    bits = []
    if changed:
        sample = sorted(changed)[0]
        bits.append(f"{len(changed)} changed: {sample[-22:]}")
    if added:
        sample = sorted(added)[0]
        bits.append(f"+{len(added)} {sample[-18:]}")
    if removed:
        sample = sorted(removed)[0]
        bits.append(f"-{len(removed)} {sample[-18:]}")

    # Persist the detail to the security log.  Redaction policy: for the
    # auth crown jewels (shadow/passwd/sudoers) we record path + old→new
    # sha only, never anything derived from content — the hash reveals
    # nothing, and these files aren't readable to diff anyway.  Other
    # paths (authorized_keys, systemd units, cron.d) carry the same
    # sha-level detail (the baseline stores hashes, not old content, so a
    # textual diff isn't reconstructable here — the tamper watcher is the
    # component that keeps a shadow copy for true diffs).
    def _sensitive(p: str) -> bool:
        return (p in ("/etc/shadow", "/etc/passwd", "/etc/sudoers")
                or p.startswith("/etc/sudoers.d/"))

    def _entry(p: str, kind: str) -> dict:
        e = {"path": p, "change": kind, "redacted": _sensitive(p)}
        if kind == "changed":
            e["old_sha"] = baseline.get(p, "")[:12]
            e["new_sha"] = current.get(p, "")[:12]
        elif kind == "added":
            e["new_sha"] = current.get(p, "")[:12]
        elif kind == "removed":
            e["old_sha"] = baseline.get(p, "")[:12]
        return e

    detail = {"files": (
        [_entry(p, "changed") for p in sorted(changed)]
        + [_entry(p, "added") for p in sorted(added)]
        + [_entry(p, "removed") for p in sorted(removed)]
    )[:20]}
    _seclog_note("critfile_drift", BAD, " ".join(bits), detail)
    cont = ([f"~ {p}" for p in sorted(changed)[:10]]
            + [f"+ {p}" for p in sorted(added)[:10]]
            + [f"- {p}" for p in sorted(removed)[:10]])
    return _row("critfile drift", BAD, " ".join(bits), cont=cont,
                cmd="./scripts/audit.sh --refresh-baseline critical-files",
                auto_cont=False)


# ── 17. Recent successful sudo invocations ───────────────────
def check_recent_sudo_invocations(
    journal_out: str | None = None,
    anchor_ts_override: float | None = None,
) -> dict:
    """Count successful sudo runs since the last authorized harden/baseline/ack
    anchor (within 24h) + flag any post-hardening headless (`TTY=unknown`) sudo
    invocation as BAD immediately.
    """
    if journal_out is None:
        out = _run(["journalctl", "_COMM=sudo", "--since=24 hours ago",
                    "-q", "--no-pager", "-o", "short-unix", "--grep=COMMAND="],
                   timeout=4)
    else:
        out = journal_out
    if not out:
        return _row("sudo ok 24h", OK, "0 in 24h")

    # Exclude the dotfiles' OWN automated NOPASSWD commands and `sudo -v`
    # credential-timestamp checks (`COMMAND=validate`, not command execution).
    AUTOMATED_PREFIXES = ("/usr/bin/ss ", "/usr/bin/ss\t",
                          "/usr/local/lib/dotfiles/seclog-append",
                          "/usr/local/lib/dotfiles/critfile-hashes",
                          "/usr/local/lib/dotfiles/disk-boot-probe",
                          "/usr/local/lib/dotfiles/net-defense-probe",
                          "/usr/bin/sha256sum /etc/shadow",
                          "/usr/sbin/ausearch ", "/usr/bin/ausearch ")

    def _is_automated(ln: str) -> bool:
        c = ln.split("COMMAND=", 1)[1].strip() if "COMMAND=" in ln else ""
        if c == "validate":
            return True
        return c.startswith(AUTOMATED_PREFIXES)

    if anchor_ts_override is None:
        anchor_ts = _read_failed_sudo_ack_ts()
        try:
            if HARDENED_MARKER.exists():
                hm = HARDENED_MARKER.stat().st_mtime + 3.0
                if hm > anchor_ts:
                    anchor_ts = hm
        except OSError:
            pass
    else:
        anchor_ts = float(anchor_ts_override)

    post_anchor: list[str] = []
    pre_anchor = 0
    for ln in out.splitlines():
        if "COMMAND=" not in ln or _is_automated(ln):
            continue
        try:
            ts = float(ln.split(None, 1)[0])
        except (ValueError, IndexError):
            ts = time.time()
        if anchor_ts > 0.0 and ts <= anchor_ts:
            pre_anchor += 1
        else:
            post_anchor.append(ln)

    n = len(post_anchor)
    if n == 0:
        _seclog_note("sudo_invocations", OK, "0 since baseline", dedup="sudo_invocations")
        if pre_anchor > 0:
            return _row("sudo ok 24h", OK, f"0 since baseline ({pre_anchor} setup)")
        return _row("sudo ok 24h", OK, "0 in 24h")

    headless = [
        ln for ln in post_anchor
        if "TTY=unknown" in ln or "TTY=none" in ln
    ]
    focus = headless[-1] if headless else post_anchor[-1]
    cmd = focus.split("COMMAND=", 1)[1].strip()
    cmd_short = cmd[:64] + ("…" if len(cmd) > 64 else "")

    rel = ""
    try:
        ts = float(focus.split(None, 1)[0])
        delta = max(0, int(time.time() - ts))
        if delta < 60:
            rel = f"{delta}s ago"
        elif delta < 3600:
            rel = f"{delta // 60}m ago"
        elif delta < 86400:
            rel = f"{delta // 3600}h ago"
        else:
            rel = f"{delta // 86400}d ago"
    except (ValueError, IndexError, OverflowError):
        rel = "recent"

    if headless:
        sev = BAD
        detail_s = f"headless({len(headless)})! {cmd_short}"
        cont = [ln.split("COMMAND=", 1)[1].strip() for ln in headless[-5:]]
    else:
        sev = OK if n <= 25 else WARN
        detail_s = f"{n}, last {rel}: {cmd_short}"
        cont = [ln.split("COMMAND=", 1)[1].strip() for ln in post_anchor[-5:]] if sev is not OK else None

    _seclog_note(
        "sudo_invocations", sev,
        f"{len(headless)} headless sudo in 24h" if headless else f"{n} successful sudo since baseline",
        {"count": n, "headless": len(headless), "last_cmd": cmd, "last_rel": rel} if sev is not OK else None,
        dedup="sudo_invocations",
    )
    return _row("sudo ok 24h", sev, detail_s,
                cont=cont, cmd="journalctl _COMM=sudo --since '24 hours ago' --no-pager",
                auto_cont=False)


# ── 18. SUID / SGID binary drift ─────────────────────────────
def check_suid_drift(state_dir: str | None = None) -> dict:
    """Inventory of every SUID/SGID binary, hashed and compared daily.

    Find scan of the whole rootfs is slow (~30-60s) — way too expensive
    to do every 30s.  Strategy: if the baseline file exists and is less
    than 23h old, return OK immediately referencing the baseline age.
    Only when the baseline is older do we accept the cost of a fresh
    `find` scan + diff.  This makes the check effectively once-a-day.

    A 30-day silent reset prevents the file going stale indefinitely
    if the user never deletes it manually.

    Any add or change = BAD (new SUID root binary is the canonical
    privilege-escalation persistence trick).  Remove = WARN (likely
    apt removing setcap'd helpers).
    """
    base = _persist_dir() / "baseline-suid.txt"
    scan_stamp = _ephemeral_dir(state_dir) / "suid-last-scan"

    now = time.time()
    if base.exists():
        last_clean = base.stat().st_mtime
        if scan_stamp.is_file():
            try:
                last_clean = max(last_clean, float(scan_stamp.read_text(encoding="utf-8").strip()))
            except (OSError, ValueError):
                pass
        age = now - last_clean
        if age < 23 * 3600:
            hours = max(0, int(age // 3600))
            return _row("suid drift", OK, f"baseline ({hours}h old)")

    # Fresh find scan bounded to 25s (fits comfortably inside the poller's
    # 60s timeout); hashing runs in-process via hashlib (no fork loop).
    try:
        find_out = subprocess.run(
            ["find", "/", "-xdev",
             "(", "-perm", "-4000", "-o", "-perm", "-2000", ")",
             "-type", "f"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            text=True, timeout=25).stdout
    except Exception:
        find_out = ""
    if not find_out:
        return _row("suid drift", DIM, "find failed")

    current: dict[str, str] = {}
    for path in find_out.splitlines():
        path = path.strip()
        if not path:
            continue
        sha = _sha256_file(path)
        if sha:
            current[path] = sha

    if not current:
        return _row("suid drift", DIM, "no suid found")

    if not base.exists():
        try:
            _atomic_write_text(
                base,
                "\n".join(f"{sha}  {p}" for p, sha in sorted(current.items())) + "\n",
                0o600,
            )
        except OSError:
            return _row("suid drift", DIM, "baseline write fail")
        return _row("suid drift", DIM, f"baseline set ({len(current)})")

    try:
        baseline: dict[str, str] = {}
        for ln in base.read_text().splitlines():
            parts = ln.split(None, 1)
            if len(parts) == 2:
                baseline[parts[1].strip()] = parts[0].strip()
    except OSError:
        return _row("suid drift", DIM, "baseline unreadable")

    added   = set(current) - set(baseline)
    removed = set(baseline) - set(current)
    changed = {p for p in set(current) & set(baseline)
               if current[p] != baseline[p]}

    if not added and not removed and not changed:
        try:
            _atomic_write_text(scan_stamp, f"{now:.3f}\n", 0o600)
        except OSError:
            pass
        _seclog_note("suid_drift", OK, f"matches baseline ({len(current)})")
        return _row("suid drift", OK, f"matches baseline ({len(current)})")

    bits = []
    if added:
        bits.append(f"+{len(added)} {sorted(added)[0][-14:]}")
    if changed:
        bits.append(f"~{len(changed)} {sorted(changed)[0][-14:]}")
    if removed:
        bits.append(f"-{len(removed)} {sorted(removed)[0][-14:]}")
    sev = BAD if (added or changed) else WARN
    detail = {
        "added":   [{"path": p, "sha": current.get(p, "")[:12]} for p in sorted(added)][:20],
        "changed": [{"path": p, "old_sha": baseline.get(p, "")[:12],
                     "new_sha": current.get(p, "")[:12]} for p in sorted(changed)][:20],
        "removed": [{"path": p} for p in sorted(removed)][:20],
    }
    _seclog_note("suid_drift", sev, " ".join(bits), detail)
    cont = ([f"+ {p}" for p in sorted(added)[:10]]
            + [f"~ {p}" for p in sorted(changed)[:10]]
            + [f"- {p}" for p in sorted(removed)[:10]])
    return _row("suid drift", sev, " ".join(bits), cont=cont,
                cmd="./scripts/audit.sh --refresh-baseline suid",
                auto_cont=False)


# ── 19. Anomalous daemon→shell parent chains ─────────────────
def check_parent_anomaly() -> dict:
    """Daemons spawning interactive-shell-ish children = exploitation.

    Legit sshd login chains have an intermediate `sshd: user@pts/N`
    privsep process before bash — so the user-bash's PARENT comm is
    that sshd-session, not bare `sshd`.  A direct nginx→bash or
    postfix→sh means the daemon was used as the spawn point, classic
    post-exploit reverse-shell pattern (think: webshell calling
    /bin/sh, or Log4Shell-style RCE).

    Iterates /proc/*/stat once (cheap; field 2 is comm, field 4 is
    ppid).  No subprocess.  Per-PID errors swallowed (vanished /
    permission).
    """
    # cron and atd are intentionally excluded: spawning shells IS their
    # job, so any cron→sh pair would be a constant false-positive alert.
    DAEMONS = {"sshd", "nginx", "apache2", "httpd",
               "dovecot", "postfix", "mysqld", "postgres", "exim4"}
    SHELLS  = {"bash", "sh", "zsh", "dash", "ash", "csh", "ksh", "fish",
               "python", "python3", "perl", "ruby", "nc", "ncat",
               "socat", "busybox"}

    # First pass: build pid → comm map.  Needed because we want to look
    # up the parent's comm by ppid in the second pass.
    pid_to_comm: dict[str, str] = {}
    pid_to_ppid: dict[str, str] = {}
    try:
        for pid_dir in Path("/proc").iterdir():
            if not pid_dir.name.isdigit():
                continue
            try:
                stat_txt = (pid_dir / "stat").read_text()
            except (OSError, PermissionError):
                continue
            # Format: PID (comm) state ppid ...   comm may contain
            # spaces/parens, so split on the LAST ')'.
            lparen = stat_txt.find("(")
            rparen = stat_txt.rfind(")")
            if lparen < 0 or rparen < 0:
                continue
            comm = stat_txt[lparen + 1:rparen]
            rest = stat_txt[rparen + 2:].split()
            if len(rest) < 2:
                continue
            ppid = rest[1]
            pid_to_comm[pid_dir.name] = comm
            pid_to_ppid[pid_dir.name] = ppid
    except OSError:
        return _row("parent anomaly", DIM, "/proc unreadable")

    hits: list[str] = []
    for pid, comm in pid_to_comm.items():
        if comm not in SHELLS:
            continue
        ppid = pid_to_ppid.get(pid, "0")
        pcomm = pid_to_comm.get(ppid, "")
        if pcomm in DAEMONS:
            hits.append(f"{pcomm}→{comm}[{pid}]")
            if len(hits) >= 8:   # cap iteration; render at most 5
                break

    if not hits:
        _seclog_note("parent_anomaly", OK, "none")
        return _row("parent anomaly", OK, "none")

    n = len(hits)
    _seclog_note("parent_anomaly", BAD, f"{n} daemon→shell pair(s)",
                 {"pairs": hits[:8]})
    DETAIL_CAP = 42
    if n == 1:
        return _row("parent anomaly", BAD, hits[0][:DETAIL_CAP],
                    cont=[hits[0]], cmd="ps -ef --forest", auto_cont=False)

    MAX_ROWS = 5
    cont: list[str] = []
    for h in hits[:MAX_ROWS]:
        cont.append(h[:DETAIL_CAP])
    if n > MAX_ROWS:
        cont.append(f"…and {n - MAX_ROWS} more")
    return _row("parent anomaly", BAD, f"{n} pairs:", cont=cont,
                cmd="ps -ef --forest", auto_cont=True)


# ── 20. Kernel-module drift ──────────────────────────────────
def check_module_drift(state_dir: str | None = None) -> dict:
    """SHA-256 of `lsmod` output vs a persisted baseline.

    First run captures the baseline.  Subsequent runs alert on any
    difference — a new module loaded, an existing one removed, even a
    reload (which changes the size column).  Captures:
      • Malicious LKM (rootkit) load events.
      • Unexpected DKMS rebuild after kernel upgrade — also worth
        knowing about even if benign.
      • Manual `insmod` / `modprobe` you forgot about overnight.

    Baseline lives at ~/.config/conky/baseline-modules.txt — to ack a
    legitimate change (e.g., after `nvidia-driver` reinstall), delete
    the file; the next run rebuilds it silently.
    """
    base = _persist_dir() / "baseline-modules.txt"

    out = _run(["lsmod"])
    if not out:
        return _row("module drift", DIM, "lsmod failed")
    # Drop the "Module Size Used by" header so a kernel-version bump
    # that changes column widths doesn't false-positive.  Keep only
    # the module names + the "Used by" count, NOT the size (which can
    # vary across kernel rebuilds without any real semantic change).
    current_lines = []
    for ln in out.splitlines()[1:]:
        parts = ln.split()
        if len(parts) >= 3:
            current_lines.append(f"{parts[0]} {parts[2]}")
    current = sorted(current_lines)
    current_text = "\n".join(current) + "\n"

    if not base.exists():
        try:
            _atomic_write_text(base, current_text, 0o600)
        except OSError:
            return _row("module drift", DIM, "baseline write fail")
        return _row("module drift", DIM, f"baseline set ({len(current)})")

    try:
        baseline = base.read_text().splitlines()
    except OSError:
        return _row("module drift", DIM, "baseline unreadable")

    base_names    = {ln.split()[0] for ln in baseline if ln.strip()}
    current_names = {ln.split()[0] for ln in current  if ln.strip()}
    added   = current_names - base_names
    removed = base_names - current_names
    if not added and not removed:
        _seclog_note("module_drift", OK, f"matches baseline ({len(current_names)})")
        return _row("module drift", OK, f"matches baseline ({len(current_names)})")
    bits = []
    if added:
        bits.append(f"+{len(added)} {sorted(added)[0][:10]}")
    if removed:
        bits.append(f"-{len(removed)} {sorted(removed)[0][:10]}")
    sev = BAD if added else WARN     # adds are scarier than removes
    detail = {"added": sorted(added), "removed": sorted(removed)}
    _seclog_note("module_drift", sev, " ".join(bits), detail)
    cont = ([f"+ {m}" for m in sorted(added)[:10]]
            + [f"- {m}" for m in sorted(removed)[:10]])
    return _row("module drift", sev, " ".join(bits), cont=cont,
                cmd="./scripts/audit.sh --refresh-baseline modules",
                auto_cont=False)


# ── 21. Supply-chain pin freshness ──────────────────────────
def check_pins() -> dict:
    """Phase 0 supply-chain row.

    Shells out to scripts/verify-pins.sh and classifies by exit code:
      0 → OK   ("all fresh")
      1 → WARN ("<N> stale")        — at least one pin past refresh_after_days
      2 → BAD  ("<N> failed")       — sha-256 / gpg verification fail
      missing script  → DIM ("verify-pins.sh missing")
      tool error (rc≥3 / no exec) → DIM ("err: <token>")

    Sits in the drift cluster because it answers the same kind of
    question those checks do ("did something change without me
    noticing?") — just one rung further up the supply chain.

    Resolution of the script path uses a small search list so the
    panel works whether health.py is invoked from ~/.config/conky/
    (the deployed location) OR straight out of the dotfiles repo.
    """
    # Candidate paths, in order:
    #   1. DOTFILES_REPO env — the poller's user unit carries it
    #      (deploy_templated_file substitutes @DOTFILES_REPO@ from the
    #      installer's $SCRIPT_DIR).  Wins whenever set.
    #   2. ~/.local/state/dotfiles/dotfiles-repo — a one-line pointer
    #      the installer writes at deploy time.  This is what saves
    #      conky/i3 mode: conky's execpi children inherit no such env
    #      var, and no static guess can know the checkout path.
    #   3. sibling-of-this-script — correct when run from the repo
    #      tree itself (config/conky/health.py → repo root); a wrong
    #      (nonexistent) guess when run from the deployed ~/.config/
    #      conky location, where candidate 2 must have hit instead.
    #   4. /opt/dotfiles — generic-OS installs bake the repo snapshot
    #      there; without it every ISO install shows "missing" forever.
    env_repo = os.environ.get("DOTFILES_REPO")
    pointer = Path.home() / ".local" / "state" / "dotfiles" / "dotfiles-repo"
    pointer_repo = None
    if pointer.is_file():
        try:
            pointer_repo = (pointer.read_text().splitlines() or [""])[0].strip() or None
        except OSError:
            pointer_repo = None
    candidates = [
        (Path(env_repo) / "scripts" / "verify-pins.sh") if env_repo else None,
        (Path(pointer_repo) / "scripts" / "verify-pins.sh") if pointer_repo else None,
        Path(__file__).resolve().parent.parent.parent / "scripts" / "verify-pins.sh",
        Path("/opt/dotfiles/scripts/verify-pins.sh"),
    ]
    script: Path | None = None
    for c in candidates:
        if c is not None and c.is_file() and os.access(c, os.X_OK):
            script = c
            break
    if script is None:
        return _row("supply chain", DIM, "verify-pins.sh missing")

    # Run the script and capture rc + stdout.  Short timeout — pin
    # verification is a local sha-256 + age check, not a network
    # operation, so anything >5s is pathological.
    try:
        proc = subprocess.run(
            [str(script)],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            timeout=5, text=True,
        )
    except subprocess.TimeoutExpired:
        return _row("supply chain", DIM, "verify-pins timeout")
    except Exception:
        return _row("supply chain", DIM, "verify-pins err")

    rc = proc.returncode
    out = proc.stdout or ""

    # Parse counts from the human-readable output.  We DON'T re-run with
    # --json — running it twice would double-cost a check the panel
    # repaints frequently.  Counts pulled by regex; tolerant of format
    # drift (Agent C may evolve column widths / wording).
    n_stale = len(re.findall(r"^\[stale\]", out, flags=re.MULTILINE))
    n_bad   = len(re.findall(r"^\[bad\]",   out, flags=re.MULTILINE))
    n_ok    = len(re.findall(r"^\[ok\]",    out, flags=re.MULTILINE))

    if rc == 0:
        # rc==0 should always mean "all fresh".  Surface the count when
        # we can parse it for context; fall back to a generic label.
        _seclog_note("supply_chain", OK, "all pins fresh")
        if n_ok > 0:
            return _row("supply chain", OK, f"{n_ok} fresh")
        return _row("supply chain", OK, "all fresh")
    if rc == 1:
        n = n_stale or "?"
        stale_lines = [l for l in out.splitlines() if l.startswith("[stale]")][:8]
        _seclog_note("supply_chain", WARN, f"{n} pin(s) stale",
                     {"stale": n_stale})
        return _row("supply chain", WARN, f"{n} stale", cont=stale_lines,
                    cmd="./scripts/verify-pins.sh", auto_cont=False)
    if rc == 2:
        n = n_bad or "?"
        # A pin verification failure (sha/gpg/keyring mismatch) is a
        # supply-chain security event — capture the offending lines.
        bad_lines = [l for l in out.splitlines() if l.startswith("[bad]")][:10]
        _seclog_note("supply_chain", BAD, f"{n} pin(s) FAILED verification",
                     {"failed": n_bad, "lines": bad_lines})
        return _row("supply chain", BAD, f"{n} failed", cont=bad_lines,
                    cmd="./scripts/verify-pins.sh", auto_cont=False)
    # rc >= 3 (or anything unrecognised) → tool fault, don't pretend.
    return _row("supply chain", DIM, f"verify-pins rc={rc}")


# ── 21b. File-integrity sentinels ───────────────────────────
def check_fs_integrity(state_dir: str | None = None) -> dict:
    """Monitored files that nothing legitimate should ever read or modify;
    any access is a high-signal compromise indicator.  Delegates to
    integrity.py (creates the sentinels on first run, then polls).  Each
    trip is logged to seclog WITH the responsible process where it can be
    determined (per-file check name so the dedup tracks each
    independently — a persistent 'modified' state logs once, distinct
    reads each log)."""
    try:
        import integrity
    except Exception:
        return _row("file integrity", DIM, "module missing")
    try:
        integrity.ensure()
        probe = _get_net_defense_probe(state_dir)
        events = integrity.scan(probe=probe)
        n = integrity.count()
    except Exception as e:
        return _row("file integrity", DIM, f"err: {type(e).__name__}")

    if not events:
        return _row("file integrity", OK, f"{n} files OK")

    # Tripped — log each event (per-file check name for independent dedup).
    for ev in events:
        base = os.path.basename(ev["path"])
        _seclog_note(f"fsint[{base}]", BAD,
                     f"file integrity {ev['kind']}: {ev['path']}", ev)

    def _trip_str(ev: dict) -> str:
        b = os.path.basename(ev["path"])
        who = ev.get("audit") or (", ".join(ev.get("open_now", [])))
        return f"{ev['kind'].upper()} {b}" + (f" ← {who}" if who else "")

    if len(events) == 1:
        return _row("file integrity", BAD, _trip_str(events[0]),
                    cont=[f"{events[0]['kind'].upper()} {events[0]['path']}"],
                    cmd="sudo ausearch --input-logs -i -k integrity -ts recent",
                    auto_cont=False)
    cont = [_trip_str(ev) for ev in events[:5]]
    return _row("file integrity", BAD, f"{len(events)} alerts:", cont=cont,
                cmd="sudo ausearch --input-logs -i -k integrity -ts recent",
                auto_cont=True)


# ── 22. Security-log integrity (the tamper watcher) ─────────
def check_seclog_integrity() -> dict:
    """Verify the security event log hasn't been modified by anyone other
    than the legitimate writer.

    Delegates to seclog.verify(), which compares the live log against the
    integrity sidecar (sha256 + size + mtime + shadow copy) and, at
    Tier 2, asserts root ownership + the append-only attribute.  Any
    divergence — an edit, a truncation, or a bare `touch` of the mtime —
    is surfaced here AND recorded as a `seclog_tamper` event carrying a
    diff of what changed, so the attempt is itself logged.

    This runs FIRST in the security cluster so it judges the log as the
    previous cycle left it, before this cycle's drift checks append new
    events.
    """
    if seclog is None:
        return _row("seclog", DIM, "module missing")
    try:
        level, detail = seclog.verify()
    except Exception as e:
        return _row("seclog", DIM, f"err: {type(e).__name__}")
    return _row("seclog", _SEV_COLOR.get(level, DIM), detail)


# ── 23. Runtime integrity (LD_PRELOAD, ptrace, sniffers, unpriv BPF, auditd) ──
def _get_net_defense_probe(state_dir: str | None = None) -> dict:
    """Read cached /usr/local/lib/dotfiles/net-defense-probe output (or fixture)."""
    fix = os.environ.get("DOTFILES_NET_DEFENSE_FIXTURE", "").strip()
    if fix:
        try:
            return json.loads(Path(fix).read_text(encoding="utf-8"))
        except Exception:
            return {}
    eph = _ephemeral_dir(state_dir)
    cache_f = eph / "net-defense-probe.json"
    deny_f = eph / "net-defense-denied"
    now = time.time()
    try:
        if cache_f.exists() and (now - cache_f.stat().st_mtime) < 12:
            return json.loads(cache_f.read_text(encoding="utf-8"))
    except Exception:
        pass
    helper = Path("/usr/local/lib/dotfiles/net-defense-probe")
    if helper.is_file() and os.access(helper, os.X_OK):
        try:
            if deny_f.exists() and (now - deny_f.stat().st_mtime) < 300:
                return {}
        except OSError:
            pass
        try:
            r = subprocess.run(["sudo", "-n", str(helper)],
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                               text=True, timeout=4)
            if r.returncode == 0 and r.stdout:
                data = json.loads(r.stdout)
                try:
                    _atomic_write_text(cache_f, json.dumps(data), 0o600)
                except OSError:
                    pass
                return data
            _atomic_write_text(deny_f, str(int(now)), 0o600)
        except Exception:
            pass
    return {}


_SYS_PRELOAD_RE = re.compile(
    r"^lib(?:gamemodeauto|mangohud|asan|tsan|ubsan|fakeroot[-a-z0-9]*|hardened_malloc(?:-light)?)\.so(?:\.[0-9]+)*$"
)
_SYS_LIB_PREFIXES = ("/usr/lib/", "/lib/", "/usr/lib64/", "/usr/lib32/", "/usr/local/lib/")


def _ld_library_path_segments(env_raw: bytes) -> list[str]:
    segs: list[str] = []
    for kv in env_raw.split(b"\x00"):
        if kv.startswith(b"LD_LIBRARY_PATH="):
            lp = kv.split(b"=", 1)[1].decode("utf-8", "replace").strip()
            for seg in lp.split(":"):
                seg = seg.strip()
                if seg:
                    segs.append(seg)
    return segs


def _is_trusted_sys_lib_dir(seg: str, allowed_roots: tuple[str, ...] = ("/usr/lib", "/lib", "/usr/lib64", "/lib64")) -> bool:
    """Strictly validate an LD_LIBRARY_PATH directory segment against root-owned
    non-writable system directories after rejecting traversal (`..`) and
    canonicalizing via realpath() with trailing-slash boundary checks."""
    if not seg or not seg.startswith("/"):
        return False
    parts = [p for p in seg.split("/") if p]
    if ".." in parts:
        return False
    try:
        rp = os.path.realpath(seg)
    except OSError:
        return False
    if not any(rp == r or rp.startswith(r + "/") for r in allowed_roots):
        return False
    try:
        st = os.stat(rp)
        return stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and (st.st_mode & 0o022) == 0
    except OSError:
        return False


def _has_untrusted_ld_library_path(env_raw: bytes) -> bool:
    for seg in _ld_library_path_segments(env_raw):
        if not _is_trusted_sys_lib_dir(seg):
            return True
    return False


def _is_verified_ld_preload(
    val: str,
    pid: str,
    env_raw: bytes,
    mounts: dict[str, str],
    *,
    proc_exe_override: str | None = None,
    cgroup_override: str | None = None,
) -> bool:
    """Strictly verify EVERY token in a process's LD_PRELOAD value.

    Closes substring-bypass vectors (e.g. `LD_PRELOAD="/tmp/evil.so libgamemodeauto.so"`):
    every space/colon-separated entry MUST individually pass path, root-ownership,
    or verified-AppImage-FUSE checks:
      - Case A (`libmozsandbox.so`): must be an absolute path inside either a
        verified read-only root-AppImage FUSE mount matching `/proc/<pid>/exe`,
        or a root-owned immutable browser dir (`/usr/lib/`, `/usr/share/librewolf/`,
        `/opt/`) matching the exact directory of `/proc/<pid>/exe`.
      - Case B (system preload libs: gamemode/mangohud/sanitizers/fakeroot):
        absolute path must resolve to a root-owned immutable file under `/usr/lib*`
        or `/lib*`; bare SONAME must not pair with an untrusted `LD_LIBRARY_PATH`.
      - Case C (`gameoverlayrenderer.so`): must resolve inside `~/.local/share/Steam/ubuntu12_*`
        and belong to a Steam cgroup/ancestry.
    """
    tokens = [t for t in re.split(r"[\s:]+", val.strip()) if t]
    if not tokens:
        return False

    proc_exe = proc_exe_override
    if proc_exe is None:
        try:
            proc_exe = os.readlink(f"/proc/{pid}/exe")
        except OSError:
            proc_exe = ""
    if _pf:
        proc_exe_clean, _ = _pf.strip_deleted(proc_exe)
    else:
        proc_exe_clean = proc_exe[:-10] if proc_exe.endswith(" (deleted)") else proc_exe

    steam_prefix = str(Path.home() / ".local" / "share" / "Steam" / "ubuntu12_")

    for item in tokens:
        base = os.path.basename(item)
        # Case A: Mozilla Gecko forkserver / seccomp sandbox interposer
        if base == "libmozsandbox.so":
            if not proc_exe_clean:
                return False
            resolved_so = ""
            if item.startswith("/"):
                resolved_so = item
            elif "/" not in item:
                # Bare SONAME (`LD_PRELOAD=libmozsandbox.so`, used by Zen Browser
                # with `LD_LIBRARY_PATH=/tmp/.mount_zen...`): EVERY segment of
                # LD_LIBRARY_PATH must be a verified ro AppImage mount matching
                # proc_exe_clean OR a trusted root-owned library dir.
                ld_segs = _ld_library_path_segments(env_raw)
                for seg in ld_segs:
                    seg_in_mount = any(
                        (seg == mp or seg.startswith(mp + "/")) and proc_exe_clean.startswith(mp + "/")
                        for mp in mounts
                    )
                    seg_in_sys = _is_trusted_sys_lib_dir(
                        seg, ("/usr/lib", "/lib", "/usr/lib64", "/lib64", "/usr/share", "/opt")
                    )
                    if not (seg_in_mount or seg_in_sys):
                        return False
                cand_dirs = ld_segs if ld_segs else [os.path.dirname(proc_exe_clean)]
                for d in cand_dirs:
                    cand = os.path.join(d, "libmozsandbox.so")
                    try:
                        if os.path.isfile(cand):
                            resolved_so = cand
                            break
                    except PermissionError:
                        pass
                    # On Linux, FUSE user mounts deny even uid=0 (`EACCES`) unless
                    # allow_root is set.  When running as root against a verified
                    # ro root-AppImage FUSE mount matching proc_exe_clean, verify
                    # via kernel /proc/<pid>/maps (which root can read directly).
                    if d in mounts and proc_exe_clean.startswith(d + "/"):
                        try:
                            maps_txt = Path(f"/proc/{pid}/maps").read_text(errors="ignore")
                            if cand in maps_txt:
                                resolved_so = cand
                                break
                        except OSError:
                            pass
                        if os.geteuid() == 0:
                            try:
                                os.stat(d)
                            except PermissionError:
                                resolved_so = cand
                                break
            else:
                return False
            if not resolved_so:
                return False
            # Subcase A1: verified read-only root-AppImage FUSE mount (device-bound)
            in_verified_mount = any(
                os.path.dirname(resolved_so) == mp and proc_exe_clean.startswith(mp + "/")
                for mp in mounts
            )
            if in_verified_mount and (not _pf or _pf.proc_on_verified_appimage_mount(pid, proc_exe_clean)):
                continue
            # Subcase A2: packaged root-owned browser directory matching process exe dir
            try:
                real_item = os.path.realpath(resolved_so)
                real_exe = os.path.realpath(proc_exe_clean)
            except OSError:
                return False
            if (
                real_item.startswith(("/usr/lib/", "/usr/share/", "/opt/"))
                and (_pf.is_root_owned_immutable_bin(real_item) if _pf else os.path.isfile(real_item))
                and os.path.dirname(real_exe) == os.path.dirname(real_item)
            ):
                continue
            return False

        # Case B: Known system-installed preload libraries
        if _SYS_PRELOAD_RE.fullmatch(base):
            if "/" in item:
                try:
                    real_item = os.path.realpath(item)
                except OSError:
                    return False
                if not real_item.startswith(_SYS_LIB_PREFIXES):
                    return False
                if _pf and not _pf.is_root_owned_immutable_bin(real_item):
                    return False
                continue
            # Bare SONAME: ld.so searches trusted system dirs unless LD_LIBRARY_PATH is abused
            if _has_untrusted_ld_library_path(env_raw):
                return False
            continue

        # Case C: Steam overlay inside Steam-launched games ONLY.
        # NEVER exempt sensitive non-game targets (browsers, password managers,
        # shells, SSH/GPG/sudo, terminals, interpreters), and require a real
        # Steam client/runtime ancestor `/proc/<ap>/exe` (NOT spoofable `comm`
        # or user cgroup substring).
        if base == "gameoverlayrenderer.so" and item.startswith("/"):
            _SENSITIVE_NON_GAMES = {
                "firefox", "firefox-esr", "firefox-bin", "zen", "zen-bin",
                "librewolf", "mullvadbrowser", "chromium", "chrome", "brave",
                "keepassxc", "gopass", "pass", "ssh", "ssh-agent", "gpg",
                "gpg-agent", "sudo", "su", "pkexec", "kwalletd6", "polkitd",
                "bash", "zsh", "sh", "dash", "fish", "tmux", "alacritty",
                "konsole", "python", "python3", "perl", "ruby", "node",
                "systemd", "plasmashell", "kwin_wayland", "kwin_x11",
            }
            target_bin = os.path.basename(proc_exe_clean).lower()
            if not target_bin or target_bin in _SENSITIVE_NON_GAMES:
                return False
            if not any(os.path.isfile(p) for p in ("/usr/games/steam", "/usr/bin/steam", "/usr/lib/steam/steam")):
                return False
            try:
                real_item = os.path.realpath(item)
            except OSError:
                return False
            if not (real_item.startswith(steam_prefix) and os.path.isfile(real_item)):
                return False
            steam_root = str(Path.home() / ".local" / "share" / "Steam") + "/"
            valid_steam_ancestor = False
            cur_p = int(pid) if str(pid).isdigit() else 0
            seen_p: set[int] = set()
            for _ in range(12):
                if cur_p <= 1 or cur_p in seen_p:
                    break
                seen_p.add(cur_p)
                try:
                    st_txt = Path(f"/proc/{cur_p}/stat").read_text(errors="ignore")
                    rp = st_txt.rfind(")")
                    flds = st_txt[rp + 2:].split() if rp >= 0 else []
                    pp = int(flds[1]) if len(flds) >= 2 else 0
                except Exception:
                    break
                if pp <= 1:
                    break
                try:
                    pexe = os.path.realpath(os.readlink(f"/proc/{pp}/exe"))
                    if pexe.endswith(" (deleted)"):
                        pexe = pexe[:-10]
                except OSError:
                    pexe = ""
                if pexe in (
                    "/usr/lib/steam/steam",
                    f"{steam_prefix}32/steam",
                    f"{steam_prefix}64/reaper",
                    f"{steam_prefix}32/reaper",
                ) or (
                    pexe.startswith(steam_root)
                    and os.path.basename(pexe) in ("steam", "reaper", "steam-launch-wrapper", "pv-bwrap", "pressure-vessel-adverb")
                ):
                    valid_steam_ancestor = True
                    break
                cur_p = pp
            if valid_steam_ancestor:
                continue
            return False

        # Any unrecognized or non-verified entry fails the entire LD_PRELOAD check.
        return False

    return True


def _check_electron_node_env_hijack(
    var_name: str,
    val: str,
    pid: str,
    *,
    proc_exe_override: str | None = None,
    cmd_tokens_override: list[str] | None = None,
) -> bool:
    """Evaluate `ELECTRON_RUN_AS_NODE` / `NODE_OPTIONS` for process-wide
    `runtime guard` without false-positiving legitimate VSCodium Extension Host
    workers or benign `NODE_OPTIONS=--max-old-space-size=...` dev tuning."""
    s = (val or "").strip()
    if not s:
        return False
    proc_exe = proc_exe_override
    if proc_exe is None:
        try:
            proc_exe = os.readlink(f"/proc/{pid}/exe")
        except OSError:
            proc_exe = ""
    exe_clean = proc_exe[:-10] if proc_exe.endswith(" (deleted)") else proc_exe
    if var_name == "ELECTRON_RUN_AS_NODE":
        if s.lower() in ("0", "false", "no"):
            return False
        if _pf is not None and _pf.is_verified_ide_electron_node_helper(
            pid, exe_clean, cmd_tokens=cmd_tokens_override
        ):
            return False
        return True
    if var_name == "NODE_OPTIONS":
        if _pf is not None:
            return _pf.is_suspicious_node_options(s, exe_clean)
        return any(tok in s for tok in ("--require", "-r ", "--import", "--loader", "--inspect"))
    return False


def check_runtime_integrity(state_dir: str | None = None) -> dict:
    """Detect active process injection / sniffing indicators with zero root:
    /etc/ld.so.preload, per-process LD_PRELOAD, unexpected TracerPid ptrace
    attaches, ETH_P_ALL/IFF_PROMISC packet sniffers, and unprivileged BPF."""
    ALLOW_TRACERS = {
        "gdb", "lldb", "strace", "ltrace", "drkonqi", "rr", "dlv", "codelldb",
    }
    IGNORE_PROMISC_IFACE = (
        "lo", "virbr", "vnet", "docker", "br-", "veth", "tun", "tap", "wg",
    )

    bad_hits: list[str] = []
    warn_hits: list[str] = []
    mounts = _pf.get_verified_appimage_mounts() if _pf else {}

    # 1. /etc/ld.so.preload
    preload_etc = Path("/etc/ld.so.preload")
    if preload_etc.is_file():
        try:
            entries = [
                ln.strip() for ln in preload_etc.read_text(errors="ignore").splitlines()
                if ln.strip() and not ln.strip().startswith("#")
            ]
            if entries:
                bad_hits.append(f"/etc/ld.so.preload: {entries[0]}")
        except OSError:
            pass

    # 2. Per-process LD_PRELOAD (same-UID) & TracerPid
    try:
        for pdir in Path("/proc").iterdir():
            if not pdir.name.isdigit():
                continue
            pid = pdir.name
            try:
                status_txt = (pdir / "status").read_text(errors="ignore")
            except OSError:
                continue
            comm = "?"
            tracer = 0
            for ln in status_txt.splitlines():
                if ln.startswith("Name:"):
                    comm = ln.split(":", 1)[1].strip()[:20]
                elif ln.startswith("TracerPid:"):
                    try:
                        tracer = int(ln.split(":", 1)[1].strip())
                    except ValueError:
                        tracer = 0
            if tracer > 0:
                tcomm = "?"
                try:
                    tcomm = Path(f"/proc/{tracer}/comm").read_text().strip()[:20]
                except OSError:
                    pass
                entry = f"ptrace: {tcomm}[{tracer}]→{comm}[{pid}]"
                if tcomm in ALLOW_TRACERS:
                    warn_hits.append(entry)
                else:
                    bad_hits.append(entry)
            try:
                env_raw = (pdir / "environ").read_bytes()
                for kv in env_raw.split(b"\x00"):
                    if kv.startswith(b"LD_PRELOAD="):
                        val = kv.split(b"=", 1)[1].decode("utf-8", "replace").strip()
                        if val and not _is_verified_ld_preload(val, pid, env_raw, mounts):
                            bad_hits.append(f"LD_PRELOAD {comm}[{pid}]: {val[:32]}")
                    elif kv.startswith((b"LD_AUDIT=", b"GCONV_PATH=", b"MALLOC_PRELOAD=")):
                        vname, vraw = kv.split(b"=", 1)
                        val = vraw.decode("utf-8", "replace").strip()
                        if val:
                            bad_hits.append(f"{vname.decode('ascii', 'ignore')} {comm}[{pid}]: {val[:32]}")
                    elif kv.startswith((b"ELECTRON_RUN_AS_NODE=", b"NODE_OPTIONS=")):
                        vname, vraw = kv.split(b"=", 1)
                        vname_s = vname.decode("ascii", "ignore")
                        val = vraw.decode("utf-8", "replace").strip()
                        if val and _check_electron_node_env_hijack(vname_s, val, pid):
                            bad_hits.append(f"{vname_s} {comm}[{pid}]: {val[:32]}")
            except OSError:
                pass
    except OSError:
        pass

    # 3. Raw AF_PACKET ETH_P_ALL sniffers & physical-NIC IFF_PROMISC
    pkt = Path("/proc/net/packet")
    if pkt.is_file():
        try:
            for ln in pkt.read_text(errors="ignore").splitlines()[1:]:
                parts = ln.split()
                # columns: sk RefCnt Type Proto Iface R Rmem User Inode
                if len(parts) >= 4 and parts[3].lower() == "0003":
                    bad_hits.append(f"AF_PACKET ETH_P_ALL sniffer (iface={parts[4] if len(parts) > 4 else '?'})")
                    break
        except OSError:
            pass
    net_sys = Path("/sys/class/net")
    if net_sys.is_dir():
        for iface in sorted(net_sys.iterdir()):
            if iface.name.startswith(IGNORE_PROMISC_IFACE):
                continue
            try:
                flags = int((iface / "flags").read_text().strip(), 16)
                if flags & 0x100:
                    bad_hits.append(f"IFF_PROMISC on {iface.name}")
            except (OSError, ValueError):
                pass

    # 4. unprivileged_bpf_disabled sysctl
    bpf_f = Path("/proc/sys/kernel/unprivileged_bpf_disabled")
    if bpf_f.is_file():
        try:
            if bpf_f.read_text().strip() == "0":
                warn_hits.append("unpriv_bpf enabled (sysctl=0)")
        except OSError:
            pass

    # 5. Live 15m auditd execution/injection/tamper alerts & root-verified collector hashes
    probe = _get_net_defense_probe(state_dir)
    for tc in (probe.get("tampered_collectors") or [])[:6]:
        bad_hits.append(f"TAMPERED collector: {os.path.basename(str(tc))}")
    for a in (probe.get("audit_alerts") or [])[:6]:
        akey = str(a.get("key", "?"))
        acomm = str(a.get("comm", "?"))
        apid = a.get("pid", 0)
        ahits = int(a.get("hits", 1) or 1)
        bad_hits.append(f"audit:{akey} {acomm}[{apid}] ({ahits}×)")

    if bad_hits:
        _seclog_note("runtime_integrity", BAD, bad_hits[0], {"bad": bad_hits[:10], "warn": warn_hits[:10]})
        cmd = "sudo ausearch -k proc_inject,shm_exec,tmp_exec,ld_preload --start recent" if any(
            x.startswith("audit:") for x in bad_hits
        ) else "cat /proc/net/packet; ss -0 -p"
        return _row("runtime guard", BAD, bad_hits[0],
                    cont=(bad_hits + warn_hits)[:10],
                    cmd=cmd, auto_cont=False)
    if warn_hits:
        _seclog_note("runtime_integrity", WARN, warn_hits[0], {"warn": warn_hits[:10]})
        return _row("runtime guard", WARN, warn_hits[0],
                    cont=warn_hits[:10],
                    cmd="sysctl kernel.unprivileged_bpf_disabled", auto_cont=False)
    _seclog_note("runtime_integrity", OK, "clean (preload/ptrace/sniff)")
    return _row("runtime guard", OK, "clean (preload/ptrace/sniff)")


# ── 24. User-level persistence baseline ─────────────────────
def _collect_user_persist_map() -> dict[str, str]:
    home = Path.home()
    files: list[Path] = []
    for p in (home / ".zshrc", home / ".zshenv", home / ".zprofile",
              home / ".bashrc", home / ".profile",
              home / ".ssh" / "config", home / ".ssh" / "rc"):
        if p.is_file() or p.is_symlink():
            files.append(p)
    for d, pat in (
        (home / ".config" / "autostart", "*.desktop"),
        (home / ".config" / "environment.d", "*.conf"),
        (home / ".config" / "plasma-workspace" / "env", "*.sh"),
        (home / ".config" / "plasma-workspace" / "shutdown", "*.sh"),
    ):
        if d.is_dir():
            for p in sorted(d.glob(pat)):
                if p.name == "00-fix-home-paths.desktop":
                    continue
                files.append(p)
    su = home / ".config" / "systemd" / "user"
    if su.is_dir():
        for ext in ("*.service", "*.timer", "*.socket", "*.path"):
            for p in sorted(su.rglob(ext)):
                files.append(p)

    out: dict[str, str] = {}
    for p in sorted({str(x): x for x in files}.values()):
        p_str = str(p)
        if p.is_symlink():
            try:
                tgt = os.readlink(p)
                tgt_sha = _sha256_file(p_str) or "missing"
                out[p_str] = hashlib.sha256(
                    f"symlink:{tgt}:{tgt_sha}".encode("utf-8", "surrogateescape")
                ).hexdigest()
                continue
            except OSError:
                pass
        sha = _sha256_file(p_str)
        if sha:
            out[p_str] = sha

    # User crontab (best-effort)
    try:
        r = subprocess.run(["crontab", "-l"], stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL, text=True, timeout=2)
        if r.returncode == 0 and r.stdout.strip():
            out[f"crontab:{os.environ.get('USER', str(os.getuid()))}"] = hashlib.sha256(
                r.stdout.encode("utf-8", "replace")
            ).hexdigest()
    except Exception:
        pass
    return out


def check_user_persist(state_dir: str | None = None) -> dict:
    """Hash-watch user-level persistence vectors (~/.config/autostart,
    systemd user units, environment.d, shell rc files, ssh/rc, crontab)."""
    base = _persist_dir() / "baseline-user-persist.txt"
    current = _collect_user_persist_map()
    if not current:
        return _row("user persist", DIM, "no persist files")

    if not base.exists():
        try:
            _atomic_write_text(
                base,
                "\n".join(f"{sha}  {p}" for p, sha in sorted(current.items())) + "\n",
                0o600,
            )
        except OSError:
            return _row("user persist", DIM, "baseline write fail")
        return _row("user persist", OK, f"baseline set ({len(current)})")

    try:
        baseline: dict[str, str] = {}
        for ln in base.read_text().splitlines():
            parts = ln.split(None, 1)
            if len(parts) == 2:
                baseline[parts[1].strip()] = parts[0].strip()
    except OSError:
        return _row("user persist", DIM, "baseline unreadable")

    added = sorted(set(current) - set(baseline))
    removed = sorted(set(baseline) - set(current))
    changed = sorted(p for p in set(current) & set(baseline) if current[p] != baseline[p])
    if not added and not removed and not changed:
        _seclog_note("user_persist", OK, f"matches baseline ({len(current)})")
        return _row("user persist", OK, f"matches baseline ({len(current)})")

    bits = []
    if changed:
        bits.append(f"~{len(changed)} {os.path.basename(changed[0])[:16]}")
    if added:
        bits.append(f"+{len(added)} {os.path.basename(added[0])[:16]}")
    if removed:
        bits.append(f"-{len(removed)} {os.path.basename(removed[0])[:16]}")
    sev = BAD if (added or changed) else WARN
    cont = ([f"~ {p}" for p in changed[:10]]
            + [f"+ {p}" for p in added[:10]]
            + [f"- {p}" for p in removed[:10]])
    _seclog_note("user_persist", sev, " ".join(bits),
                 {"added": added[:10], "changed": changed[:10], "removed": removed[:10]})
    return _row("user persist", sev, " ".join(bits), cont=cont,
                cmd="./scripts/audit.sh --refresh-baseline user-persist",
                auto_cont=False)


# ── 25. USB / BadUSB hotplug guard ──────────────────────────
def _collect_usb_devices() -> list[tuple[str, str, str]]:
    """Return list of (vid:pid, classes_csv, product_name) for physical USB devices."""
    usb_root = Path(os.environ.get("DOTFILES_USB_SYSFS", "/sys/bus/usb/devices"))
    if not usb_root.is_dir():
        return []
    devs: list[tuple[str, str, str]] = []
    try:
        entries = sorted(usb_root.iterdir())
    except OSError:
        return []
    for d in entries:
        name = d.name
        if name.startswith("usb") or ":" in name:
            continue
        vid_f = d / "idVendor"
        pid_f = d / "idProduct"
        if not (vid_f.is_file() and pid_f.is_file()):
            continue
        try:
            vid = vid_f.read_text().strip().lower()
            pid = pid_f.read_text().strip().lower()
        except OSError:
            continue
        if not (vid and pid):
            continue
        classes: set[str] = set()
        for iface in sorted(usb_root.glob(f"{name}:*")):
            cf = iface / "bInterfaceClass"
            if cf.is_file():
                try:
                    cval = cf.read_text().strip().lower()
                    if cval:
                        classes.add(cval)
                except OSError:
                    pass
        if not classes:
            dc = d / "bDeviceClass"
            if dc.is_file():
                try:
                    cval = dc.read_text().strip().lower()
                    if cval and cval != "00":
                        classes.add(cval)
                except OSError:
                    pass
        prod = ""
        for pf in (d / "product", d / "manufacturer"):
            if pf.is_file():
                try:
                    prod = pf.read_text(errors="ignore").strip()
                    if prod:
                        break
                except OSError:
                    pass
        prod = re.sub(r"[\r\n|]+", " ", prod).strip()[:32] or "USB Device"
        devs.append((f"{vid}:{pid}", ",".join(sorted(classes)) or "00", prod))
    return devs


def _load_usb_allowlist(
    allowlist_path: str | None = None,
    *,
    allow_nonroot: bool = False,
    probe: dict | None = None,
) -> set[str]:
    """Load pre-approved USB vid:pid entries ONLY from root-owned, non-group/world-writable
    /etc/dotfiles/usb-allowlist.conf (falling back to root net-defense-probe `usb_allowlist_vids`
    when hardened to 0600 root:root)."""
    allow: set[str] = set()
    p = Path(allowlist_path or "/etc/dotfiles/usb-allowlist.conf")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(p), flags)
    except OSError:
        if isinstance(probe, dict):
            for tok in (probe.get("usb_allowlist_vids") or []):
                s = str(tok).strip().lower()
                if re.match(r"^[0-9a-f]{4}:[0-9a-f]{4}$", s):
                    allow.add(s)
        return allow
    try:
        st = os.fstat(fd)
        if (st.st_mode & 0o170000) != 0o100000:
            return allow
        if not allow_nonroot and (st.st_uid != 0 or (st.st_mode & 0o022) != 0):
            return allow
        with os.fdopen(fd, "r", encoding="utf-8", errors="ignore") as fh:
            fd = -1
            for ln in fh:
                parts = ln.split("#", 1)[0].strip().lower().split()
                tok = parts[0] if parts else ""
                if re.match(r"^[0-9a-f]{4}:[0-9a-f]{4}$", tok):
                    allow.add(tok)
    except OSError:
        pass
    finally:
        if fd >= 0:
            os.close(fd)
    return allow


def _update_lock_window(state_dir: str | None) -> float:
    """Track last epoch when any active user session had LockedHint=yes."""
    stamp = _ephemeral_dir(state_dir) / "last_locked_ts"
    now = time.time()
    locked = False
    out = _run(["loginctl", "list-sessions", "--no-legend"], timeout=2)
    uid_str = str(os.getuid())
    for ln in out.splitlines():
        parts = ln.split()
        if len(parts) >= 2 and parts[1] == uid_str:
            lh = _run(["loginctl", "show-session", parts[0], "-p", "LockedHint", "--value"], timeout=2).strip()
            if lh == "yes":
                locked = True
                break
    if locked:
        try:
            _atomic_write_text(stamp, str(int(now)), 0o600)
        except OSError:
            pass
        return now
    try:
        return float(stamp.read_text().strip())
    except (OSError, ValueError):
        return 0.0


def check_usb_guard(
    state_dir: str | None = None,
    sysfs_root: str | None = None,
    *,
    hardened_marker_path: str | None = None,
    usbguard_active_override: bool | None = None,
) -> dict:
    """Monitor physical USB devices against a persisted baseline and root-owned
    /etc/dotfiles/usb-allowlist.conf; detects kernel-deauthorized (USBGuard-blocked)
    USB peripherals in real time via sysfs `authorized==0` and flags if usbguard.service
    is stopped while armed in /etc/dotfiles-hardened."""
    usb_root = Path(sysfs_root or os.environ.get("DOTFILES_USB_SYSFS", "/sys/bus/usb/devices"))
    blocked_usb: list[str] = []
    if usb_root.is_dir():
        for dev in sorted(usb_root.iterdir()):
            auth_f = dev / "authorized"
            vid_f = dev / "idVendor"
            pid_f = dev / "idProduct"
            if not (auth_f.is_file() and vid_f.is_file() and pid_f.is_file()):
                continue
            try:
                if auth_f.read_text().strip() == "0":
                    vp = f"{vid_f.read_text().strip().lower()}:{pid_f.read_text().strip().lower()}"
                    prod = ""
                    if (dev / "product").is_file():
                        prod = (dev / "product").read_text(errors="ignore").strip()[:28]
                    blocked_usb.append(f"{vp} {prod or dev.name}")
            except OSError:
                pass
    if blocked_usb:
        hdr = f"BLOCKED USB: {blocked_usb[0][:24]}"
        _seclog_note("usb_guard", BAD, hdr, {"blocked": blocked_usb[:10]})
        return _row("USB guard", BAD, hdr,
                    cont=[f"! kernel deauthorized: {b}" for b in blocked_usb[:8]],
                    cmd="sudo usbguard list-devices -b",
                    auto_cont=False)

    usbguard_enforced = (
        usbguard_active_override
        if usbguard_active_override is not None
        else (_run(["systemctl", "is-active", "usbguard.service"]).strip() == "active")
    )
    hm_path = Path(hardened_marker_path or "/etc/dotfiles-hardened")
    if hm_path.is_file() and not usbguard_enforced:
        try:
            hm_txt = hm_path.read_text(encoding="utf-8", errors="ignore")
            m = re.search(r"^measures=(.*)$", hm_txt, flags=re.M)
            if m and "usbguard" in {t.strip() for t in m.group(1).split(",")}:
                hdr = "TAMPERED: usbguard.service stopped!"
                _seclog_note("usb_guard", BAD, hdr, {"service": "inactive"})
                return _row("USB guard", BAD, hdr,
                            cont=["usbguard is armed in /etc/dotfiles-hardened but usbguard.service is NOT active."],
                            cmd="sudo systemctl status usbguard.service",
                            auto_cont=False)
        except OSError:
            pass

    devs = _collect_usb_devices()
    if not devs:
        return _row("USB guard", DIM, "no USB bus")

    base = _persist_dir() / "baseline-usb.txt"
    cur_lines = sorted(f"{vp}|{cls}|{prod}" for vp, cls, prod in devs)

    if not base.exists():
        try:
            _atomic_write_text(base, "\n".join(cur_lines) + "\n", 0o600)
        except OSError:
            return _row("USB guard", DIM, "baseline write fail")
        return _row("USB guard", OK, f"baseline set ({len(devs)} dev)")

    try:
        base_rows = [ln.strip() for ln in base.read_text().splitlines() if ln.strip()]
    except OSError:
        return _row("USB guard", DIM, "baseline unreadable")

    base_counts: Counter = Counter()
    for ln in base_rows:
        parts = ln.split("|")
        if len(parts) >= 2:
            base_counts[(parts[0].lower(), parts[1].lower())] += 1

    allow = _load_usb_allowlist(probe=_get_net_defense_probe(state_dir))
    cur_counts: Counter = Counter()
    sample_names: dict[tuple[str, str], str] = {}
    for vp, cls, prod in devs:
        k = (vp.lower(), cls.lower())
        cur_counts[k] += 1
        sample_names[k] = prod

    added_hid: list[str] = []
    added_other: list[str] = []
    for k, cnt in cur_counts.items():
        vp, cls = k
        if vp in allow:
            continue
        extra = cnt - base_counts.get(k, 0)
        if extra > 0:
            cls_set = set(cls.split(","))
            desc = f"{vp} [{cls}] {sample_names.get(k, 'USB')}"
            if extra > 1:
                desc += f" ×{extra}"
            if "03" in cls_set:
                added_hid.append(desc)
            else:
                added_other.append(desc)

    last_locked = _update_lock_window(state_dir)
    if added_hid:
        recent_lock = last_locked > 0 and (time.time() - last_locked) < 120
        hdr = f"⚠ HID (locked!) {added_hid[0][:22]}" if recent_lock else f"+{len(added_hid)} HID {added_hid[0][:24]}"
        _seclog_note("usb_guard", BAD, hdr, {"hid": added_hid[:10], "other": added_other[:10], "recent_lock": recent_lock})
        return _row("USB guard", BAD, hdr,
                    cont=[f"+ HID {x}" for x in added_hid[:8]] + [f"+ USB {x}" for x in added_other[:8]],
                    cmd="./scripts/audit.sh --refresh-baseline usb",
                    auto_cont=False)
    if added_other:
        hdr = f"+{len(added_other)} USB {added_other[0][:24]}"
        _seclog_note("usb_guard", WARN, hdr, {"other": added_other[:10]})
        return _row("USB guard", WARN, hdr,
                    cont=[f"+ USB {x}" for x in added_other[:10]],
                    cmd="./scripts/audit.sh --refresh-baseline usb",
                    auto_cont=False)

    base_total = sum(base_counts.values())
    _seclog_note("usb_guard", OK, f"{len(devs)}/{base_total} baseline dev")
    ug_tag = " +usbguard" if usbguard_enforced else ""
    if len(devs) == base_total:
        return _row("USB guard", OK, f"baseline ({len(devs)} dev){ug_tag}")
    return _row("USB guard", OK, f"{len(devs)}/{base_total} dev{ug_tag}")


# ── 26. DMA / IOMMU & Thunderbolt security ──────────────────
def check_dma_iommu() -> dict:
    tb_root = Path("/sys/bus/thunderbolt/devices")
    tb_sec: str | None = None
    if tb_root.is_dir():
        for sec_f in sorted(tb_root.glob("*/security")):
            try:
                val = sec_f.read_text().strip().lower()
                if val:
                    tb_sec = val
                    if val == "none":
                        _seclog_note("dma_iommu", BAD, "Thunderbolt DMA open (security=none)")
                        return _row("DMA / IOMMU", BAD, "Thunderbolt DMA open (none)",
                                    cmd="boltctl list", auto_cont=False)
            except OSError:
                pass

    iommu = Path("/sys/kernel/iommu_groups")
    n_groups = 0
    if iommu.is_dir():
        try:
            n_groups = sum(1 for _ in iommu.iterdir())
        except OSError:
            n_groups = 0

    if n_groups > 0:
        suffix = f", TB={tb_sec}" if tb_sec else ""
        return _row("DMA / IOMMU", OK, f"IOMMU active ({n_groups} grp){suffix}")

    # Detect guest VM cleanly so KVM/VirtualBox/Hyper-V VMs without vIOMMU stay DIM.
    is_vm = False
    try:
        if "hypervisor" in Path("/proc/cpuinfo").read_text(errors="ignore"):
            is_vm = True
    except OSError:
        pass
    if not is_vm:
        try:
            vend = Path("/sys/class/dmi/id/sys_vendor").read_text(errors="ignore").strip()
            if any(k in vend for k in ("QEMU", "KVM", "VMware", "innotek", "Microsoft", "Xen")):
                is_vm = True
        except OSError:
            pass
    if is_vm:
        return _row("DMA / IOMMU", DIM, "guest VM (host-managed)")
    return _row("DMA / IOMMU", WARN, "IOMMU off (enable VT-d/AMD-Vi)",
                cmd="dmesg | grep -iE 'DMAR|IOMMU|AMD-Vi' | head -20",
                auto_cont=False)


# ── 27 & 28. Boot/EFI integrity & Disk SMART (shared probe) ─
def _unpriv_disk_boot_probe() -> dict:
    efi = Path("/sys/firmware/efi")
    sb = "bios"
    if efi.is_dir():
        sb = "efi-unknown"
        sb_var = efi / "efivars" / "SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"
        try:
            raw = sb_var.read_bytes()
            if len(raw) >= 5:
                sb = "enabled" if raw[4] == 1 else "disabled"
        except OSError:
            pass

    boot_hashes: dict[str, str] = {}
    boot = Path("/boot")
    if boot.is_dir():
        cands = list(sorted(boot.glob("vmlinuz-*"))) + list(sorted(boot.glob("initrd.img-*")))
        grub_cfg = boot / "grub" / "grub.cfg"
        if grub_cfg.is_file():
            cands.append(grub_cfg)
        for p in cands[:64]:
            sha = _sha256_file(str(p))
            if sha:
                boot_hashes[str(p)] = sha

    disks: list[dict] = []
    blk = Path("/sys/block")
    if blk.is_dir():
        for entry in sorted(blk.iterdir()):
            name = entry.name
            if name.startswith(("loop", "ram", "zram", "dm-", "sr", "fd", "md", "nbd")):
                continue
            virt = name.startswith(("vd", "xvd"))
            if not virt:
                for vf in (entry / "device" / "vendor", entry / "device" / "model"):
                    try:
                        txt = vf.read_text(errors="ignore").upper()
                        if any(v in txt for v in ("QEMU", "VIRTIO", "MSFT", "VMWARE", "VBOX", "XEN")):
                            virt = True
                            break
                    except OSError:
                        pass
            if virt:
                disks.append({"name": name, "virtual": True})
            else:
                dinfo: dict = {"name": name, "virtual": False, "smart_available": False}
                # Best-effort unprivileged NVMe temperature from sysfs hwmon
                if name.startswith("nvme"):
                    ctrl = re.sub(r"n\d+$", "", name)
                    for tf in sorted(Path(f"/sys/class/nvme/{ctrl}").glob("hwmon*/temp1_input")):
                        try:
                            dinfo["temp_c"] = int(int(tf.read_text().strip()) // 1000)
                            break
                        except (OSError, ValueError):
                            pass
                disks.append(dinfo)
    return {"privileged": False, "secure_boot": sb, "boot_hashes": boot_hashes, "disks": disks}


def _get_disk_boot_probe(state_dir: str | None = None) -> dict:
    """Run /usr/local/lib/dotfiles/disk-boot-probe (cached 300s), falling back
    to unprivileged /boot + sysfs inspection when sudo helper isn't active."""
    eph = _ephemeral_dir(state_dir)
    cache_f = eph / "disk-boot-probe.json"
    deny_f = eph / "disk-boot-denied"
    now = time.time()
    try:
        if cache_f.exists() and (now - cache_f.stat().st_mtime) < 300:
            return json.loads(cache_f.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        pass

    data: dict | None = None
    helper = Path("/usr/local/lib/dotfiles/disk-boot-probe")
    if helper.is_file() and os.access(helper, os.X_OK):
        denied_recently = False
        try:
            if deny_f.exists() and (now - deny_f.stat().st_mtime) < 300:
                denied_recently = True
        except OSError:
            pass
        if not denied_recently:
            try:
                r = subprocess.run(
                    ["sudo", "-n", str(helper)],
                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                    text=True, timeout=8,
                )
                if r.returncode == 0 and r.stdout:
                    data = json.loads(r.stdout)
                else:
                    try:
                        _atomic_write_text(deny_f, str(int(now)), 0o600)
                    except OSError:
                        pass
            except Exception:
                pass

    if not isinstance(data, dict):
        data = _unpriv_disk_boot_probe()

    try:
        _atomic_write_text(cache_f, json.dumps(data), 0o600)
    except OSError:
        pass
    return data


def check_boot_integrity(state_dir: str | None = None) -> dict:
    """Hash /boot kernels, initrd, grub.cfg, and EFI binaries + report Secure Boot."""
    probe = _get_disk_boot_probe(state_dir)
    current: dict[str, str] = probe.get("boot_hashes") or {}
    sb = str(probe.get("secure_boot", "unknown"))
    sb_tag = {"enabled": "[SB:on]", "disabled": "[SB:off]", "bios": "[BIOS]"}.get(sb, "[EFI]")

    if not current:
        return _row("boot integrity", DIM, f"no /boot files {sb_tag}")

    base = _persist_dir() / "baseline-boot.txt"
    if not base.exists():
        try:
            _atomic_write_text(
                base,
                "\n".join(f"{sha}  {p}" for p, sha in sorted(current.items())) + "\n",
                0o600,
            )
        except OSError:
            return _row("boot integrity", DIM, "baseline write fail")
        return _row("boot integrity", OK, f"baseline ({len(current)}) {sb_tag}")

    try:
        baseline: dict[str, str] = {}
        for ln in base.read_text().splitlines():
            parts = ln.split(None, 1)
            if len(parts) == 2:
                baseline[parts[1].strip()] = parts[0].strip()
    except OSError:
        return _row("boot integrity", DIM, "baseline unreadable")

    added = sorted(set(current) - set(baseline))
    removed = sorted(p for p in (set(baseline) - set(current)) if not os.path.lexists(p))
    changed = sorted(p for p in set(current) & set(baseline) if current[p] != baseline[p])

    if not added and not removed and not changed:
        _seclog_note("boot_integrity", OK, f"matches ({len(current)}) {sb_tag}")
        return _row("boot integrity", OK, f"matches ({len(current)}) {sb_tag}")

    # Upgrading from unprivileged baseline to privileged probe adds initrd/EFI
    # entries that existed before — treat pure root-only additions as WARN.
    only_priv_add = (not changed and not removed and added
                     and all(p.startswith(("/boot/initrd.img-", "/boot/efi/")) for p in added))
    if only_priv_add:
        return _row("boot integrity", WARN, f"probe upgraded (+{len(added)}) {sb_tag}",
                    cont=[f"+ {p}" for p in added[:10]],
                    cmd="./scripts/audit.sh --refresh-baseline boot",
                    auto_cont=False)

    bits = []
    if changed:
        bits.append(f"~{len(changed)} {os.path.basename(changed[0])[:14]}")
    if added:
        bits.append(f"+{len(added)} {os.path.basename(added[0])[:14]}")
    if removed:
        bits.append(f"-{len(removed)} {os.path.basename(removed[0])[:14]}")
    bits.append(sb_tag)
    cont = ([f"~ {p}" for p in changed[:10]]
            + [f"+ {p}" for p in added[:10]]
            + [f"- {p}" for p in removed[:10]])
    _seclog_note("boot_integrity", BAD, " ".join(bits),
                 {"changed": changed[:10], "added": added[:10], "removed": removed[:10]})
    return _row("boot integrity", BAD, " ".join(bits), cont=cont,
                cmd="./scripts/audit.sh --refresh-baseline boot",
                auto_cont=False)


def check_storage_health(state_dir: str | None = None) -> dict:
    """NVMe / SATA SMART health via disk-boot-probe (quiet DIM on virtual disks)."""
    probe = _get_disk_boot_probe(state_dir)
    disks: list[dict] = probe.get("disks") or []
    if not disks:
        return _row("disk SMART", DIM, "no block disks")

    phys = [d for d in disks if not d.get("virtual")]
    if not phys:
        return _row("disk SMART", DIM, "virtio disk (host-managed)")

    bad_notes: list[str] = []
    warn_notes: list[str] = []
    ok_parts: list[str] = []
    any_smart = False

    for d in phys:
        name = str(d.get("name", "?"))
        temp = d.get("temp_c")
        if d.get("smart_available"):
            any_smart = True
            passed = d.get("passed", True)
            m_err = int(d.get("media_errors", 0) or 0)
            realloc = int(d.get("reallocated", 0) or 0)
            spare = d.get("avail_spare_pct")
            used = d.get("pct_used")
            if not passed:
                bad_notes.append(f"{name}: SMART FAILED")
            if m_err > 0:
                bad_notes.append(f"{name}: {m_err} media error(s)")
            if realloc > 0:
                bad_notes.append(f"{name}: {realloc} reallocated sector(s)")
            if spare is not None and spare < 10:
                bad_notes.append(f"{name}: avail spare {spare}%")
            if temp is not None and temp >= 75:
                bad_notes.append(f"{name}: hot {temp}°C")
            elif temp is not None and temp >= 65:
                warn_notes.append(f"{name}: warm {temp}°C")
            if used is not None and used >= 90:
                warn_notes.append(f"{name}: {used}% worn")
            t_s = f" {temp}°C" if temp is not None else ""
            u_s = f" ({used}%)" if used is not None else ""
            ok_parts.append(f"{name} OK{t_s}{u_s}")
        elif temp is not None:
            if temp >= 75:
                bad_notes.append(f"{name}: hot {temp}°C")
            elif temp >= 65:
                warn_notes.append(f"{name}: warm {temp}°C")
            ok_parts.append(f"{name} {temp}°C")

    import shlex as _shlex
    first_dev = str(phys[0].get("name", "nvme0n1"))
    if not re.match(r"^[A-Za-z0-9._-]+$", first_dev):
        first_dev = "nvme0n1"
    smart_cmd = f"sudo smartctl -a {_shlex.quote('/dev/' + first_dev)}"
    if bad_notes:
        _seclog_note("storage_health", BAD, bad_notes[0], {"bad": bad_notes, "warn": warn_notes})
        return _row("disk SMART", BAD, bad_notes[0],
                    cont=(bad_notes + warn_notes)[:10],
                    cmd=smart_cmd,
                    auto_cont=False)
    if warn_notes:
        _seclog_note("storage_health", WARN, warn_notes[0], {"warn": warn_notes})
        return _row("disk SMART", WARN, warn_notes[0],
                    cont=warn_notes[:10],
                    cmd=smart_cmd,
                    auto_cont=False)
    if any_smart:
        return _row("disk SMART", OK, " · ".join(ok_parts))
    if ok_parts:
        return _row("disk SMART", OK, " · ".join(ok_parts) + " (run baseline for SMART)")
    return _row("disk SMART", DIM, "run baseline for SMART",
                cmd="./local_setup.sh baseline", auto_cont=False)


# ── 29. Pre-baseline package integrity sweep (dpkg md5sums) ─
def check_pkg_integrity(state_dir: str | None = None,
                        md5sums_dir: str | None = None,
                        root_prefix: str = "/") -> dict:
    """Verify security-critical installed binaries, PAM modules, core libs,
    and systemd units directly against /var/lib/dpkg/info/*.md5sums.
    Catches binary tampering that occurred AFTER OS install even BEFORE a
    baseline existed. Cached 6 hours in ephemeral state dir."""
    custom_dir = md5sums_dir or os.environ.get("DOTFILES_DPKG_MD5_DIR", "").strip()
    cache_f = _ephemeral_dir(state_dir) / "pkg-integrity.json"
    now = time.time()
    if not custom_dir:
        try:
            if cache_f.exists() and (now - cache_f.stat().st_mtime) < 21600:
                cached = json.loads(cache_f.read_text(encoding="utf-8"))
                bad_c = cached.get("bad") or []
                checked_c = int(cached.get("checked", 0))
                if bad_c:
                    return _row("pkg integrity", BAD,
                                f"{len(bad_c)} tampered: {os.path.basename(bad_c[0])[:18]}",
                                cont=[f"! {p}" for p in bad_c[:10]],
                                cmd="sudo debsums -s", auto_cont=False)
                return _row("pkg integrity", OK, f"verified ({checked_c} bins)")
        except Exception:
            pass

    info_d = Path(custom_dir) if custom_dir else Path("/var/lib/dpkg/info")
    if not info_d.is_dir():
        return _row("pkg integrity", DIM, "no dpkg md5sums")

    CRIT_PREFIXES = (
        "usr/bin/", "usr/sbin/", "bin/", "sbin/",
        "lib/systemd/system/", "usr/lib/systemd/system/",
        "usr/lib/x86_64-linux-gnu/security/",
    )
    CRIT_LIB_RE = re.compile(r"^usr/lib/x86_64-linux-gnu/lib(pam|ssl|crypto|c\.so|audit|nss_)")

    checked = 0
    bad: list[str] = []
    root_p = Path(root_prefix)
    for mf in sorted(info_d.glob("*.md5sums")):
        try:
            lines = mf.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue
        for ln in lines:
            parts = ln.split(None, 1)
            if len(parts) != 2 or len(parts[0]) != 32:
                continue
            exp_md5 = parts[0].lower()
            rel = parts[1].strip().lstrip("/")
            if not (rel.startswith(CRIT_PREFIXES) or CRIT_LIB_RE.match(rel)):
                continue
            full_p = root_p / rel
            if not full_p.is_file() or full_p.is_symlink():
                continue
            h = hashlib.md5()
            try:
                with open(full_p, "rb") as fh:
                    while True:
                        chunk = fh.read(65536)
                        if not chunk:
                            break
                        h.update(chunk)
            except OSError:
                continue
            checked += 1
            if h.hexdigest() != exp_md5:
                bad.append("/" + rel)
            if checked >= 4000:
                break
        if checked >= 4000:
            break

    if not custom_dir:
        try:
            _atomic_write_text(cache_f, json.dumps({"ts": now, "checked": checked, "bad": bad[:20]}), 0o600)
        except OSError:
            pass

    if bad:
        _seclog_note("pkg_integrity", BAD, f"{len(bad)} tampered package file(s)", {"files": bad[:20]})
        return _row("pkg integrity", BAD,
                    f"{len(bad)} tampered: {os.path.basename(bad[0])[:18]}",
                    cont=[f"! {p}" for p in bad[:10]],
                    cmd="sudo debsums -s", auto_cont=False)
    _seclog_note("pkg_integrity", OK, f"verified ({checked} bins)")
    return _row("pkg integrity", OK, f"verified ({checked} bins)")


# ── 30. Reverse shells, pivot tunnels & unexpected IP forward ─
def check_pivot_and_exec() -> dict:
    """Detect active code-execution / pivoting indicators in one /proc pass:
      1. Reverse-shell pattern: shell/interpreter stdin or stdout linked to socket:[...]
      2. Active tunneling/pivoting tools (chisel, ligolo, frpc, ngrok, socat, ssh -D/-R/-L)
      3. Unexpected IPv4 forwarding without container/VPN bridge."""
    SHELL_COMMS = {"sh", "bash", "zsh", "dash", "ash", "ksh", "fish", "nc", "ncat", "netcat", "telnet"}
    INTERP_COMMS = ("python", "perl", "ruby", "php", "lua")
    BAD_TOOLS = {"chisel", "ligolo", "agent", "frpc", "ngrok", "proxychains",
                 "proxychains4", "3proxy", "microsocks", "masscan"}
    BRIDGE_PREFIXES = ("docker", "virbr", "cni", "podman", "tailscale", "wg", "br-", "tun")

    bad_hits: list[str] = []
    warn_hits: list[str] = []
    my_pid = str(os.getpid())

    try:
        for pdir in Path("/proc").iterdir():
            if not pdir.name.isdigit() or pdir.name == my_pid:
                continue
            pid = pdir.name
            try:
                comm = (pdir / "comm").read_text(encoding="utf-8", errors="ignore").strip()
            except OSError:
                continue
            if not comm:
                continue
            low = comm.lower()

            cmd_parts: list[str] = []
            try:
                raw_cmd = (pdir / "cmdline").read_bytes()
                if raw_cmd:
                    cmd_parts = [p.decode("utf-8", "replace") for p in raw_cmd.split(b"\x00") if p]
            except OSError:
                pass
            cmd_str = " ".join(cmd_parts)

            # 1. Reverse-shell stdin/stdout bound directly to a socket:[inode]
            check_fd = low in SHELL_COMMS or (
                low.startswith(INTERP_COMMS)
                and any(tok in cmd_str for tok in ("pty.spawn", "/bin/sh", "/bin/bash", " -i", "socket"))
            )
            if check_fd:
                for fd_n in ("0", "1"):
                    try:
                        tgt = os.readlink(pdir / "fd" / fd_n)
                        if tgt.startswith("socket:["):
                            bad_hits.append(f"rev-shell! {comm}[{pid}] fd/{fd_n}→{tgt}")
                            break
                    except OSError:
                        pass

            # 2. Pivot / tunnel / port-forward tools
            if low in BAD_TOOLS and low != "agent":
                bad_hits.append(f"pivot tool: {comm}[{pid}] {cmd_str[:48]}")
            elif low == "socat" and any(k in cmd_str.upper() for k in ("EXEC:", "SOCKS", "TCP-LISTEN", "OPENSSL-LISTEN")):
                bad_hits.append(f"socat tunnel: [{pid}] {cmd_str[:48]}")
            elif low == "cloudflared" and "tunnel" in cmd_parts:
                warn_hits.append(f"cloudflared tunnel [{pid}]")
            elif low == "ssh":
                for tok in cmd_parts[1:]:
                    if tok in ("-D", "-R", "-L") or (tok.startswith(("-D", "-R", "-L")) and len(tok) > 2):
                        warn_hits.append(f"SSH tunnel ({tok[:16]}) pid={pid}")
                        break
    except OSError:
        pass

    # 3. Unexpected IPv4 forwarding without bridge/VPN interfaces
    try:
        if Path("/proc/sys/net/ipv4/ip_forward").read_text().strip() == "1":
            ifaces = os.listdir("/sys/class/net") if os.path.isdir("/sys/class/net") else []
            if not any(i.startswith(BRIDGE_PREFIXES) for i in ifaces):
                warn_hits.append("ipv4 ip_forward=1 (no container/VPN bridge)")
    except OSError:
        pass

    if bad_hits:
        _seclog_note("pivot_and_exec", BAD, bad_hits[0], {"bad": bad_hits[:10], "warn": warn_hits[:10]})
        return _row("pivot / shells", BAD, bad_hits[0],
                    cont=(bad_hits + warn_hits)[:10],
                    cmd="ps -ef --forest", auto_cont=False)
    if warn_hits:
        _seclog_note("pivot_and_exec", WARN, warn_hits[0], {"warn": warn_hits[:10]})
        return _row("pivot / shells", WARN, warn_hits[0],
                    cont=warn_hits[:10],
                    cmd="ps -ef | grep -E 'ssh|socat|tunnel'", auto_cont=False)
    _seclog_note("pivot_and_exec", OK, "no rev-shells / tunnels")
    return _row("pivot / shells", OK, "no rev-shells / tunnels")


# ── Driver ──────────────────────────────────────────────────
# `disk SMART` and `storage pools` (ZFS/mdadm/btrfs) checks were
# removed — neither was actionable for this user's setup and both
# required sudo to be useful, which made them noisy in the panel.
# If you want either back, lift them from a prior git rev — the
# functions were named `check_smart` and `check_storage_pools`.
# ── 31. Outbound RFC1918 LAN pivot-block firewall guard ──────
def check_egress_guard(state_dir: str | None = None) -> dict:
    """Check standalone nftables `dotfiles_egress` RFC1918 pivot-block status,
    verify live kernel ruleset integrity against tampering, and surface any
    kernel-blocked outbound pivot attempts ([DOTFILES PIVOT BLOCK])."""
    probe = _get_net_defense_probe(state_dir)
    if probe.get("egress_tampered"):
        reason = str(probe.get("egress_tamper_reason") or "live nft table unloaded/altered")
        hdr = "TAMPERED: live nft guard altered!"
        _seclog_note("egress_guard", BAD, hdr, {"reason": reason})
        return _row("LAN egress", BAD, hdr,
                    cont=[f"! {reason}"],
                    cmd="sudo nft list table inet dotfiles_egress", auto_cont=False)

    pblocks = probe.get("pivot_blocks") or []
    if pblocks:
        top = pblocks[0]
        pstr = ",".join(str(p) for p in (top.get("ports") or [])[:4])
        hdr = f"blocked pivot → {top.get('ip')}:{pstr or '?'}"
        cont = [
            f"! {b.get('ip')} ports={b.get('ports')} ({b.get('hits')}×)"
            for b in pblocks[:8]
        ]
        _seclog_note("egress_guard", BAD, hdr, {"pivot_blocks": pblocks[:10]})
        return _row("LAN egress", BAD, hdr, cont=cont,
                    cmd="sudo nft list table inet dotfiles_egress", auto_cont=False)

    if probe.get("privileged"):
        active = bool(probe.get("egress_guard_active"))
    else:
        active = bool(probe.get("egress_guard_active")) or Path("/etc/dotfiles/egress-guard.status").is_file()
    if active:
        _seclog_note("egress_guard", OK, "RFC1918 pivot-block active")
        return _row("LAN egress", OK, "RFC1918 pivot-block on",
                    cmd="sudo nft list table inet dotfiles_egress", auto_cont=False)
    return _row("LAN egress", DIM, "not armed (run: harden)",
                cmd="./local_setup.sh harden", auto_cont=False)


# ── 31b. Offline-passphrase Ed25519 Policy Seal verification ──
# Exact canonical 18-entry list (sorted lexicographically; MUST match
# scripts/policy-auth.sh and critfile-hashes).
_SEALED_POLICY_FILES = (
    "/etc/apparmor.d/dotfiles-sandboxed-viewers",
    "/etc/audit/rules.d/dotfiles.rules",
    "/etc/dotfiles/allowlist-anchor.state",
    "/etc/dotfiles/collector-hashes.sha256",
    "/etc/dotfiles/ebpf-guard.env",
    "/etc/dotfiles/trusted-lan.conf",
    "/etc/dotfiles/u2f_keys",
    "/etc/dotfiles/usb-allowlist.conf",
    "/etc/nftables.d/dotfiles-egress.nft",
    "/etc/pam.d/common-auth",
    "/etc/pam.d/polkit-1",
    "/etc/pam.d/sudo",
    "/etc/sudoers",
    "/etc/sysctl.d/90-dotfiles-hardening.conf",
    "/etc/systemd/system/dotfiles-ebpf-guard.service",
    "/etc/usbguard/rules.conf",
    "/etc/usbguard/usbguard-daemon.conf",
    "SUDOERS_D:/etc/sudoers.d",
)


def check_policy_seal(
    state_dir: str | None = None,
    *,
    policy_dir: str | None = None,
    hashes_override: dict[str, str] | None = None,
    fpr_path: str | None = None,
) -> dict:
    """Verify the offline-passphrase Ed25519 signature (/etc/dotfiles/policy.sig)
    over live policy file SHA-256 hashes (via critfile-hashes) and pinned
    public-key fingerprint (~/.local/state/dotfiles/policy-pubkey.fpr)."""
    pdir = Path(policy_dir or "/etc/dotfiles")
    pub_p = pdir / "policy.pub"
    sig_p = pdir / "policy.sig"
    fpr_f = Path(fpr_path) if fpr_path else (Path.home() / ".local" / "state" / "dotfiles" / "policy-pubkey.fpr")
    if not pub_p.is_file():
        if fpr_f.is_file():
            hdr = "TAMPERED: policy.pub deleted while pinned fpr exists!"
            _seclog_note("policy_seal", BAD, hdr)
            return _row("policy seal", BAD, hdr,
                        cont=["Policy Seal stripping detected — policy.pub removed without clearing fingerprint pin!"],
                        cmd="./local_setup.sh policy-verify", auto_cont=False)
        return _row("policy seal", DIM, "not enrolled (opt-in: policy-key)",
                    cmd="./local_setup.sh policy-key", auto_cont=False)

    try:
        cur_fpr = hashlib.sha256(pub_p.read_bytes()).hexdigest()
    except OSError:
        return _row("policy seal", BAD, "TAMPERED: policy.pub unreadable!",
                    cmd="./local_setup.sh policy-verify", auto_cont=False)

    if not fpr_f.is_file():
        hdr = "TAMPERED: policy-pubkey.fpr pin missing!"
        _seclog_note("policy_seal", BAD, hdr, {"live_fpr": cur_fpr[:16]})
        return _row("policy seal", BAD, hdr,
                    cont=["Never TOFU-trust an unpinned policy.pub — verify & re-enroll if intentional"],
                    cmd="./local_setup.sh policy-verify", auto_cont=False)
    try:
        pinned = fpr_f.read_text(encoding="utf-8", errors="ignore").strip().lower()
    except OSError:
        pinned = ""
    if not pinned or pinned != cur_fpr:
        hdr = "TAMPERED: policy.pub key replaced!"
        _seclog_note("policy_seal", BAD, hdr, {"expected": pinned[:16], "got": cur_fpr[:16]})
        return _row("policy seal", BAD, hdr,
                    cont=[f"expected fpr {pinned[:16] or 'empty'}…, live {cur_fpr[:16]}…"],
                    cmd="./local_setup.sh policy-verify", auto_cont=False)

    if not sig_p.is_file():
        hdr = "TAMPERED: policy.sig deleted!"
        _seclog_note("policy_seal", BAD, hdr)
        return _row("policy seal", BAD, hdr,
                    cmd="./local_setup.sh policy-verify", auto_cont=False)

    live_hashes: dict[str, str] = {}
    if hashes_override is not None:
        live_hashes = dict(hashes_override)
    else:
        helper = Path("/usr/local/lib/dotfiles/critfile-hashes")
        if not helper.is_file():
            return _row("policy seal", WARN, "re-run harden (helper missing)",
                        cmd="./local_setup.sh harden", auto_cont=False)
        out = _run(["sudo", "-n", str(helper)], timeout=4)
        for ln in out.splitlines():
            parts = ln.split(None, 1)
            if len(parts) == 2:
                live_hashes[parts[1].strip()] = parts[0].strip()
        if "/etc/pam.d/sudo" not in live_hashes or "SUDOERS_D:/etc/sudoers.d" not in live_hashes:
            return _row("policy seal", WARN, "re-run harden to update critfile-hashes",
                        cmd="./local_setup.sh harden", auto_cont=False)

    lines = [
        f"{live_hashes[p]}  {p}\n" if p in live_hashes else f"ABSENT  {p}\n"
        for p in sorted(_SEALED_POLICY_FILES)
    ]
    manifest = "".join(lines).encode("utf-8")

    try:
        with tempfile.TemporaryDirectory() as td:
            mf = Path(td) / "manifest"
            mf.write_bytes(manifest)
            res = subprocess.run(
                ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(pub_p),
                 "-rawin", "-in", str(mf), "-sigfile", str(sig_p)],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=4,
            )
            if res.returncode == 0:
                _seclog_note("policy_seal", OK, f"Ed25519 verified ({cur_fpr[:12]})")
                return _row("policy seal", OK, f"Ed25519 verified ({len(_SEALED_POLICY_FILES)} policies)",
                            cont=[f"pub fpr: {cur_fpr[:24]}…"],
                            cmd="./local_setup.sh policy-verify", auto_cont=False)
    except Exception:
        return _row("policy seal", WARN, "openssl verify failed to run",
                    cmd="./local_setup.sh policy-verify", auto_cont=False)

    hdr = "POLICY SEAL BROKEN — root edit detected!"
    _seclog_note("policy_seal", BAD, hdr, {"fpr": cur_fpr[:16]})
    return _row("policy seal", BAD, hdr,
                cont=["Ed25519 signature over /etc/dotfiles/*, sudoers, PAM, sysctl, AppArmor, nftables, usbguard failed!"],
                cmd="./local_setup.sh policy-verify", auto_cont=False)


# ── 31c. Tamper-proof Append-Only Allowlist Ledger ──────────
def check_allowlist_ledger(state_dir: str | None = None, *, doc_override: dict | None = None) -> dict:
    """Surface unauthorized or hit-and-run transient LAN/USB allowlist changes
    recorded in the root-owned append-only HMAC ledger (/var/log/dotfiles/allowlist-ledger.jsonl)."""
    if doc_override is not None:
        al = doc_override
    else:
        try:
            import allowlists_data  # type: ignore
            al = allowlists_data.collect(state_dir)
        except Exception:
            return _row("allowlist log", DIM, "allowlists_data unavailable")

    st = str(al.get("ledger_status", "uninitialized"))
    unacked = int(al.get("unacked_alerts", 0) or 0)
    seq = int(al.get("ledger_seq", 0) or 0)
    lan_cnt = sum(1 for r in (al.get("lan") or []) if r.get("role") != "gateway (DNS/NTP)")
    usb_cnt = len(al.get("usb") or [])
    hist = al.get("history") or []

    if st == "tampered":
        reason = str(al.get("ledger_reason") or "HMAC/append-only verification failed")
        hdr = f"TAMPERED: {reason}"
        _seclog_note("allowlist_ledger", BAD, hdr, {"reason": reason})
        return _row("allowlist log", BAD, hdr,
                    cont=[f"! {reason}"],
                    cmd="sudo /usr/local/lib/dotfiles/allowlist-ledgerctl verify",
                    auto_cont=False)

    if unacked > 0 or st == "transient_alert" or al.get("sev") == "bad":
        top = str(hist[0].get("summary")) if hist else f"{unacked} unauthorized allowlist edit(s)"
        hdr = f"UNAUTH edit! {top}"
        cont = [f"! {h.get('summary')}" for h in hist[:5] if h.get("sev") == "bad"] or [top]
        _seclog_note("allowlist_ledger", BAD, hdr, {"unacked": unacked, "events": cont[:5]})
        return _row("allowlist log", BAD, hdr,
                    cont=cont,
                    cmd="./local_setup.sh allowlist-ack",
                    auto_cont=False)

    if st == "intact":
        return _row("allowlist log", OK, f"intact #{seq} (LAN:{lan_cnt} · USB:{usb_cnt})",
                    cmd="tail -n 10 /var/log/dotfiles/allowlist-ledger.jsonl",
                    auto_cont=False)
    return _row("allowlist log", DIM, f"mirror (LAN:{lan_cnt} · USB:{usb_cnt}; run: harden)",
                cmd="./local_setup.sh harden", auto_cont=False)


# ── 32. Bubblewrap + AppArmor application confinement ───────
def check_app_sandbox() -> dict:
    """Verify Bubblewrap (`bwrap`), `dotfiles-sandbox` wrapper, and AppArmor LSM."""
    has_bwrap = bool(shutil.which("bwrap"))
    has_wrapper = (Path.home() / ".local" / "bin" / "dotfiles-sandbox").is_file()
    aa_on = False
    try:
        aa_on = Path("/sys/module/apparmor/parameters/enabled").read_text().strip().upper() == "Y"
    except OSError:
        pass
    if has_bwrap and aa_on and has_wrapper:
        return _row("app sandbox", OK, "bwrap + AppArmor active",
                    cont=["CLI wrapper: `sbx <cmd>` / `sbx-offline <cmd>`"],
                    cmd="sbx --selftest", auto_cont=False)
    if has_bwrap and aa_on:
        return _row("app sandbox", OK, "bwrap + AppArmor (deploy sbx)",
                    cmd="./local_setup.sh deploy", auto_cont=False)
    if has_bwrap or aa_on:
        bits = [b for b, ok in (("bwrap", has_bwrap), ("AppArmor", aa_on)) if ok]
        return _row("app sandbox", WARN, f"partial ({'+'.join(bits)})",
                    cmd="./local_setup.sh harden", auto_cont=False)
    return _row("app sandbox", WARN, "bwrap & AppArmor missing",
                cmd="sudo apt install bubblewrap apparmor", auto_cont=False)


# ── 33. Kernel Lockdown & Secure Boot MOK posture ───────────
def check_kernel_lockdown() -> dict:
    """Inspect /sys/kernel/security/lockdown and staged MOK enrollment state."""
    mode = "unavailable"
    ld = Path("/sys/kernel/security/lockdown")
    if ld.is_file():
        try:
            raw = ld.read_text(errors="ignore").strip()
            m = re.search(r"\[([a-z]+)\]", raw)
            mode = m.group(1) if m else raw
        except OSError:
            pass
    if mode in ("integrity", "confidentiality"):
        return _row("lockdown / SB", OK, f"lockdown={mode} active",
                    cmd="./scripts/secureboot-mok.sh status", auto_cont=False)
    if Path("/etc/dotfiles/lockdown-staged").is_file():
        return _row("lockdown / SB", WARN, "staged (enroll MOK for DKMS)",
                    cont=["Unsigned/unenrolled DKMS module (e.g. NVIDIA) detected.",
                          "Run `./local_setup.sh enroll-mok`, reboot to accept MOK, then `./local_setup.sh harden`."],
                    cmd="./local_setup.sh enroll-mok", auto_cont=False)
    if mode == "none":
        return _row("lockdown / SB", DIM, "lockdown=none (run: harden)",
                    cmd="./local_setup.sh harden", auto_cont=False)
    return _row("lockdown / SB", DIM, f"lockdown={mode}")


# ── 34. First-party zero-telemetry eBPF guard & anti-sniffing stream ───
def check_ebpf_guard(
    state_dir: str | None = None,
    *,
    ebpf_override: dict | None = None,
) -> dict:
    """Inspect `dotfiles-ebpf-guard` kernel eBPF hook posture, synchronous C2
    blocks, ephemeral suspicious execve alerts, and AF_UNIX SO_PEERCRED
    anti-sniffing tripwire (`TAMPER_SNIFF`)."""
    probe = _get_net_defense_probe(state_dir) if ebpf_override is None else {}
    data = (
        ebpf_override
        if isinstance(ebpf_override, dict)
        else (_ebpf.get_status(state_dir, probe=probe) if _ebpf else (probe.get("ebpf") or {}))
    )
    now = time.time()
    ack_ts = 0.0
    try:
        ack_p = Path("/var/lib/dotfiles/ebpf-ack.ts")
        if ack_p.is_file() and not ack_p.is_symlink():
            st_a = ack_p.stat()
            if st_a.st_uid == 0 and (st_a.st_mode & 0o022) == 0:
                ack_ts = float(ack_p.read_text(encoding="utf-8", errors="ignore").strip() or 0)
    except (OSError, ValueError):
        ack_ts = 0.0

    sniffs = [
        s for s in (data.get("sniff_attempts") or [])
        if isinstance(s, dict)
        and (now - float(s.get("ts", 0) or 0)) <= 900
        and float(s.get("ts", 0) or 0) > ack_ts
    ]
    if sniffs:
        top = sniffs[0]
        hdr = f"SNIFF ATTEMPT: {top.get('comm', '?')}[{top.get('pid', '?')}]"
        cont = [
            f"! pid={s.get('pid')} uid={s.get('uid')} comm={s.get('comm')} exe={s.get('exe')} ({s.get('reason')})"
            for s in sniffs[:8]
        ]
        _seclog_note("ebpf_sniff_tamper", BAD, hdr, {"sniff_attempts": sniffs[:8]})
        return _row("eBPF guard", BAD, hdr, cont=cont,
                    cmd="sudo journalctl -u dotfiles-ebpf-guard.service -n 30",
                    auto_cont=False)

    blocked = [
        b for b in (data.get("recent_blocked") or [])
        if isinstance(b, dict) and (now - float(b.get("ts", 0) or 0)) <= 300
    ]
    if blocked:
        top = blocked[0]
        hdr = f"BLOCKED C2: {top.get('dst', '?')}:{top.get('dport', 0)} ({top.get('comm', '?')})"
        cont = [
            f"! blocked {b.get('proto', 'tcp')} -> {b.get('dst')}:{b.get('dport')} by {b.get('comm')}[{b.get('pid')}] ({b.get('exe')})"
            for b in blocked[:8]
        ]
        _seclog_note("ebpf_c2_block", BAD, hdr, {"blocked": blocked[:8]})
        return _row("eBPF guard", BAD, hdr, cont=cont,
                    cmd="./local_setup.sh ebpf-status",
                    auto_cont=False)

    verified_mounts = _pf.get_verified_appimage_mounts() if _pf else {}
    susp_execs = []
    for e in (data.get("recent_susp_execs") or []):
        if not isinstance(e, dict) or (now - float(e.get("ts", 0) or 0)) > 300:
            continue
        exe_p = str(e.get("exe") or "")
        if exe_p.startswith("/tmp/.mount_") and any(
            exe_p == mp or exe_p.startswith(mp + "/") for mp in verified_mounts
        ):
            continue
        susp_execs.append(e)
    if susp_execs:
        top = susp_execs[0]
        hdr = f"ephemeral tmp exec: {top.get('comm', '?')}[{top.get('pid', '?')}]"
        cont = [
            f"! execve pid={e.get('pid')} uid={e.get('uid')} {e.get('comm')} -> {e.get('exe')}"
            for e in susp_execs[:8]
        ]
        _seclog_note("ebpf_susp_exec", BAD, hdr, {"execs": susp_execs[:8]})
        return _row("eBPF guard", BAD, hdr, cont=cont,
                    cmd="sudo journalctl -u dotfiles-ebpf-guard.service -n 30",
                    auto_cont=False)

    if data.get("active"):
        ioc_tot = int(data.get("ioc_v4", 0) or 0) + int(data.get("ioc_v6", 0) or 0)
        mode_lbl = "enforcing" if data.get("enforce") else "monitor"
        hooks = int(data.get("hooks_attached", 0) or 0)
        txt = f"{mode_lbl} ({ioc_tot} IOCs, {hooks} hooks, 0 sniff)"
        _seclog_note("ebpf_guard", OK, txt)
        return _row(
            "eBPF guard", OK, txt,
            cont=[
                f"connects seen: {int(data.get('connects_total', 0) or 0)} · execs seen: {int(data.get('execs_total', 0) or 0)} · C2 blocked: {int(data.get('blocked_total', 0) or 0)}",
                "AF_UNIX stream: SO_PEERCRED + SHA-256 collector-hashes enforced",
            ],
            cmd="./local_setup.sh ebpf-status",
            auto_cont=False,
        )

    if HARDENED_MARKER.exists() and Path("/usr/local/lib/dotfiles/dotfiles-ebpf-guard").is_file():
        return _row("eBPF guard", WARN, "installed but inactive",
                    cmd="sudo systemctl status dotfiles-ebpf-guard.service",
                    auto_cont=False)
    return _row("eBPF guard", DIM, "standby (run: harden)",
                cmd="./local_setup.sh harden", auto_cont=False)


CHECKS = [
    # Security posture headline FIRST — the at-a-glance "am I secure?"
    # signal (hardened mode + policy seal + disk encryption + defense-in-depth layers).
    check_hardening_status,
    check_policy_seal,
    check_disk_encryption,
    check_egress_guard,
    check_ebpf_guard,
    check_allowlist_ledger,
    check_app_sandbox,
    check_kernel_lockdown,
    check_failed_services,
    check_fs,
    check_psi_memory,
    check_oom,
    check_high_cpu,
    check_kernel_taint,
    # Security-log integrity runs BEFORE every check that appends to the
    # log (failed-sudo, the drift cluster, …) so the panel judges the log
    # as the previous cycle left it — i.e. it gets first crack at showing
    # idle tampering before this cycle's own events re-baseline it.
    # (Detection is also wired into the append path itself, so a tamper is
    # never *lost* regardless of ordering — this is purely about which
    # cycle the red row surfaces on.)
    check_seclog_integrity,
    # File-integrity sentinels — a touched monitored file is one of the
    # strongest single-signal compromise indicators, so it sits high.
    check_fs_integrity,
    check_failed_sudo,
    check_recent_sudo_invocations,
    # Drift checks clustered: same persistence-baseline pattern,
    # same "delete baseline to ack" UX.  `check_pins` is supply-chain
    # rather than runtime drift but shares the same "did something
    # change since last sweep" mental model, so it lives in the
    # cluster.
    check_port_drift,
    check_module_drift,
    check_critical_file_drift,
    check_suid_drift,
    check_user_persist,
    check_boot_integrity,
    check_pkg_integrity,
    check_usb_guard,
    check_dma_iommu,
    check_storage_health,
    check_pins,
    # Anomaly checks clustered: process-tree / exe-path / runtime / pivot heuristics.
    check_suspicious_paths,
    check_proc_masquerade,
    check_parent_anomaly,
    check_pivot_and_exec,
    check_runtime_integrity,
    check_hidden_pids,
    check_mullvad,
    check_fwupd,
    check_ntp,
    check_dot,
    check_threat_intel,
    check_reboot_required,
]


# Checks that touch on-disk per-panel state (drift baselines / mullvad
# toggle / fwupd cache / disk-boot probe) and therefore accept a `state_dir`.
_STATE_CHECKS = {
    check_policy_seal, check_egress_guard, check_ebpf_guard, check_allowlist_ledger,
    check_fs_integrity, check_runtime_integrity,
    check_port_drift, check_module_drift, check_critical_file_drift,
    check_suid_drift, check_user_persist, check_boot_integrity,
    check_pkg_integrity, check_usb_guard, check_storage_health,
    check_mullvad, check_fwupd,
}


def collect(state_dir: str | None = None) -> list[dict]:
    rows: list[dict] = []
    for fn in CHECKS:
        key = fn.__name__.replace("check_", "")
        try:
            d = fn(state_dir) if fn in _STATE_CHECKS else fn()
        except Exception as e:
            d = _row(key[:18], DIM, f"err: {type(e).__name__}")
        rows.append({
            "key": key,
            "label": d["label"],
            "sev": _SEV_TOKEN.get(d["_status"], "dim"),
            "text": d["text"],
            "detail": None,
            "cmd": d.get("cmd"),
            "_status": d["_status"],
            "_cont": d["_cont"],
            "_auto_cont": d.get("_auto_cont", True),
        })
    return rows


def render_conky(rows: list[dict], show_all: bool = False) -> str:
    n_bad = sum(1 for r in rows if r.get("sev") == "bad")
    n_warn = sum(1 for r in rows if r.get("sev") == "warn")
    n_ok = len(rows) - n_bad - n_warn
    p_col = BAD if n_bad else (WARN if n_warn else OK)
    parts = [f"{n_ok}/{len(rows)} OK"]
    if n_bad:
        parts.append(f"{n_bad} ALERT")
    if n_warn:
        parts.append(f"{n_warn} WARN")
    if not n_bad and not n_warn:
        parts.append("all green")
    hint = "" if show_all else " [Mod+S+s]"
    out: list[str] = [line("POSTURE", p_col, " · ".join(parts) + hint)]
    _ce = _pf.conky_escape if (_pf and hasattr(_pf, "conky_escape")) else (lambda v: str(v).replace("\r", " ").replace("\n", " ").replace("$", "$$").replace("#", "\\#"))
    for r in rows:
        if not show_all and r.get("sev") not in ("bad", "warn"):
            continue
        txt = str(r["text"])
        if len(txt) > 44:
            txt = txt[:43] + "…"
        out.append(line(_ce(r["label"]), r["_status"], _ce(txt)))
        if r["_cont"] and r.get("_auto_cont", True):
            indent = " " * 20
            for c in r["_cont"]:
                out.append(f"{indent}{DIM}{_ce(c)}{RESET}")
    return "\n".join(out)


def main() -> int:
    import sys
    show_all = (
        "--all" in sys.argv[1:]
        or os.environ.get("CONKY_HEALTH_ALL") == "1"
        or (Path.home() / ".config" / "conky" / "health-show-all").is_file()
    )
    print(render_conky(collect(), show_all=show_all))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

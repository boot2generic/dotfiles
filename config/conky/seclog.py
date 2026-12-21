#!/usr/bin/env python3
"""
Security event log — the persistent, detailed companion to the conky
HEALTH panel.

The HEALTH panel (health.py) is a *live* one-line-per-check indicator: it
tells you THAT something is wrong right now, but it keeps no history and
its drift checks can't show you WHAT changed.  This module is the other
half: an append-only JSONL event log that the security checks write to on
every OK→WARN/BAD transition, capturing the *why* — which file drifted,
old→new sha, a redacted diff, which port appeared, etc.

It is used three ways:

  1. As a LIBRARY imported by health.py / netstat.py / listenports.py.
     Those call `note(check, sev, summary, detail)` and this module
     decides (via per-check de-dup state) whether the event is a new
     transition worth persisting.

  2. As the WATCHER.  `verify()` re-reads the active log and compares it
     against an integrity sidecar this module maintains.  Any change the
     legitimate append path did NOT make — an edit, a truncation, or a
     bare mtime bump (`touch`) — is surfaced AND itself logged as a
     `seclog_tamper` event carrying a unified diff of what was altered.
     health.py's `check_seclog_integrity()` renders the verdict.

  3. As a CLI VIEWER.  `python3 ~/.config/conky/seclog.py --tail` prints
     the active log path + a colourised tail; `--follow` streams it.
     The shell alias `seclog` wraps this.

──────────────────────────────────────────────────────────────────────
Two integrity tiers (see readme/security.md → "Security event log")
──────────────────────────────────────────────────────────────────────
  • Tier 1 (always-on, unprivileged): the log lives under
    ~/.local/state/dotfiles/ and is written directly by these
    user-owned processes.  Tamper-EVIDENT: the sidecar (sha256 + size +
    mtime + a shadow copy of the last-good bytes) lets the watcher prove
    the file changed out from under it and diff what changed.  It is NOT
    tamper-PROOF — a malicious process running as the same UID can edit
    the log and rewrite the sidecar to match.  That ceiling is inherent
    to the threat model and is why Tier 2 exists.

  • Tier 2 (opt-in via `local_setup.sh harden`): the log lives at
    /var/log/dotfiles/security.log, root-owned and `chattr +a`
    (append-only).  A non-root process — including one running as your
    UID — cannot edit, truncate, or backdate it; appends go through the
    root helper /usr/local/lib/dotfiles/seclog-append invoked via a
    narrow NOPASSWD sudoers rule.  The watcher additionally asserts the
    file is still root-owned and still append-only; losing either takes
    root, so it's a high-signal event.

We deliberately do NOT HMAC-chain the records: against the conceded
same-UID adversary the key is readable too, so it would add audit cost
without changing the guarantee.  The real guarantee is Tier 2's
root + append-only attribute; Tier 1 is honest tamper-evidence.
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path

# ── Tunables ─────────────────────────────────────────────────
# Bounded cap so the log can never eat the filesystem while retaining
# enough history to resist log-flood rotation attacks.  Matches the
# Tier-2 root helper's SECLOG_MAX_BYTES (2 MiB active + rollovers).
SECLOG_MAX_BYTES = 2 * 1024 * 1024
# Hard ceiling on a single record so one giant diff can't blow the cap
# (and matches the stdin length limit enforced by the root helper).
MAX_RECORD_BYTES = 8 * 1024
# How much of a tamper diff we keep in the event detail.
MAX_DIFF_CHARS = 1500

ROOT_LOG = Path("/var/log/dotfiles/security.log")
ROOT_HELPER = Path("/usr/local/lib/dotfiles/seclog-append")


# ── Paths ────────────────────────────────────────────────────
def _state_dir() -> Path:
    """~/.local/state/dotfiles (honours XDG_STATE_HOME).  Holds the Tier-1
    log, the integrity sidecar, the shadow copy, and the lock — all
    private (dir 0700, files 0600).  Survives logout (unlike the conky
    runtime dir), so tampering done while logged out is still caught on
    the next login."""
    base = os.environ.get("XDG_STATE_HOME") or str(Path.home() / ".local" / "state")
    d = Path(base) / "dotfiles"
    d.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(d, 0o700)
    except OSError:
        pass
    return d


def _user_log() -> Path:
    return _state_dir() / "security.log"


def _state_file() -> Path:
    return _state_dir() / ".seclog.state.json"


def _shadow_file() -> Path:
    return _state_dir() / ".seclog.shadow"


def _lock_file() -> Path:
    return _state_dir() / ".seclog.lock"


def active_log() -> tuple[Path, int]:
    """Return (path, tier).  Tier 2's root log wins only when BOTH the
    root log AND the append helper exist — so `unharden` (which removes
    the helper and leaves the old root log as a historical artifact)
    cleanly falls back to the Tier-1 user log instead of trying to append
    through a helper that's no longer there."""
    try:
        if ROOT_LOG.exists() and ROOT_HELPER.exists():
            return ROOT_LOG, 2
    except OSError:
        pass
    return _user_log(), 1


# ── Locking ──────────────────────────────────────────────────
@contextmanager
def _locked():
    """flock the sidecar critical section.  netstat.py, listenports.py and
    health.py are separate processes on different conky intervals; without
    a lock their read-modify-write of the sidecar could interleave and
    corrupt it.  Best-effort: if the lock can't be taken we proceed
    anyway rather than drop the event."""
    fd = None
    try:
        fd = os.open(str(_lock_file()), os.O_CREAT | os.O_RDWR, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
    except OSError:
        fd = None
    try:
        yield
    finally:
        if fd is not None:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)


# ── Sidecar state ────────────────────────────────────────────
def _load_state() -> dict:
    try:
        return json.loads(_state_file().read_text())
    except (OSError, ValueError):
        return {}


def _save_state(st: dict) -> None:
    """Atomic write (tmp + rename) so a crash mid-write can't leave a
    half-JSON sidecar that the next run reads as 'no baseline'."""
    f = _state_file()
    tmp = f.with_suffix(".tmp")
    try:
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(json.dumps(st, separators=(",", ":")))
        os.replace(tmp, f)
    except OSError:
        pass


def _write_shadow(data: bytes) -> None:
    tmp = _shadow_file().with_suffix(".tmp")
    try:
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp, _shadow_file())
    except OSError:
        pass


def _refresh_integrity(st: dict, path: Path) -> int:
    """Re-snapshot the active log into the sidecar after a legitimate
    write (or to (re)establish the trusted baseline).  Returns the event
    count.  Every legit append flows through here, so any later divergence
    between the file and this snapshot is, by construction, NOT ours."""
    try:
        data = path.read_bytes()
    except OSError:
        data = b""
    try:
        mtime_ns = path.stat().st_mtime_ns
    except OSError:
        mtime_ns = 0
    st["integrity"] = {
        "path": str(path),
        "sha256": hashlib.sha256(data).hexdigest(),
        "size": len(data),
        "mtime_ns": mtime_ns,
    }
    _write_shadow(data)
    return data.count(b"\n")


# ── Append path ──────────────────────────────────────────────
def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _tier1_write(path: Path, line: str) -> None:
    """Append one record line to the user-owned log, rotating first if the
    cap would be exceeded.  Rotation is a *legitimate* write, so the
    caller refreshes the sidecar immediately after — otherwise rotation
    would self-trigger a tamper alert."""
    line_b = line.encode("utf-8", "replace")
    try:
        size = path.stat().st_size if path.exists() else 0
    except OSError:
        size = 0
    if size + len(line_b) > SECLOG_MAX_BYTES and size > 0:
        rotated = path.with_name(path.name + ".1")
        try:
            os.replace(path, rotated)      # security.log → security.log.1
            os.chmod(rotated, 0o600)
        except OSError:
            pass
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        os.write(fd, line_b)
    finally:
        os.close(fd)


def _tier2_append(line: str) -> bool:
    """Hand one record line to the root append helper via NOPASSWD sudo.
    Returns True on success.  The helper enforces the same size cap +
    rotation and is the ONLY writer of the +a root log."""
    try:
        r = subprocess.run(
            ["sudo", "-n", str(ROOT_HELPER)],
            input=line, text=True,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            timeout=4,
        )
        return r.returncode == 0
    except Exception:
        return False


def _emit_line(st: dict, path: Path, tier: int, record: dict) -> None:
    """Serialize + write one record, assigning the next sequence number.
    Does NOT refresh integrity — the caller does that once after all of
    its writes.  Must be called under the lock."""
    record.setdefault("ts", _now_iso())
    record["seq"] = int(st.get("seq", 0)) + 1
    st["seq"] = record["seq"]
    # Attach the remediation hint here (not in append) so EVERY emitted
    # warn/bad record gets it — including seclog_tamper events, which are
    # written directly via _emit_line and would otherwise miss the hint.
    if record.get("sev") in ("warn", "bad") and "fix" not in record:
        hint = _fix_hint_for(record.get("check", ""))
        if hint:
            record["fix"] = hint
    line = json.dumps(record, separators=(",", ":"))
    if len(line.encode("utf-8")) > MAX_RECORD_BYTES:
        # Shrink detail/summary BEFORE serializing so we NEVER slice
        # mid-JSON and produce invalid JSONL (which Tier-2 also rejects).
        trimmed = dict(record)
        if "detail" in trimmed:
            d_str = json.dumps(trimmed["detail"], separators=(",", ":"), default=str)
            trimmed["detail"] = {"truncated": d_str[:2048] + "…"}
        line = json.dumps(trimmed, separators=(",", ":"))
        if len(line.encode("utf-8")) > MAX_RECORD_BYTES:
            trimmed.pop("detail", None)
            trimmed["summary"] = str(trimmed.get("summary", ""))[:512] + "…"
            line = json.dumps(trimmed, separators=(",", ":"))
    line += "\n"
    if tier == 2:
        if not _tier2_append(line):
            # Hardened but the helper failed (sudo cache lapsed, helper
            # removed).  Don't lose the alert silently — record a flag the
            # watcher row surfaces as WARN, and log to conky's stderr.
            st["tier2_fail"] = _now_iso()
            sys.stderr.write("seclog: tier-2 append failed\n")
        else:
            st.pop("tier2_fail", None)
    else:
        _tier1_write(path, line)


def _detect(st: dict, path: Path, tier: int) -> list[dict]:
    """Compare the live log against the integrity baseline and return any
    tamper records (NOT yet written).  Pure read — the caller writes the
    returned records and re-baselines.  Must be called under the lock.

    This is the single point of tamper detection, shared by BOTH append()
    and verify(): every code path that is about to (re)baseline the file
    first runs this, so a tamper can never be silently absorbed by a
    later legitimate append — whichever process appends next catches it.
    """
    base = st.get("integrity")
    if not base:
        return []
    if base.get("path") != str(path):
        # The baseline belongs to a DIFFERENT log file — a tier switch
        # (harden flips Tier-1→Tier-2, unharden flips back).  Comparing
        # across files would emit a spurious "log edited" event; the
        # next verify/append re-baselines on the new path.
        return []
    try:
        live = path.read_bytes()
    except OSError:
        return []
    recs: list[dict] = []

    # Tier-2 structural assertions: losing root ownership or the
    # append-only attribute takes root → high signal.
    if tier == 2:
        if _owner_uid(path) != 0:
            recs.append({"sev": "bad", "check": "seclog_tamper",
                         "summary": "root log owner changed",
                         "detail": {"path": str(path), "kind": "owner"}})
        if _is_append_only(path) is False:
            recs.append({"sev": "bad", "check": "seclog_tamper",
                         "summary": "append-only attribute removed",
                         "detail": {"path": str(path), "kind": "attr"}})

    live_sha = hashlib.sha256(live).hexdigest()
    if live_sha != base.get("sha256"):
        # Content diverged from the last legitimate snapshot → external
        # edit/truncation.  Diff against the shadow copy of the last-good
        # bytes to show exactly what was altered.
        try:
            shadow = _shadow_file().read_bytes()
        except OSError:
            shadow = b""
        diff_text, added, removed = _unified_diff(shadow, live)
        recs.append({"sev": "bad", "check": "seclog_tamper",
                     "summary": f"log edited: +{added} -{removed} lines",
                     "detail": {"path": str(path), "kind": "content",
                                "added": added, "removed": removed,
                                "diff": diff_text}})
    else:
        try:
            live_mtime = path.stat().st_mtime_ns
        except OSError:
            live_mtime = base.get("mtime_ns")
        if live_mtime != base.get("mtime_ns"):
            # Content identical but timestamp moved — someone touched/
            # utime'd it.  The mtime must move ONLY when the writer writes.
            recs.append({"sev": "warn", "check": "seclog_tamper",
                         "summary": "log mtime changed without a write",
                         "detail": {"path": str(path), "kind": "mtime"}})
    return recs


# Per-check remediation hints — answer "it fired, now what do I do?".
# Injected into each warn/bad event so the next step travels WITH the
# alert (shown by `seclog`, present in `seclog-raw` for tooling).
_FIX_HINTS = {
    "critfile_drift":  "review the file vs git; accept with: seclog-clear critfile",
    "suid_drift":      "inspect the new SUID binary; accept with: seclog-clear suid",
    "module_drift":    "check lsmod/dmesg for the module; accept: seclog-clear modules",
    "port_drift":      "identify the listener (ss -tlnp); accept: seclog-clear ports",
    "parent_anomaly":  "investigate/kill the child PID; read the daemon's journal",
    "suspicious_exe":  "inspect /proc/<pid>/{exe,cmdline,comm}; kill if unexpected",
    "hidden_pids":     "ls -l /proc/<pid>/{exe,cmdline} to identify the hidden PID",
    "rogue_listener":  "identify the process (sudo ss -tlnp); kill if you didn't start it",
    "netstat_beacon":  "inspect the remote IP + process; block/kill if unexpected",
    "netstat_masquerade": "inspect /proc/<pid>/{exe,cmdline,comm}; process is spoofing its name on the network",
    "proc_masquerade": "inspect /proc/<pid>/{exe,cmdline,comm}; process name/argv[0] does not match its binary",
    "supply_chain":    "run scripts/verify-pins.sh; then scripts/refresh-pins.sh --app <name>",
    "seclog_tamper":   "someone modified the security log — review the diff; investigate the host",
    "fsint":           "a monitored file was accessed — nothing legitimate should touch it. Check the logged actor (audit/open_now); when hardened: sudo ausearch --input-logs -i -k integrity -ts recent. Reset after investigating: python3 ~/.config/conky/integrity.py --reset",
}


def _fix_hint_for(check: str) -> str | None:
    """Resolve the remediation hint for a check name, tolerating the
    per-instance suffix some checks use (e.g. 'fsint[id_rsa_old]' →
    'fsint')."""
    if check in _FIX_HINTS:
        return _FIX_HINTS[check]
    base = check.split("[", 1)[0].split(":", 1)[0]
    return _FIX_HINTS.get(base)


def append(record: dict) -> None:
    """Persist one event.  Best-effort and exception-safe — a logging
    failure must never break the calling health check.

    Before writing, detect (and log) any tampering that happened since our
    last write, so this append can't absorb it."""
    try:
        # (Remediation hints are attached in _emit_line so tamper records
        # written there get them too.)
        with _locked():
            st = _load_state()
            path, tier = active_log()
            for t in _detect(st, path, tier):
                _emit_line(st, path, tier, t)
            _emit_line(st, path, tier, record)
            _refresh_integrity(st, path)
            _save_state(st)
    except Exception:
        pass


def _detail_hash(summary: str, detail: object) -> str:
    h = hashlib.sha1()
    h.update(summary.encode("utf-8", "replace"))
    if detail is not None:
        h.update(json.dumps(detail, sort_keys=True, default=str).encode("utf-8", "replace"))
    return h.hexdigest()[:16]


def note(check: str, sev: str, summary: str, detail: object = None,
         dedup: object = None) -> None:
    """Called by a security check every cycle with its current verdict.

    We log only TRANSITIONS, not every 30 s cycle, so a persistent BAD
    state writes one event, not 2880/day:
      • WARN/BAD whose dedup key differs from last time → logged.
      • WARN/BAD → OK → logged once as an `info` "resolved" event so the
        log shows the condition cleared (and when).
      • OK → OK and unchanged WARN/BAD → nothing.

    `dedup` overrides what counts as "the same alert".  By default it's
    derived from (summary, detail) — so a drift check re-fires when the
    SET of changed files changes.  Rolling-window COUNTERS (sudo counts)
    must pass a stable key (e.g. just the check name) so a ticking count
    or a sliding "N ago" timestamp doesn't re-log every cycle; they then
    only re-fire on a real severity transition.
    """
    try:
        sev = sev.lower()
        with _locked():
            st = _load_state()
            last = st.setdefault("last", {})
            if dedup is not None:
                h = hashlib.sha1(str(dedup).encode("utf-8", "replace")).hexdigest()[:16]
            else:
                h = _detail_hash(summary, detail)
            prev = last.get(check)
            changed = (prev is None or prev.get("sev") != sev or prev.get("h") != h)
            last[check] = {"sev": sev, "h": h}
            _save_state(st)
        if not changed:
            return
        if sev in ("warn", "bad"):
            append({"sev": sev, "check": check, "summary": summary,
                    "detail": detail} if detail is not None
                   else {"sev": sev, "check": check, "summary": summary})
        elif sev == "ok" and prev and prev.get("sev") in ("warn", "bad"):
            append({"sev": "info", "check": check,
                    "summary": f"resolved: {summary}"})
    except Exception:
        pass


# ── Watcher / integrity verification ─────────────────────────
def _owner_uid(path: Path) -> int:
    try:
        return path.stat().st_uid
    except OSError:
        return -1


def _is_append_only(path: Path) -> bool | None:
    """True/False if we can read the attribute, None if we can't tell.
    None means 'don't assert' — better than a false BAD on a filesystem
    that doesn't support lsattr."""
    try:
        out = subprocess.run(["lsattr", "-d", str(path)],
                             capture_output=True, text=True, timeout=2)
        if out.returncode != 0:
            return None
        flags = out.stdout.split()[0] if out.stdout.split() else ""
        return "a" in flags
    except Exception:
        return None


def _unified_diff(old: bytes, new: bytes) -> tuple[str, int, int]:
    import difflib
    old_lines = old.decode("utf-8", "replace").splitlines()
    new_lines = new.decode("utf-8", "replace").splitlines()
    added = removed = 0
    out_lines: list[str] = []
    for ln in difflib.unified_diff(old_lines, new_lines, lineterm="", n=1):
        if ln.startswith("+++") or ln.startswith("---") or ln.startswith("@@"):
            continue
        if ln.startswith("+"):
            added += 1
        elif ln.startswith("-"):
            removed += 1
        out_lines.append(ln)
    diff_text = "\n".join(out_lines)
    if len(diff_text) > MAX_DIFF_CHARS:
        diff_text = diff_text[:MAX_DIFF_CHARS] + "\n…(diff truncated)"
    return diff_text, added, removed


def verify() -> tuple[str, str]:
    """Compare the active log to the integrity sidecar and return
    (level, detail) for the conky row, where level ∈
    {"ok","warn","bad","dim"}.

    On detected tampering this writes the `seclog_tamper` event(s) — each
    carrying a diff / kind of what changed — and re-baselines so it
    doesn't re-alert forever on the same edit.  (If a concurrent appender
    already caught the same tamper, it's recorded in the log either way;
    this row may then read green while `seclog` shows the event.)
    """
    try:
        with _locked():
            path, tier = active_log()
            if not path.exists():
                return ("dim", "no log yet")
            try:
                live = path.read_bytes()
            except OSError:
                return ("dim", "log unreadable")
            n_events = live.count(b"\n")

            st = _load_state()
            base = st.get("integrity")
            if not base or base.get("path") != str(path):
                # First sight of this log (or a tier switch away from the
                # file the baseline was taken from) → trust current content
                # as the baseline.  We can't retroactively prove the past;
                # Tier-2 +a covers the offline/no-watcher window.
                _refresh_integrity(st, path)
                _save_state(st)
                return ("dim", f"baseline ({n_events})")

            tampers = _detect(st, path, tier)
            if tampers:
                for t in tampers:
                    _emit_line(st, path, tier, t)
                _refresh_integrity(st, path)
                _save_state(st)
                # Worst-first summary for the row.
                kinds = {t["detail"]["kind"] for t in tampers}
                if "content" in kinds:
                    t = next(t for t in tampers if t["detail"]["kind"] == "content")
                    return ("bad", f"TAMPERED +{t['detail']['added']} "
                                   f"-{t['detail']['removed']}")
                if "owner" in kinds:
                    return ("bad", "root log owner changed")
                if "attr" in kinds:
                    return ("bad", "append-only removed")
                return ("warn", "mtime touched")

            # Clean.  But surface a recent Tier-2 helper failure: the log
            # itself is intact, yet new alerts may not be reaching it.
            # Gate on tier==2 so a stale flag left over from a previous
            # hardened session doesn't mis-warn after unharden drops us
            # back to the Tier-1 user log.
            if tier == 2 and st.get("tier2_fail"):
                return ("warn", "tier2 helper unreachable (sudo seclog-append)")
            if tier == 2:
                return ("ok", f"guarded+a ({n_events})")
            return ("ok", f"guarded ({n_events})")
    except Exception as e:
        return ("dim", f"verify err: {type(e).__name__}")


# ── Clear / acknowledge ──────────────────────────────────────
# The drift checks (critical-files / SUID / kernel-modules / listening
# ports) alert by comparing live state to a baseline file in
# ~/.config/conky/.  "Clearing" such an alert = accepting the current
# state as the new baseline: delete the file and the next health cycle
# rebuilds it silently (the check then renders green, and its OK→BAD
# transition logic auto-emits a "resolved" event so the ack is recorded).
#
# We deliberately do NOT delete the event log — that's the audit trail,
# the whole point of seclog.  `seclog --clear` acks the live PANEL; the
# history stays viewable with `seclog`.
_CONKY_DIR = Path.home() / ".config" / "conky"
_BASELINES = {
    "critfile":     "baseline-critical-files.txt",
    "suid":         "baseline-suid.txt",
    "ports":        "baseline-ports.txt",
    "modules":      "baseline-modules.txt",
    "usb":          "baseline-usb.txt",
    "user-persist": "baseline-user-persist.txt",
    "boot":         "baseline-boot.txt",
}


def clear(names: list[str] | None = None) -> dict:
    """Re-baseline the selected drift checks (default: all).  Returns a
    summary dict.  Logs a `user_ack` event recording exactly what was
    accepted, so 'I cleared this' is itself in the security log."""
    if not names or "all" in names:
        targets = list(_BASELINES)
    else:
        targets = [n for n in names if n in _BASELINES]
    removed: list[str] = []
    unknown = [n for n in (names or []) if n not in _BASELINES and n != "all"]
    xdg = os.environ.get("XDG_RUNTIME_DIR") or f"/run/user/{os.getuid()}"
    dirs = [_CONKY_DIR, Path(xdg) / "dotfiles" / "securitypanel"]
    for t in targets:
        did = False
        for d in dirs:
            f = d / _BASELINES[t]
            try:
                if f.exists():
                    f.unlink()
                    did = True
            except OSError:
                pass
        if did:
            removed.append(t)
    append({"sev": "info", "check": "user_ack",
            "summary": f"alerts cleared by user: "
                       f"{', '.join(removed) if removed else 'none (already clean)'}",
            "detail": {"cleared": removed}})
    return {"removed": removed, "targets": targets, "unknown": unknown}


# ── CLI viewer ───────────────────────────────────────────────
_C = {
    "bad": "\033[91m", "warn": "\033[93m", "ok": "\033[92m",
    "info": "\033[96m", "dim": "\033[90m", "rst": "\033[0m",
    "bold": "\033[1m",
}


def _supports_color() -> bool:
    return sys.stdout.isatty()


def _sanitize_term(s: str) -> str:
    """Strip C0/C1 control characters and ANSI/OSC escape sequences before
    rendering untrusted log fields to a terminal."""
    out: list[str] = []
    for ch in str(s):
        cp = ord(ch)
        if cp < 0x20 or (0x7F <= cp <= 0x9F):
            out.append(" ")
        else:
            out.append(ch)
    return "".join(out)


def _fmt_event(raw: str, color: bool) -> str:
    """One line per event — a simple, lightly-coloured display of the log
    line, NOT a reformat.  Fields are colourised (dim timestamp, coloured
    severity, bold check) and the full detail is appended compactly on the
    SAME line, so nothing is hidden and nothing is exploded into tabbed
    blocks.  Use `seclog-raw` for the untouched JSON, `--all` for history.
    """
    try:
        ev = json.loads(raw)
    except ValueError:
        return _sanitize_term(raw.rstrip("\n"))
    if not isinstance(ev, dict):
        return _sanitize_term(raw.rstrip("\n"))
    c = _C if color else {k: "" for k in _C}
    sev = _sanitize_term(str(ev.get("sev", "info")))
    col = c.get(sev, c["info"])
    detail = ev.get("detail")
    detail_str = ""
    if detail is not None:
        # Compact, single-line; diffs keep their \n escaped so the row
        # stays one line.
        detail_json = _sanitize_term(json.dumps(detail, separators=(',', ':')))
        detail_str = f"  {c['dim']}{detail_json}{c['rst']}"
    fix = ev.get("fix")
    fix_str = f"  {c['info']}→ fix: {_sanitize_term(str(fix))}{c['rst']}" if fix else ""
    ts_s = _sanitize_term(str(ev.get("ts", "?")))
    chk_s = _sanitize_term(str(ev.get("check", "?")))
    sum_s = _sanitize_term(str(ev.get("summary", "")))
    return (f"{c['dim']}{ts_s}{c['rst']} "
            f"{col}{sev.upper():<4}{c['rst']} "
            f"{c['bold']}{chk_s}{c['rst']} "
            f"{sum_s}{detail_str}{fix_str}")


def _cli_tail(n: int, follow: bool) -> int:
    path, tier = active_log()
    color = _supports_color()
    c = _C if color else {k: "" for k in _C}
    if not path.exists():
        print(f"{c['dim']}No security log yet at {path}{c['rst']}")
        print(f"{c['dim']}(it is created the first time a security check "
              f"transitions to WARN/BAD){c['rst']}")
        return 0

    try:
        size = path.stat().st_size
    except OSError:
        size = 0
    rotated = path.with_name(path.name + ".1")
    print(f"{c['bold']}Security event log{c['rst']}  "
          f"{c['dim']}(tier {tier}: "
          f"{'root, append-only' if tier == 2 else 'user, tamper-evident'}){c['rst']}")
    print(f"  active : {path}  {c['dim']}({size} bytes){c['rst']}")
    if rotated.exists():
        print(f"  rolled : {rotated}")
    print(f"  cap    : {SECLOG_MAX_BYTES // 1024} KiB"
          f"{' + 1 rollover' if rotated.exists() else ''}")
    print(c["dim"] + "─" * 60 + c["rst"])

    try:
        lines = path.read_text(errors="replace").splitlines()
    except OSError as e:
        print(f"{c['bad']}cannot read log: {e}{c['rst']}")
        return 1
    # --all (n is None): include the rollover too and show everything.
    if n is None:
        if rotated.exists():
            try:
                lines = rotated.read_text(errors="replace").splitlines() + lines
            except OSError:
                pass
        shown = lines
    else:
        shown = lines[-n:]
    for ln in shown:
        if ln.strip():
            print(_fmt_event(ln, color))

    if not follow:
        return 0
    # Simple poll-based follow (no inotify dep).
    try:
        pos = path.stat().st_size
        while True:
            time.sleep(1.0)
            try:
                cur = path.stat().st_size
            except OSError:
                continue
            if cur < pos:          # rotated/truncated → restart
                pos = 0
            if cur > pos:
                with open(path, "r", errors="replace") as fh:
                    fh.seek(pos)
                    chunk = fh.read()
                    pos = fh.tell()
                for ln in chunk.splitlines():
                    if ln.strip():
                        print(_fmt_event(ln, color))
    except KeyboardInterrupt:
        return 0


def _cli_clear(names: list[str]) -> int:
    color = _supports_color()
    c = _C if color else {k: "" for k in _C}
    res = clear(names or None)
    if res["unknown"]:
        print(f"{c['warn']}unknown target(s) ignored: "
              f"{', '.join(res['unknown'])}{c['rst']}")
        print(f"{c['dim']}valid: {', '.join(_BASELINES)} (or 'all'){c['rst']}")
    if res["removed"]:
        print(f"{c['ok']}cleared (re-baselined):{c['rst']} "
              f"{', '.join(res['removed'])}")
        print(f"{c['dim']}the next conky cycle rebuilds the baseline(s) and "
              f"the row(s) go green;{c['rst']}")
        print(f"{c['dim']}note: SUID re-baseline triggers a one-time full "
              f"rootfs scan (~30-60 s).{c['rst']}")
    else:
        print(f"{c['dim']}nothing to clear — no matching baseline files "
              f"present (already clean).{c['rst']}")
    print(f"{c['dim']}an ack event was written to the log "
          f"(view with `seclog`).{c['rst']}")
    return 0


def _cli_raw() -> int:
    """Dump the active log (and its rollover) verbatim — exactly what
    `cat` would show, no formatting.  For piping into jq / grep."""
    path, _tier = active_log()
    rotated = path.with_name(path.name + ".1")
    rc = 0
    for p in (rotated, path):           # oldest first
        if p.exists():
            try:
                sys.stdout.write(p.read_text(errors="replace"))
            except OSError as e:
                sys.stderr.write(f"cannot read {p}: {e}\n")
                rc = 1
    return rc


def main(argv: list[str]) -> int:
    n = 20
    follow = False
    args = argv[1:]

    # --clear / --ack [targets…] : re-baseline drift alerts (panel ack).
    if args and args[0] in ("--clear", "--ack"):
        return _cli_clear(args[1:])
    # --raw / --cat : verbatim dump (machine-readable / pipe to jq).
    if args and args[0] in ("--raw", "--cat"):
        return _cli_raw()

    i = 0
    while i < len(args):
        a = args[i]
        if a in ("-f", "--follow"):
            follow = True
        elif a in ("-a", "--all"):
            n = None                    # show every event, formatted
        elif a in ("-n", "--lines") and i + 1 < len(args):
            try:
                n = int(args[i + 1])
            except ValueError:
                pass
            i += 1
        elif a == "--tail":
            pass
        elif a in ("-h", "--help"):
            print("usage: seclog.py [--tail] [-n N | -a/--all] [-f/--follow]")
            print("       seclog.py --raw|--cat   verbatim dump (pipe to jq/grep)")
            print("       seclog.py --clear [critfile|suid|ports|modules|all]")
            print("              re-baseline drift alerts so conky goes green "
                  "(default: all)")
            return 0
        i += 1
    return _cli_tail(n, follow)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

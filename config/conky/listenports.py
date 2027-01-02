#!/usr/bin/env python3
"""
Conky listening ports — TCP, UDP, and raw/ICMP bound sockets.
Deduplicates IPv4/IPv6 duplicates; merges TCP+UDP on the same port.

Process resolution requires CAP_NET_ADMIN, so we run `ss` via `sudo -n`
when possible.  If sudo isn't allowed (no NOPASSWD entry for ss), fall
back to plain `ss` — process names will then only appear for sockets
this user owns, and system services will show "-".  See readme/security.md
for the sudoers entry that gives full visibility.

New-port alerting (rendered in yellow with a ★ marker for ~10 min):
  • The set of (port, proc) pairs seen on the very first run becomes
    the baseline.  Subsequent runs flag any pair NOT in the baseline.
  • A 60s warmup grace period after the baseline is FIRST written
    suppresses noise from services that come up just-after the panel
    starts (Plasma + autostart cascade — kded, dbus-daemons, nm-applet,
    pipewire-pulse, …).  Inside the warmup we keep adding to the
    baseline silently.
  • The "alert window" for each new port is NEW_HIGHLIGHT_SECONDS;
    after that the port silently joins the baseline, so a port that
    came up two days ago doesn't permanently glow yellow.
  • To force re-baselining (e.g., you intentionally added a new
    service), delete ~/.cache/conky/listenports-baseline.json (or its
    XDG_RUNTIME_DIR equivalent).  The next run rebuilds the baseline.

State schema (XDG_RUNTIME_DIR/conky/listenports-baseline.json):
  {
    "baseline_set_at": <epoch>,
    "ports":           { "<proto>:<port>:<proc>": <first_seen_epoch> }
  }

Data-layer split (2026-09): collect() returns the structured rows
(proto/port/proc/exe/sev/new/marker) and performs every side effect
the original top-level script did (baseline load/save, warmup math,
seclog.note for rogue listeners); render_conky() rebuilds the exact
markup.  `python3 listenports.py` is byte-identical to the pre-split
script.  The Plasma aggregator imports collect(state_dir=…) to run the
same logic with its own baseline file.
"""
import ipaddress, subprocess, re, json, os, sys, time

sys.dont_write_bytecode = True
sys.pycache_prefix = "/dev/null/no-pyc"
_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

try:
    import proc_forensics as _pf
except Exception:
    _pf = None  # type: ignore

# Tuning knobs — match netstat.py's semantics where relevant.
NEW_HIGHLIGHT_SECONDS = 10 * 60   # how long a new port stays starred
WARMUP_SECONDS        = 60        # post-baseline grace where new ports
                                  # auto-join the baseline silently


def _base_dir(state_dir: str | None = None) -> str:
    if state_dir:
        base = state_dir
    else:
        runtime = os.environ.get("XDG_RUNTIME_DIR")
        if runtime:
            base = os.path.join(runtime, "conky")
        else:
            base = os.path.join(os.path.expanduser("~/.cache"), "conky")
    os.makedirs(base, mode=0o700, exist_ok=True)
    return base


def _state_file(state_dir: str | None = None) -> str:
    """Per-user, mode-0700 state dir.  Mirrors netstat.py's pattern;
    `state_dir` (aggregator) overrides the whole base, None keeps
    today's conky defaults."""
    return os.path.join(_base_dir(state_dir), "listenports-baseline.json")


def _try(cmd):
    try:
        return subprocess.check_output(cmd, stderr=subprocess.DEVNULL,
                                       text=True, timeout=3)
    except Exception:
        return None


def run_ss(flags, state_dir: str | None = None):
    """Run `ss <flags> -nlp`, preferring sudo for full process visibility.
    Caches sudo denial for 300s so an unconfigured box doesn't spam sudo
    auth-failure journal entries on every poll."""
    base = flags + ["-nlp"]
    deny_file = os.path.join(_base_dir(state_dir), "ss-sudo-denied")
    denied_recently = False
    try:
        if os.path.exists(deny_file) and (time.time() - os.path.getmtime(deny_file)) < 300:
            denied_recently = True
    except OSError:
        pass
    if not denied_recently:
        out = _try(["sudo", "-n", "/usr/bin/ss", *base])
        if out is not None:
            return out
        try:
            fd = os.open(deny_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            os.close(fd)
        except OSError:
            pass
    # Fall back to plain ss — graceful degradation when sudo is denied.
    out = _try(["ss", *base])
    return out or ""

_STATES = {"LISTEN", "UNCONN"}

# Exe-path allowlist for system locations.  Mirrors health.py's
# SYSTEM_PREFIXES + ALLOW_SUBSTRS pattern: substring match (lowercase),
# tolerant of the kernel's `<NUL>(deleted)` suffix.  A listener whose
# exe ISN'T under one of these prefixes is the strongest single-row
# signal this panel can produce — a server binary placed in /tmp/ or
# /home/ even with a legit-looking comm (sshd, nginx) is almost always
# malicious.  Keep this list TIGHT — the whole point is to flag the
# weird stuff, so don't paper over /opt/ or /home/ unless one of those
# is actually a system install root on your box.
_SYSTEM_PATH_SUBSTRS = (
    "/usr/bin/", "/usr/sbin/", "/usr/libexec/", "/usr/lib/",
    "/usr/local/bin/", "/usr/local/sbin/", "/usr/share/librewolf/",
    "/opt/", "/nix/store/",
    "/bin/", "/sbin/", "/lib/",
    "/snap/", "/var/lib/flatpak/",
)


def _ephemeral_port_range() -> tuple[int, int]:
    """Read Linux kernel ephemeral client port range (default 32768..60999)."""
    try:
        parts = open("/proc/sys/net/ipv4/ip_local_port_range", encoding="utf-8").read().split()
        if len(parts) >= 2:
            lo, hi = int(parts[0]), int(parts[1])
            if 1024 <= lo <= hi <= 65535:
                return (lo, hi)
    except (OSError, ValueError):
        pass
    return (32768, 60999)


def _resolve_exe(pid: str) -> str:
    """Read /proc/<pid>/exe — '?' on failure (dead PID or no perm).

    Returns the kernel-provided string verbatim, INCLUDING any trailing
    `(deleted)` suffix.  The caller uses that suffix as the "binary was
    unlinked" signal — a daemon still listening AFTER its on-disk exe
    vanished is the same in-memory-payload pattern health.py flags, but
    much more alarming for a LISTENER than a generic process.
    """
    try:
        return os.readlink(f"/proc/{pid}/exe")
    except (OSError, PermissionError):
        return "?"


def _is_system_path(
    exe: str,
    mounts: dict[str, str] | None = None,
    pid: str | None = None,
    *,
    allow_user_bundle: bool = False,
) -> bool:
    """True if the exe is a live verified system binary, verified read-only
    root-owned AppImage FUSE mount binary, kernel-verified system Flatpak,
    or (in workstation mode) a verified user-space vendor bundle.
    A `(deleted)` suffix never counts."""
    if not exe or exe == "?":
        return False
    if exe.endswith("(deleted)"):
        return False
    if _pf is not None:
        if _pf.is_verified_system_or_appimage_exe(exe, mounts, pid=pid):
            return True
        if allow_user_bundle and _pf.is_verified_user_vendor_bundle_exe(exe, pid=pid):
            return True
        return False
    low = exe.lower()
    return any(low.startswith(s) for s in _SYSTEM_PATH_SUBSTRS)


def parse_listen(raw, proto):
    """Return dict of port -> (proc, proto, exe).

    Exe path comes from /proc/<pid>/exe via the `pid=N` embedded in
    ss -p's `users:(...)` tuple.  When a port has multiple listening
    PIDs (e.g. socket-activated services), we keep the first one — ss
    output is process-then-port-ordered so this is deterministic enough.
    """
    ports = {}
    lines = raw.splitlines()
    i = 1
    while i < len(lines):
        line = lines[i]
        if not line or line[0].isspace():
            i += 1
            continue
        parts = line.split()
        if parts[0] in _STATES:
            if len(parts) < 4:
                i += 1
                continue
            local = parts[3]
        else:
            if len(parts) < 3:
                i += 1
                continue
            local = parts[2]
        port = local.rsplit(":", 1)[-1]
        bind = local.rsplit(":", 1)[0].strip("[]") or "*"
        proc = "-"
        exe  = "?"
        pid  = None
        m = re.search(r'users:\(\("([^"]+)",pid=(\d+)', line)
        if m:
            proc = m.group(1)[:48]
            pid  = m.group(2)
            exe  = _resolve_exe(pid)
        if i + 1 < len(lines) and lines[i + 1][:1].isspace():
            i += 1
        if port.isdigit():
            if port not in ports:
                ports[port] = (proc, proto, exe, bind, pid)
        i += 1
    return ports


# Path-rendering budget.  The legacy row was ~35 chars wide; the new
# column adds the exe path on the right.  Truncate paths from the LEFT
# (keep the filename + parent dir) so the suspicious tail is what gets
# preserved — `…/tmp/x` tells the user more than `/tmp/dropp…` ever
# could.  Mirrors health.py:_shorten_path's reasoning.
_EXE_MAX = 32


def _shorten_exe(p: str) -> str:
    if len(p) <= _EXE_MAX:
        return p
    return "…" + p[-(_EXE_MAX - 1):]


_LOLBIN_EXACT_BINS = frozenset({
    "sh", "bash", "dash", "zsh", "ksh", "ash", "csh", "tcsh", "fish",
    "nc", "ncat", "netcat", "nc.openbsd", "nc.traditional", "socat", "cryptcat",
    "busybox", "toybox", "awk", "gawk", "mawk", "nawk", "openssl", "telnetd",
})
_LOLBIN_INTERP_RE = re.compile(r"^(?:python|pypy|perl|ruby|php|lua)[0-9.]*$")
_NODE_INLINE_FLAGS = frozenset({"-e", "--eval", "-p", "--print", "-i", "--interactive"})


def _is_loopback_or_multicast_bind(bind: str) -> bool:
    """True when `bind` is loopback (`127.*`, `::1`, `localhost`) or multicast
    (`224.0.0.0/4`, `ff00::/8`), so local dev servers (`python3 -m http.server
    --bind 127.0.0.1`, Vite `[::1]:5173`) never false-positive."""
    raw = (bind or "").strip().strip("[]")
    if "%" in raw:
        raw = raw.split("%", 1)[0]
    if not raw or raw in ("*", "0.0.0.0", "::"):
        return False
    if raw.lower() == "localhost":
        return True
    try:
        addr = ipaddress.ip_address(raw)
        return addr.is_loopback or addr.is_multicast
    except ValueError:
        return raw.startswith("127.")


def _is_wildcard_lolbin_listener(
    exe: str,
    bind: str,
    pid: str | None = None,
    *,
    cmd_tokens_override: list[str] | None = None,
) -> bool:
    """True when a shell/netcat/interpreter LOLBin binds to a wildcard or
    non-loopback address (`0.0.0.0`, `::`, `*`, or NIC IP) — classic bind-shell
    signature even when `/usr/bin/python3` or `/usr/bin/nc` is system-packaged."""
    if not exe or exe == "?" or _is_loopback_or_multicast_bind(bind):
        return False
    clean = exe[:-10] if exe.endswith(" (deleted)") else (exe[:-9] if exe.endswith("(deleted)") else exe)
    bname = os.path.basename(clean).lower()
    if bname in _LOLBIN_EXACT_BINS or _LOLBIN_INTERP_RE.fullmatch(bname):
        return True
    if bname in ("node", "nodejs", "deno", "bun"):
        tokens = cmd_tokens_override
        if tokens is None and pid is not None:
            try:
                raw_cmd = open(f"/proc/{pid}/cmdline", "rb").read()
                tokens = [t.decode("utf-8", "replace") for t in raw_cmd.split(b"\x00") if t]
            except OSError:
                tokens = []
        for tok in (tokens or [])[1:]:
            if tok in _NODE_INLINE_FLAGS or tok.startswith(("--eval=", "--print=")):
                return True
    return False


def _classify_listener_exe(
    exe: str,
    pid: str | None,
    mounts: dict[str, str],
    *,
    allow_user_bundle: bool = False,
) -> str:
    """Classify a listener's executable provenance & runtime integrity.

    Returns:
      - `"ok"`       — verified system/root-AppImage/user-vendor-bundle binary
                       with clean runtime (or `"?"` when unprivileged without sudo).
      - `"upgraded"` — `(deleted)` binary under TRUSTED_SYSTEM_PREFIXES whose
                       root-owned immutable replacement still exists on disk
                       (benign post-apt/unattended-upgrades restart needed).
      - `"bad"`      — unverified path, unlinked dropper, or runtime-hijacked
                       binary (e.g. `LD_PRELOAD`/`LD_AUDIT`/`ELECTRON_RUN_AS_NODE`).
    """
    if not exe or exe == "?":
        return "ok"
    if exe.endswith(" (deleted)") or exe.endswith("(deleted)"):
        clean_exe = exe[:-10] if exe.endswith(" (deleted)") else exe[:-9]
        if _pf is not None:
            if (
                any(clean_exe.startswith(p) for p in _pf.TRUSTED_SYSTEM_PREFIXES)
                and _pf.is_root_owned_immutable_bin(clean_exe)
            ):
                return "upgraded"
        return "bad"
    if not _is_system_path(exe, mounts, pid=pid, allow_user_bundle=allow_user_bundle):
        return "bad"
    if _pf is not None and pid is not None:
        bname = os.path.basename(exe).lower()
        cat = "browser" if bname in _pf.BROWSER_BIN_MAP else "server"
        if _pf.is_pid_runtime_hijacked(pid, exe, mounts, category=cat):
            return "bad"
    return "ok"


def collect(state_dir: str | None = None, mode: str | None = None) -> list[dict]:
    """Structured listener rows, port-ascending; [] when nothing is
    listening (or ss produced nothing).  Row fields:
        proto  "TCP" | "UDP" | "T+U" (merged, as conky shows it)
        port   int
        proc   comm (≤24) or "-"
        exe    full path readlink gave ("?" when unresolvable)
        sev    "ok" (steady) | "warn" (★ new / ↻ upgraded) | "bad" (⚠ rogue exe)
        new    bool — inside the ★ alert window
        marker " " | "★" | "↻" | "⚠"

    Side effects (exactly the original's, in the same order):
    baseline load → current-keys build → stale-keys drop → baseline
    save → warmup decision → seclog.note("rogue_listener", …).
    """
    tcp = parse_listen(run_ss(["-tl"], state_dir), "TCP")
    udp = parse_listen(run_ss(["-ul"], state_dir), "UDP")

    mounts = _pf.get_verified_appimage_mounts() if _pf else {}
    ephem_lo, ephem_hi = _ephemeral_port_range()
    telemetry_mode = (
        (_pf._normalize_telemetry_mode(mode) or _pf.get_telemetry_mode())
        if _pf else (mode or "workstation")
    )

    allow_ub = telemetry_mode == "workstation"

    def _is_suspect(exe: str, pid: str | None = None, bind: str = "") -> bool:
        return (
            _classify_listener_exe(exe, pid, mounts, allow_user_bundle=allow_ub) == "bad"
            or _is_wildcard_lolbin_listener(exe, bind, pid)
        )

    # In workstation mode, drop ephemeral UDP client UNCONN sockets
    # (32768..60999: HTTP/3 QUIC, WebRTC STUN/ICE, DNS/mDNS, notification
    # media fetches) opened by verified, runtime-clean system or root-AppImage
    # binaries (Zen, Firefox, Discord, Signal, Thunderbird, KDE helpers, etc.).
    # NEVER filtered:
    #   • Any TCP LISTEN socket (regardless of port)
    #   • Any non-ephemeral UDP port (< ephem_lo or > ephem_hi)
    #   • Any unverified, unlinked-dropper, or runtime-hijacked binary
    #   • Anything at all in `server` (raw) telemetry mode.
    if telemetry_mode == "workstation" and _pf:
        filtered_udp = {}
        for port, entry in udp.items():
            proc, proto, exe, bind, pid = entry
            p_i = int(port)
            if ephem_lo <= p_i <= ephem_hi:
                if pid is not None and exe == "?" and not os.path.exists(f"/proc/{pid}"):
                    continue
                if pid is not None and _pf.is_verified_ephemeral_udp_client(pid, exe, mounts):
                    continue
                if _classify_listener_exe(exe, pid, mounts, allow_user_bundle=allow_ub) == "upgraded":
                    continue
            filtered_udp[port] = entry
        udp = filtered_udp

    # Merge; label as T+U when the same port listens on both.  If one
    # protocol is bound by a suspect binary and the other is benign (or
    # unresolved), keep the suspect (proc, exe) so a malicious UDP
    # listener sharing a TCP port is never masked.
    merged = {}
    for port, (proc, proto, exe, bind, pid) in udp.items():
        merged[port] = [proc, proto, exe, bind, pid]
    for port, (proc, proto, exe, bind, pid) in tcp.items():
        if port in merged:
            u_proc, _u_proto, u_exe, u_bind, u_pid = merged[port]
            if _is_suspect(u_exe, u_pid, u_bind) and not _is_suspect(exe, pid, bind):
                merged[port] = [u_proc, "T+U", u_exe, u_bind, u_pid]
            else:
                merged[port] = [proc, "T+U", exe, bind, pid]
        else:
            merged[port] = [proc, proto, exe, bind, pid]

    if not merged:
        return []

    # ── First-seen / new-port detection ────────────────────────────────
    now = time.time()
    state_file = _state_file(state_dir)

    # Load (or initialise) the baseline.  We key on (proto, port, proc) so
    # that a different process taking over the same port DOES alert — a
    # legit handover (e.g., `systemd-resolved` → `unbound` on :53) is a
    # real change worth surfacing.
    try:
        with open(state_file) as f:
            state = json.load(f)
        baseline_set_at = float(state.get("baseline_set_at", now))
        seen = dict(state.get("ports", {}))   # key → first_seen_epoch
    except Exception:
        baseline_set_at = now
        seen = {}

    # Build the current key set; record first-seen timestamps for anything
    # we don't already know about.
    current_keys = {}
    for port, (proc, proto, _exe, _bind, _pid) in merged.items():
        key = f"{proto}:{port}:{proc}"
        current_keys[key] = (proto, port, proc)
        if key not in seen:
            seen[key] = now

    # Drop entries that no longer appear (port closed) — keeps the state
    # file bounded.  Closed ports re-opening = new ★, which is the desired
    # behaviour: a service flapping is itself worth noticing.
    seen = {k: v for k, v in seen.items() if k in current_keys}

    # Persist the (possibly updated) state.  Mode-0600; tmp+rename so a
    # mid-write kill (poller 45 s timeout) can't truncate the live file
    # and force a full 60 s baseline re-warmup next tick.
    tmp = f"{state_file}.tmp.{os.getpid()}"
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump({"baseline_set_at": baseline_set_at, "ports": seen}, f)
        os.replace(tmp, state_file)
    except OSError:
        try:
            os.unlink(tmp)
        except OSError:
            pass

    # Decide which ports get the ★ / yellow treatment.  During warmup we
    # treat every port as "in the baseline" regardless of first_seen, so a
    # Plasma session start doesn't paint half the listenports panel yellow.
    warmup_active = (now - baseline_set_at) < WARMUP_SECONDS

    # Suspect listeners (bound by a non-system / deleted binary) collected
    # during the render pass, logged once to the security event log below.
    _suspect_listeners: list[dict] = []

    rows: list[dict] = []
    pf_cache: dict[int, dict] = {}
    # Render order — sorted numerically by port so the column reads cleanly.
    for port, (proc, proto, exe, bind, pid) in sorted(merged.items(), key=lambda x: int(x[0])):
        key = f"{proto}:{port}:{proc}"
        age = now - seen.get(key, now)
        is_new = (not warmup_active) and (age < NEW_HIGHLIGHT_SECONDS) \
                 and (seen.get(key, baseline_set_at) > baseline_set_at)

        exe_deleted = exe.endswith("(deleted)")
        exe_cls = _classify_listener_exe(exe, pid, mounts, allow_user_bundle=allow_ub)
        lolbin_exposed = _is_wildcard_lolbin_listener(exe, bind, pid)
        id_chk = _pf.verify_process_identity(pid, proc, mounts) if (_pf and pid) else {"ok": True}
        id_spoofed = not id_chk.get("ok", True)
        exe_suspect = (exe_cls == "bad") or id_spoofed or lolbin_exposed
        proc_disp = proc
        if id_spoofed:
            badge_s = id_chk.get("badge") or "[SPOOF!]"
            actual_b = id_chk.get("actual_base") or "?"
            proc_disp = (
                f"{badge_s}{proc}←{actual_b}"
                if actual_b.lower() != proc.lower()
                else f"{badge_s}{proc}"
            )
        if exe_suspect:
            _suspect_listeners.append({"proto": proto, "port": port,
                                       "proc": proc_disp, "exe": exe,
                                       "bind": bind,
                                       "deleted": exe_deleted,
                                       "spoofed": id_spoofed,
                                       "exposed_lolbin": lolbin_exposed})
        extra_l = [f"bind: {bind}:{port} ({proto})" + (f"  pid={pid}" if pid else "")]
        if id_spoofed and id_chk.get("reason"):
            extra_l.append(f"identity: {id_chk['reason']}")
        if lolbin_exposed:
            extra_l.append("anomaly: exposed shell/interpreter listener on non-loopback address")
        if exe_suspect:
            marker, sev = ("★" if is_new else "⚠"), "bad"
        elif exe_cls == "upgraded":
            marker, sev = "↻", "warn"
            extra_l.append("note: upgraded system binary on disk — restart service/app")
        elif is_new:
            marker, sev = "★", "warn"
        else:
            marker, sev = " ", "ok"
        meta = _pf.describe_pid(pid, pf_cache) if (_pf and pid) else {}
        if exe and exe != "?" and not meta.get("exe"):
            meta["exe"] = exe
        detail_s = _pf.format_detail(meta, extra_l) if _pf else extra_l[0]
        cmd_s = f"sudo ss -tulpn 'sport = :{port}'"
        rows.append({"proto": proto, "port": int(port), "proc": proc_disp,
                     "exe": exe, "bind": bind, "sev": sev, "new": is_new,
                     "marker": marker, "detail": detail_s, "cmd": cmd_s})

    # ── Security event log: record listeners bound by a non-packaged or
    # unlinked ("(deleted)") binary — a classic dropped-implant signature.
    # Best-effort; a logging hiccup must never break the panel.
    try:
        import seclog
        if _suspect_listeners:
            n = len(_suspect_listeners)
            seclog.note("rogue_listener", "bad",
                        f"{n} listener(s) bound by non-system/deleted binary",
                        {"listeners": _suspect_listeners[:20]})
        else:
            seclog.note("rogue_listener", "ok", "all listeners system-packaged")
    except Exception:
        pass

    return rows


def _ce(val: object) -> str:
    if _pf is not None and hasattr(_pf, "conky_escape"):
        return _pf.conky_escape(val)
    s = str(val if val is not None else "").replace("\r", " ").replace("\n", " ").replace("\x00", "")
    return "".join(c if c.isprintable() else "?" for c in s).replace("$", "$$").replace("#", "\\#")


def render_conky(rows: list[dict]) -> str:
    """Rebuild the exact conky markup.  (Conky's ${color} resets to the
    section default — no nested-colour stack — so each row carries
    exactly one leading colour bracket, as before the split.)"""
    if not rows:
        return "  none"
    lines: list[str] = []
    for r in rows:
        exe_short = _ce(_shorten_exe(r["exe"]))
        mk = _ce(r["marker"])
        pr = _ce(f"{r['proto']:<3}")
        pt = _ce(f"{r['port']:<5}")
        pc = _ce(f"{r['proc']:<16}")
        if r["sev"] == "bad":
            lines.append(f"${{color5}} {mk} {pr}  :{pt}  {pc}  {exe_short}${{color}}")
        elif r["sev"] == "warn":
            # ★ + colour3 (yellow) override the section's default (green).
            lines.append(f"${{color3}} {mk} {pr}  :{pt}  {pc}${{color}} {exe_short}")
        else:
            lines.append(f"   {pr}  :{pt}  {pc} {exe_short}")
    return "\n".join(lines)


def main() -> int:
    print(render_conky(collect()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

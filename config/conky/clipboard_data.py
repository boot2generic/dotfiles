#!/usr/bin/env python3
"""
Clipboard auto-clear readout — data-layer split (2026-09).

This is the Python implementation of the former clipboard-status.sh.
conky still invokes the .sh (see config/conky/clipboard-status.sh), which
is now a one-line wrapper that execs this file, so the i3/X11 CLI output
is byte-identical to the pre-split shell script.  The Plasma
security-panel aggregator (securitypanel_data.py) imports collect()
directly for its clipboard section.

Three states (exactly as the shell documented them):
   • Wayland + watcher running → ok    "● auto-clear active (wipes Ns…)"
   • Wayland + watcher absent   → bad   "⚠ auto-clear OFFLINE …"  (alert)
   • X11 / i3                    → dim   "n/a (X11 session)"  — the watcher
                                       is Wayland-only, so not an error.

The timeout is resolved exactly like the watcher resolves it
(env var → environment.d file → 30) so the displayed value always
matches what the watcher actually uses.  There are no state/cache files
(this helper is pure: env + a pgrep), so there is no state_dir to
parameterise — the "cache dirs" requirement simply doesn't apply here.
"""
import os, re, subprocess

# Match the WATCHER specifically (the `wl-paste --watch …` process), NOT
# `clipboard-autoclear.sh --arm`: a detached clear-timer subshell carries
# that latter argv while it sleeps, so it would falsely read "active" for
# up to <timeout>s after a copy even if the real watcher had died.
# (Same pattern string the shell used — keep it identical.)
_WATCHER_PATTERN = r"wl-paste --watch.*clipboard-autoclear"


def _resolve_timeout() -> str:
    """Resolve the auto-clear timeout exactly like the shell did:
    CLIPBOARD_CLEAR_TIMEOUT env → last `CLIPBOARD_CLEAR_TIMEOUT=` value in
    ~/.config/environment.d/clipboard-autoclear.conf → 30.  Returns a
    string (the shell never guaranteed numeric; it printed whatever it
    found verbatim)."""
    timeout = os.environ.get("CLIPBOARD_CLEAR_TIMEOUT", "")
    if not timeout:
        envf = os.path.join(os.path.expanduser("~"), ".config",
                            "environment.d", "clipboard-autoclear.conf")
        if os.access(envf, os.R_OK):
            val = ""
            try:
                with open(envf) as f:
                    for ln in f:
                        m = re.match(r"^\s*CLIPBOARD_CLEAR_TIMEOUT=(.*)$", ln)
                        if m:
                            val = m.group(1)
            except OSError:
                pass
            timeout = val
    if not timeout:
        timeout = "30"
    return timeout


def _watcher_running() -> bool:
    """True if the wl-paste --watch … clipboard-autoclear process is up.
    Mirrors the shell's `if pgrep -f <pattern>`: pgrep exits 0 on a
    match, 1 on none (2 on error)."""
    try:
        rc = subprocess.run(
            ["pgrep", "-f", _WATCHER_PATTERN],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            timeout=5,
        ).returncode
    except (OSError, subprocess.SubprocessError):
        rc = 1
    return rc == 0


def _run_out(argv) -> str:
    """Run argv, return stdout ("" on any error/timeout).  Never raises."""
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=5)
        return r.stdout or ""
    except (OSError, subprocess.SubprocessError):
        return ""


def _run_ok(argv) -> bool:
    """Run argv, return True iff exit code 0.  Never raises."""
    try:
        return subprocess.run(
            argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            timeout=5,
        ).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _session_is_wayland() -> bool:
    """True if the LIVE user session is Wayland.

    The poller runs as a systemd USER service started at boot, whose
    environment carries neither WAYLAND_DISPLAY nor XDG_SESSION_TYPE
    (verified: only DOTFILES_REPO).  So our own env is NOT trustworthy —
    at boot it looks X11 even on a Wayland box.  Probe the running
    system instead, env vars only as the fast path for CLI / lose runs.
    Any one of these means "a Wayland session is live for this user":
      1. env fast path   — WAYLAND_DISPLAY set / XDG_SESSION_TYPE=wayland
      2. loginctl        — a session of this uid has Type=wayland
                          (authoritative, works without root for our own
                          sessions)
      3. compositor      — a kwin_wayland process is running
      4. socket          — wayland-* exists in $XDG_RUNTIME_DIR
    """
    if os.environ.get("WAYLAND_DISPLAY") \
            or os.environ.get("XDG_SESSION_TYPE") == "wayland":
        return True
    uid = str(os.getuid())
    for ln in _run_out(["loginctl", "list-sessions", "--no-legend"]).splitlines():
        parts = ln.split()
        if len(parts) >= 2 and parts[1] == uid:
            t = _run_out(["loginctl", "show-session", parts[0],
                          "-p", "Type", "--value"]).strip()
            if t == "wayland":
                return True
    if _run_ok(["pgrep", "-x", "kwin_wayland"]):
        return True
    rtd = os.environ.get("XDG_RUNTIME_DIR", "")
    if rtd and os.path.isdir(rtd):
        try:
            if any(n.startswith("wayland-")
                   for n in os.listdir(rtd)):
                return True
        except OSError:
            pass
    return False


def collect() -> dict:
    """Return the clipboard state.  Contract JSON fields: `sev`
    (ok|warn|bad|dim) and `text` (a plain human summary — NOT conky
    markup).  Renderer-internal `_timeout` / `_x11` / `_watcher` are kept
    for render_conky() and stripped from the JSON by the aggregator."""
    timeout = _resolve_timeout()
    # Live session probe, not our own env — the poller service env is
    # bare at boot (see _session_is_wayland docstring).
    x11 = not _session_is_wayland()
    watcher = _watcher_running()
    if x11:
        sev, text = "dim", "  auto-clear  n/a (X11 session)"
    elif watcher:
        sev, text = "ok", f"  ● auto-clear active (wipes {timeout}s after copy)"
    else:
        sev, text = "bad", "  ⚠ auto-clear OFFLINE — clipboard is NOT clearing"
    return {"sev": sev, "text": text,
            "_timeout": timeout, "_x11": x11, "_watcher": watcher}


def _ce(val: object) -> str:
    s = str(val if val is not None else "").replace("\r", " ").replace("\n", " ").replace("\x00", "")
    return "".join(c if c.isprintable() else "?" for c in s).replace("$", "$$").replace("#", "\\#")


def render_conky(data: dict) -> str:
    """Rebuild the EXACT conky markup the old clipboard-status.sh printed
    (sans the trailing newline — main() adds it, matching the shell's
    printf '\\n')."""
    if data["_x11"]:
        return "${color4}  auto-clear  n/a (X11 session)${color}"
    if data["_watcher"]:
        return (f"${{color2}}  ● auto-clear active${{color}}  "
                f"${{color4}}wipes {_ce(data['_timeout'])}s after copy${{color}}")
    return "${color5}  ⚠ auto-clear OFFLINE — clipboard is NOT clearing${color}"


def main() -> int:
    print(render_conky(collect()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

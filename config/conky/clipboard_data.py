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
        ).returncode
    except (OSError, subprocess.SubprocessError):
        rc = 1
    return rc == 0


def collect() -> dict:
    """Return the clipboard state.  Contract JSON fields: `sev`
    (ok|warn|bad|dim) and `text` (a plain human summary — NOT conky
    markup).  Renderer-internal `_timeout` / `_x11` / `_watcher` are kept
    for render_conky() and stripped from the JSON by the aggregator."""
    timeout = _resolve_timeout()
    x11 = (os.environ.get("XDG_SESSION_TYPE", "") != "wayland"
           and not os.environ.get("WAYLAND_DISPLAY", ""))
    watcher = _watcher_running()
    if x11:
        sev, text = "dim", "auto-clear  n/a (X11 session)"
    elif watcher:
        sev, text = "ok", f"auto-clear active (wipes {timeout}s after copy)"
    else:
        sev, text = "bad", "auto-clear OFFLINE — clipboard is NOT clearing"
    return {"sev": sev, "text": text,
            "_timeout": timeout, "_x11": x11, "_watcher": watcher}


def render_conky(data: dict) -> str:
    """Rebuild the EXACT conky markup the old clipboard-status.sh printed
    (sans the trailing newline — main() adds it, matching the shell's
    printf '\\n')."""
    if data["_x11"]:
        return "${color4}  auto-clear  n/a (X11 session)${color}"
    if data["_watcher"]:
        return (f"${{color2}}  ● auto-clear active${{color}}  "
                f"${{color4}}wipes {data['_timeout']}s after copy${{color}}")
    return "${color5}  ⚠ auto-clear OFFLINE — clipboard is NOT clearing${color}"


def main() -> int:
    print(render_conky(collect()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/bin/sh
# clipboard-autoclear.sh — wipe the Wayland clipboard a few seconds after
# the last copy, so passwords / tokens / anything sensitive don't linger.
#
# WHY THIS EXISTS
# ---------------
# Plasma ships Klipper (the system-tray "Clipboard" applet).  With CopyQ
# ALSO running, two managers fight to own the Wayland clipboard selection
# and the loser re-serves its stale cached value — that's the "fake
# paste" bug.  local_setup.sh neuters Klipper (KeepClipboardContents=
# false, MaxClipItems=1) so it keeps no scrollback history to serve a
# stale value from, leaving CopyQ as the effective manager.
#
# NOTE on clearing: KWin/Klipper RESTORE the last value whenever the
# clipboard is *released* (goes empty) — the "onlyReplaceEmpty" behavior,
# which klipperrc's PreventEmptyClipboard=false does NOT reliably disable.
# So this watcher clears by OVERWRITING with an empty offer rather than
# releasing the selection (see the --arm branch); that's what actually
# makes the wipe stick.
#
# This watcher is the auto-clear half: real copy/paste works normally,
# then the clipboard self-wipes CLIPBOARD_CLEAR_TIMEOUT seconds after the
# most recent copy.  Mirrors KeePassXC's ClearClipboardTimeout, applied
# to ALL clipboard content rather than just password-manager fills.
#
# Wayland-only (uses wl-clipboard).  Autostarted from
# ~/.config/autostart/clipboard-autoclear.desktop with OnlyShowIn=KDE, so
# the X11/i3 fallback path never runs it.
set -eu

# Resolve the clear timeout (seconds).  Prefer the inherited env var
# (set session-wide via ~/.config/environment.d/clipboard-autoclear.conf),
# fall back to reading that file directly (covers manual launches outside
# the systemd user session), then to 30.  clipboard-status.sh resolves it
# the same way so the conky readout always matches what the watcher uses.
TIMEOUT="${CLIPBOARD_CLEAR_TIMEOUT:-}"
if [ -z "$TIMEOUT" ]; then
    _envf="${HOME}/.config/environment.d/clipboard-autoclear.conf"
    [ -r "$_envf" ] && TIMEOUT=$(sed -n 's/^[[:space:]]*CLIPBOARD_CLEAR_TIMEOUT=//p' "$_envf" | tail -1)
fi
[ -n "$TIMEOUT" ] || TIMEOUT=30
if [ -n "${XDG_RUNTIME_DIR:-}" ] && [ -d "${XDG_RUNTIME_DIR}" ]; then
    _rt_dir="${XDG_RUNTIME_DIR}/dotfiles"
else
    _rt_dir="${XDG_STATE_HOME:-${HOME}/.local/state}/dotfiles"
fi
( umask 077 && mkdir -p "$_rt_dir" ) 2>/dev/null || true
TOKENFILE="${_rt_dir}/clipboard-autoclear.token"
LOCKFILE="${_rt_dir}/clipboard-autoclear.lock"
LEGACY_PIDFILE="${_rt_dir}/clipboard-autoclear.timer"

# --arm: invoked by `wl-paste --watch` on every clipboard change, with the
# new clipboard contents on stdin.  Read at most 1 byte so 50 MB screenshots
# never bloat shell RAM and newline/NUL payloads still arm cleanly.  Uses a
# monotonic token file instead of `kill $(cat pidfile)` so recycled PIDs can
# never be hit with a stray SIGTERM.
if [ "${1:-}" = "--arm" ]; then
    first_byte="$(dd bs=1 count=1 2>/dev/null | wc -c | tr -d ' ')"
    cat >/dev/null 2>&1 || true
    # Empty content means either nothing useful or our own clear firing —
    # don't re-arm, or we'd loop forever clearing an already-empty board.
    [ "${first_byte:-0}" -eq 0 ] && exit 0

    token="$$.$(date +%s%N 2>/dev/null || date +%s)"
    (
        umask 077
        tmp="${TOKENFILE}.tmp.$$"
        printf '%s\n' "$token" > "$tmp" && mv -f "$tmp" "$TOKENFILE"
    )
    # Detached timer: wait, verify we are still the latest copy token, then
    # wipe Klipper's in-memory history BEFORE overwriting Wayland clipboard
    # with an empty offer so copied secrets never linger in Klipper's popup.
    (
        sleep "$TIMEOUT"
        [ "$(cat "$TOKENFILE" 2>/dev/null || true)" = "$token" ] || exit 0
        rm -f "$TOKENFILE" 2>/dev/null || true
        if command -v qdbus6 >/dev/null 2>&1; then
            qdbus6 org.kde.klipper /klipper org.kde.klipper.klipper.clearClipboardHistory >/dev/null 2>&1 || true
        elif command -v dbus-send >/dev/null 2>&1; then
            dbus-send --session --type=method_call --dest=org.kde.klipper /klipper org.kde.klipper.klipper.clearClipboardHistory >/dev/null 2>&1 || true
        fi
        printf '' | wl-copy 2>/dev/null || true
    ) >/dev/null 2>&1 9>&- &
    exit 0
fi

# Main entry (from autostart): Wayland-only, single-instance lock, then watch.
# --watch only follows the regular clipboard, NOT the PRIMARY selection,
# so middle-click select-paste is left untouched.
[ -n "${WAYLAND_DISPLAY:-}" ] || exit 0
if ! command -v wl-paste >/dev/null 2>&1; then
    echo "clipboard-autoclear: wl-paste not found (not a Wayland session?)" >&2
    exit 1
fi
rm -f "$LEGACY_PIDFILE" 2>/dev/null || true
if command -v flock >/dev/null 2>&1; then
    exec 9>"$LOCKFILE"
    flock -n 9 || exit 0
fi
exec wl-paste --watch "$0" --arm

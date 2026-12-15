#!/usr/bin/env bash
# config/plasma/apply-theme.sh
#
# Idempotent.  Applies, to the running Plasma session:
#   1. 100% scale on every connected output (override Plasma's auto-DPI),
#   2. CyberpunkCyan color scheme + breeze-dark look-and-feel,
#   3. Deployed wallpaper PNG,
#   4. Force-written [WM] cyan-accent kdeglobals keys (must run AFTER
#      lookandfeel — see comment in that block),
#   5. Thin (PANEL_HEIGHT) autohide panel + always-visible battery widget,
#   6. KWin live-reconfigure (so [Desktops] Number=4 takes effect),
#   7. Live D-Bus push of every global shortcut binding via
#      `org.kde.KGlobalAccel.setShortcut` (flag=4 NoAutoloading) —
#      replaces the old `kquitapp6 kglobalaccel && kstart6 kglobalaccel`
#      approach, which CANNOT work on Plasma 6 Wayland: kglobalaccel
#      lives inside kwin_wayland there, with no separate daemon to
#      restart.  Pre-clears the three plasmashell/emojier defaults that
#      would otherwise win kglobalaccel's conflict resolver (Meta+1..4
#      task-manager entries, Meta+Q manage activities, Meta+. emojier
#      _launch).
#
# No-ops on a tty / before plasmashell starts.
#
# Run automatically by local_setup.sh deploy_phase (on --desktop=plasma)
# and listed in ~/.config/autostart/cyberpunk-theme.desktop so first
# plasma login picks it up after install.  Safe to run by hand anytime.
#
# Why a script and not a static plasma-org.kde.plasma.desktop-appletsrc:
# that file has runtime UUIDs and plasmoid version pins that vary
# between Plasma point releases and per-machine.  plasma-apply-* (for
# theme bits), `qdbus6 org.kde.plasmashell /PlasmaShell evaluateScript`
# (for panel geometry), and `dbus-send` to `org.kde.kglobalaccel` (for
# hotkeys) are the supported, version-stable surfaces.

set -u

DO_RECONFIGURE=0
for _arg in "$@"; do
    case "$_arg" in
        --reconfigure) DO_RECONFIGURE=1 ;;
    esac
done

# Directory this script lives in — used to locate the bundled custom
# desktop theme (desktoptheme/cyberpunk-glass/) next to it, whether run
# from the repo (config/plasma/) or the deployed copy (~/.config/plasma/).
_SELF_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"

WALLPAPER="${HOME}/.config/wallpaper/wallpaper.png"
SCHEME="CyberpunkCyan"
DESKTOP_THEME="${DESKTOP_THEME:-cyberpunk-glass}"   # frosted-glass panel; falls back to breeze-dark if files missing
PANEL_HEIGHT="${PANEL_HEIGHT:-36}"           # px; slim dock — contents scale to fit (clock font tracks this)
PANEL_HIDING="${PANEL_HIDING:-none}"         # autohide|none|dodgewindows|windowsbelow — none = always-visible floating dock
PANEL_FLOATING="${PANEL_FLOATING:-true}"     # true = floating pill style (Plasma 6 feature)
PANEL_OPACITY="${PANEL_OPACITY:-2}"          # PanelView opacity enum: 0=adaptive 1=opaque 2=translucent
DEFAULT_SCALE="${DEFAULT_SCALE:-1}"          # 100% = 1, 125% = 1.25, …

# ── Env-var whitelist ──────────────────────────────────────────────
# PANEL_HEIGHT and PANEL_HIDING flow into a JS heredoc later that's
# evaluated by `qdbus6 … evaluateScript` inside plasmashell.  The user
# can only override these via env vars they control, so the realistic
# threat is "I typo'd `PANEL_HIDING='";dangerous();//'` and plasmashell
# now runs arbitrary JS in MY session" — low impact, but defense in
# depth costs ~5 lines.  Refuse anything outside the documented set;
# the documented values are the only ones Plasma's Panel API accepts.
case "$PANEL_HIDING" in
    autohide|none|dodgewindows|windowsbelow) : ;;
    *)
        echo "[!]  PANEL_HIDING='$PANEL_HIDING' invalid — must be one of:" >&2
        echo "     autohide | none | dodgewindows | windowsbelow" >&2
        exit 2
        ;;
esac
if [[ ! "$PANEL_HEIGHT" =~ ^[0-9]{1,3}$ ]] || (( PANEL_HEIGHT < 16 || PANEL_HEIGHT > 200 )); then
    echo "[!]  PANEL_HEIGHT='$PANEL_HEIGHT' invalid — need an integer 16..200 px" >&2
    exit 2
fi
case "$PANEL_FLOATING" in
    true|false) : ;;
    *)
        echo "[!]  PANEL_FLOATING='$PANEL_FLOATING' invalid — must be true or false" >&2
        exit 2
        ;;
esac
case "$PANEL_OPACITY" in
    0|1|2) : ;;
    *)
        echo "[!]  PANEL_OPACITY='$PANEL_OPACITY' invalid — must be 0 (adaptive), 1 (opaque), or 2 (translucent)" >&2
        exit 2
        ;;
esac

# Plasma uses the native org.dotfiles.securitypanel widget (not Conky).
# Kill any stray Conky window (e.g. from KDE fallback session restore) at login.
pkill -u "${UID:-$(id -u)}" -x conky 2>/dev/null || true
# DEFAULT_SCALE: kscreen-doctor accepts decimal scale factors; same
# defence-in-depth rationale — it flows into `kscreen-doctor "output.X.scale.$DEFAULT_SCALE"`
# which is argv only (no shell), but spurious values would just fail.
if [[ ! "$DEFAULT_SCALE" =~ ^[0-9]+(\.[0-9]+)?$ ]]; then
    echo "[!]  DEFAULT_SCALE='$DEFAULT_SCALE' invalid — need a decimal like 1, 1.25, 1.5" >&2
    exit 2
fi

have() { command -v "$1" >/dev/null 2>&1; }

# Auto-apply Steam `-cef-disable-gpu` wrapper/desktop override on NVIDIA + Wayland
# (also catches Steam installed after `local_setup.sh deploy` or on Generic-OS ISOs).
if [[ -x "${_SELF_DIR}/configure-steam-wayland.sh" ]]; then
    "${_SELF_DIR}/configure-steam-wayland.sh" --quiet 2>/dev/null || true
fi

# ───────────────────────────────────────────────────────────────────
# Helper: detect that a KWin session is alive.
#
# Defined here (early) because the D8 mismatch block below the scale
# loop calls it.  See the comment block above the second use further
# down for the full rationale — `pgrep -x kwin_wayland` alone is
# fragile on Trixie where `kwin_wayland_wrapper` truncates to
# `kwin_wayland_wr` in /proc/comm and so does NOT match `pgrep -x`.
# Probing the org.kde.KWin D-Bus name is authoritative.
# ───────────────────────────────────────────────────────────────────
_kwin_running() {
    if have dbus-send; then
        dbus-send --session --print-reply --dest=org.freedesktop.DBus \
            /org/freedesktop/DBus org.freedesktop.DBus.NameHasOwner \
            string:org.kde.KWin 2>/dev/null | grep -q 'boolean true' \
            && return 0
    fi
    pgrep -x kwin_wayland >/dev/null 2>&1 && return 0
    pgrep -x kwin_x11      >/dev/null 2>&1 && return 0
    return 1
}

# ───────────────────────────────────────────────────────────────────
# Helper: detect whether the user already configured a custom wallpaper
# (such as org.kde.slideshow or a custom Image=) in Plasma's appletsrc.
# Used to protect existing machines (and slideshows!) from being reset
# by either plasma-apply-lookandfeel or plasma-apply-wallpaperimage.
# ───────────────────────────────────────────────────────────────────
_user_has_custom_wallpaper() {
    local appletsrc="${HOME}/.config/plasma-org.kde.plasma.desktop-appletsrc"
    [[ -f "$appletsrc" ]] || return 1
    if have python3; then
        APPLET_RC="$appletsrc" DEFAULT_WP="$WALLPAPER" python3 - <<'PYEOF'
import os, re, sys
path = os.environ["APPLET_RC"]
default_wp = os.environ.get("DEFAULT_WP", "")
try:
    lines = open(path, encoding="utf-8", errors="ignore").read().splitlines()
except OSError:
    sys.exit(1)

section = ""
# Track containment plugins so we only inspect desktop containments (folder/desktop)
# or any Wallpaper subsection.
cont_plugin = {}
cont_wp = {}
for raw in lines:
    s = raw.strip()
    if s.startswith("["):
        section = s
        if "[Wallpaper][org.kde.slideshow]" in s:
            sys.exit(0)
        continue
    m = re.match(r"^\[Containments\]\[(\d+)\]$", section)
    if m and "=" in s:
        cid = m.group(1)
        k, v = s.split("=", 1)
        if k == "plugin":
            cont_plugin[cid] = v
        elif k == "wallpaperplugin":
            cont_wp[cid] = v
    elif "[Wallpaper][org.kde.image][General]" in section and s.startswith("Image="):
        img = s.split("=", 1)[1].strip()
        img_clean = img[7:] if img.startswith("file://") else img
        if not img_clean:
            continue
        if img_clean.startswith("/usr/share/wallpapers/Next"):
            continue
        if img_clean.startswith("/etc/skel/"):
            continue
        if default_wp and img_clean == default_wp:
            continue
        # Any other explicit user image path → custom wallpaper
        sys.exit(0)

for cid, wp in cont_wp.items():
    plug = cont_plugin.get(cid, "")
    if plug in ("org.kde.plasma.folder", "org.kde.desktopcontainment") and wp and wp != "org.kde.image":
        sys.exit(0)
sys.exit(1)
PYEOF
        return $?
    fi
    grep -q 'wallpaperplugin=org\.kde\.slideshow' "$appletsrc" 2>/dev/null && return 0
    grep -q '\[Wallpaper\]\[org\.kde\.slideshow\]' "$appletsrc" 2>/dev/null && return 0
    return 1
}

# ───────────────────────────────────────────────────────────────────
# Display scaling — one-shot default scale on virgin setups only.
#
# Preserves any existing multi-monitor / per-monitor KScreen layout
# (e.g. 2x 1440p@240Hz + 1x 4K OLED@144Hz with custom per-monitor
# scaling) so logins never trigger redundant DSC modesets or flicker.
# Override explicitly with FORCE_DEFAULT_SCALE=1 if desired.
# ───────────────────────────────────────────────────────────────────
SCALE_MARKER="${HOME}/.local/state/dotfiles/scale-managed"
if have kscreen-doctor; then
    if [[ "${FORCE_DEFAULT_SCALE:-0}" != "1" ]] \
       && { [[ -e "$SCALE_MARKER" ]] \
            || [[ -e "${HOME}/.local/state/dotfiles/display-preserved" ]] \
            || [[ -f "${HOME}/.config/dotfiles-local/keep-display-settings" ]] \
            || [[ -s "${HOME}/.config/kwinoutputconfig.json" ]] \
            || { [[ -d "${HOME}/.local/share/kscreen" ]] \
                 && [[ -n "$(ls -A "${HOME}/.local/share/kscreen" 2>/dev/null)" ]]; }; }; then
        if [[ ! -e "$SCALE_MARKER" ]]; then
            mkdir -p "$(dirname "$SCALE_MARKER")"
            : > "$SCALE_MARKER"
        fi
        echo "[*]  display scaling already managed / KScreen config present — leaving monitor config untouched"
    else
        # Batch only outputs whose current scale differs into ONE atomic
        # kscreen-doctor call (avoids N sequential DRM modesets).
        scale_args=()
        if have python3; then
            mapfile -t scale_args < <(kscreen-doctor -j 2>/dev/null | python3 -c '
import json, sys
want = float(sys.argv[1])
want_str = sys.argv[1]
try:
    d = json.load(sys.stdin)
except Exception:
    sys.exit(0)
for o in d.get("outputs", []):
    if not o.get("connected"):
        continue
    name = o.get("name")
    cur = o.get("scale", 1)
    try:
        if name and abs(float(cur) - want) > 1e-3:
            print(f"output.{name}.scale.{want_str}")
    except (TypeError, ValueError):
        pass
' "$DEFAULT_SCALE" 2>/dev/null)
        elif have jq; then
            mapfile -t scale_args < <(kscreen-doctor -j 2>/dev/null \
                | jq -r --arg s "$DEFAULT_SCALE" '.outputs[] | select(.connected==true and ((.scale // 1) != ($s | tonumber))) | "output.\(.name).scale.\($s)"' 2>/dev/null)
        fi
        if (( ${#scale_args[@]} > 0 )); then
            if kscreen-doctor "${scale_args[@]}" >/dev/null 2>&1; then
                mkdir -p "$(dirname "$SCALE_MARKER")"
                : > "$SCALE_MARKER"
                echo "[ok] scale ${DEFAULT_SCALE}× applied atomically (${scale_args[*]})"
            else
                echo "[!]  kscreen-doctor failed to set scale (${scale_args[*]})"
            fi
        else
            mkdir -p "$(dirname "$SCALE_MARKER")"
            : > "$SCALE_MARKER"
            echo "[ok] all connected outputs already at scale ${DEFAULT_SCALE}×"
        fi
    fi
fi

# ───────────────────────────────────────────────────────────────────
# Per-monitor refresh + VRR + HDR baseline (D3 / D7).
#
# Why this is split out into a helper and NOT inline like the scale
# loop above: scale is one knob applied uniformly (every output to
# DEFAULT_SCALE), but refresh / VRR / HDR are per-output and per-
# machine.  The desktop wants 240 Hz on monitor #1 and 144 Hz on
# #2/#3; the T14 has only an internal panel.  Baking the names DP-1/
# DP-2 / eDP-1 into the repo would be wrong everywhere except one
# specific machine.
#
# kscreen-baseline.py reads ~/.config/dotfiles/kscreen-baseline.json
# (NOT in the repo — per-machine state; user generates it once with
# `kscreen-baseline.py --snapshot` after configuring monitors in
# System Settings).  If the file is missing the script is a silent
# no-op, so a fresh install doesn't break.
#
# Failure here MUST NOT abort apply-theme.sh: a monitor unplugged at
# login time is normal (laptop undocked), and the rest of the theme
# still needs to apply.  The `|| true` enforces that — the script's
# own per-output error handling already only warns on failure.
# ───────────────────────────────────────────────────────────────────
KSCREEN_BASELINE="${HOME}/.config/plasma/kscreen-baseline.py"
if [[ -x "$KSCREEN_BASELINE" ]] && have python3 && have kscreen-doctor; then
    if [[ ! -f "${HOME}/.config/dotfiles-local/keep-display-settings" ]]; then
        if [[ -e "${HOME}/.local/state/dotfiles/display-autoconfig-armed" ]] \
           && [[ ! -e "${HOME}/.local/state/dotfiles/display-preserved" ]]; then
            python3 "$KSCREEN_BASELINE" --autoconfigure --if-unconfigured || true
        fi
        python3 "$KSCREEN_BASELINE" apply || true
    fi
fi

# ───────────────────────────────────────────────────────────────────
# D8: "KWin only sees one monitor after a driver bump" detection.
#
# Failure mode: after `nvidia-dkms` reinstall + reboot, KWin
# occasionally initializes with only one of the 3080 Ti's three
# outputs visible (kernel modesetting handed it one connector by the
# time the compositor started polling).  Detect by comparing
# currently-connected outputs against the baseline's expected count.
#
# We deliberately do NOT auto-restart kwin_wayland — that would close
# every open window in the session.  A `qdbus6 reconfigure` ping is
# the strongest non-destructive nudge available.  If that doesn't
# bring the monitors back, the user is told to restart SDDM or
# reseat cables.
#
# Cross-machine safety: the baseline records /etc/machine-id at
# snapshot time.  We only flag a mismatch if BOTH match — otherwise
# the user copied a baseline between boxes (e.g. via Syncthing) and
# any count delta is expected.
#
# jq fallback: same sed pattern apply-theme.sh already uses around
# the scale block; the helper script itself uses Python's json so
# the JSON parsing here is only for the count.
# ───────────────────────────────────────────────────────────────────
BASELINE_JSON="${HOME}/.config/dotfiles/kscreen-baseline.json"
if [[ -f "$BASELINE_JSON" ]] && have kscreen-doctor; then
    # Expected output count + baseline machine-id (parsed without
    # jq: the schema is simple and python3 is already a dep above).
    _baseline_meta="$(python3 -c '
import json, sys
try:
    d = json.load(open("'"$BASELINE_JSON"'"))
    print(len(d.get("outputs", {})))
    print(d.get("machine_id", ""))
except Exception:
    pass
' 2>/dev/null)"
    expected_outputs="$(echo "$_baseline_meta" | sed -n 1p)"
    baseline_mid="$(echo "$_baseline_meta" | sed -n 2p)"
    current_mid="$(cat /etc/machine-id 2>/dev/null)"

    # Fail-OPEN on missing baseline_mid: a baseline written before the
    # machine_id field was added (or hand-edited) has no machine_id, and
    # we don't want to silently skip D8 forever for those users.  Only
    # SKIP D8 when both ids are present AND they differ (the explicit
    # cross-machine-copy case).
    _mid_ok=1
    if [[ -n "$baseline_mid" && -n "$current_mid" \
          && "$baseline_mid" != "$current_mid" ]]; then
        _mid_ok=0
    fi
    if [[ -n "$expected_outputs" && "$_mid_ok" == 1 ]]; then
        _count_connected() {
            if have jq; then
                kscreen-doctor -j 2>/dev/null \
                    | jq '[.outputs[] | select(.connected==true)] | length'
            else
                # Sed-fallback mirror of apply-theme.sh's scale-block
                # parser: same ANSI strip + same Output: regex,
                # counting matches.
                kscreen-doctor -o 2>/dev/null \
                    | sed 's/\x1b\[[0-9;]*m//g' \
                    | grep -c '^Output:'
            fi
        }
        actual_outputs="$(_count_connected)"
        if [[ -n "$actual_outputs" ]] \
           && (( actual_outputs < expected_outputs )); then
            echo "[!]  output count mismatch: expected ${expected_outputs}, see ${actual_outputs}"
            # Non-destructive nudge.  kscreen-doctor has no
            # --reload-config flag on Plasma 6.2 (verified:
            # "Unknown option 'reload-config'"), so qdbus6
            # reconfigure is the only viable handle.
            if have qdbus6 && _kwin_running; then
                qdbus6 org.kde.KWin /KWin reconfigure >/dev/null 2>&1 || true
            fi
            sleep 2
            actual_outputs="$(_count_connected)"
            if [[ -n "$actual_outputs" ]] \
               && (( actual_outputs < expected_outputs )); then
                echo "[!]  still ${actual_outputs}/${expected_outputs} outputs after KWin reconfigure — try \`sudo systemctl restart sddm\` or reseat cables" >&2
                # Also log to the journal so the warning survives
                # a closed terminal (apply-theme.sh runs from
                # autostart on first login).
                if have logger; then
                    logger -t apply-theme \
                        "Expected ${expected_outputs} outputs, see ${actual_outputs}; try \`sudo systemctl restart sddm\` or reconnect cables"
                fi
            else
                echo "[ok] output count recovered after reconfigure: ${actual_outputs}/${expected_outputs}"
            fi
        fi
    fi
fi

# ───────────────────────────────────────────────────────────────────
# Look-and-feel package — MUST run FIRST and ONE-SHOT ONLY.
#
# plasma-apply-lookandfeel -a org.kde.breezedark.desktop resets
# ColorScheme, Icons, DesktopTheme, AND every desktop containment's
# wallpaperplugin back to org.kde.image ("Next") — which previously
# wiped user wallpaper slideshows on every reboot!  We therefore:
#   1. Run it BEFORE CyberpunkCyan / wallpaper / cyberpunk-glass / Papirus.
#   2. Skip -a completely if already managed, if a wallpaper marker exists,
#      if LookAndFeelPackage is already breeze-dark, or if appletsrc
#      already has a custom wallpaper / slideshow — ensuring non-destructive
#      keys via kwriteconfig6 instead.
# ───────────────────────────────────────────────────────────────────
WALLPAPER_MARKER="${HOME}/.local/state/dotfiles/wallpaper-managed"
LAF_MARKER="${HOME}/.local/state/dotfiles/lookandfeel-managed"
_cur_laf=""
if have kreadconfig6; then
    _cur_laf="$(kreadconfig6 --file kdeglobals --group KDE --key LookAndFeelPackage 2>/dev/null || echo)"
fi
if [[ -e "$LAF_MARKER" || -e "$WALLPAPER_MARKER" ]] \
   || [[ "$_cur_laf" == "org.kde.breezedark.desktop" ]] \
   || _user_has_custom_wallpaper; then
    mkdir -p "$(dirname "$LAF_MARKER")"
    : > "$LAF_MARKER"
    if have kwriteconfig6; then
        kwriteconfig6 --file kdeglobals --group KDE --key LookAndFeelPackage org.kde.breezedark.desktop
        kwriteconfig6 --file kcminputrc --group Mouse --key cursorTheme breeze_cursors
    fi
    echo "[*]  look-and-feel already managed or custom wallpaper present — skipping destructive lookandfeel -a"
elif have plasma-apply-lookandfeel; then
    if plasma-apply-lookandfeel -a org.kde.breezedark.desktop >/dev/null 2>&1; then
        mkdir -p "$(dirname "$LAF_MARKER")"
        : > "$LAF_MARKER"
        echo "[ok] look-and-feel initialized once: org.kde.breezedark.desktop"
    fi
fi

# plasma-apply-colorscheme writes the active scheme to kdeglobals + live-
# reloads if plasmashell is running.  It silently no-ops on a tty if
# DISPLAY/WAYLAND_DISPLAY are unset, so this is safe in deploy_phase even
# before the user has logged into Plasma.
if have plasma-apply-colorscheme; then
    plasma-apply-colorscheme "$SCHEME" >/dev/null 2>&1 \
        && echo "[ok] color scheme applied: $SCHEME" \
        || echo "[!]  plasma-apply-colorscheme returned non-zero (plasma not running yet?)"
fi

# Wallpaper: applied ONCE on virgin installs only — NEVER overrides a user
# slideshow or custom System Settings wallpaper (including on an existing
# machine running the new dotfiles for the first time).
if have plasma-apply-wallpaperimage && [[ -f "$WALLPAPER" ]]; then
    if [[ -e "$WALLPAPER_MARKER" ]]; then
        echo "[*]  wallpaper already managed — leaving your System Settings choice in place (delete $WALLPAPER_MARKER to re-apply)"
    elif _user_has_custom_wallpaper; then
        mkdir -p "$(dirname "$WALLPAPER_MARKER")"
        : > "$WALLPAPER_MARKER"
        echo "[*]  custom/slideshow wallpaper detected in appletsrc — preserving user preference"
    elif pgrep -x plasmashell >/dev/null 2>&1; then
        if plasma-apply-wallpaperimage "$WALLPAPER" >/dev/null 2>&1; then
            mkdir -p "$(dirname "$WALLPAPER_MARKER")"
            : > "$WALLPAPER_MARKER"
            echo "[ok] wallpaper set: $WALLPAPER (once; delete $WALLPAPER_MARKER to re-apply)"
        else
            echo "[!]  plasma-apply-wallpaperimage failed"
        fi
    else
        echo "[*]  plasmashell not running — wallpaper will take effect on next login"
    fi
fi

# Keep lockscreen wallpaper / slideshow identical to the user's desktop
# wallpaper / slideshow (supports org.kde.image, org.kde.slideshow, etc.).
if [[ -x "${_SELF_DIR}/sync-lockscreen-wallpaper.py" ]] && have python3; then
    python3 "${_SELF_DIR}/sync-lockscreen-wallpaper.py" || true
fi

# Chassis-aware power & lockscreen policy: desktops never sleep, auto-lock at
# 15m, and turn off displays 10s after locking (laptops keep mobile sleep).
if [[ -x "${_SELF_DIR}/configure-power.sh" ]]; then
    "${_SELF_DIR}/configure-power.sh" || true
fi

# Plasma desktop theme (panel/tray styling).  We ship a custom theme,
# "cyberpunk-glass": it inherits Breeze for everything EXCEPT the panel
# background, which it overrides with a frosted-glass (semi-transparent)
# SVG so the floating dock reads as translucent (Breeze's own "Translucent"
# mode is too subtle to see over a dark wallpaper).  Colors still come from
# the CyberpunkCyan scheme via currentColor, so it stays on-theme.
#
# Install the bundled theme into the user theme dir, then apply it.  If the
# theme files aren't present (e.g. script run in isolation), fall back to
# breeze-dark so we never leave the session themeless.
_theme_src="${_SELF_DIR}/desktoptheme/${DESKTOP_THEME}"
_theme_dst="${HOME}/.local/share/plasma/desktoptheme/${DESKTOP_THEME}"
if have plasma-apply-desktoptheme; then
    if [[ -f "${_theme_src}/metadata.json" ]]; then
        # Deploy/refresh the theme files.  If anything changed, drop the
        # rendered-SVG cache so plasmashell re-rasterises the new panel
        # background (KImageCache keys per-theme and won't notice an
        # in-place SVG edit otherwise).
        _theme_changed=0
        if ! diff -rq "$_theme_src" "$_theme_dst" >/dev/null 2>&1; then
            _theme_changed=1
        fi
        mkdir -p "$_theme_dst"
        cp -rf "$_theme_src/." "$_theme_dst/"
        if (( _theme_changed )); then
            rm -f "${HOME}/.cache/plasma_theme_${DESKTOP_THEME}.kcache" 2>/dev/null || true
        fi
        plasma-apply-desktoptheme "$DESKTOP_THEME" >/dev/null 2>&1 \
            && echo "[ok] desktop theme: ${DESKTOP_THEME} (frosted panel)" \
            || echo "[!]  could not apply ${DESKTOP_THEME}"
    else
        plasma-apply-desktoptheme breeze-dark >/dev/null 2>&1 || true
        echo "[*]  ${DESKTOP_THEME} theme files not found at ${_theme_src} — applied breeze-dark"
    fi
fi

# ───────────────────────────────────────────────────────────────────
# Icon theme — Papirus-Dark.
#
# Papirus-Dark is a flat, monochrome-friendly icon pack that reads
# cleanly against deep-navy/black backgrounds — much more cyberpunk
# than breeze-dark's literal icon style.  papirus-icon-theme is in
# BASE_PACKAGES so it's guaranteed present.
#
# We write directly via kwriteconfig6 rather than relying on
# plasma-apply-* — there is no plasma-apply-icontheme command in
# Plasma 6.  The new value takes effect on the next plasmashell
# restart or re-login; the D-Bus broadcast below nudges already-
# running Qt apps (file manager, etc.) to reload without a restart.
# ───────────────────────────────────────────────────────────────────
if have kwriteconfig6; then
    kwriteconfig6 --file kdeglobals --group Icons --key Theme Papirus-Dark
    echo "[ok] icon theme: Papirus-Dark"
fi
# Broadcast KIconLoader reload so running apps pick it up immediately
# (file manager, plasmoid icon caches, etc.).
if have dbus-send; then
    dbus-send --session --type=signal /KIconLoader \
        org.kde.KIconLoader.newIconLoader 2>/dev/null || true
fi

# ───────────────────────────────────────────────────────────────────
# papirus-folders — recolor Papirus folder icons to our cyan accent.
#
# papirus-folders is a small bash script (not in Debian Bookworm's
# default repos; install via `sudo apt install papirus-folders` on
# Trixie or via install_papirus_folders() in local_setup.sh).
# Runs against the user's local copy in ~/.local/share/icons first,
# then the system copy.  Best-effort: a missing binary is a soft
# warning, not a failure.
# ───────────────────────────────────────────────────────────────────
if have papirus-folders; then
    _pf_target=""
    if [[ -w "${HOME}/.local/share/icons/Papirus-Dark" ]]; then
        _pf_target="${HOME}/.local/share/icons/Papirus-Dark"
    elif [[ -w "/usr/share/icons/Papirus-Dark" ]]; then
        _pf_target="/usr/share/icons/Papirus-Dark"
    fi
    if [[ -n "$_pf_target" ]]; then
        papirus-folders --color cyan --theme "$_pf_target" </dev/null >/dev/null 2>&1 \
            && echo "[ok] Papirus folder icons: cyan" \
            || echo "[!]  papirus-folders failed — folder icons use Papirus defaults"
    elif [[ "$(readlink /usr/share/icons/Papirus-Dark/48x48/places/folder.svg 2>/dev/null || true)" == *cyan* ]]; then
        echo "[ok] Papirus folder icons: cyan (system theme already recolored)"
    else
        echo "[*]  Papirus-Dark is system-owned (root required for papirus-folders) — skipping at login"
    fi
    unset _pf_target
else
    echo "[*]  papirus-folders not installed — run install_papirus_folders() or"
    echo "     \`sudo apt install papirus-folders\` (Trixie+) for cyan folder icons"
fi

# ───────────────────────────────────────────────────────────────────
# Force-write the [WM] section ourselves so CyberpunkCyan window borders
# and titlebars stay synced even when plasma-apply-colorscheme cache-skips.
# ───────────────────────────────────────────────────────────────────
if have kwriteconfig6; then
    kwriteconfig6 --file ~/.config/kdeglobals --group WM --key activeBackground   "13,13,26"
    kwriteconfig6 --file ~/.config/kdeglobals --group WM --key activeBlend        "0,229,255"
    kwriteconfig6 --file ~/.config/kdeglobals --group WM --key activeForeground   "0,229,255"
    kwriteconfig6 --file ~/.config/kdeglobals --group WM --key inactiveBackground "18,18,31"
    kwriteconfig6 --file ~/.config/kdeglobals --group WM --key inactiveBlend      "85,85,170"
    kwriteconfig6 --file ~/.config/kdeglobals --group WM --key inactiveForeground "136,136,204"
    echo "[ok] [WM] cyan accent enforced in kdeglobals"
fi

# ───────────────────────────────────────────────────────────────────
# Panel geometry — thin (PANEL_HEIGHT px) + autohide.
#
# We CAN'T edit ~/.config/plasma-org.kde.plasma.desktop-appletsrc by
# hand: the file's container indices, applet UUIDs and plugin version
# pins are runtime artefacts that the user's machine generates the
# first time plasmashell starts.  Editing it offline either races the
# session writer (Plasma rewrites the file every few minutes) or pins
# stale UUIDs that don't exist in the new session.
#
# The supported alternative is plasma's JS scripting interface,
# reached over D-Bus via `qdbus6 org.kde.plasmashell /PlasmaShell
# evaluateScript`.  `panels()` returns a live array of every panel;
# we set .height + .hiding on each.  Idempotent — re-running just
# overwrites with the same values.
# ───────────────────────────────────────────────────────────────────
if pgrep -x plasmashell >/dev/null 2>&1; then
    qdbus_bin=""
    for cand in qdbus6 qdbus-qt6 qdbus; do
        if have "$cand"; then qdbus_bin="$cand"; break; fi
    done
    if [[ -n "$qdbus_bin" ]]; then
        # Heredoc → variable so we can interpolate $PANEL_HEIGHT /
        # $PANEL_HIDING / $PANEL_FLOATING into the JS.  The script
        # silently no-ops on any panel that isn't a horizontal/vertical
        # containment.
        #
        # Builds a centered, frosted icon-dock by REBUILDING the panel in
        # left-to-right order.  Why rebuild instead of reorder-in-place:
        # in Plasma 6.3 `widget.index` reads -1 and assigning it does NOT
        # move the widget — so any insert-at-index logic silently dumps new
        # widgets at the end (verified live).  `panel.addWidget()` appends,
        # and append-order IS the visual order, so we wipe every widget and
        # re-add in the exact sequence we want.  Deterministic + idempotent:
        # every run yields the identical layout (this is a MANAGED panel —
        # manual widget tweaks get reset on the next apply-theme run).
        #
        # Final layout (left → right):
        #   kickoff │ «expanding spacer» │ icon-tasks (+pinned dock) │
        #   «expanding spacer» │ system-monitor │ system-tray │ clock
        #   (battery shows inside the system tray — no standalone widget)
        #
        # opacity: Plasma-6 panel opacity is READ-ONLY via scripting (stays
        # "adaptive"), so we don't set it here — "adaptive" already renders
        # translucent + KWin-blurred whenever no window is maximized behind
        # the floating dock.  For ALWAYS-translucent: panel Edit Mode →
        # Opacity → Translucent (one-time, can't be scripted).
        #
        # Verified live on plasmashell 6.3.6 (Wayland).
        # Filter curated dock launchers to desktop files actually installed on
        # this box (avoids broken blank icons for optional tiers) and pin
        # Alacritty rather than Konsole.
        _dock_js=""
        for _df in firefox-esr.desktop zen-browser.desktop mullvad-browser.desktop \
                   org.kde.dolphin.desktop org.keepassxc.KeePassXC.desktop Alacritty.desktop; do
            if [[ -f "/usr/share/applications/${_df}" \
                  || -f "/usr/local/share/applications/${_df}" \
                  || -f "${HOME}/.local/share/applications/${_df}" ]]; then
                _dock_js="${_dock_js:+$_dock_js, }\"applications:${_df}\""
            fi
        done
        script="$(cat <<EOF
var DOCK = [${_dock_js}];
var WANT_TYPES = [
    "org.kde.plasma.kickoff",
    "org.kde.plasma.panelspacer",
    "org.kde.plasma.icontasks",
    "org.kde.plasma.panelspacer",
    "org.kde.plasma.systemmonitor",
    "org.kde.plasma.systemtray",
    "org.kde.plasma.digitalclock"
];

var allPanels = panels();
for (var i = 0; i < allPanels.length; ++i) {
    var p = allPanels[i];
    // Only manage horizontal taskbars (a vertical/secondary panel, if the
    // user ever adds one, is left untouched).
    if (p.location !== "bottom" && p.location !== "top") { continue; }

    p.height = ${PANEL_HEIGHT};
    p.hiding = "${PANEL_HIDING}";
    p.floating = ${PANEL_FLOATING};

    // Non-destructive check: if the panel ALREADY has our exact widget sequence,
    // leave every widget (especially live systemtray) intact so logins never
    // tear down plasma-nm / systray or wipe user tray/pin tweaks.
    var curWidgets = p.widgets();
    var matches = (curWidgets.length === WANT_TYPES.length);
    if (matches) {
        for (var k = 0; k < WANT_TYPES.length; ++k) {
            if (curWidgets[k].type !== WANT_TYPES[k]) { matches = false; break; }
        }
    }
    if (matches) { continue; }

    // ── clean slate: remove every widget, re-add in visual order ──
    var ids = p.widgetIds;
    for (var j = 0; j < ids.length; ++j) {
        var w = p.widgetById(ids[j]);
        if (w) { w.remove(); }
    }

    // left: application launcher
    p.addWidget("org.kde.plasma.kickoff");

    // expanding spacer → pushes the task cluster toward centre
    var spL = p.addWidget("org.kde.plasma.panelspacer");
    spL.currentConfigGroup = ["General"];
    spL.writeConfig("expanding", true);
    spL.reloadConfig();

    // centred icons-only task manager + curated pinned launchers
    var tasks = p.addWidget("org.kde.plasma.icontasks");
    tasks.currentConfigGroup = ["General"];
    tasks.writeConfig("launchers", DOCK.join(","));
    tasks.writeConfig("maxStripes", 1);            // single row
    tasks.writeConfig("groupingStrategy", 1);      // group by program
    tasks.writeConfig("indicateAudioStreams", true);
    tasks.writeConfig("showOnlyCurrentScreen", false);
    tasks.reloadConfig();

    // right-side expanding spacer (mirrors the left → tasks stay centred)
    var spR = p.addWidget("org.kde.plasma.panelspacer");
    spR.currentConfigGroup = ["General"];
    spR.writeConfig("expanding", true);
    spR.reloadConfig();

    // right cluster: CPU/RAM meter, system tray, battery, clock
    var sm = p.addWidget("org.kde.plasma.systemmonitor");
    sm.currentConfigGroup = ["Appearance"];
    sm.writeConfig("chartFace", "org.kde.ksysguard.linechart");
    sm.writeConfig("title", "");
    sm.currentConfigGroup = ["Sensors"];
    sm.writeConfig("highPrioritySensorIds", '["cpu/all/usage","memory/physical/usedPercent"]');
    sm.reloadConfig();

    // System tray already provides a battery icon, so we do NOT add a
    // standalone battery widget here (that produced two battery icons).
    p.addWidget("org.kde.plasma.systemtray");

    var clock = p.addWidget("org.kde.plasma.digitalclock");
    clock.currentConfigGroup = ["Appearance"];
    clock.writeConfig("use24hFormat", 2);          // force 24-hour
    clock.writeConfig("showDate", true);
    clock.writeConfig("dateFormat", "isoDate");
    clock.writeConfig("dateDisplayFormat", "BelowTime");
    clock.writeConfig("autoFontAndSize", false);
    clock.writeConfig("fontFamily", "JetBrainsMono Nerd Font");
    clock.writeConfig("fontWeight", 700);
    clock.writeConfig("fontStyleName", "Bold");
    clock.writeConfig("fontSize", 7);     // scaled for the 36px slim panel
    clock.reloadConfig();
}
EOF
        )"
        if "$qdbus_bin" org.kde.plasmashell /PlasmaShell evaluateScript "$script" >/dev/null 2>&1; then
            echo "[ok] panel: height=${PANEL_HEIGHT}px hiding=${PANEL_HIDING} floating=${PANEL_FLOATING} (centered dock + launchers + battery + sysmon + clock)"
        else
            echo "[!]  plasmashell evaluateScript failed (panel geometry unchanged)"
        fi
    else
        echo "[*]  no qdbus binary — install qttools5-dev-tools or qt6-tools-dev"
    fi
else
    echo "[*]  plasmashell not running — panel geometry will apply on next login"
fi

# ───────────────────────────────────────────────────────────────────
# Panel opacity — force translucent (PANEL_OPACITY=2) so the floating
# dock renders frosted-glass with the KWin blur (enabled in kwinrc).
#
# WHY this is separate from the panel-build script above: opacity is a
# PanelView (C++) setting stored in ~/.config/plasmashellrc under
# [PlasmaViews][Panel <id>] panelOpacity (int enum: 0=adaptive 1=opaque
# 2=translucent) — NOT in the appletsrc, and the Plasma scripting API
# exposes panel.opacity READ-ONLY (assigning it is a no-op; verified on
# plasmashell 6.3.6).  The only way to set it is to write the key and let
# PanelView re-read it at startup, which needs a plasmashell restart.
#
# Idempotent + cheap: we only restart when a panel's value actually
# differs.  Writes happen while plasmashell is STOPPED so its on-exit
# config flush can't race us (it would otherwise re-persist the old value).
# ───────────────────────────────────────────────────────────────────
psrc="${HOME}/.config/plasmashellrc"
if [[ -f "$psrc" ]] && have kwriteconfig6; then
    mapfile -t _panel_ids < <(grep -oE '^\[PlasmaViews\]\[Panel [0-9]+\]$' "$psrc" 2>/dev/null \
        | grep -oE '[0-9]+' | sort -u)
    if (( ${#_panel_ids[@]} == 0 )); then
        echo "[*]  no panel views in plasmashellrc yet — opacity applies once a panel exists"
    else
        _need_change=0
        for _id in "${_panel_ids[@]}"; do
            _cur="$(kreadconfig6 --file plasmashellrc --group PlasmaViews \
                    --group "Panel ${_id}" --key panelOpacity 2>/dev/null || echo)"
            [[ "$_cur" == "$PANEL_OPACITY" ]] || _need_change=1
        done
        if (( _need_change == 0 )); then
            echo "[ok] panel opacity already = ${PANEL_OPACITY}"
        else
            _restart=0
            if pgrep -x plasmashell >/dev/null 2>&1 \
               && systemctl --user is-active --quiet plasma-plasmashell.service 2>/dev/null; then
                systemctl --user stop plasma-plasmashell.service 2>/dev/null && _restart=1
            fi
            for _id in "${_panel_ids[@]}"; do
                # Write to the panel group AND its [Defaults] per-screen
                # subgroup — PanelView reads opacity from one of them
                # depending on version; writing both is harmless and robust.
                kwriteconfig6 --file plasmashellrc --group PlasmaViews \
                    --group "Panel ${_id}" --key panelOpacity "$PANEL_OPACITY"
                kwriteconfig6 --file plasmashellrc --group PlasmaViews \
                    --group "Panel ${_id}" --group Defaults --key panelOpacity "$PANEL_OPACITY"
            done
            if (( _restart )); then
                systemctl --user reset-failed plasma-plasmashell.service 2>/dev/null || true
                systemctl --user start plasma-plasmashell.service 2>/dev/null || true
                echo "[ok] panel opacity → ${PANEL_OPACITY} (plasmashell restarted to apply)"
            else
                echo "[ok] panel opacity → ${PANEL_OPACITY} (applies on next plasmashell start)"
            fi
        fi
    fi
fi

# ───────────────────────────────────────────────────────────────────
# Live-reload KWin only on explicit --reconfigure (from local_setup.sh
# deploy), NOT on every autostart login where KWin already loaded kwinrc
# and reloading effects/QML scenes mid-startup stresses multi-monitor DRM.
# ───────────────────────────────────────────────────────────────────
if (( DO_RECONFIGURE == 1 )) && have qdbus6 && _kwin_running; then
    qdbus6 org.kde.KWin /KWin reconfigure >/dev/null 2>&1 || true
fi

# ───────────────────────────────────────────────────────────────────
# Push global-shortcut bindings into the LIVE session via D-Bus.
#
# Why this is necessary even though kwriteconfig6 / install -D already
# wrote ~/.config/kglobalshortcutsrc:
#   • On Plasma 6 Wayland, kglobalaccel runs INSIDE kwin_wayland (it
#     owns the `org.kde.kglobalaccel` D-Bus name).  There is no
#     separate `kglobalacceld` process to `kquitapp6 && kstart6` —
#     restarting it means restarting kwin, which closes every window
#     in the session.
#   • kglobalaccel caches bindings at kwin startup and does NOT
#     re-read kglobalshortcutsrc on file change.  So an edit to the
#     file ONLY takes effect on the NEXT login unless we push it.
#   • Direct D-Bus updates via `setShortcut` w/ flag=4 (NoAutoloading)
#     work without restarting anything: the user can run install /
#     apply-theme.sh from inside a running session and the new keys
#     fire immediately.
#
# History: this used to be 17 sequential `dbus-send` invocations + a
# `_kga_set` bash helper.  Each fork was ~10 ms (process spawn, libdbus
# connect, single method call, exit), so the loop burnt ~170 ms on
# every session start.  The work moved to config/plasma/kga_push.py —
# one Python process, one D-Bus session connection, every setShortcut
# call down it.  Wall clock dropped to ~25-35 ms on the T14 and the
# error reporting per binding is much nicer.
# ───────────────────────────────────────────────────────────────────
if _kwin_running; then
    KGA_PY="${HOME}/.config/plasma/kga_push.py"
    if [[ -x "$KGA_PY" ]] && have python3; then
        # python3-dbus is in DESKTOP_PLASMA_PACKAGES.  If the import
        # fails the helper exits non-zero with a clear message — fall
        # back to the legacy dbus-send loop below so we never leave
        # bindings unpushed in a session.
        if python3 "$KGA_PY"; then
            :
        else
            echo "[!]  kga_push.py failed — falling back to dbus-send" >&2
            _kga_fallback_needed=1
        fi
    else
        _kga_fallback_needed=1
    fi

    # Legacy fallback — only runs if kga_push.py is missing or failed.
    # Mirrors the previous bash implementation byte-for-byte so a
    # missing python3-dbus install still leaves a working session.
    if [[ "${_kga_fallback_needed:-0}" == 1 ]] && have dbus-send; then
        QT_SHIFT=$((0x02000000))
        QT_CTRL=$((0x04000000))
        QT_ALT=$((0x08000000))
        QT_META=$((0x10000000))
        QT_KEY_TAB=$((0x01000001))
        QT_KEY_RETURN=$((0x01000004))
        QT_KEY_F1=$((0x01000030))
        QT_KEY_LEFT=$((0x01000012))
        QT_KEY_RIGHT=$((0x01000014))
        QT_KEY_COMMA=0x2c
        QT_KEY_PERIOD=0x2e
        QT_KEY_SLASH=0x2f
        QT_KEY_Q=0x51
        QT_KEY_T=0x54
        QT_KEY_W=0x57

        _kga_set() {
            local keys_arg
            if [[ -n "${6:-}" ]]; then
                keys_arg="array:int32:$5,$6"
            else
                keys_arg="array:int32:$5"
            fi
            dbus-send --session --print-reply --dest=org.kde.kglobalaccel \
                /kglobalaccel org.kde.KGlobalAccel.setShortcut \
                array:string:"$1","$2","$3","$4" \
                "$keys_arg" uint32:4 >/dev/null 2>&1
        }

        for n in 1 2 3 4; do
            _kga_set plasmashell "activate task manager entry $n" \
                     plasmashell "Activate Task Manager Entry $n" 0 0
        done
        _kga_set plasmashell "manage activities" plasmashell "Show Activity Switcher" 0 0
        _kga_set org.kde.plasma.emojier.desktop _launch "Emoji Selector" "Emoji Selector" 0
        _kga_set org.kde.konsole.desktop _launch "Konsole" "Konsole" 0

        for n in 1 2 3 4; do
            primary=$(( QT_META | (0x30 + n) ))
            _kga_set kwin "Switch to Desktop $n" KWin "Switch to Desktop $n" \
                     "$primary"
        done
        for n in 1 2 3 4; do
            primary=$(( QT_META | QT_SHIFT | (0x30 + n) ))
            _kga_set kwin "Window to Desktop $n" KWin "Window to Desktop $n" \
                     "$primary"
        done
        _kga_set kwin "Switch One Desktop to the Left"  KWin "Switch One Desktop to the Left" \
                 $(( QT_META | QT_KEY_COMMA ))  $(( QT_META | QT_CTRL | QT_KEY_LEFT ))
        _kga_set kwin "Switch One Desktop to the Right" KWin "Switch One Desktop to the Right" \
                 $(( QT_META | QT_KEY_PERIOD )) $(( QT_META | QT_CTRL | QT_KEY_RIGHT ))
        _kga_set kwin "Overview" KWin "Toggle Overview" \
                 $(( QT_META | QT_KEY_TAB )) $(( QT_META | QT_KEY_W ))
        _kga_set kwin "Window Close" KWin "Close Window" \
                 $(( QT_META | QT_KEY_Q )) $(( QT_ALT | (QT_KEY_F1 + 3) ))
        _kga_set Alacritty.desktop _launch Alacritty Alacritty \
                 $(( QT_META | QT_KEY_RETURN )) $(( QT_CTRL | QT_ALT | QT_KEY_T ))
        _kga_set cyberpunk-cheatsheet.desktop _launch \
                 "Cyberpunk hotkey cheatsheet" "Cyberpunk hotkey cheatsheet" \
                 $(( QT_META | QT_KEY_SLASH ))
        echo "[ok] live global-shortcut bindings pushed via dbus-send fallback"
    fi
fi

exit 0

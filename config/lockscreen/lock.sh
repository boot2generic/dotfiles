#!/usr/bin/env bash
# ~/.config/lockscreen/lock.sh — Cyberpunk Neon lock screen
#
# Layout (relative to whatever resolution we resolve at runtime):
#   centre - 200px : large neon clock
#   centre -  60px : date subtitle
#   centre +   0px : [i3lock indicator circle, always at screen centre]
#
# The text is in the upper half so the i3lock indicator circle (always
# drawn at the screen centre) appears below the text.  Geometry is
# discovered at runtime — see resolve_geometry() — so this works on the
# T14 (1920x1200, 16:10), a 2560x1440 desktop, or a 3440x1440 ultrawide.

# Resolve the active desktop wallpaper (supports custom ~/.fehbg image,
# slideshow directories / Plasma SlidePaths with random pick per lock,
# and falls back to ~/.config/wallpaper/wallpaper.png).
resolve_wallpaper() {
    local cfg_dir="${XDG_CONFIG_HOME:-$HOME/.config}"
    local default_wp="${cfg_dir}/wallpaper/wallpaper.png"

    # 1. Live feh desktop wallpaper (~/.fehbg)
    if [[ -r "${HOME}/.fehbg" ]]; then
        local feh_wp
        feh_wp="$(awk '
            /feh/ {
                line = $0
                last = ""
                while (match(line, /'\''[^'\'']+'\''|"[^"]+"/)) {
                    tok = substr(line, RSTART + 1, RLENGTH - 2)
                    if (tok ~ /^\//) last = tok
                    line = substr(line, RSTART + RLENGTH)
                }
                if (last != "") { print last; exit }
            }
        ' "${HOME}/.fehbg" 2>/dev/null || true)"
        if [[ -n "$feh_wp" && -f "$feh_wp" && -r "$feh_wp" ]]; then
            echo "$feh_wp"
            return
        fi
    fi

    # 2. Slideshow directory (~/.config/wallpaper/slideshow or active Plasma SlidePaths)
    local -a slide_dirs=()
    if [[ -d "${cfg_dir}/wallpaper/slideshow" ]]; then
        slide_dirs+=("${cfg_dir}/wallpaper/slideshow")
    fi
    local _rc _raw_paths _p
    for _rc in "${cfg_dir}/plasma-org.kde.plasma.desktop-appletsrc" "${cfg_dir}/kscreenlockerrc"; do
        if [[ -r "$_rc" ]] && grep -qE '^[[:space:]]*(wallpaperplugin|WallpaperPlugin)=org\.kde\.slideshow' "$_rc" 2>/dev/null; then
            _raw_paths="$(awk -F= '/^[[:space:]]*SlidePaths=/{print substr($0, index($0,$2)); exit}' "$_rc" 2>/dev/null || true)"
            if [[ -n "$_raw_paths" ]]; then
                local IFS=','
                for _p in $_raw_paths; do
                    _p="${_p#file://}"
                    [[ -d "$_p" ]] && slide_dirs+=("$_p")
                done
                break
            fi
        fi
    done

    if (( ${#slide_dirs[@]} > 0 )); then
        local pick
        pick="$(find "${slide_dirs[@]}" -maxdepth 3 -type f \
            \( -iname '*.png' -o -iname '*.jpg' -o -iname '*.jpeg' -o -iname '*.webp' \) \
            ! -path '/usr/share/wallpapers/Next*' 2>/dev/null | shuf -n 1 2>/dev/null || true)"
        if [[ -n "$pick" && -f "$pick" && -r "$pick" ]]; then
            echo "$pick"
            return
        fi
    fi

    echo "$default_wp"
}

WALLPAPER="$(resolve_wallpaper)"

# Re-entrancy guard: never stack multiple i3lock instances if lid-close +
# hotkey fire together.  Use a private 0700 per-user directory (never /tmp)
# and never allow a lockfile open failure to abort i3lock via POSIX exec exit.
if [[ -n "${XDG_RUNTIME_DIR:-}" && -d "${XDG_RUNTIME_DIR}" && -O "${XDG_RUNTIME_DIR}" ]]; then
    _lock_dir="${XDG_RUNTIME_DIR}/dotfiles"
else
    _lock_dir="${XDG_STATE_HOME:-${HOME}/.local/state}/dotfiles"
fi
if mkdir -p -m 0700 "$_lock_dir" 2>/dev/null \
   && ( exec 9>"${_lock_dir}/dotfiles-i3lock-${UID}.lock" ) 2>/dev/null; then
    exec 9>"${_lock_dir}/dotfiles-i3lock-${UID}.lock"
    flock -n 9 || exit 0
fi

# Resolve the screen geometry to render at.  Order of preference:
#   1. xdpyinfo `dimensions:` line — works under any X11 session, gives
#      the union bounding box of all monitors as a single WxH.
#   2. xrandr `Screen 0: ... current WxH ...` line — same union, only
#      used when xdpyinfo isn't installed.  We extract the `current
#      WIDTH x HEIGHT` pair, NOT a per-monitor `*`-marked mode (which
#      would be wrong on multi-monitor setups: it would render the
#      lockscreen at one monitor's resolution while the X screen is
#      the much larger union of all monitors).
#   3. 1920x1080 — last-resort fallback for headless / weird sessions.
# Output: WIDTHxHEIGHT (e.g. "2560x1440") with the literal `x`.
resolve_geometry() {
    local geom
    if command -v xdpyinfo >/dev/null 2>&1; then
        # `xdpyinfo` second field on the dimensions line is WxH:
        #   dimensions:  1920x1080 pixels (508x285 millimeters)
        geom="$(xdpyinfo 2>/dev/null \
                  | awk '/dimensions:/ {print $2; exit}')"
        if [[ "$geom" =~ ^[1-9][0-9]*x[1-9][0-9]*$ ]]; then
            echo "$geom"; return
        fi
    fi
    if command -v xrandr >/dev/null 2>&1; then
        # xrandr's first line on a running X server:
        #   Screen 0: minimum 320 x 200, current 3840 x 1080, maximum ...
        # The "current WxH" pair is the X-screen UNION — what we want.
        # Earlier code grabbed the first `*`-marked mode line, which is
        # one monitor's resolution; on multi-monitor that's the wrong
        # answer (lock screen rendered at 1920x1080 while the screen
        # was 3840x1080).  Mawk-portable: regex without 3-arg match().
        geom="$(xrandr --query 2>/dev/null \
                  | awk '/Screen [0-9]+:.*current/ {
                          for (i=1; i<=NF; i++) if ($i == "current") {
                              w=$(i+1); h=$(i+3);
                              gsub(/[^0-9]/, "", w);
                              gsub(/[^0-9]/, "", h);
                              print w "x" h; exit
                          }
                      }')"
        if [[ "$geom" =~ ^[1-9][0-9]*x[1-9][0-9]*$ ]]; then
            echo "$geom"; return
        fi
    fi
    echo "1920x1080"
}
GEOMETRY="$(resolve_geometry)"

# SECURITY: use mktemp for the lock-screen overlay rather than a
# predictable /tmp/.lockscreen_<uid>.png path.  On a multi-user box the
# old form was racy — an attacker could read the cleartext wallpaper-
# with-clock-overlay and even replace the file between render and i3lock
# launch (a phishing-style swap).  mktemp gives us an unguessable
# 0600-mode path; we always remove it on exit (success, error, or
# signal).  --suffix=.png keeps the literal extension so ImageMagick
# infers PNG output without us specifying -define png:.
_unlocked_dpms_off_sec() {
    case "${DOTFILES_CHASSIS_OVERRIDE:-}" in
        laptop)  echo 615; return ;;
        desktop) echo 910; return ;;
    esac
    local chassis
    chassis="$(cat /sys/class/dmi/id/chassis_type 2>/dev/null || echo)"
    if [[ "$chassis" =~ ^(8|9|10|11|14|31|32)$ ]] || compgen -G "/proc/acpi/button/lid/*" >/dev/null 2>&1; then
        echo 615
    else
        echo 910
    fi
}

_cleanup_lock() {
    rm -f "${LOCK_IMG:-}"
    if [[ -n "${DISPLAY:-}" && ! -f "${XDG_CONFIG_HOME:-$HOME/.config}/dotfiles-local/keep-power-settings" ]] \
       && command -v xset >/dev/null 2>&1; then
        xset +dpms dpms 0 0 "$(_unlocked_dpms_off_sec)" >/dev/null 2>&1 || true
    fi
}

LOCK_IMG="$(mktemp --tmpdir --suffix=.png lockscreen.XXXXXX)"
chmod 600 "$LOCK_IMG"
trap '_cleanup_lock' EXIT INT TERM

FONT_BOLD=$(fc-match --format='%{file}' 'JetBrains Mono:style=Bold'    2>/dev/null)
FONT_REG=$( fc-match --format='%{file}' 'JetBrains Mono:style=Regular' 2>/dev/null)
[[ -z "$FONT_BOLD" ]] && FONT_BOLD="/usr/share/fonts/truetype/jetbrains-mono/JetBrainsMono-Bold.ttf"
[[ -z "$FONT_REG"  ]] && FONT_REG="/usr/share/fonts/truetype/jetbrains-mono/JetBrainsMono-Regular.ttf"

TIME=$(date '+%H:%M')
DATE=$(date '+%A, %B %-d %Y')

# The two horizontal accent rectangles around the clock are positioned
# relative to the screen centre.  Width is normally 700px; on narrow
# panels (rotated screens, vertical monitors, low-res VM sessions) we
# clamp to the screen width itself so RECT_X1 ≥ 0 — otherwise
# ImageMagick would render the bars off-canvas.
#
# Defensive: if GEOMETRY is malformed (resolve_geometry's regex check
# should already prevent this), force a sane fallback so $((H/2-90))
# below doesn't silently coerce a string to 0.
if ! [[ "$GEOMETRY" =~ ^[1-9][0-9]*x[1-9][0-9]*$ ]]; then
    GEOMETRY="1920x1080"
fi
W="${GEOMETRY%x*}"
H="${GEOMETRY#*x}"
RECT_W=700
(( RECT_W > W )) && RECT_W=$W
RECT_X1=$(( (W - RECT_W) / 2 ))     # always ≥ 0 since RECT_W ≤ W
RECT_X2=$(( RECT_X1 + RECT_W ))
RECT_Y=$((  H / 2 - 90 ))

# `set -e` is NOT in effect here (intentional — we want full control of
# error paths in a security-sensitive lockscreen).  Track convert's
# success explicitly so a render failure falls back to i3lock's
# built-in solid-colour mode rather than launching with an empty PNG —
# that would either crash i3lock or leave the screen unlocked.
convert_ok=1
if [[ ! -f "$WALLPAPER" ]]; then
    convert -size "$GEOMETRY" gradient:"#0a0a20-#00081a" "$LOCK_IMG" \
        2>/dev/null || convert_ok=0
else
    convert "$WALLPAPER" -resize "${GEOMETRY}^" -gravity center \
        -extent "$GEOMETRY" \
        -fill "#08081a" -colorize 75 \
        -fill "#000d1f" -colorize 20 \
        -fill "#00e5ff" \
        -draw "rectangle ${RECT_X1},${RECT_Y} ${RECT_X2},$((RECT_Y+2))" \
        -fill "#00e5ff22" \
        -draw "rectangle ${RECT_X1},$((RECT_Y-2)) ${RECT_X2},$((RECT_Y+4))" \
        -font "$FONT_BOLD" -pointsize 130 \
        -fill "#00e5ff" \
        -gravity Center -annotate +0-200 "$TIME" \
        -font "$FONT_BOLD" -pointsize 130 \
        -fill "#00e5ff15" \
        -gravity Center -annotate +3-197 "$TIME" \
        -font "$FONT_REG" -pointsize 28 \
        -fill "#4488bb" \
        -gravity Center -annotate +0-60 "$DATE" \
        "$LOCK_IMG" 2>/dev/null || convert_ok=0
fi

# An empty $LOCK_IMG would cause i3lock to error out — and the screen
# would NOT lock.  Fall back to i3lock's built-in solid-colour mode so
# the user is never left with an unlocked session because of a
# rendering glitch.  Also handle xss-lock's XSS_SLEEP_LOCK_FD cleanly
# so suspend does not stall waiting for the fd to close.
_i3lock_args=(--nofork)
if (( convert_ok )) && [[ -s "$LOCK_IMG" ]]; then
    _i3lock_args=(-i "$LOCK_IMG" --nofork)
else
    _i3lock_args=(--color 0a0e14 --nofork)
fi
# Turn off displays 10 seconds after locking (and 10s after any key bump while
# locked); `_cleanup_lock` restores normal unlocked DPMS immediately on unlock.
if [[ -n "${DISPLAY:-}" && ! -f "${XDG_CONFIG_HOME:-$HOME/.config}/dotfiles-local/keep-power-settings" ]] \
   && command -v xset >/dev/null 2>&1; then
    xset +dpms dpms 0 0 10 >/dev/null 2>&1 || true
fi

if [[ -n "${XSS_SLEEP_LOCK_FD:-}" ]]; then
    # Close the sleep lock fd inside i3lock once it is ready (background + wait)
    # so systemd-logind proceeds to suspend ONLY after i3lock grabs the screen.
    i3lock "${_i3lock_args[@]}" {XSS_SLEEP_LOCK_FD}<&- &
    _i3lock_pid=$!
    sleep 0.5
    exec {XSS_SLEEP_LOCK_FD}<&-
    wait "$_i3lock_pid"
else
    i3lock "${_i3lock_args[@]}"
fi
# Cleanup is handled by the EXIT trap above (covers crashes / Ctrl-C too).

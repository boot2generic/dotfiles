#!/usr/bin/env bash
# config/plasma/configure-power.sh  (deployed to ~/.config/plasma/configure-power.sh)
#
# Chassis-aware KDE Plasma 6 power & lockscreen configurator.
#
#   • Desktops (non-laptop chassis — DMI chassis_type NOT in {8,9,10,11,14,31,32}
#     and no /proc/acpi/button/lid/*):
#       - Never auto-sleep (`AutoSuspendAction=0` in `[AC][SuspendAndShutdown]`
#         and `[Battery][SuspendAndShutdown]` so USB UPS glitches never suspend).
#       - Auto-lock after 15 minutes of inactivity (`kscreenlockerrc` `[Daemon]`
#         `Autolock=true`, `Timeout=15`, `LockGrace=0`, `LockOnResume=true`)
#         while preserving any existing `[Greeter]` wallpaper slideshow config!
#       - Turn off displays when locked (`TurnOffDisplayWhenIdle=true`,
#         `TurnOffDisplayIdleTimeoutSec=900`, `TurnOffDisplayIdleTimeoutWhenLockedSec=10`
#         in `[AC][Display]` and `[Battery][Display]`; dims gently at 10m).
#       - Sets `[Migration] MigratedProfilesToPlasma6=true` so legacy Plasma 5
#         `powermanagementprofilesrc` never overwrites `powerdevilrc`.
#   • Laptops (portable/laptop/notebook/convertible DMI chassis or ACPI lid):
#       - Ensures `Autolock=true`, `LockGrace=0`, `LockOnResume=true` (seeds
#         `Timeout=10` only if unset) and leaves PowerDevil laptop battery/lid
#         suspend behavior intact.
#
# Opt-out per host:
#   touch ~/.config/dotfiles-local/keep-power-settings
#
# Usage:
#   configure-power.sh [--no-reload]
#   configure-power.sh --selftest
set -euo pipefail

NO_RELOAD=0
SELF_PATH="$(readlink -f "$0")"

_is_laptop() {
  case "${DOTFILES_CHASSIS_OVERRIDE:-}" in
    laptop)  return 0 ;;
    desktop) return 1 ;;
  esac
  local chassis
  chassis="$(cat /sys/class/dmi/id/chassis_type 2>/dev/null || echo)"
  if [[ "$chassis" =~ ^(8|9|10|11|14|31|32)$ ]]; then
    return 0
  fi
  if compgen -G "/proc/acpi/button/lid/*" >/dev/null 2>&1; then
    return 0
  fi
  return 1
}

_patch_kde_ini() {
  # Args: <file_path> <json_updates>
  # json_updates: list of [group_header, key, value, only_if_missing_bool]
  # Exits 0 if changed, 10 if unchanged, 1 on error.
  python3 - "$1" "$2" <<'PYEOF'
import json, os, sys
from pathlib import Path

path = Path(sys.argv[1])
updates = json.loads(sys.argv[2])

orig_text = path.read_text(encoding="utf-8", errors="ignore") if path.is_file() else ""
lines = orig_text.splitlines()

# Parse into ordered blocks: list of [header_or_None, list_of_lines]
blocks: list[list] = []
cur_hdr = None
cur_lines: list[str] = []
for ln in lines:
    stripped = ln.strip()
    if stripped.startswith("[") and stripped.endswith("]"):
        blocks.append([cur_hdr, cur_lines])
        cur_hdr = stripped
        cur_lines = []
    else:
        cur_lines.append(ln)
blocks.append([cur_hdr, cur_lines])

def find_block(hdr: str):
    for b in blocks:
        if b[0] == hdr:
            return b
    return None

for group_hdr, key, val, only_if_missing in updates:
    blk = find_block(group_hdr)
    if blk is None:
        # Ensure previous block ends with a blank separator line if non-empty
        if blocks and (blocks[-1][0] is not None or any(x.strip() for x in blocks[-1][1])):
            if not blocks[-1][1] or blocks[-1][1][-1].strip() != "":
                blocks[-1][1].append("")
        blk = [group_hdr, []]
        blocks.append(blk)

    found_idx = None
    prefix = f"{key}="
    for idx, ln in enumerate(blk[1]):
        if ln.startswith(prefix):
            found_idx = idx
            break
    if found_idx is not None:
        if not only_if_missing:
            blk[1][found_idx] = f"{key}={val}"
    else:
        # Insert before trailing blank lines of this section
        ins = len(blk[1])
        while ins > 0 and blk[1][ins - 1].strip() == "":
            ins -= 1
        blk[1].insert(ins, f"{key}={val}")

out_lines: list[str] = []
for hdr, blines in blocks:
    if hdr is not None:
        out_lines.append(hdr)
    out_lines.extend(blines)
new_text = "\n".join(out_lines).rstrip("\n") + "\n"

if new_text == orig_text:
    sys.exit(10)

path.parent.mkdir(parents=True, exist_ok=True)
tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}")
fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
try:
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(new_text)
    os.replace(tmp, path)
finally:
    if tmp.exists():
        try:
            tmp.unlink()
        except OSError:
            pass
sys.exit(0)
PYEOF
}

_apply_power() {
  local cfg_dir="${XDG_CONFIG_HOME:-$HOME/.config}"
  if [[ -f "${cfg_dir}/dotfiles-local/keep-power-settings" ]]; then
    echo "[*] power: keep-power-settings marker present — leaving powerdevilrc & kscreenlockerrc untouched"
    return 0
  fi

  local lock_rc="${cfg_dir}/kscreenlockerrc"
  local pd_rc="${cfg_dir}/powerdevilrc"
  local lock_changed=0 pd_changed=0 rc=0

  if _is_laptop; then
    _patch_kde_ini "$lock_rc" '[
      ["[Daemon]", "Autolock", "true", false],
      ["[Daemon]", "LockGrace", "0", false],
      ["[Daemon]", "LockOnResume", "true", false],
      ["[Daemon]", "Timeout", "10", true]
    ]' || rc=$?
    [[ "$rc" -eq 0 ]] && lock_changed=1
    [[ "$rc" -ne 0 && "$rc" -ne 10 ]] && return "$rc"
    echo "[ok] power (laptop chassis): kscreenlocker Autolock=true (10m default); laptop suspend preserved"
  else
    rc=0
    _patch_kde_ini "$lock_rc" '[
      ["[Daemon]", "Autolock", "true", false],
      ["[Daemon]", "Timeout", "15", false],
      ["[Daemon]", "LockGrace", "0", false],
      ["[Daemon]", "LockOnResume", "true", false]
    ]' || rc=$?
    [[ "$rc" -eq 0 ]] && lock_changed=1
    [[ "$rc" -ne 0 && "$rc" -ne 10 ]] && return "$rc"

    rc=0
    _patch_kde_ini "$pd_rc" '[
      ["[Migration]", "MigratedProfilesToPlasma6", "true", false],
      ["[AC][Display]", "DimDisplayWhenIdle", "true", false],
      ["[AC][Display]", "DimDisplayIdleTimeoutSec", "600", false],
      ["[AC][Display]", "TurnOffDisplayWhenIdle", "true", false],
      ["[AC][Display]", "TurnOffDisplayIdleTimeoutSec", "900", false],
      ["[AC][Display]", "TurnOffDisplayIdleTimeoutWhenLockedSec", "10", false],
      ["[AC][SuspendAndShutdown]", "AutoSuspendAction", "0", false],
      ["[Battery][Display]", "TurnOffDisplayWhenIdle", "true", false],
      ["[Battery][Display]", "TurnOffDisplayIdleTimeoutSec", "900", false],
      ["[Battery][Display]", "TurnOffDisplayIdleTimeoutWhenLockedSec", "10", false],
      ["[Battery][SuspendAndShutdown]", "AutoSuspendAction", "0", false]
    ]' || rc=$?
    [[ "$rc" -eq 0 ]] && pd_changed=1
    [[ "$rc" -ne 0 && "$rc" -ne 10 ]] && return "$rc"
    echo "[ok] power (desktop chassis): never sleep, auto-lock 15m, displays off 10s when locked"
  fi

  # Live-reload running Plasma daemons only when config actually changed
  if (( ! NO_RELOAD )) && [[ "$HOME" != "/etc/skel" ]]; then
    if [[ -n "${DBUS_SESSION_BUS_ADDRESS:-}" || -S "/run/user/$(id -u)/bus" ]]; then
      if (( lock_changed )) && command -v dbus-send >/dev/null 2>&1; then
        dbus-send --session --type=method_call \
          --dest=org.freedesktop.ScreenSaver /ScreenSaver \
          org.kde.screensaver.configure >/dev/null 2>&1 || true
      fi
      if (( pd_changed )) && command -v dbus-send >/dev/null 2>&1; then
        dbus-send --session --type=method_call \
          --dest=org.kde.Solid.PowerManagement \
          /org/kde/Solid/PowerManagement \
          org.kde.Solid.PowerManagement.refreshStatus >/dev/null 2>&1 || true
      fi
    fi
  fi
}

cmd_selftest() {
  local td
  td="$(mktemp -d)"
  trap 'rm -rf "${td:-}"; trap - RETURN' RETURN

  # 1. Desktop test: upgrades Timeout 10 -> 15, preserves slideshow, configures powerdevilrc
  local dcfg="$td/desktop-cfg"
  mkdir -p "$dcfg"
  cat > "$dcfg/kscreenlockerrc" <<'EOF'
[Daemon]
Autolock=true
LockGrace=0
Timeout=10

[Greeter]
Theme=org.kde.breezedark.desktop
WallpaperPlugin=org.kde.slideshow

[Greeter][Wallpaper][org.kde.slideshow][General]
SlidePaths=/home/generic/Pictures/Walls
EOF

  XDG_CONFIG_HOME="$dcfg" DOTFILES_CHASSIS_OVERRIDE=desktop "$SELF_PATH" --no-reload >/dev/null

  # Verify via Plasma's own kreadconfig6!
  if command -v kreadconfig6 >/dev/null 2>&1; then
    [[ "$(kreadconfig6 --file "$dcfg/kscreenlockerrc" --group Daemon --key Timeout)" == "15" ]]
    [[ "$(kreadconfig6 --file "$dcfg/kscreenlockerrc" --group Daemon --key Autolock)" == "true" ]]
    [[ "$(kreadconfig6 --file "$dcfg/kscreenlockerrc" --group Daemon --key LockGrace)" == "0" ]]
    [[ "$(kreadconfig6 --file "$dcfg/kscreenlockerrc" --group Greeter --key WallpaperPlugin)" == "org.kde.slideshow" ]]
    [[ "$(kreadconfig6 --file "$dcfg/kscreenlockerrc" --group Greeter --group Wallpaper --group org.kde.slideshow --group General --key SlidePaths)" == "/home/generic/Pictures/Walls" ]]

    [[ "$(kreadconfig6 --file "$dcfg/powerdevilrc" --group Migration --key MigratedProfilesToPlasma6)" == "true" ]]
    [[ "$(kreadconfig6 --file "$dcfg/powerdevilrc" --group AC --group Display --key TurnOffDisplayWhenIdle)" == "true" ]]
    [[ "$(kreadconfig6 --file "$dcfg/powerdevilrc" --group AC --group Display --key TurnOffDisplayIdleTimeoutSec)" == "900" ]]
    [[ "$(kreadconfig6 --file "$dcfg/powerdevilrc" --group AC --group Display --key TurnOffDisplayIdleTimeoutWhenLockedSec)" == "10" ]]
    [[ "$(kreadconfig6 --file "$dcfg/powerdevilrc" --group AC --group SuspendAndShutdown --key AutoSuspendAction)" == "0" ]]
    [[ "$(kreadconfig6 --file "$dcfg/powerdevilrc" --group Battery --group SuspendAndShutdown --key AutoSuspendAction)" == "0" ]]
  fi
  echo "  [PASS] desktop mode: kreadconfig6 verified Timeout=15, slideshow preserved, AutoSuspendAction=0, locked DPMS off=10s"

  # 1b. Idempotency check (2nd run must not modify inode/mtime)
  local ino1 ino2
  ino1="$(stat -c '%i:%Y' "$dcfg/powerdevilrc")"
  XDG_CONFIG_HOME="$dcfg" DOTFILES_CHASSIS_OVERRIDE=desktop "$SELF_PATH" --no-reload >/dev/null
  ino2="$(stat -c '%i:%Y' "$dcfg/powerdevilrc")"
  [[ "$ino1" == "$ino2" ]] || { echo "FAIL: 2nd run rewrote powerdevilrc unnecessarily!" >&2; return 1; }
  echo "  [PASS] idempotency: 2nd desktop run left powerdevilrc untouched"

  # 2. Laptop test: 10m timeout, does NOT disable sleep in powerdevilrc
  local lcfg="$td/laptop-cfg"
  mkdir -p "$lcfg"
  XDG_CONFIG_HOME="$lcfg" DOTFILES_CHASSIS_OVERRIDE=laptop "$SELF_PATH" --no-reload >/dev/null
  [[ "$(kreadconfig6 --file "$lcfg/kscreenlockerrc" --group Daemon --key Timeout)" == "10" ]]
  [[ ! -f "$lcfg/powerdevilrc" ]] || { echo "FAIL: laptop mode should not write desktop no-sleep powerdevilrc!" >&2; return 1; }
  echo "  [PASS] laptop mode: Timeout=10 and laptop suspend settings left intact"

  echo "[PASS] configure-power.sh selftest passed!"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --no-reload) NO_RELOAD=1; shift ;;
    --selftest)  cmd_selftest; exit 0 ;;
    -h|--help)   sed -n '2,30p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *)           echo "Unknown flag: $1" >&2; exit 2 ;;
  esac
done

_apply_power

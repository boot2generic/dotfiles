#!/usr/bin/env bash
# config/i3/scripts/power-policy.sh  (deployed to ~/.config/i3/scripts/power-policy.sh)
#
# Chassis-aware X11 / i3 idle auto-lock + DPMS display power policy:
#   • Desktops (non-laptop chassis):
#       - X11 screensaver timeout = 900s (15 min) → triggers `xss-lock` → `lock.sh`
#       - DPMS enabled, off = 910s (displays stay on until 15m auto-lock, and
#         `lock.sh` tightens DPMS off to 10s while locked so displays turn off
#         immediately after locking — manually or automatically).
#   • Laptops (portable/laptop/notebook/convertible DMI chassis or ACPI lid):
#       - X11 screensaver timeout = 600s (10 min), DPMS off = 615s.
#
# Opt-out per host:
#   touch ~/.config/dotfiles-local/keep-power-settings
#
# Usage:
#   power-policy.sh [--print-policy | --selftest]
set -euo pipefail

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

_resolve_timeouts() {
  if _is_laptop; then
    echo "laptop 600 615"
  else
    echo "desktop 900 910"
  fi
}

case "${1:-}" in
  --print-policy)
    read -r role lock_s dpms_s <<<"$(_resolve_timeouts)"
    printf 'role=%s lock_idle_sec=%s dpms_off_sec=%s locked_dpms_off_sec=10\n' "$role" "$lock_s" "$dpms_s"
    exit 0
    ;;
  --selftest)
    out_d="$(DOTFILES_CHASSIS_OVERRIDE=desktop "$0" --print-policy)"
    out_l="$(DOTFILES_CHASSIS_OVERRIDE=laptop  "$0" --print-policy)"
    [[ "$out_d" == "role=desktop lock_idle_sec=900 dpms_off_sec=910 locked_dpms_off_sec=10" ]] \
      || { echo "FAIL desktop policy: $out_d" >&2; exit 1; }
    [[ "$out_l" == "role=laptop lock_idle_sec=600 dpms_off_sec=615 locked_dpms_off_sec=10" ]] \
      || { echo "FAIL laptop policy: $out_l" >&2; exit 1; }
    echo "  [PASS] desktop policy: 900s (15m) auto-lock, 910s unlocked DPMS, 10s locked DPMS"
    echo "  [PASS] laptop policy : 600s (10m) auto-lock, 615s unlocked DPMS, 10s locked DPMS"
    echo "[PASS] i3 power-policy.sh selftest passed!"
    exit 0
    ;;
esac

if [[ -f "${XDG_CONFIG_HOME:-$HOME/.config}/dotfiles-local/keep-power-settings" ]]; then
  exit 0
fi

[[ -n "${DISPLAY:-}" ]] || exit 0
command -v xset >/dev/null 2>&1 || exit 0

read -r _role lock_s dpms_s <<<"$(_resolve_timeouts)"
xset s "$lock_s" 0 >/dev/null 2>&1 || true
xset +dpms dpms 0 0 "$dpms_s" >/dev/null 2>&1 || true

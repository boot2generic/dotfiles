#!/usr/bin/env bash
# config/plasma/configure-steam-wayland.sh
#
# Auto-applies `-cef-disable-gpu` to Steam when an NVIDIA driver is used on
# Wayland, preventing steamwebhelper (XWayland Chromium/CEF) buffer-race
# flickering without affecting hardware-accelerated game rendering (Vulkan/DXVK).
#
# Installs two runtime-aware, non-destructive pieces ONLY when Steam is present:
#   1. ~/.local/bin/steam (0755): detects NVIDIA + Wayland at launch time and
#      prepends `-cef-disable-gpu` (transparently passes through unchanged on
#      X11 fallback sessions or when DOTFILES_STEAM_CEF_GPU=1 is set).
#   2. ~/.local/share/applications/steam.desktop (0644): copies the system
#      steam.desktop and rewrites Exec= lines (including Desktop Actions) to
#      invoke ~/.local/bin/steam so Kickoff, KRunner, panel pins, and steam://
#      protocol links all inherit the Wayland + NVIDIA check automatically.
#
# Usage:
#   configure-steam-wayland.sh [--gpu-vendor=nvidia|amd|intel|none] [--quiet] [--remove]
#   configure-steam-wayland.sh --selftest
set -euo pipefail

MARKER="# Managed by dotfiles: nvidia-wayland-cef-disable-gpu"
GPU_VENDOR_ARG=""
QUIET=0
FORCE_REMOVE=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --gpu-vendor=*) GPU_VENDOR_ARG="${1#--gpu-vendor=}" ;;
    --quiet)        QUIET=1 ;;
    --remove)       FORCE_REMOVE=1 ;;
    --selftest)
      shift
      td="$(mktemp -d)"
      trap 'rm -rf "${td:-}"' EXIT
      mkdir -p "$td/home" "$td/usr/games" "$td/usr/share/applications" "$td/proc/driver/nvidia"
      cat > "$td/usr/games/steam" <<'FAKE_STEAM'
#!/usr/bin/env bash
printf '%s\n' "$*"
FAKE_STEAM
      chmod 0755 "$td/usr/games/steam"
      cat > "$td/usr/share/applications/steam.desktop" <<'FAKE_DESK'
[Desktop Entry]
Name=Steam
Exec=/usr/games/steam %U
Type=Application
Actions=Store;Library;

[Desktop Action Store]
Name=Store
Exec=/usr/games/steam steam://store

[Desktop Action Library]
Name=Library
Exec=steam steam://open/games
FAKE_DESK
      # 1. Deploy under NVIDIA + Plasma Wayland
      HOME="$td/home" DOTFILES_SELFTEST_MODE=1 \
        DOTFILES_STEAM_SYS_BIN="$td/usr/games/steam" \
        DOTFILES_STEAM_SYS_DESKTOP="$td/usr/share/applications/steam.desktop" \
        DOTFILES_NVIDIA_PROC_DIR="$td/proc/driver/nvidia" \
        "$0" --gpu-vendor=nvidia >/dev/null
      [[ -x "$td/home/.local/bin/steam" ]] || { echo "FAIL: wrapper not created" >&2; exit 1; }
      [[ -f "$td/home/.local/share/applications/steam.desktop" ]] || { echo "FAIL: steam.desktop not created" >&2; exit 1; }
      grep -qF "Exec=$td/home/.local/bin/steam %U" "$td/home/.local/share/applications/steam.desktop" \
        || { echo "FAIL: main Exec= not rewritten" >&2; exit 1; }
      grep -qF "Exec=$td/home/.local/bin/steam steam://store" "$td/home/.local/share/applications/steam.desktop" \
        || { echo "FAIL: Desktop Action Store Exec= not rewritten" >&2; exit 1; }
      grep -qF "Exec=$td/home/.local/bin/steam steam://open/games" "$td/home/.local/share/applications/steam.desktop" \
        || { echo "FAIL: Desktop Action Library Exec= not rewritten" >&2; exit 1; }
      # 2. Wayland + NVIDIA launch MUST inject -cef-disable-gpu once
      out_wl="$(HOME="$td/home" XDG_SESSION_TYPE=wayland WAYLAND_DISPLAY=wayland-0 \
        DOTFILES_SELFTEST_MODE=1 DOTFILES_STEAM_SYS_BIN="$td/usr/games/steam" \
        DOTFILES_NVIDIA_PROC_DIR="$td/proc/driver/nvidia" \
        "$td/home/.local/bin/steam" steam://store)"
      [[ "$out_wl" == "-cef-disable-gpu steam://store" ]] \
        || { echo "FAIL: Wayland+NVIDIA expected '-cef-disable-gpu steam://store', got '$out_wl'" >&2; exit 1; }
      # 2b. No duplicate flag if caller already passed -cef-disable-gpu
      out_dup="$(HOME="$td/home" XDG_SESSION_TYPE=wayland WAYLAND_DISPLAY=wayland-0 \
        DOTFILES_SELFTEST_MODE=1 DOTFILES_STEAM_SYS_BIN="$td/usr/games/steam" \
        DOTFILES_NVIDIA_PROC_DIR="$td/proc/driver/nvidia" \
        "$td/home/.local/bin/steam" -cef-disable-gpu steam://store)"
      [[ "$out_dup" == "-cef-disable-gpu steam://store" ]] \
        || { echo "FAIL: duplicate flag injected: '$out_dup'" >&2; exit 1; }
      # 3. X11 launch MUST NOT inject -cef-disable-gpu
      out_x11="$(HOME="$td/home" XDG_SESSION_TYPE=x11 WAYLAND_DISPLAY="" \
        DOTFILES_SELFTEST_MODE=1 DOTFILES_STEAM_SYS_BIN="$td/usr/games/steam" \
        DOTFILES_NVIDIA_PROC_DIR="$td/proc/driver/nvidia" \
        "$td/home/.local/bin/steam" steam://store)"
      [[ "$out_x11" == "steam://store" ]] \
        || { echo "FAIL: X11 should not inject flag, got '$out_x11'" >&2; exit 1; }
      # 4. Opt-out env DOTFILES_STEAM_CEF_GPU=1 MUST bypass flag
      out_opt="$(HOME="$td/home" XDG_SESSION_TYPE=wayland WAYLAND_DISPLAY=wayland-0 \
        DOTFILES_STEAM_CEF_GPU=1 DOTFILES_SELFTEST_MODE=1 \
        DOTFILES_STEAM_SYS_BIN="$td/usr/games/steam" \
        DOTFILES_NVIDIA_PROC_DIR="$td/proc/driver/nvidia" \
        "$td/home/.local/bin/steam" steam://store)"
      [[ "$out_opt" == "steam://store" ]] \
        || { echo "FAIL: DOTFILES_STEAM_CEF_GPU=1 did not opt out: '$out_opt'" >&2; exit 1; }
      # 5. Non-NVIDIA teardown MUST remove managed files cleanly
      HOME="$td/home" DOTFILES_SELFTEST_MODE=1 \
        DOTFILES_STEAM_SYS_BIN="$td/usr/games/steam" \
        DOTFILES_STEAM_SYS_DESKTOP="$td/usr/share/applications/steam.desktop" \
        DOTFILES_NVIDIA_PROC_DIR="$td/nonexistent" \
        "$0" --gpu-vendor=amd >/dev/null
      [[ ! -e "$td/home/.local/bin/steam" && ! -e "$td/home/.local/share/applications/steam.desktop" ]] \
        || { echo "FAIL: non-NVIDIA teardown left managed Steam files behind" >&2; exit 1; }
      echo "[PASS] configure-steam-wayland.sh selftest passed!"
      exit 0
      ;;
    -h|--help)
      sed -n '2,18p' "$0" | sed 's/^# \{0,1\}//'
      exit 0 ;;
    *) echo "Unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done

# Env path overrides are ONLY honored during non-root selftest under /tmp/*
SELFTEST_ACTIVE=0
if [[ "${DOTFILES_SELFTEST_MODE:-0}" == "1" ]] && (( EUID != 0 )); then
  _ok=1
  for _p in "${DOTFILES_STEAM_SYS_BIN:-}" "${DOTFILES_STEAM_SYS_DESKTOP:-}" "${DOTFILES_NVIDIA_PROC_DIR:-}"; do
    if [[ -n "$_p" && "$_p" != /tmp/* ]]; then
      _ok=0; break
    fi
  done
  (( _ok )) && SELFTEST_ACTIVE=1
fi

if (( SELFTEST_ACTIVE )); then
  SYS_BIN="${DOTFILES_STEAM_SYS_BIN:-/usr/games/steam}"
  SYS_DESKTOP="${DOTFILES_STEAM_SYS_DESKTOP:-/usr/share/applications/steam.desktop}"
  NV_PROC_DIR="${DOTFILES_NVIDIA_PROC_DIR:-/proc/driver/nvidia}"
else
  SYS_BIN=""
  for _cand in /usr/games/steam /usr/bin/steam; do
    [[ -x "$_cand" ]] && { SYS_BIN="$_cand"; break; }
  done
  SYS_DESKTOP="/usr/share/applications/steam.desktop"
  NV_PROC_DIR="/proc/driver/nvidia"
fi

WRAPPER_DST="${HOME}/.local/bin/steam"
DESKTOP_DST="${HOME}/.local/share/applications/steam.desktop"

_say_ok() { (( QUIET )) || echo "[ok] $*"; }
_say_log() { (( QUIET )) || echo "[*] $*"; }

_remove_managed() {
  local f removed=0
  for f in "$WRAPPER_DST" "$DESKTOP_DST"; do
    if [[ -f "$f" && ! -L "$f" ]] && grep -qF "$MARKER" "$f" 2>/dev/null; then
      rm -f "$f"
      removed=1
    fi
  done
  if (( removed )) && command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database "${HOME}/.local/share/applications" >/dev/null 2>&1 || true
  fi
}

if (( FORCE_REMOVE )); then
  _remove_managed
  exit 0
fi

# Detect NVIDIA driver presence (either passed by local_setup.sh or live kernel)
HAS_NVIDIA=0
if [[ "$GPU_VENDOR_ARG" == "nvidia" ]] \
   || [[ -d "$NV_PROC_DIR" ]] \
   || { [[ -z "$GPU_VENDOR_ARG" ]] && grep -q '^nvidia ' /proc/modules 2>/dev/null; }; then
  HAS_NVIDIA=1
fi

if (( ! HAS_NVIDIA )); then
  _remove_managed
  exit 0
fi

# Never create a fake ~/.local/bin/steam stub if Steam isn't installed
if [[ -z "$SYS_BIN" || ! -x "$SYS_BIN" ]]; then
  _remove_managed
  _say_log "Steam not installed yet — skipping NVIDIA Wayland -cef-disable-gpu wrapper (will auto-apply on login once installed)"
  exit 0
fi

# 1. Write runtime-aware ~/.local/bin/steam wrapper (only adds -cef-disable-gpu
#    when live session is Wayland + NVIDIA driver is loaded).
mkdir -p "${HOME}/.local/bin"
_tmp_w="$(mktemp "${HOME}/.local/bin/.steam.XXXXXX")"
cat > "$_tmp_w" <<'WRAPPER_EOF'
#!/usr/bin/env bash
# Managed by dotfiles: nvidia-wayland-cef-disable-gpu
# Disables Steam's XWayland CEF GPU web-view compositing on NVIDIA + Wayland
# (eliminates UI flickering without impacting game Vulkan/DXVK performance).
# Set DOTFILES_STEAM_CEF_GPU=1 to opt out for testing.
set -euo pipefail

SELFTEST_ACTIVE=0
if [[ "${DOTFILES_SELFTEST_MODE:-0}" == "1" ]] && (( EUID != 0 )); then
  _ok=1
  for _p in "${DOTFILES_STEAM_SYS_BIN:-}" "${DOTFILES_NVIDIA_PROC_DIR:-}"; do
    if [[ -n "$_p" && "$_p" != /tmp/* ]]; then
      _ok=0; break
    fi
  done
  (( _ok )) && SELFTEST_ACTIVE=1
fi

REAL_STEAM=""
if (( SELFTEST_ACTIVE )) && [[ -n "${DOTFILES_STEAM_SYS_BIN:-}" && -x "${DOTFILES_STEAM_SYS_BIN}" ]]; then
  REAL_STEAM="${DOTFILES_STEAM_SYS_BIN}"
else
  for _cand in /usr/games/steam /usr/bin/steam; do
    if [[ -x "$_cand" && ! "$_cand" -ef "$0" ]]; then
      REAL_STEAM="$_cand"
      break
    fi
  done
fi
[[ -n "$REAL_STEAM" ]] || { echo "steam binary not found" >&2; exit 127; }

NV_PROC="/proc/driver/nvidia"
(( SELFTEST_ACTIVE )) && [[ -n "${DOTFILES_NVIDIA_PROC_DIR:-}" ]] && NV_PROC="${DOTFILES_NVIDIA_PROC_DIR}"

IS_WAYLAND=0
if [[ "${XDG_SESSION_TYPE:-}" == "wayland" || -n "${WAYLAND_DISPLAY:-}" ]]; then
  IS_WAYLAND=1
fi

HAS_FLAG=0
for _a in "$@"; do
  [[ "$_a" == "-cef-disable-gpu" ]] && { HAS_FLAG=1; break; }
done

if [[ "${DOTFILES_STEAM_CEF_GPU:-0}" != "1" ]] \
   && (( IS_WAYLAND && ! HAS_FLAG )) \
   && [[ -d "$NV_PROC" ]]; then
  exec "$REAL_STEAM" -cef-disable-gpu "$@"
fi
exec "$REAL_STEAM" "$@"
WRAPPER_EOF
chmod 0755 "$_tmp_w"
mv -f "$_tmp_w" "$WRAPPER_DST"

# 2. Mirror /usr/share/applications/steam.desktop into ~/.local/share/applications/
#    rewriting Exec= lines to invoke ~/.local/bin/steam (so desktop/KRunner/URL
#    launches also inherit the dynamic Wayland + NVIDIA check).
if [[ -f "$SYS_DESKTOP" && ! -L "$SYS_DESKTOP" ]]; then
  # Respect user-authored custom steam.desktop unless it's absent or managed by us
  if [[ ! -e "$DESKTOP_DST" ]] || { [[ -f "$DESKTOP_DST" && ! -L "$DESKTOP_DST" ]] && grep -qF "$MARKER" "$DESKTOP_DST" 2>/dev/null; }; then
    mkdir -p "${HOME}/.local/share/applications"
    /usr/bin/python3 -I - "$SYS_DESKTOP" "$DESKTOP_DST" "$WRAPPER_DST" "$MARKER" <<'PYEOF'
import os, re, sys, tempfile
from pathlib import Path

src, dst, wrapper, marker = sys.argv[1:5]
lines = Path(src).read_text(encoding="utf-8", errors="ignore").splitlines()
out = [marker]
exec_re = re.compile(r"^Exec=(?:/usr/games/steam|/usr/bin/steam|steam)(\s|$)")
for ln in lines:
    m = exec_re.match(ln)
    if m:
        rest = ln[m.end(0) - len(m.group(1)):]
        out.append(f"Exec={wrapper}{rest}")
    else:
        out.append(ln)
content = "\n".join(out) + "\n"
dst_dir = os.path.dirname(dst)
fd, tmp = tempfile.mkstemp(prefix=".steam-desktop.", dir=dst_dir)
try:
    os.write(fd, content.encode("utf-8"))
    os.fchmod(fd, 0o644)
finally:
    os.close(fd)
os.replace(tmp, dst)
PYEOF
    if command -v update-desktop-database >/dev/null 2>&1; then
      update-desktop-database "${HOME}/.local/share/applications" >/dev/null 2>&1 || true
    fi
  fi
fi

_say_ok "Steam NVIDIA+Wayland fix active (${WRAPPER_DST} → -cef-disable-gpu on Wayland)"

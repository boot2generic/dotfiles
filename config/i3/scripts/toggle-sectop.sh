#!/usr/bin/env bash
# ~/.config/i3/scripts/toggle-sectop.sh
# Toggle the interactive floating `sectop` security console on i3/X11.
# Bound to Mod+Shift+s and left-click on the Polybar `security` pill.
set -euo pipefail

if command -v i3-msg >/dev/null 2>&1 \
   && i3-msg -t get_tree 2>/dev/null | grep -q '"instance":"dotfiles-sectop"'; then
  i3-msg '[instance="dotfiles-sectop"] scratchpad show, move position center' >/dev/null 2>&1 || true
  exit 0
fi

if [[ -x "$HOME/.local/bin/sectop" ]]; then
  CMD="$HOME/.local/bin/sectop"
elif [[ -f "$HOME/.config/conky/sectop.py" ]]; then
  CMD="/usr/bin/python3 -I -B -X pycache_prefix=/dev/null/no-pyc $HOME/.config/conky/sectop.py"
else
  exit 1
fi

if command -v alacritty >/dev/null 2>&1; then
  # shellcheck disable=SC2086
  exec alacritty --class dotfiles-sectop,dotfiles-sectop \
    --title "Security Panel (sectop)" -e $CMD
elif command -v x-terminal-emulator >/dev/null 2>&1; then
  # shellcheck disable=SC2086
  exec x-terminal-emulator -e $CMD
fi

#!/usr/bin/env bash
# ~/.config/i3/scripts/toggle-notes.sh
# Toggle the floating `Cyber Notes` Markdown scratchpad on i3/X11.
# Bound to Mod+Shift+n — edits the exact same ~/.local/share/dotfiles/notes/
# files as the Plasma 6 `org.dotfiles.cybernotes` desktop widget and `notes` CLI.
set -euo pipefail

if command -v i3-msg >/dev/null 2>&1 \
   && i3-msg -t get_tree 2>/dev/null | grep -q '"instance":"dotfiles-notes"'; then
  i3-msg '[instance="dotfiles-notes"] scratchpad show, move position center' >/dev/null 2>&1 || true
  exit 0
fi

if [[ -x "$HOME/.local/bin/notes" ]]; then
  CMD="$HOME/.local/bin/notes"
else
  exit 1
fi

if command -v alacritty >/dev/null 2>&1; then
  exec alacritty --class dotfiles-notes,dotfiles-notes \
    --title "Cyber Notes (quicknotes.md)" -e "$CMD"
elif command -v x-terminal-emulator >/dev/null 2>&1; then
  exec x-terminal-emulator -e "$CMD"
fi

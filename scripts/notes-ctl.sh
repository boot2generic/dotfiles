#!/usr/bin/env bash
# scripts/notes-ctl.sh
#
# Cross-profile plain-Markdown sticky notes CLI (`notes` / `cybernotes`).
# Backed by ~/.local/share/plasma_notes (mode 0700, files 0600) with a
# convenience symlink at ~/.local/share/dotfiles/notes so the Plasma 6
# `org.dotfiles.cybernotes` desktop widget, i3 scratchpad (Mod+Shift+n),
# terminal/tmux, and SSH sessions all edit the exact same files with live
# KDirWatch 2-way sync.
#
# Usage:
#   notes                  # open quicknotes.md in $EDITOR (nvim)
#   notes todo             # open todo.md
#   notes scratch          # open scratch.md
#   notes <name>           # open <name>.md (alphanumeric/._- only)
#   notes add <text...>    # append `- [ ] <text>` to quicknotes.md
#   notes show [tab]       # print note contents to terminal
#   notes list             # list all notes with line & open-task counts
#   notes path [tab]       # print canonical file path
#   notes --gui            # toggle floating Cyber Notes GUI window (Meta+Shift+N)
#   notes --init-only      # initialize 0700 dir, symlink, starter note
set -euo pipefail
umask 077

NOTES_REAL_DIR="${HOME}/.local/share/plasma_notes"
NOTES_LINK_DIR="${HOME}/.local/share/dotfiles/notes"

init_store() {
  mkdir -p -m 0700 "${NOTES_REAL_DIR}" "${HOME}/.local/share/dotfiles"
  chmod 0700 "${NOTES_REAL_DIR}" 2>/dev/null || true

  # Point ~/.local/share/dotfiles/notes -> ../plasma_notes so both paths are
  # identical; migrate any files if a plain directory existed previously.
  if [[ -d "${NOTES_LINK_DIR}" && ! -L "${NOTES_LINK_DIR}" ]]; then
    local _f
    for _f in "${NOTES_LINK_DIR}"/*.md; do
      [[ -f "$_f" && ! -L "$_f" ]] || continue
      cp -n --no-dereference "$_f" "${NOTES_REAL_DIR}/" 2>/dev/null || true
    done
    rm -rf "${NOTES_LINK_DIR}"
  fi
  if [[ ! -L "${NOTES_LINK_DIR}" ]]; then
    ln -s "../plasma_notes" "${NOTES_LINK_DIR}"
  fi

  local quick="${NOTES_REAL_DIR}/quicknotes.md"
  if [[ ! -f "$quick" ]]; then
    cat > "$quick" <<'EOF'
# Quick Notes
- [ ] Click here to edit on desktop, or run `notes` in terminal
- [ ] Switch tabs above: QUICK · TODO · SCRATCH
- [ ] Quick append from shell: `notes add "remember this"`
EOF
    chmod 0600 "$quick"
  fi
  # Tighten permissions on any existing markdown notes
  find "${NOTES_REAL_DIR}" -maxdepth 1 -type f -name '*.md' -exec chmod 0600 {} + 2>/dev/null || true
}

resolve_note_file() {
  local name="${1:-quick}"
  case "$name" in
    ""|quick|quicknotes|quicknotes.md)
      printf '%s\n' "${NOTES_REAL_DIR}/quicknotes.md" ;;
    todo|todo.md)
      printf '%s\n' "${NOTES_REAL_DIR}/todo.md" ;;
    scratch|scratch.md)
      printf '%s\n' "${NOTES_REAL_DIR}/scratch.md" ;;
    *)
      # Strip optional .md suffix and strictly validate filename (no traversal)
      local clean="${name%.md}"
      if [[ ! "$clean" =~ ^[A-Za-z0-9._-]+$ || "$clean" == *".."* ]]; then
        echo "error: invalid note name '${name}' (allowed: letters, digits, ., _, -)" >&2
        return 1
      fi
      printf '%s\n' "${NOTES_REAL_DIR}/${clean}.md" ;;
  esac
}

run_editor() {
  local target="$1"
  if [[ -n "${EDITOR:-}" ]]; then
    local -a ed_cmd=()
    read -r -a ed_cmd <<< "${EDITOR}"
    if (( ${#ed_cmd[@]} > 0 )) && command -v "${ed_cmd[0]}" >/dev/null 2>&1; then
      "${ed_cmd[@]}" "$target"
      return $?
    fi
  fi
  local cand
  for cand in nvim vim nano vi; do
    if command -v "$cand" >/dev/null 2>&1; then
      "$cand" "$target"
      return $?
    fi
  done
  echo "error: no editor found" >&2
  return 1
}

init_store

cmd="${1:-}"
case "$cmd" in
  --init-only)
    exit 0
    ;;
  --gui|gui)
    if [[ "${XDG_CURRENT_DESKTOP:-}" == *KDE* ]] && command -v plasmawindowed >/dev/null 2>&1; then
      if pgrep -u "${UID}" -f "plasmawindowed.*org\\.dotfiles\\.cybernotes" >/dev/null 2>&1; then
        pkill -u "${UID}" -f "plasmawindowed.*org\\.dotfiles\\.cybernotes" >/dev/null 2>&1 || true
        exit 0
      fi
      nohup plasmawindowed org.dotfiles.cybernotes >/dev/null 2>&1 &
      disown || true
      exit 0
    fi
    if command -v alacritty >/dev/null 2>&1; then
      exec alacritty --class CyberNotes,CyberNotes -T "Cyber Notes" -e "$0" quick
    elif command -v konsole >/dev/null 2>&1; then
      exec konsole -e "$0" quick
    fi
    exec "$0" quick
    ;;
  -h|--help)
    sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'
    exit 0
    ;;
  add|-a)
    shift
    if [[ $# -eq 0 ]]; then
      echo "usage: notes add <text...>" >&2
      exit 2
    fi
    target="${NOTES_REAL_DIR}/quicknotes.md"
    printf -- '- [ ] %s\n' "$*" >> "$target"
    chmod 0600 "$target"
    echo "[ok] added to ${NOTES_LINK_DIR}/quicknotes.md: - [ ] $*"
    ;;
  show|cat|-l)
    shift || true
    target="$(resolve_note_file "${1:-quick}")"
    if [[ ! -f "$target" ]]; then
      echo "(empty — ${target} not created yet)"
      exit 0
    fi
    if [[ -t 1 ]]; then
      if command -v batcat >/dev/null 2>&1; then
        exec batcat --style=plain --language=md "$target"
      elif command -v bat >/dev/null 2>&1; then
        exec bat --style=plain --language=md "$target"
      fi
    fi
    exec cat "$target"
    ;;
  list|ls)
    echo "Notes directory: ${NOTES_LINK_DIR} (0700)"
    found=0
    for f in "${NOTES_REAL_DIR}"/*.md; do
      [[ -f "$f" ]] || continue
      found=1
      base="$(basename "$f")"
      lines="$(wc -l < "$f" | tr -d ' ')"
      open_t="$(grep -c '^[[:space:]]*- \[ \]' "$f" 2>/dev/null || true)"
      printf '  %-20s %4s lines  (%s open tasks)\n' "$base" "$lines" "$open_t"
    done
    (( found == 1 )) || echo "  (no .md notes yet)"
    ;;
  path)
    shift || true
    target="$(resolve_note_file "${1:-quick}")"
    printf '%s\n' "${NOTES_LINK_DIR}/$(basename "$target")"
    ;;
  *)
    target="$(resolve_note_file "${cmd:-quick}")"
    touch "$target"
    chmod 0600 "$target"
    run_editor "$target"
    chmod 0600 "$target" 2>/dev/null || true
    ;;
esac

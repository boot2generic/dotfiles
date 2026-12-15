# Project Instructions (dotfiles)

## Research / R&D scratch space
- All agent research, fetched sources, experiment notes, and test
  artifacts go under **`.research/`** — never `/tmp` (except genuinely
  ephemeral runtime files that die with the process).
- Layout: `context/` (kept reference material) · `fetch/` (raw downloads,
  named `<origin>-<ref>-<what>.<ext>`) · `notes/` (experiment findings,
  one file per topic) · `plasma/` (conky→widget migration experiments +
  test harness) · `tmp/` (throwaway).
- When a scratch file becomes a deliverable, move it into the real tree
  (`config/`, `scripts/`, `readme/`) and delete it from `.research/`.
- `.research/` is git-ignored; it is never deployed by local_setup.sh.

## Environment notes
- The development KVM VM is a live Debian 13 test box with the dotfiles
  provisioned (`~/.config/conky/`, sddm, plasma-desktop 6.3).
- Plasma test session harness lives in `~/.plasma-test/` (Xvfb :99 +
  startplasma-x11); harness scripts are kept in `.research/plasma/`.
- Drive the live desktop via D-Bus: `qdbus6 org.kde.plasmashell /PlasmaShell …`,
  `qdbus6 org.kde.KWin /KWin reconfigure`. Screenshots: `DISPLAY=:99 scrot`.

## Repo conventions
- `local_setup.sh` is the single entry point; config is deployed from
  `config/<tool>/` via `CONFIG_MAP_*` or explicit plasma `install -D` lines.
- Plasma-side destinations under `~/.local/share` are SHARED dirs — deploy
  with `install -D` per file, never `rsync --delete` (see deploy_one note).
- Keep i3/X11 path intact; plasma work must be additive.

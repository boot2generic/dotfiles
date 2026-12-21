# Repository Instructions (dotfiles)

This page defines scratch-space rules, test environment details, and deployment conventions for contributors and automated agents.

## Research and Scratch Space

- Store all research notes, fetched sources, experiment scripts, and test artifacts under `.research/`.
- Do not write scratch files to `/tmp` unless they are ephemeral runtime files deleted on process exit.
- Follow the `.research/` layout:
  - `context/` — retained reference material.
  - `fetch/` — raw downloads named `<origin>-<ref>-<what>.<ext>`.
  - `notes/` — experiment findings (one file per topic).
  - `plasma/` — Plasma widget experiments and test harness scripts.
  - `tmp/` — throwaway scratch files.
- Move completed deliverables into `config/`, `scripts/`, or `readme/`, then delete the scratch copy from `.research/`.
- `.research/` is excluded from version control and is never deployed by `local_setup.sh`.

## Test Environment

- The development KVM VM runs Debian 13 with provisioned dotfiles (`~/.config/conky/`, SDDM, and Plasma 6.3).
- The Plasma headless test harness resides in `~/.plasma-test/` (`Xvfb :99` and `startplasma-x11`); harness scripts reside in `.research/plasma/`.
- Drive the live Plasma session over D-Bus with `qdbus6 org.kde.plasmashell /PlasmaShell ...` and `qdbus6 org.kde.KWin /KWin reconfigure`.
- Capture headless display screenshots with `DISPLAY=:99 scrot`.

## Repository Conventions

- `local_setup.sh` is the single entry point for installation, deployment, validation, and security controls.
- Deploy tool configurations from `config/<tool>/` through `CONFIG_MAP_*` or explicit `install -D` commands.
- Never use `rsync --delete` against shared directories under `~/.local/share`; deploy individual files with `install -D`.
- Keep the i3/X11 desktop path intact. All KDE Plasma additions must remain additive.
- Store runtime per-app lockfiles outside the repository in `~/.local/state/dotfiles/locks/` (or `/var/lib/dotfiles/locks` when root).

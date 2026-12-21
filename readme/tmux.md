# tmux Terminal Multiplexer

Parent: [README.md](../README.md)

This page documents session management, the SSH nested-session guard, keybindings, copy mode, `fzf` helpers, and session persistence for `tmux`.

- **Configuration:** `~/.config/tmux/tmux.conf` (deployed from `config/tmux/tmux.conf`)
- **Prefix key:** `Ctrl-b` (press `Ctrl-b`, release, then press the command key)
- **Reload:** Press `prefix R`.

## Auto-Start and SSH Nested-Session Guard

Local desktop terminals auto-start or reattach to a detached `tmux` session from `~/.zshrc`. Incoming SSH sessions (`$SSH_CONNECTION` or `$SSH_TTY`) and shells inside an outer multiplexer (`TERM=tmux*` or `screen*`) skip auto-start, so SSHing from a local `tmux` session does not nest a remote `tmux` session.

| Task | Command |
|---|---|
| Start or attach `tmux` manually over SSH | `tmux` or `tmux a` |
| Skip auto-start for one local shell | `NO_TMUX=1 zsh` |
| Opt a remote host into auto-start (non-tmux client) | `mkdir -p ~/.config/dotfiles-local && touch ~/.config/dotfiles-local/ssh-auto-tmux` |

## Session Commands and Aliases

```bash
tmux                      # Start an unnamed session
tmux new -s work          # Start a named session
tmux ls                   # List active sessions
tmux attach -t work       # Reattach to a session (short form: tmux a)
tmux kill-session -t work # Terminate a session
```

Shell aliases in `~/.zshrc`: `t` (`tmux`), `ta <name>` (attach), `tl` (list), and `tn <name>` (new).

## Panes, Windows, and Sessions

Splits and new windows inherit the current pane working directory.

| Keys | Action |
|---|---|
| `prefix %` / `prefix "` | Split pane horizontally (side by side) / vertically (stacked) |
| `Ctrl-h/j/k/l` | Move between panes without prefix (editor-aware) |
| `prefix h/j/k/l` | Move between panes with prefix |
| `prefix H/J/K/L` | Resize current pane by 5 cells |
| `prefix q` / `prefix x` | Display pane numbers / close current pane |
| `prefix c` | Create a new window in the current directory |
| `Shift+Left` / `Shift+Right` | Switch to previous / next window |
| `prefix Tab` / `prefix b` | Toggle last window / open window chooser |
| `prefix r` / `prefix W` | Rename window and pane / rename window only |
| `prefix X` / `prefix 1..9` | Close current window / jump to window `N` |
| `prefix S` / `prefix N` | Interactive session chooser / create named session |
| `prefix $` / `prefix d` | Rename current session / detach from session |

`Ctrl-h/j/k/l` forwards keystrokes to the active editor when the focused pane runs `vim`, `view`, `vimdiff`, `nvim`, `nvimx`, `nvimdiff`, `nvim-qt`, `helix`, or `hx` (following the `vim-tmux-navigator` pattern).

## Copy Mode (vi Keys)

Mouse selection is enabled and copies to the system clipboard on release via `tmux-yank` (`wl-copy` on Wayland, `xclip` on X11).

| Keys | Action |
|---|---|
| `prefix Enter` | Enter copy mode |
| `h/j/k/l` | Move cursor |
| `/` or `?` | Search forward or backward |
| `v` / `V` / `Ctrl-v` | Start character / line / block selection |
| `y` / `Y` | Copy selection / copy to end of line to system clipboard |
| `Esc` / `q` | Cancel selection / exit copy mode |

## fzf Integrations

Each binding opens a temporary `fzf` window that closes after selection.

> **Note:** The `tmux-fzf` plugin uses `prefix F` (uppercase) so it does not conflict with the file opener on `prefix C-f`.

| Keys | Source | Action |
|---|---|---|
| `prefix C-f` | Files under `~` | Open selected file in `$EDITOR` (`nvim`) |
| `prefix C-p` | Paths under `~` | Paste selected path into the previous pane |
| `prefix C-g` | Live grep across code files in `~` | Open matched file at the matched line |
| `prefix F` | `tmux-fzf` plugin | Manage sessions, windows, panes, commands, keybinds, clipboard, or processes |

## Persistence and Utilities

`tmux-continuum` saves session layout and Neovim sessions every 10 minutes and restores them automatically when `tmux` starts after a reboot.

> **Note:** `@resurrect-capture-pane-contents` is set to `off` so pane scrollback containing credentials is never written to disk in plaintext.

| Keys | Action |
|---|---|
| `prefix Ctrl-s` / `prefix Ctrl-r` | Save session immediately / restore last saved session |
| `prefix R` / `prefix t` | Reload `tmux.conf` / display 24-hour clock (`Esc` to close) |
| `prefix ?` / `prefix :` | List all keybindings / open `tmux` command prompt |
| `prefix I` / `prefix U` / `prefix Alt-u` | TPM: install / update / remove plugins |

## Customization

Edit `~/.config/tmux/tmux.conf` and press `prefix R` to reload. Plugins are managed by [tpm](https://github.com/tmux-plugins/tpm) under `~/.tmux/plugins/` via `set -g @plugin '...'`.

```tmux
# Add Ctrl-a as a secondary prefix alongside Ctrl-b
set -g prefix2 C-a
bind C-a send-prefix
```

## Further Reading

- `man tmux`
- [tmux Wiki](https://github.com/tmux/tmux/wiki)
- [config/tmux/tmux.conf](../config/tmux/tmux.conf)

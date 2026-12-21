# zsh, Oh My Zsh, and Starship

Parent: [README.md](../README.md)

This page documents the interactive shell stack, SSH tmux guard, isolated history, keybindings, aliases, and custom functions. The stack combines `zsh`, `oh-my-zsh`, `starship`, `zsh-autosuggestions`, and `zsh-syntax-highlighting`.

- **Shell configuration:** `~/.zshrc` (deployed from `config/zsh/.zshrc`)
- **Prompt configuration:** `~/.config/starship/starship.toml`
- **Framework directory:** `~/.oh-my-zsh/`
- **Reload:** Run `reload` (alias for `source ~/.zshrc`).

## Default Shell

The installer sets `zsh` as the login shell with `usermod -s /usr/bin/zsh $USER`.

1. Run `sudo chsh -s "$(command -v zsh)" $USER` to change the shell manually.
2. Log out and log in again to apply the change.

To use `bash` temporarily, run `bash`. To revert permanently, run `chsh -s /bin/bash`.

## tmux Auto-Start and SSH Guard

Local desktop terminals automatically start or reattach to a detached `tmux` session at the top of `~/.zshrc`. Incoming SSH sessions (`$SSH_CONNECTION` or `$SSH_TTY`) and shells already inside a multiplexer (`TERM=tmux*` or `screen*`) skip auto-start so SSH sessions from a local `tmux` pane never nest `tmux`.

| Goal | Command |
|---|---|
| Start or attach `tmux` manually on a remote host | `tmux` or `tmux a` |
| Skip auto-start for one local shell | `NO_TMUX=1 zsh` |
| Enable auto-start on a dedicated remote host (non-tmux client) | `mkdir -p ~/.config/dotfiles-local && touch ~/.config/dotfiles-local/ssh-auto-tmux` |

## Starship Prompt

Starship renders a multi-line prompt displaying username and host (in SSH or containers), truncated path, Git branch and status, active language versions (Python venv, Node, Rust), exit code (red `✗`), background job count (`>= 1`), command duration (`> 1 s`), and a cyan `❯` symbol (red after errors).

Run `starship explain` to inspect active modules. To disable Starship, comment out `eval "$(starship init zsh)"` in `~/.zshrc` and run `reload`.

## Completion, History, and ZLE Hotkeys

Tab completion is case-insensitive (`m:{a-zA-Z}={A-Za-z}`) and uses `LS_COLORS`. Press `Tab` to open the menu, `Tab` again to cycle forward, `Shift+Tab` to cycle backward, and `Esc` to cancel.

History is isolated per pane and terminal (`SHARE_HISTORY` is off): each tmux pane writes to `~/.local/state/zsh/history/tmux-pane-<N>.hist` and each standalone terminal writes to `term-<PID>.hist` (mode `0600`, pruned after 30 days). Safe commands also mirror to `~/.zsh_history` (`0600`) for `Ctrl-r` search; commands starting with a space or matching secret patterns are filtered by `zshaddhistory`.

| Keys | Action |
|---|---|
| `Up` / `Down` | Browse current pane or terminal history |
| `Ctrl-r` | Search shell history with `fzf` |
| `Ctrl-t` | Insert a file path selected with `fzf` (`rg` then `fd`, includes hidden, excludes `.git/`) |
| `Alt-c` | Change directory using `fzf` |
| `Ctrl-X t` | Prefill `set-title ` on the prompt line |
| Double-`Esc` | Prepend `sudo ` to the current command |
| `!!` / `!$` / `!*` | Repeat last command / last argument / all arguments |

## Oh My Zsh Plugins

| Plugin | Function |
|---|---|
| `git` | Adds Git aliases (`g`, `gs`, `ga`, `gc`, `gp`, `gl`, `gd`, `gco`, `gcb`, `gst`) |
| `sudo` | Prepends `sudo ` on double-`Esc` |
| `colored-man-pages` | Colorizes `man` pages |
| `command-not-found` | Suggests packages for missing commands |
| `docker` | Provides Docker subcommand completion |
| `fzf` | Binds `Ctrl-r`, `Ctrl-t`, and `Alt-c` |
| `zsh-autosuggestions` | Displays inline history suggestions (`Right` arrow accepts) |
| `zsh-syntax-highlighting` | Highlights valid commands in green and invalid commands in red |

## Aliases

| Category | Aliases |
|---|---|
| Editor | `vim`, `vi`, `v` -> `nvim` |
| Listing | `ls` (`ls --color=auto`), `ll` (`ls -alFh`), `la` (`ls -A`), `l` (`ls -lh`), `lt` (`ls -alFht`) |
| Navigation | `..` (`cd ..`), `...` (`cd ../..`), `....` (`cd ../../..`), `~` (`cd ~`) |
| Search & Paging | `grep`/`fgrep`/`egrep` (color), `cat` (`bat --paging=never`), `catp` (`bat`) |
| tmux | `t` (`tmux`), `ta <name>`, `tl`, `tn <name>` |
| System | `free` (`free -h`), `top` (`htop`), `ports` (`ss -tulpn`), `df` (`grc df -h`), `du` (`grc du -h`) |
| Colorizers (`grc`) | `netstat`, `ping`, `traceroute`, `ps`, `df`, `du`, `ifconfig`, `ip`, `dig`, `lsblk`, `lspci` |
| Security | `sectop` / `secpanel` -> 37-check live security and network console (works over SSH/`tmux`) |
| Sandbox | `sbx <cmd>` -> Bubblewrap (`bwrap`) sandbox (`~/.local/bin/dotfiles-sandbox`), masks `~/.ssh`, `~/.gnupg`, cloud tokens, and histories; locks `~/.zshrc` and `~/.config/autostart` read-only |
| Offline Sandbox | `sbx-offline <cmd>` -> Same Bubblewrap sandbox with `--no-net` |

## Custom Functions

| Function | Action |
|---|---|
| `mkcd <dir>` | Create `<dir>` with `mkdir -p` and change into it |
| `ff [dir]` | Pick a file under `[dir]` with `fzf` and open it in `nvim` |
| `fcd [dir]` | Pick a directory under `[dir]` with `fzf` and change into it |
| `fcp [dir]` | Pick any path under `[dir]` with `fzf` and copy it to the clipboard |
| `set-title <text>` | Set a persistent terminal titlebar; call without arguments to restore Oh My Zsh auto-titling |
| `reload` | Source `~/.zshrc` |
| `zshconfig` | Open `~/.zshrc` in `nvim` |

> **Note:** `set-title` avoids the name `title` because Oh My Zsh uses an internal `title` function in `precmd` and `preexec` hooks. `Ctrl-X t` is unbound in default `zsh` and Oh My Zsh.

## Customization

Edit `~/.zshrc` to add aliases, functions, or entries in `plugins=(...)`, then run `reload`. Edit `~/.config/starship/starship.toml` to customize prompt modules.

## Further Reading

- `man zshall`
- [Oh My Zsh Wiki](https://github.com/ohmyzsh/ohmyzsh/wiki)
- [Starship Configuration](https://starship.rs/config/)
- [config/zsh/.zshrc](../config/zsh/.zshrc)

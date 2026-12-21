# fzf Fuzzy Finder

Parent: [README.md](../README.md)

This page documents interactive `fzf` usage, `zsh` bindings, custom helper functions, `tmux` integrations, theming, and command recipes.

- **Configuration:** `~/.zshrc` (`FZF_DEFAULT_OPTS`, `FZF_DEFAULT_COMMAND`)
- **Theme:** Cyberpunk Neon palette applied automatically to all `fzf` sessions.

## Direct Usage and Picker Controls

Pipe any line-oriented command into `fzf` to filter items interactively:

```bash
fzf                       # Filter standard input
fzf < file.txt            # Pick a line from a file
ls | fzf                  # Pick a filename
ps aux | fzf              # Pick a process
```

| Keys | Action |
|---|---|
| Type characters | Case-insensitive fuzzy filter |
| `Ctrl-j` / `Down` | Move down one item |
| `Ctrl-k` / `Up` | Move up one item |
| `Tab` / `Shift-Tab` | Mark / unmark item (multi-select mode) |
| `Enter` | Confirm selection |
| `Esc` or `Ctrl-c` | Cancel |
| `Ctrl-/` | Toggle preview pane |

## Shell Keybindings and Helpers

The Oh My Zsh `fzf` plugin binds prompt hotkeys, and `~/.zshrc` defines three helper functions. `FZF_DEFAULT_COMMAND` lists files with `rg` first, `fd` second, and `find` as fallback (including hidden files while excluding `.git/`).

| Trigger | Action |
|---|---|
| `Ctrl-r` | Search shell history |
| `Ctrl-t` | Pick a file and insert its path at the cursor |
| `Alt-c` | Pick a directory and change into it |
| `**<Tab>` | Fuzzy-complete the current command argument |
| `ff [dir]` | Pick a file under `[dir]` and open it in `nvim` |
| `fcd [dir]` | Pick a directory under `[dir]` and change into it |
| `fcp [dir]` | Pick any path under `[dir]` and copy it to the clipboard (`xclip`) |

```bash
ff src                    # Open a file under ./src in nvim
fcd ~/projects            # Change into a directory under ~/projects
fcp ~/Documents           # Copy a selected path to the clipboard
```

## tmux Integration

See [tmux.md](tmux.md) for full `tmux` usage.

| Keys | Action |
|---|---|
| `prefix C-f` | Pick a file under `~` and open it in `$EDITOR` (`nvim`) |
| `prefix C-p` | Pick any path under `~` and paste it into the previous pane |
| `prefix C-g` | Live-grep code files under `$HOME` and open the match at its line |
| `prefix F` | Open the `tmux-fzf` menu (sessions, windows, panes, keys, clipboard) |

## Theme Configuration

Edit `FZF_DEFAULT_OPTS` in `~/.zshrc` and run `reload` to apply changes:

```sh
export FZF_DEFAULT_OPTS="
  --color=bg+:#1a1a2e,bg:#0d0d1a,spinner:#00e5ff,hl:#00e5ff
  --color=fg:#e2e2ff,header:#00e5ff,info:#ff00cc,pointer:#00e5ff
  --color=marker:#00ff41,fg+:#e2e2ff,prompt:#00e5ff,hl+:#00ff41
  --color=border:#00e5ff
  --border=rounded
  --prompt='  '
  --pointer=' '
  --marker='● '
  --height=60%
  --layout=reverse
  --info=inline
"
```

## Common Recipes

Use `-m` for multi-select (`Tab` to mark) and `--preview "head -100 {}"` to show a side preview pane.

```bash
git checkout $(git branch | fzf)                        # Switch Git branch
kill $(ps aux | fzf | awk '{print $2}')                 # Terminate a process
find ~ -type d | fzf | xclip -selection clipboard       # Copy a directory path
nvim $(rg --files --no-messages | fzf -m)               # Open multiple files in nvim
```

## Further Reading

- `man fzf`
- [fzf Repository](https://github.com/junegunn/fzf)
- [config/zsh/.zshrc](../config/zsh/.zshrc)

# CLI Tools

Parent: [README.md](../README.md)

This page documents command-line utilities installed by the dotfiles as modern replacements or enhancements for standard Unix tools.

## bat (Syntax-Highlighted cat)

`bat` adds syntax highlighting, line numbers, and a Git diff sidebar. `~/.zshrc` aliases `cat` to `bat --paging=never` and `catp` to `bat`.

```bash
bat file.py             # Syntax-highlighted and paged
bat --paging=never f    # Print directly without a pager (cat alias)
batcat file.py          # Debian package binary name
bat -A file.txt         # Show whitespace and non-printable characters
bat -d main.py          # Show only Git-modified lines
```

## ripgrep (rg)

`rg` searches recursively while honoring `.gitignore`. In Neovim, `<leader>fg` calls `rg` through Telescope.

```bash
rg "TODO"               # Search current directory
rg "TODO" path/         # Search a specific directory
rg -i "todo"            # Case-insensitive search
rg -t py "regex"        # Restrict to Python files (-t lua, -t js, ...)
rg -l "regex"           # List matching filenames only
rg -n "regex"           # Show line numbers
rg -A 3 -B 1 "regex"    # Show 3 lines after and 1 line before matches
rg --hidden             # Include hidden files
rg --files              # List files only (used by FZF_DEFAULT_COMMAND)
```

## fd-find (fd)

On Debian, the package installs `fdfind`; the setup script symlinks `~/.local/bin/fd` to `fdfind`.

```bash
fd                      # List entries in current directory
fd README               # Match substring anywhere in path
fd -e py                # Match files ending in .py
fd -t f -t d 'cache'    # Match files or directories containing cache
fd -H                   # Include hidden files
fd -E node_modules      # Exclude a pattern
fd -x rm                # Run a command for each matched file
```

## grc (Generic Colorizer)

`~/.zshrc` wraps `netstat`, `ping`, `traceroute`, `ps`, `df`, `du`, `ifconfig`, `ip`, `dig`, `lsblk`, and `lspci` with `grc`. Prefix a command with a backslash to bypass colorization once, or comment out the aliases in `~/.zshrc` to disable it permanently.

```bash
\netstat -tlnp          # Run without grc colorization
```

## htop (Process Monitor)

`~/.zshrc` aliases `top` to `htop`. To add per-NUMA memory meters, open `F2 -> Meters -> Add`.

| Keys | Action |
|---|---|
| `F2` | Open setup (columns, meters, colors) |
| `F3` or `/` | Search processes by name |
| `F4` | Filter processes live |
| `F5` or `t` | Toggle process tree view |
| `F6`, `<`, or `>` | Select sort column |
| `F9` or `k` | Send signal to process |
| `Space` / `u` | Tag process / filter by user |
| `F10` or `q` | Quit |

## btop (Resource Monitor)

`btop` provides per-thread CPU graphs, GPU metrics, process I/O, and mouse support. Customize settings in `~/.config/btop/btop.conf` (created on first run).

```bash
btop                    # Launch full-screen monitor
btop --preset 2         # Select an alternate layout preset
btop --utf-force        # Force UTF-8 box-drawing characters
```

| Keys | Action |
|---|---|
| `q` or `Esc` | Quit |
| `+` / `-` | Adjust refresh interval |
| `m` / `c` / `n` / `p` | Sort by memory / CPU / name / PID |
| `f` / `Enter` | Filter processes / show full process details |
| `t` / `e` | Toggle tree view / toggle command-line view |
| `1` / `2` / `3` / `4` | Toggle CPU / memory / network / process panel |

## System Info, Sensors, Network, and Conky

- **fastfetch:** Run `fastfetch` to display the system banner. Run `fastfetch --gen-config` to write `~/.config/fastfetch/config.jsonc`.
- **lm-sensors:** Run `sensors` to read temperatures and fan speeds. The installer runs `sudo sensors-detect --auto` so kernel modules load automatically for Polybar's `internal/temperature` module.
- **Networking (`net-tools` and `iproute2`):** Classic `netstat` and `ifconfig` are installed, alongside `iproute2` commands (`ports` is aliased to `ss -tulpn`).
- **Conky:** See [conky.md](conky.md).

```bash
ip a                    # Show network interfaces
ip route                # Show routing table
ip -s link              # Show interface statistics
ss -tulpn               # List listening sockets (ports alias)
```

## Further Reading

- `man bat`, `man rg`, `man fd`, `man htop`, `man sensors`, `man ip`, `man ss`
- [bat](https://github.com/sharkdp/bat), [ripgrep Guide](https://github.com/BurntSushi/ripgrep/blob/master/GUIDE.md), [fd](https://github.com/sharkdp/fd)
- [config/zsh/.zshrc](../config/zsh/.zshrc)

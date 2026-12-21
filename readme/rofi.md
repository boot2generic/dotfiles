# rofi Application Launcher and Switcher

Parent: [README.md](../README.md)

This page documents i3 shortcuts, navigation keys, CLI modes, theming, and `dmenu` scripting for `rofi`.

- **Configuration:** `~/.config/rofi/config.rasi` (includes an inline Cyberpunk Neon theme)
- **Additional themes:** `~/.config/rofi/themes/`
- **Reload:** Automatic on the next launch.

## i3 Shortcuts and Navigation

| Keys | Context | Action |
|---|---|---|
| `Mod+d` | i3 | Launch applications from `.desktop` files (`drun` mode) |
| `Mod+Tab` | i3 | Switch between open windows (`window` mode) |
| Type characters | Inside rofi | Fuzzy-filter entries |
| `Up` / `Down` | Inside rofi | Move selection cursor |
| `Enter` | Inside rofi | Launch or switch to the selected item |
| `Shift-Enter` | Inside rofi | Launch using alternate action |
| `Tab` / `Shift-Tab` | Inside rofi | Cycle modes (`drun`, `run`, `window`) |
| `Ctrl-h` / `Ctrl-w` | Inside rofi | Delete previous character / previous word |
| `Esc` | Inside rofi | Close rofi |

## Command-Line Modes and `dmenu` Scripting

Run `rofi` directly in any built-in mode:

```bash
rofi -show run        # Shell commands
rofi -show drun       # Desktop applications
rofi -show window     # Open window switcher (same as Mod+Tab)
rofi -show ssh        # Hosts from SSH known_hosts
rofi -show combi      # Combined modes
```

Use `-dmenu` to replace `dmenu` in shell scripts:

```bash
echo -e "yes\nno\nmaybe" | rofi -dmenu -p "Decide"

# Replace dmenu in existing scripts:
# Old: choice=$(echo -e "a\nb\nc" | dmenu -p "Pick:")
choice=$(echo -e "a\nb\nc" | rofi -dmenu -p "Pick")
```

## Customization and Themes

The configuration uses an inline `* { ... }` palette block rather than an external `.rasi` import to avoid path resolution errors. Edit `~/.config/rofi/config.rasi` and save; the next `Mod+d` reflects your changes.

```rasi
configuration {
    lines: 10;            // Number of visible rows
    matching: "fuzzy";    // Options: "normal", "regex", "glob"
    sort: true;           // Rank closest matches first
    case-sensitive: false;
}

* {
    font: "JetBrains Mono 11";
    bg:   #0d0d1a;
    cyan: #00e5ff;
}
```

## Further Reading

- `man rofi`
- `man 5 rofi-script` (custom modes)
- `man 5 rofi-theme` (theme syntax)
- [rofi Repository](https://github.com/davatorium/rofi)
- [config/rofi/config.rasi](../config/rofi/config.rasi)

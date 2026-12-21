# Alacritty Terminal Emulator

Parent: [README.md](../README.md)

This page documents keybindings, selection behavior, default settings, customization, and troubleshooting for Alacritty. In i3, press `Mod+Return` to open Alacritty.

- **Configuration:** `~/.config/alacritty/alacritty.toml`
- **Reload:** Automatic on file save; no restart is required.

## Keybindings

| Keys | Action |
|---|---|
| `Ctrl-Shift-c` | Copy selection to `CLIPBOARD` |
| `Ctrl-Shift-v` | Paste from `CLIPBOARD` |
| `Ctrl-+` or `Ctrl-=` | Increase font size |
| `Ctrl--` | Decrease font size |
| `Ctrl-0` | Reset font size |
| `F11` | Toggle fullscreen |
| `Shift-PgUp` / `Shift-PgDn` | Scroll up / down in scrollback |
| `Ctrl-Shift-Space` | Toggle vi mode (`h/j/k/l` navigation, `/` and `?` search) |
| `Ctrl-Shift-f` / `Ctrl-Shift-b` | Search forward / backward |

## Mouse Selection

- **Double-click:** Select word.
- **Triple-click:** Select line.
- **Click and drag:** Select range.

Releasing a mouse selection copies text to the X11 `PRIMARY` selection (paste with middle-click). Press `Ctrl-Shift-c` to copy to the X11 `CLIPBOARD` selection.

## Default Configuration

| Setting | Value |
|---|---|
| Font | `JetBrainsMono Nerd Font`, 11 pt (`~/.local/share/fonts/NerdFonts/`) |
| Window padding | 12 px horizontal, 10 px vertical |
| Opacity | `0.92` (composited by `picom`) |
| Scrollback | 10,000 lines |
| Cursor | Blinking block, 600 ms interval |
| Mouse | Hides automatically while typing |
| Color palette | Cyberpunk Neon (`#0d0d1a` background, `#00e5ff` accent) |

## Customization

Edit `~/.config/alacritty/alacritty.toml` and save to apply changes live.

```toml
[font]
size = 13.0

[window]
startup_mode = "Fullscreen"
opacity = 1.0

[[keyboard.bindings]]
key    = "T"
mods   = "Control|Shift"
action = "SpawnNewInstance"
```

See `man 5 alacritty` or [alacritty.toml(5)](https://github.com/alacritty/alacritty/blob/master/extra/man/alacritty.5.scd) for all valid actions and fields.

## Troubleshooting

| Symptom | Cause and Fix |
|---|---|
| Missing glyphs or boxes in prompt/Polybar | Nerd Font missing; re-run the `terminal` install phase |
| `error: invalid TOML` on launch | Fix the syntax error at the reported line in `alacritty.toml` |
| Slow scrolling on Hyper-V | Set `opacity = 1.0` to avoid alpha blending under software `xrender` |
| Black window on launch | GPU driver issue; test with `alacritty --config /dev/null` |

## Further Reading

- `man alacritty` and `man 5 alacritty`
- [Alacritty Repository](https://github.com/alacritty/alacritty)
- [config/alacritty/alacritty.toml](../config/alacritty/alacritty.toml)

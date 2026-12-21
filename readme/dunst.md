# dunst Notification Daemon

Parent: [README.md](../README.md)

This page documents sending notifications, dismissing alerts, customizing `~/.config/dunst/dunstrc`, and troubleshooting `dunst`. When an application sends an `org.freedesktop.Notifications` message, `dunst` displays a toast in the top-right corner.

- **Configuration:** `~/.config/dunst/dunstrc`
- **Reload:** Run `pkill dunst && dunst &` (or kill `dunst` so i3 restarts it on the next session).

## Send Notifications

Applications such as `dunst` update alerts, IDEs, build tools, email clients, `nm-applet`, and power-management daemons send notifications automatically. Use `notify-send` for scripts and manual tests:

```bash
notify-send "Title" "Body of the notification"
notify-send -u critical "Build failed" "See ./build.log"        # Urgency: low, normal, critical
notify-send -t 10000 "Notice" "Check Polybar"                   # Display for 10 seconds
notify-send -i firefox "Reload" "Page updated"                  # Include icon from icon theme
```

## Keyboard and Mouse Controls

| Input | Action |
|---|---|
| `Ctrl+space` | Close the topmost notification |
| `Ctrl+Shift+space` | Close all active notifications |
| `Ctrl+grave` (`` ` ``) | Reopen notification history |
| `Ctrl+Shift+period` | Run the notification's default action |
| Left-click | Run the notification's default action |
| Right-click | Dismiss the notification |

Verify active shortcuts with `grep -A1 '^\[shortcuts\]' ~/.config/dunst/dunstrc`.

## Configuration Structure and Customization

`~/.config/dunst/dunstrc` defines `[global]` (geometry, position, font, colors, behavior), per-urgency sections (`[urgency_low]`, `[urgency_normal]`, `[urgency_critical]`), and optional per-application rules (`[some_app_rule]` matching `appname=...`).

```ini
[global]
font            = JetBrains Mono 10
geometry        = "300x5-20+30"   # WxH-X+Y from top-right corner
transparency    = 5
frame_color     = "#00e5ff"
separator_color = frame
follow          = mouse           # Show notifications on the focused monitor

[urgency_critical]
background  = "#0d0d1a"
foreground  = "#ff0055"
frame_color = "#ff0055"
timeout     = 0                   # Remain open until dismissed
```

After saving changes, run `pkill dunst && dunst &` to apply them.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `notify-send` displays nothing | Check `pgrep dunst`; if not running, start `dunst &` |
| Notifications appear on the wrong screen | Adjust `geometry` or set `follow = mouse` |
| Missing glyphs or boxes | Install `JetBrainsMono Nerd Font` (`terminal` install phase) |
| Fullscreen window interaction issues | Set `dmenu = none` and `mouse_left_click = close` |

## Further Reading

- `man 5 dunst`
- [dunst Wiki](https://github.com/dunst-project/dunst/wiki)
- [config/dunst/dunstrc](../config/dunst/dunstrc)

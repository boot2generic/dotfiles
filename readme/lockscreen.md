# Lockscreen (i3lock and DPMS)

Parent: [README.md](../README.md)

This page documents the i3 lockscreen generator, wallpaper resolution, idle auto-lock policy, DPMS power-off timers, and troubleshooting.

- **Script:** `~/.config/lockscreen/lock.sh`
- **Lock binary:** `i3lock` (`sudo apt install i3lock`)
- **Image processor:** ImageMagick `convert` (`sudo apt install imagemagick`)
- **Plasma users:** For KDE Plasma lockscreen wallpaper synchronization, see [plasma.md](plasma.md).

## Lock and Unlock

| Keys | Action |
|---|---|
| `Mod+Shift+x` | Render overlay and lock the screen |
| `Mod+Delete` | Render overlay and lock the screen |

To unlock, type your password and press `Enter`. `i3lock` accepts keyboard input immediately without moving the mouse.

## Image Generation Pipeline

When triggered, `~/.config/lockscreen/lock.sh` executes six steps:

1. Calls `resolve_wallpaper()` to select the background image: live `~/.fehbg` image first, then a random slide from `~/.config/wallpaper/slideshow/` (or Plasma `SlidePaths` when `org.kde.slideshow` is active; see [plasma.md](plasma.md)), then `~/.config/wallpaper/wallpaper.png`, and finally a generated gradient if no file exists.
2. Detects display geometry using `xdpyinfo`, then `xrandr | awk '/^Screen 0/'`, then a `1920x1080` fallback (rejecting `0x0`). The accent bar width clamps to `min(700, screen_width)`.
3. Allocates a private temporary file via `mktemp --suffix=.png` with mode `0600`.
4. Runs `convert` to tint the background dark blue/cyan, draw a thin cyan line near `y=450`, render `HH:MM` in 130-pt JetBrainsMono Bold with a soft shadow, and render the date in 28-pt Regular underneath.
5. Executes `i3lock -i "$LOCK_IMG" --nofork`. If `convert` fails, it falls back to `i3lock --color 080810` so locking never fails silently.
6. Runs an `EXIT INT TERM` trap (`_cleanup_lock`) to delete the temporary image and restore normal DPMS timers.

## Auto-Lock and Display Power-Off (DPMS)

Auto-lock and display blanking are active by default on i3/X11. `~/.config/i3/scripts/power-policy.sh` runs via `exec_always` before `xss-lock` and detects laptops using DMI chassis types (`8|9|10|11|14|31|32`) or `/proc/acpi/button/lid/*`.

| Chassis | Idle Auto-Lock (`xset s`) | Unlocked Display Off (`dpms`) | Locked Display Off |
|---|---|---|---|
| Desktop | 15 minutes (`xset s 900 0`) | 910 s (`xset +dpms dpms 0 0 910`; never sleeps) | 10 s (`xset +dpms dpms 0 0 10`) |
| Laptop | 10 minutes (`xset s 600 0`) | 615 s (`xset +dpms dpms 0 0 615`) | 10 s (`xset +dpms dpms 0 0 10`) |

When `lock.sh` exits or receives `INT`/`TERM`, `_cleanup_lock` restores the unlocked DPMS timeout (`910` s desktop or `615` s laptop).

Verify active timeouts inside an i3 session:

```bash
~/.config/i3/scripts/power-policy.sh --print-policy
xset q | grep -A3 -E 'Screen Saver|DPMS'
```

To prevent locking during fullscreen video or audio playback, layer `xidlehook --not-when-fullscreen --not-when-audio` alongside `xss-lock`.

## Customization

Edit `~/.config/lockscreen/lock.sh` to adjust typography, time format, color, or position:

```bash
-pointsize 130                      # Change clock size (e.g. 180)
TIME=$(date '+%I:%M %p')            # Switch to 12-hour clock
-fill "#ff00cc"                     # Change overlay color
-gravity Center -annotate +0-200    # Shift overlay position (+X+Y offset)
```

For an instant solid-black lock without ImageMagick rendering, replace the script body with:

```bash
i3lock --color=000000 --nofork
```

## Troubleshooting

| Symptom | Fix |
|---|---|
| `i3lock: command not found` | Run `sudo apt install i3lock` |
| `convert: command not found` | Run `sudo apt install imagemagick` |
| Incorrect clock font | Reinstall `fonts-jetbrains-mono` |
| Plain black background | Regenerate the wallpaper; see [wallpaper.md](wallpaper.md) |
| Lock takes 1–2 seconds to appear | Normal delay while ImageMagick renders the PNG overlay |

## Further Reading

- `man i3lock` and `man convert`
- [config/lockscreen/lock.sh](../config/lockscreen/lock.sh)
- [wallpaper.md](wallpaper.md) and [plasma.md](plasma.md)

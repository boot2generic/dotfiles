# Desktop Wallpaper

Parent: [README.md](../README.md)

This page documents the default 4K Cyberpunk 2077 Night City wallpaper, SHA-256 verification, offline procedural generation, and multi-monitor usage.

> **Note:** The default Wallhaven image (`https://wallhaven.cc/w/728lye`) is copyright CD Projekt RED and intended for personal desktop use only. Do not redistribute it in commercial work.

## Sources and File Paths

| Component | Path or Value |
|---|---|
| Downloader script | `~/.config/wallpaper/download_wallpaper.sh` |
| Direct source URL | `https://w.wallhaven.cc/full/72/wallhaven-728lye.png` (3840x2160 PNG, ~6.6 MiB) |
| Expected SHA-256 | `33d3ad8efd2529604149c47ce79da63c1addddce526eddc3a23b0a471e8b3270` |
| Procedural fallback | `~/.config/wallpaper/generate_wallpaper.py` |
| Active output image | `~/.config/wallpaper/wallpaper.png` |
| i3 autostart setter | `exec --no-startup-id feh --bg-fill ~/.config/wallpaper/wallpaper.png` |

If the download fails (offline install, server outage, or hash mismatch), the setup runs `generate_wallpaper.py` to write a synthetic cyberpunk skyline to `~/.config/wallpaper/wallpaper.png`. `feh --bg-fill` crops the 4K image cleanly for 1080p, 1440p, and ultrawide displays.

## Refresh or Override the Wallpaper

Run these commands to re-download and apply the default wallpaper without logging out:

```bash
~/.config/wallpaper/download_wallpaper.sh
feh --bg-fill ~/.config/wallpaper/wallpaper.png
```

Set environment variables (inline or in `~/.zshenv`) to use a different remote image:

| Variable | Default | Effect |
|---|---|---|
| `WP_URL` | Wallhaven Night City URL | Download from a custom image URL |
| `WP_SHA256` | Default image SHA-256 | Verify against a custom checksum |
| `WP_SHA256_SKIP` | Unset | Set to `1` to bypass checksum verification |
| `WP_DEST` | `~/.config/wallpaper/wallpaper.png` | Write output to a custom path |

```bash
WP_URL=https://example.com/my-wallpaper.png WP_SHA256_SKIP=1 ~/.config/wallpaper/download_wallpaper.sh
```

If Wallhaven re-encodes the file and the pinned checksum changes, the script stops with an error showing the override flag.

## Procedural Fallback Generator

Run the Pillow generator directly to create randomized offline scenes (starfield, skyline, neon reflections, perspective grid, scanlines, and film grain):

```bash
python3 ~/.config/wallpaper/generate_wallpaper.py
python3 ~/.config/wallpaper/generate_wallpaper.py --width 2560 --height 1440 --output ~/.config/wallpaper/wide.png
```

Edit palette constants and parameters (building count, star density, scanline opacity, fog level, and window-light density) at the top of `~/.config/wallpaper/generate_wallpaper.py`:

```python
CYAN    = (0, 229, 255)
MAGENTA = (255, 0, 200)
SKY_TOP = (8, 8, 22)
GROUND  = (3, 3, 10)
```

## Custom Images, Multi-Monitor, and Lockscreen Sync

- **Replace with a local photo:** Copy the image to `~/.config/wallpaper/wallpaper.png` and apply it (`feh` accepts JPEG or PNG regardless of filename extension):
  ```bash
  cp ~/Pictures/my-photo.jpg ~/.config/wallpaper/wallpaper.png
  feh --bg-fill ~/.config/wallpaper/wallpaper.png
  ```
- **Per-monitor wallpapers:** Pass one image path per output in `xrandr` order:
  ```bash
  feh --bg-fill ~/.config/wallpaper/left.png ~/.config/wallpaper/right.png
  ```
- **i3 lockscreen:** `~/.config/lockscreen/lock.sh` reuses the active wallpaper with a dimmed clock overlay; see [lockscreen.md](lockscreen.md).
- **KDE Plasma lockscreen wallpaper sync:** For Plasma desktop wallpapers, slideshow folders, and automatic Plasma lockscreen wallpaper synchronization, see [plasma.md](plasma.md).

## Further Reading

- [config/wallpaper/generate_wallpaper.py](../config/wallpaper/generate_wallpaper.py)
- `man feh`
- [Pillow Documentation](https://pillow.readthedocs.io/)
- [lockscreen.md](lockscreen.md) and [plasma.md](plasma.md)

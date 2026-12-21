# picom Compositor

Parent: [README.md](../README.md)

This page documents X11 compositing backends, visual effects, Conky and Polybar exclusions, customization, and troubleshooting for `picom`. Without `picom`, transparent terminals render with solid black backgrounds under i3.

- **Configuration:** `~/.config/picom/picom.conf`
- **Reload:** Restart `picom` manually because it does not watch its config file:
  ```bash
  pkill picom; picom --config ~/.config/picom/picom.conf -b
  ```
  Restarting i3 (`Mod+Shift+r`) also restarts `picom`.

## Rendering Backends

The installer selects the backend automatically based on virtualization detection.

| Backend | Target Hardware | Notes |
|---|---|---|
| `xrender` | Virtual machines and Hyper-V | Software rendering; works reliably without DRI2/GLX (`use-damage = false`) |
| `glx` | Physical hardware with a GPU | OpenGL rendering; faster and supports advanced effects (`use-damage = true`) |

To override the backend, update `~/.config/picom/picom.conf` and restart `picom`:

```ini
backend = "xrender";   # Use "glx" on physical GPUs
use-damage = false;    # Use true on physical GPUs
```

## Enabled Effects and Bar Exclusions

The default configuration enables window fading (`fading = true`), light floating-window shadows, inactive-window and Alacritty transparency, rounded corners, and VSync.

Three rule blocks prevent `Conky` and `Polybar` from flickering on the Hyper-V `xrender` backend during focus changes:

```ini
fade-exclude = [
    "class_g = 'Conky'",
    "class_g = 'Polybar'",
    "name = 'Notification'",
    "class_g ?= 'Notify-osd'"
];

opacity-rule = [
    "100:class_g = 'Conky'",
    "100:class_g = 'Polybar'"
];

wintypes: {
    desktop = { fade = false; shadow = false; opacity = 1; focus = false; };
};
```

Pinning `Conky` and `Polybar` at `100` opacity prevents `inactive-opacity = 0.92` from triggering full-screen redraws on focus changes. Disabling effects on `_NET_WM_WINDOW_TYPE_DESKTOP` (`desktop`) lets Conky manage its own ARGB transparency.

## Common Customizations

```ini
# Stronger transparency on unfocused windows
inactive-opacity          = 0.85
inactive-opacity-override = false

# Adjust corner rounding (pixels)
corner-radius             = 6

# Disable shadows
shadow                    = false

# Keep specific applications opaque
opacity-rule = [
    "100:class_g = 'firefox'",
    "100:class_g = 'mpv'",
];
```

## Troubleshooting

| Symptom | Cause and Fix |
|---|---|
| Black or broken windows on Hyper-V | Set `backend = "xrender"` in `picom.conf` |
| Video screen tearing | Set `vsync = true` and switch to `backend = "glx"` |
| Sluggish UI on integrated graphics | Switch to `backend = "xrender"` and set `fading = false` |
| `picom` fails to start | Run `picom --config ~/.config/picom/picom.conf` in the foreground to read errors |
| Alacritty background is solid black | `picom` is not running; verify with `pgrep picom` |

## Further Reading

- `man picom`
- [picom Repository](https://github.com/yshui/picom)
- [config/picom/picom.conf](../config/picom/picom.conf)

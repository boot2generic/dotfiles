# Plasma 6 / Wayland desktop path

The cyberpunk dotfiles ship a second desktop stack — KDE Plasma 6 on Wayland — alongside the original i3 / X11 stack. Both paths share the same shell stack (alacritty, nvim, tmux, zsh + oh-my-zsh + starship), the same wallpaper PNG, and the same monitoring data layer (the conky window on i3; the security panel widget on plasma — see [Security panel widget](#security-panel-widget) below). The only thing that changes is the WM/DM/compositor and a few audio/clipboard pieces.

## When to pick which

| Use the **i3 path** if… | Use the **plasma path** if… |
|---|---|
| Laptop, single monitor, integrated GPU | Desktop with discrete NVIDIA card |
| You want minimal RAM/CPU overhead | You have multiple monitors with mixed refresh rates (240 Hz + 144 Hz + 60 Hz) |
| You're happy driving everything from the keyboard | You want VRR / G-Sync / FreeSync working on Linux |
| You don't need fractional scaling | You want fractional scaling that actually works |
| You're hardening / scripting / debugging at the bar level | You want a polished SDDM greeter + krunner + kwallet + dolphin out of the box |

On NVIDIA + multi-monitor + high-refresh-rate hardware, X11 forces *every* monitor to the lowest common refresh rate for unsynced apps. Wayland doesn't. That alone is usually the deciding factor.

### Target compatibility

The plasma path is tested-against three target classes:

| Target | Status | Default session at first login | Notes |
|---|---|---|---|
| **NVIDIA desktop** (3080 Ti, multi-monitor, 240 Hz) | Headline target | **Plasma (Wayland)** | Full NVIDIA-Wayland kernel pieces apply (see below). VRR/Adaptive Sync configured per-output in System Settings. |
| **Intel iGPU laptop** (e.g. ThinkPad T14) | Supported | **Plasma (Wayland)** | Wayland on Intel iGPUs is the historical "easy mode" — works out of the box, no driver tweaks needed. TLP coexists with powerdevil (TLP handles CPU/disk/wifi power; powerdevil handles UI + screen blanking). |
| **VM** (Hyper-V Gen 2 / KVM virtio-gpu / VMware vmwgfx) | Supported with fallback | **Plasma (X11)** recommended on first login | Modern hypervisors with working KMS run Wayland fine; older configs (VirtualBox default VBoxVGA, Hyper-V Enhanced Session) need the X11 session. Both compositors are installed (`kwin-wayland` + `kwin-x11`); pick from the SDDM session dropdown. SDDM remembers the choice. |

The SDDM greeter itself runs in X11 mode (Debian default), so the greeter renders correctly on every backend including VMs without strong KMS. Once you've logged in once and picked the right session, SDDM remembers and the next boot logs you straight in.

## Install

```bash
# Fresh install with the plasma stack
./local_setup.sh setup --desktop=plasma

# Or, --plasma is shorthand
./local_setup.sh setup --plasma

# Switching an existing i3 install over to plasma (re-run on the same box)
./local_setup.sh setup --plasma --bypass
```

### Profiles (easier than composing the flags yourself)

An interactive `setup` on a real terminal offers a numbered menu of these
profiles (Enter accepts the detection-backed recommendation); the same
names work as `--profile=NAME` for scripted/headless runs. Either way
they expand to the equivalent flags below, so the two can never drift.

| Profile | Equivalent flags | Installs |
|---|---|---|
| `nvidia` | `--desktop=plasma --nvidia` | Full GPU desktop, Plasma Wayland + all apps + **securitypanel widget** + `sectop` |
| `intel-amd` | `--desktop=plasma` | Full GPU desktop, Plasma Wayland + all apps + **widget** + `sectop` |
| `vm` / `i3` | `--desktop=i3 --no-gpu` | Full X11 i3 desktop + **Conky HUD + Polybar security pill + `sectop` scratchpad** |
| `dev-server` | `--desktop=headless` + dev toolchain + Nix | Headless developer server (zero GUI) + CLI security apps + **`sectop` TUI** + full hardening |
| `headless` | `--desktop=headless --no-nix` | Lean headless server (zero GUI) + CLI security apps + **`sectop` TUI** + full hardening |
| `minimal` | (terminal action) | Shell stack + **`sectop` TUI** only (no desktop/DM/firewall changes) |

Rule of thumb: **conky only launches on boot on the X11 / no-GPU / i3
profile.** Plasma profiles deploy the securitypanel widget and retire
conky's desktop integration (autostart entry, KWin pin, running
process) so the two never double up. `--profile=` is mutually exclusive
with the desktop/GPU flags it stands in for (`--desktop`, `--plasma`,
`--i3`, `--nvidia`, …) — the installer refuses a contradictory mix.

The plasma path is fully additive over the i3 path — none of the i3 configs are removed from the repo. You can switch back at any time:

```bash
./local_setup.sh setup --desktop=i3 --bypass
sudo systemctl disable sddm
sudo systemctl enable lightdm
sudo reboot
```

## What gets installed

**Common to both paths** (BASE_PACKAGES in local_setup.sh): terminal stack, fonts, network/audio backbone, hardware diagnostics, conky, wallpaper.

**Plasma-specific** (DESKTOP_PLASMA_PACKAGES):

| Layer | Package(s) | Replaces (i3 path) |
|---|---|---|
| Core desktop | `plasma-desktop`, `plasma-workspace`, `kwin-wayland`, `kwin-style-breeze` | i3, polybar, picom, rofi |
| Display manager | `sddm`, `sddm-theme-breeze` | lightdm |
| Wayland support | `xwayland`, `qt6-wayland` | (X11 stack) |
| Audio | `pipewire`, `pipewire-pulse`, `wireplumber`, `pavucontrol-qt` | pulseaudio + pavucontrol |
| Clipboard | `wl-clipboard` (`wl-copy` / `wl-paste`) | xclip |
| Screenshot | `kde-spectacle` | scrot |
| Native KDE | `konsole`, `dolphin`, `kwallet6`, `polkit-kde-agent-1`, `kde-cli-tools` | thunar |
| Lock screen | `kde-config-screenlocker` | i3lock |
| Theming | `breeze`, `breeze-cursor-theme`, `breeze-icon-theme`, `kf6-breeze-icon-theme` | – |
| System monitor | `plasma-systemmonitor` | polybar CPU/mem modules |
| Tray applets | `plasma-nm`, `plasma-pa` | nm-applet (X11 tray) |

`alacritty` stays the default terminal under both paths. Your nvim + tmux + zsh stack is identical.

## Theming — cyberpunk cyan

The Plasma path ships a `CyberpunkCyan` color scheme that mirrors the alacritty / polybar / conky palette exactly:

| Role | Hex | RGB |
|---|---|---|
| Background | `#0d0d1a` | 13, 13, 26 |
| Foreground | `#e2e2ff` | 226, 226, 255 |
| Accent (selection, focus, hover, link) | `#00e5ff` | 0, 229, 255 |
| Positive | `#00ff41` | 0, 255, 65 |
| Neutral | `#ffcc00` | 255, 204, 0 |
| Negative | `#ff0055` | 255, 0, 85 |
| Visited / secondary | `#ff00cc` | 255, 0, 204 |

The color scheme is the keystone — KWin window borders, krunner, knotifications, GTK apps (via `plasma-integration`), and the lock screen all inherit from it. The deploy phase calls `plasma-apply-colorscheme CyberpunkCyan` (which is idempotent, version-stable across Plasma 6.x). On first plasma login the `~/.config/autostart/cyberpunk-theme.desktop` entry re-runs `apply-theme.sh` to live-apply the theme + wallpaper too.

**Wallpaper is applied once — and mirrored live to your lockscreen.** `apply-theme.sh` pushes the default wallpaper only the first time it finds a live shell, then writes `~/.local/state/dotfiles/wallpaper-managed` so later logins (and later `deploy`s) *leave your System Settings choice in place*. `~/.config/plasma/sync-lockscreen-wallpaper.py` (invoked at `deploy`, at login via `apply-theme.sh`, and automatically mid-session whenever `~/.config/plasma-org.kde.plasma.desktop-appletsrc` changes via `dotfiles-wallpaper-sync.path`) keeps `~/.config/kscreenlockerrc` matching your desktop wallpaper — whether a single image (`org.kde.image`), a slideshow (`org.kde.slideshow` with `SlidePaths`, `SlideInterval`, and `SlideshowMode`), or any other Plasma wallpaper plugin. Opt out with `touch ~/.config/dotfiles-local/keep-lockscreen-wallpaper`.

Konsole gets its own matching profile + colorscheme — opening konsole from dolphin gives you the same colors as alacritty.

## NVIDIA on Wayland — extra install steps

On `--desktop=plasma + GPU=nvidia + physical`, `install_phase` runs four extra steps that are skipped on the i3 path:

| Step | Where | Why |
|---|---|---|
| `nvidia-drm.fbdev=1` | `add_nvidia_fbdev()` — GRUB cmdline | Clean fbcon under nvidia-drm. Without it, the tty→sddm→plasma handoff flashes / corrupts; on some monitors you get a black screen until VT switch. |
| Early-KMS modules | `add_nvidia_early_kms()` — `/etc/initramfs-tools/modules` | Load `nvidia nvidia_modeset nvidia_uvm nvidia_drm` in the initial ramdisk. Eliminates the early-boot flash and fixes an sddm-on-Wayland race where the greeter starts before nvidia-drm exposes its DRM connector. |
| `NVreg_PreserveVideoMemoryAllocations=1` | `add_nvidia_pm_options()` — `/etc/modprobe.d/nvidia-power-management.conf` | Preserves VRAM allocations across suspend/resume. Without this, Wayland sessions resume with corrupted textures or fail to repaint. |
| nvidia-suspend / -resume / -hibernate units | `add_nvidia_pm_options()` — systemd enable | Pair with the modprobe option above; do the actual VRAM save/restore via systemd-suspend hooks. |

All four are idempotent — re-running `setup --plasma` won't double-append cmdlines or duplicate module lists. Each writes a timestamped backup of the file it touches.

The validate phase reports `[FAIL]` for each missing piece, with a pointer to the install_phase helper that should have set it.

### Session env vars + explicit-sync (deploy-phase)

`deploy_phase` adds two more NVIDIA-only knobs on top of the four install-phase steps above. Both are no-ops on non-NVIDIA boxes (Intel iGPU T14 etc.):

| Step | Where | Why |
|---|---|---|
| `/etc/environment.d/95-nvidia-wayland.conf` | `deploy_nvidia_wayland_env()` — drops `config/system/etc/environment.d/95-nvidia-wayland.conf` | Sets `WLR_NO_HARDWARE_CURSORS=1`, `MOZ_ENABLE_WAYLAND=1`; VRR (`__GL_GSYNC_ALLOWED`/`__GL_VRR_ALLOWED`) is commented OFF by default — a mixed-VRR multi-monitor mix (G-Sync + FreeSync) flickers/blanks on NVIDIA Wayland; uncomment for single-monitor or uniform-VRR setups. Read by `pam_systemd` at graphical-session start (NOT by `/etc/environment`, which only login(1) / sshd-launched shells see), so the variables reach KWin, Firefox, and the rest of the user session uniformly. |
| `~/.config/kwinrc [Wayland] EnableExplicitSync=true` | `enable_plasma_explicit_sync()` — `kwriteconfig6` | Opt-in for KWin 6.1.x where the protocol is shipped OFF; a documented no-op on KWin 6.2+ where it's default-on with NVIDIA 555+. Always-write to keep one code path — version-detection in bash is the worse alternative. |

**Logout / login required for both.** `pam_systemd` only reads `environment.d/` at session start; KWin only re-checks `[Wayland]` keys on session start. A fresh shell inside an existing session won't pick either up. After re-running `deploy`, log out and back in to confirm — `printenv MOZ_ENABLE_WAYLAND` should print `1`, and `grep EnableExplicitSync ~/.config/kwinrc` should show `true`.

## Multi-monitor / high-refresh-rate notes

Per-output config (refresh rate, VRR, scale, position) lives in `~/.local/share/kscreen/` keyed by EDID hash. **This is not portable** between machines — different monitors, different EDIDs, different file. The repo deliberately does *not* ship these files; configure them once per machine via *System Settings → Display Configuration*.

**Default scale = 100% on every output.** Plasma's first-run heuristic sometimes picks 105–110 % on a high-DPI panel (the T14's 14" 1440p reports ~157 DPI). `apply-theme.sh` (autostart on first plasma login, also runs from deploy_phase) iterates every connected output via `kscreen-doctor` and forces `scale.1`. Override per-monitor afterwards in *System Settings → Display Configuration* — kscreen persists the new value to `~/.local/share/kscreen/` and `apply-theme.sh` won't touch it again unless you re-run with `DEFAULT_SCALE=…` exported.

What to enable in System Settings for a 3080 Ti + 240 Hz + multi-monitor box:

- **Display Configuration → Adaptive Sync → Automatic** on every output that supports it
- **Display Configuration → Refresh Rate → 240 Hz** on each monitor independently (Wayland handles mixed rates correctly)
- **Display Configuration → Scale → 100%** for 1440p (already enforced as default), **125–150%** for 4K (fractional scaling works under Wayland)
- **System Settings → Compositor → Tearing → Allow** (corresponds to `[Compositing] AllowTearing=true` in kwinrc; already set by the deployed kwinrc)

For fullscreen games, KWin's `AllowTearing` setting unlocks the immediate/mailbox present modes — closer to X11 unredirected fullscreen, helps frametime variance on 240 Hz.

### Per-monitor refresh + VRR baseline (`kscreen-baseline.py`)

Plasma's own `~/.local/share/kscreen/` cache is keyed by EDID hash, which works for the canonical case (this monitor on this DP port) but is fragile across driver bumps and not portable. The dotfiles ship `~/.config/plasma/kscreen-baseline.py` as a small driver on top of `kscreen-doctor`: capture the right per-output mode + VRR + HDR state once, replay it on every login via `apply-theme.sh`.

Two-phase workflow:

```bash
# 1. Configure once via System Settings → Display Configuration.
#    Set each monitor's refresh rate, scale, VRR (Adaptive Sync),
#    and HDR the way you want.

# 2. Snapshot the live state to ~/.config/dotfiles/kscreen-baseline.json
#    (per-machine state — NOT committed to the repo).
kscreen-baseline.py --snapshot

# Subsequent logins:  apply-theme.sh autostart calls
#   kscreen-baseline.py apply
# which re-asserts each output's saved mode/VRR/HDR.  Missing outputs
# (laptop undocked, monitor unplugged) are skipped with a per-output
# warning rather than aborting.
```

CLI:

| Invocation | What it does |
|---|---|
| `kscreen-baseline.py --snapshot` | Write current state (mode, scale, VRR, HDR, WCG, RGB range, color power preference) for every connected output to `~/.config/dotfiles/kscreen-baseline.json`. Refuses to write an empty baseline. Records `/etc/machine-id` for cross-machine detection (see D8 recovery below). |
| `kscreen-baseline.py` (or `apply`) | Default action — replay the saved baseline atomically. If you edited Display Configuration in KDE System Settings *after* the last snapshot, auto-refreshes the baseline from your new System Settings layout instead of reverting it (pass `--force` to override). |
| `kscreen-baseline.py --autoconfigure` | GPU-aware multi-monitor optimizer (`--auto`): detects GPU vendor/tier, EDID OLED/model names, HDR/WCG/VRR capabilities, and DSC 4-head + flicker-free active pixel-rate budgets. Prioritizes the primary/hero display (e.g. center 32" 4K 240 Hz OLED at full `3840x2160@240` + HDR + WCG + Full RGB + `preferAccuracy` + 125% scale) while keeping side monitors at full native resolution and stepping down refresh rate (e.g. 2× `2560x1440@144` single-head non-DSC SDR, `vrr=never`) so the GPU never overloads or flickers. Add `--dry-run` to preview without changing displays. |
| `kscreen-baseline.py --autoconfigure --if-unconfigured` | Used automatically at login/deploy: runs autoconfigure ONLY on virgin installs (`display-autoconfig-armed`). If `~/.local/share/kscreen/` already has a working configuration, marks `display-preserved`, touches **zero** monitor settings, and passively snapshots your current setup. Opt out permanently via `touch ~/.config/dotfiles-local/keep-display-settings`. |
| `kscreen-baseline.py --show` | Print the current baseline JSON. |
| `kscreen-baseline.py --reset` | Delete the baseline file. |
| `kscreen-baseline.py --enable-hdr <output>` | Probe capability, toggle HDR on, **persist the new state to the baseline** so the next `apply` re-asserts it. |
| `kscreen-baseline.py --disable-hdr <output>` | Same in reverse. |
| `kscreen-baseline.py -v` | Verbose — log per-output "already at baseline — no change" lines and the missing-output count. |

Notes on the kscreen-doctor surface this script drives:

- VRR is set via `output.<NAME>.vrrpolicy.{never|automatic|always}` — not via the older `vrr.enable` / `adaptiveSync.enable` keys, which kscreen-doctor on Plasma 6.2.x rejects.
- HDR capability is probed by parsing the **text** output of `kscreen-doctor -o` (looking for `HDR: incapable` vs `HDR: Disabled`/`Enabled`). The JSON output (`-j`) on Plasma 6.2.x omits the `hdrEnabled` key entirely when the panel doesn't support it, so JSON alone can't distinguish "no field" from "off".
- All per-output failures are warnings, never aborts. `apply-theme.sh` relies on this — one unplugged monitor must not stop scale enforcement, the color scheme apply, and everything downstream.

### HDR opt-in

HDR is strictly opt-in per output. The baseline records HDR=true for an output only when you explicitly turn it on via `--enable-hdr`; otherwise `apply` leaves the field alone (touching `output.<NAME>.hdr.*` on an incapable panel errors out, so the script refuses to "auto-disable" HDR it didn't author).

```bash
# Inspect what outputs you have, and which advertise HDR.
kscreen-doctor -o | grep -E '^Output:|HDR:'

# Turn HDR on for one monitor — capability is probed first; refused
# if the panel reports "HDR: incapable".
kscreen-baseline.py --enable-hdr DP-1

# Turn it back off.  Live state and baseline both updated.
kscreen-baseline.py --disable-hdr DP-1
```

A baseline copied from an HDR-capable box to an HDR-incapable one will warn on every `apply` rather than crash:

```
[!]  DP-1: HDR requested but monitor reports 'incapable' — skipping HDR step
```

### D8 — connected-output count recovery (multi-monitor)

After an `nvidia-dkms` rebuild + reboot, KWin occasionally initializes with only one of the 3080 Ti's three outputs visible because kernel modesetting handed it one connector by the time the compositor started polling. `apply-theme.sh` catches this:

1. Read the expected count from `~/.config/dotfiles/kscreen-baseline.json`.
2. Count currently-connected outputs (via `kscreen-doctor -j` + `jq`, or `kscreen-doctor -o | grep -c '^Output:'` as a sed-fallback).
3. If actual < expected **AND** `/etc/machine-id` matches the baseline's `machine_id` field, nudge with `qdbus6 org.kde.KWin /KWin reconfigure`. Re-count after 2 s.
4. If the count recovered, log `[ok] output count recovered after reconfigure`. If it didn't, log a `[!]` warning to stderr and `logger -t apply-theme` so the warning survives the closed terminal — the user-visible action is `sudo systemctl restart sddm` or reseat cables.

The reconfigure ping is the strongest non-destructive nudge available — KWin re-reads `kwinrc` and re-polls DRM connectors without killing windows. We deliberately do NOT restart `kwin_wayland`, which would close every open window in the session.

**Cross-machine safety (fail-open).** The recovery only fires when both `machine_id`s are present and equal. A baseline written before the `machine_id` field existed (or hand-edited to remove it), or one with a current-side machine-id we can't read, falls through to the recovery path — better to warn on an extra machine than to silently disable D8 for everyone whose baseline pre-dates that field. A baseline copied between machines via Syncthing simply doesn't trigger D8: the connector names will be different too, so any count delta is expected.

## Panel — thin + autohide + battery widget

The shipped panel is **28 px tall** with **autohide**, applied by `apply-theme.sh` via plasma's JS scripting D-Bus interface (`qdbus6 org.kde.plasmashell /PlasmaShell evaluateScript`). On top of geometry, `apply-theme.sh` also adds a top-level **battery widget** (`org.kde.plasma.battery`) to the panel — separate from the systray's auto-hidden battery icon, so power state is always one mouse-bottom-flick away (the polybar wlan/battery-pill equivalent for the i3 path). The battery widget is the *only* applet `apply-theme.sh` adds; everything else (kickoff, pager, icontasks, systray, clock, show-desktop) is the plasma factory layout.

Tunable without editing the script — export at install time:

```bash
PANEL_HEIGHT=24 PANEL_HIDING=none ./config/plasma/apply-theme.sh
```

Valid `PANEL_HIDING` values: `autohide` (default), `none` (always visible), `dodgewindows` (hide only when windows would overlap), `windowsbelow` (windows pass under the panel).

Re-running `apply-theme.sh` is idempotent for the battery widget too — the script iterates `panel.widgetIds` and skips the add if a `org.kde.plasma.battery` is already present.

On a no-battery box (the 3-monitor desktop), the battery widget falls back to showing the AC-adapter icon — useful UX (lights up if power is unstable / on a UPS), not a wasted slot.

We can't ship `~/.config/plasma-org.kde.plasma.desktop-appletsrc` directly because that file embeds runtime UUIDs and per-machine plasmoid version pins; the JS-scripting route is the supported, version-stable surface across Plasma 6.x point releases.

## i3-style hotkeys + virtual desktops

The plasma path ships `~/.config/kglobalshortcutsrc` with the key bindings i3 users miss:

| Hotkey | Action | i3 equivalent |
|---|---|---|
| `Meta+Return` | Launch Alacritty | `bindsym $mod+Return exec alacritty` |
| `Ctrl+Alt+T` | Launch Alacritty (secondary; unbinds Konsole's launcher) | – |
| `Meta+1`…`Meta+4` | Switch to virtual desktop 1–4 | `bindsym $mod+1..4 workspace 1..4` |
| `Meta+Shift+1`…`Meta+Shift+4` | Move active window to desktop 1–4 | `bindsym $mod+Shift+1..4 move container to workspace 1..4` |
| `Meta+period` / `Meta+comma` | Cycle desktop right / left | `bindsym $mod+period/comma` |
| `Meta+Tab` / `Meta+W` | Overview (present-windows) | `bindsym $mod+s scratchpad` |
| `Meta+Q` | Close focused window | `bindsym $mod+Shift+q kill` (minus the Shift) |
| `Alt+F4` | Close focused window (secondary) | – |
| `Meta+Ctrl+Left` / `Meta+Ctrl+Right` | Cycle desktops (alternate) | – |
| `Ctrl+F1`…`Ctrl+F4` | Switch to desktop (Plasma factory; kept as secondary) | – |
| `Meta+/` | Show the hotkey cheatsheet popup | `bindsym $mod+slash` |

`Meta+/` (the i3 idiom for a help overlay) launches `config/plasma/cheatsheet.sh`, which **re-renders the table above from `~/.config/kglobalshortcutsrc` on every invocation**. There's no second hand-maintained list to drift — add or rename a binding in our `kglobalshortcutsrc` whitelist (`kwin_actions` / `svc_actions` in `cheatsheet.sh`) and the popup updates itself the next time you press the key. Display target chain: `kdialog --msgbox` (preferred, in `DESKTOP_PLASMA_PACKAGES`) → `zenity` → `yad` → plain stdout, so the script still works from a TTY or on a Plasma install missing kdialog.

`config/plasma/kwinrc` sets `[Desktops] Number=4 Rows=1` so all four desktops actually exist (Plasma defaults to one). Re-run `./local_setup.sh setup --plasma --bypass` to redeploy if you want the defaults restored after editing in *System Settings → Workspace → Shortcuts*.

### Why some bindings ship `none,none` (Plasma's conflict resolver)

Three Plasma-factory bindings collide directly with the i3 keymap above, and kglobalaccel does **not** politely merge — it picks one owner per key and silently demotes the other. The shipped `kglobalshortcutsrc` therefore clears the loser explicitly:

- **`[plasmashell] activate task manager entry 1..4 = none,none`** — Plasma ships these on `Meta+1..4` (focus the Nth taskbar entry). Without the clear, plasmashell wins the resolver and our `Switch to Desktop N` stays dead.
- **`[plasmashell] manage activities = none,none`** — Plasma ships Activity Switcher on `Meta+Q`. Cleared so our `Window Close` wins.
- **`[services][org.kde.plasma.emojier.desktop] _launch = none,none,Emoji Selector`** — Plasma 6 ships the Emoji Selector on `Meta+.`, which collides with `Switch One Desktop to the Right`. kglobalaccel's resolver refuses to reassign a key already owned by a service `_launch`, so the clear is mandatory; demoting emojier to a secondary slot also fails (the resolver may promote it back).

### Why apply-theme.sh pushes shortcuts via D-Bus, not `kquitapp6 kglobalaccel`

On Plasma 6 Wayland there is no standalone `kglobalacceld` process — kglobalaccel runs **inside `kwin_wayland`** and owns the `org.kde.kglobalaccel` D-Bus name there. Restarting kglobalaccel means restarting KWin, which closes every window in the session. kglobalaccel also caches bindings at KWin startup and does **not** re-read `~/.config/kglobalshortcutsrc` when the file changes, so edits otherwise only take effect on the next login.

`apply-theme.sh` works around both by calling `org.kde.KGlobalAccel.setShortcut` directly with flag `4` (`NoAutoloading` — overrides even if already set). New bindings fire immediately, no logout, no window kill. The script also pre-clears the three plasmashell/emojier conflicts above via the same path so the resolver doesn't claw the keys back at next reconfigure.

The actual `setShortcut` calls go through `config/plasma/kga_push.py`, a small `python3-dbus` helper that opens **one** session-bus connection and drives every binding down it. The original implementation forked `dbus-send` 17 times per session start (one per binding) which cost ~170 ms of process-spawn overhead on the T14; the Python batch is ~25–35 ms. If `python3-dbus` is missing — e.g. a partial install — `apply-theme.sh` falls back to the legacy `dbus-send` loop, so a fresh deploy without internet access still bootstraps a working session.

### Tiling (Polonium / Bismuth) — intentionally NOT shipped

The cyberpunk dotfiles do **not** install Polonium, Bismuth, Krohnkite, or any other KWin tiling script. Two reasons:

- **No apt package on Debian Trixie.** Polonium is the actively-maintained tiling KWin script for Plasma 6, but it is not in the trixie archive (`apt-cache search ^polonium` is empty). Bismuth was dropped during the Plasma 5→6 transition. Installing from KDE Store / GitHub means no signed-package update path and per-machine drift — not the bar these dotfiles target.
- **Hotkey collision.** Polonium's defaults claim `Meta+H`, `Meta+V`, `Meta+F`, `Meta+M`, and a few others. The kglobalaccel conflict resolver would either re-fight our `Meta+1..4` / `Meta+Q` / `Meta+Return` / `Meta+.` bindings every session or silently demote one set. Mapping around those collisions cleanly needs more design than "drop in upstream defaults".

The four-virtual-desktop + Meta-prefix workflow above already gives i3-style window placement at the desktop granularity; floating window placement is the one remaining behavioural gap. If a future Debian release ships Polonium (or you install it manually), add `polonium` to `DESKTOP_PLASMA_PACKAGES` and document its Meta-binding claims here before re-running deploy.

## Conky — replaced on this path by the security panel widget

The i3 path runs the conky hardware-monitor window; the plasma path does
**not**. The top-right slot conky used to occupy is now the native
**security panel widget** (`org.dotfiles.securitypanel`) — same data,
native Plasma chrome. On every `deploy` the conky desktop integration is
retired (detection-based, idempotent — a second run finds nothing and is
a no-op):

- any `~/.config/autostart/*.desktop` entry whose `Exec=` points at **our**
  `conky.conf` (the old plasma autostart, by whatever name it carries) is
  removed — so conky can't relaunch at the next boot. A *foreign* conky
  autostart (another tool's, pointing elsewhere) is detected and warned
  about but left alone. A system-wide `/etc/xdg/autostart/conky*.desktop`
  (root-owned, never installed by us) is detected + warned, never deleted.
- the `conky-desktop-pin` rule is removed from `~/.config/kwinrulesrc`
  (the old KWin below/skip-taskbar pin for the XWayland window) — surgically:
  other rules in the file, and the `count=`/`rules=` bookkeeping, are
  preserved, so the file stays valid KConfig.
- `own_window_type='normal'` in `~/.config/conky/conky.conf` (the old
  plasma patch residue — under KWin XWayland, `'override'`/`'desktop'`
  both mapped below the wallpaper layer and the window went invisible) is
  restored to the repo state `'override'`.
- a running `conky` process is stopped (best-effort `pkill`).

What is deliberately **not** removed: the `conky-all` package and
`~/.config/conky/`. The python helpers there (`health.py`, `netstat.py`,
`listenports.py`, `network.py`, `gpu.py`, …) are the widget's data layer,
and keeping the package means switching back (`setup --i3`) works without
package surgery. The i3 path still runs conky exactly as before —
see [readme/conky.md](conky.md).

## Security panel widget

The top-right dashboard is a native Plasma desktop widget, not an
XWayland window. It renders the same monitoring data the conky panel
did, with colours from the CyberpunkCyan theme roles (the QML ships no
hex colours of its own).

### How the data reaches the widget

QML cannot run processes, so a **poller user service**
(`dotfiles-security-panel.service`, enabled at install and started by
systemd at login) bridges the shell helpers and the widget:

```
dotfiles-auto-baseline.service (oneshot, once per boot_id, Before=panel)
        │  provenance-verified baseline reconciliation against Golden Anchors
        ▼
~/.config/conky/*.py helpers (per-section cadence: network / connections /
capture every 2 s, inbound / listening / gpu / disk / system every 4 s,
cpu_temp / clipboard 10 s, displays 15 s, health 20 s)
        │  2.5 s tick + sub-second Linux inotify (/dev/video*, autostart,
        │  systemd/user, conky) & udevadm (usb/drm/net) event wakeups
        ▼
dotfiles-security-panel.service → poller.py (aggregator)
        │  atomic write (0600) + edge-triggered notify-send on new BAD alerts
        ▼
$XDG_RUNTIME_DIR/dotfiles/security-panel.json
        │  XMLHttpRequest read (QML_XHR_ALLOW_FILE_READ=1; zero .qmlc churn)
        ▼
org.dotfiles.securitypanel (desktop containment [1], top-right)
```

Anti-clutter & forensic interactivity:
- **Exception-First `HEALTH` bar:** collapses all green/dim checks into a single
  posture bar (`25/25 OK  [all ▸]`) while keeping any `WARN`/`BAD` row always
  visible. Click `[all ▸]` / `[hide ▾]` to inspect every check.
- **`RECENT ALERTS` bar:** self-hiding 90-second transient latch for bursts
  (camera opens, new USB devices, inbound LAN scans, outbound pivots) so
  fleeting compromises remain visible even after the socket or process exits.
- **Universal clickable forensic drawers:** click any row in `HEALTH`,
  `CAPTURE`, `INBOUND DEFENSE`, `LISTENING PORTS`, or `CONNECTIONS` to inspect
  process ancestry (`parent → proc`), secret-redacted `cmdline`, resolved `exe`,
  systemd unit, and a 1-click `[copy]` button for `ufw` / `audit.sh` / `ausearch`
  remediation commands.
- **Zero-height Unicode sparklines:** inline 12-sample trend sparklines (`▁▂▃▄▅▆▇█`)
  embedded directly on `SYSTEM` load, `GPU` power, `DISK` I/O, and `NETWORK`
  RX/TX rows without adding vertical height.
- `SYSTEM` also displays live connected monitor modes/Hz (`Disp`, warning on
  refresh-rate drops vs `kscreen-baseline.json`), `CAPTURE` alerts on active
  mic/camera/Wayland screencasts, `INBOUND DEFENSE` tracks UFW blocks, SSH
  probes, half-open `SYN_RECV` scans, and ARP-spoof / gateway-MAC flips, and
  `CONNECTIONS` tracks live inbound/outbound traffic, outbound LAN pivots
  (`[PIVOT!]`/`[SWEEP!]`), and a 15-second recently-closed socket trail (`×`).

Why per-cell files at all: the QQmlEngine caches a compiled QML wrapper
by its resolved path, so re-loading the *same* path never re-reads the
document. Giving every document a path that was never compiled before
makes the cache key work for us instead of against us. Poller
(`time.time()`) and widget (`Date.now()`) derive the same cell from the
same system clock — no pointer file, no discovery step, no shared state.

Expected behaviours (by design, not bugs):

- **Journal noise** — `plasmashell` logs
  `file:///run/user/<uid>/dotfiles/security-panel-data-c<N>.qml:
  No such file or directory` lines. That is the candidate-window race:
  a widget tick landing within ~1–4 s of a cell boundary probes cell c
  before the poller's grid-aligned write lands, then falls through to
  c−1/c−2, which hold the last good document. Data age stays well
  under the 15 s stale threshold.
- **Stale indicator** — if the poller dies or stops advancing, the
  widget keeps the last good document and shows a stale note after
  15 s.
- **1366×768** — the CONNECTIONS section's tail can clip (fixed-height
  document at the smallest supported resolution; larger resolutions
  show it fully).

### Sections

RECENT ALERTS (self-hiding 90 s transient latch) · SYSTEM (host/OS/uptime/load+sparkline/CPU°/Displays) ·
HEALTH (27 checks collapsed to an Exception-First Posture Bar by default; see
[readme/security.md](security.md) → "Security monitoring") · CAPTURE (live mic/cam/screencast) ·
CLIPBOARD · INBOUND DEFENSE (UFW blocks, SSH probes, SYN_RECV, ARP-spoof) ·
GPU (power+sparkline/throttling/top VRAM PIDs, only when a GPU reports) ·
DISK (mounts + bars + I/O sparkline) · NETWORK (interfaces + ▲/▼ rates + sparklines) ·
LISTENING PORTS (proto :port process + clickable forensic tree) · CONNECTIONS
(live inbound/outbound traffic, beacons, VPN bypass, LAN pivots, 15 s recently-closed `×` trail).

### Placement and geometry

Installed top-right on the desktop (where conky sat), seeded by
`local_setup.sh` into `~/.config/plasma-org.kde.plasma.desktop-appletsrc`
with a multi-resolution `ItemGeometries` matrix. Entries are
pre-normalized — 16-unit grid multiples the shell's restart
normalization round-trips unchanged:

```
right_units = round_half_up(W / (16·Sx)) · 16
gh_units    = floor((H − 88) / (16·Sy)) · 16   # 88 = 28 px top + 60 px panel
w_units     = round_half_up(496 / Sx / 16) · 16  # 496 px widget width
entry       = (right_units − w_units, 0, w_units, gh_units, 0)
```

`Sx`/`Sy` are the desktop grid step in px per grid unit (1 on the test
rig; other displays can differ, which is why the placement is
resolution-matrixed rather than single-position). Behaviour by context:

| Deploy context | What runs |
|---|---|
| appletsrc absent (fresh install, session down) | a one-shot, self-disarming first-login autostart (`~/.config/autostart/dotfiles-securitypanel-placement.desktop` + `~/.local/share/dotfiles/securitypanel/seed-placement.{py,sh}`) seeds the standard Sx=Sy=1 matrix at the first plasma login (it never fabricates the appletsrc itself, so the factory panel layout survives first login) |
| appletsrc present, session down | standard Sx=Sy=1 matrix seeded offline |
| appletsrc present, session up, widget already placed | the grid step is measured empirically — the widget is moved to two probe slots (496×160 at (64,0) and (224,80) grid units, both 16-unit fixed points), a full-screen shot is taken at each, the diff's changed-pixel bbox (union of the two slots: 656×240 grid units) yields `Sx = round(bw/656)`, `Sy = round(bh/240)` with sanity gates, and the matrix is written from the live resolution. A collision guard aborts if another applet overlaps the probe slots. Any failure aborts to the standard matrix and logs why — the standard matrix is always a safe fallback because the shell's restart normalization self-corrects the live row once |

Right-click → **Configure Security Panel…** → *Use built-in mock data*
renders the bundled mock document (UI development / verification without
the poller); stored per-applet in appletsrc
(`[Containments][1][Applets][N][Configuration] mockMode=true`).

### Uninstall

```bash
systemctl --user disable --now dotfiles-security-panel
kpackagetool6 -t Plasma/Applet -r org.dotfiles.securitypanel
```

then remove the widget from the desktop (right-click → Remove) or delete
its `[Containments][1][Applets][N]` block and `Applet-N:` geometry
entries from the appletsrc. `~/.config/conky/` and `conky-all` remain —
they are shared with the i3 path.

## Lock screen

Plasma uses `kscreenlocker_greet` (from `kde-config-screenlocker`); i3 uses i3lock with a custom ImageMagick neon overlay. They're not interchangeable. The plasma path:

- Reads the same `~/.config/wallpaper/wallpaper.png` for the lock background (via templated `kscreenlockerrc`).
- Inherits the `CyberpunkCyan` color scheme for the clock + unlock prompt — cyan accent matches the rest of the desktop.
- Locks on suspend/resume (`LockOnResume=true`) and after 10 minutes idle (`Timeout=10`).

If you want the *exact* i3lock neon-overlay look reproduced on Plasma, kscreenlocker supports custom QML lock screens — substantially more work, deferred to a future revision. The `config/lockscreen/` directory (with the i3lock helpers) stays in the repo and stays deployed; it's just not the active locker under Plasma.

## Switching back to i3 (or between)

Both stacks coexist on disk after either install runs. Switching is a flag + DM swap:

```bash
# i3 → plasma
./local_setup.sh setup --plasma --bypass

# plasma → i3
./local_setup.sh setup --i3 --bypass
sudo systemctl disable sddm
sudo systemctl enable lightdm
sudo reboot
```

(`--bypass` skips the per-stage prompts; the underlying install/deploy/validate logic is the same either way.)

## VM-specific notes

If you're running the plasma path inside a hypervisor:

- **VirtualBox**: change *Settings → Display → Graphics Controller* to **VMSVGA** (not the default VBoxVGA / VBoxSVGA). VBoxVGA has no KMS, so neither Wayland sessions nor the kwin-wayland binary will start. With VMSVGA you get working KMS and both sessions become usable.
- **Hyper-V Gen 2**: disable *Enhanced Session* on the VM connection (the toolbar icon at top of the Hyper-V Connect window). Enhanced Session forces an RDP-style channel that the synthetic Hyper-V framebuffer doesn't handle well under Wayland. With Enhanced Session off, KWin Wayland comes up; with it on, pick Plasma (X11) at the SDDM greeter.
- **KVM/QEMU**: use **virtio-gpu** (`-vga virtio` on the QEMU CLI, or *Video → Model → Virtio* in virt-manager) for the smoothest Wayland experience. The default `qxl` works too but has worse latency.
- **VMware Workstation / ESXi**: vmwgfx provides KMS; both sessions work.

In all VM cases, the `--desktop=plasma` install ships both compositors (`kwin-wayland` + `kwin-x11`), so even if Wayland fails to start you can still log in with Plasma (X11) and have a working desktop.

## Window decorations — terminal title bar with cyan accent

Alacritty ships with `decorations = "full"`, requesting server-side decorations (SSD) over the `xdg-decoration` Wayland protocol. KWin draws the title bar via the Breeze decoration plugin. The cyberpunk look is composed from three files:

| File | Key | Effect |
|---|---|---|
| `config/plasma/kdeglobals` | `[WM] activeBackground=13,13,26` | Title-bar bg matches alacritty's `#0d0d1a` exactly — the bar visually melts into the focused terminal window |
| `config/plasma/kdeglobals` | `[WM] activeBlend=0,229,255` | Cyan `#00e5ff` accent line drawn around the active window perimeter |
| `config/plasma/breezerc` | `[Common] BorderSize=Normal` | 2 px outline (Tiny=1 px / Normal=2 px / Large=4 px / …) — controls how visible the cyan accent is |
| `config/plasma/breezerc` | `[Style] DrawBackgroundGradient=false` | Flat dark bar instead of Breeze's default glassy gradient — fits the rest of the cyberpunk palette |

**Real alpha-transparent title bars** require a third-party decoration theme (Klassy, BreezeEnhanced, BreezeBlurred). None are packaged on Debian Trixie at time of writing; this stock-Breeze recipe gets visually as close as the bundled tools allow. If you want true alpha later, add the upstream repo for one of those themes and switch `library` in `kdeglobals [org.kde.kdecoration2]`.

## Power management & auto-lock (desktop vs. laptop)

`~/.config/plasma/configure-power.sh` runs during `./local_setup.sh deploy` and on every Plasma login via `apply-theme.sh` (so Generic-OS ISO installs automatically adapt to the real target hardware on first boot). It detects chassis type via `/sys/class/dmi/id/chassis_type` (`8|9|10|11|14|31|32`) or `/proc/acpi/button/lid/*` (deliberately ignoring `/sys/class/power_supply/*` alone so wireless mice and USB UPS units never misclassify a desktop as a laptop).

| Setting | Desktop (non-laptop) | Laptop |
|---|---|---|
| Screen auto-lock (`kscreenlockerrc` `[Daemon]`) | `Autolock=true`, **`Timeout=15`** (15 min), `LockGrace=0`, `LockOnResume=true` | Ensures `Autolock=true`, `LockGrace=0`, `LockOnResume=true` (seeds `Timeout=10` only if unset) |
| Lockscreen wallpaper / slideshow | **Preserved** (`[Greeter]` section untouched) | **Preserved** |
| Display dim & idle off (`powerdevilrc` `[AC][Display]`) | Dim at 10 min (`600`s), turn off at 15 min (`900`s) | Left to user / PowerDevil defaults |
| Turn off displays when locked (`powerdevilrc`) | **`TurnOffDisplayIdleTimeoutWhenLockedSec=10`** (10 s) | Left to user / PowerDevil defaults |
| Auto-suspend (`powerdevilrc` `[AC][SuspendAndShutdown]`) | **`AutoSuspendAction=0`** (never sleep) | Left to user / PowerDevil defaults |
| Systemd sleep/logind (`/etc/systemd/{sleep,logind}.conf.d/`) | `AllowSuspend=no`, `AllowHibernation=no`, `IdleAction=ignore`, sleep keys ignored | Removed if present (laptop suspend & lid-close intact) |

**Opt-out markers** (per-machine, never committed):

- `touch ~/.config/dotfiles-local/keep-power-settings` — stops `configure-power.sh` from modifying `powerdevilrc` or `kscreenlockerrc`.
- `touch ~/.config/dotfiles-local/allow-desktop-sleep && ./local_setup.sh deploy` — removes `/etc/systemd/sleep.conf.d/90-dotfiles-desktop-nosleep.conf` and `/etc/systemd/logind.conf.d/90-dotfiles-desktop-power.conf` on a desktop so sleep/hibernate is re-enabled.

## ThinkPad T14 (Intel iGPU laptop) notes

- The T14's iGPU (UHD / Iris Xe) ships with `intel-media-va-driver`, `i965-va-driver`, and `firmware-misc-nonfree` from the standard `--nvidia=false` path. No NVIDIA-Wayland kernel tweaks apply.
- Brightness keys work via `brightnessctl` + the existing `trigger_backlight_udev` rule in `install_phase`. Plasma's `powerdevil` also drives backlight via DBus — both routes coexist.
- TLP stays installed alongside `powerdevil`. They handle different layers (TLP: CPU governor / disk APM / wifi power-save; powerdevil: screen blanking, lid action, battery widget). If you see *Power Profile* notifications fighting with TLP, disable powerdevil's CPU/disk policies in *System Settings → Power Management → Energy Saving → uncheck CPU governor*.
- Lid close: configure in *System Settings → Power Management → On Battery / On AC → Lid open / closed actions*. Default is suspend on battery, do-nothing on AC.
- High-DPI on the T14's 1440p panel: *System Settings → Display → Scale → 150%* (fractional scaling under Wayland actually works on Intel iGPUs).
- Backlight on suspend/resume: works natively; no nvidia-pm-options needed.

## Troubleshooting

- **Black screen after reboot on the 3080 Ti** — `nvidia-drm.fbdev=1` and / or the early-KMS modules didn't make it onto the cmdline. Run `cat /proc/cmdline` and `lsinitramfs /boot/initrd.img-$(uname -r) | grep nvidia`. Re-run `./local_setup.sh install --plasma --nvidia` and reboot.
- **Resume from suspend leaves garbled textures** — `NVreg_PreserveVideoMemoryAllocations=1` isn't in effect. Check `cat /etc/modprobe.d/nvidia-power-management.conf` and `lsmod | grep nvidia`. Re-run `add_nvidia_pm_options` via `./local_setup.sh install --plasma`.
- **SDDM doesn't appear at boot — text console only** — lightdm and sddm both enabled. `sudo systemctl disable lightdm`, then `sudo systemctl enable sddm`, reboot. The deploy phase does this, but if it raced you may need to manually fix once.
- **Security panel widget empty / stuck on "waiting for data"** — the poller user service isn't producing documents: `systemctl --user status dotfiles-security-panel` and `journalctl --user -u dotfiles-security-panel -n 20`. The service aggregates the helpers in `~/.config/conky/` and imports them as siblings — a *partial* deploy of that directory (one helper missing) makes every tick fail with `AttributeError`. `security-panel-data-c*.qml: No such file or directory` lines in the *plasmashell* journal are by design (candidate-window race; see the Security panel widget section above) — they are not the error to chase.
- **Security panel widget data frozen, stale note after 15 s** — the poller stopped advancing: `ls -l --time-style=full-iso $XDG_RUNTIME_DIR/dotfiles/` should show `security-panel.json` (0600) rewritten every ~5 s. If the service is dead, `systemctl --user restart dotfiles-security-panel`; the widget re-converges within ~15 s.
- **Plasma network applet doesn't show wifi networks / current connection** — almost always means a *standalone* `wpa_supplicant.service` is still running and holding the wifi device, leaving NetworkManager's view of it as `unavailable`. Diagnose with `nmcli device status` (look for `wifi unavailable`) and `systemctl is-active wpa_supplicant`. Fix: `./scripts/take-over-wifi.sh` (interactive — backs up `/etc/network/interfaces`, stops + disables wpa_supplicant, drops a NM `conf.d` snippet, restarts NM, prompts for SSID + PSK). The installer auto-runs this at the end of `setup` when creds are recoverable from `/etc/network/interfaces`; manual run is required when they aren't (e.g. fresh Debian install with wifi configured by `nmtui` only). After the takeover the plasma-nm tray icon populates correctly within seconds.
- **Hotkeys (Meta+Return / Meta+1..4 / Meta+Q / Meta+. / Meta+,) not working** — kglobalaccel didn't pick up the new shortcuts. On Plasma 6 Wayland kglobalaccel runs inside `kwin_wayland`, so `kquitapp6 kglobalaccel` does NOT work (there's no separate daemon). Either log out / back in, or live-reload by re-running `~/.config/plasma/apply-theme.sh` — the dbus-send loop at the bottom of the script pushes every binding via `org.kde.KGlobalAccel.setShortcut` with flag=4 (NoAutoloading). If only Meta+1..4 or Meta+Q is broken specifically, plasmashell's `activate task manager entry N` / `manage activities` bindings clawed back the key — re-running `apply-theme.sh` clears them again. If Meta+. is broken, the Emoji Selector `_launch` re-took the key for the same reason.
- **Panel didn't shrink / autohide** — `qdbus6` missing or `apply-theme.sh` couldn't reach plasmashell. `dpkg -s qdbus-qt6` should show `Status: install ok installed`; if not, `sudo apt install qdbus-qt6` then `~/.config/plasma/apply-theme.sh`.
- **Battery widget says "no batteries detected" / lid close does nothing / screen never blanks** — `upower` isn't installed and powerdevil can't query the system power state. Diagnose with `journalctl --user -u plasma-powerdevil -n 20` (look for `"org.freedesktop.UPower was not provided by any .service files"`) and `dpkg -s upower`. Fix: `sudo apt install upower && systemctl --user restart plasma-powerdevil`. The installer adds `upower` to `DESKTOP_PLASMA_PACKAGES` — running `./local_setup.sh install --plasma` will pull it in. powerdevil itself doesn't `Recommends: upower` (it Recommends: `power-profiles-daemon`, which conflicts with TLP — we explicitly don't want that), so the package has to be listed by name; `--no-install-recommends` doesn't help here.
- **Audio missing under plasma** — pulseaudio didn't get swapped to pipewire. `systemctl --user status pipewire pipewire-pulse wireplumber`. If pulseaudio.socket is still active, `systemctl --user mask pulseaudio.socket pulseaudio.service` and log out / back in.
- **240 Hz not showing in display settings** — DisplayPort cable issue, or EDID hash hasn't been written yet. Plug both monitors into the GPU's DP outputs (not HDMI for 240 Hz), open System Settings → Display Configuration, click *Apply*. After one successful apply, `~/.local/share/kscreen/` caches the choice.

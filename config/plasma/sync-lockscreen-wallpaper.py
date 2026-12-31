#!/usr/bin/env python3
"""config/plasma/sync-lockscreen-wallpaper.py
(deployed to ~/.config/plasma/sync-lockscreen-wallpaper.py)

Keeps KDE Plasma 6's lockscreen wallpaper (`kscreenlockerrc`) synchronized
with the active desktop wallpaper (`plasma-org.kde.plasma.desktop-appletsrc`),
supporting single images (`org.kde.image`), slideshows (`org.kde.slideshow`),
and any other Plasma wallpaper plugin (`org.kde.potd`, `org.kde.color`, ...).

Opt-out per host:
    touch ~/.config/dotfiles-local/keep-lockscreen-wallpaper

Usage:
    sync-lockscreen-wallpaper.py [--no-reload] [--print] [--selftest]
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

DESKTOP_PLUGINS = frozenset({"org.kde.plasma.folder", "org.kde.desktopcontainment"})
SLIDESHOW_KEYS = (
    "SlidePaths",
    "SlideInterval",
    "SlideshowMode",
    "SlideshowFoldersFirst",
    "UncheckedSlides",
    "FillMode",
    "Blur",
    "Color",
)
IMAGE_KEYS = ("Image", "PreviewImage", "FillMode", "Blur", "Color")


def _cfg_dir() -> Path:
    return Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config"))


def _parse_kconfig_blocks(text: str) -> list[list]:
    """Parse KDE INI into ordered [header_or_None, list_of_lines] preserving exact case/comments."""
    blocks: list[list] = []
    cur_hdr: str | None = None
    cur_lines: list[str] = []
    for ln in text.splitlines():
        s = ln.strip()
        if s.startswith("[") and s.endswith("]"):
            blocks.append([cur_hdr, cur_lines])
            cur_hdr = s
            cur_lines = []
        else:
            cur_lines.append(ln)
    blocks.append([cur_hdr, cur_lines])
    return blocks


def _blocks_to_map(blocks: list[list]) -> dict[str, dict[str, str]]:
    out: dict[str, dict[str, str]] = {}
    for hdr, blines in blocks:
        if hdr is None:
            continue
        kv = out.setdefault(hdr, {})
        for ln in blines:
            s = ln.strip()
            if not s or s.startswith("#") or s.startswith(";"):
                continue
            if "=" in ln:
                k, v = ln.split("=", 1)
                kv[k.strip()] = v.strip()
    return out


def _normalize_skel_value(val: str, home_str: str) -> str:
    if not val or "/etc/skel/" not in val:
        return val
    parts = val.split(",")
    norm_parts: list[str] = []
    for part in parts:
        p = part
        if p.startswith("file:///etc/skel/"):
            p = "file://" + home_str + "/" + p[len("file:///etc/skel/"):]
        elif p.startswith("/etc/skel/"):
            p = home_str + "/" + p[len("/etc/skel/"):]
        norm_parts.append(p)
    return ",".join(norm_parts)


def _strip_file_scheme(val: str) -> str:
    return val[7:] if val.startswith("file://") else val


def _is_factory_or_unconfigured(plugin: str, kv: dict[str, str]) -> bool:
    if plugin != "org.kde.image":
        if plugin == "org.kde.slideshow":
            return not bool(kv.get("SlidePaths", "").strip())
        return False
    img = _strip_file_scheme(kv.get("Image", "").strip())
    if not img:
        return True
    if img.startswith("/usr/share/wallpapers/Next"):
        return True
    if img.startswith("/etc/skel/"):
        return True
    return False


def detect_desktop_wallpaper(appletsrc: Path, home_dir: Path | None = None) -> tuple[str, dict[str, str]] | None:
    """Return (wallpaper_plugin, general_kv) from the primary active desktop containment."""
    if not appletsrc.is_file():
        return None
    try:
        text = appletsrc.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return None

    home_str = str(home_dir or Path.home()).rstrip("/")
    sec_map = _blocks_to_map(_parse_kconfig_blocks(text))

    cont_re = re.compile(r"^\[Containments\]\[(\d+)\]$")
    candidates: list[tuple[tuple, str, dict[str, str]]] = []

    for hdr, kv in sec_map.items():
        m = cont_re.match(hdr)
        if not m:
            continue
        cid = m.group(1)
        if kv.get("plugin") not in DESKTOP_PLUGINS:
            continue
        try:
            last_screen = int(kv.get("lastScreen", "999"))
        except ValueError:
            last_screen = 999
        wplugin = kv.get("wallpaperplugin", "org.kde.image").strip() or "org.kde.image"

        # Prefer [Wallpaper][<plugin>][General]; merge missing keys from [Configuration][Wallpaper][<plugin>]
        gen_hdr = f"[Containments][{cid}][Wallpaper][{wplugin}][General]"
        cfg_hdr = f"[Containments][{cid}][Configuration][Wallpaper][{wplugin}]"
        merged: dict[str, str] = {}
        if cfg_hdr in sec_map:
            merged.update(sec_map[cfg_hdr])
        if gen_hdr in sec_map:
            merged.update(sec_map[gen_hdr])

        # Normalize /etc/skel/ leakage in path-bearing values
        for pk in ("Image", "PreviewImage", "SlidePaths", "UncheckedSlides"):
            if pk in merged:
                merged[pk] = _normalize_skel_value(merged[pk], home_str)

        candidates.append(((last_screen, int(cid)), wplugin, merged))

    if not candidates:
        return None

    active = [c for c in candidates if c[0][0] >= 0]
    pool = active if active else candidates

    def _sort_key(item):
        (last_screen, cid_int), wplugin, kv = item
        return (
            0 if not _is_factory_or_unconfigured(wplugin, kv) else 1,
            0 if last_screen == 0 else 1,
            0 if wplugin == "org.kde.slideshow" else 1,
            last_screen,
            -cid_int,
        )

    pool.sort(key=_sort_key)
    _, best_plugin, best_kv = pool[0]
    if _is_factory_or_unconfigured(best_plugin, best_kv):
        return None
    return best_plugin, best_kv


def _existing_lockscreen_has_custom(lock_rc: Path) -> bool:
    if not lock_rc.is_file():
        return False
    try:
        sec_map = _blocks_to_map(_parse_kconfig_blocks(lock_rc.read_text(encoding="utf-8", errors="ignore")))
    except OSError:
        return False

    greeter = sec_map.get("[Greeter]", {})
    plug = greeter.get("WallpaperPlugin", "").strip()
    if plug == "org.kde.slideshow":
        s_kv = sec_map.get("[Greeter][Wallpaper][org.kde.slideshow][General]", {})
        return bool(s_kv.get("SlidePaths", "").strip())
    if plug == "org.kde.image":
        i_kv = sec_map.get("[Greeter][Wallpaper][org.kde.image][General]", {})
        img = _strip_file_scheme(i_kv.get("Image", "").strip())
        if not img:
            return False
        if img.startswith("/usr/share/wallpapers/Next") or img.startswith("/etc/skel/"):
            return False
        if img.endswith("/wallpaper-lock.png"):
            return False
        return True
    if plug:
        return True
    return False


def _build_target_kv(plugin: str, desktop_kv: dict[str, str], default_wp: Path) -> dict[str, str]:
    target: dict[str, str] = {}
    if plugin == "org.kde.slideshow":
        for k in SLIDESHOW_KEYS:
            if k in desktop_kv:
                target[k] = desktop_kv[k]
        if "SlideInterval" not in target:
            target["SlideInterval"] = "900"
        if "FillMode" not in target:
            target["FillMode"] = "2"
    elif plugin == "org.kde.image":
        for k in IMAGE_KEYS:
            if k in desktop_kv:
                target[k] = desktop_kv[k]
        img = target.get("Image", "")
        if _strip_file_scheme(img).endswith("/wallpaper-lock.png") and default_wp.is_file():
            target["Image"] = str(default_wp)
            target["PreviewImage"] = str(default_wp)
        elif img and "PreviewImage" not in target:
            target["PreviewImage"] = img
        if "FillMode" not in target:
            target["FillMode"] = "2"
    else:
        target.update(desktop_kv)
    return target


def _update_kscreenlockerrc(lock_rc: Path, plugin: str, target_kv: dict[str, str]) -> bool:
    """Patch kscreenlockerrc atomically while preserving [Daemon] & comments. Returns True if changed."""
    orig_text = lock_rc.read_text(encoding="utf-8", errors="ignore") if lock_rc.is_file() else ""
    blocks = _parse_kconfig_blocks(orig_text)

    def find_block(hdr: str):
        for b in blocks:
            if b[0] == hdr:
                return b
        return None

    def ensure_block(hdr: str):
        blk = find_block(hdr)
        if blk is None:
            if blocks and (blocks[-1][0] is not None or any(x.strip() for x in blocks[-1][1])):
                if not blocks[-1][1] or blocks[-1][1][-1].strip() != "":
                    blocks[-1][1].append("")
            blk = [hdr, []]
            blocks.append(blk)
        return blk

    def set_key(blk: list, key: str, val: str, only_if_missing: bool = False) -> None:
        prefix = f"{key}="
        for idx, ln in enumerate(blk[1]):
            if ln.startswith(prefix):
                if not only_if_missing:
                    blk[1][idx] = f"{key}={val}"
                return
        ins = len(blk[1])
        while ins > 0 and blk[1][ins - 1].strip() == "":
            ins -= 1
        blk[1].insert(ins, f"{key}={val}")

    greeter_blk = ensure_block("[Greeter]")
    set_key(greeter_blk, "Theme", "org.kde.breezedark.desktop", only_if_missing=True)
    set_key(greeter_blk, "WallpaperPlugin", plugin, only_if_missing=False)

    wp_hdr = f"[Greeter][Wallpaper][{plugin}][General]"
    wp_blk = ensure_block(wp_hdr)
    # Preserve trailing blank line separator if this block is followed by another block
    has_trailing_blank = bool(wp_blk[1] and wp_blk[1][-1].strip() == "")
    # Preserve comment lines if any, replace all key=value lines cleanly so stale keys drop
    comments = [ln for ln in wp_blk[1] if ln.strip().startswith(("#", ";"))]
    new_lines = comments + [f"{k}={target_kv[k]}" for k in sorted(target_kv.keys())]
    if has_trailing_blank:
        new_lines.append("")
    wp_blk[1] = new_lines

    out_lines: list[str] = []
    for hdr, blines in blocks:
        if hdr is not None:
            out_lines.append(hdr)
        out_lines.extend(blines)
    new_text = "\n".join(out_lines).rstrip("\n") + "\n"

    if new_text == orig_text:
        return False

    lock_rc.parent.mkdir(parents=True, exist_ok=True)
    tmp = lock_rc.with_name(f".{lock_rc.name}.tmp.{os.getpid()}")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(new_text)
        os.replace(tmp, lock_rc)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass
    return True


def _reload_kscreenlocker() -> None:
    if os.environ.get("HOME") == "/etc/skel":
        return
    bus_sock = Path(f"/run/user/{os.getuid()}/bus")
    if not os.environ.get("DBUS_SESSION_BUS_ADDRESS") and not bus_sock.exists():
        return
    try:
        subprocess.run(
            [
                "dbus-send",
                "--session",
                "--type=method_call",
                "--dest=org.freedesktop.ScreenSaver",
                "/ScreenSaver",
                "org.kde.screensaver.configure",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=3,
            check=False,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        pass


def sync_lockscreen(cfg_dir: Path, home_dir: Path | None = None, no_reload: bool = False,
                    print_only: bool = False) -> int:
    opt_out = cfg_dir / "dotfiles-local" / "keep-lockscreen-wallpaper"
    if opt_out.exists():
        print("[*] keep-lockscreen-wallpaper marker present — leaving kscreenlockerrc wallpaper untouched")
        return 0

    appletsrc = cfg_dir / "plasma-org.kde.plasma.desktop-appletsrc"
    lock_rc = cfg_dir / "kscreenlockerrc"
    default_wp = cfg_dir / "wallpaper" / "wallpaper.png"

    detected = detect_desktop_wallpaper(appletsrc, home_dir=home_dir)
    if detected is not None:
        plugin, desktop_kv = detected
        target_kv = _build_target_kv(plugin, desktop_kv, default_wp)
        source = "desktop-appletsrc"
    else:
        if _existing_lockscreen_has_custom(lock_rc):
            if print_only:
                print(json.dumps({"source": "preserved-existing-lockscreen"}, indent=2))
            else:
                print("[*] lockscreen wallpaper already customized and no desktop override — preserving")
            return 0
        if not default_wp.is_file():
            if print_only:
                print(json.dumps({"source": "none"}, indent=2))
            return 0
        plugin = "org.kde.image"
        target_kv = {
            "FillMode": "2",
            "Image": str(default_wp),
            "PreviewImage": str(default_wp),
        }
        source = "default-wallpaper"

    if print_only:
        print(json.dumps({"source": source, "plugin": plugin, "general": target_kv}, indent=2, sort_keys=True))
        return 0

    changed = _update_kscreenlockerrc(lock_rc, plugin, target_kv)
    if changed:
        if not no_reload:
            _reload_kscreenlocker()
        detail = target_kv.get("SlidePaths") if plugin == "org.kde.slideshow" else target_kv.get("Image", "")
        print(f"[ok] lockscreen wallpaper synced ({plugin}): {detail}")
    else:
        print(f"[ok] lockscreen wallpaper already matches desktop ({plugin})")
    return 0


def _kread(file_path: Path, groups: list[str], key: str) -> str:
    cmd = ["kreadconfig6", "--file", str(file_path)]
    for g in groups:
        cmd.extend(["--group", g])
    cmd.extend(["--key", key])
    r = subprocess.run(cmd, capture_output=True, text=True, check=True, timeout=15)
    return r.stdout.strip()


def cmd_selftest() -> int:
    have_kread = subprocess.run(["which", "kreadconfig6"], capture_output=True, timeout=10).returncode == 0
    with tempfile.TemporaryDirectory(prefix="sync-lockwp-") as td:
        root = Path(td)
        cfg = root / ".config"
        cfg.mkdir(parents=True)
        (cfg / "wallpaper").mkdir(parents=True)
        (cfg / "wallpaper" / "wallpaper.png").write_bytes(b"PNG")

        lock_rc = cfg / "kscreenlockerrc"
        lock_rc.write_text(
            "[Daemon]\nAutolock=true\nLockGrace=0\nLockOnResume=true\nTimeout=15\n\n"
            "[Greeter]\nTheme=org.kde.breezedark.desktop\nWallpaperPlugin=org.kde.image\n",
            encoding="utf-8",
        )

        # 1. Custom single image on desktop (while panel containment has default image)
        appletsrc = cfg / "plasma-org.kde.plasma.desktop-appletsrc"
        appletsrc.write_text(
            "[Containments][2]\nlastScreen=0\nplugin=org.kde.panel\nwallpaperplugin=org.kde.image\n\n"
            "[Containments][1]\nlastScreen=0\nplugin=org.kde.plasma.folder\nwallpaperplugin=org.kde.image\n\n"
            "[Containments][1][Wallpaper][org.kde.image][General]\n"
            "Image=file:///home/user/Pictures/cyber.png\nFillMode=2\n",
            encoding="utf-8",
        )
        assert sync_lockscreen(cfg, home_dir=root, no_reload=True) == 0
        if have_kread:
            assert _kread(lock_rc, ["Daemon"], "Timeout") == "15"
            assert _kread(lock_rc, ["Daemon"], "LockGrace") == "0"
            assert _kread(lock_rc, ["Greeter"], "WallpaperPlugin") == "org.kde.image"
            assert _kread(lock_rc, ["Greeter", "Wallpaper", "org.kde.image", "General"], "Image") == "file:///home/user/Pictures/cyber.png"
        print("  [PASS] single custom image synced to kscreenlockerrc (Daemon settings preserved)")

        # 2. Switch desktop to slideshow
        appletsrc.write_text(
            "[Containments][1]\nlastScreen=0\nplugin=org.kde.plasma.folder\nwallpaperplugin=org.kde.slideshow\n\n"
            "[Containments][1][Wallpaper][org.kde.slideshow][General]\n"
            "SlidePaths=/home/user/Pictures/Slides\nSlideInterval=300\nSlideshowMode=1\nFillMode=2\n",
            encoding="utf-8",
        )
        assert sync_lockscreen(cfg, home_dir=root, no_reload=True) == 0
        if have_kread:
            assert _kread(lock_rc, ["Greeter"], "WallpaperPlugin") == "org.kde.slideshow"
            assert _kread(lock_rc, ["Greeter", "Wallpaper", "org.kde.slideshow", "General"], "SlidePaths") == "/home/user/Pictures/Slides"
            assert _kread(lock_rc, ["Greeter", "Wallpaper", "org.kde.slideshow", "General"], "SlideInterval") == "300"
            assert _kread(lock_rc, ["Greeter", "Wallpaper", "org.kde.slideshow", "General"], "SlideshowMode") == "1"
            assert _kread(lock_rc, ["Daemon"], "Timeout") == "15"
        print("  [PASS] desktop slideshow synced to kscreenlockerrc with SlidePaths/Interval/Mode")

        # 3. Idempotency (second run must not touch inode/mtime)
        st1 = lock_rc.stat()
        assert sync_lockscreen(cfg, home_dir=root, no_reload=True) == 0
        st2 = lock_rc.stat()
        assert (st1.st_ino, st1.st_mtime_ns) == (st2.st_ino, st2.st_mtime_ns), "2nd run rewrote kscreenlockerrc!"
        print("  [PASS] idempotency: unchanged 2nd run left kscreenlockerrc untouched")

        # 4. Switch back from slideshow to single image
        appletsrc.write_text(
            "[Containments][1]\nlastScreen=0\nplugin=org.kde.plasma.folder\nwallpaperplugin=org.kde.image\n\n"
            "[Containments][1][Wallpaper][org.kde.image][General]\n"
            "Image=/home/user/Pictures/oled.png\n",
            encoding="utf-8",
        )
        assert sync_lockscreen(cfg, home_dir=root, no_reload=True) == 0
        if have_kread:
            assert _kread(lock_rc, ["Greeter"], "WallpaperPlugin") == "org.kde.image"
            assert _kread(lock_rc, ["Greeter", "Wallpaper", "org.kde.image", "General"], "Image") == "/home/user/Pictures/oled.png"
        print("  [PASS] slideshow -> single image switch synced cleanly")

        # 5. Missing desktop-appletsrc preserves existing lockscreen slideshow
        appletsrc.unlink()
        lock_rc.write_text(
            "[Daemon]\nAutolock=true\nTimeout=15\n\n"
            "[Greeter]\nTheme=org.kde.breezedark.desktop\nWallpaperPlugin=org.kde.slideshow\n\n"
            "[Greeter][Wallpaper][org.kde.slideshow][General]\nSlidePaths=/home/user/Walls\n",
            encoding="utf-8",
        )
        st3 = lock_rc.stat()
        assert sync_lockscreen(cfg, home_dir=root, no_reload=True) == 0
        st4 = lock_rc.stat()
        assert (st3.st_ino, st3.st_mtime_ns) == (st4.st_ino, st4.st_mtime_ns)
        if have_kread:
            assert _kread(lock_rc, ["Greeter"], "WallpaperPlugin") == "org.kde.slideshow"
            assert _kread(lock_rc, ["Greeter", "Wallpaper", "org.kde.slideshow", "General"], "SlidePaths") == "/home/user/Walls"
        print("  [PASS] missing desktop-appletsrc preserves existing kscreenlockerrc slideshow")

    print("[PASS] sync-lockscreen-wallpaper.py selftest passed!")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Sync Plasma desktop wallpaper/slideshow to kscreenlockerrc.")
    p.add_argument("--no-reload", action="store_true", help="skip D-Bus kscreenlocker reload")
    p.add_argument("--print", dest="print_only", action="store_true", help="print detected wallpaper config as JSON")
    p.add_argument("--selftest", action="store_true", help="run self-tests in a temporary directory")
    args = p.parse_args(argv)
    if args.selftest:
        return cmd_selftest()
    return sync_lockscreen(_cfg_dir(), no_reload=args.no_reload, print_only=args.print_only)


if __name__ == "__main__":
    sys.exit(main())

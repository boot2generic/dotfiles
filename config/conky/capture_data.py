#!/usr/bin/env python3
"""
capture_data.py — Live & recent microphone, camera, screen-capture, and
Bluetooth Hands-Free (HFP/HSP) detector.

Combines:
  1. Real-time PipeWire stream & Bluetooth profile history written by
     poller.py's `_PipeWireMonitor` (`$state_dir/pw-capture-monitor.json`),
     which catches sub-100ms mic/cam probes and correlates Sony/Bluetooth
     A2DP ↔ HFP/HSP flips to the exact requesting Linux PID/binary.
  2. Live PipeWire graph inspection (`pw-dump`) for running AND standby
     (`idle`/`suspended`) audio/video input streams, source-only peak
     monitors (`mic-probe`), screen-capture links, and live `bluez5`
     headset profiles.
  3. Fast in-process `/proc/<pid>/fd` symlink inspection for direct V4L2
     (`/dev/video*`) camera captures and direct ALSA capture devices
     (`/dev/snd/pcmC*D*c`) bypassing PipeWire (works on i3/X11 as well).

Side-effect-free on import. Exposes collect(), render_conky(), main().
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

sys.dont_write_bytecode = True
sys.pycache_prefix = "/dev/null/no-pyc"
_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

try:
    import proc_forensics as _pf
except Exception:
    _pf = None  # type: ignore

try:
    import seclog as _seclog
except Exception:
    _seclog = None  # type: ignore

C_BAD  = "${color5}"
C_WARN = "${color3}"
C_DIM  = "${color4}"
C_RST  = "${color}"

# Only exclude PipeWire's own audio plumbing — NEVER hide plasmashell or kded6
# (KDE's plasma-pa volume widget / system services can trigger Bluetooth HFP).
_INTERNAL_PW_APPS = {
    "wireplumber", "pipewire", "pipewire-pulse",
}
# KDE Plasma 6 Task Manager / Overview / Pager window thumbnails stream frames
# from kwin_wayland (Video/Source) to plasmashell (Stream/Input/Video) over
# PipeWire.  Exempt ONLY `kind == "screen"` (NEVER mic/cam/bt-hfp) AND verify
# `/proc/<pid>/exe` + absence of LD_PRELOAD/LD_AUDIT so spoofed binaries still
# trigger a red alert.
_KDE_SCREENCAST_INTERNAL_APPS = frozenset({"plasmashell", "kwin_wayland"})
_KDE_SCREENCAST_TRUSTED_EXES = frozenset({
    "/usr/bin/plasmashell", "/bin/plasmashell",
    "/usr/bin/kwin_wayland", "/bin/kwin_wayland",
})
_INTERNAL_VIDEO_COMMS = {"pipewire", "wireplumber", "xdg-desktop-por"}
_INTERNAL_ALSA_COMMS = {
    "pipewire", "pipewire-pulse", "wireplumber", "pulseaudio", "alsactl",
}
_KIND_ORDER = {"screen": 0, "cam": 1, "mic": 2, "mic-probe": 3, "bt-hfp": 4}

_VIDEO_DEV_RE = re.compile(r"^/dev/video(\d+)$")
_ALSA_CAP_RE = re.compile(r"^/dev/snd/pcmC(\d+)D(\d+)c$")

_RECENT_TTL = 900.0   # 15 minutes rolling history
_RECENT_MAX = 12
_HFP_DISABLE_CMD = "wpctl settings --save bluetooth.autoswitch-to-headset-profile false"


def _read_comm(pid: int) -> str:
    try:
        return Path(f"/proc/{pid}/comm").read_text().strip()[:24] or "?"
    except OSError:
        return "?"


def _v4l2_dev_name(idx: str) -> str:
    try:
        return Path(f"/sys/class/video4linux/video{idx}/name").read_text().strip()[:48]
    except OSError:
        return f"video{idx}"


def _alsa_card_name(card_idx: str) -> str:
    try:
        return Path(f"/proc/asound/card{card_idx}/id").read_text().strip()[:48]
    except OSError:
        return f"card{card_idx}"


def _load_pw_dump(fixture_path: str | None = None) -> list[dict]:
    fpath = fixture_path or os.environ.get("DOTFILES_CAPTURE_FIXTURE", "").strip()
    if fpath:
        try:
            data = json.loads(Path(fpath).read_text(encoding="utf-8"))
            return data if isinstance(data, list) else []
        except Exception:
            return []

    if not shutil.which("pw-dump"):
        return []

    xdg = os.environ.get("XDG_RUNTIME_DIR", "").strip() or f"/run/user/{os.getuid()}"
    if not Path(xdg, "pipewire-0").exists():
        return []

    try:
        out = subprocess.check_output(
            ["pw-dump"], stderr=subprocess.DEVNULL, text=True, timeout=2,
        )
        data = json.loads(out)
        return data if isinstance(data, list) else []
    except Exception:
        return []


def _client_meta(props: dict, clients: dict[int, dict]) -> tuple[str, str, int]:
    cid = props.get("client.id")
    cprops = clients.get(int(cid), {}) if isinstance(cid, (int, str)) and str(cid).isdigit() else {}

    pid_raw = props.get("application.process.id") or cprops.get("application.process.id") or 0
    try:
        pid = int(pid_raw)
    except (TypeError, ValueError):
        pid = 0

    app_bin = (
        props.get("application.process.binary")
        or cprops.get("application.process.binary")
        or props.get("application.name")
        or cprops.get("application.name")
        or props.get("node.name")
        or "?"
    )
    app_name = str(
        props.get("application.name")
        or cprops.get("application.name")
        or app_bin
    ).strip()[:48]
    app = os.path.basename(str(app_bin).strip())[:36] or "?"
    return app, app_name, pid


def _is_screen_node(props: dict) -> bool:
    role = str(props.get("media.role", "")).lower()
    name = str(props.get("node.name", "")).lower()
    desc = str(props.get("node.description", "")).lower()
    mclass = str(props.get("media.class", ""))
    if role == "screen":
        return True
    if any(tok in name or tok in desc for tok in ("xdg-desktop-portal", "screencast", "kwin_wayland", "kwin-screencast")):
        return mclass.startswith("Video/") or mclass.startswith("Stream/Input/Video")
    return False


def _is_cam_node(props: dict) -> bool:
    role = str(props.get("media.role", "")).lower()
    if role == "camera":
        return True
    if props.get("api.v4l2.path") or props.get("device.api") == "v4l2":
        return True
    return False


def _is_source_monitor(nid: int, props: dict, nodes: dict[int, dict], links: list[dict]) -> bool:
    """True when a stream.monitor node targets an Audio/Source (microphone)
    rather than an Audio/Sink (speaker loopback / volume meter)."""
    tgt = str(props.get("target.object") or props.get("node.target") or "").lower()
    if any(k in tgt for k in ("input", "source", "mic", "bluez_input")):
        return True
    if any(k in tgt for k in ("output", "sink", "bluez_output")):
        return False
    for lk in links:
        info = lk["info"]
        in_id = info.get("input-node-id") or lk["props"].get("link.input.node")
        out_id = info.get("output-node-id") or lk["props"].get("link.output.node")
        try:
            if int(in_id) != nid:
                continue
            src = nodes.get(int(out_id))
        except (TypeError, ValueError):
            continue
        if src:
            mc = str(src["props"].get("media.class", ""))
            if mc.startswith("Audio/Source"):
                return True
            if mc.startswith("Audio/Sink"):
                return False
    return False


def _resolve_target(nid: int, props: dict, nodes: dict[int, dict], links: list[dict]) -> str:
    for lk in links:
        info = lk["info"]
        in_id = info.get("input-node-id") or lk["props"].get("link.input.node")
        out_id = info.get("output-node-id") or lk["props"].get("link.output.node")
        try:
            if int(in_id) != nid:
                continue
            src = nodes.get(int(out_id))
        except (TypeError, ValueError):
            continue
        if src:
            sp = src["props"]
            lbl = sp.get("node.description") or sp.get("node.nick") or sp.get("node.name")
            if lbl:
                return str(lbl)[:48]
    tgt = props.get("target.object") or props.get("node.target") or ""
    return str(tgt)[:48]


def _is_kde_internal_screencast(
    app: str,
    pid: int,
    exe_hint: str = "",
    allow_unverified: bool = False,
) -> bool:
    """True iff this PipeWire `screen` stream belongs to a verified system
    KDE Plasma compositor/shell binary (window thumbnails / Pager / Overview).
    Fails closed on spoofed binary paths or LD_PRELOAD/LD_AUDIT injection."""
    if app.lower() not in _KDE_SCREENCAST_INTERNAL_APPS:
        return False
    if pid > 0 and os.path.exists(f"/proc/{pid}"):
        try:
            exe = os.readlink(f"/proc/{pid}/exe").removesuffix(" (deleted)").strip()
        except OSError:
            return False
        if exe not in _KDE_SCREENCAST_TRUSTED_EXES:
            return False
        try:
            env_raw = Path(f"/proc/{pid}/environ").read_bytes()
            for entry in env_raw.split(b"\x00"):
                if entry.startswith((b"LD_PRELOAD=", b"LD_AUDIT=")):
                    return False
        except OSError:
            pass
        return True
    exe_clean = exe_hint.removesuffix(" (deleted)").strip()
    if exe_clean:
        return exe_clean in _KDE_SCREENCAST_TRUSTED_EXES
    return bool(allow_unverified)


def _scan_pipewire(objs: list[dict], is_fixture: bool = False) -> tuple[list[dict], list[dict]]:
    if not objs:
        return [], []

    clients: dict[int, dict] = {}
    nodes: dict[int, dict] = {}
    links: list[dict] = []
    bt_headsets: list[dict] = []

    for obj in objs:
        if not isinstance(obj, dict):
            continue
        otype = obj.get("type", "")
        oid = obj.get("id")
        info = obj.get("info") or {}
        props = info.get("props") or {}
        if not isinstance(oid, int):
            continue
        if otype == "PipeWire:Interface:Client":
            clients[oid] = props
        elif otype == "PipeWire:Interface:Node":
            nodes[oid] = {"state": str(info.get("state", "")).lower(), "props": props}
        elif otype == "PipeWire:Interface:Link":
            links.append({"state": str(info.get("state", "")).lower(), "info": info, "props": props})
        elif otype == "PipeWire:Interface:Device":
            api = str(props.get("device.api", "")).lower()
            dname_raw = str(props.get("device.name", ""))
            if api == "bluez5" or dname_raw.startswith("bluez_card."):
                label = str(
                    props.get("device.description")
                    or props.get("device.nick")
                    or props.get("device.alias")
                    or dname_raw
                )[:48]
                params = info.get("params") or {}
                profs = params.get("Profile") or []
                prof_name = ""
                prof_desc = ""
                if isinstance(profs, list) and profs and isinstance(profs[0], dict):
                    prof_name = str(profs[0].get("name", ""))
                    prof_desc = str(profs[0].get("description", ""))
                is_hfp = any(
                    tok in prof_name.lower()
                    for tok in ("headset-head-unit", "hfp", "hsp", "handsfree")
                )
                bt_headsets.append({
                    "name": label,
                    "profile": prof_name or "unknown",
                    "profile_desc": prof_desc,
                    "is_handsfree": is_hfp,
                })

    found: list[dict] = []
    seen_nodes: set[int] = set()
    internal_src_nodes: set[int] = set()
    external_src_nodes: set[int] = set()

    # 1. Inspect PipeWire links from Video/* (screen or camera) to consumers.
    for lk in links:
        if lk["state"] not in ("active", "paused"):
            continue
        info = lk["info"]
        out_id = info.get("output-node-id") or lk["props"].get("link.output.node")
        in_id = info.get("input-node-id") or lk["props"].get("link.input.node")
        try:
            out_id_i = int(out_id)
            in_id_i = int(in_id)
        except (TypeError, ValueError):
            continue
        src = nodes.get(out_id_i)
        dst = nodes.get(in_id_i)
        if not src or not dst:
            continue
        src_p = src["props"]
        dst_p = dst["props"]
        src_class = str(src_p.get("media.class", ""))
        if not src_class.startswith("Video/"):
            continue
        kind = "screen" if _is_screen_node(src_p) else ("cam" if _is_cam_node(src_p) else None)
        if not kind:
            continue
        app, app_name, pid = _client_meta(dst_p, clients)
        if app.lower() in _INTERNAL_PW_APPS:
            continue
        if kind == "screen" and _is_kde_internal_screencast(app, pid, allow_unverified=is_fixture):
            seen_nodes.add(in_id_i)
            internal_src_nodes.add(out_id_i)
            continue
        seen_nodes.add(in_id_i)
        seen_nodes.add(out_id_i)
        external_src_nodes.add(out_id_i)
        target = str(
            src_p.get("node.description")
            or src_p.get("node.nick")
            or src_p.get("node.name")
            or ""
        )[:48]
        media = str(dst_p.get("media.name") or dst_p.get("node.description") or "")[:64]
        st = "LIVE" if (lk["state"] == "active" or dst["state"] == "running") else "STANDBY"
        found.append({
            "kind": kind, "app": app, "app_name": app_name, "pid": pid,
            "media": media, "target": target, "state": st,
        })

    # Suppress kwin_wayland Video/Source nodes whose ONLY consumers are internal KDE previews.
    seen_nodes.update(internal_src_nodes - external_src_nodes)

    # 2. Inspect capture nodes directly (running AND standby idle/suspended).
    for nid, n in nodes.items():
        if nid in seen_nodes:
            continue
        nstate = n["state"]
        if nstate not in ("running", "idle", "suspended"):
            continue
        p = n["props"]
        mclass = str(p.get("media.class", ""))
        nname = str(p.get("node.name", "")).lower()

        kind = None
        state_lbl = "LIVE" if nstate == "running" else "STANDBY"
        if mclass == "Stream/Input/Audio":
            is_mon = str(p.get("stream.monitor", "")).lower() == "true" or nname.endswith(".monitor")
            if is_mon:
                if not _is_source_monitor(nid, p, nodes, links):
                    continue
                kind = "mic-probe"
                state_lbl = "PROBE"
            else:
                kind = "mic"
        elif mclass == "Stream/Input/Video":
            kind = "screen" if _is_screen_node(p) else ("cam" if _is_cam_node(p) else "screen")
        elif mclass == "Video/Source" and _is_screen_node(p) and nstate == "running":
            kind = "screen"

        if not kind:
            continue
        app, app_name, pid = _client_meta(p, clients)
        if app.lower() in _INTERNAL_PW_APPS:
            continue
        if kind == "screen" and _is_kde_internal_screencast(app, pid, allow_unverified=is_fixture):
            continue
        media = str(p.get("media.name") or p.get("node.description") or "")[:64]
        target = _resolve_target(nid, p, nodes, links)
        found.append({
            "kind": kind, "app": app, "app_name": app_name, "pid": pid,
            "media": media, "target": target, "state": state_lbl,
        })

    return found, bt_headsets


def _scan_proc_fds() -> list[dict]:
    found: list[dict] = []
    my_pid = os.getpid()
    try:
        entries = os.listdir("/proc")
    except OSError:
        return found

    for name in entries:
        if not name.isdigit():
            continue
        pid = int(name)
        if pid == my_pid:
            continue
        fd_dir = f"/proc/{pid}/fd"
        try:
            fds = os.listdir(fd_dir)
        except OSError:
            continue
        cam_dev = ""
        mic_dev = ""
        for fd in fds[:128]:
            try:
                target = os.readlink(f"{fd_dir}/{fd}")
            except OSError:
                continue
            if not cam_dev:
                m_v = _VIDEO_DEV_RE.match(target)
                if m_v:
                    cam_dev = f"{_v4l2_dev_name(m_v.group(1))} ({target})"
            if not mic_dev:
                m_a = _ALSA_CAP_RE.match(target)
                if m_a:
                    mic_dev = f"ALSA {_alsa_card_name(m_a.group(1))} ({target})"
            if cam_dev and mic_dev:
                break
        if not (cam_dev or mic_dev):
            continue
        comm = _read_comm(pid)
        if cam_dev and comm not in _INTERNAL_VIDEO_COMMS:
            found.append({
                "kind": "cam", "app": comm, "app_name": comm, "pid": pid,
                "media": "V4L2 direct", "target": cam_dev[:48], "state": "LIVE",
            })
        if mic_dev and comm not in _INTERNAL_ALSA_COMMS:
            found.append({
                "kind": "mic", "app": comm, "app_name": comm, "pid": pid,
                "media": "ALSA direct", "target": mic_dev[:48], "state": "LIVE",
            })

    return found


def _fmt_ago(age_s: float) -> str:
    if age_s < 5.0:
        return "just now"
    if age_s < 60.0:
        return f"{int(age_s)}s ago"
    return f"{int(age_s // 60)}m ago"


def _fmt_dur(dur_s: float) -> str:
    if dur_s <= 0.0:
        return ""
    if dur_s < 1.0:
        return f"{max(1, int(round(dur_s * 1000)))}ms"
    if dur_s < 60.0:
        return f"{dur_s:.1f}s"
    return f"{int(dur_s // 60)}m{int(dur_s % 60):02d}s"


def _kind_badge(kind: str, state: str = "") -> str:
    if kind == "screen":
        return "SCREEN"
    if kind == "cam":
        return "CAM"
    if kind == "mic-probe":
        return "PROBE"
    if kind == "bt-hfp":
        return "BT-HFP"
    if kind == "mic":
        return "MIC-REQ" if state == "STANDBY" else "MIC"
    return kind.upper()[:7]


def _kind_sev(kind: str) -> str:
    if kind in ("screen", "cam"):
        return "bad"
    if kind in ("mic", "bt-hfp", "mic-probe"):
        return "warn"
    return "dim"


def _build_detail_and_cmd(item: dict, pf_cache: dict[int, dict]) -> tuple[str | None, str | None]:
    kind = str(item.get("kind", ""))
    app = str(item.get("app", "?"))
    pid = int(item.get("pid", 0) or 0)
    media = str(item.get("media") or "")
    target = str(item.get("target") or "")
    state = str(item.get("state") or "")
    snap = item.get("forensics") if isinstance(item.get("forensics"), dict) else {}

    if kind == "bt-hfp":
        culprit = item.get("culprit") if isinstance(item.get("culprit"), dict) else None
        lines = [
            f"headset: {app}  ({media or 'A2DP → HFP'})",
        ]
        if culprit:
            c_app = culprit.get("app", "?")
            c_pid = int(culprit.get("pid", 0) or 0)
            c_med = culprit.get("media") or "mic"
            lines.append(f"trigger: {c_app} (pid={c_pid}) stream='{c_med}'")
            cf = culprit.get("forensics") if isinstance(culprit.get("forensics"), dict) else snap
            if cf.get("exe"):
                lines.append(f"exe:     {cf['exe']}")
            if cf.get("ancestry"):
                lines.append(f"chain:   {cf['ancestry']}")
            if cf.get("cmdline"):
                lines.append(f"cmd:     {cf['cmdline']}")
        else:
            lines.append("trigger: NO Linux PipeWire mic client active within 5s")
            lines.append("cause:   likely Bluetooth Multipoint (paired phone/tablet) or headset touch")
        lines.append(f"disable auto-HFP: {_HFP_DISABLE_CMD}")
        lines.append("inspect audio:    wpctl status")
        return "\n".join(lines), _HFP_DISABLE_CMD

    extra: list[str] = [f"capture: {_kind_badge(kind, state)} by {app} (pid={pid}) [{state or 'event'}]"]
    if media and media != app:
        extra.append(f"stream:  {media}")
    if target:
        extra.append(f"source:  {target}")
    if item.get("dur_s"):
        extra.append(f"dur:     {_fmt_dur(float(item['dur_s']))}")

    meta = _pf.describe_pid(pid, pf_cache) if (_pf and pid) else {}
    if meta and meta.get("alive", True) and (meta.get("exe") or meta.get("cmdline")):
        detail = _pf.format_detail(meta, extra) if _pf else "\n".join(extra)
    else:
        if snap.get("exe"):
            extra.append(f"exe:     {snap['exe']}")
        if snap.get("ancestry"):
            extra.append(f"chain:   {snap['ancestry']}")
        if snap.get("cmdline"):
            extra.append(f"cmd:     {snap['cmdline']}")
        elif pid:
            extra.append("note:    process exited after short probe (captured in real time)")
        detail = "\n".join(extra)

    cmd = f"ps -fp {pid}" if pid else "wpctl status"
    return detail, cmd


def _load_json_dict(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as f:
            d = json.load(f)
            return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _atomic_write_json(path: str, data: dict) -> None:
    tmp = f"{path}.tmp.{os.getpid()}"
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f)
        os.replace(tmp, path)
    except OSError:
        try:
            os.unlink(tmp)
        except OSError:
            pass


def collect(state_dir: str | None = None, fixture_path: str | None = None) -> dict:
    """Return structured capture telemetry (`sev`, `text`, `active`, `bt_headsets`, `recent`)."""
    # Backwards-compat: if a single positional `.json` path is passed, treat as fixture.
    if state_dir and fixture_path is None and str(state_dir).endswith(".json"):
        fixture_path = state_dir
        state_dir = None

    now = time.time()
    is_fixture = bool(fixture_path or os.environ.get("DOTFILES_CAPTURE_FIXTURE", "").strip())

    items, bt_headsets = _scan_pipewire(_load_pw_dump(fixture_path), is_fixture=is_fixture)
    if not is_fixture:
        items.extend(_scan_proc_fds())

    # Load real-time poller monitor state + standalone rolling history.
    mon_doc: dict = {}
    hist_doc: dict = {}
    hist_path = ""
    if state_dir:
        mon_doc = _load_json_dict(os.path.join(state_dir, "pw-capture-monitor.json"))
        hist_path = os.path.join(state_dir, "capture-history.json")
        hist_doc = _load_json_dict(hist_path)

    if not bt_headsets and isinstance(mon_doc.get("bt_headsets"), list):
        bt_headsets = [b for b in mon_doc["bt_headsets"] if isinstance(b, dict)]

    # Deduplicate active streams by (kind, pid, app), preferring LIVE over STANDBY.
    dedup: dict[tuple[str, int, str], dict] = {}
    for it in items:
        key = (str(it["kind"]), int(it.get("pid", 0)), str(it.get("app", "?")))
        prev = dedup.get(key)
        if prev is None or (prev.get("state") != "LIVE" and it.get("state") == "LIVE"):
            dedup[key] = {
                "kind": key[0],
                "app": key[2],
                "app_name": str(it.get("app_name") or key[2]),
                "pid": key[1],
                "media": str(it.get("media") or ""),
                "target": str(it.get("target") or ""),
                "state": str(it.get("state") or "LIVE"),
            }

    active = sorted(
        dedup.values(),
        key=lambda a: (_KIND_ORDER.get(a["kind"], 9), 0 if a["state"] == "LIVE" else 1, a["app"], a["pid"]),
    )

    pf_cache: dict[int, dict] = {}
    for a in active:
        a["badge"] = _kind_badge(a["kind"], a["state"])
        a["sev"] = _kind_sev(a["kind"])
        pid_part = f" (pid {a['pid']})" if a["pid"] else ""
        src_part = f" · {a['target']}" if a["target"] else (f" · {a['media']}" if a["media"] and a["media"] != a["app"] else "")
        a["text"] = f"{a['badge']:<7} {a['app']}{pid_part}{src_part} [{a['state']}]"
        a["detail"], a["cmd"] = _build_detail_and_cmd(a, pf_cache)

    def _is_internal_hist_screen(ev: dict) -> bool:
        if str(ev.get("kind", "")) != "screen":
            return False
        f_exe = str((ev.get("forensics") or {}).get("exe", "")) if isinstance(ev.get("forensics"), dict) else ""
        return _is_kde_internal_screencast(
            str(ev.get("app", "")),
            int(ev.get("pid", 0) or 0),
            exe_hint=f_exe,
            allow_unverified=True,
        )

    # Merge rolling 15-minute history from poller monitor + standalone history + active.
    merged_by_id: dict[str, dict] = {}
    raw_hist = hist_doc.get("events") if isinstance(hist_doc.get("events"), list) else []
    for ev in raw_hist:
        if isinstance(ev, dict) and ev.get("id") and (now - float(ev.get("ts", 0))) <= _RECENT_TTL:
            if _is_internal_hist_screen(ev):
                continue
            merged_by_id[str(ev["id"])] = dict(ev)

    mon_events = mon_doc.get("events") if isinstance(mon_doc.get("events"), list) else []
    for ev in mon_events:
        if isinstance(ev, dict) and ev.get("id") and (now - float(ev.get("ts", 0))) <= _RECENT_TTL:
            if _is_internal_hist_screen(ev):
                continue
            merged_by_id[str(ev["id"])] = dict(ev)

    # Ensure active streams discovered outside the PipeWire monitor (e.g. direct ALSA/V4L2
    # or standalone polling without poller.py) are also recorded in history.
    active_mon_keys = {
        (str(e.get("kind")), int(e.get("pid", 0) or 0), str(e.get("app", "")))
        for e in merged_by_id.values()
        if (now - float(e.get("ended_at") or e.get("ts", 0))) <= 10.0
    }
    for a in active:
        akey = (a["kind"], a["pid"], a["app"])
        if akey not in active_mon_keys:
            eid = f"poll:{a['kind']}:{a['pid']}:{a['app']}:{int(now // 30)}"
            if eid not in merged_by_id:
                merged_by_id[eid] = {
                    "id": eid,
                    "kind": a["kind"],
                    "app": a["app"],
                    "app_name": a["app_name"],
                    "pid": a["pid"],
                    "media": a["media"],
                    "target": a["target"],
                    "state": a["state"],
                    "ts": now,
                    "ended_at": None,
                    "dur_s": 0.0,
                    "active": True,
                }

    sorted_raw = sorted(
        merged_by_id.values(),
        key=lambda e: float(e.get("ts", 0)),
        reverse=True,
    )[:_RECENT_MAX]

    logged_ids = set(hist_doc.get("logged_ids") or []) if isinstance(hist_doc.get("logged_ids"), list) else set()
    recent: list[dict] = []
    for ev in sorted_raw:
        eid = str(ev.get("id", ""))
        kind = str(ev.get("kind", "mic"))
        app = str(ev.get("app", "?"))
        pid = int(ev.get("pid", 0) or 0)
        ts_v = float(ev.get("ts", now) or now)
        state = str(ev.get("state", ""))
        is_act = bool(ev.get("active", False))
        dur_s = float(ev.get("dur_s", 0.0) or 0.0)
        if is_act and dur_s <= 0.0:
            dur_s = max(0.0, now - ts_v)
        badge = _kind_badge(kind, "STANDBY" if state == "standby" else state)
        sev = _kind_sev(kind)
        t_str = time.strftime("%H:%M:%S", time.localtime(ts_v))
        ago = "LIVE" if is_act else _fmt_ago(max(0.0, now - float(ev.get("ended_at") or ts_v)))
        dur_str = _fmt_dur(dur_s) if not is_act else _fmt_dur(now - ts_v)
        detail, cmd = _build_detail_and_cmd(ev, pf_cache)

        if kind == "bt-hfp":
            culprit = ev.get("culprit") if isinstance(ev.get("culprit"), dict) else None
            if culprit:
                summary_line = f"{app} → HFP by {culprit.get('app', '?')}[{culprit.get('pid', 0)}]"
            else:
                summary_line = f"{app} → HFP (NO Linux mic client)"
            row_text = f"{t_str} {badge:<7} {summary_line} ({ago})"
        else:
            pid_s = f"[{pid}]" if pid else ""
            parts = [f"{app}{pid_s}"]
            if dur_str:
                parts.append(dur_str)
            tgt = str(ev.get("target") or ev.get("media") or "")
            if tgt and tgt != app:
                parts.append(tgt[:32])
            row_text = f"{t_str} {badge:<7} {' · '.join(parts)} ({ago})"

        recent.append({
            "id": eid,
            "kind": kind,
            "badge": badge,
            "app": app,
            "pid": pid,
            "media": str(ev.get("media") or ""),
            "target": str(ev.get("target") or ""),
            "time": t_str,
            "ago": ago,
            "dur": dur_str,
            "sev": sev,
            "ts": ts_v,
            "active": is_act,
            "text": row_text,
            "detail": detail,
            "cmd": cmd,
        })

        # Persist newly caught high-signal capture/HFP events to seclog once.
        if (not is_fixture) and _seclog is not None and eid and eid not in logged_ids:
            if kind in ("cam", "screen", "mic", "bt-hfp"):
                _seclog.note(
                    "media_capture_event",
                    sev,
                    f"{badge} {app}[{pid}] {ev.get('target') or ev.get('media') or ''}".strip()[:180],
                    detail={"kind": kind, "app": app, "pid": pid, "media": ev.get("media"),
                            "target": ev.get("target"), "culprit": ev.get("culprit")},
                    dedup=eid,
                )
            logged_ids.add(eid)

    if hist_path and not is_fixture:
        _atomic_write_json(hist_path, {
            "ts": now,
            "events": sorted_raw,
            "logged_ids": list(logged_ids)[-64:],
        })

    # Log ongoing active-state transitions to seclog as well.
    if (not is_fixture) and _seclog is not None:
        if active:
            has_vis = any(a["kind"] in ("screen", "cam") for a in active)
            s_sev = "bad" if has_vis else "warn"
            sig = [(a["kind"], a["app"], a["pid"], a["state"]) for a in active]
            s_sum = ", ".join(f"{a['badge']}:{a['app']}[{a['pid']}]" for a in active[:4])
            _seclog.note("media_capture", s_sev, s_sum, detail=sig, dedup=sig)
        else:
            _seclog.note("media_capture", "ok", "capture idle", dedup="idle")

    hfp_hs = [h for h in bt_headsets if h.get("is_handsfree")]

    if not active:
        if hfp_hs:
            hs = hfp_hs[0]
            return {
                "sev": "warn",
                "text": f"  ⚠ HANDS-FREE (HFP)  🎧 {hs['name']} ({hs['profile']})",
                "active": [],
                "bt_headsets": bt_headsets,
                "recent": recent,
            }
        if bt_headsets:
            hs = bt_headsets[0]
            return {
                "sev": "dim",
                "text": f"  ● idle  mic · cam · screen clear  ·  🎧 {hs['name']} (A2DP)",
                "active": [],
                "bt_headsets": bt_headsets,
                "recent": recent,
            }
        return {
            "sev": "dim",
            "text": "  ● idle  mic · cam · screen clear",
            "active": [],
            "bt_headsets": bt_headsets,
            "recent": recent,
        }

    has_visual = any(a["kind"] in ("screen", "cam") for a in active)
    has_live_mic = any(a["kind"] == "mic" and a["state"] == "LIVE" for a in active)
    has_any_mic = any(a["kind"] == "mic" for a in active)
    sev = "bad" if has_visual else "warn"
    tags = [
        f"{a['badge']}:{a['app']}[{a['pid']}]" if a["pid"] else f"{a['badge']}:{a['app']}"
        for a in active[:3]
    ]
    extra = f" (+{len(active) - 3})" if len(active) > 3 else ""
    hfp_tail = f"  ·  🎧 {hfp_hs[0]['name']} (HFP!)" if hfp_hs else ""
    if has_visual:
        text = "  ⚠ RECORDING  " + "  ".join(tags) + extra + hfp_tail
    elif has_live_mic:
        text = "  ● MIC LIVE   " + "  ".join(tags) + extra + hfp_tail
    elif has_any_mic:
        text = "  ● MIC STANDBY  " + "  ".join(tags) + extra + hfp_tail
    else:
        text = "  ● MIC PROBE  " + "  ".join(tags) + extra + hfp_tail

    return {
        "sev": sev,
        "text": text,
        "active": active,
        "bt_headsets": bt_headsets,
        "recent": recent,
    }


def _ce(val: object) -> str:
    if _pf is not None and hasattr(_pf, "conky_escape"):
        return _pf.conky_escape(val)
    s = str(val if val is not None else "").replace("\r", " ").replace("\n", " ").replace("\x00", "")
    return "".join(c if c.isprintable() else "?" for c in s).replace("$", "$$").replace("#", "\\#")


def render_conky(data: dict) -> str:
    col = {"bad": C_BAD, "warn": C_WARN, "dim": C_DIM}.get(data.get("sev", "dim"), C_DIM)
    lines = [f"{col}{_ce(data.get('text', ''))}{C_RST}"]
    for r in (data.get("recent") or [])[:3]:
        if not r.get("active"):
            rc = {"bad": C_BAD, "warn": C_WARN, "dim": C_DIM}.get(r.get("sev", "dim"), C_DIM)
            lines.append(f"{rc}   ↺ {_ce(r.get('text', ''))}{C_RST}")
    return "\n".join(lines)


def main() -> int:
    xdg = os.environ.get("XDG_RUNTIME_DIR", "").strip() or f"/run/user/{os.getuid()}"
    sdir = os.path.join(xdg, "dotfiles", "securitypanel")
    if not os.path.isdir(sdir):
        sdir = os.path.join(xdg, "conky")
        try:
            os.makedirs(sdir, mode=0o700, exist_ok=True)
        except OSError:
            sdir = ""
    print(render_conky(collect(sdir if sdir and os.path.isdir(sdir) else None)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

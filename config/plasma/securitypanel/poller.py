#!/usr/bin/env python3
"""
poller.py — long-running data feed for the Plasma security-panel widget.

Role
----
This is the runtime that turns the data-layer aggregator
(`config/conky/securitypanel_data.py`, deployed to
`~/.config/conky/securitypanel_data.py`) into the files the widget's
Loader reads (CONTRACT.md §3, transport fix per
`.research/notes/transport-decision.md`):

    $XDG_RUNTIME_DIR/dotfiles/security-panel.json           — the document
    $XDG_RUNTIME_DIR/dotfiles/security-panel-data.qml       — the stable
                                                               wrapper
                                                               (`import
                                                               QtQuick` +
                                                               `QtObject {
                                                               property var
                                                               data: <JSON
                                                               verbatim> }`)
                                                               kept for the
                                                               contract's
                                                               "data file"
                                                               clause and
                                                               tooling; the
                                                               widget never
                                                               loads it
    $XDG_RUNTIME_DIR/dotfiles/security-panel-data-c{cell}.qml
                                                               — the
                                                               per-CELL
                                                               wrapper file the widget actually loads; one file
                                                               per 5 s cell, older cells pruned

The transport problem: the QQmlEngine caches the compiled wrapper by
RESOLVED PATH, and the wrapper's `property var data: <literal>` initializer
is constant-folded at first compile — a same-path file:// re-read never
sees the rewritten file (proven in-session, session-integration.md §5;
QQmlTypeLoader::getType / trimCache in the Qt 6.8 sources). The fix is to
give every document a path the engine has not compiled before:

- **Wall-clock grid**: cell `c = floor(epoch / 5 s)`. Each document goes to
  `security-panel-data-c{c}.qml`, written EXACTLY ONCE. The poller derives
  the cell from the document's own `ts` and the widget derives the same
  cell from `Date.now()` — one system clock, no shared state, no pointer
  file.
- Because every path is written exactly once, the engine's cached
  compiled unit for a path is always identical to the file on disk, so
  the cache is harmless instead of poisonous. (The earlier `c mod 4`
  ring was ruled out: a path re-used every 20 s keeps serving the
  first-compiled unit forever — proven live, transport-decision.md
  Result.)
- Each tick the poller writes the wrapper document to `c(c_now)`
  atomically (tmp + os.replace, 0600) exactly as it writes the stable
  files, then prunes cells older than `c - 1` (the widget's two
  candidates are cell and cell-1).

The aggregator is run as a FRESH subprocess on every tick (it has no
in-process state; its cache files live under the panel state dir), so a
hung or crashing aggregator cannot take the poller down — on any failure
this process keeps the last good files, logs to stderr (→ systemd journal
under the user service), and survives to the next tick.

Tick / cadence
--------------
tick = 5 s, mirroring the conky dashboard.  Each tick re-derives the whole
document; per-section staleness (cpu_temp 10 s, connections 6 s, …) is
handled INSIDE the aggregator via its cache, so the poller just needs to
run the aggregator on a 5 s wall-clock rhythm.

Spawns are GRID-ALIGNED: each tick sleeps until the next multiple of the
5 s wall grid, then spawns.  This is load-bearing, not cosmetic — the
widget's candidate window is (cell, cell-1, cell-2) of the SAME grid, and
a cell file published D seconds after its cell start is only catchable if
D is small.  With grid-aligned spawns and a fast tick (R < 5 s), cell c's
file lands at 5c+R, i.e. inside cell c, and cell c-1's file is present
throughout all of cell c — every widget tick catches something, and the
data is at most ~10 s old.  A start-to-start cadence instead (sleep
`max(0, 5 - R)`) accumulates a spawn offset under the grid whenever ticks
occasionally exceed 5 s (section cache expiries do), pushing every write
~offset+R seconds after the cell start — then the widget's window
systematically misses both candidates and the panel freezes for minutes
while on-disk files advance (proven live, transport-decision.md Result).
When a slow tick overruns the grid the poller simply takes the next
boundary (one cell skipped, no stacked delay); the widget's third
candidate (cell-2) plus the stale indicator cover that case.

Locating the aggregator (positional/env/paths)
----------------------------------------------
positional arg > $SECURITYPANEL_AGGREGATOR > $HOME/.config/conky/
securitypanel_data.py (deployed) > the in-repo sibling
(`<poller_dir>/../../conky/securitypanel_data.py`, used while testing before
deployment).

Overridables (all for testing; none needed in production):
    $SECURITYPANEL_STATE_DIR  — helper + aggregator cache dir
                                 (default $XDG_RUNTIME_DIR/dotfiles/
                                  securitypanel/)
    $SECURITYPANEL_DATA_DIR   — dir holding the .json/.qml
                                 (default $XDG_RUNTIME_DIR/dotfiles/)
    --once                    — run a single tick and exit (used by
                                 verification; not used by the unit)

Stdlib only; the widget never parses numbers, it only reads pre-formatted
strings from `data`.
"""
from __future__ import annotations

import ctypes
import glob
import json
import os
import re
import selectors
import shutil
import subprocess
import sys
import time
from pathlib import Path

sys.dont_write_bytecode = True
sys.pycache_prefix = "/dev/null/no-pyc"

TICK_SECONDS = 2.5          # fast real-time traffic & capture cadence (AC power)
TICK_SECONDS_AC = 2.5
TICK_SECONDS_BATTERY = 6.0  # battery-friendly cadence when discharging
CELL_GRID_SECONDS = 5       # fallback QML Loader cell grid stays 5s
CELL_HEARTBEAT_SECONDS = 10.0  # force cell refresh before DataProvider 15s stale threshold
AGGREGATOR_TIMEOUT = 60.0   # a stuck aggregator must not wedge the loop

JSON_NAME = "security-panel.json"
WRAPPER_STABLE_NAME = "security-panel-data.qml"
WRAPPER_CELL_NAME = "security-panel-data-c{cell}.qml"   # one file per 5 s cell

# Linux inotify bitmasks (sys/inotify.h)
_IN_OPEN        = 0x00000020
_IN_CLOSE_WRITE = 0x00000008
_IN_MOVED_TO    = 0x00000080
_IN_CREATE      = 0x00000100
_IN_DELETE      = 0x00000200
_IN_NONBLOCK    = os.O_NONBLOCK
_IN_CLOEXEC     = os.O_CLOEXEC


_PW_INTERNAL_APPS = {"wireplumber", "pipewire", "pipewire-pulse"}
_KDE_SCREENCAST_INTERNAL_APPS = frozenset({"plasmashell", "kwin_wayland"})
_KDE_SCREENCAST_TRUSTED_EXES = frozenset({
    "/usr/bin/plasmashell", "/bin/plasmashell",
    "/usr/bin/kwin_wayland", "/bin/kwin_wayland",
})
_PW_MONITOR_TTL = 900.0
_PW_MONITOR_MAX = 20
_SECRET_REDACT_RE = re.compile(
    r"(?i)(--?(?:pass(?:word)?|token|secret|api[-_]?key|auth[-_]?token|bearer)(?:=|\s+)|[A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASS|PWD)=)([^\s'\"]+)"
)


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


def _snapshot_pid_forensics(pid: int) -> dict:
    """Fast zero-subprocess /proc snapshot captured the instant a stream starts
    so sub-100ms probes remain attributable even after the process exits."""
    if pid <= 0:
        return {}
    chain: list[str] = []
    cur = pid
    seen: set[int] = set()
    for _ in range(6):
        if cur <= 0 or cur in seen:
            break
        seen.add(cur)
        try:
            raw = Path(f"/proc/{cur}/stat").read_text(encoding="utf-8", errors="ignore")
            lp, rp = raw.find("("), raw.rfind(")")
            if lp < 0 or rp < 0:
                break
            comm = raw[lp + 1:rp][:24]
            rest = raw[rp + 2:].split()
            ppid = int(rest[1]) if len(rest) >= 2 else 0
        except (OSError, ValueError):
            break
        chain.append(comm)
        if cur == 1 or ppid <= 0 or comm in ("systemd", "kthreadd"):
            break
        cur = ppid
    chain.reverse()
    exe = ""
    try:
        exe = os.readlink(f"/proc/{pid}/exe")
    except OSError:
        pass
    cmdline = ""
    try:
        raw_c = Path(f"/proc/{pid}/cmdline").read_bytes()
        if raw_c:
            parts = [p.decode("utf-8", "replace") for p in raw_c.split(b"\x00") if p]
            cmdline = _SECRET_REDACT_RE.sub(r"\1[REDACTED]", " ".join(parts))[:160]
    except OSError:
        pass
    return {"ancestry": " → ".join(chain), "exe": exe, "cmdline": cmdline}


class _PipeWireMonitor:
    """Zero-idle-CPU real-time PipeWire stream & Bluetooth profile watcher
    (`pw-dump -m -N`).  Catches even 20ms mic/cam probes and correlates
    Bluetooth headset A2DP ↔ HFP/HSP Hands-Free profile switches with the
    exact requesting Linux application (or confirms zero Linux mic clients)."""

    def __init__(self, state_dir: str, sel: selectors.BaseSelector | None = None) -> None:
        self.state_dir = state_dir
        self.sel = sel
        self.proc: subprocess.Popen | None = None
        self._last_spawn = 0.0
        self._buf = ""
        self._initial_done = False

        # Live PipeWire object tables
        self.clients: dict[int, dict] = {}
        self.nodes: dict[int, dict] = {}
        self.links: dict[int, dict] = {}
        self.bt_devices: dict[int, dict] = {}   # dev_id -> {name, profile, desc, is_handsfree}

        # Active & historical capture sessions
        self.active_sessions: dict[int, dict] = {}   # node_id -> event dict
        self.events: list[dict] = []                 # newest-first rolling 15m log
        self._load_existing()
        self.ensure_running()

    def _out_path(self) -> str:
        return os.path.join(self.state_dir, "pw-capture-monitor.json")

    def _load_existing(self) -> None:
        try:
            with open(self._out_path(), encoding="utf-8") as f:
                data = json.load(f)
            now = time.time()
            evs = data.get("events") if isinstance(data, dict) else []
            if isinstance(evs, list):
                self.events = [
                    e for e in evs
                    if isinstance(e, dict)
                    and (now - float(e.get("ts", 0))) <= _PW_MONITOR_TTL
                    and not (
                        str(e.get("kind", "")) == "screen"
                        and _is_kde_internal_screencast(
                            str(e.get("app", "")),
                            int(e.get("pid", 0) or 0),
                            exe_hint=str((e.get("forensics") or {}).get("exe", "")) if isinstance(e.get("forensics"), dict) else "",
                            allow_unverified=True,
                        )
                    )
                ][:_PW_MONITOR_MAX]
        except (OSError, ValueError):
            pass

    def ensure_running(self) -> None:
        if self.proc is not None and self.proc.poll() is None:
            return
        self._detach()
        now = time.monotonic()
        if (now - self._last_spawn) < 10.0:
            return
        if not shutil.which("pw-dump"):
            return
        if not os.path.exists(os.path.join(_runtime_dir(), "pipewire-0")):
            return
        self._last_spawn = now
        try:
            # pw-dump -m -N flushes each JSON batch natively; never wrap in
            # stdbuf (which injects LD_PRELOAD=libstdbuf.so and trips our own
            # LD_PRELOAD runtime-guard sensor).
            p = subprocess.Popen(
                ["pw-dump", "-m", "-N"],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                bufsize=0,
            )
            if p.stdout is not None:
                os.set_blocking(p.stdout.fileno(), False)
                if self.sel is not None:
                    self.sel.register(p.stdout, selectors.EVENT_READ, data="pipewire")
                self.proc = p
                self._buf = ""
                self._initial_done = False
        except Exception:
            self.proc = None

    def _detach(self) -> None:
        if self.proc is not None:
            if self.proc.stdout is not None and self.sel is not None:
                try:
                    self.sel.unregister(self.proc.stdout)
                except Exception:
                    pass
            try:
                self.proc.terminate()
            except Exception:
                pass
            self.proc = None

    def close(self) -> None:
        self._detach()

    def _extract_complete_arrays(self) -> list[list]:
        """Extract complete top-level JSON `[...]` batches from self._buf."""
        out: list[list] = []
        s = self._buf
        n = len(s)
        i = 0
        while i < n:
            while i < n and s[i] != "[":
                i += 1
            if i >= n:
                self._buf = ""
                return out
            depth = 0
            in_str = False
            esc = False
            j = i
            end_pos = -1
            while j < n:
                ch = s[j]
                if in_str:
                    if esc:
                        esc = False
                    elif ch == "\\":
                        esc = True
                    elif ch == '"':
                        in_str = False
                else:
                    if ch == '"':
                        in_str = True
                    elif ch == "[":
                        depth += 1
                    elif ch == "]":
                        depth -= 1
                        if depth == 0:
                            end_pos = j + 1
                            break
                j += 1
            if end_pos < 0:
                self._buf = s[i:]
                if len(self._buf) > 4 * 1024 * 1024:
                    self._buf = ""
                return out
            chunk = s[i:end_pos]
            i = end_pos
            try:
                arr = json.loads(chunk)
                if isinstance(arr, list):
                    out.append(arr)
            except ValueError:
                pass
        self._buf = ""
        return out

    def _client_meta(self, props: dict) -> tuple[str, str, int]:
        cid = props.get("client.id")
        cprops = self.clients.get(int(cid), {}) if isinstance(cid, (int, str)) and str(cid).isdigit() else {}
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
        app_name = str(props.get("application.name") or cprops.get("application.name") or app_bin).strip()[:48]
        return os.path.basename(str(app_bin).strip())[:36] or "?", app_name, pid

    def _is_source_monitor(self, nid: int, props: dict) -> bool:
        """True if a stream.monitor node targets an Audio/Source (microphone)
        rather than an Audio/Sink (speaker loopback/visualizer)."""
        tgt = str(props.get("target.object") or props.get("node.target") or "").lower()
        if any(k in tgt for k in ("input", "source", "mic", "bluez_input")):
            return True
        if any(k in tgt for k in ("output", "sink", "bluez_output")):
            return False
        for lk in self.links.values():
            if lk.get("in_id") == nid:
                src = self.nodes.get(lk.get("out_id", -1))
                if src:
                    mc = str(src["props"].get("media.class", ""))
                    if mc.startswith("Audio/Source"):
                        return True
                    if mc.startswith("Audio/Sink"):
                        return False
        return False

    def _resolve_target_label(self, nid: int, props: dict) -> str:
        for lk in self.links.values():
            if lk.get("in_id") == nid:
                src = self.nodes.get(lk.get("out_id", -1))
                if src:
                    sp = src["props"]
                    lbl = sp.get("node.description") or sp.get("node.nick") or sp.get("node.name")
                    if lbl:
                        return str(lbl)[:48]
        tgt = props.get("target.object") or props.get("node.target") or ""
        return str(tgt)[:48]

    def _classify_node(self, nid: int, state: str, props: dict) -> str | None:
        mclass = str(props.get("media.class", ""))
        nname = str(props.get("node.name", "")).lower()
        role = str(props.get("media.role", "")).lower()
        desc = str(props.get("node.description", "")).lower()
        if mclass == "Stream/Input/Audio":
            is_mon = str(props.get("stream.monitor", "")).lower() == "true" or nname.endswith(".monitor")
            if is_mon:
                return "mic-probe" if self._is_source_monitor(nid, props) else None
            return "mic"
        if mclass == "Stream/Input/Video":
            if role == "camera" or props.get("api.v4l2.path") or props.get("device.api") == "v4l2":
                return "cam"
            if role == "screen" or any(t in nname or t in desc for t in ("xdg-desktop-portal", "screencast", "kwin")):
                return "screen"
            return "cam"
        if mclass == "Video/Source" and (
            role == "screen" or any(t in nname or t in desc for t in ("xdg-desktop-portal", "screencast", "kwin"))
        ):
            return "screen" if state == "running" else None
        return None

    def _record_event(self, ev: dict) -> None:
        now = time.time()
        self.events.insert(0, ev)
        self.events = [
            e for e in self.events
            if (now - float(e.get("ts", 0))) <= _PW_MONITOR_TTL
        ][:_PW_MONITOR_MAX]

    def _find_recent_mic_culprit(self, now: float) -> dict | None:
        best: dict | None = None
        for s in self.active_sessions.values():
            if s.get("kind") in ("mic", "mic-probe"):
                if best is None or s.get("ts", 0) > best.get("ts", 0):
                    best = s
        if best is not None:
            return best
        for ev in self.events:
            if ev.get("kind") in ("mic", "mic-probe") and (now - float(ev.get("ended_at") or ev.get("ts", 0))) <= 5.0:
                return ev
        return None

    def process_batch(self, objs: list[dict], now: float | None = None) -> bool:
        """Process one PipeWire JSON delta array; return True if a security-
        relevant capture or Bluetooth Hands-Free event occurred."""
        ts = time.time() if now is None else float(now)
        changed = False
        bt_flips: list[tuple[str, str, str]] = []

        for obj in objs:
            if not isinstance(obj, dict):
                continue
            oid = obj.get("id")
            if not isinstance(oid, int):
                continue
            otype = obj.get("type", "")
            info = obj.get("info")

            if info is None:
                self.clients.pop(oid, None)
                self.nodes.pop(oid, None)
                self.links.pop(oid, None)
                self.bt_devices.pop(oid, None)
                sess = self.active_sessions.pop(oid, None)
                if sess is not None:
                    sess["ended_at"] = ts
                    sess["dur_s"] = round(max(0.05, ts - float(sess["ts"])), 2)
                    sess["active"] = False
                    changed = True
                continue

            props = info.get("props") or {}
            if otype == "PipeWire:Interface:Client":
                self.clients[oid] = props
                continue

            if otype == "PipeWire:Interface:Link":
                out_id = info.get("output-node-id") or props.get("link.output.node")
                in_id = info.get("input-node-id") or props.get("link.input.node")
                try:
                    self.links[oid] = {
                        "state": str(info.get("state", "")).lower(),
                        "out_id": int(out_id),
                        "in_id": int(in_id),
                    }
                except (TypeError, ValueError):
                    pass
                continue

            if otype == "PipeWire:Interface:Device":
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
                    if prof_name:
                        is_hfp = any(
                            tok in prof_name.lower()
                            for tok in ("headset-head-unit", "hfp", "hsp", "handsfree")
                        )
                        prev = self.bt_devices.get(oid)
                        self.bt_devices[oid] = {
                            "name": label,
                            "profile": prof_name,
                            "profile_desc": prof_desc,
                            "is_handsfree": is_hfp,
                        }
                        if prev is not None and self._initial_done:
                            if is_hfp and not prev.get("is_handsfree"):
                                bt_flips.append((label, prev.get("profile", "?"), prof_name))
                                changed = True
                            elif (not is_hfp) and prev.get("is_handsfree"):
                                changed = True
                continue

            if otype == "PipeWire:Interface:Node":
                state = str(info.get("state", "")).lower()
                self.nodes[oid] = {"state": state, "props": props}
                kind = self._classify_node(oid, state, props)
                if not kind:
                    continue
                app, app_name, pid = self._client_meta(props)
                if app.lower() in _PW_INTERNAL_APPS:
                    continue
                if kind == "screen" and _is_kde_internal_screencast(app, pid):
                    continue
                media = str(props.get("media.name") or props.get("node.description") or "")[:64]
                target = self._resolve_target_label(oid, props)
                existing = self.active_sessions.get(oid)
                if existing is None:
                    forensics = _snapshot_pid_forensics(pid)
                    ev = {
                        "id": f"pw:{oid}:{int(ts * 1000)}",
                        "node_id": oid,
                        "kind": kind,
                        "app": app,
                        "app_name": app_name,
                        "pid": pid,
                        "media": media,
                        "target": target,
                        "state": "running" if state == "running" else "standby",
                        "ts": ts,
                        "ended_at": None,
                        "dur_s": 0.0,
                        "active": True,
                        "forensics": forensics,
                    }
                    self.active_sessions[oid] = ev
                    self._record_event(ev)
                    changed = True
                else:
                    if target and not existing.get("target"):
                        existing["target"] = target
                    if state == "running" and existing.get("state") != "running":
                        existing["state"] = "running"
                        changed = True

        for dev_name, old_prof, new_prof in bt_flips:
            culprit = self._find_recent_mic_culprit(ts)
            if culprit:
                c_app = culprit.get("app", "?")
                c_pid = int(culprit.get("pid", 0) or 0)
                c_med = culprit.get("media") or culprit.get("kind", "mic")
                summary = f"{dev_name} → HFP ({new_prof}) triggered by {c_app}[{c_pid}]"
                culprit_info = {"app": c_app, "pid": c_pid, "media": c_med,
                                "forensics": culprit.get("forensics") or {}}
            else:
                summary = f"{dev_name} → HFP ({new_prof}) — NO Linux mic client (BT multipoint/headset)"
                culprit_info = None
            self._record_event({
                "id": f"bthfp:{dev_name}:{int(ts * 1000)}",
                "kind": "bt-hfp",
                "app": dev_name,
                "app_name": dev_name,
                "pid": culprit_info["pid"] if culprit_info else 0,
                "media": f"{old_prof} → {new_prof}",
                "target": summary,
                "state": "event",
                "ts": ts,
                "ended_at": ts,
                "dur_s": 0.0,
                "active": False,
                "culprit": culprit_info,
                "forensics": (culprit_info["forensics"] if culprit_info else {}),
            })

        was_initial = not self._initial_done
        self._initial_done = True
        if changed or was_initial:
            self._flush(ts)
        return changed and (not was_initial)

    def _flush(self, now: float) -> None:
        doc = {
            "ts": now,
            "bt_headsets": list(self.bt_devices.values()),
            "events": self.events[:_PW_MONITOR_MAX],
        }
        try:
            _atomic_write(self._out_path(), json.dumps(doc))
        except OSError:
            pass

    def on_readable(self) -> bool:
        if self.proc is None or self.proc.stdout is None:
            return False
        chunks: list[bytes] = []
        eof = False
        fd = self.proc.stdout.fileno()
        while True:
            try:
                data = os.read(fd, 65536)
                if not data:
                    eof = True
                    break
                chunks.append(data)
            except BlockingIOError:
                break
            except OSError:
                eof = True
                break
        if chunks:
            self._buf += b"".join(chunks).decode("utf-8", errors="replace")
        woke = False
        for batch in self._extract_complete_arrays():
            if self.process_batch(batch):
                woke = True
        if eof:
            self._detach()
        return woke


class _EventWatcher:
    """Zero-CPU event-driven wakeup via Linux inotify + udevadm + PipeWire monitor.
    Wakes poller.py in <50ms on mic/webcam/BT-HFP events, USB/DRM/net hotplug,
    or user persistence directory changes; degrades gracefully to timer sleep."""

    def __init__(self, state_dir: str = "") -> None:
        self.sel = selectors.DefaultSelector()
        self._ifd: int | None = None
        self._udev_proc: subprocess.Popen | None = None
        self._pw: _PipeWireMonitor | None = None
        self._setup_inotify()
        self._setup_udev()
        if state_dir:
            self._pw = _PipeWireMonitor(state_dir, self.sel)

    def _setup_inotify(self) -> None:
        try:
            libc = ctypes.CDLL("libc.so.6", use_errno=True)
            fd = int(libc.inotify_init1(_IN_NONBLOCK | _IN_CLOEXEC))
            if fd < 0:
                return
            self._ifd = fd
            add = libc.inotify_add_watch
            add.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
            add.restype = ctypes.c_int

            home = os.path.expanduser("~")
            dir_mask = _IN_CLOSE_WRITE | _IN_CREATE | _IN_DELETE | _IN_MOVED_TO
            for d in (
                os.path.join(home, ".config", "autostart"),
                os.path.join(home, ".config", "systemd", "user"),
                os.path.join(home, ".config", "conky"),
            ):
                if os.path.isdir(d):
                    add(fd, d.encode("utf-8"), dir_mask)
            for vdev in glob.glob("/dev/video[0-9]*"):
                add(fd, vdev.encode("utf-8"), _IN_OPEN)
            for adev in glob.glob("/dev/snd/pcmC[0-9]*D[0-9]*c"):
                add(fd, adev.encode("utf-8"), _IN_OPEN)
            if os.path.isdir("/dev"):
                add(fd, b"/dev", _IN_CREATE | _IN_DELETE)
            self.sel.register(fd, selectors.EVENT_READ, data="inotify")
        except Exception:
            self._ifd = None

    def _setup_udev(self) -> None:
        if not shutil.which("udevadm"):
            return
        try:
            p = subprocess.Popen(
                ["udevadm", "monitor", "--udev",
                 "--subsystem-match=usb", "--subsystem-match=drm",
                 "--subsystem-match=net"],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                bufsize=0,
            )
            if p.stdout is not None:
                os.set_blocking(p.stdout.fileno(), False)
                self.sel.register(p.stdout, selectors.EVENT_READ, data="udev")
                self._udev_proc = p
        except Exception:
            self._udev_proc = None

    def wait(self, timeout: float) -> bool:
        """Sleep up to `timeout`s; return True if woken early by a real event."""
        if timeout <= 0:
            return False
        if self._pw is not None:
            self._pw.ensure_running()
        deadline = time.monotonic() + timeout
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                return False
            if not self.sel.get_map():
                time.sleep(rem)
                return False
            try:
                events = self.sel.select(timeout=rem)
            except Exception:
                time.sleep(min(rem, 0.5))
                return False
            if not events:
                return False
            woke = False
            for key, _mask in events:
                if key.data == "inotify" and self._ifd is not None:
                    try:
                        while os.read(self._ifd, 4096):
                            pass
                    except OSError:
                        pass
                    woke = True
                elif key.data == "udev":
                    try:
                        while key.fileobj.read(4096):
                            pass
                    except OSError:
                        pass
                    woke = True
                elif key.data == "pipewire" and self._pw is not None:
                    if self._pw.on_readable():
                        woke = True
            if woke:
                time.sleep(0.15)  # brief debounce for bursty graph updates
                if self._pw is not None:
                    self._pw.on_readable()
                return True

    def close(self) -> None:
        if self._pw is not None:
            self._pw.close()
        try:
            self.sel.close()
        except Exception:
            pass
        if self._ifd is not None:
            try:
                os.close(self._ifd)
            except OSError:
                pass
        if self._udev_proc is not None:
            try:
                self._udev_proc.terminate()
            except Exception:
                pass


def _log(msg: str) -> None:
    """Timestamped stderr line — under the systemd USER unit this is the
    journal, which is the CONTRACT's failure-visibility channel."""
    stamp = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    sys.stderr.write(f"[{stamp}] securitypanel-poller: {msg}\n")
    sys.stderr.flush()


def _runtime_dir() -> str:
    r = os.environ.get("XDG_RUNTIME_DIR", "").strip()
    return r if r else f"/run/user/{os.getuid()}"


def _atomic_write(path: str, text: str, mode: int = 0o600) -> None:
    """Write `text` atomically (tmp in same dir + os.replace), mode 0600.

    tmp lives in the SAME directory as the target so os.replace is a
    rename on one filesystem (atomic); the widget's Loader may be mid-read
    of the previous file, which it keeps serving until the swap.
    """
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, mode=0o700, exist_ok=True)
    tmp = f"{path}.tmp.{os.getpid()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        os.replace(tmp, path)
        try:
            os.chmod(path, mode)
        except OSError:
            pass
    finally:
        # os.replace moved tmp → path; clean a stray tmp only on failure.
        if os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass


def _cell_index(ts: float) -> int:
    """Fallback Loader cell index (5s grid compatibility)."""
    return int(ts) // int(CELL_GRID_SECONDS)


_LAST_QMLCACHE_SWEEP = 0.0
_LAST_PUBLISHED_TS = 0.0
_LAST_PUBLISHED_CELL = -1
_LAST_PAYLOAD_DIGEST = ""
_LAST_CELL_WRITE_TS = 0.0


def _on_battery_power(sysfs_root: str = "/sys/class/power_supply") -> bool:
    """Return True iff the machine is actively discharging on battery power
    (no Mains/AC adapter online and at least one Battery reporting Discharging)."""
    ps_root = Path(sysfs_root)
    if not ps_root.is_dir():
        return False
    has_discharging = False
    try:
        for dev in ps_root.iterdir():
            if not dev.is_dir():
                continue
            try:
                ptype = (dev / "type").read_text(encoding="utf-8", errors="ignore").strip().lower()
            except OSError:
                continue
            if ptype == "mains":
                try:
                    if (dev / "online").read_text(encoding="utf-8", errors="ignore").strip() == "1":
                        return False
                except OSError:
                    pass
            elif ptype == "battery":
                try:
                    bstat = (dev / "status").read_text(encoding="utf-8", errors="ignore").strip().lower()
                    if bstat == "discharging":
                        has_discharging = True
                except OSError:
                    pass
    except OSError:
        return False
    return has_discharging


def _effective_tick_seconds(sysfs_root: str = "/sys/class/power_supply") -> float:
    return TICK_SECONDS_BATTERY if _on_battery_power(sysfs_root) else TICK_SECONDS_AC


def _payload_digest(doc: dict) -> str:
    """Canonical SHA-256 of the document ignoring volatile `ts` so idle ticks
    can skip redundant QML cell recompiles without hiding any data change."""
    import hashlib
    stable = {k: v for k, v in doc.items() if k != "ts"}
    raw = json.dumps(stable, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _prune_cells(data_dir: str, keep_from: int) -> None:
    """Delete per-cell wrapper files the widget can no longer reach, along with
    their compiled `.qmlc` cache entries in ~/.cache/plasmashell/qmlcache so
    the per-cell Loader transport stays flat on disk with zero XHR weakening."""
    global _LAST_QMLCACHE_SWEEP
    import hashlib
    prefix = "security-panel-data-c"
    suffix = ".qml"
    qmlcache_dir = os.path.join(
        os.environ.get("XDG_CACHE_HOME", "").strip()
        or os.path.join(os.path.expanduser("~"), ".cache"),
        "plasmashell", "qmlcache",
    )
    try:
        entries = os.listdir(data_dir)
    except OSError:
        return
    for name in entries:
        if not (name.startswith(prefix) and name.endswith(suffix)):
            continue
        digits = name[len(prefix):-len(suffix)]
        if not digits.isdigit() or int(digits) >= keep_from:
            continue
        full_p = os.path.join(data_dir, name)
        try:
            os.unlink(full_p)
        except OSError:
            pass
        if os.path.isdir(qmlcache_dir):
            for cand_key in (full_p, f"file://{full_p}"):
                h = hashlib.sha1(cand_key.encode("utf-8")).hexdigest()
                try:
                    os.unlink(os.path.join(qmlcache_dir, f"{h}.qmlc"))
                except OSError:
                    pass
    now_m = time.monotonic()
    if os.path.isdir(qmlcache_dir) and (now_m - _LAST_QMLCACHE_SWEEP) >= 300.0:
        _LAST_QMLCACHE_SWEEP = now_m
        cutoff = time.time() - 90.0
        try:
            for qf in os.scandir(qmlcache_dir):
                if not qf.name.endswith(".qmlc"):
                    continue
                try:
                    st = qf.stat(follow_symlinks=False)
                    if st.st_mtime < cutoff and st.st_size < 1024 * 1024:
                        with open(qf.path, "rb") as fh:
                            if b"security-panel-data-c" in fh.read(4096):
                                os.unlink(qf.path)
                except OSError:
                    pass
        except OSError:
            pass


def _resolve_aggregator(override: str) -> str:
    if override:
        return override
    env = os.environ.get("SECURITYPANEL_AGGREGATOR", "").strip()
    if env:
        return env
    deployed = os.path.join(os.path.expanduser("~"), ".config", "conky",
                            "securitypanel_data.py")
    if os.path.exists(deployed):
        return deployed
    # In-repo testing: poller lives at config/plasma/securitypanel/, the
    # aggregator at config/conky/ -> two levels up, then into conky/.
    here = os.path.dirname(os.path.abspath(__file__))
    in_repo = os.path.normpath(os.path.join(here, "..", "..", "conky",
                                            "securitypanel_data.py"))
    if os.path.exists(in_repo):
        return in_repo
    return deployed


def _resolve_state_dir() -> str:
    env = os.environ.get("SECURITYPANEL_STATE_DIR", "").strip()
    if env:
        return env
    return os.path.join(_runtime_dir(), "dotfiles", "securitypanel")


def _data_dir() -> str:
    env = os.environ.get("SECURITYPANEL_DATA_DIR", "").strip()
    if env:
        return env
    return os.path.join(_runtime_dir(), "dotfiles")


def _has_cached_health(state_dir: str) -> bool:
    """True when aggregator.json already holds a cached health section."""
    try:
        with open(os.path.join(state_dir, "aggregator.json"), encoding="utf-8") as f:
            data = json.load(f)
        return isinstance(data, dict) and isinstance(data.get("health"), dict)
    except (OSError, ValueError):
        return False


def _tick_once(agg: str, state_dir: str, data_dir: str,
               force_fast: bool = False, once: bool = False,
               fast_boot: bool = False,
               wait_new_cell: bool = False) -> bool:
    """One publish tick. Returns True iff fresh files were written."""
    global _LAST_PUBLISHED_TS, _LAST_PUBLISHED_CELL, _LAST_PAYLOAD_DIGEST, _LAST_CELL_WRITE_TS
    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if force_fast:
        env["SECURITYPANEL_FORCE_FAST"] = "1"
    if once:
        env["SECURITYPANEL_ONCE"] = "1"
    if fast_boot:
        env["SECURITYPANEL_FAST_BOOT"] = "1"
    try:
        proc = subprocess.run(
            [sys.executable, "-I", "-B", "-X", "pycache_prefix=/dev/null/no-pyc", agg, state_dir],
            capture_output=True, text=True,
            timeout=AGGREGATOR_TIMEOUT, env=env,
        )
    except subprocess.TimeoutExpired:
        _log(f"aggregator timed out after {AGGREGATOR_TIMEOUT:.0f}s — "
             f"keeping last good files")
        return False
    except Exception as e:            # noqa: BLE001 — never let the loop die
        _log(f"aggregator spawn failed: {e!r} — keeping last good files")
        return False

    if proc.returncode != 0:
        err = (proc.stderr or "").strip()
        _log(f"aggregator exited rc={proc.returncode}: "
             f"{err[:500] if err else '(no stderr)'} — keeping last good")
        return False

    out = proc.stdout
    if not out or not out.strip():
        _log("aggregator produced no output — keeping last good files")
        return False

    try:
        doc = json.loads(out)
    except ValueError as e:
        _log(f"aggregator output is not valid JSON ({e}) — keeping last "
             f"good files")
        return False

    if not isinstance(doc, dict) or "version" not in doc:
        _log("aggregator output has no 'version' key — refusing to "
             f"publish, keeping last good files")
        return False

    raw_ts = doc.get("ts")
    if not isinstance(raw_ts, (int, float)) or isinstance(raw_ts, bool):
        _log("aggregator document has no numeric 'ts' — refusing to "
             f"publish, keeping last good files")
        return False

    # After a cold fast-boot publish, ensure the full health-populated doc
    # lands in a brand-new 5s cell so QQmlEngine's path-keyed component cache
    # never masks it behind the fast-boot cell.
    if wait_new_cell and _LAST_PUBLISHED_CELL >= 0:
        cur_cell = _cell_index(time.time())
        if cur_cell <= _LAST_PUBLISHED_CELL:
            next_boundary = (_LAST_PUBLISHED_CELL + 1) * float(CELL_GRID_SECONDS) + 0.05
            wait_s = next_boundary - time.time()
            if 0.0 < wait_s <= float(CELL_GRID_SECONDS) + 0.5:
                time.sleep(wait_s)

    # Stamp publish wall-clock time AFTER collection completes so slow health
    # ticks (10-20s on busy desktops) always publish to the live wall-clock
    # cell rather than a stale pre-collection cell outside DataProvider's window.
    pub_ts = time.time()
    if pub_ts <= _LAST_PUBLISHED_TS:
        pub_ts = _LAST_PUBLISHED_TS + 0.001
    doc["ts"] = pub_ts

    try:
        digest = _payload_digest(doc)
        json_text = json.dumps(doc, ensure_ascii=False, indent=2, allow_nan=False)
    except ValueError as e:
        _log(f"aggregator produced non-JSON float ({e}) — keeping last good files")
        return False
    # Escape U+2028/U+2029 so the QML lexer cannot treat them as line
    # terminators inside string literals (fallback Loader DoS prevention).
    qml_json = json_text.replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")
    qml_text = ("import QtQuick\n"
                f"QtObject {{ property var data: {qml_json}\n}}\n")
    cell = _cell_index(pub_ts)
    cell_path = os.path.join(data_dir, WRAPPER_CELL_NAME.format(cell=cell))
    payload_changed = (digest != _LAST_PAYLOAD_DIGEST) or once or fast_boot or wait_new_cell
    heartbeat_due = (pub_ts - _LAST_CELL_WRITE_TS) >= CELL_HEARTBEAT_SECONDS
    try:
        _atomic_write(os.path.join(data_dir, JSON_NAME), json_text + "\n")
        if payload_changed or heartbeat_due:
            _atomic_write(os.path.join(data_dir, WRAPPER_STABLE_NAME), qml_text)
            if cell != _LAST_PUBLISHED_CELL and not os.path.exists(cell_path):
                _atomic_write(cell_path, qml_text)
                _LAST_PUBLISHED_CELL = cell
                _LAST_CELL_WRITE_TS = pub_ts
            _LAST_PAYLOAD_DIGEST = digest
        _LAST_PUBLISHED_TS = pub_ts
        _prune_cells(data_dir, cell - 6)   # keep c{cell}..c{cell-6} (~30s window)
    except OSError as e:
        _log(f"failed to write data files ({e!r}) — keeping last good")
        return False
    return True


def main(argv: list[str]) -> int:
    args = argv[1:]                       # drop the program name
    once = "--once" in args
    positional = [a for a in args if not a.startswith("-")]
    agg = _resolve_aggregator(positional[0] if positional else "")
    state_dir = _resolve_state_dir()
    data_dir = _data_dir()

    # Maintain a user-scoped runtime symlink (~/.local/state/dotfiles/runtime
    # → $XDG_RUNTIME_DIR/dotfiles) so /etc/skel-cloned configs can resolve the
    # active user's runtime dir without hardcoding a build-time UID.
    try:
        os.makedirs(data_dir, mode=0o700, exist_ok=True)
        link_parent = os.path.join(os.path.expanduser("~"), ".local", "state", "dotfiles")
        os.makedirs(link_parent, mode=0o700, exist_ok=True)
        link_path = os.path.join(link_parent, "runtime")
        tmp_link = f"{link_path}.tmp.{os.getpid()}"
        try:
            os.unlink(tmp_link)
        except OSError:
            pass
        os.symlink(data_dir, tmp_link)
        os.replace(tmp_link, link_path)
    except OSError:
        pass

    _log(f"start: aggregator={agg} state_dir={state_dir} data_dir={data_dir}"
         + (" (once)" if once else f" tick={TICK_SECONDS:.1f}s + event-driven inotify/udev"))

    if once:
        ok = _tick_once(agg, state_dir, data_dir, force_fast=True, once=True)
        _log(f"once: {'published' if ok else 'kept last good'}")
        return 0

    watcher = _EventWatcher(state_dir=state_dir)
    try:
        # Publish immediately on service start so widget never waits a full tick.
        # On a cold cache (no health yet), publish all fast sections in <0.35s first,
        # then populate full 39-check health into the very next 5s cell.
        if not _has_cached_health(state_dir):
            _tick_once(agg, state_dir, data_dir, force_fast=True, fast_boot=True)
            _tick_once(agg, state_dir, data_dir, force_fast=False, wait_new_cell=True)
        else:
            _tick_once(agg, state_dir, data_dir, force_fast=True)
        next_tick = time.monotonic() + _effective_tick_seconds()
        while True:
            sleep_left = max(0.05, next_tick - time.monotonic())
            woken = watcher.wait(sleep_left)
            _tick_once(agg, state_dir, data_dir, force_fast=woken)
            now_m = time.monotonic()
            next_tick = now_m + _effective_tick_seconds()
    finally:
        watcher.close()


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

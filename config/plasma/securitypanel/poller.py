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

import json
import os
import subprocess
import sys
import time

TICK_SECONDS = 5.0
AGGREGATOR_TIMEOUT = 45.0   # a stuck aggregator must not wedge the loop

JSON_NAME = "security-panel.json"
WRAPPER_STABLE_NAME = "security-panel-data.qml"
WRAPPER_CELL_NAME = "security-panel-data-c{cell}.qml"   # one file per 5 s cell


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
    """Wall-clock grid: cell = floor(epoch / 5 s).

    The widget derives the same cell from Date.now() (transport-decision.md
    §Chosen design) — both sides read the one system clock. The cell is
    derived from the DOCUMENT's own `ts` (set by the aggregator at
    collection time) so the invariant cell == floor(doc.ts / 5) holds
    exactly, regardless of where within the tick the write lands.
    """
    return int(ts) // int(TICK_SECONDS)


def _prune_cells(data_dir: str, keep_from: int) -> None:
    """Delete per-cell wrapper files the widget can no longer reach.

    The widget's candidates are cell, cell-1 and cell-2, so any c{N} with
    N < keep_from (== cell - 2) will never be read again. Pruning keeps
    the runtime dir flat (~3 files) instead of growing one file per tick;
    the QQmlEngine's cached units for the pruned paths are unreferenced
    and self-bound by the engine's type-cache trim policy.
    """
    prefix = "security-panel-data-c"
    suffix = ".qml"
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
        try:
            os.unlink(os.path.join(data_dir, name))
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


def _tick_once(agg: str, state_dir: str, data_dir: str) -> bool:
    """One 5 s tick.  Returns True iff fresh files were written.

    Any failure path (spawn error, timeout, non-zero exit, empty/invalid
    output) logs to stderr and returns False WITHOUT touching the existing
    files — the widget keeps showing the last good document.
    """
    try:
        proc = subprocess.run([sys.executable, agg, state_dir],
                              capture_output=True, text=True,
                              timeout=AGGREGATOR_TIMEOUT)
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

    json_text = json.dumps(doc, ensure_ascii=False, indent=2)
    qml_text = ("import QtQuick\n"
                f"QtObject {{ property var data: {json_text}\n}}\n")
    ts = doc.get("ts")
    if not isinstance(ts, (int, float)) or isinstance(ts, bool):
        _log("aggregator document has no numeric 'ts' — refusing to "
             f"publish, keeping last good files")
        return False
    cell = _cell_index(ts)
    cell_path = os.path.join(data_dir, WRAPPER_CELL_NAME.format(cell=cell))
    try:
        _atomic_write(os.path.join(data_dir, JSON_NAME), json_text + "\n")
        _atomic_write(os.path.join(data_dir, WRAPPER_STABLE_NAME), qml_text)
        _atomic_write(cell_path, qml_text)
        _prune_cells(data_dir, cell - 2)   # keep c{cell}, c{cell-1}, c{cell-2}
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

    _log(f"start: aggregator={agg} state_dir={state_dir} data_dir={data_dir}"
         + (" (once)" if once else f" tick={TICK_SECONDS:.0f}s "
            f"cells=per-5s-cell (c{{cell}}.qml)"))

    if once:
        ok = _tick_once(agg, state_dir, data_dir)
        _log(f"once: {'published' if ok else 'kept last good'}")
        return 0

    while True:
        # Grid-aligned spawn: sleep to the next 5 s wall boundary, THEN
        # tick. (Load-bearing for the widget's candidate window — see
        # "Tick / cadence" above; do NOT replace with a start-to-start
        # `max(0, 5 - elapsed)` sleep.)
        grid = int(TICK_SECONDS)
        next_boundary = (int(time.time()) // grid + 1) * grid
        sleep_left = next_boundary - time.time()
        if sleep_left > 0:
            time.sleep(sleep_left)
        _tick_once(agg, state_dir, data_dir)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

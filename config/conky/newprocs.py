#!/usr/bin/env python3
"""
Conky new processes helper.
Compares current /proc PIDs to the previous poll's state file.
New PIDs are shown for LINGER seconds after first appearance.
State: /tmp/.conky_newprocs (JSON)
"""
import json, os, sys, time

# SECURITY: same per-user state-dir treatment as netstat.py.  The state
# file leaks process names + PIDs of recently-launched programs, which
# is metadata another local user shouldn't be able to harvest.
def _state_path() -> str:
    runtime = os.environ.get("XDG_RUNTIME_DIR")
    if runtime:
        base = os.path.join(runtime, "conky")            # /run/user/$UID/conky
    else:
        base = os.path.join(os.path.expanduser("~/.cache"), "conky")
    os.makedirs(base, mode=0o700, exist_ok=True)
    return os.path.join(base, "newprocs")


LINGER = 60   # seconds to keep a new proc visible
MAX_OUT = 8


def _atomic_write_json(path: str, data: dict) -> None:
    tmp = f"{path}.tmp.{os.getpid()}"
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(data, f)
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass


def get_procs():
    procs = {}
    for entry in os.scandir("/proc"):
        if not entry.name.isdigit():
            continue
        try:
            with open(f"/proc/{entry.name}/comm") as f:
                procs[entry.name] = f.read().strip()
        except OSError:
            pass
    return procs


def main() -> int:
    state_path = _state_path()
    now = time.time()
    current = get_procs()

    first_run = not os.path.exists(state_path)
    state = {}
    if not first_run:
        try:
            with open(state_path) as f:
                state = json.load(f)
        except Exception:
            first_run = True

    if first_run:
        # Seed state with current processes — nothing to show yet
        new_state = {pid: [name, now] for pid, name in current.items()}
        _atomic_write_json(state_path, new_state)
        print("  watching...")
        return 0

    prev_pids = set(state.keys())
    curr_pids = set(current.keys())

    # Record newly seen PIDs
    new_pids = curr_pids - prev_pids
    for pid in new_pids:
        state[pid] = [current[pid], now]

    # Prune: gone processes past the linger window
    for pid in list(state.keys()):
        if pid not in curr_pids and now - state[pid][1] > LINGER:
            del state[pid]

    _atomic_write_json(state_path, state)

    # Entries to display: only newly seen PIDs within linger window
    entries = []
    for pid in new_pids:
        if pid in state:
            name, first_seen = state[pid]
            age = now - first_seen
            if age <= LINGER:
                entries.append((name, pid, age))

    entries.sort(key=lambda x: x[2])  # youngest first

    if not entries:
        print("  no new processes")
    else:
        for name, pid, age in entries[:MAX_OUT]:
            safe_n = str(name).replace("\r", " ").replace("\n", " ").replace("\x00", "")
            safe_n = "".join(c if c.isprintable() else "?" for c in safe_n).replace("$", "$$").replace("#", "\\#")
            print(f"  {safe_n:<20} pid {pid:<6}  +{age:.0f}s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

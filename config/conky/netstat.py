#!/usr/bin/env python3
"""
Conky active connections — TCP established, connected UDP, ICMP/raw.

Shows live per-connection bandwidth + age + first-seen / long-running
flags by diffing ss byte counters between polls and persisting the
first-seen timestamp of every (proto, raddr, lport, proc) tuple.

State file layout (XDG_RUNTIME_DIR/conky/netstat_bw, mode 0600):
    {
      "time":    <last-poll-epoch>,
      "conns":   { "<key>": [sent_bytes, recv_bytes, first_seen_epoch] },
      "history": { "<ip>|<port>|<proc>": [epoch1, epoch2, ...] }
    }
Keys not seen in the current poll are dropped on the next write, so the
"conns" file size tracks active-connection count, not history.  The
"history" map is RETAINED across polls (capped at 10 timestamps per
triple, TTL 1h) — that's how we detect periodic-reconnect beacons even
when individual connections are short-lived.

Row-prefix markers (one char before each line) signal anomalies at a
glance without widening the panel:
   ★  first-seen this session (<10 min) — coloured ${color3} (yellow)
   ⚠  long-running (>1 h) to a NON-RFC1918 destination — ${color5} (red)
   ∞  long-running (>1 h) to RFC1918 — ${color3} (yellow, informational)
   ⏱  periodic-reconnect beacon (regular intervals) — ${color3} (yellow)
   (space)  normal — default ${color2} (green)

A header summary line is emitted before the rows:
   Σ <total>   <public_count>→public   <long_count> long-lived
so the panel still gives a one-glance "is anything weird happening?".

Listening/bound-only sockets are excluded — they're shown by the
LISTENING PORTS section (listenports.py) of the same conky panel.

Data-layer split (2026-09): the top-level script flow is now collect()
— it parses ss, diffs the byte counters, persists state, detects
beacons, sorts, and splits individual/collapsed, returning a structured
result.  render_conky() rebuilds the EXACT stdout the old script printed
from renderer-internal strings collect() captured, so `python3
netstat.py` is byte-identical to the pre-split script.  The Plasma
security-panel aggregator (securitypanel_data.py) imports collect() with
its own state_dir so the widget and the i3 panel never share the
netstat_bw state file.  Side effects (state write, seclog.note) stay in
collect().
"""
import subprocess, re, json, os, sys, time, ipaddress, statistics

sys.dont_write_bytecode = True
sys.pycache_prefix = "/dev/null/no-pyc"
_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

try:
    import proc_forensics as _pf
except Exception:
    _pf = None  # type: ignore

# Outbound RFC1918 lateral-movement / pivot target ports & legitimate admin tools.
PIVOT_PORTS: set[int] = {
    22, 23, 135, 139, 389, 445, 636, 1080, 1433, 2375, 2376,
    3306, 3389, 5432, 5900, 5985, 5986, 6379, 6443, 8006, 9050, 10250, 27017,
}
ADMIN_CLIENTS: set[str] = {
    "ssh", "scp", "sftp", "remmina", "xfreerdp", "wlfreerdp",
    "vncviewer", "psql", "mysql", "mariadb", "redis-cli",
}
RECENT_CLOSED_TTL = 15.0
RECENT_CLOSED_MAX = 6
LAN_SWEEP_THRESHOLD = 5
LAN_SWEEP_TTL = 60.0

# Bumped from 12 to 28 after the conky NEW PROCESSES + TOP PROCESSES
# blocks were retired — CONNECTIONS now fills the bottom of the panel.
# 28 fits comfortably in conky's default panel height at JetBrainsMono
# size 8.  If the panel ever wraps off-screen, drop this number.
# This cap governs the CONKY text rows (_row_lines / _collapsed_lines,
# i3 path) only — see MAX_SHOW_JSON below.
MAX_SHOW = 28

# JSON row budget for the Plasma securitypanel widget (2026-09-26):
# the widget now fills the screen height (main.qml sizes off
# plasmoid.availableHeight; appletsrc ItemGeometries give ~full-height
# applets per resolution), so its CONNECTIONS list can show far more
# than the fixed-height conky window did.  64 individual rows +
# collapsed summaries; the "…N more" note covers the rest, and any
# overflow on a short screen just clips at the bottom (transparent
# backing, same as conky's overflow behaviour).
MAX_SHOW_JSON = 100

# Anomaly thresholds.  Tunable here; not exposed as env vars yet.
NEW_HIGHLIGHT_SECONDS = 10 * 60   # ★ marker fades after this long
LONG_LIVED_SECONDS    = 60 * 60   # ⚠ / ∞ marker after this long

# Beacon-detection knobs.  A "beacon" is a (remote_ip, dest_port, proc)
# triple that has opened ≥BEACON_MIN_EVENTS short-lived connections at
# REGULAR intervals — exactly the pattern most C2 implants emit when
# they can't hold a persistent socket.  We measure regularity as
# coefficient-of-variation (stdev / mean) of the inter-event intervals;
# anything under BEACON_CV is considered "too regular to be human".
BEACON_HISTORY_TTL    = 60 * 60   # drop triples idle this long
BEACON_HISTORY_MAX    = 10        # last-N timestamps per triple
BEACON_MIN_EVENTS     = 4         # need this many to compute stdev meaningfully
BEACON_CV_THRESHOLD   = 0.15      # stdev/mean below this = "regular"
BEACON_MIN_MEAN_SECS  = 30        # ignore sub-30s mean intervals — DNS/NTP noise
BEACON_HISTORY_CAP    = 200       # hard cap on triples in state file (~50KB)

# Processes whose normal connections are folded into a single summary row.
# Any connection that is anomalous (long-lived or beaconing) still gets an
# individual row so bad actors are not hidden behind the collapse.
COLLAPSE_PROCS: set[str] = {
    # Firefox / Zen / Gecko family
    "zen", "zen-bin", "zen-browser",
    "firefox", "firefox-esr", "firefox-bin", "librewolf", "waterfox", "floorp",
    # Mullvad Browser (Firefox-based; "mullvad-browser" is exactly 15 chars,
    # fitting TASK_COMM_LEN precisely — no truncation occurs)
    "mullvad-browser",
    # Chromium family (binary names vary by distro/install method)
    "chromium", "chromium-browser", "chromium-brows",
    "chrome", "google-chrome",
    "brave", "brave-browser",
    "vivaldi", "vivaldi-stable", "vivaldi-bin",
    "opera", "opera-browser",
    "msedge", "microsoft-edge",
    # Other GTK/Qt browsers
    "epiphany", "falkon", "qutebrowser", "midori", "luakit",
}

# SECURITY: store the byte-counter state in a per-user, mode-700
# directory rather than a predictable /tmp path.  The state file leaks
# every active connection's destination + transferred bytes — on a
# multi-user box that's a metadata side-channel another user
# could read.  XDG_RUNTIME_DIR is exactly /run/user/$UID (created by
# logind, mode 0700, wiped at logout).  Falls back to ~/.cache/conky
# on systems without logind.
def _base_dir(state_dir: str | None = None) -> str:
    if state_dir is not None:
        base = str(state_dir)
    else:
        runtime = os.environ.get("XDG_RUNTIME_DIR")
        if runtime:
            base = os.path.join(runtime, "conky")            # /run/user/$UID/conky
        else:
            base = os.path.join(os.path.expanduser("~/.cache"), "conky")
    os.makedirs(base, mode=0o700, exist_ok=True)
    return base


def _state_path(state_dir: str | None = None) -> str:
    """Resolve the byte-counter state file.  `state_dir` (the aggregator's
    cache dir) wins; None → today's conky defaults, in the same priority
    order as before the split.  The dir is created 0700."""
    return os.path.join(_base_dir(state_dir), "netstat_bw")


def fmt_rate(bps):
    if bps <= 0:
        return "0B/s"
    for unit, thr in (("G", 1 << 30), ("M", 1 << 20), ("K", 1 << 10)):
        if bps >= thr:
            return f"{bps / thr:.1f}{unit}/s"
    return f"{int(bps)}B/s"


def fmt_bytes(n):
    n = float(n or 0)
    if n <= 0:
        return "0B"
    for unit, thr in (("G", 1 << 30), ("M", 1 << 20), ("K", 1 << 10)):
        if n >= thr:
            return f"{n / thr:.1f}{unit}"
    return f"{int(n)}B"


def _is_lan_peer(addr: str) -> bool:
    bare = re.sub(r"^::ffff:", "", addr).strip("[]").split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(bare)
        return ip.is_private and not ip.is_loopback and not ip.is_multicast
    except ValueError:
        return False

def short_addr(addr):
    addr = re.sub(r"^::ffff:", "", addr)
    if len(addr) > 16:
        addr = addr[:13] + "..."
    return addr


def fmt_age(seconds: float) -> str:
    """Compact age string: "30s", "12m", "3h", "2d"."""
    seconds = int(seconds)
    if seconds < 60:
        return f"{seconds}s"
    if seconds < 3600:
        return f"{seconds // 60}m"
    if seconds < 86400:
        return f"{seconds // 3600}h"
    return f"{seconds // 86400}d"


# RFC1918 / loopback / link-local / CGNAT / IPv6 ULA + link-local — anything
# in these blocks is "local-ish" and a long-running conn there is usually
# benign (LAN sync, router admin, local containers, mDNS, …).  Anything
# OUTSIDE these blocks is a "public" destination — the one we'd want to
# flag for long-running C2 / persistent-shell patterns.
_PRIVATE_NETS_V4 = [
    ipaddress.ip_network(n) for n in (
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
        "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10",
    )
]
_PRIVATE_NETS_V6 = [
    ipaddress.ip_network(n) for n in (
        "::1/128", "fc00::/7", "fe80::/10",
    )
]


def is_private(addr: str) -> bool:
    """True for RFC1918 / loopback / link-local / CGNAT / IPv6 ULA.

    Parses defensively — if the address comes back malformed (rare but
    possible with weird kernels or short_addr's `...` truncation when
    inspected upstream), we conservatively call it PUBLIC so the user
    is alerted rather than silently misclassified.
    """
    bare = re.sub(r"^::ffff:", "", addr).strip("[]")
    bare = bare.split("%", 1)[0]      # strip zone-id (e.g. fe80::…%eth0)
    try:
        ip = ipaddress.ip_address(bare)
    except ValueError:
        return False
    nets = _PRIVATE_NETS_V6 if ip.version == 6 else _PRIVATE_NETS_V4
    return any(ip in n for n in nets)


def _subnet_prefix(addr: str) -> str | None:
    """Return canonical /24 (IPv4) or /48 (IPv6) prefix for a PUBLIC IP,
    else None for private/invalid addresses."""
    bare = re.sub(r"^::ffff:", "", addr).strip("[]").split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(bare)
    except ValueError:
        return None
    nets = _PRIVATE_NETS_V6 if ip.version == 6 else _PRIVATE_NETS_V4
    if any(ip in n for n in nets):
        return None
    plen = 48 if ip.version == 6 else 24
    return str(ipaddress.ip_network(f"{ip}/{plen}", strict=False))


def _is_vpn_bypass(pid: str | None, cgroup_text: str | None = None) -> bool:
    """True when the process belongs to Mullvad's split-tunnel exclusion
    cgroup (or vpn-exclude), meaning traffic bypasses the VPN tunnel."""
    txt = cgroup_text
    if txt is None:
        if not pid or not str(pid).isdigit():
            return False
        try:
            with open(f"/proc/{pid}/cgroup", encoding="utf-8", errors="ignore") as f:
                txt = f.read()
        except OSError:
            return False
    low = txt.lower()
    return ("mullvad-exclusions" in low
            or "vpn-exclude" in low
            or "0x4d6f41" in low)


def _known_subnets_path() -> str:
    override = os.environ.get("DOTFILES_PERSIST_DIR", "").strip()
    base = override if override else os.path.expanduser("~/.config/conky")
    os.makedirs(base, mode=0o700, exist_ok=True)
    return os.path.join(base, "known-subnets.json")

_STATES   = {"ESTAB", "LISTEN", "UNCONN", "CLOSE-WAIT", "TIME-WAIT",
             "SYN-SENT", "SYN-RECV", "FIN-WAIT-1", "FIN-WAIT-2",
             "CLOSING", "LAST-ACK", "CLOSE"}
_WILDCARD = {"*:*", "0.0.0.0:*", "[::]:*", ":::*"}

def _ss_output(flags, state_dir: str | None = None):
    """Get `ss <flags> -nip` output, preferring sudo for full proc info.
    Caches sudo denial for 300s to avoid spamming auth logs."""
    base = flags + ["-nip"]
    deny_file = os.path.join(_base_dir(state_dir), "ss-sudo-denied")
    denied_recently = False
    try:
        if os.path.exists(deny_file) and (time.time() - os.path.getmtime(deny_file)) < 300:
            denied_recently = True
    except OSError:
        pass
    if not denied_recently:
        try:
            return subprocess.check_output(
                ["sudo", "-n", "/usr/bin/ss", *base],
                stderr=subprocess.DEVNULL, text=True, timeout=3,
            )
        except Exception:
            try:
                fd = os.open(deny_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                os.close(fd)
            except OSError:
                pass
    try:
        return subprocess.check_output(
            ["ss", *base], stderr=subprocess.DEVNULL, text=True, timeout=3,
        )
    except Exception:
        return ""


def _listening_ports() -> set[str]:
    """Return local port strings currently in LISTEN/UNCONN state so high
    listening ports (e.g. 5432, 8080, 2222) are classified as inbound."""
    ports: set[str] = set()
    for flags in (["-tln"], ["-uln"]):
        try:
            raw = subprocess.check_output(
                ["ss", *flags], stderr=subprocess.DEVNULL, text=True, timeout=2,
            )
        except Exception:
            continue
        for ln in raw.splitlines()[1:]:
            parts = ln.split()
            if len(parts) < 4:
                continue
            p = parts[3].rsplit(":", 1)[-1]
            if p.isdigit():
                ports.add(p)
    return ports


def parse_ss(flags, proto, keep_states, state_dir: str | None = None,
             listen_ports: set[str] | None = None):
    raw = _ss_output(flags, state_dir)
    if not raw:
        return []

    conns = []
    lines = raw.splitlines()
    i = 1
    while i < len(lines):
        line = lines[i]
        if not line or line[0].isspace():
            i += 1
            continue

        parts = line.split()
        if parts[0] in _STATES:
            if len(parts) < 5:
                i += 1
                continue
            state, local, remote = parts[0], parts[3], parts[4]
        else:
            if len(parts) < 4:
                i += 1
                continue
            state, local, remote = "ESTAB", parts[2], parts[3]

        if state not in keep_states or remote in _WILDCARD or not remote:
            i += 1
            continue

        sent = recv = 0
        proc = "-"
        pid = None
        m = re.search(r'users:\(\("([^"]+)"(?:,pid=(\d+))?', line)
        if m:
            proc = m.group(1)[:48]
            pid = m.group(2)
        if i + 1 < len(lines) and lines[i + 1][:1].isspace():
            stat = lines[i + 1]
            m = re.search(r"bytes_sent:(\d+)", stat)
            if m: sent = int(m.group(1))
            m = re.search(r"bytes_received:(\d+)", stat)
            if m: recv = int(m.group(1))
            i += 1

        lport = local.rsplit(":", 1)[-1]
        lip   = local.rsplit(":", 1)[0].strip("[]")
        if lip in ("127.0.0.1", "::1"):
            i += 1
            continue

        # Extract the bare REMOTE ip BEFORE we hand it to short_addr() —
        # short_addr() truncates anything >16 chars to "1.2.3.4..." which
        # makes ip_address() raise ValueError, and short_addr() also
        # leaves the trailing `:<port>` on, which also breaks
        # ip_address().  We need the un-truncated, port-less form to
        # classify is_public correctly.  Same .rsplit(":", 1) trick used
        # for the local side above.
        rip = remote.rsplit(":", 1)[0].strip("[]")
        # rport is the SERVICE we're talking to — same parsing trick as
        # rip, just take the right side.  Beacon detection groups by
        # (rip, rport, proc), so we need this in the conn dict.
        rport = remote.rsplit(":", 1)[-1] if ":" in remote else ""

        try:
            is_in = (listen_ports is not None and lport in listen_ports) or int(lport) <= 1024
            direction = "← IN " if is_in else "→ OUT"
        except ValueError:
            direction = "→ OUT"

        key = f"{proto}:{local}-{remote}"
        conns.append({"proto": proto, "dir": direction, "lport": lport,
                      "raddr": short_addr(remote), "full_remote": remote,
                      "local": local, "rip": rip,
                      "rport": rport, "proc": proc, "pid": pid,
                      "sent": sent, "recv": recv, "key": key})
        i += 1
    return conns


def collect(state_dir: str | None = None) -> dict:
    """Parse ss, diff the byte counters, persist state, detect beacons,
    sort, and split individual/collapsed — everything the top-level script
    used to do — and return a structured result.

    Return shape (renderer-internal `_`-prefixed fields are stripped from
    the JSON by the aggregator):
        empty         bool — no active connections
        summary       {total, public, long, new, beacon}  (ALL conns)
        rows          per individual connection: marker, proto (lowercase
                      tcp/udp/icm), dir ("<"|"<>"), lport, raddr,
                      up_rate/down_rate (bytes/s raw), up_human/down_human,
                      age_s (float), age_str, proc, sev (ok/warn/bad)
        collapsed     per folded process: proc, count, public, new,
                      up_human, down_human
        truncated     connections hidden by MAX_SHOW_JSON (plasma budget)
        _header       the rendered Σ summary line
        _row_lines    the rendered row strings (in display order)
        _collapsed_lines  the rendered collapsed summary strings

    Side effects (state file write + seclog.note) run here, in the same
    order as the original top-level script.
    """
    state = _state_path(state_dir)

    now = time.time()
    lports = _listening_ports()
    conns = parse_ss(["-ta"], "TCP", keep_states={"ESTAB"}, state_dir=state_dir, listen_ports=lports)
    conns += parse_ss(["-ua"], "UDP", keep_states={"UNCONN", "ESTAB"}, state_dir=state_dir, listen_ports=lports)
    conns += parse_ss(["-wa"], "ICM", keep_states={"UNCONN", "ESTAB"}, state_dir=state_dir, listen_ports=lports)

    # Load previous snapshot.  Schema:
    #   {"time": <epoch>,
    #    "conns":   {key: [sent, recv, first_seen]},
    #    "history": {triple_key: [epoch, epoch, ...]}}
    # Older snapshots (pre-first-seen) have 2-element conn lists, and even
    # older ones lack "history" entirely — we tolerate both so an upgrade
    # doesn't lose byte-rate continuity OR force a beacon-state rebuild.
    prev = {}
    prev_history: dict[str, list[float]] = {}
    prev_lan_targets: dict[str, dict[str, float]] = {}
    prev_closed: list[dict] = []
    try:
        with open(state) as f:
            data = json.load(f)
            prev             = data.get("conns", {})
            prev_history     = data.get("history", {}) or {}
            prev_lan_targets = data.get("lan_targets", {}) or {}
            prev_closed      = data.get("recent_closed", []) or []
            prev_time        = data.get("time", now)
    except Exception:
        prev_time = now

    dt = max(now - prev_time, 0.1)

    # Build the new snapshot.  For each currently-active conn, carry the
    # old `first_seen` forward if we've seen this key before; otherwise
    # stamp it as new.  Connections that aren't in `conns` this poll are
    # simply dropped — no history of closed connections is retained.
    #
    # A conn is "newly-appeared" (worth logging an event for beacon
    # detection) when it wasn't in the previous poll's conns map.  That's
    # exactly the case where we'd stamp first_seen = now, so we hook in
    # there.  The triple key is (remote_ip, dest_port, proc) — coarser
    # than the full conn key so periodic-reconnect patterns collapse to
    # one row.
    new_conns_state = {}
    new_history: dict[str, list[float]] = {key: list(ts) for key, ts in prev_history.items()}
    # Track which triples already got an event THIS poll — a process that
    # fans out N parallel sockets in one wave is still ONE callback for
    # beacon-cadence purposes.  Without this, 8 simultaneous conns smear
    # 8 timestamps onto `now` and destroy the regularity signal.
    triples_logged_this_poll: set[str] = set()
    mounts = _pf.get_verified_appimage_mounts() if _pf else {}
    browser_cache: dict[str, str | None] = {}
    for c in conns:
        old = prev.get(c["key"])
        if old and len(old) >= 3:
            first_seen = old[2]
            is_newly_appeared = False
        else:
            first_seen = now
            is_newly_appeared = True
        c["age"]        = now - first_seen
        c["is_new"]     = c["age"] < NEW_HIGHLIGHT_SECONDS
        c["is_long"]    = c["age"] >= LONG_LIVED_SECONDS
        c["is_public"]  = not is_private(c["rip"])
        c["is_lan"]     = _is_lan_peer(c["rip"])
        c["_first_seen"] = first_seen

        # Outbound LAN lateral-movement / pivot classification
        proc_base = c["proc"].split()[0] if c["proc"] else c["proc"]
        rport_i = int(c["rport"]) if str(c["rport"]).isdigit() else 0
        is_out_lan = c["dir"].startswith("→") and c["is_lan"] and rport_i not in (53, 67, 68, 123)
        c["is_pivot_bad"] = bool(is_out_lan and rport_i in PIVOT_PORTS and proc_base not in ADMIN_CLIENTS)
        c["is_pivot_adm"] = bool(is_out_lan and rport_i in PIVOT_PORTS and proc_base in ADMIN_CLIENTS)
        if is_out_lan and proc_base and proc_base != "-":
            lt = prev_lan_targets.setdefault(proc_base, {})
            lt[c["rip"]] = now

        # Kernel-provenance verified browser classification (blocks `/tmp/zen` masquerades).
        pid_s = c.get("pid")
        if pid_s and _pf:
            if pid_s not in browser_cache:
                browser_cache[pid_s] = _pf.classify_browser_pid(pid_s, proc_base, mounts)
            b_name = browser_cache[pid_s]
        else:
            b_name = proc_base if proc_base in COLLAPSE_PROCS else None
        c["browser_group"] = b_name
        is_std_web_browser = bool(
            b_name and str(c["rport"]) in ("80", "443")
            and not c.get("is_pivot_bad") and not c.get("is_lan_sweep")
        )
        c["_std_web_browser"] = is_std_web_browser

        # Dest port stays constant across a beacon's repeated callbacks,
        # but the local source port is randomized on each new socket — so
        # we MUST key on rport+rip+proc and not on c["key"].
        triple = f"{c['rip']}|{c['rport']}|{c['proc']}"
        c["triple"] = triple
        if is_newly_appeared and not is_std_web_browser and triple not in triples_logged_this_poll:
            triples_logged_this_poll.add(triple)
            hist = new_history.setdefault(triple, [])
            hist.append(now)
            # Cap per-triple history — only the recent cadence matters; older
            # events get crowded out by the same regularity test we'd run anyway.
            if len(hist) > BEACON_HISTORY_MAX:
                del hist[:-BEACON_HISTORY_MAX]

    # TTL-prune triples whose newest event is older than BEACON_HISTORY_TTL.
    # Without this the file grows monotonically for any host you ever talked
    # to, and the noise floor for "regularity" rises until nothing alerts.
    new_history = {
        k: ts for k, ts in new_history.items()
        if ts and (now - ts[-1]) < BEACON_HISTORY_TTL
    }

    # Hard-cap by count too — if some pathological case (e.g. tor exit
    # rotation) blows past TTL pruning we still want the file under ~50KB.
    # Keep the most-recently-active triples since those are the only ones
    # beacon detection could still fire on.
    if len(new_history) > BEACON_HISTORY_CAP:
        ordered = sorted(new_history.items(), key=lambda kv: kv[1][-1], reverse=True)
        new_history = dict(ordered[:BEACON_HISTORY_CAP])

    # Compute the set of currently-beaconing triples.  Coefficient of
    # variation (stdev/mean) under BEACON_CV_THRESHOLD = "too regular for a
    # human-driven workload".  We also skip very-frequent triples since
    # DNS/NTP/metrics scrapes naturally look periodic but aren't C2.
    beaconing: set[str] = set()
    for triple, ts in new_history.items():
        if len(ts) < BEACON_MIN_EVENTS:
            continue
        intervals = [ts[i] - ts[i - 1] for i in range(1, len(ts))]
        if not intervals:
            continue
        mean_iv = statistics.fmean(intervals)
        if mean_iv < BEACON_MIN_MEAN_SECS:
            continue
        try:
            cv = statistics.stdev(intervals) / mean_iv
        except statistics.StatisticsError:
            continue
        if cv < BEACON_CV_THRESHOLD:
            beaconing.add(triple)

    # Prune LAN target sweep tracker (60s rolling window) & flag sweepers (≥5 LAN IPs)
    lan_targets: dict[str, dict[str, float]] = {}
    sweeping_procs: set[str] = set()
    for p_name, targets in prev_lan_targets.items():
        if not isinstance(targets, dict):
            continue
        fresh = {ip: float(ts) for ip, ts in targets.items() if (now - float(ts)) < LAN_SWEEP_TTL}
        if fresh:
            lan_targets[p_name] = fresh
            if len(fresh) >= LAN_SWEEP_THRESHOLD:
                sweeping_procs.add(p_name)

    for c in conns:
        c["is_beacon"] = c["triple"] in beaconing
        pb = c["proc"].split()[0] if c["proc"] else c["proc"]
        c["is_lan_sweep"] = bool(c.get("is_lan") and pb in sweeping_procs)

    # Tag Mullvad split-tunnel bypasses (per-PID cgroup check) & rolling 14-day
    # first-seen public /24 (or /48) subnets for non-browser processes.
    bypass_cache: dict[str, bool] = {}
    ks_path = _known_subnets_path()
    known_subnets: dict[str, float] = {}
    ks_existed = os.path.exists(ks_path)
    if ks_existed:
        try:
            with open(ks_path, encoding="utf-8") as f:
                loaded = json.load(f)
                if isinstance(loaded, dict):
                    known_subnets = {str(k): float(v) for k, v in loaded.items()}
        except Exception:
            known_subnets = {}
            ks_existed = False

    SUBNET_TTL = 14 * 86400
    known_subnets = {k: ts for k, ts in known_subnets.items() if ts == 0 or (now - ts) < SUBNET_TTL}
    ks_changed = not ks_existed
    for c in conns:
        pid = c.get("pid")
        if pid:
            if pid not in bypass_cache:
                bypass_cache[pid] = _is_vpn_bypass(pid)
            c["is_bypass"] = bypass_cache[pid]
        else:
            c["is_bypass"] = False

        c["is_new_subnet"] = False
        pfx = _subnet_prefix(c["rip"])
        if pfx:
            if not ks_existed:
                known_subnets[pfx] = 0.0
            elif c.get("browser_group") is None:
                if pfx not in known_subnets:
                    known_subnets[pfx] = now
                    ks_changed = True
                if known_subnets[pfx] > 0 and (now - known_subnets[pfx]) < NEW_HIGHLIGHT_SECONDS:
                    c["is_new_subnet"] = True

    if len(known_subnets) > 500:
        ordered_ks = sorted(known_subnets.items(), key=lambda kv: kv[1], reverse=True)
        known_subnets = dict(ordered_ks[:500])
        ks_changed = True
    if ks_changed:
        ktmp = f"{ks_path}.tmp.{os.getpid()}"
        try:
            fd = os.open(ktmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(known_subnets, f)
            os.replace(ktmp, ks_path)
        except Exception:
            try:
                os.unlink(ktmp)
            except OSError:
                pass

    # Save enriched per-conn state so closing sockets leave a 15s trail.
    for c in conns:
        was_alert = bool(
            (c["is_long"] and c["is_public"] and not c.get("_std_web_browser"))
            or c["is_beacon"] or c.get("is_bypass")
            or c.get("is_pivot_bad") or c.get("is_lan_sweep")
        )
        new_conns_state[c["key"]] = [
            c["sent"], c["recv"], c["_first_seen"],
            c["proto"].lower(), "<" if c["dir"].startswith("←") else ">",
            c["lport"], c["raddr"], c.get("full_remote", c["raddr"]),
            c["proc"], was_alert, bool(c.get("browser_group")),
        ]

    # Build recently-closed trail (TTL 15s, max 6) for sockets that vanished since last poll.
    recent_closed: list[dict] = [
        rc for rc in prev_closed
        if isinstance(rc, dict) and (now - float(rc.get("closed_at", 0))) <= RECENT_CLOSED_TTL
    ]
    for k, old in prev.items():
        if k in new_conns_state or not isinstance(old, list) or len(old) < 10:
            continue
        o_sent, o_recv, _o_fs, o_proto, o_dir, o_lport, o_raddr, o_full_rem, o_proc, o_alert = old[:10]
        pb = str(o_proc).split()[0] if o_proc else ""
        o_is_browser = bool(old[10]) if len(old) >= 11 else (pb in COLLAPSE_PROCS)
        if o_is_browser and not o_alert:
            continue
        recent_closed.insert(0, {
            "proto": o_proto, "dir": o_dir, "lport": o_lport,
            "raddr": o_raddr, "full_remote": o_full_rem, "proc": o_proc,
            "sent": o_sent, "recv": o_recv, "closed_at": now,
            "was_alert": bool(o_alert),
        })
    recent_closed = recent_closed[:RECENT_CLOSED_MAX]

    snap = {
        "time": now,
        "conns": new_conns_state,
        "history": new_history,
        "lan_targets": lan_targets,
        "recent_closed": recent_closed,
    }
    # tmp+rename, never O_TRUNC in place: the poller can SIGKILL this
    # process at its 45 s timeout mid-write; a truncated state file
    # makes the next tick re-see every connection as "newly appeared"
    # (★ storm + beacon history rebuilt).  Same dir → same filesystem
    # → os.replace is atomic.
    tmp = f"{state}.tmp.{os.getpid()}"
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(snap, f)
        os.replace(tmp, state)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass

    # Format recently-closed rows for JSON (shown dimmed with × marker).
    closed_json: list[dict] = []
    for rc in recent_closed:
        ago = max(0, int(now - float(rc.get("closed_at", now))))
        up_tot = fmt_bytes(rc.get("sent", 0))
        dn_tot = fmt_bytes(rc.get("recv", 0))
        import shlex as _shlex
        full_r = rc.get("full_remote", rc.get("raddr", ""))
        rhost_q = _shlex.quote(str(full_r).split(":")[0])
        closed_json.append({
            "marker": "×",
            "proto": rc.get("proto", "tcp"),
            "dir": rc.get("dir", ">"),
            "lport": rc.get("lport", ""),
            "raddr": rc.get("raddr", ""),
            "full_remote": re.sub(r"^::ffff:", "", str(full_r)),
            "up_human": up_tot,
            "down_human": dn_tot,
            "age_str": f"-{ago}s",
            "proc": rc.get("proc", "-"),
            "sev": "warn" if rc.get("was_alert") else "dim",
            "detail": f"closed {ago}s ago  remote: {full_r}  total: ↑{up_tot} ↓{dn_tot}",
            "cmd": f"ss -tanip | grep -F {rhost_q}",
        })

    if not conns:
        return {"empty": len(closed_json) == 0,
                "summary": {"total": 0, "public": 0, "long": 0,
                            "new": 0, "beacon": 0, "bypass": 0,
                            "new_subnet": 0, "pivot": 0},
                "rows": [], "collapsed": [], "recent_closed": closed_json,
                "truncated": 0,
                "_header": "", "_row_lines": [], "_collapsed_lines": [],
                "_empty_line": "  no active connections"}

    # ── Summary header: total / public / long-lived counts ─────────────
    total    = len(conns)
    n_public = sum(1 for c in conns if c["is_public"])
    n_long   = sum(
        1 for c in conns
        if c["is_long"] and not (c.get("_std_web_browser") and not c.get("is_bypass"))
    )
    n_new    = sum(1 for c in conns if c["is_new"])
    n_beacon = sum(1 for c in conns if c["is_beacon"])
    n_bypass = sum(1 for c in conns if c.get("is_bypass"))
    n_newsub = sum(1 for c in conns if c.get("is_new_subnet"))
    n_pivot  = sum(1 for c in conns if c.get("is_pivot_bad") or c.get("is_lan_sweep"))
    pub_str  = f"${{color3}}{n_public}${{color}}→public" if n_public else f"{n_public}→public"
    long_col = "${color5}" if (n_long and n_public) else "${color3}" if n_long else ""
    long_str = f"{long_col}{n_long}${{color}} long" if n_long else f"{n_long} long"
    new_col  = "${color3}" if n_new else ""
    new_str  = f"{new_col}{n_new}${{color}} new" if n_new else f"{n_new} new"
    header = f"  Σ {total}   {pub_str}   {long_str}   {new_str}"
    if n_beacon:
        header += f"   ${{color3}}{n_beacon}${{color}} beaconing"
    if n_bypass:
        header += f"   ${{color3}}{n_bypass}${{color}} bypass"
    if n_pivot:
        header += f"   ${{color5}}{n_pivot}${{color}} pivot!"

    # ── Security event log: record periodic-reconnect beacons ──────────
    # A beacon (too-regular reconnect cadence) is the canonical C2 implant
    # signature, so it belongs in the persistent security log alongside the
    # health.py drift/anomaly events.  Best-effort: a logging hiccup must
    # never break the conky panel.
    try:
        import seclog
        if n_beacon:
            bdetail = {"beacons": [
                {"remote": c["raddr"], "rport": c["rport"], "proc": c["proc"]}
                for c in conns if c["is_beacon"]][:20]}
            seclog.note("netstat_beacon", "bad",
                        f"{n_beacon} beaconing connection(s)", bdetail)
        else:
            seclog.note("netstat_beacon", "ok", "no beacons")
        if n_pivot:
            pdetail = {"pivots": [
                {"remote": c.get("full_remote", c["raddr"]), "proc": c["proc"],
                 "sweep": c.get("is_lan_sweep", False)}
                for c in conns if c.get("is_pivot_bad") or c.get("is_lan_sweep")][:20]}
            seclog.note("netstat_pivot", "bad",
                        f"{n_pivot} lateral pivot/sweep connection(s)", pdetail)
        else:
            seclog.note("netstat_pivot", "ok", "no lateral pivots")
    except Exception:
        pass

    # Sort: long-lived public connections first (most interesting), then
    # new ones, then everything else by recency.  Keeps the alerting rows
    # at the TOP where the user actually looks; mundane housekeeping conns
    # (NM dispatcher → 127.0.0.1, dbus, …) sink to the bottom and get
    # truncated by MAX_SHOW_JSON (JSON) / MAX_SHOW (conky text) if needed —
    # losing those is the right tradeoff.
    #
    # Beacon rows slot in BETWEEN their severity peers: a public beacon
    # sits just under a public long-lived row but above private long-lived,
    # because periodic callbacks to a public IP is closer in severity to
    # "⚠ long-lived public" than to "∞ long-lived private".
    def _sort_key(c):
        if   c.get("is_pivot_bad") or c.get("is_lan_sweep"): bucket = 0
        elif c["is_long"]   and c["is_public"]:              bucket = 1
        elif c["is_beacon"] and c["is_public"]:              bucket = 2
        elif c.get("is_bypass"):                             bucket = 3
        elif c.get("is_pivot_adm"):                          bucket = 4
        elif c["is_long"]:                                   bucket = 5
        elif c["is_beacon"]:                                 bucket = 6
        elif c["is_new"] or c.get("is_new_subnet"):          bucket = 7
        else:                                                bucket = 8
        return (bucket, -c["age"])
    conns.sort(key=_sort_key)

    individual: list[dict] = []
    collapsed:  dict[str, list[dict]] = {}
    for c in conns:
        b_group = c.get("browser_group")
        is_std_web = bool(c.get("_std_web_browser"))
        should_breakout = bool(
            c.get("is_pivot_bad") or c.get("is_lan_sweep") or c.get("is_bypass")
            or c["is_beacon"]
            or (c["is_long"] and not is_std_web)
        )
        if b_group and not should_breakout:
            collapsed.setdefault(b_group, []).append(c)
        else:
            individual.append(c)

    # Two display budgets from one pass (2026-09-26): the Plasma widget's
    # JSON rows get MAX_SHOW_JSON (full-screen-height widget); the i3
    # conky text lines keep MAX_SHOW (fixed window).  Both share the
    # same sort order, marker logic, and per-connection rate math below;
    # each side gates its own append, so the lists can differ in length.
    rows: list[dict] = []
    row_lines: list[str] = []
    conky_used = 0
    pf_cache: dict[int, dict] = {}
    for c in individual[:max(MAX_SHOW, MAX_SHOW_JSON)]:
        old = prev.get(c["key"])
        if old:
            up_rate   = max(0, c["sent"] - old[0]) / dt
            down_rate = max(0, c["recv"] - old[1]) / dt
        else:
            up_rate = down_rate = 0

        if c.get("is_lan_sweep") or c.get("is_pivot_bad"):
            marker, row_color = "⚠", "${color5}"
        elif c["is_long"] and c["is_public"]:
            marker, row_color = "⚠", "${color5}"
        elif c.get("is_bypass"):
            marker, row_color = "⚡", "${color3}"
        elif c.get("is_pivot_adm"):
            marker, row_color = "⇄", "${color3}"
        elif c["is_long"]:
            marker, row_color = "∞", "${color3}"
        elif c["is_beacon"]:
            marker, row_color = "⏱", "${color3}"
        elif c["is_new"] or c.get("is_new_subnet"):
            marker, row_color = "★", "${color3}"
        else:
            marker, row_color = " ", ""    # inherit default (green) from caller

        proc_disp = c["proc"]
        if c.get("is_lan_sweep"):
            proc_disp = f"[SWEEP!]{proc_disp}"
        elif c.get("is_pivot_bad"):
            proc_disp = f"[PIVOT!]{proc_disp}"
        elif c.get("is_bypass"):
            proc_disp = f"[BYP]{proc_disp}"
        elif c.get("is_pivot_adm"):
            proc_disp = f"[LAN]{proc_disp}"
        elif c.get("is_new_subnet"):
            proc_disp = f"{proc_disp} [N/24]"

        age_s = fmt_age(c["age"])
        _c_esc = _pf.conky_escape if (_pf and hasattr(_pf, "conky_escape")) else (lambda v: str(v).replace("\r", " ").replace("\n", " ").replace("$", "$$").replace("#", "\\#"))
        line = _c_esc(
            f" {marker}{c['proto']:<3} {c['dir']} :{c['lport']:<5}  "
            f"{c['raddr']:<16}  "
            f"↑{fmt_rate(up_rate):<8} ↓{fmt_rate(down_rate):<8} "
            f"{age_s:<3} {proc_disp}"
        )
        if conky_used < MAX_SHOW:
            row_lines.append(f"{row_color}{line}${{color}}" if row_color else line)
            conky_used += 1
        if len(rows) < MAX_SHOW_JSON:
            import shlex as _shlex
            pid_val = c.get("pid")
            rip_q = _shlex.quote(str(c["rip"]))
            extra_l = [
                f"sock: {c.get('local', ':' + str(c['lport']))} {c['dir'].strip()} {c.get('full_remote', c['raddr'])}  (tot ↑{fmt_bytes(c['sent'])} ↓{fmt_bytes(c['recv'])})"
            ]
            meta = _pf.describe_pid(pid_val, pf_cache) if (_pf and pid_val) else {}
            detail_s = _pf.format_detail(meta, extra_l) if _pf else extra_l[0]
            cmd_s = f"ps -fp {int(pid_val)}; ss -tanip dst {rip_q}" if pid_val else f"ss -tanip dst {rip_q}"
            rows.append({
                "marker": marker,
                "proto": c["proto"].lower(),
                "dir": "<" if c["dir"].startswith("←") else ">",
                "lport": c["lport"],
                "raddr": c["raddr"],
                "full_remote": re.sub(r"^::ffff:", "", str(c.get("full_remote", c["raddr"]))),
                "up_rate": up_rate,
                "down_rate": down_rate,
                "up_human": fmt_rate(up_rate),
                "down_human": fmt_rate(down_rate),
                "age_s": c["age"],
                "age_str": age_s,
                "proc": proc_disp,
                "sev": {"${color5}": "bad", "${color3}": "warn"}.get(row_color, "ok"),
                "detail": detail_s,
                "cmd": cmd_s,
            })

    # One summary row per collapsed process.  Shows connection count, public
    # count (security signal), new count, and aggregate bandwidth.
    # Dual budgets again: JSON rows vs conky lines (see above).
    shown_individual = min(len(individual), MAX_SHOW_JSON)
    budget_used = shown_individual
    conky_budget_used = conky_used
    collapsed_rows: list[dict] = []
    collapsed_lines: list[str] = []
    shown_collapsed_conns = 0
    for proc_base, clist in collapsed.items():
        json_full  = budget_used >= MAX_SHOW_JSON
        conky_full = conky_budget_used >= MAX_SHOW
        if json_full and conky_full:
            break
        n     = len(clist)
        n_pub = sum(1 for c in clist if c["is_public"])
        n_new = sum(1 for c in clist if c["is_new"])
        up_tot = dn_tot = 0.0
        for c in clist:
            old = prev.get(c["key"])
            if old:
                up_tot += max(0, c["sent"] - old[0]) / dt
                dn_tot += max(0, c["recv"] - old[1]) / dt
        pub_str = (f"  ${{color3}}{n_pub}→pub${{color}}" if n_pub else "  0→pub")
        new_str = f"  {n_new} new" if n_new else ""
        _c_esc2 = _pf.conky_escape if (_pf and hasattr(_pf, "conky_escape")) else (lambda v: str(v).replace("\r", " ").replace("\n", " ").replace("$", "$$").replace("#", "\\#"))
        line = (f"  [{_c_esc2(proc_base)} ×{n}{pub_str}{new_str}"
                f"  ↑{fmt_rate(up_tot)} ↓{fmt_rate(dn_tot)}]")
        if not conky_full:
            collapsed_lines.append(line)
            conky_budget_used += 1
        if not json_full:
            collapsed_rows.append({
                "proc": proc_base,
                "count": n,
                "public": n_pub,
                "new": n_new,
                "up_human": fmt_rate(up_tot),
                "down_human": fmt_rate(dn_tot),
            })
            shown_collapsed_conns += n
            budget_used += 1

    # Connections hidden by MAX_SHOW_JSON (JSON/plasma budget): individual
    # rows beyond the cap plus any collapsed processes (and their conns)
    # that didn't fit the budget.  The conky text path prints nothing for
    # its own cutoff (documented) so it needs no count.
    truncated = len(conns) - shown_individual - shown_collapsed_conns

    return {
        "empty": False,
        "summary": {"total": total, "public": n_public, "long": n_long,
                    "new": n_new, "beacon": n_beacon, "bypass": n_bypass,
                    "new_subnet": n_newsub, "pivot": n_pivot},
        "rows": rows,
        "collapsed": collapsed_rows,
        "recent_closed": closed_json,
        "truncated": truncated,
        "_header": header,
        "_row_lines": row_lines,
        "_collapsed_lines": collapsed_lines,
    }


def render_conky(data: dict) -> str:
    """Rebuild the exact stdout for Conky: Σ header, active rows, up to 4
    recently-closed (15s × trail) dim rows, and collapsed browser rows."""
    _ce = _pf.conky_escape if (_pf and hasattr(_pf, "conky_escape")) else (lambda v: str(v).replace("\r", " ").replace("\n", " ").replace("$", "$$").replace("#", "\\#"))
    closed_lines: list[str] = []
    for rc in (data.get("recent_closed") or [])[:4]:
        proto = _ce(str(rc.get("proto", "?")).upper()[:3])
        dstr = "→ OUT" if rc.get("dir") == ">" else ("← IN " if rc.get("dir") == "<" else "·    ")
        lport = _ce(f":{rc.get('lport', '?')}")
        raddr = _ce(str(rc.get("raddr", "?"))[:18])
        up_h = _ce(str(rc.get("up_human", "0B")))
        dn_h = _ce(str(rc.get("down_human", "0B")))
        age_s = _ce(str(rc.get("age_str", "-0s")))
        proc = _ce(str(rc.get("proc", "?")))
        closed_lines.append(
            f"${{color4}} ×{proto:<3} {dstr:<5} {lport:<6} {raddr:<18} "
            f"↑{up_h:<7} ↓{dn_h:<7} {age_s:<4} {proc}${{color}}"
        )
    if data["empty"]:
        if closed_lines:
            return "\n".join([data["_empty_line"], *closed_lines])
        return data["_empty_line"]
    lines = [data["_header"], *data["_row_lines"], *closed_lines, *data["_collapsed_lines"]]
    return "\n".join(lines)


def main() -> int:
    print(render_conky(collect()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

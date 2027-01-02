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

try:
    import threat_intel as _ti
except Exception:
    _ti = None  # type: ignore

# Outbound RFC1918 lateral-movement / pivot target ports (matches scripts/egress-lan-ctl.sh;
# standard web 80/443 and Proxmox Web UI 8006 are allowed on known local LANs).
PIVOT_PORTS: set[int] = {
    22, 23, 111, 135, 139, 389, 445, 512, 513, 514, 636, 873, 1080, 1433, 1521,
    2049, 2375, 2376, 2379, 3306, 3389, 5432,
    5900, 5901, 5902, 5903, 5904, 5905, 5906, 5907, 5908, 5909,
    5985, 5986, 6379, 6443, 9050, 9100, 9200, 10250, 11211, 27017,
}
ADMIN_CLIENTS: set[str] = {
    "ssh", "scp", "sftp", "remmina", "xfreerdp", "wlfreerdp",
    "vncviewer", "psql", "mysql", "mariadb", "redis-cli",
}
# Standalone CLIs, shells, and interpreters MUST NEVER fold into general
# verified app drawers even if they open >= 2 sockets to :443 — attacker
# implants commonly stage over python3/curl/node/bash HTTPS channels.
NEVER_COLLAPSE_CLIS: set[str] = {
    "python", "python3", "python3.11", "python3.12", "python3.13", "python3.14",
    "node", "nodejs", "deno", "bun",
    "curl", "wget", "http", "xh", "aria2c",
    "nc", "ncat", "netcat", "socat", "telnet", "openssl", "s_client",
    "bash", "sh", "zsh", "dash", "fish", "ksh", "ash",
    "perl", "ruby", "php", "lua", "awk", "gawk", "mawk",
    "ssh", "scp", "sftp", "rsync", "git", "gh",
    "go", "cargo", "npm", "npx", "pip", "pip3", "uv", "apt", "apt-get",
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
    if ip.is_multicast or (ip.version == 4 and str(ip) == "255.255.255.255"):
        return True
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


def collect(state_dir: str | None = None, mode: str | None = None) -> dict:
    """Parse ss, diff the byte counters, persist state, detect beacons,
    sort, and split individual/collapsed — everything the top-level script
    used to do — and return a structured result.

    Return shape (renderer-internal `_`-prefixed fields are stripped from
    the JSON by the aggregator):
        empty         bool — no active connections
        mode          "workstation" | "server"
        summary       {total, public, long, new, beacon, bypass, new_subnet,
                       pivot, anomalies, app_normal}  (ALL conns)
        rows          per individual connection: marker, proto (lowercase
                      tcp/udp/icm), dir ("<"|">"), lport, raddr,
                      up_rate/down_rate (bytes/s raw), up_human/down_human,
                      age_s (float), age_str, proc, sev (ok/warn/bad)
        collapsed     per folded verified app (workstation mode only; [] in
                      server mode): proc, count, public, new, hosts, category,
                      profile, verdict, exe, up_human, down_human, detail, cmd
        truncated     connections hidden by MAX_SHOW_JSON (plasma budget)
        _header       the rendered Σ summary line
        _row_lines    the rendered row strings (in display order)
        _collapsed_lines  the rendered collapsed summary strings

    Side effects (state file write + seclog.note) run here, in the same
    order as the original top-level script.
    """
    state = _state_path(state_dir)
    telemetry_mode = (
        (_pf._normalize_telemetry_mode(mode) or _pf.get_telemetry_mode())
        if _pf else (mode or "workstation")
    )

    now = time.time()
    lports = _listening_ports()
    conns = parse_ss(["-ta"], "TCP", keep_states={"ESTAB"}, state_dir=state_dir, listen_ports=lports)
    conns += parse_ss(["-ua"], "UDP", keep_states={"UNCONN", "ESTAB"}, state_dir=state_dir, listen_ports=lports)
    conns += parse_ss(["-wa"], "ICM", keep_states={"UNCONN", "ESTAB"}, state_dir=state_dir, listen_ports=lports)

    try:
        import ebpf_client as _ebpf  # type: ignore
    except Exception:
        _ebpf = None
    ebpf_data = _ebpf.get_status(state_dir) if _ebpf else {}
    if isinstance(ebpf_data, dict):
        seen_live_endpoints = {
            (re.sub(r"^::ffff:", "", str(c.get("rip") or "")).lower(), str(c.get("rport")))
            for c in conns
        }
        for blk in (ebpf_data.get("recent_blocked") or [])[:12]:
            if not isinstance(blk, dict):
                continue
            bts = float(blk.get("ts", 0) or 0)
            if (now - bts) > 120:
                continue
            dst_ip = re.sub(r"^::ffff:", "", str(blk.get("dst") or "?"))
            dport_s = str(int(blk.get("dport", 0) or 0))
            bproto = str(blk.get("proto") or "tcp").upper()[:3]
            bcomm = str(blk.get("comm") or "?")[:40]
            bpid = str(blk.get("pid") or "")
            frem = f"[{dst_ip}]:{dport_s}" if ":" in dst_ip else f"{dst_ip}:{dport_s}"
            conns.append({
                "proto": bproto, "dir": "→ OUT", "lport": "0",
                "raddr": short_addr(frem), "full_remote": frem,
                "local": "eBPF", "rip": dst_ip, "rport": dport_s,
                "proc": f"[BLOCKED:eBPF!]{bcomm}", "pid": bpid or None,
                "ebpf_exe": str(blk.get("exe") or ""),
                "sent": 0, "recv": 0, "key": f"ebpf-blk:{bproto}:{frem}:{bpid}:{int(bts)}",
                "age": max(0.0, now - bts), "is_new": True, "is_long": False,
                "is_public": not is_private(dst_ip), "is_lan": _is_lan_peer(dst_ip),
                "is_pivot_bad": True, "_ebpf_blocked": True, "ti_tier": 1,
                "ti_hit": {"badge": "[BLOCKED:eBPF!]", "tier": 1, "feed": "ebpf_lpm",
                           "desc": "Kernel eBPF cgroup/connect dropped outbound Tier-1 C2",
                           "matched": dst_ip},
                "ti_badge": "[BLOCKED:eBPF!]",
            })
        for ec in (ebpf_data.get("recent_connects") or [])[:16]:
            if not isinstance(ec, dict):
                continue
            ets = float(ec.get("ts", 0) or 0)
            if (now - ets) > 10:
                continue
            dst_ip = re.sub(r"^::ffff:", "", str(ec.get("dst") or ""))
            if not dst_ip or is_private(dst_ip):
                continue
            dport_i = int(ec.get("dport", 0) or 0)
            # Zero-packet glibc getaddrinfo() RFC 6724 route probes and AF_UNSPEC
            # socket disconnects use dport == 0 and transmit zero wire packets.
            if dport_i <= 0:
                continue
            dport_s = str(dport_i)
            eproto = str(ec.get("proto") or "tcp").upper()[:3]
            ecomm = str(ec.get("comm") or "?")[:40]
            eexe = str(ec.get("exe") or "")
            epid = str(ec.get("pid") or "") or None
            if (dst_ip.lower(), dport_s) in seen_live_endpoints:
                continue
            seen_live_endpoints.add((dst_ip.lower(), dport_s))
            proc_name = ecomm
            if epid and not ecomm.startswith("["):
                try:
                    lead_comm = open(f"/proc/{int(epid)}/comm", encoding="utf-8", errors="replace").read().strip()[:40]
                    if lead_comm:
                        proc_name = lead_comm
                except (OSError, ValueError):
                    if eexe and eexe != "?":
                        base_ex = os.path.basename(eexe[:-10] if eexe.endswith(" (deleted)") else eexe)
                        if base_ex:
                            proc_name = base_ex[:40]
            elif (not epid) and eexe and eexe != "?" and not ecomm.startswith("["):
                base_ex = os.path.basename(eexe[:-10] if eexe.endswith(" (deleted)") else eexe)
                if base_ex:
                    proc_name = base_ex[:40]
            frem = f"[{dst_ip}]:{dport_s}" if ":" in dst_ip else f"{dst_ip}:{dport_s}"
            conns.append({
                "proto": eproto, "dir": "→ OUT", "lport": "ephm",
                "raddr": short_addr(frem), "full_remote": frem,
                "local": "eBPF", "rip": dst_ip, "rport": dport_s,
                "proc": proc_name, "pid": epid,
                "ebpf_exe": eexe, "ebpf_thread_comm": ecomm,
                "_from_ebpf": True,
                "sent": 0, "recv": 0, "key": f"ebpf-con:{eproto}:{frem}:{proc_name}",
            })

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
    local_policy = _pf.get_local_network_policy() if _pf else None
    app_cache: dict[tuple[str, str], dict | None] = {}
    corr_cache: dict[tuple[str, str], dict | None] = {}
    id_cache: dict[tuple[str, str], dict] = {}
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

        # Outbound LAN lateral-movement / pivot classification aligned with
        # host routes + root-owned /etc/dotfiles/trusted-lan.conf rules.
        proc_base = c["proc"].split()[0] if c["proc"] else c["proc"]
        rport_i = int(c["rport"]) if str(c["rport"]).isdigit() else 0
        local_eval = (
            _pf.evaluate_local_peer(c["rip"], c["proto"], rport_i, c["dir"], local_policy)
            if (_pf and (c["is_lan"] or not c["is_public"]))
            else None
        )
        c["local_eval"] = local_eval
        is_out_lan = c["dir"].startswith("→") and c["is_lan"] and rport_i not in (53, 67, 68, 123, 853)
        if c.get("_ebpf_blocked"):
            c["is_pivot_bad"] = True
            c["is_pivot_adm"] = False
            is_untrusted_lan_target = False
        elif local_eval is not None:
            is_rule_viol = bool(local_eval.get("rule_violation"))
            c["is_pivot_bad"] = bool(is_rule_viol and proc_base not in ADMIN_CLIENTS)
            c["is_pivot_adm"] = bool(is_rule_viol and proc_base in ADMIN_CLIENTS)
            is_untrusted_lan_target = bool(is_out_lan and not local_eval.get("trusted_rule") and not local_eval.get("vm_bridge"))
        else:
            c["is_pivot_bad"] = bool(is_out_lan and rport_i in PIVOT_PORTS and proc_base not in ADMIN_CLIENTS)
            c["is_pivot_adm"] = bool(is_out_lan and rport_i in PIVOT_PORTS and proc_base in ADMIN_CLIENTS)
            is_untrusted_lan_target = is_out_lan

        # Process-name vs. binary identity verification (catches `exec -a zen ...`,
        # `prctl(PR_SET_NAME, "zen")`, fake kernel threads, and binary mismatches).
        pid_s = c.get("pid")
        id_spoof = None
        if pid_s and _pf:
            ik = (str(pid_s), proc_base)
            if ik not in id_cache:
                id_cache[ik] = _pf.verify_process_identity(pid_s, proc_base, mounts)
            if not id_cache[ik].get("ok", True):
                id_spoof = id_cache[ik]
        c["id_spoof"] = id_spoof

        # Provenance-verified desktop app behavioral profiling & PID/exe correlation
        # (workstation mode only; server mode keeps 100% raw socket-by-socket visibility).
        # Blocks `/tmp/Discord` / `/tmp/zen` masquerades, `exec -a` spoofs, and
        # `ELECTRON_RUN_AS_NODE` / `LD_PRELOAD` hijacks — those break out in RED at bucket 0.
        app_info = None
        corr_info = None
        in_envelope = False
        anom_badge = None
        anom_reason = None
        if telemetry_mode == "workstation" and _pf:
            if pid_s:
                ck = (str(pid_s), proc_base)
                if ck not in corr_cache:
                    corr_cache[ck] = (
                        _pf.correlate_process_app(pid_s, proc_base, mounts)
                        if hasattr(_pf, "correlate_process_app") else None
                    )
                corr_info = corr_cache[ck]
                if corr_info and corr_info.get("app_info") is not None:
                    app_info = corr_info["app_info"]
                else:
                    if ck not in app_cache:
                        app_cache[ck] = _pf.classify_desktop_app_pid(pid_s, proc_base, mounts)
                    app_info = app_cache[ck]
            # Short-lived eBPF helper whose PID already exited before this 5s poll:
            # classify using root-captured `ebpf_exe` (same provenance rules).
            if (
                c.get("_from_ebpf")
                and app_info is None
                and corr_info is None
                and c.get("ebpf_exe")
                and (not pid_s or not os.path.exists(f"/proc/{pid_s}"))
                and hasattr(_pf, "classify_exited_ebpf_proc")
            ):
                app_info, corr_info = _pf.classify_exited_ebpf_proc(c["ebpf_exe"], proc_base, mounts)
            if app_info is not None:
                in_envelope, anom_badge, anom_reason = _pf.evaluate_app_conn(
                    app_info, c["proto"], c["dir"], c["rport"], c["is_public"], c["is_lan"],
                    rip=c["rip"], local_policy=local_policy, from_ebpf=bool(c.get("_from_ebpf")),
                )
        c["app_info"] = app_info
        c["corr_info"] = corr_info
        c["app_in_envelope"] = in_envelope and (id_spoof is None)
        c["app_anom_badge"] = anom_badge
        c["app_anom_reason"] = anom_reason
        stable_exe = ""
        if corr_info:
            stable_exe = str(corr_info.get("backing_exe") or corr_info.get("exe") or "")
        if not stable_exe and app_info:
            stable_exe = str(app_info.get("exe") or "")
        c["corr_exe"] = stable_exe
        c["corr_root_pid"] = corr_info.get("root_pid") if corr_info else (int(pid_s) if pid_s and str(pid_s).isdigit() else None)

        app_group = (
            str(app_info["app"])
            if (app_info and app_info.get("status") == "verified" and in_envelope and id_spoof is None)
            else None
        )
        b_name = (
            str(app_info["app"])
            if (app_info and app_info.get("status") == "verified" and app_info.get("category") == "browser" and id_spoof is None)
            else None
        )
        if app_group and c.get("_from_ebpf") and not c.get("_ebpf_blocked"):
            c["proc"] = app_group
        c["app_group"] = app_group
        c["app_group_key"] = (app_group, stable_exe) if app_group else None
        _corr_app_low = str(corr_info["app"]).lower() if corr_info else ""
        _exe_base_low = os.path.basename(stable_exe).lower() if stable_exe else ""
        _is_cli_or_interp = (
            _corr_app_low in NEVER_COLLAPSE_CLIS
            or _exe_base_low in NEVER_COLLAPSE_CLIS
            or proc_base.lower() in NEVER_COLLAPSE_CLIS
            or _exe_base_low.startswith("python3")
        )
        c["general_group_key"] = (
            (str(corr_info["app"]), stable_exe)
            if (
                telemetry_mode == "workstation"
                and app_group is None
                and app_info is None
                and corr_info is not None
                and corr_info.get("verified")
                and stable_exe
                and id_spoof is None
                and not _is_cli_or_interp
            )
            else None
        )
        c["browser_group"] = b_name

        # Zero-leak local IP/CIDR threat-intelligence check (Tier 1 C2/DROP/ET,
        # Tier 2 compromised/scanners, Tier 3 Tor exit on non-browser processes).
        # Any hit breaks out of workstation app folding immediately.
        ti_hit = c.get("ti_hit") if c.get("_ebpf_blocked") else None
        if _ti is not None and c["is_public"]:
            cand_ti = _ti.lookup_ip(c["rip"])
            if cand_ti is not None:
                if c.get("_ebpf_blocked"):
                    base_hit = dict(ti_hit) if isinstance(ti_hit, dict) else {
                        "badge": "[BLOCKED:eBPF!]", "tier": 1, "feed": "ebpf_lpm",
                        "matched": c["rip"],
                    }
                    base_hit["desc"] = f"Kernel eBPF dropped outbound {cand_ti.get('desc') or 'Tier-1 C2'}"
                    base_hit["feed"] = str(cand_ti.get("feed") or "ebpf_lpm")
                    base_hit["matched"] = str(cand_ti.get("matched") or c["rip"])
                    ti_hit = base_hit
                elif not (cand_ti.get("tier") == 3 and b_name is not None):
                    ti_hit = cand_ti
        c["ti_hit"] = ti_hit
        c["ti_tier"] = 1 if c.get("_ebpf_blocked") else (int(ti_hit["tier"]) if ti_hit else 0)
        c["ti_badge"] = "[BLOCKED:eBPF!]" if c.get("_ebpf_blocked") else (str(ti_hit["badge"]) if ti_hit else None)
        if ti_hit is not None or c.get("_ebpf_blocked"):
            app_group = None
            c["app_group"] = None
            c["app_group_key"] = None
            c["general_group_key"] = None

        is_std_web_browser = bool(
            b_name and str(c["rport"]) in ("80", "443")
            and not c.get("is_pivot_bad")
            and ti_hit is None
        )
        c["_std_web_browser"] = is_std_web_browser
        c["_std_app_conn"] = bool(
            app_group and not c.get("is_pivot_bad")
            and ti_hit is None
        )

        # Only track LAN sweep targets for non-envelope / untrusted sockets so
        # verified browsers visiting known local LAN web UIs (192.168.1.1, NAS,
        # Proxmox) do not self-trigger [SWEEP!], while pivot-port scans, unknown
        # off-subnet RFC1918 scans, and scripts still trigger [SWEEP!].
        if is_untrusted_lan_target and not c["_std_app_conn"] and proc_base and proc_base != "-":
            lt = prev_lan_targets.setdefault(proc_base, {})
            lt[c["rip"]] = now

        # Dest port stays constant across a beacon's repeated callbacks,
        # but the local source port is randomized on each new socket — so
        # we MUST key on rport+rip+proc and not on c["key"].
        triple = f"{c['rip']}|{c['rport']}|{c['proc']}"
        c["triple"] = triple
        if is_newly_appeared and not c["_std_app_conn"] and triple not in triples_logged_this_poll:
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
        c["is_beacon"] = bool((c["triple"] in beaconing) and not c.get("_std_app_conn"))
        pb = c["proc"].split()[0] if c["proc"] else c["proc"]
        c["is_lan_sweep"] = bool(
            c.get("is_lan") and pb in sweeping_procs and (c.get("is_pivot_bad") or not c.get("_std_app_conn"))
        )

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
            elif c.get("app_group") is None:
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
            (c["is_long"] and c["is_public"] and not c.get("_std_app_conn"))
            or c["is_beacon"] or c.get("is_bypass")
            or c.get("is_pivot_bad") or c.get("is_lan_sweep")
            or c.get("ti_tier") == 1
            or c.get("id_spoof") is not None
            or c.get("app_anom_badge") in ("[HIJACK!]", "[UNVERIFIED!]", "[FAKE!]", "[PIVOT!]")
        )
        new_conns_state[c["key"]] = [
            c["sent"], c["recv"], c["_first_seen"],
            c["proto"].lower(), "<" if c["dir"].startswith("←") else ">",
            c["lport"], c["raddr"], c.get("full_remote", c["raddr"]),
            c["proc"], was_alert, bool(c.get("app_group") or c.get("general_group_key")),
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
        o_is_folded_app = bool(old[10]) if len(old) >= 11 else (pb in COLLAPSE_PROCS)
        if telemetry_mode == "workstation" and o_is_folded_app and not o_alert:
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
        raw_r = str(full_r)
        if raw_r.startswith("[") and "]" in raw_r:
            rhost_raw = raw_r[1:].split("]", 1)[0]
        elif raw_r.count(":") == 1:
            rhost_raw = raw_r.rsplit(":", 1)[0]
        else:
            rhost_raw = raw_r
        rhost_q = _shlex.quote(rhost_raw)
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
                "mode": telemetry_mode,
                "summary": {"total": 0, "public": 0, "long": 0,
                            "new": 0, "beacon": 0, "bypass": 0,
                            "new_subnet": 0, "pivot": 0, "threat": 0,
                            "anomalies": 0, "app_normal": 0},
                "rows": [], "collapsed": [], "recent_closed": closed_json,
                "truncated": 0,
                "_header": "", "_row_lines": [], "_collapsed_lines": [],
                "_empty_line": "  no active connections"}

    # ── Summary header: total / public / long-lived counts ─────────────
    total    = len(conns)
    n_public = sum(1 for c in conns if c["is_public"])
    n_long   = sum(
        1 for c in conns
        if c["is_long"] and not (c.get("_std_app_conn") and not c.get("is_bypass"))
    )
    n_new    = sum(1 for c in conns if c["is_new"])
    n_beacon = sum(1 for c in conns if c["is_beacon"])
    n_bypass = sum(1 for c in conns if c.get("is_bypass"))
    n_newsub = sum(1 for c in conns if c.get("is_new_subnet"))
    n_pivot  = sum(1 for c in conns if c.get("is_pivot_bad") or c.get("is_lan_sweep"))
    n_threat = sum(1 for c in conns if c.get("ti_hit"))
    n_anom   = sum(1 for c in conns if c.get("app_anom_badge") and c.get("app_anom_badge") != "[LAN]")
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
    if n_threat:
        header += f"   ${{color5}}{n_threat}${{color}} threat!"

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
        if n_threat:
            t_t1 = [c for c in conns if c.get("ti_tier") == 1]
            tdetail = {"hits": [
                {"remote": c.get("full_remote", c["raddr"]), "proc": c["proc"],
                 "feed": (c.get("ti_hit") or {}).get("feed"),
                 "badge": c.get("ti_badge"), "tier": c.get("ti_tier")}
                for c in conns if c.get("ti_hit")][:20]}
            seclog.note(
                "netstat_threat_intel",
                "bad" if t_t1 else "warn",
                f"{n_threat} threat-intel IP hit(s) ({len(t_t1)} Tier-1 C2/DROP)",
                tdetail,
            )
        else:
            seclog.note("netstat_threat_intel", "ok", "no threat-intel hits")
        spoof_conns = [c for c in conns if c.get("id_spoof") or c.get("app_anom_badge") == "[FAKE!]"]
        if spoof_conns:
            sdetail = {"spoofed": [
                {"proc": c["proc"], "remote": c.get("full_remote", c["raddr"]),
                 "exe": (c.get("id_spoof") or c.get("app_info") or {}).get("exe", "?"),
                 "reason": (c.get("id_spoof") or {}).get("reason") or c.get("app_anom_reason")}
                for c in spoof_conns][:15]}
            seclog.note(
                "netstat_masquerade",
                "bad",
                f"{len(spoof_conns)} masquerading process connection(s) (comm/argv0 != exe)",
                sdetail,
            )
        else:
            seclog.note("netstat_masquerade", "ok", "no process masquerading on sockets")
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
        ab = c.get("app_anom_badge")
        tt = int(c.get("ti_tier", 0) or 0)
        if (
            c.get("is_pivot_bad") or c.get("is_lan_sweep") or c.get("id_spoof") is not None
            or ab in ("[HIJACK!]", "[UNVERIFIED!]", "[FAKE!]", "[PIVOT!]") or tt == 1
        ):
            bucket = 0
        elif c["is_long"]   and c["is_public"] and not c.get("_std_app_conn"):                                   bucket = 1
        elif (c["is_beacon"] and c["is_public"]) or (ab and ab not in ("[LAN]", "[LAN?]")) or tt == 2:           bucket = 2
        elif c.get("is_bypass"):                                                                                 bucket = 3
        elif c.get("is_pivot_adm") or ab in ("[LAN]", "[LAN?]") or tt == 3:                                      bucket = 4
        elif c["is_long"]:                                                                                       bucket = 5
        elif c["is_beacon"]:                                                                                     bucket = 6
        elif c["is_new"] or c.get("is_new_subnet"):                                                              bucket = 7
        else:                                                                                                    bucket = 8
        return (bucket, -c["age"])
    conns.sort(key=_sort_key)

    # Count clean sockets per general verified app so multi-socket apps (>= 2
    # sockets sharing canonical app name + verified exe path) collapse into one
    # correlated row in workstation mode while single-socket CLI tools stay inline.
    general_clean_counts: dict[tuple[str, str], int] = {}
    if telemetry_mode == "workstation":
        for c in conns:
            gk = c.get("general_group_key")
            if gk is None:
                continue
            if (
                c.get("is_pivot_bad") or c.get("is_lan_sweep") or c.get("is_beacon")
                or c.get("app_anom_badge") or c.get("ti_hit") or c.get("id_spoof") is not None
                or (c["is_long"] and c["is_public"])
            ):
                continue
            general_clean_counts[gk] = general_clean_counts.get(gk, 0) + 1

    individual: list[dict] = []
    collapsed:  dict[tuple[str, str], list[dict]] = {}
    for c in conns:
        a_key = c.get("app_group_key")
        g_key = c.get("general_group_key")
        is_std_app = bool(c.get("_std_app_conn"))
        hard_breakout = bool(
            c.get("is_pivot_bad") or c.get("is_lan_sweep")
            or c["is_beacon"] or c.get("app_anom_badge") or c.get("ti_hit")
            or c.get("id_spoof") is not None
        )
        if telemetry_mode == "workstation" and a_key and not hard_breakout and not (c["is_long"] and not is_std_app):
            collapsed.setdefault(a_key, []).append(c)
            c["_folded"] = True
        elif (
            telemetry_mode == "workstation"
            and g_key
            and general_clean_counts.get(g_key, 0) >= 2
            and not hard_breakout
            and not (c["is_long"] and c["is_public"])
        ):
            collapsed.setdefault(g_key, []).append(c)
            c["_folded"] = True
        else:
            individual.append(c)
            c["_folded"] = False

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

        ab = c.get("app_anom_badge")
        tt = int(c.get("ti_tier", 0) or 0)
        ids = c.get("id_spoof")
        if (
            c.get("is_lan_sweep") or c.get("is_pivot_bad") or ids is not None
            or ab in ("[HIJACK!]", "[UNVERIFIED!]", "[FAKE!]", "[PIVOT!]") or tt == 1
        ):
            marker, row_color = "⚠", "${color5}"
        elif c["is_long"] and c["is_public"] and not c.get("_std_app_conn"):
            marker, row_color = "⚠", "${color5}"
        elif tt in (2, 3):
            marker, row_color = "⚠", "${color3}"
        elif ab and ab not in ("[LAN]", "[LAN?]"):
            marker, row_color = "⚠", "${color3}"
        elif c.get("is_bypass"):
            marker, row_color = "⚡", "${color3}"
        elif c.get("is_pivot_adm") or ab in ("[LAN]", "[LAN?]"):
            marker, row_color = "⇄", "${color3}"
        elif c["is_long"]:
            marker, row_color = "∞", "${color3}"
        elif c["is_beacon"]:
            marker, row_color = "⏱", "${color3}"
        elif c["is_new"] or c.get("is_new_subnet"):
            marker, row_color = "★", "${color3}"
        else:
            marker, row_color = " ", ""    # inherit default (green) from caller

        proc_disp = f"[eBPF]{c['proc']}" if c.get("_from_ebpf") else c["proc"]
        if c.get("is_lan_sweep"):
            proc_disp = f"[SWEEP!]{proc_disp}"
        elif c.get("is_pivot_bad") or ab == "[PIVOT!]":
            proc_disp = f"[PIVOT!]{proc_disp}"
        elif ids is not None:
            actual_b = ids.get("actual_base") or "?"
            badge_s = ids.get("badge") or "[SPOOF!]"
            if actual_b.lower() != proc_disp.lower():
                proc_disp = f"{badge_s}{proc_disp}←{actual_b}"
            else:
                proc_disp = f"{badge_s}{proc_disp}"
        elif ab in ("[HIJACK!]", "[UNVERIFIED!]", "[FAKE!]"):
            actual_b = (c.get("app_info") or {}).get("actual_exe") or ""
            if ab == "[FAKE!]" and actual_b and actual_b.lower() != proc_disp.lower():
                proc_disp = f"{ab}{proc_disp}←{actual_b}"
            else:
                proc_disp = f"{ab}{proc_disp}"
        elif c.get("ti_badge"):
            if not proc_disp.startswith(str(c["ti_badge"])):
                proc_disp = f"{c['ti_badge']}{proc_disp}"
        elif ab and ab not in ("[LAN]", "[LAN?]"):
            proc_disp = f"{ab}{proc_disp}"
        elif c.get("is_bypass"):
            proc_disp = f"[BYP]{proc_disp}"
        elif c.get("is_pivot_adm") or ab in ("[LAN]", "[LAN?]"):
            proc_disp = f"{ab or '[LAN]'}{proc_disp}"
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
            ep_tag = (
                _pf.classify_remote_endpoint(c["rip"])
                if (_pf and hasattr(_pf, "classify_remote_endpoint"))
                else None
            )
            extra_l = [
                f"sock: {c.get('local', ':' + str(c['lport']))} {c['dir'].strip()} {c.get('full_remote', c['raddr'])}  (tot ↑{fmt_bytes(c['sent'])} ↓{fmt_bytes(c['recv'])})"
            ]
            if ep_tag:
                extra_l.append(f"org:     {ep_tag} (passive CIDR/hosts, 0 packets)")
            if c.get("ebpf_thread_comm") and c["ebpf_thread_comm"] != c["proc"]:
                extra_l.append(f"thread:  {c['ebpf_thread_comm']}")
            if c.get("ebpf_exe") and c["ebpf_exe"] != "?":
                extra_l.append(f"ebpf_exe:{c['ebpf_exe']}")
            if c.get("ti_hit"):
                th = c["ti_hit"]
                extra_l.append(f"threat:  {th['badge']} {th['desc']} (matched {th['matched']})")
            if c.get("id_spoof"):
                extra_l.append(f"spoof:   {c['id_spoof'].get('reason')}")
            if c.get("app_anom_reason"):
                extra_l.append(f"anomaly: {c['app_anom_reason']}")
            meta = _pf.describe_pid(pid_val, pf_cache) if (_pf and pid_val) else {}
            detail_s = _pf.format_detail(meta, extra_l) if _pf else "\n".join(extra_l)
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

    # One inspectable summary row per verified desktop app (workstation mode).
    # Shows connection count, unique hosts, protocol/port profile, normality
    # verdict, aggregate bandwidth, and click-to-expand live socket list.
    import shlex as _shlex2
    shown_individual = min(len(individual), MAX_SHOW_JSON)
    budget_used = shown_individual
    conky_budget_used = conky_used
    collapsed_rows: list[dict] = []
    collapsed_lines: list[str] = []
    shown_collapsed_conns = 0

    def _group_sort_key(item: tuple[tuple[str, str], list[dict]]) -> tuple[float, int, str, str]:
        (g_name, g_exe), g_list = item
        bw = 0.0
        for gc in g_list:
            old_g = prev.get(gc["key"])
            if old_g:
                bw += (max(0, gc["sent"] - old_g[0]) + max(0, gc["recv"] - old_g[1])) / dt
        return (-bw, -len(g_list), g_name, g_exe)

    for (proc_base, group_exe), clist in sorted(collapsed.items(), key=_group_sort_key):
        json_full  = budget_used >= MAX_SHOW_JSON
        conky_full = conky_budget_used >= MAX_SHOW
        if json_full and conky_full:
            break
        n     = len(clist)
        n_pub = sum(1 for c in clist if c["is_public"])
        n_loc = n - n_pub
        n_new = sum(1 for c in clist if c["is_new"])
        n_byp = sum(1 for c in clist if c.get("is_bypass"))
        n_hosts = len({c["rip"] for c in clist})
        ai0 = clist[0].get("app_info") or {}
        cat = str(ai0.get("category") or "app")
        profile_lbl = str(ai0.get("profile_label") or "correlated")
        exe_p = str(group_exe or ai0.get("exe") or "?")
        prov = str(ai0.get("provenance") or "system")

        pid_set = sorted({int(c["pid"]) for c in clist if c.get("pid") and str(c["pid"]).isdigit()})
        root_pids = sorted({int(c["corr_root_pid"]) for c in clist if c.get("corr_root_pid")})
        root_pid = root_pids[0] if root_pids else (pid_set[0] if pid_set else None)
        n_pids = len(pid_set) if pid_set else (1 if root_pid else 0)

        up_tot = dn_tot = 0.0
        scored_members: list[tuple[float, float, dict, float, float]] = []
        for c in clist:
            old = prev.get(c["key"])
            u_r = max(0, c["sent"] - old[0]) / dt if old else 0.0
            d_r = max(0, c["recv"] - old[1]) / dt if old else 0.0
            up_tot += u_r
            dn_tot += d_r
            scored_members.append((u_r + d_r, c["age"], c, u_r, d_r))
        scored_members.sort(key=lambda t: (-t[0], -t[1]))

        scope_str = (
            f"{n_pub} public + {n_loc} local" if (n_pub and n_loc)
            else (f"{n_loc} local" if n_loc else f"{n_pub} public")
        )
        verdict_str = "verified · ⚡bypass" if n_byp else ("user-bundle" if prov == "user-bundle" else "verified")
        group_sev = "warn" if n_byp else "ok"
        pid_summary = (
            f"root={root_pid} · active={','.join(str(p) for p in pid_set[:8])}"
            + (f" (+{len(pid_set) - 8})" if len(pid_set) > 8 else "")
            if root_pid else "n/a"
        )
        detail_lines = [
            f"verdict: ✓ {verdict_str.upper()} {proc_base} ({cat}) — real binary, clean runtime, {profile_lbl}",
            f"pids:    {pid_summary}",
            f"exe:     {exe_p}",
            f"traffic: {n} socket(s) ({scope_str}) across {n_hosts} host(s)  (↑{fmt_rate(up_tot)} ↓{fmt_rate(dn_tot)})",
        ]
        for _bw, _ag, mc, u_r, d_r in scored_members[:24]:
            frem = re.sub(r"^::ffff:", "", str(mc.get("full_remote", mc["raddr"])))
            loc_tag = ""
            if not mc["is_public"]:
                lk = (mc.get("local_eval") or {}).get("kind") or "local"
                loc_tag = f" [{lk}]"
            elif _pf and hasattr(_pf, "classify_remote_endpoint"):
                org = _pf.classify_remote_endpoint(mc["rip"])
                if org:
                    loc_tag = f" [{org}]"
            pid_tag = f" [pid={mc['pid']}]" if mc.get("pid") else ""
            d_arrow = "←" if mc["dir"].startswith("←") else "→"
            detail_lines.append(
                f"  • {mc['proto'].lower():<3} {d_arrow} :{str(mc['lport']):<5} {frem:<24} "
                f"↑{fmt_rate(u_r):<8} ↓{fmt_rate(d_r):<8} {fmt_age(mc['age'])}{loc_tag}{pid_tag}"
            )
        if n > 24:
            detail_lines.append(f"  … +{n - 24} more correlated {profile_lbl} socket(s)")
        detail_str = "\n".join(detail_lines)
        cmd_str = f"ss -tunap | grep -F {_shlex2.quote(str(clist[0]['proc']))}"

        _c_esc2 = _pf.conky_escape if (_pf and hasattr(_pf, "conky_escape")) else (lambda v: str(v).replace("\r", " ").replace("\n", " ").replace("$", "$$").replace("#", "\\#"))
        loc_part = f"  {n_loc}loc" if n_loc else ""
        pid_part = f"  {n_pids}pids" if n_pids > 1 else (f"  pid:{root_pid}" if root_pid else "")
        line = (
            f"  ✓ [{_c_esc2(proc_base)} ×{n}{pid_part}  {n_hosts}h{loc_part}  {_c_esc2(profile_lbl)}  {_c_esc2(verdict_str)}"
            f"  ↑{fmt_rate(up_tot)} ↓{fmt_rate(dn_tot)}]"
        )
        if not conky_full:
            collapsed_lines.append(line)
            conky_budget_used += 1
        if not json_full:
            collapsed_rows.append({
                "proc": proc_base,
                "root_pid": root_pid,
                "pids": n_pids,
                "pid_list": pid_set[:16],
                "count": n,
                "public": n_pub,
                "local": n_loc,
                "new": n_new,
                "hosts": n_hosts,
                "category": cat,
                "profile": profile_lbl,
                "verdict": verdict_str,
                "sev": group_sev,
                "exe": exe_p,
                "up_human": fmt_rate(up_tot),
                "down_human": fmt_rate(dn_tot),
                "detail": detail_str,
                "cmd": cmd_str,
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
        "mode": telemetry_mode,
        "summary": {"total": total, "public": n_public, "long": n_long,
                    "new": n_new, "beacon": n_beacon, "bypass": n_bypass,
                    "new_subnet": n_newsub, "pivot": n_pivot, "threat": n_threat,
                    "anomalies": n_anom, "app_normal": shown_collapsed_conns},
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

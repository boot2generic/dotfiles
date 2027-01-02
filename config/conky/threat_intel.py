#!/usr/bin/env python3
"""
threat_intel.py — Zero-leak, locally cached IP/CIDR Threat-Intelligence engine.

Downloads curated open threat feeds periodically over HTTPS TLS 1.2+ into a
pre-compiled local lookup index (`/var/lib/dotfiles/threat-intel/index.json`,
root-owned 0644; or `~/.local/state/dotfiles/threat-intel/index.json` fallback
for unhardened/--no-sudo installs) so `netstat.py`, `inbound_data.py`, and
`health.py` match live IPs 100% locally in <6 ms with zero external API queries.

Confidence tiers:
  • Tier 1 (sev="bad", RED, breaks out of app folding + OSD alert):
      - local      local-deny.conf         [TI:IOC!]
      - feodo      abuse.ch Feodo C2       [TI:C2!]
      - drop       Spamhaus DROP/DROPv6    [TI:DROP!]
      - et_block   Emerging Threats Block  [TI:ET!]
  • Tier 2 (sev="warn", YELLOW, breaks out of app folding + RECENT ALERTS):
      - et_comp    ET Compromised IPs      [TI:COMP]
      - cins       CINS Army Badguys       [TI:CINS]
      - blocklist_de Blocklist.de 48h      [TI:SCAN]
  • Tier 3 (sev="warn", context tag — inbound probes & non-browser outbound):
      - tor_exit   Tor Bulk Exit List      [TI:TOR]
"""
from __future__ import annotations

import bisect
import concurrent.futures
import ipaddress
import json
import os
import socket
import ssl
import stat
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

sys.dont_write_bytecode = True
sys.pycache_prefix = "/dev/null/no-pyc"
_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

SYSTEM_DIR = "/var/lib/dotfiles/threat-intel"
SYSTEM_INDEX = f"{SYSTEM_DIR}/index.json"
SYSTEM_TIER1_EBPF = f"{SYSTEM_DIR}/tier1-ebpf.conf"
SYSTEM_DENY = f"{SYSTEM_DIR}/local-deny.conf"
SYSTEM_ALLOW = f"{SYSTEM_DIR}/local-allow.conf"

MAX_FEED_BYTES = 8 * 1024 * 1024
FETCH_TIMEOUT = 12.0
STALE_SECONDS = 48 * 3600

# Ordered highest-priority first; index in TAG_META is the integer tag_id.
TAG_META: list[tuple[str, int, str, str, str]] = [
    ("local",        1, "[TI:IOC!]",  "bad",  "Local custom threat IOC denylist"),
    ("feodo",        1, "[TI:C2!]",   "bad",  "abuse.ch Feodo Tracker active botnet/C2 server"),
    ("drop",         1, "[TI:DROP!]", "bad",  "Spamhaus DROP hijacked/cybercrime netblock"),
    ("et_block",     1, "[TI:ET!]",   "bad",  "Emerging Threats active malware/attacker blocklist"),
    ("et_comp",      2, "[TI:COMP]",  "warn", "Emerging Threats known compromised host"),
    ("cins",         2, "[TI:CINS]",  "warn", "CINS Army active malicious scanner/host"),
    ("blocklist_de", 2, "[TI:SCAN]",  "warn", "Blocklist.de 48h active brute-force/scanner IP"),
    ("tor_exit",     3, "[TI:TOR]",   "warn", "Active Tor exit relay"),
]
_TAG_ID_BY_KEY: dict[str, int] = {row[0]: idx for idx, row in enumerate(TAG_META)}

REMOTE_FEEDS: list[tuple[str, str, str]] = [
    ("feodo",        "feodo",        "https://feodotracker.abuse.ch/downloads/ipblocklist.txt"),
    ("drop_v4",      "drop",         "https://www.spamhaus.org/drop/drop.txt"),
    ("drop_v6",      "drop",         "https://www.spamhaus.org/drop/dropv6.txt"),
    ("et_block",     "et_block",     "https://rules.emergingthreats.net/fwrules/emerging-Block-IPs.txt"),
    ("et_comp",      "et_comp",      "https://rules.emergingthreats.net/blockrules/compromised-ips.txt"),
    ("cins",         "cins",         "https://cinsscore.com/list/ci-badguys.txt"),
    ("blocklist_de", "blocklist_de", "https://lists.blocklist.de/lists/all.txt"),
    ("tor_exit",     "tor_exit",     "https://check.torproject.org/torbulkexitlist"),
]

# Critical public DNS resolvers that must never be flagged by upstream feed poisoning.
_PROTECTED_CORE_IPS: tuple[str, ...] = (
    "1.1.1.1", "1.0.0.1",
    "9.9.9.9", "149.112.112.112",
    "8.8.8.8", "8.8.4.4",
    "2606:4700:4700::1111", "2606:4700:4700::1001",
    "2620:fe::fe", "2620:fe::9",
    "2001:4860:4860::8888", "2001:4860:4860::8844",
)

_REMOTE_FORBIDDEN_V4 = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
)
_REMOTE_FORBIDDEN_V6 = (
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
    ipaddress.ip_network("2001:db8::/32"),
)

_INDEX_CACHE: tuple[str, int, int, dict] | None = None


def _user_threat_dir() -> str:
    xdg = os.environ.get("XDG_STATE_HOME", "").strip()
    base = xdg if xdg else os.path.join(os.path.expanduser("~"), ".local", "state")
    return os.path.join(base, "dotfiles", "threat-intel")


def _v6_hex(addr_int: int) -> str:
    return f"{addr_int:032x}"


def _strip_ip(raw: str) -> str:
    s = (raw or "").strip()
    if s.startswith("::ffff:"):
        s = s[7:]
    if s.startswith("[") and s.endswith("]"):
        s = s[1:-1]
    if "%" in s:
        s = s.split("%", 1)[0]
    return s


def validate_network(
    net: ipaddress.IPv4Network | ipaddress.IPv6Network,
    *,
    allow_doc: bool = False,
) -> bool:
    """Anti-poisoning filter rejecting overbroad, loopback, RFC1918, multicast,
    link-local, or (for remote feeds) RFC 5737 documentation ranges."""
    if net.version == 4:
        if net.prefixlen < 8:
            return False
        if net.is_loopback or net.is_link_local or net.is_multicast or net.is_unspecified:
            return False
        if not allow_doc:
            if any(net.overlaps(bad) for bad in _REMOTE_FORBIDDEN_V4):
                return False
        else:
            # Local custom IOCs allow RFC 5737 doc ranges for testing, still block RFC1918/CGNAT/loopback
            for bad in (
                ipaddress.ip_network("0.0.0.0/8"),
                ipaddress.ip_network("10.0.0.0/8"),
                ipaddress.ip_network("100.64.0.0/10"),
                ipaddress.ip_network("127.0.0.0/8"),
                ipaddress.ip_network("169.254.0.0/16"),
                ipaddress.ip_network("172.16.0.0/12"),
                ipaddress.ip_network("192.168.0.0/16"),
                ipaddress.ip_network("224.0.0.0/4"),
            ):
                if net.overlaps(bad):
                    return False
        return True

    if net.prefixlen < 19:
        return False
    if net.is_loopback or net.is_link_local or net.is_multicast or net.is_unspecified:
        return False
    if not allow_doc:
        if any(net.overlaps(bad) for bad in _REMOTE_FORBIDDEN_V6):
            return False
    else:
        for bad in (
            ipaddress.ip_network("::/128"),
            ipaddress.ip_network("::1/128"),
            ipaddress.ip_network("fc00::/7"),
            ipaddress.ip_network("fe80::/10"),
            ipaddress.ip_network("ff00::/8"),
        ):
            if net.overlaps(bad):
                return False
    return True


def parse_feed_text(
    text: str,
    *,
    allow_doc: bool = False,
) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """Parse plain-text IP/CIDR lines safely (ignores `#` and `;` comments)."""
    nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for raw_ln in text.splitlines():
        ln = raw_ln.split("#", 1)[0].split(";", 1)[0].strip()
        if not ln:
            continue
        tok = ln.split()[0].strip()
        if not tok:
            continue
        try:
            net = ipaddress.ip_network(tok, strict=False)
        except ValueError:
            continue
        if validate_network(net, allow_doc=allow_doc):
            nets.append(net)
    return nets


class _HTTPSOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not str(newurl).lower().startswith("https://"):
            raise urllib.error.URLError(f"refused non-HTTPS redirect: {newurl}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _fetch_https_text(url: str) -> str:
    if not url.lower().startswith("https://"):
        raise ValueError("only https:// URLs are permitted")
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ctx),
        _HTTPSOnlyRedirectHandler(),
    )
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "dotfiles-threat-intel/1.0 (+https://debian.org)"},
    )
    with opener.open(req, timeout=FETCH_TIMEOUT) as resp:
        raw = resp.read(MAX_FEED_BYTES + 1)
        if len(raw) > MAX_FEED_BYTES:
            raise ValueError(f"feed exceeded {MAX_FEED_BYTES} byte safety cap")
        return raw.decode("utf-8", errors="replace")


def _coalesce_priority_intervals(
    intervals: list[tuple[int, int, int, str]],
) -> tuple[list[int], list[int], list[int], list[str]]:
    """Convert potentially overlapping `(start, end, tag_id, cidr)` ranges into
    strictly non-overlapping sorted parallel arrays, preserving the highest-
    priority (smallest `tag_id`) tag on every overlap."""
    if not intervals:
        return [], [], [], []
    # Process highest-priority (smallest tag_id) first, widest range first
    ordered = sorted(intervals, key=lambda x: (x[2], x[0], -x[1]))
    # Maintain sorted disjoint list: (start, end, tag_id, cidr)
    starts: list[int] = []
    disjoint: list[tuple[int, int, int, str]] = []

    for s, e, tid, cidr in ordered:
        # Subtract any already-claimed higher-priority intervals intersecting [s, e]
        idx = max(0, bisect.bisect_right(starts, s) - 1)
        cur_s = s
        new_pieces: list[tuple[int, int, int, str]] = []
        n_d = len(disjoint)
        while idx < n_d and cur_s <= e:
            ds, de, _dt, _dc = disjoint[idx]
            if de < cur_s:
                idx += 1
                continue
            if ds > e:
                break
            if ds > cur_s:
                new_pieces.append((cur_s, ds - 1, tid, cidr))
            cur_s = de + 1
            idx += 1
        if cur_s <= e:
            new_pieces.append((cur_s, e, tid, cidr))
        for ps, pe, pt, pc in new_pieces:
            ins = bisect.bisect_left(starts, ps)
            starts.insert(ins, ps)
            disjoint.insert(ins, (ps, pe, pt, pc))

    out_s = [x[0] for x in disjoint]
    out_e = [x[1] for x in disjoint]
    out_t = [x[2] for x in disjoint]
    out_c = [x[3] for x in disjoint]
    return out_s, out_e, out_t, out_c


def _coalesce_simple_ranges(ranges: list[tuple[int, int]]) -> tuple[list[int], list[int]]:
    if not ranges:
        return [], []
    ranges.sort()
    ms: list[int] = [ranges[0][0]]
    me: list[int] = [ranges[0][1]]
    for s, e in ranges[1:]:
        if s <= me[-1] + 1:
            if e > me[-1]:
                me[-1] = e
        else:
            ms.append(s)
            me.append(e)
    return ms, me


def _read_optional_conf(path: str | None) -> str:
    if not path or not os.path.isfile(path) or os.path.islink(path):
        return ""
    try:
        return Path(path).read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""


def compile_index_dict(
    feed_nets: dict[str, list[ipaddress.IPv4Network | ipaddress.IPv6Network]],
    allow_nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] | None = None,
    *,
    feeds_ok: int = 0,
    feeds_total: int = 0,
    now: float | None = None,
) -> dict:
    """Compile validated feed networks + allowlist exclusions into the fast
    lookup JSON schema."""
    ts = time.time() if now is None else float(now)

    allow_exact: set[str] = set(_PROTECTED_CORE_IPS)
    allow_v4_raw: list[tuple[int, int]] = []
    allow_v6_raw: list[tuple[int, int]] = []
    for net in (allow_nets or []):
        if (net.version == 4 and net.prefixlen == 32) or (net.version == 6 and net.prefixlen == 128):
            allow_exact.add(str(net.network_address))
        elif net.version == 4:
            allow_v4_raw.append((int(net.network_address), int(net.broadcast_address)))
        else:
            allow_v6_raw.append((int(net.network_address), int(net.broadcast_address)))

    av4_s, av4_e = _coalesce_simple_ranges(allow_v4_raw)
    av6_s_i, av6_e_i = _coalesce_simple_ranges(allow_v6_raw)
    av6_s = [_v6_hex(x) for x in av6_s_i]
    av6_e = [_v6_hex(x) for x in av6_e_i]

    exact: dict[str, int] = {}
    v4_cidrs: list[tuple[int, int, int, str]] = []
    v6_cidrs: list[tuple[int, int, int, str]] = []
    per_feed_counts: dict[str, int] = {}

    for feed_key, nets in feed_nets.items():
        tid = _TAG_ID_BY_KEY.get(feed_key)
        if tid is None:
            continue
        per_feed_counts[feed_key] = per_feed_counts.get(feed_key, 0) + len(nets)
        for net in nets:
            if (net.version == 4 and net.prefixlen == 32) or (net.version == 6 and net.prefixlen == 128):
                ip_s = str(net.network_address)
                if ip_s in allow_exact:
                    continue
                prev_tid = exact.get(ip_s)
                if prev_tid is None or tid < prev_tid:
                    exact[ip_s] = tid
            elif net.version == 4:
                v4_cidrs.append((int(net.network_address), int(net.broadcast_address), tid, str(net)))
            else:
                v6_cidrs.append((int(net.network_address), int(net.broadcast_address), tid, str(net)))

    v4_s, v4_e, v4_t, v4_c = _coalesce_priority_intervals(v4_cidrs)
    v6_s_i, v6_e_i, v6_t, v6_c = _coalesce_priority_intervals(v6_cidrs)
    v6_s = [_v6_hex(x) for x in v6_s_i]
    v6_e = [_v6_hex(x) for x in v6_e_i]

    return {
        "version": 1,
        "meta": {
            "updated_at": ts,
            "feeds_ok": feeds_ok,
            "feeds_total": feeds_total,
            "per_feed_counts": per_feed_counts,
            "exact_count": len(exact),
            "cidr_count": len(v4_s) + len(v6_s),
        },
        "tags": [list(row) for row in TAG_META],
        "allow_exact": sorted(allow_exact),
        "allow_v4_starts": av4_s,
        "allow_v4_ends": av4_e,
        "allow_v6_starts": av6_s,
        "allow_v6_ends": av6_e,
        "exact": exact,
        "v4_starts": v4_s,
        "v4_ends": v4_e,
        "v4_tags": v4_t,
        "v4_cidrs": v4_c,
        "v6_starts": v6_s,
        "v6_ends": v6_e,
        "v6_tags": v6_t,
        "v6_cidrs": v6_c,
    }


def _subtract_int_ranges(
    intervals: list[tuple[int, int]],
    exclusions: list[tuple[int, int]],
) -> list[tuple[int, int]]:
    """Subtract sorted exclusion ranges from `[s, e]` intervals."""
    if not intervals or not exclusions:
        return list(intervals)
    out: list[tuple[int, int]] = []
    for s, e in intervals:
        cur = s
        for xs, xe in exclusions:
            if xe < cur:
                continue
            if xs > e:
                break
            if xs > cur:
                out.append((cur, xs - 1))
            cur = max(cur, xe + 1)
            if cur > e:
                break
        if cur <= e:
            out.append((cur, e))
    return out


def compile_tier1_ebpf_lines(doc: dict) -> list[str]:
    """Emit pre-subtracted Tier-1 IPv4/IPv6 CIDRs for fast kernel eBPF LPM loading."""
    tags = doc.get("tags") or []
    tier1_ids = {idx for idx, row in enumerate(tags) if len(row) >= 2 and int(row[1]) == 1}
    if not tier1_ids:
        return []

    allow_v4 = list(zip(doc.get("allow_v4_starts") or [], doc.get("allow_v4_ends") or []))
    allow_v6 = [
        (int(s, 16), int(e, 16))
        for s, e in zip(doc.get("allow_v6_starts") or [], doc.get("allow_v6_ends") or [])
    ]
    for ip_s in (doc.get("allow_exact") or []):
        try:
            ip_o = ipaddress.ip_address(ip_s)
        except ValueError:
            continue
        iv = int(ip_o)
        if ip_o.version == 4:
            allow_v4.append((iv, iv))
        else:
            allow_v6.append((iv, iv))
    av4_s, av4_e = _coalesce_simple_ranges(allow_v4)
    av6_s, av6_e = _coalesce_simple_ranges(allow_v6)
    ex_v4 = list(zip(av4_s, av4_e))
    ex_v6 = list(zip(av6_s, av6_e))

    raw_v4: list[tuple[int, int]] = []
    raw_v6: list[tuple[int, int]] = []
    for ip_s, tid in (doc.get("exact") or {}).items():
        if tid not in tier1_ids:
            continue
        try:
            ip_o = ipaddress.ip_address(ip_s)
        except ValueError:
            continue
        iv = int(ip_o)
        if ip_o.version == 4:
            raw_v4.append((iv, iv))
        else:
            raw_v6.append((iv, iv))

    for s, e, tid in zip(doc.get("v4_starts") or [], doc.get("v4_ends") or [], doc.get("v4_tags") or []):
        if tid in tier1_ids:
            raw_v4.append((int(s), int(e)))
    for s_h, e_h, tid in zip(doc.get("v6_starts") or [], doc.get("v6_ends") or [], doc.get("v6_tags") or []):
        if tid in tier1_ids:
            raw_v6.append((int(s_h, 16), int(e_h, 16)))

    mv4_s, mv4_e = _coalesce_simple_ranges(raw_v4)
    mv6_s, mv6_e = _coalesce_simple_ranges(raw_v6)
    net_v4 = _subtract_int_ranges(list(zip(mv4_s, mv4_e)), ex_v4)
    net_v6 = _subtract_int_ranges(list(zip(mv6_s, mv6_e)), ex_v6)

    cidrs: list[str] = []
    for s, e in net_v4:
        for net in ipaddress.summarize_address_range(ipaddress.IPv4Address(s), ipaddress.IPv4Address(e)):
            cidrs.append(str(net))
    for s, e in net_v6:
        for net in ipaddress.summarize_address_range(ipaddress.IPv6Address(s), ipaddress.IPv6Address(e)):
            cidrs.append(str(net))
    return cidrs


def _atomic_write_text(path: str, payload: str, mode: int = 0o644) -> None:
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, mode=0o755 if mode == 0o644 else 0o700, exist_ok=True)
    tmp = f"{path}.tmp.{os.getpid()}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(tmp, flags, mode)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(payload)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass


def _atomic_write_json(path: str, doc: dict, mode: int = 0o644) -> None:
    _atomic_write_text(path, json.dumps(doc, separators=(",", ":")), mode=mode)


def _has_https_egress_connectivity(timeout: float = 2.5) -> bool:
    """Fast TCP:443 preflight across 3 distinct feed hosts so air-gapped or
    offline hosts return in <= 2.5s instead of hanging across 8 HTTPS retries."""
    probe_hosts = (
        "feodotracker.abuse.ch",
        "www.spamhaus.org",
        "rules.emergingthreats.net",
    )

    def _probe(host: str) -> bool:
        try:
            with socket.create_connection((host, 443), timeout=timeout):
                return True
        except OSError:
            return False

    with concurrent.futures.ThreadPoolExecutor(max_workers=len(probe_hosts)) as pool:
        futs = [pool.submit(_probe, h) for h in probe_hosts]
        for fut in concurrent.futures.as_completed(futs):
            try:
                if fut.result():
                    return True
            except Exception:
                continue
    return False


def build_and_write_index(
    dest_dir: str,
    *,
    local_deny_path: str | None = None,
    local_allow_path: str | None = None,
    mode: int = 0o644,
    quiet: bool = False,
    skip_remote: bool = False,
) -> tuple[bool, dict]:
    """Fetch all remote HTTPS threat feeds concurrently, merge local custom
    deny/allow lists, and atomically write `<dest_dir>/index.json`."""
    feed_nets: dict[str, list[ipaddress.IPv4Network | ipaddress.IPv6Network]] = {}
    feeds_ok = 0
    feeds_total = len(REMOTE_FEEDS)

    local_deny_nets = parse_feed_text(_read_optional_conf(local_deny_path), allow_doc=True)
    if local_deny_nets:
        feed_nets["local"] = local_deny_nets

    allow_nets = parse_feed_text(_read_optional_conf(local_allow_path), allow_doc=True)

    if not skip_remote and _has_https_egress_connectivity():
        def _worker(item: tuple[str, str, str]) -> tuple[str, str, list | None, str]:
            fname, fkey, url = item
            try:
                txt = _fetch_https_text(url)
                nets = parse_feed_text(txt, allow_doc=False)
                return fname, fkey, nets, ""
            except Exception as exc:
                return fname, fkey, None, str(exc)

        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            for fname, fkey, nets, err in pool.map(_worker, REMOTE_FEEDS):
                if nets is not None:
                    feeds_ok += 1
                    feed_nets.setdefault(fkey, []).extend(nets)
                    if not quiet:
                        print(f"[ok] {fname:<14} {len(nets):>6} entries")
                else:
                    if not quiet:
                        print(f"[!]  {fname:<14} fetch failed: {err[:100]}", file=sys.stderr)

    idx_path = os.path.join(dest_dir, "index.json")
    if not skip_remote and feeds_ok == 0 and not local_deny_nets and os.path.isfile(idx_path):
        if not quiet:
            print("[!] all remote feeds failed — preserving existing index.json", file=sys.stderr)
        return False, {}

    doc = compile_index_dict(
        feed_nets, allow_nets, feeds_ok=feeds_ok, feeds_total=feeds_total,
    )
    _atomic_write_json(idx_path, doc, mode=mode)
    tier1_lines = compile_tier1_ebpf_lines(doc)
    tier1_path = os.path.join(dest_dir, "tier1-ebpf.conf")
    tier1_body = (
        "# Auto-generated pre-subtracted Tier-1 CIDRs for dotfiles-ebpf-guard\n"
        + ("\n".join(tier1_lines) + "\n" if tier1_lines else "")
    )
    _atomic_write_text(tier1_path, tier1_body, mode=mode)
    if not quiet:
        m = doc["meta"]
        print(
            f"[ok] compiled {idx_path}: {m['exact_count']} IPs + {m['cidr_count']} CIDRs "
            f"({m['feeds_ok']}/{m['feeds_total']} remote feeds)"
        )
    return True, doc


def _is_trusted_root_file(path: str) -> bool:
    try:
        st = os.lstat(path)
        return stat.S_ISREG(st.st_mode) and st.st_uid == 0 and (st.st_mode & 0o022) == 0
    except OSError:
        return False


def _resolve_index_path(explicit_path: str | None = None) -> str | None:
    if explicit_path:
        return explicit_path if os.path.isfile(explicit_path) else None

    in_test_isolation = bool(os.environ.get("DOTFILES_PERSIST_DIR", "").strip())
    root_ready = _is_trusted_root_file(SYSTEM_INDEX)
    hardened_lock = (not in_test_isolation) and root_ready and os.path.exists("/etc/dotfiles-hardened")

    env_idx = os.environ.get("DOTFILES_THREAT_INDEX", "").strip()
    if env_idx and not hardened_lock:
        return env_idx if os.path.isfile(env_idx) else None

    if root_ready:
        return SYSTEM_INDEX

    user_idx = os.path.join(_user_threat_dir(), "index.json")
    try:
        st = os.lstat(user_idx)
        if stat.S_ISREG(st.st_mode) and st.st_uid == os.getuid():
            return user_idx
    except OSError:
        pass
    return None


def _load_index(explicit_path: str | None = None) -> tuple[str | None, dict | None]:
    global _INDEX_CACHE
    path = _resolve_index_path(explicit_path)
    if not path:
        return None, None
    try:
        st = os.stat(path)
        if (
            _INDEX_CACHE is not None
            and _INDEX_CACHE[0] == path
            and _INDEX_CACHE[1] == st.st_mtime_ns
            and _INDEX_CACHE[2] == st.st_size
        ):
            return path, _INDEX_CACHE[3]
        raw = Path(path).read_text(encoding="utf-8")
        doc = json.loads(raw)
        if not isinstance(doc, dict) or doc.get("version") != 1:
            return path, None
        # Convert allow_exact list once into a set for O(1) lookup
        doc["_allow_exact_set"] = set(doc.get("allow_exact") or ())
        _INDEX_CACHE = (path, st.st_mtime_ns, st.st_size, doc)
        return path, doc
    except (OSError, ValueError):
        return path, None


def _in_ranges_int(val: int, starts: list[int], ends: list[int]) -> int:
    if not starts:
        return -1
    idx = bisect.bisect_right(starts, val) - 1
    if idx >= 0 and val <= ends[idx]:
        return idx
    return -1


def _in_ranges_str(val: str, starts: list[str], ends: list[str]) -> int:
    if not starts:
        return -1
    idx = bisect.bisect_right(starts, val) - 1
    if idx >= 0 and val <= ends[idx]:
        return idx
    return -1


def lookup_ip(addr: str, index_path: str | None = None) -> dict | None:
    """Match an IPv4 or IPv6 address locally against the compiled threat index.
    Returns `{feed, tier, badge, sev, desc, matched}` or `None`."""
    bare = _strip_ip(addr)
    if not bare:
        return None
    _path, doc = _load_index(index_path)
    if not doc:
        return None

    allow_set = doc.get("_allow_exact_set") or set()
    if bare in allow_set:
        return None

    tags = doc.get("tags") or []
    exact = doc.get("exact") or {}

    # Parse IP once only if needed for allow_v4/v6 or CIDR binary search
    has_allow_cidrs = bool(doc.get("allow_v4_starts") or doc.get("allow_v6_starts"))
    exact_tid = exact.get(bare)

    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
    if has_allow_cidrs or exact_tid is None:
        try:
            ip_obj = ipaddress.ip_address(bare)
        except ValueError:
            return None
        if ip_obj.version == 4:
            if _in_ranges_int(int(ip_obj), doc.get("allow_v4_starts") or [], doc.get("allow_v4_ends") or []) >= 0:
                return None
        else:
            hx = _v6_hex(int(ip_obj))
            if _in_ranges_str(hx, doc.get("allow_v6_starts") or [], doc.get("allow_v6_ends") or []) >= 0:
                return None

    best_tid: int | None = exact_tid if isinstance(exact_tid, int) else None
    matched = f"{bare}/32" if (best_tid is not None and ":" not in bare) else (f"{bare}/128" if best_tid is not None else "")

    # Also check CIDR blocks when either exact missed OR exact is lower priority than Tier-1 CIDRs
    if best_tid is None or best_tid > 0:
        if ip_obj is None:
            try:
                ip_obj = ipaddress.ip_address(bare)
            except ValueError:
                ip_obj = None
        if ip_obj is not None:
            if ip_obj.version == 4:
                cidx = _in_ranges_int(int(ip_obj), doc.get("v4_starts") or [], doc.get("v4_ends") or [])
                if cidx >= 0:
                    ctid = doc["v4_tags"][cidx]
                    if best_tid is None or ctid < best_tid:
                        best_tid = ctid
                        matched = doc["v4_cidrs"][cidx]
            else:
                hx = _v6_hex(int(ip_obj))
                cidx = _in_ranges_str(hx, doc.get("v6_starts") or [], doc.get("v6_ends") or [])
                if cidx >= 0:
                    ctid = doc["v6_tags"][cidx]
                    if best_tid is None or ctid < best_tid:
                        best_tid = ctid
                        matched = doc["v6_cidrs"][cidx]

    if best_tid is None or not (0 <= best_tid < len(tags)):
        return None
    fkey, tier, badge, sev, desc = tags[best_tid]
    return {
        "feed": fkey,
        "tier": int(tier),
        "badge": badge,
        "sev": sev,
        "desc": desc,
        "matched": matched,
    }


def index_status(index_path: str | None = None) -> dict:
    """Return freshness & feed counts for health.py and CLI status."""
    path, doc = _load_index(index_path)
    if not path or not doc:
        return {"loaded": False, "path": None, "age_s": None, "stale": False}
    meta = doc.get("meta") or {}
    upd = float(meta.get("updated_at", 0) or 0)
    age_s = max(0.0, time.time() - upd) if upd > 0 else None
    return {
        "loaded": True,
        "path": path,
        "root_owned": _is_trusted_root_file(path),
        "updated_at": upd,
        "age_s": age_s,
        "stale": bool(age_s is not None and age_s > STALE_SECONDS),
        "feeds_ok": int(meta.get("feeds_ok", 0) or 0),
        "feeds_total": int(meta.get("feeds_total", len(REMOTE_FEEDS)) or len(REMOTE_FEEDS)),
        "exact_count": int(meta.get("exact_count", 0) or 0),
        "cidr_count": int(meta.get("cidr_count", 0) or 0),
        "per_feed_counts": meta.get("per_feed_counts") or {},
    }


def _fmt_age(age_s: float | None) -> str:
    if age_s is None:
        return "unknown"
    s = int(age_s)
    if s < 60:
        return f"{s}s"
    if s < 3600:
        return f"{s // 60}m"
    if s < 86400:
        return f"{s // 3600}h"
    return f"{s // 86400}d"


def main(argv: list[str] | None = None) -> int:
    import argparse
    ap = argparse.ArgumentParser(description="Local IP/CIDR Threat-Intelligence manager")
    ap.add_argument("--update-user", action="store_true",
                    help="Fetch feeds and compile user-space index (~/.local/state/dotfiles/threat-intel/)")
    ap.add_argument("--quiet", action="store_true", help="Suppress normal progress output")
    ap.add_argument("--status", action="store_true", help="Print loaded threat-intel index status")
    ap.add_argument("--json", action="store_true", help="Emit JSON output for --status or --lookup")
    ap.add_argument("--lookup", metavar="IP", help="Look up an IP address against the local index")
    ap.add_argument("--index", metavar="PATH", help="Explicit index.json path override")
    args = ap.parse_args(argv)

    if args.update_user:
        udir = _user_threat_dir()
        ok, _ = build_and_write_index(
            udir,
            local_deny_path=os.path.join(udir, "local-deny.conf"),
            local_allow_path=os.path.join(udir, "local-allow.conf"),
            mode=0o600,
            quiet=args.quiet,
        )
        return 0 if ok else 1

    if args.lookup:
        hit = lookup_ip(args.lookup, index_path=args.index)
        if args.json:
            print(json.dumps({"ip": args.lookup, "match": hit}, indent=2))
            return 0
        if hit:
            print(f"[MATCH] {args.lookup}  {hit['badge']}  tier={hit['tier']}  feed={hit['feed']}  matched={hit['matched']}")
            print(f"        {hit['desc']}")
            return 0
        print(f"[CLEAN] {args.lookup} — not present in local threat-intel feeds")
        return 0

    st = index_status(index_path=args.index)
    if args.json:
        print(json.dumps(st, indent=2))
        return 0
    if not st["loaded"]:
        print("threat-intel: not initialized (run `./local_setup.sh threat-intel update`)")
        return 1
    owner_lbl = "root-owned" if st["root_owned"] else "user-space"
    stale_lbl = " [STALE]" if st["stale"] else ""
    print(
        f"threat-intel: {st['exact_count']} IPs + {st['cidr_count']} CIDRs "
        f"({st['feeds_ok']}/{st['feeds_total']} feeds, updated {_fmt_age(st['age_s'])} ago, {owner_lbl}){stale_lbl}"
    )
    print(f"  index: {st['path']}")
    for fk, cnt in sorted((st.get("per_feed_counts") or {}).items()):
        print(f"    {fk:<14} {cnt}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

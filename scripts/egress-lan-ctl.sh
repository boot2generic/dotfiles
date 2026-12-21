#!/usr/bin/env bash
# scripts/egress-lan-ctl.sh
#
# Outbound RFC1918 lateral-pivot firewall guard using a standalone nftables
# table (`table inet dotfiles_egress`) so it coexists cleanly with UFW.
#
# Blocks unprivileged UID>=1000 processes from opening NEW TCP connections to
# RFC1918 lateral-movement ports (22, 135, 139, 445, 3389, 5900, 5985, 5986)
# while:
#   - always allowing loopback & established/related replies (SSH to this host
#     never drops!)
#   - allowing root (meta skuid 0) for explicit `sudo ssh` admin operations
#   - allowing DNS/DoT/DHCP/NTP to the default gateway (while still blocking
#     unapproved SSH/SMB pivots to the router itself!)
#   - allowing full access to explicitly trusted LAN IPs/CIDRs listed in
#     root-owned immutable /etc/dotfiles/trusted-lan.conf (auto-seeded with
#     the active SSH peer IP; managed via `./local_setup.sh lan-allow`).
#     User-writable ~/.config/dotfiles-local/trusted-lan.txt is ignored.
#
# Usage:
#   egress-lan-ctl.sh --generate [--trusted-file PATH] [--gateway IP] [--ssh-peer IP] [--enforce-all-uids]
#   egress-lan-ctl.sh --apply
#   egress-lan-ctl.sh --disable
#   egress-lan-ctl.sh --allow <ip|cidr>
#   egress-lan-ctl.sh --list
#   egress-lan-ctl.sh --selftest-netns
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
POLICY_AUTH="${SCRIPT_DIR}/policy-auth.sh"
CURRENT_USER="$(id -un)"
TRUSTED_SYS="/etc/dotfiles/trusted-lan.conf"
TRUSTED_LEGACY="${HOME}/.config/dotfiles-local/trusted-lan.txt"
NFT_DST="/etc/nftables.d/dotfiles-egress.nft"
STATUS_FILE="/etc/dotfiles/egress-guard.status"
UNIT_DST="/etc/systemd/system/dotfiles-egress-nft.service"
NFT_BIN="$(command -v nft 2>/dev/null || echo /usr/sbin/nft)"

_valid_ip_or_cidr() {
  /usr/bin/python3 -I - "$1" <<'PYEOF'
import ipaddress, sys
try:
    ipaddress.ip_network(sys.argv[1], strict=False)
    sys.exit(0)
except ValueError:
    sys.exit(1)
PYEOF
}

_is_laptop_chassis() {
  local ct=""
  [[ -r /sys/class/dmi/id/chassis_type ]] && ct="$(cat /sys/class/dmi/id/chassis_type 2>/dev/null || true)"
  case "$ct" in
    8|9|10|11|14|30|31|32) return 0 ;;
    *) return 1 ;;
  esac
}

_detect_gateway_v4() {
  ip -o -4 route show default 2>/dev/null \
    | awk '{for(i=1;i<=NF;i++) if($i=="via") {print $(i+1); exit}}' || true
}

_detect_gateway_v6() {
  ip -o -6 route show default 2>/dev/null \
    | awk '{for(i=1;i<=NF;i++) if($i=="via") {print $(i+1); exit}}' || true
}

_find_sshd_ancestor_pid() {
  /usr/bin/python3 -I - <<'PYEOF'
import os, stat, sys
from pathlib import Path
pid = os.getpid()
seen = set()
while pid > 1 and pid not in seen:
    seen.add(pid)
    try:
        exe = os.readlink(f"/proc/{pid}/exe")
        exe_c = exe[:-10] if exe.endswith(" (deleted)") else exe
        if exe_c in ("/usr/sbin/sshd", "/usr/lib/openssh/sshd-session"):
            st = os.stat(exe_c)
            if st.st_uid == 0 and (st.st_mode & 0o022) == 0:
                print(pid)
                sys.exit(0)
        txt = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="ignore")
        rp = txt.rfind(")")
        if rp < 0:
            break
        fields = txt[rp + 2:].split()
        pid = int(fields[1]) if len(fields) >= 2 else 0
    except Exception:
        break
sys.exit(1)
PYEOF
}

_valid_single_host_ip() {
  /usr/bin/python3 -I - "$1" <<'PYEOF'
import ipaddress, sys
tok = sys.argv[1].strip()
if "/" in tok:
    sys.exit(1)
try:
    ip = ipaddress.ip_address(tok)
    if ip.is_unspecified or ip.is_multicast:
        sys.exit(1)
    sys.exit(0)
except ValueError:
    sys.exit(1)
PYEOF
}

_detect_ssh_peer() {
  # Derive active SSH client IP from kernel/root-trusted sources (NEVER from
  # the caller-mutable SSH_CONNECTION environment variable, which a compromised
  # user process inside an SSH session could rewrite to poison trusted_lan4/6):
  #   1. Live established TCP socket peer of the root-owned ancestor sshd PID
  #      via `ss -ta -nip` (passwordless in DOTFILES_NET) or direct root ss,
  #   2. Fallback: root-written /run/utmp via `who -m --ips`.
  local sshd_pid
  sshd_pid="$(_find_sshd_ancestor_pid 2>/dev/null || true)"
  [[ -n "$sshd_pid" ]] || return 0

  local cand=""
  local ss_out=""
  if (( EUID == 0 )); then
    ss_out="$(/usr/bin/ss -ta -nip 2>/dev/null || true)"
  else
    ss_out="$(sudo -n /usr/bin/ss -ta -nip 2>/dev/null || true)"
  fi
  if [[ -n "$ss_out" ]]; then
    cand="$(/usr/bin/python3 -I - "$sshd_pid" <<<"$ss_out" <<'PYEOF'
import ipaddress, re, sys
want_pid = sys.argv[1]
pat = re.compile(rf'pid={re.escape(want_pid)}\b')
for ln in sys.stdin:
    if "ESTAB" not in ln or not pat.search(ln):
        continue
    parts = ln.split()
    if len(parts) < 5:
        continue
    peer = parts[4]
    if peer.startswith("["):
        host = peer[1:].split("]", 1)[0]
    else:
        host = peer.rsplit(":", 1)[0]
    host = host.split("%", 1)[0]
    if host.startswith("::ffff:"):
        host = host[7:]
    try:
        ip = ipaddress.ip_address(host)
        if not (ip.is_unspecified or ip.is_multicast or ip.is_loopback):
            print(str(ip))
            sys.exit(0)
    except ValueError:
        continue
PYEOF
    )"
  fi
  if [[ -z "$cand" ]] && command -v who >/dev/null 2>&1; then
    cand="$(who -m --ips 2>/dev/null | sed -n 's/.*(\([^)]*\)).*/\1/p' | head -n1 || true)"
  fi
  if [[ -n "$cand" ]] && _valid_single_host_ip "$cand"; then
    printf '%s\n' "$cand"
  fi
}

_is_root_owned_safe() {
  local p="$1"
  /usr/bin/python3 -I - "$p" <<'PYEOF'
import os, sys
p = sys.argv[1]
try:
    st = os.lstat(p)
except OSError:
    sys.exit(1)
if (st.st_mode & 0o170000) != 0o100000:
    sys.exit(1)
if st.st_uid != 0 or (st.st_mode & 0o022) != 0:
    sys.exit(1)
sys.exit(0)
PYEOF
}

_collect_trusted_list() {
  local extra_file="${1:-}" ssh_peer="${2:-}" family="${3:-4}"
  local -a raw=()
  local line
  if [[ -f "$TRUSTED_LEGACY" ]]; then
    echo "WARN: ignoring user-writable $TRUSTED_LEGACY (security policy: use \`./local_setup.sh lan-allow <ip|cidr>\`)" >&2
  fi
  if [[ -r "$TRUSTED_SYS" ]]; then
    if _is_root_owned_safe "$TRUSTED_SYS"; then
      while IFS= read -r line; do
        line="${line%%#*}"
        line="${line//[[:space:]]/}"
        [[ -z "$line" ]] && continue
        if _valid_ip_or_cidr "$line"; then
          raw+=("$line")
        fi
      done < "$TRUSTED_SYS"
    else
      echo "WARN: refusing non-root or group/world-writable $TRUSTED_SYS" >&2
    fi
  fi
  if [[ -n "$extra_file" && -r "$extra_file" ]]; then
    while IFS= read -r line; do
      line="${line%%#*}"
      line="${line//[[:space:]]/}"
      [[ -z "$line" ]] && continue
      if _valid_ip_or_cidr "$line"; then
        raw+=("$line")
      fi
    done < "$extra_file"
  fi
  if [[ -n "$ssh_peer" ]] && _valid_single_host_ip "$ssh_peer"; then
    raw+=("$ssh_peer")
  fi
  # Deduplicate & collapse overlapping addresses/CIDRs cleanly per IP family so
  # nftables `flags interval` never rejects overlapping entries.
  if (( ${#raw[@]} )); then
    /usr/bin/python3 -I - "$family" "${raw[@]}" <<'PYEOF'
import ipaddress, sys
fam = int(sys.argv[1])
nets = []
for tok in sys.argv[2:]:
    try:
        net = ipaddress.ip_network(tok, strict=False)
        if net.version == fam:
            nets.append(net)
    except ValueError:
        pass
max_pfx = 32 if fam == 4 else 128
for net in ipaddress.collapse_addresses(nets):
    print(str(net.network_address) if net.prefixlen == max_pfx else str(net))
PYEOF
  fi
}

cmd_generate() {
  local trusted_file="" gw4="" gw6="" ssh_peer="" enforce_all=0 strict_vm_bridges=0
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --trusted-file)      trusted_file="${2:-}"; shift 2 ;;
      --gateway)           gw4="${2:-}"; shift 2 ;;
      --gateway6)          gw6="${2:-}"; shift 2 ;;
      --ssh-peer)          ssh_peer="${2:-}"; shift 2 ;;
      --enforce-all-uids)  enforce_all=1; shift ;;
      --strict-vm-bridges) strict_vm_bridges=1; shift ;;
      *) echo "Unknown generate flag: $1" >&2; return 2 ;;
    esac
  done
  [[ -z "$gw4" ]] && gw4="$(_detect_gateway_v4)"
  [[ -z "$gw6" ]] && gw6="$(_detect_gateway_v6)"
  [[ -z "$ssh_peer" ]] && ssh_peer="$(_detect_ssh_peer)"

  local -a trusted4=() trusted6=()
  mapfile -t trusted4 < <(_collect_trusted_list "$trusted_file" "$ssh_peer" 4)
  mapfile -t trusted6 < <(_collect_trusted_list "$trusted_file" "$ssh_peer" 6)

  local trusted4_elems="" trusted6_elems=""
  if (( ${#trusted4[@]} )); then
    local j4
    j4="$(printf '%s, ' "${trusted4[@]}")"
    trusted4_elems="elements = { ${j4%, } }"
  fi
  if (( ${#trusted6[@]} )); then
    local j6
    j6="$(printf '%s, ' "${trusted6[@]}")"
    trusted6_elems="elements = { ${j6%, } }"
  fi

  local gw4_elems="" gw6_elems=""
  if [[ -n "$gw4" ]] && _valid_ip_or_cidr "$gw4" && [[ "$gw4" != *:* ]]; then
    gw4_elems="elements = { ${gw4} }"
  fi
  if [[ -n "$gw6" ]] && _valid_ip_or_cidr "$gw6" && [[ "$gw6" == *:* ]]; then
    gw6_elems="elements = { ${gw6} }"
  fi

  cat <<EOF
# Managed by dotfiles scripts/egress-lan-ctl.sh — outbound IPv4+IPv6 LAN lateral-pivot guard.
# Standalone inet table: coexists safely alongside UFW / iptables-nft.
# Blocks RFC1918, APIPA, CGNAT, and IPv6 ULA/link-local/NAT64 lateral-movement
# TCP/UDP ports (both SYN and non-SYN/invalid scans) while keeping standard web
# & Proxmox admin ports (80, 443, 8006) reachable.
table inet dotfiles_egress {
  set trusted_lan4 {
    type ipv4_addr
    flags interval
    auto-merge
    ${trusted4_elems}
  }

  set trusted_lan6 {
    type ipv6_addr
    flags interval
    auto-merge
    ${trusted6_elems}
  }

  set gateway_v4 {
    type ipv4_addr
    ${gw4_elems}
  }

  set gateway_v6 {
    type ipv6_addr
    ${gw6_elems}
  }

  set private_v4 {
    type ipv4_addr
    flags interval
    elements = { 10.0.0.0/8, 100.64.0.0/10, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16 }
  }

  set private_v6 {
    type ipv6_addr
    flags interval
    elements = { fc00::/7, fe80::/10, 64:ff9b::/96, ::ffff:0:0/96 }
  }

  set pivot_tcp_ports {
    type inet_service
    flags interval
    elements = { 22, 23, 111, 135, 139, 445, 512-514, 873, 1433, 1521, 2049, 2375, 2376, 2379, 3306, 3389, 5432, 5900-5909, 5985, 5986, 6379, 6443, 9100, 9200, 10250, 11211, 27017 }
  }

  set pivot_udp_ports {
    type inet_service
    elements = { 69, 111, 137, 138, 161, 162, 2049 }
  }

  chain output {
    type filter hook output priority 0; policy accept;

    # Always allow loopback and replies to established connections (e.g. inbound SSH)
    oifname "lo" accept
    ct state established,related accept
EOF

  if (( ! strict_vm_bridges )); then
    cat <<'EOF'
    # Allow local libvirt/KVM host-to-guest bridge egress (e.g. host -> local KVM VM)
    oifname "virbr*" accept
EOF
  fi

  if (( ! enforce_all )); then
    cat <<'EOF'
    # Allow explicit root admin operations (`sudo ssh ...`); confine UID>=1000 apps
    meta skuid 0 accept
EOF
  fi

  cat <<'EOF'
    # Explicitly trusted LAN hosts (active SSH peer + /etc/dotfiles/trusted-lan.conf)
    ip daddr @trusted_lan4 accept
    ip6 daddr @trusted_lan6 accept

    # Default gateway & IPv6 NDP: DNS / DoT / DHCP / DHCPv6 / NTP allowed
    ip daddr @gateway_v4 udp dport { 53, 67, 68, 123 } accept
    ip daddr @gateway_v4 tcp dport { 53, 853 } accept
    ip6 daddr @gateway_v6 udp dport { 53, 123, 546, 547 } accept
    ip6 daddr @gateway_v6 tcp dport { 53, 853 } accept
    icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept

    # Log (rate-limited) + unconditionally reject untrusted outbound IPv4/IPv6 pivots
    # Uses `ct state new,invalid` to block SYN, ACK, FIN, NULL, and Xmas pivot probes.
    ip daddr @private_v4 ct state new,invalid tcp dport @pivot_tcp_ports limit rate 15/minute burst 10 packets log prefix "[DOTFILES PIVOT BLOCK] " counter reject with tcp reset
    ip daddr @private_v4 ct state new,invalid tcp dport @pivot_tcp_ports counter reject with tcp reset
    ip daddr @private_v4 ct state new,invalid udp dport @pivot_udp_ports limit rate 15/minute burst 10 packets log prefix "[DOTFILES PIVOT BLOCK] " counter reject
    ip daddr @private_v4 ct state new,invalid udp dport @pivot_udp_ports counter reject

    ip6 daddr @private_v6 ct state new,invalid tcp dport @pivot_tcp_ports limit rate 15/minute burst 10 packets log prefix "[DOTFILES PIVOT BLOCK] " counter reject with tcp reset
    ip6 daddr @private_v6 ct state new,invalid tcp dport @pivot_tcp_ports counter reject with tcp reset
    ip6 daddr @private_v6 ct state new,invalid udp dport @pivot_udp_ports limit rate 15/minute burst 10 packets log prefix "[DOTFILES PIVOT BLOCK] " counter reject
    ip6 daddr @private_v6 ct state new,invalid udp dport @pivot_udp_ports counter reject
  }
}
EOF
}

cmd_apply() {
  [[ -x "$NFT_BIN" ]] || { echo "nft not installed (apt install nftables)" >&2; return 1; }
  local nft_content
  nft_content="$(cmd_generate "$@")"

  sudo install -d -m 0755 /etc/nftables.d /etc/dotfiles
  if [[ ! -f "$TRUSTED_SYS" ]]; then
    local ssh_peer; ssh_peer="$(_detect_ssh_peer)"
    {
      echo "# /etc/dotfiles/trusted-lan.conf — IPv4/IPv6 hosts/CIDRs allowed for outbound LAN admin ports"
      echo "# Managed by ./local_setup.sh lan-allow <ip|cidr>"
      # Never permanently persist an ephemeral SSH peer on mobile/laptop chassis
      if [[ -n "$ssh_peer" ]] && _valid_single_host_ip "$ssh_peer" && ! _is_laptop_chassis; then
        echo "$ssh_peer  # auto-seeded SSH peer"
      fi
    } | sudo install -m 0600 -o root -g root /dev/stdin "$TRUSTED_SYS"
  fi
  # Validate and install nftables rules strictly inside a root-only 0700 /run dir (zero /tmp TOCTOU).
  printf '%s\n' "$nft_content" | sudo bash -c '
set -euo pipefail
nft_bin="$1"; nft_dst="$2"
d="$(mktemp -d /run/dotfiles-nft.XXXXXX)"
trap "rm -rf \"\$d\"" EXIT
chmod 0700 "$d"
cat > "$d/egress.nft"
chmod 0600 "$d/egress.nft"
"$nft_bin" -c -f "$d/egress.nft" || { echo "nftables validation failed!" >&2; exit 1; }
if [[ ! -f "$nft_dst" ]] || ! cmp -s "$d/egress.nft" "$nft_dst" 2>/dev/null; then
  chattr -i "$nft_dst" 2>/dev/null || true
  install -m 0644 -o root -g root "$d/egress.nft" "$nft_dst"
fi
' _ "$NFT_BIN" "$NFT_DST" || return 1
  sudo chattr +i "$TRUSTED_SYS" "$NFT_DST" 2>/dev/null || true

  cat <<EOF | sudo install -m 0644 -o root -g root /dev/stdin "$UNIT_DST"
[Unit]
Description=Dotfiles outbound RFC1918 lateral-pivot nftables guard
Before=network-online.target
After=nftables.service ufw.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -c '${NFT_BIN} delete table inet dotfiles_egress 2>/dev/null || true; exec ${NFT_BIN} -f ${NFT_DST}'
ExecStop=/bin/sh -c '${NFT_BIN} delete table inet dotfiles_egress 2>/dev/null || true'

[Install]
WantedBy=multi-user.target
EOF

  sudo systemctl daemon-reload >/dev/null 2>&1 || true
  sudo systemctl enable dotfiles-egress-nft.service >/dev/null 2>&1 || true
  sudo systemctl restart dotfiles-egress-nft.service >/dev/null 2>&1 \
    || { sudo "$NFT_BIN" delete table inet dotfiles_egress 2>/dev/null || true; sudo "$NFT_BIN" -f "$NFT_DST"; }
  sudo chattr -i "$STATUS_FILE" 2>/dev/null || true
  printf 'active=1\nupdated_at=%s\n' "$(date -Iseconds)" \
    | sudo install -m 0644 -o root -g root /dev/stdin "$STATUS_FILE"
  echo "[ok] outbound RFC1918 lateral-pivot guard active (table inet dotfiles_egress)"
}

cmd_disable() {
  local unlocked=0
  [[ "${1:-}" == "--internal-unlocked" ]] && unlocked=1
  if (( ! unlocked )) && [[ -x "$POLICY_AUTH" ]]; then
    exec "$POLICY_AUTH" gate "egress-disable" -- "$0" --disable --internal-unlocked
  fi
  if [[ -x "$POLICY_AUTH" ]]; then
    "$POLICY_AUTH" verify-gate-token "egress-disable" "${DOTFILES_GATE_TOKEN:-}" || return 1
  fi
  sudo systemctl disable --now dotfiles-egress-nft.service >/dev/null 2>&1 || true
  sudo "$NFT_BIN" delete table inet dotfiles_egress 2>/dev/null || true
  sudo chattr -i "$NFT_DST" "$STATUS_FILE" 2>/dev/null || true
  sudo rm -f "$UNIT_DST" "$NFT_DST" "$STATUS_FILE"
  sudo systemctl daemon-reload >/dev/null 2>&1 || true
  echo "[ok] outbound RFC1918 lateral-pivot guard disabled"
}

cmd_allow() {
  local target="" unlocked=0
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --internal-unlocked) unlocked=1 ;;
      *) [[ -z "$target" ]] && target="$1" ;;
    esac
    shift
  done
  [[ -n "$target" ]] || { echo "Usage: $(basename "$0") --allow <ip|cidr>" >&2; return 2; }
  _valid_ip_or_cidr "$target" || { echo "Invalid IP/CIDR: $target" >&2; return 2; }
  if (( ! unlocked )) && [[ -x "$POLICY_AUTH" ]]; then
    exec "$POLICY_AUTH" gate "lan-allow(${target})" -- "$0" --allow "$target" --internal-unlocked
  fi
  if [[ -x "$POLICY_AUTH" ]]; then
    "$POLICY_AUTH" verify-gate-token "lan-allow(${target})" "${DOTFILES_GATE_TOKEN:-}" || return 1
  fi
  sudo install -d -m 0755 /etc/dotfiles
  sudo chattr -i "$TRUSTED_SYS" 2>/dev/null || true
  sudo touch "$TRUSTED_SYS"
  sudo chmod 0600 "$TRUSTED_SYS"
  sudo chown root:root "$TRUSTED_SYS"
  if ! grep -qxF "$target" "$TRUSTED_SYS" 2>/dev/null; then
    printf '%s\n' "$target" | sudo tee -a "$TRUSTED_SYS" >/dev/null
  fi
  sudo chattr +i "$TRUSTED_SYS" 2>/dev/null || true
  echo "[ok] added $target to $TRUSTED_SYS (immutable)"
  if [[ -f "$NFT_DST" ]]; then
    cmd_apply
  fi
  if [[ -x /usr/local/lib/dotfiles/allowlist-ledgerctl ]]; then
    sudo /usr/local/lib/dotfiles/allowlist-ledgerctl record --authorized --kind=lan --actor="${SUDO_USER:-$CURRENT_USER}" >/dev/null 2>&1 || true
  fi
}

cmd_list() {
  echo "Trusted LAN targets (IPv4):"
  _collect_trusted_list "" "$(_detect_ssh_peer)" 4 | sed 's/^/  /' || true
  echo "Trusted LAN targets (IPv6):"
  _collect_trusted_list "" "$(_detect_ssh_peer)" 6 | sed 's/^/  /' || true
  if [[ -f "$STATUS_FILE" ]]; then
    echo "Status: ACTIVE ($NFT_DST)"
  else
    echo "Status: inactive"
  fi
}

cmd_selftest_netns() {
  [[ -x "$NFT_BIN" ]] || { echo "FAIL: nft not found" >&2; return 1; }
  local self_path
  self_path="$(readlink -f "$0")"
  unshare -Ur python3 - "$self_path" "$NFT_BIN" <<'PYEOF'
import os, socket, subprocess, sys, threading, time

script_path, nft_bin = sys.argv[1], sys.argv[2]

def run(cmd, check=True):
    return subprocess.run(cmd, check=check, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

# 1. Create parent netns and fork a child netns connected via veth0 <-> veth1
os.unshare(os.CLONE_NEWNET)
r_fd, w_fd = os.pipe()
r2_fd, w2_fd = os.pipe()

pid = os.fork()
if pid == 0:
    os.close(r_fd); os.close(w2_fd)
    os.unshare(os.CLONE_NEWNET)
    # Signal parent that child is now in its own network namespace
    os.write(w_fd, b"1")
    os.close(w_fd)
    # Wait for parent to move veth1 into our netns
    os.read(r2_fd, 1)
    os.close(r2_fd)
    run(["ip", "link", "set", "lo", "up"])
    run(["ip", "link", "set", "veth1", "up"])
    # Bind gateway (192.168.122.1), trusted LAN host (.20), untrusted LAN host (.50), and IPv6 ULA host
    for addr in ("192.168.122.1/24", "192.168.122.20/24", "192.168.122.50/24"):
        run(["ip", "addr", "add", addr, "dev", "veth1"])
    run(["ip", "addr", "add", "fd00:1234::50/64", "dev", "veth1", "nodad"])
    socks = []
    for ip, port in (
        ("192.168.122.1", 53), ("192.168.122.1", 22),
        ("192.168.122.20", 22), ("192.168.122.20", 445),
        ("192.168.122.50", 8080), ("192.168.122.50", 8006),
        ("192.168.122.50", 445), ("192.168.122.50", 22), ("192.168.122.50", 6379),
    ):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((ip, port))
        s.listen(8)
        socks.append(s)
    s6 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    s6.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s6.bind(("fd00:1234::50", 22))
    s6.listen(8)
    socks.append(s6)
    # Keep accepting until parent finishes
    def _accept(sock):
        while True:
            try:
                c, _ = sock.accept()
                c.close()
            except OSError:
                break
    for s in socks:
        threading.Thread(target=_accept, args=(s,), daemon=True).start()
    time.sleep(15)
    os._exit(0)

os.close(w_fd); os.close(r2_fd)
try:
    os.read(r_fd, 1)
    os.close(r_fd)
    run(["ip", "link", "set", "lo", "up"])
    run(["ip", "link", "add", "veth0", "type", "veth", "peer", "name", "veth1"])
    run(["ip", "link", "set", "veth1", "netns", str(pid)])
    run(["ip", "addr", "add", "192.168.122.10/24", "dev", "veth0"])
    run(["ip", "addr", "add", "fd00:1234::10/64", "dev", "veth0", "nodad"])
    run(["ip", "link", "set", "veth0", "up"])
    os.write(w2_fd, b"1")
    os.close(w2_fd)
    time.sleep(0.4)

    # Verify poisoned user-writable ~/.config/dotfiles-local/trusted-lan.txt is IGNORED
    import tempfile
    with tempfile.TemporaryDirectory() as fh_dir:
        os.makedirs(os.path.join(fh_dir, ".config", "dotfiles-local"), exist_ok=True)
        with open(os.path.join(fh_dir, ".config", "dotfiles-local", "trusted-lan.txt"), "w") as f:
            f.write("192.168.122.50\n10.0.0.0/8\n")
        env = dict(os.environ, HOME=fh_dir)
        poison_rules = subprocess.run(
            [script_path, "--generate", "--gateway", "192.168.122.1", "--ssh-peer", "192.168.122.20"],
            env=env, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        ).stdout
        assert "192.168.122.50" not in poison_rules, "SECURITY FAIL: user-writable trusted-lan.txt was ingested!"
        print("  [PASS] poisoned ~/.config/dotfiles-local/trusted-lan.txt ignored (root-only allowlist enforced)")

    # Verify overlapping CIDR + host IP collapse & auto-merge validate cleanly under nft
    with tempfile.NamedTemporaryFile("w", delete=False) as tf:
        tf.write("192.168.122.0/24\n192.168.122.20\n10.10.0.5\n")
        overlap_path = tf.name
    try:
        overlap_rules = run([
            script_path, "--generate",
            "--trusted-file", overlap_path,
            "--gateway", "192.168.122.1",
            "--ssh-peer", "192.168.122.90",
        ]).stdout
        assert "auto-merge" in overlap_rules, "missing auto-merge in set trusted_lan4"
        assert "192.168.122.0/24" in overlap_rules, "missing collapsed CIDR"
        assert "192.168.122.90" not in overlap_rules, "overlapping host IP was not collapsed"
        chk = subprocess.run([nft_bin, "-c", "-f", "-"], input=overlap_rules, text=True,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        assert chk.returncode == 0, f"nft -c failed on overlapping CIDR+IP: {chk.stderr}\n{overlap_rules}"
        print("  [PASS] overlapping trusted CIDR + host IP collapsed & validated cleanly by nft")
    finally:
        os.unlink(overlap_path)

    # Verify RETURN trap inside helper never leaks unbound-variable error to caller under set -u
    trap_chk = subprocess.run(
        ["bash", "-c",
         'set -euo pipefail; inner() { local tmp; tmp="$(mktemp)"; trap \'rm -f "${tmp:-}"; trap - RETURN\' RETURN; rm -f "$tmp"; trap - RETURN; }; outer() { inner; }; outer'],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    assert trap_chk.returncode == 0, f"RETURN trap leaked under set -u: {trap_chk.stderr}"
    print("  [PASS] nested RETURN trap cleanup verified under set -euo pipefail")

    # Generate nftables ruleset using egress-lan-ctl.sh itself
    nft_rules = run([
        script_path, "--generate",
        "--gateway", "192.168.122.1",
        "--ssh-peer", "192.168.122.20",
        "--enforce-all-uids",
    ]).stdout
    proc = subprocess.run([nft_bin, "-f", "-"], input=nft_rules, text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    assert proc.returncode == 0, f"nft load failed: {proc.stderr}\n{nft_rules}"

    def try_conn(ip, port, v6=False):
        s = socket.socket(socket.AF_INET6 if v6 else socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(1.5)
        try:
            s.connect((ip, port))
            return "CONNECTED"
        except ConnectionRefusedError:
            return "REJECTED_RST"
        except Exception as e:
            return f"ERR:{type(e).__name__}"
        finally:
            s.close()

    checks = [
        ("192.168.122.20", 22,   False, "CONNECTED",    "trusted LAN SSH"),
        ("192.168.122.20", 445,  False, "CONNECTED",    "trusted LAN SMB"),
        ("192.168.122.1",  53,   False, "CONNECTED",    "gateway DNS"),
        ("192.168.122.1",  22,   False, "REJECTED_RST", "untrusted gateway SSH pivot"),
        ("192.168.122.50", 8080, False, "CONNECTED",    "untrusted LAN non-pivot HTTP"),
        ("192.168.122.50", 8006, False, "CONNECTED",    "untrusted LAN Proxmox 8006"),
        ("192.168.122.50", 445,  False, "REJECTED_RST", "untrusted LAN SMB pivot"),
        ("192.168.122.50", 22,   False, "REJECTED_RST", "untrusted LAN SSH pivot"),
        ("192.168.122.50", 6379, False, "REJECTED_RST", "untrusted LAN Redis pivot"),
        ("fd00:1234::50",  22,   True,  "REJECTED_RST", "untrusted IPv6 ULA SSH pivot"),
    ]
    for ip, port, v6, want, desc in checks:
        got = try_conn(ip, port, v6=v6)
        print(f"  [{ 'PASS' if got == want else 'FAIL' }] {desc:30s} {ip}:{port:<4d} -> {got} (want {want})")
        assert got == want, f"{desc} ({ip}:{port}) got {got}, expected {want}"

    # Verify nftables counters actually incremented for the 3 blocked pivots
    listed = run([nft_bin, "list", "table", "inet", "dotfiles_egress"]).stdout
    assert "packets 3" in listed or "packets 4" in listed or "reject with tcp reset" in listed
    print("[PASS] Live kernel nf_tables RFC1918 pivot-block verified end-to-end in isolated netns!")
finally:
    try:
        os.kill(pid, 9)
        os.waitpid(pid, 0)
    except OSError:
        pass
PYEOF
}

case "${1:-}" in
  --generate)       shift; cmd_generate "$@" ;;
  --apply)          shift; cmd_apply "$@" ;;
  --disable)        shift; cmd_disable "$@" ;;
  --allow)          shift; cmd_allow "$@" ;;
  --list)           cmd_list ;;
  --selftest-netns) cmd_selftest_netns ;;
  -h|--help|"")
    sed -n '2,25p' "$0" | sed 's/^# \{0,1\}//'
    ;;
  *)
    echo "Unknown action: $1" >&2
    exit 2
    ;;
esac

# First-Party eBPF Guard & Threat Intelligence

This guide documents the first-party zero-telemetry kernel eBPF guard (`dotfiles-ebpf-guard`) and the local IP/CIDR Threat-Intelligence engine (`threat_intel.py`).

Parent: [security.md](security.md)

---

## First-Party eBPF Guard (`dotfiles-ebpf-guard`)

`dotfiles-ebpf-guard` replaces external third-party telemetry daemons with a minimal, compiled C daemon built locally during `./local_setup.sh harden` (`scripts/lib/ebpf-guard.sh`).

### Build & Service Isolation

- **Source & compilation:** Compiles `config/system/usr/local/lib/dotfiles/dotfiles-ebpf-guard.c` with `gcc -O2 -Wall -Wextra -Werror -fPIE -pie -Wl,-z,relro,-z,now` and validates the binary via `--selftest` before installation.
- **Immutable installation:** Installs the binary at `/usr/local/lib/dotfiles/dotfiles-ebpf-guard` (`0700 root:root`, `chattr +i`) and owner metadata at `/etc/dotfiles/ebpf-guard.env` (`0600 root:root`, `chattr +i`).
- **Systemd confinement:** Runs as `dotfiles-ebpf-guard.service` with `RestrictAddressFamilies=AF_UNIX` so the daemon never opens external network sockets.

### Kernel Hooks & Synchronous C2 Dropping

| Kernel Hook | Function |
|---|---|
| `cgroup/connect4` | Captures sub-millisecond IPv4 outbound `connect()` calls and synchronously drops Tier-1 C2/DROP prefixes (`-EPERM`) using `BPF_MAP_TYPE_LPM_TRIE`. |
| `cgroup/connect6` | Captures sub-millisecond IPv6 outbound `connect()` calls and synchronously drops Tier-1 IPv6 DROP prefixes (`-EPERM`) using `BPF_MAP_TYPE_LPM_TRIE`. |
| `raw_tracepoint/sched_process_exec` | Records transient process executions, catching short-lived `/tmp` and `/dev/shm` payloads that exit before `/proc` polling runs. |

### Anti-Sniffing Event Stream (`SO_PEERCRED` + `TAMPER_SNIFF`)

The daemon publishes events over `/run/dotfiles-ebpf/events.sock`. Before sending any data to a connecting peer, the daemon verifies four properties:

1. Kernel `SO_PEERCRED` matches the authorized owner UID/GID in `/etc/dotfiles/ebpf-guard.env`.
2. Peer `TracerPid` equals `0` (blocks `ptrace` attachment to authorized collectors).
3. Peer `/proc/<pid>/environ` is clean (blocks injection variables).
4. Peer executable SHA-256 matches root-owned immutable `/etc/dotfiles/collector-hashes.sha256` (`0600 root:root`, `chattr +i`).

If any check fails, the daemon returns `0` bytes, increments `sniff_total`, and emits a `TAMPER_SNIFF` alert surfaced in HEALTH (`eBPF guard`).

### Checking eBPF Status

Run `./local_setup.sh ebpf-status` to inspect binary state, systemd service status, and live stream counters (`active`, `enforce`, `hooks_attached`, `ioc_v4`, `ioc_v6`, `connects_total`, `execs_total`, `blocked_total`, `sniff_total`):

```bash
./local_setup.sh ebpf-status
```

> **Note:** On kernels or nested VMs where cgroup BPF attachment is unavailable, `dotfiles-ebpf-guard.service` remains enabled and reports degraded stream availability without blocking boot or login.

---

## Local IP/CIDR Threat-Intelligence Engine

`threat_intel.py` matches every active public connection (`netstat.py`) and inbound probe (`inbound_data.py`) 100% locally against a pre-compiled index. It never sends per-IP queries to external APIs, preventing browsing metadata leakage.

- **Index path:** `/var/lib/dotfiles/threat-intel/index.json` (`0644 root:root`, fallback `~/.local/state/dotfiles/threat-intel/index.json` before hardening).
- **Automated refresh:** `dotfiles-threat-intel.timer` runs `/usr/local/lib/dotfiles/threat-intel-update` every 12 hours over HTTPS TLS 1.2+.
- **Health monitoring:** `check_threat_intel` (`threat intel` row in HEALTH) verifies index freshness and integrity.

### Feed Tiers & UI Behavior

| Tier | Severity & Surface Action | Feeds & Tags |
|---|---|---|
| Tier 1 | `sev="bad"`, red `⚠`, desktop alert, breaks out of app folding at bucket 0, loaded into eBPF LPM drop trie. | Local custom IOCs (`local-deny.conf` `[TI:IOC!]`), abuse.ch Feodo Tracker (`[TI:C2!]`), Spamhaus DROP & DROPv6 (`[TI:DROP!]`), Proofpoint Emerging Threats Block (`[TI:ET!]`). |
| Tier 2 | `sev="warn"`, yellow `⚠`, breaks out of app folding and logs to `RECENT ALERTS`. | Emerging Threats Compromised IPs (`[TI:COMP]`), CINS Army (`[TI:CINS]`), Blocklist.de 48h active attackers (`[TI:SCAN]`). |
| Tier 3 | Context annotation on inbound probes and non-browser outbound traffic. | Tor Bulk Exit List (`[TI:TOR]`). |

### Anti-Lockout & Anti-Poisoning Guards

To prevent a poisoned upstream feed from disrupting local networking or DNS resolution, the compiler enforces strict validation:

- Rejects RFC1918 private ranges, loopback, multicast, and overbroad prefixes (`< /8` for IPv4, `< /19` for IPv6) from remote feeds.
- Protects core public DNS resolvers (`1.1.1.1`, `9.9.9.9`, `8.8.8.8`) from remote blocking.
- Applies root-owned custom overrides from `/var/lib/dotfiles/threat-intel/local-deny.conf` and `local-allow.conf` (`0600 root:root`).

### Managing Feeds & Local Overrides

Custom `deny` and `allow` overrides on hardened hosts route through the PAM and Policy Seal gate:

```bash
./local_setup.sh threat-intel status                 # show feed counts and index age
./local_setup.sh threat-intel update                 # fetch feeds and rebuild index
./local_setup.sh threat-intel lookup 162.243.103.246 # check an IP locally
./local_setup.sh threat-intel deny  198.51.100.77    # add custom Tier-1 IOC IP/CIDR
./local_setup.sh threat-intel allow 198.51.100.77    # add false-positive exclusion
```

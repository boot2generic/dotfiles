# Security & Privacy

This guide defines the security architecture, threat model, defense-in-depth layers, and daily security commands for this repository.

Parent: [README.md](../README.md)

---

## Threat Model

These dotfiles target a single-admin Debian 12+ workstation, laptop, KVM VM, or headless developer server (`--profile=headless` or `--profile=dev-server`). Multi-user systems shared by untrusted humans are out of scope.

| Risk Area | Assumed Threat | Primary Mitigations |
|---|---|---|
| Local processes | Browser exploits, malicious npm/pip packages, untrusted files, or rogue AI agents running as your UID. | Bubblewrap `sbx`, AppArmor 4.x, narrow PTY `sudo`, `hardened_malloc`, `auditd`. |
| Network & LAN | Man-in-the-middle (MITM) interception or lateral movement from a compromised LAN host. | UFW inbound deny, `nftables` RFC1918 egress guard, opportunistic DoT, Mullvad VPN. |
| Command & control | Short-lived outbound C2 beacons or execution from `/tmp` and `/dev/shm`. | First-party `dotfiles-ebpf-guard` LPM drop, local Threat-Intel index, live telemetry. |
| Physical access | Lost or stolen powered-off laptop, or malicious USB peripheral (BadUSB). | Installer-time LUKS2 encryption, USBGuard kernel allowlist, screen lock. |
| Root tampering | Compromised privileged process editing policies, allowlists, or logs. | Offline Ed25519 Policy Seal, `chattr +i`/`+a`, PAM U2F YubiKey, `lockdown=integrity`. |

---

## Prerequisite: Full-Disk Encryption (LUKS2)

> **Warning:** Host hardening protects a running OS from malicious processes, not a powered-off disk from physical theft. Configure LUKS2 during OS installation on every laptop.

1. Select **Guided — use entire disk and set up encrypted LVM** during Debian installation.
2. Choose a memorable passphrase and store a recovery key on a hardware token if available.
3. Do not enable unmeasured TPM auto-unlock; TPM auto-unlock without measured boot does not stop evil-maid attacks.
4. Lock the screen before leaving the host (`Mod+Shift+x` or `Mod+Delete`).
5. Use hibernate to encrypted LVM swap instead of suspend when leaving a laptop unattended, because suspend keeps the LUKS key in RAM.

---

## Defense-in-Depth Layers

| Layer | Component | Scope |
|---|---|---|
| Boot & kernel | Secure Boot custom DKMS MOK + `lockdown=integrity` | Blocks unsigned kernel modules; includes an automatic unsigned-NVIDIA DKMS safety gate. |
| eBPF C2 guard | `dotfiles-ebpf-guard` (`cgroup/connect4+6`, `sched_process_exec`) | Synchronously drops Tier-1 C2 prefixes (`-EPERM`) and guards its socket with `SO_PEERCRED` + SHA-256. |
| Threat intel | `threat_intel.py` + `dotfiles-threat-intel.timer` | Matches public IPs locally against 7 feeds every 12 h with zero external per-IP lookups. |
| App confinement | Bubblewrap (`sbx` / `sbx-offline`) + AppArmor 4.x | Masks `~/.ssh`, `~/.gnupg`, keyrings, and telemetry paths; confines document viewers. |
| Network guards | UFW + standalone `nftables` `table inet dotfiles_egress` | Denies inbound traffic and blocks unprivileged outbound RFC1918 pivot ports (`[DOTFILES PIVOT BLOCK]`). |
| Hardware auth | USBGuard + PAM U2F YubiKey (`pam_u2f.so`) | Blocks unapproved USB peripherals and enforces physical touch for `sudo` and policy changes. |
| Policy & logs | Step-up `/dev/tty` PAM + Ed25519 Policy Seal + Tier-2 `seclog` | Seals 16 critical policy surfaces with an offline passphrase and append-only (`+a`) logs. |
| Live visibility | 41-check `health.py` (Plasma, Conky, `sectop`) | Surfaces drift, process masquerading, reverse shells, capture activity, and supply-chain status. |
| Browser privacy | LibreWolf / Firefox ESR + Mullvad Browser | Applies `policies.json` privacy locks and fingerprint-resistant browsing defaults. |

---

## Quick Commands & Posture Checks

Check your current security posture from three surfaces that read `/etc/dotfiles-hardened`:

- Run `./local_setup.sh status` for a read-only dashboard combining mode, LUKS, supply-chain pins, drift, and recent alerts.
- Check the zsh login banner (`hardened` vs `INSTALL MODE`) shown once per session.
- Inspect the top rows (`hardening`, `policy seal`, `disk crypto`) in Plasma `org.dotfiles.securitypanel`, i3 Conky, or `sectop`.

| Command | Action |
|---|---|
| `./local_setup.sh setup` | Run initial provisioning in permissive install mode. |
| `./local_setup.sh harden` | Apply all host hardening controls and create `/etc/dotfiles-hardened`. |
| `./local_setup.sh baseline` | Sweep existing security features and apply any missing hardening controls. |
| `./local_setup.sh status` | Show aggregated read-only posture from `audit.sh`, `verify-pins.sh`, and `seclog`. |
| `./local_setup.sh unharden` | Revert hardening controls before re-running `setup` (PAM and Policy Seal gated). |
| `./local_setup.sh forensic-scan` | Run the 12-vector rootkit, implant, and alert-triage forensic scan. |
| `./local_setup.sh security-audit` | Run the 7-gate Security-by-Design static and hygiene audit. |

> **Note:** Suite tools (`audit.sh`, `verify-pins.sh`, `dotfiles-doctor.sh`) share unified exit codes for automation: `0` all clear, `1` warn or stale, `2` bad or failed verification, `3` usage or tool fault.

---

## Security Documentation Map

| Guide | Topics Covered |
|---|---|
| [security-hardening.md](security-hardening.md) | Out-of-the-box defaults, `harden` / `baseline` / `unharden`, UFW, `nftables`, AppArmor, USBGuard, DoT, YubiKey, MOK, `sbx`, verification checklist. |
| [security-monitoring.md](security-monitoring.md) | 41-check `health.py`, Plasma widget, Conky, `sectop`, `workstation` vs `server` modes, anti-masquerading, inbound/capture/beacon monitors, `auto_baseline.py`. |
| [security-ebpf-and-threat-intel.md](security-ebpf-and-threat-intel.md) | `dotfiles-ebpf-guard` kernel hooks, `SO_PEERCRED` + `TAMPER_SNIFF`, `ebpf-status`, 7-feed local Threat-Intel engine, anti-lockout guards. |
| [security-policy-and-logs.md](security-policy-and-logs.md) | Step-up PAM gate, 16-file Ed25519 Policy Seal, HMAC allowlist ledger, Tier-1/Tier-2 `seclog`, `sudo-ack`, canary sentinels (`integrity.py`). |
| [security-audit-and-supply-chain.md](security-audit-and-supply-chain.md) | 7-gate `security-audit`, Kerckhoffs boundary table, Host-to-VM isolation, 3-pillar app supply chain, root `su` recovery. |
| [apps.md](apps.md) · [system.md](system.md) · [vpn.md](vpn.md) | Application manifest lifecycle, drift monitoring (`audit.sh`, `dotfiles-doctor.sh`), and Mullvad/WireGuard VPN setup. |

---

## Vulnerability Reporting

Report security defects in these dotfiles privately via direct message rather than a public issue. A flaw in sudoers allowlists, helper quoting, or installer verification affects every user of this repository.

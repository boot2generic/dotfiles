# Policy Seal, Allowlist Ledger & Event Logs

This guide documents step-up PAM authorization, the offline-passphrase Ed25519 Policy Seal, the HMAC allowlist ledger, Tier-1/Tier-2 `seclog`, and file-integrity canary sentinels.

Parent: [security.md](security.md)

---

## Step-Up PAM Gate (`scripts/policy-auth.sh`)

User-writable allowlists (`~/.config/dotfiles-local/trusted-lan.txt`, `~/.config/dotfiles-local/usb-allowlist.txt`) and `DOTFILES_USB_ALLOWLIST` are unconditionally refused. Authoritative policy files live under `/etc/dotfiles/` and `/etc/usbguard/` as root-owned files.

Every policy-relaxing action (`lan-allow`, `usb-allow`, `unharden`, `yubikey-disable`, `egress-lan-ctl.sh --disable`, `usbguard-ctl.sh disable|regenerate`, `secureboot-mok.sh disable-lockdown`, `policy-disable`, `allowlist-ack`, `sudo-ack`) routes through [`scripts/policy-auth.sh`](../scripts/policy-auth.sh):

1. **Interactive terminal check:** Refuses execution without `/dev/tty` (blocks cron, daemons, and headless RCE).
2. **Ticket wipe:** Executes `sudo -k` before and after the action.
3. **Direct `libpam.so.0` auth:** Invokes `pam_start("sudo", owner_user)` directly even when `EUID == 0`. Because `/etc/pam.d/sudo` has no `pam_rootok.so`, even `root` must enter the owner's password and touch the enrolled YubiKey (`pam_u2f.so`).
4. **One-time gate token:** Mints a root-owned token under `/run/dotfiles-gate/` verified by child `--internal-unlocked` commands, with `EXIT/INT/TERM/HUP` re-lock traps.

---

## Offline-Passphrase Ed25519 Policy Seal

Enroll a dedicated offline Policy Passphrase separate from your Linux login password:

```bash
./local_setup.sh policy-key      # create encrypted Ed25519 key and sign 16 policy files
./local_setup.sh policy-verify   # zero-prompt live Ed25519 signature verification
./local_setup.sh policy-disable  # remove Policy Seal keypair (PAM + passphrase gated)
```

- **Key & verification:** `/etc/dotfiles/policy.key.enc` (`0600 +i`) uses PKCS#8 AES-256-CBC with `scrypt` KDF and decrypts only in RAM via an anonymous file-descriptor pipe (`-passin fd:<r>`). `/etc/dotfiles/policy.pub` is pinned in `~/.local/state/dotfiles/policy-pubkey.fpr` (never TOFU-trusted if missing). `health.py` (`policy seal`) verifies `/etc/dotfiles/policy.sig` against live `critfile-hashes` every 5 seconds.
- **16 sealed policy surfaces** (missing files serialize as `ABSENT` so deletion breaks the seal):
  - **9 ext4 immutable (`chattr +i`) files:** `/etc/dotfiles/{allowlist-anchor.state,collector-hashes.sha256,trusted-lan.conf,u2f_keys,usb-allowlist.conf}`, `/etc/nftables.d/dotfiles-egress.nft`, `/etc/sysctl.d/90-dotfiles-hardening.conf`, `/etc/usbguard/{rules.conf,usbguard-daemon.conf}`.
  - **7 package-managed sealed surfaces (no `+i` so `apt`/`dpkg` upgrades succeed):** `/etc/apparmor.d/dotfiles-sandboxed-viewers`, `/etc/audit/rules.d/dotfiles.rules`, `/etc/pam.d/{common-auth,polkit-1,sudo}`, `/etc/sudoers`, and `SUDOERS_D:/etc/sudoers.d` aggregate digest.

---

## Tamper-Evident Allowlist Ledger (`ALLOWLISTS`)

`/var/log/dotfiles/allowlist-ledger.jsonl` (`0640`, `chattr +a`, never rotated) records every authorized (`policy-auth.sh`) and unauthorized (`net-defense-probe`) change to LAN egress and USBGuard allowlists. Records chain via a root-only 256-bit HMAC key (`/etc/dotfiles/ledger.hmac`, `0600 +i`) anchored in `/etc/dotfiles/allowlist-anchor.state`.

If an attacker adds and removes an IP or USB device to hide tracks, `allowlist-ledgerctl observe` seals both `+add` and `-remove` records and latches a red `TRANSIENT ADD+DEL` alert across Plasma, Conky, and `sectop`. Clear it only after investigation:

```bash
./local_setup.sh allowlist-ack   # requires PAM/YubiKey + Policy Passphrase
```

---

## Security Event Log (`seclog`)

[`~/.config/conky/seclog.py`](../config/conky/seclog.py) writes append-only JSONL records on every `OK -> WARN/BAD` and `resolved` transition for security checks (drift, anomalies, beacons, rogue listeners, failed/successful sudo spikes, pin failures, and `seclog_tamper`). Sensitive files (`/etc/shadow`, `/etc/passwd`, `/etc/sudoers*`) record only paths and hashes (`"redacted": true`).

| Tier | Writer | Path | Guarantee |
|---|---|---|---|
| Tier 1 (always on) | User monitoring scripts | `~/.local/state/dotfiles/security.log` (`0700`/`0600`) | Tamper-evident (same-UID process can rewrite log and sidecar). |
| Tier 2 (after `harden`) | Zero-arg `/usr/local/lib/dotfiles/seclog-append` via `DOTFILES_SECLOG` | `/var/log/dotfiles/security.log` (root-owned, `chattr +a`) | Tamper-resistant against non-root processes; HMAC-chained via pre-sealed `/etc/dotfiles/seclog.hmac` (`0600 +i`) and rotated by zero-arg ELF `/usr/local/lib/dotfiles/dotfiles-seclog-rotate` (`0700 +i`). |

### Viewing, Acknowledging & Tamper States

```bash
seclog                      # recent alerts, colorized
seclog -n 100               # last 100 events
seclog --all                # include .1 rollover
seclogf                     # live-follow new alerts
seclog-raw | jq 'select(.sev=="bad")'
seclog-clear [critfile|suid|ports|modules]   # alias for seclog.py --clear; logs user_ack
./local_setup.sh sudo-ack   # PAM-gated ack for reviewed 24h failed-sudo typos
```

- `seclog-clear` rebuilds drift baselines (`critfile`, `suid`, `ports`, `modules`) and never deletes log history. Live anomalies (reverse shells, hidden PIDs, beacons, rogue listeners) clear only when the condition stops.
- The `seclog` HEALTH row and every append path check the log against `~/.local/state/dotfiles/.seclog.state.json`: `guarded (N)` / `guarded+a (N)` (clean), `mtime touched` (timestamp altered), `TAMPERED +A -B` (writes unified diff as `seclog_tamper`). Delete `.seclog.state.json` only after a legitimate manual edit.

---

## File-Integrity Canary Sentinels (`integrity.py`)

[`~/.config/conky/integrity.py`](../config/conky/integrity.py) places three decoy credential files (`~/.aws/credentials.bak`, `~/.ssh/id_rsa_old`, `~/.config/gcloud/legacy_credentials.bak`) under deliberately neutral naming (`file integrity` row, `.integrity-paths`, `baseline-integrity.txt`, `.integrity-id`).

- **Detection:** Verifies SHA-256 and detects reads via epoch `atime` parking (`O_NOATIME` self-read). Captures live holders via `/proc/*/fd` (`open_now`), and when hardened queries `auditd` (`-k integrity` via `DOTFILES_AUD`) for exact `comm`/`pid`/`uid`.
- **Triage:** Run `fim` (list state), `sudo ausearch -k integrity --start recent` (actor lookup), and `fim-reset` (regenerate after investigating).

> **Note:** On Plasma, KDE `baloo_file_extr` may trigger a read alert on `~/Documents/passwords.txt` during initial indexing. Verify the actor in `auditd`, exclude that directory from KDE search, or relocate the path in `.integrity-paths`.

# Security-by-Design Audit & Supply Chain

This guide documents the 7-gate automated security audit, Kerckhoffs boundary assessment, Host-to-VM isolation, application supply-chain verification, and root `su` recovery.

Parent: [security.md](security.md)

---

## 7-Gate Automated Audit (`./local_setup.sh security-audit`)

Run `./local_setup.sh security-audit` locally (or `./scripts/security-audit.sh --ci` in CI) before publishing changes. The gate fails closed across seven invariant classes:

| Gate | Enforced Invariants |
|---|---|
| 1. PII, Secret & Artifact Hygiene | Zero private keys, tokens, non-RFC-7042 MAC addresses, host report dumps, or tracked `.locks/*.lock` runtime state. |
| 2. Privilege-Boundary Static Invariants | Root helpers under `/usr/local/lib/dotfiles/` use `#!/usr/bin/python3 -I` and sanitized `PATH`; `forensic-scan.sh` imports only root-owned `go-w` `/usr/local/lib/dotfiles/forensics/`; zero `QML_XHR_ALLOW_FILE_READ=1`; QML uses `Loader`, `.qmlc` pruning, and `Text.PlainText`; Conky escapes telemetry via `conky_escape()` and `shlex.quote()`; `--internal-unlocked` requires `/run/dotfiles-gate/` token verification. |
| 3. Cryptographic & Policy-Seal Parity | Exact 16-surface parity across `policy-auth.sh`, `critfile-hashes`, and `health.py`; PKCS#8 AES-256-CBC `scrypt` KDF; no TOFU on missing pubkey pin; GPG `VALIDSIG` + `rc == 0` matching 40-hex fingerprint; MOK EKU `1.3.6.1.4.1.2312.16.1.2` (`CA:FALSE`, `digitalSignature`). |
| 4. Supply-Chain & CI Invariants | Version + SHA-256 pins in `config/apps/apps.toml`; Python `tarfile(..., filter="data")` + `realpath` containment; Debian 13 `nix-setup-systemd`; hash-pinned `protontricks` wheels; GitHub Actions pinned to 40-hex SHAs with `permissions: { contents: read }`. |
| 5. Filesystem Permission Hygiene | Zero group- or world-writable (`go-w`) repository files. |
| 6. Syntax, Static Analysis & AppArmor | Clean shell and Python syntax plus valid AppArmor profile parsing. |
| 7. Generic-OS Submodule Drift | Zero drift between `dotfiles/` and `Generic-OS/dotfiles/`. |

---

## Kerckhoffs Boundary Assessment

Assume an adversary has cloned this repository and knows every path, script, and rule:

| Category | Controls | Assessment |
|---|---|---|
| Kernel, hardware & crypto enforcement | LUKS2 FDE; Secure Boot + MOK + `lockdown=integrity`; UFW + `nftables` `dotfiles_egress`; USBGuard; PAM U2F YubiKey + `libpam.so.0` `/dev/tty` gate; regex-anchored `sudoers` + `use_pty`; Bubblewrap `sbx` + AppArmor 4.x; offline Ed25519 `policy.sig`; `+a` HMAC `allowlist-ledger.jsonl` & `seclog-append`; SHA-256 + GPG `VALIDSIG`; kernel `auditd`. | Holds against a repo-aware attacker; bypass requires breaking cryptography, stealing physical tokens/passphrase, or exploiting the kernel. |
| Userspace visibility & tripwires | Plasma `org.dotfiles.securitypanel`, i3 Conky, `sectop`, `net-defense-probe`, `critfile-hashes`, `collector-hashes.sha256`, opportunistic DoT. | Strong detection and tamper evidence, but UI runs as UID 1000, opportunistic DoT degrades if port 853 is blocked, and unconstrained `uid=0` can still call netlink/sysfs directly (detected within seconds; enforce hard lateral isolation on an upstream router/VLAN). |
| Commodity-only obscurity | Canary sentinels (`integrity.py`), Tier-1 user `seclog`, `/proc` process-name blacklists (`chisel`, `frpc`). | Catches automated malware (`integrity.py` needs `auditd` because `O_NOATIME` bypasses `atime`). Does not stop a targeted repo-aware attacker; rely on `sbx`, `nftables`, `fd->socket` checks, and Tier-2 logs. |

---

## Host-to-Dev-VM Trust Boundary

> **Warning:** Never run `./local_setup.sh` on a physical host directly from a `virtiofs` or shared folder mounted read-write inside a development VM. A compromised VM or rogue AI agent can alter scripts before host `sudo` executes them.

1. Pull changes into a host-local `0700` clone (for example, `~/.local/src/dotfiles`).
2. Review all incoming changes and verify signatures.
3. Run `./local_setup.sh security-audit` locally.
4. Execute `deploy` or `harden` from the host-local clone.
5. Record your Ed25519 public-key fingerprint off-host for independent tamper verification.

---

## Application Supply Chain (`config/apps/apps.toml`)

All third-party applications install through [`config/apps/apps.toml`](../config/apps/apps.toml) via `scripts/apps-cli.sh` and `scripts/install-methods/` (`apt`, `apt-pinned-repo`, `github-release`, `direct-deb`). See [apps.md](apps.md) and [`config/apps/README.md`](../config/apps/README.md) for schema details.

| Trust Pillar | Install Methods | Verification Mechanism |
|---|---|---|
| Apt repo signing | `apt-pinned-repo` | Verifies `config/system/etc/apt/keyrings/<name>-keyring.{asc,gpg}` against 40-hex `key_fingerprint`; DEB822 `.sources` pins `Signed-By:`. |
| SHA-256 pinning | `github-release`, `direct-deb` | Verifies 64-hex `sha256` (or `sha256_x86_64` / `sha256_aarch64`, set `""` for x86_64-only) before extraction. |
| Optional GPG signature | `github-release` | Imports `gpg_fingerprint` into an ephemeral homedir and requires `VALIDSIG` matching the pinned key. |

- **Verify pins (`scripts/verify-pins.sh`):** Exits `0` fresh and valid, `1` stale date (`--strict-fresh` promotes stale to `2`), `2` failed hash/GPG/keyring verification, `3` unknown `--app NAME`. Feeds `audit.sh`, `dotfiles-doctor.sh`, and HEALTH `supply chain`. Per-pin checks are non-bypassable (`INSTALL_SKIP_BUNDLE_CHECK=1` applies only to `install-shell.sh --offline` bundle manifests).
- **Refresh pins (`scripts/refresh-pins.sh`):** Updates `last_refreshed`, versions, and SHA-256 hashes in TOML without auto-committing so you review diffs before trusting bumps.
- **Rotate keys (`scripts/refresh-keys.sh --app NAME`):** Single-app interactive rotation (optional `--yes` for out-of-band verified rotations; no `--all` flag) logged to `~/.cache/dotfiles/key-rotations.log`.

---

## Root `su` Recovery If `sudo` Breaks

After `harden`, narrow `sudoers` intentionally blocks unattended `sudo bash`, which also prevents unattended `unharden`. If `sudo` fails or before running `unharden` remotely, re-broaden `/etc/sudoers.d/<user>` via `su`:

> **Warning:** If Debian's `root` account is locked without a password, you must boot recovery media to repair `/etc/sudoers.d/<user>`. Always validate edits with `visudo -c -f`.

```bash
su -c "cat > /etc/sudoers.d/$(whoami) <<EOF
$(whoami) ALL=(ALL) NOPASSWD: ALL
EOF
chmod 0440 /etc/sudoers.d/$(whoami) && /usr/sbin/visudo -c -f /etc/sudoers.d/$(whoami)"

./local_setup.sh unharden          # local host
python3 vm_automation.py unharden  # remote VM
```

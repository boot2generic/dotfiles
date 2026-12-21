# Security & Privacy

This guide covers the threat model the dotfiles assume, what's hardened
out-of-the-box, what's opt-in via the `harden` subcommand, and what's
left to the user.

---

## Threat model

These dotfiles target a **single-admin workstation or server** — laptop,
desktop, KVM VM, or headless/developer server (`--profile=headless` /
`--profile=dev-server`) — running on Debian 12+. The model assumes:

- The user is the only human with shell access.
- Local processes running as the user are *not* fully trusted (browser
  exploits, malicious npm/pip packages, supply-chain attacks, untrusted
  documents, or rogue AI/automation agents).
- Network adversaries can MITM unencrypted traffic or probe the host from
  a compromised LAN peer.
- **Disk encryption (LUKS) is configured at OS install time.** See the
  next section — this is a hard prerequisite for laptops, not an optional extra.
- Multi-user shared boxes where multiple untrusted humans share one host
  are **not** the target.

**In scope (defense-in-depth layers shipped in this repo):**
- **Kernel & boot integrity** — Secure Boot custom DKMS MOK signing +
  Linux Kernel Lockdown (`lockdown=integrity`, with an automatic unsigned-DKMS
  safety gate for NVIDIA 3080 Ti hosts so upgrades never black-screen).
- **First-party zero-telemetry eBPF event collector & outbound C2 guard** —
  `dotfiles-ebpf-guard` (`config/system/usr/local/lib/dotfiles/dotfiles-ebpf-guard.c`,
  compiled with `gcc -Werror` PIE+RELRO, zero third-party telemetry daemons,
  `RestrictAddressFamilies=AF_UNIX` in systemd) attaches kernel `cgroup/connect4`,
  `cgroup/connect6`, and `raw_tracepoint/sched_process_exec` hooks to catch
  sub-millisecond ephemeral connections and `/tmp`/`/dev/shm` execs while
  synchronously dropping Tier-1 C2/DROP prefixes via kernel `BPF_MAP_TYPE_LPM_TRIE`.
  Its `/run/dotfiles-ebpf/events.sock` stream enforces kernel `SO_PEERCRED`,
  `TracerPid==0`, clean `environ`, and in-process SHA-256 verification against
  root-owned immutable `/etc/dotfiles/collector-hashes.sha256` (`0600 root:root`),
  returning 0 bytes and firing a `TAMPER_SNIFF` alert on any unauthorized peer.
- **Application sandboxing, `hardened_malloc` & LSM confinement** — Bubblewrap (`sbx` /
  `sbx-offline` / `dotfiles-sandbox`, with opt-in `--hardened-malloc` and
  `./local_setup.sh hardened-malloc install`) masking `~/.ssh`, `~/.gnupg`, cloud
  tokens, keyrings, histories, and all live security telemetry (`/etc/dotfiles`,
  `/run/dotfiles-ebpf`, `/var/log/dotfiles`, `/var/lib/dotfiles`) while mounting
  persistence paths read-only, paired with an AppArmor 4.x viewer policy
  (`dotfiles-sandboxed-viewers`).
- **Outbound lateral-pivot containment** — standalone `nftables`
  `table inet dotfiles_egress` blocking unprivileged RFC1918 SYNs to
  SSH/SMB/RDP/WinRM/VNC ports while logging `[DOTFILES PIVOT BLOCK]`.
- **USBGuard & hardware PAM U2F `sudo`** — kernel USB peripheral allowlisting
  with zero-lockout HID guard (`scripts/usbguard-ctl.sh`) and physical-touch
  YubiKey/FIDO2 `sudo` enforcement (`scripts/yubikey-pam.sh`).
- **Step-up Policy Authorization & Offline Ed25519 Policy Seal** —
  `scripts/policy-auth.sh` enforces interactive `/dev/tty` PAM (+ YubiKey)
  authentication even when called as `uid=0` (`root`), locks policy files
  immutable (`chattr +i`), and optionally signs all 7 security policy files
  with an AES-256-encrypted offline-passphrase Ed25519 key (`./local_setup.sh policy-key`).
- **Browser fingerprint resistance** — the apps subsystem ships
  **Mullvad Browser** alongside Firefox ESR / LibreWolf with policies-driven
  privacy settings. Full arkenfox-grade tuning on Firefox remains on the user.

---

## Prerequisite: full-disk encryption (LUKS)

**The laptop baseline is not safe without LUKS.** Several controls in
this repo (zsh history hardening, narrow sudoers, Mullvad config
permissions, WireGuard key-file modes) protect against malicious
*processes* on a running system. None of them protect a *powered-off*
or *suspended* machine from a thief who removes the disk and reads it
on another box. On a laptop — which is the threat model that
distinguishes a portable from a server — that is the dominant risk.

These are not problems the dotfiles can fix; LUKS is an installer-time
choice. To meet the threat model:

- **At Debian install time**, choose "Guided — use entire disk and
  set up encrypted LVM" (or the equivalent in the manual partitioner).
  Pick a passphrase you can memorise; use a hardware token for the
  recovery key if you have one.
- **Do not configure auto-unlock** at boot via TPM unless you have
  separately enabled measured boot — a TPM that releases the key to
  any kernel boot does not protect against evil-maid attacks.
- **Always lock the screen** before walking away (`Mod+Shift+x` or
  `Mod+Delete` per these dotfiles). LUKS only protects you while the
  machine is off; a logged-in unlocked session is fully exposed.
- **Hibernate, don't suspend**, when leaving the laptop unattended for
  long periods. Suspend keeps the LUKS key in RAM. (Hibernate has its
  own caveats — the swap partition must be on the encrypted LVM.)

The desktop workstation is generally a lower-risk environment
(physically controlled, no transit), so LUKS there is a judgement
call rather than a hard requirement — but the dotfiles' threat model
otherwise still applies.

---

## Hardening modes

The dotfiles have **two distinct security postures**:

| Mode      | When                          | sudo policy        | firewall | DNS                    | auto-updates |
|-----------|-------------------------------|--------------------|----------|------------------------|--------------|
| Install   | While running `setup`         | NOPASSWD ALL       | none     | NetworkManager / dhcpcd | off          |
| Hardened  | After `./local_setup.sh harden` | Narrow Cmnd_Alias | ufw deny | systemd-resolved opportunistic DoT (Cloudflare + Quad9; Google plain `8.8.8.8` fallback) | enabled |

`setup` deliberately uses the permissive *install* mode so the
provisioning pipeline doesn't prompt for a password every five seconds.
You're meant to flip to *hardened* mode the first time everything works:

```bash
./local_setup.sh setup            # install (interactive)
./local_setup.sh harden           # tighten — once
```

### Am I hardened right now?

A hardened system used to look identical to an unhardened one. Three
surfaces now make the posture obvious at a glance:

- **`./local_setup.sh status`** — a read-only dashboard: hardened-vs-install
  mode, disk encryption (LUKS), supply-chain pins, baseline drift, and
  recent security alerts, aggregated from `audit.sh` / `verify-pins.sh` /
  `seclog` so you run one command instead of six.
- **zsh login banner** — one line at session start: `✓ hardened …` or
  `⚠ INSTALL MODE — …`. Shown once per login session.
- **HEALTH panel** — the top two rows are `hardening` (green when
  hardened, yellow in install mode) and `disk crypto` (LUKS on `/`).
  Rendered by the conky window on the i3 path and by the
  `org.dotfiles.securitypanel` desktop widget on the plasma path —
  same checks, same helpers, same state files.

These read a world-readable marker `/etc/dotfiles-hardened` (written by
`harden`, removed by `unharden`) — necessary because the narrow sudoers
file itself is root-only, so an unprivileged shell can't infer the mode
from it. If you hardened before this marker existed, re-run `harden`
once to create it.

> **Tool exit codes** are unified across the suite for cron/scripting:
> `0` all clear · `1` warn/stale · `2` bad · `3` usage/tool-fault.
> (`audit.sh` previously used `1` for bad; it now uses `2`, matching
> `verify-pins.sh` and `dotfiles-doctor.sh`.)

If you ever need to re-run `setup` (after editing the dotfiles, say),
unharden first to give the install pipeline broad sudo:

```bash
./local_setup.sh unharden
./local_setup.sh setup
./local_setup.sh harden
```

---

## What's hardened out-of-the-box

These apply unconditionally — no opt-in needed.

### `vm_automation.py` SSH credentials
- **No hardcoded password.** Earlier revisions of this repo embedded a
  literal password constant; that has been removed. The script tries
  SSH key auth first; only if `ssh -o BatchMode=yes …` fails does it
  fall back to a 0600 password file (preferred) or the deprecated
  `$VM_PASS` env var (with a warning).
- **No `sshpass -p`.** The `-p <password>` form leaks credentials into
  every running process's argv (`ps -ef`). We use `sshpass -e` (env-var
  mode) so the password is read from `$SSHPASS` only inside the
  subprocess env block.
- **0600 password file preferred over `$VM_PASS`.** Env vars are
  visible in `/proc/<pid>/environ` to the same UID and tend to leak
  into shell history files and tmux scrollback. The script reads from
  `$XDG_CONFIG_HOME/dotfiles/vm_pass` if present and refuses any mode
  wider than 0600.
- **`VM_HOST` is not committed to git.** The script requires
  `VM_HOST=<ip-or-hostname>` in the environment — there is no default
  IP in the source, so a stale checkout cannot accidentally target a
  prior owner's VM.
- **Pexpect logging is force-disabled.** `child.logfile = None` runs
  after every `_spawn_ssh()` so an accidental hook can't capture the
  bootstrap-time `su` password to disk.

To eliminate the password file entirely once SSH key auth works:
```bash
export VM_HOST=<ip-or-hostname>
ssh-copy-id "${VM_USER:-generic}@${VM_HOST}"
shred -u ~/.config/dotfiles/vm_pass 2>/dev/null
unset VM_PASS
```

### Mullvad keyring fingerprint pinning
Both scripts download the Mullvad apt-repo signing key, then call
`gpg --show-keys --with-colons` and **assert** that:
1. the keyring contains exactly **one** public-key block
2. that key's fingerprint matches `MULLVAD_KEY_FINGERPRINT`

Either condition failing aborts the install with no apt source added.
The "exactly one" check defeats a transition-period attack where an
attacker prepends the expected key with a benign-looking key and
appends a malicious one — apt would have trusted both.

To override during a key rotation:
```bash
MULLVAD_KEY_FINGERPRINT=<new-fp> ./local_setup.sh setup
```

### No `curl | sh` for installers
- **oh-my-zsh:** plain `git clone --depth=1 …/ohmyzsh.git ~/.oh-my-zsh`.
  Skips the upstream `install.sh` entirely (its only other job is to
  write a default `~/.zshrc`, which we overwrite a moment later anyway).
- **starship:** downloads the architecture-matched tarball directly
  from the GitHub release page (`starship-x86_64-…tar.gz`), fetches the
  `.sha256` sidecar, runs `sha256sum -c`, only then extracts. A
  compromised CDN can't ship a backdoored binary without also
  compromising the GitHub release.
- **JetBrainsMono Nerd Font:** downloads `JetBrainsMono.zip` from the
  pinned `v3.3.0` release AND the same release's `SHA-256.txt`
  manifest, then `sha256sum -c` against the manifest line for our
  specific zip.  Manifest tampering is detected in lockstep with zip
  tampering since both files come from the same GitHub Release that
  the maintainer signs together.

### Plugin pinning (lazy.nvim)
Earlier revisions pinned the moving branches `branch = "0.1.x"`
(telescope) and `branch = "master"` (nvim-treesitter) — a maintainer
who could push to those branches could ship arbitrary code into the
next `:Lazy update`.  Both are now pinned to specific tags:
- `telescope.nvim` → `tag = "0.1.8"`
- `nvim-treesitter` → `tag = "v0.9.3"`

Other plugins were already tag-pinned (`mason.nvim v1.11.0`,
`mason-lspconfig.nvim v1.32.0`, `nvim-lspconfig v1.8.0`).  To upgrade,
edit the tag in `~/.config/nvim/init.lua` and `:Lazy sync`.

### File permissions
- `/etc/wireguard/`: `chmod 700` on the dir, `chmod 600` on `*.conf`,
  enforced by `deploy_phase`. WireGuard configs hold a private key in
  cleartext — `wg-quick` warns on permissive perms but the warning is
  easy to miss.
- `~/.zsh_history`: `chmod 600` enforced both at deploy time AND on
  every shell start (in `.zshrc`).  The shell-start chmod loop also
  covers `~/.fzf_history`, `~/.python_history`, `~/.lesshst`,
  `~/.sqlite_history`, `~/.mysql_history`, `~/.psql_history`,
  `~/.gdb_history`, and `~/.lua_history` — any of which can capture
  an accidentally-typed credential.
- `HISTORY_IGNORE` glob in `.zshrc` drops commands matching
  `*PASSWORD*`, `*TOKEN*`, `*SECRET*`, `mullvad account login*`,
  `wg set * private-key*`, `export *_KEY=*`, etc., before they hit
  history. Combined with `HIST_IGNORE_SPACE` you get two layers — the
  glob catches the obvious cases, the space-prefix lets you opt out
  ad-hoc.
- Lockscreen overlay PNG: `mktemp` + `chmod 600` + cleanup trap on
  `EXIT/INT/TERM`. The previous `/tmp/.lockscreen_$(id -u).png` was a
  predictable path readable by other users on a multi-user box.
- Conky state files: `$XDG_RUNTIME_DIR/conky/{netstat_bw,newprocs}` —
  `/run/user/$UID` is mode 0700 (per-user, wiped on logout).  Falls
  back to `~/.cache/conky/` on systems without logind.  Each file
  written via `os.open(... O_CREAT, 0o600)` so the perms hold even
  through user umask changes.  Previous `/tmp/.conky_*` paths leaked
  every active connection's destination + bytes-transferred to any
  other local user.

### Apt-source modifications are additive, not in-place (local_setup.sh)
`local_setup.sh` enables non-free apt access by writing a deb822
**drop-in** at `/etc/apt/sources.list.d/dotfiles-non-free.sources`.
It never modifies `/etc/apt/sources.list` or
`/etc/apt/sources.list.d/debian.sources` in place. To roll back, just
delete the drop-in:

```bash
sudo rm /etc/apt/sources.list.d/dotfiles-non-free.sources
sudo apt update
```

`vm_automation.py` is older and still uses an **in-place** edit for its
`enable_nonfree_repos()` (legacy path; called automatically when
`--nvidia` is set). It copies each modified file to
`<path>.bak.YYYYMMDD-HHMMSS` (mode 0600) before the edit so
`mv …bak.* path` is the rollback. Backups older than 30 days are
auto-pruned at the start of each invocation.

### sudoers content never appears on a command line
The `_install_sudoers` helper used to ship the new sudoers content as
a base64 blob inside `sudo bash -c '<script with embedded blob>'`.
That meant the full sudoers file (including the username and every
Cmnd_Alias) was visible in `ps -ef` for the brief window the command
ran AND in any audit log capturing argv (auditd, journald with
verbose levels).  The current implementation `scp`s the content to a
private temp file on the VM, then the remote script just reads from
disk — no sensitive content lands in argv.

---

## What `harden` does (opt-in)

### 1. Narrow sudo NOPASSWD
Replaces `/etc/sudoers.d/<user>` from `<user> ALL=(ALL) NOPASSWD: ALL`
with a `Cmnd_Alias` allowlist:

```
DOTFILES_VPN → wg show, systemctl start/stop/restart wg-quick@*
               ls /etc/wireguard
DOTFILES_APT → apt-get update, apt-get clean, apt-get autoclean
DOTFILES_SVC → systemctl restart polybar / picom / lightdm
DOTFILES_NET → ss -nlp / -nip / -tl-nlp / -ul-nlp / -ta-nip / -ua-nip
               / -wa-nip, /usr/local/lib/dotfiles/critfile-hashes,
               /usr/local/lib/dotfiles/disk-boot-probe,
               /usr/local/lib/dotfiles/net-defense-probe
DOTFILES_AUD → ausearch --input-logs -i -k integrity -ts recent
```

> **Important**: `wg-quick up/down *` and `ausearch *` wildcards were
> removed because `wg-quick up /tmp/evil.conf` executes arbitrary
> `PreUp`/`PostUp` shell commands as root, and arbitrary `ausearch -if`
> paths weaken least privilege. WireGuard activation uses fixed
> `systemctl start/stop/restart wg-quick@*` units (reading only
> `/etc/wireguard/*.conf`), integrity hashing uses the zero-arg
> `/usr/local/lib/dotfiles/critfile-hashes` helper, and `ausearch` is
> pinned to exact arguments. Earlier `apt-get -y install *` wildcards were
> also removed so `sudo apt install <package>` always requires a password.
> If you need to re-run `setup` (which uses apt freely), `unharden`
> first and `harden` again afterwards.

After `harden`, **arbitrary `sudo`** (including `sudo bash`,
`sudo -i`, `sudo nano /etc/...`, `sudo apt install …`) prompts for your
password. The day-to-day commands the dotfiles need (VPN toggling,
running `apt update`, viewing socket info) stay passwordless.

The new sudoers file is validated with `visudo -c -f` *before*
installation — a syntactically broken sudoers file would lock you out
of root entirely.

### 2. ufw (firewall)
- `default deny incoming`, `default allow outgoing`
- `allow ssh` is added **before** `ufw enable` so the in-progress SSH
  session survives.
- That's it — no port allowlist for printers/cast/etc., add those
  yourself if you need them.

### 3. unattended-upgrades (security-only)
- Installs `unattended-upgrades` + `apt-listchanges`.
- Drops `/etc/apt/apt.conf.d/20auto-upgrades` to drive the daily timer.
- Drops a managed `/etc/apt/apt.conf.d/50unattended-upgrades` from
  `config/system/etc/apt/apt.conf.d/50unattended-upgrades` whose
  `Origins-Pattern` allowlist contains **only `Debian-Security`** labels.
  This deliberately avoids the standard Debian default of also including
  stable + stable-updates + backports + proposed-updates — that combination
  silently auto-bumps point releases under you, which is the historic
  footgun. CVEs install automatically; feature releases still need a
  manual `apt upgrade`.
- If `mailx` (`bsd-mailx` / `s-nail`) is installed, also drops a
  `51unattended-upgrades-mail` snippet that emails root on change.
  Without mailx the journal is the only audit trail
  (`journalctl -u unattended-upgrades.service`).

### 4. auditd rules (identity / sudoers / modules / mount)
- Installs `auditd` + `audispd-plugins`.
- Drops `config/system/etc/audit/rules.d/dotfiles.rules` into
  `/etc/audit/rules.d/dotfiles.rules` and loads it via
  `augenrules --load` (or `systemctl restart auditd` on very old hosts).
  Other `rules.d/` files are left untouched — `unharden` removes only
  our rule file.
- Logged surface:
  - `-w /etc/{passwd,group,shadow,gshadow} -p wa -k identity`
  - `-w /etc/sudoers* -p wa -k sudoers`
  - `init_module` / `finit_module` / `delete_module` on b64 *and* b32 (`-k modules`)
  - `mount` / `umount2` syscalls (`-k mount`)
  - `execve` of `sudo`/`su` is shipped **commented out** under
    `-k privesc`; uncomment if you want it (verbose on a desktop).

Query the resulting events:

```bash
sudo ausearch -k identity --start today
sudo ausearch -k sudoers  --start week-ago
sudo ausearch -k modules  --start today
sudo ausearch -k mount    --start today --interpret
sudo auditctl -l                                    # what's loaded now
```

The Debian-Level-2 / CIS "process accounting on every syscall" rules
are intentionally **not** shipped — on a single-user workstation they
flood logs without changing the threat picture. Add them by hand if
you're using these dotfiles on a multi-user box.

### 5. systemd-resolved + DNS-over-TLS (opportunistic)

`harden_dot()` (which **replaces** the older `harden_dns` /
`dhcpcd + static domain_name_servers=…` path entirely) installs
`systemd-resolved` if missing and drops two managed files:

- `/etc/systemd/resolved.conf.d/cyberpunk-dot.conf` from
  `config/system/etc/systemd/resolved.conf.d/cyberpunk-dot.conf`:
  - `DNSOverTLS=opportunistic` — try DoT first, fall back to plain
    DNS when TCP/853 is blocked or the cert doesn't validate.
  - `DNSSEC=allow-downgrade` — validate signatures when the upstream
    supports them, don't NXDOMAIN every lookup when it doesn't.
  - `DNS=1.1.1.1#cloudflare-dns.com 1.0.0.1#cloudflare-dns.com
    9.9.9.9#dns.quad9.net` — Cloudflare + Quad9 with the `#name`
    SNI/cert-CN hints resolved uses to authenticate the TLS
    connection. (Without `#name`, opportunistic mode has no
    expected-CN to compare and skips DoT entirely.)
  - `FallbackDNS=8.8.8.8 8.8.4.4` — Google as plain (no `#name`)
    last resort if every primary is unreachable. Liveness over
    privacy; remove the line if you'd rather hard-fail in that case.
- `/etc/NetworkManager/conf.d/cyberpunk-dns.conf` (`[main]
  dns=systemd-resolved`) — NM stops fighting `/etc/resolv.conf` on
  every connection event and pushes per-link DNS into resolved via
  D-Bus instead. This preserves per-link DNS for VPN / corporate
  resolvers under our global DoT policy.

Then atomically `ln -sf /run/systemd/resolve/stub-resolv.conf
/etc/resolv.conf` (defensive `chattr -i` first, in case an older
hardening guide pinned the file immutable), `systemctl reload
NetworkManager`, `systemctl restart systemd-resolved`.

#### The "opportunistic" trade-off

`opportunistic` is deliberately not `yes` (strict). The threat model
here is a **roaming laptop on untrusted wifi** — and strict mode is
unworkable on two real-world networks:

- **Captive portals** (hotels, airports, conferences) typically block
  TCP/853 outbound. A strict policy can't resolve
  `captive.portal.example` to even load the login page; the user is
  bricked.
- **Enterprise networks** sometimes MITM all TLS, including DoT, with
  an internal CA. Strict refuses to trust the cert and bricks the user
  identically.

Opportunistic mode degrades gracefully in both: encrypted when
the upstream supports it, plain DNS when it doesn't.

The cost is **RST-downgradability**: a hostile network can drop your
TCP/853 SYN with an RST and force you back to plain DNS, where they
can see (and potentially tamper with) every query. The conky `DoT`
row (`check_dot()` in `~/.config/conky/health.py`, see "Conky security
monitoring" below) tells you when this is happening:

| Conky `DoT` state | Meaning |
|---|---|
| `OK active on <iface>` | `+DNSOverTLS` on the default-route link — encrypted. |
| `WARN fallback (plain)` | `-DNSOverTLS` — resolved is configured but the upstream isn't honouring it. Treat DNS as visible; consider routing over Mullvad. |
| `DIM not configured` | systemd-resolved isn't running — you haven't `harden`ed, or `unharden` undid it. |

`unharden` reverses **all five** changes — sudoers back to broad
NOPASSWD, ufw disabled, unattended-upgrades off, auditd
`dotfiles.rules` removed (other rules.d/ entries left alone), and
`unharden_dot()` drops both `cyberpunk-*.conf` drop-ins, removes the
`/etc/resolv.conf` symlink **before** stopping resolved (so there's no
window of missing nameservers), reloads NM, kicks the active
connection if NM didn't rewrite `/etc/resolv.conf` on reload alone,
and disables `systemd-resolved`.

---

## What's still on you

These the dotfiles can't or shouldn't automate:

### Disk encryption
LUKS at OS install time. The dotfiles' `chmod 600` policies on
`~/.zsh_history`, `/etc/wireguard/*.conf`, etc. are mostly defence-in-
depth — they don't help if your disk is unencrypted and you lose the
laptop.

### Mullvad account number
The Mullvad daemon refuses to connect until you log in. The account
number IS the only credential — treat it like a password.

```bash
mullvad account login <16-digit-number>      # store ONLY in your password manager
mullvad account get                          # confirm
```

The `HISTORY_IGNORE` pattern catches `mullvad account login *` so it
won't end up in `~/.zsh_history`. Confirm with `tail ~/.zsh_history`
after running it.

### Browser hardening
The dotfiles install **two** browsers via the apps subsystem and bind
both in i3:

- `Mod+b` → `librewolf` (when present) or `firefox-esr` (the apt-backed
  baseline; ships with a policies.json that force-installs uBlock
  Origin, KeePassXC-Browser, Privacy Badger, ClearURLs, LocalCDN,
  Multi-Account Containers and locks telemetry off).
- `Mod+Shift+b` → `mullvad-browser` — [Mullvad
  Browser](https://mullvad.net/en/browser), fingerprint-resistant
  Firefox fork from Mullvad. Installed from Mullvad's signed apt repo
  (same key as the VPN). Ships a minimal extension set (uBlock +
  KeePassXC only) to preserve Mullvad's anonymity-set.

For a paranoid Firefox baseline, additionally install
[arkenfox-user.js](https://github.com/arkenfox/user.js/) into the
profile dir — kills fingerprinting vectors beyond what the policies
file can cover.

### SSH key passphrase
`ssh-copy-id` to the VM works for both passphrase-less and protected
keys. For a development laptop, a passphrase + ssh-agent is the right
posture. Yubikey-resident keys (`ssh-keygen -t ed25519-sk`) are even
better.

### Mullvad GUI telemetry
After login, in the GUI: Settings → "Beta program"  / "Help us improve"
should be reviewed. Mullvad's defaults are conservative but worth
double-checking each major release.

### Plugin commit pinning (lazy.nvim, oh-my-zsh, tpm)
We pin lazy.nvim plugins to **branches/tags**, not commits. A
compromised maintainer account can move tags. For a paranoid posture:

```lua
-- in init.lua
{ "telescope.nvim", commit = "abcd1234..." }
```

Look up each plugin's current SHA, paste it in. Trade-off: explicit
upgrades only (`:Lazy update`, manually re-paste SHAs).

### Sensitive command audit
`harden` now installs `auditd` and ships
`config/system/etc/audit/rules.d/dotfiles.rules` for identity files,
sudoers, kernel modules, and mount/umount syscalls (see "What `harden`
does" → §4 above). If you want a forensic record of every `sudo`
invocation specifically, uncomment the `execve(sudo)` / `execve(su)`
rule in `dotfiles.rules` (it's shipped commented under `-k privesc`)
and `sudo augenrules --load`. Verbose — only worth it if you're
actively chasing an incident.

### USB / hardware key control
- **USBGuard (`scripts/usbguard-ctl.sh`):** armed automatically on installed
  systems by `./local_setup.sh harden` (deliberately kept disabled on live
  Generic-OS USB boots so unknown hardware never locks out keyboards).
  Generates `/etc/usbguard/rules.conf` (`0600 root:root`, `chattr +i`) from
  attached peripherals, refuses activation if any connected HID keyboard lacks
  an explicit `allow` rule, preserves existing policy across `harden` re-runs,
  and gates new device approvals (`./local_setup.sh usb-allow <id|vid:pid>`)
  through `scripts/policy-auth.sh`.
- **Hardware PAM U2F / YubiKey `sudo` (`scripts/yubikey-pam.sh`):**
  opt-in via `./local_setup.sh yubikey-enroll` + `./local_setup.sh yubikey-enable`.
  Stores enrolled FIDO2 keys root-owned and immutable (`0644 root:root`, `+i`)
  at `/etc/dotfiles/u2f_keys` and requires physical touch before password auth
  in `/etc/pam.d/sudo`.

---

## Step-Up Policy Authorization, Ed25519 Policy Seal & Root-Tamper Boundaries

What stops a threat actor who reads this repository and gains code execution
from running `./local_setup.sh lan-allow`, `./local_setup.sh usb-allow`, or
`./local_setup.sh unharden`?

### 1. Eliminating unprivileged (UID 1000) allowlist poisoning
User-writable allowlists (`~/.config/dotfiles-local/trusted-lan.txt` and
`~/.config/dotfiles-local/usb-allowlist.txt`) and environment overrides
(`DOTFILES_USB_ALLOWLIST`) are **refused and ignored** across
`egress-lan-ctl.sh`, `usbguard-ctl.sh`, `health.py`, and `auto_baseline.py`.
Authoritative allowlists live exclusively in root-owned, non-group/world-writable,
`chattr +i` immutable files: `/etc/dotfiles/trusted-lan.conf`,
`/etc/dotfiles/usb-allowlist.conf`, and `/etc/usbguard/rules.conf`.

### 2. Closing cached `sudo` tickets and the `uid=0` (`root`) `sudo` bypass
- Hardened sudoers installs `/etc/sudoers.d/dotfiles-hardening-defaults`:
  `Defaults:<user> timestamp_timeout=1, tty_tickets, use_pty, passwd_tries=3`
  (1-minute per-TTY isolated PTY ticket; `use_pty` blocks `TIOCSTI` injection).
- Every policy-relaxing command (`lan-allow`, `usb-allow`, `unharden`,
  `yubikey-disable`, `egress-lan-ctl.sh --disable`, `usbguard-ctl.sh disable|regenerate`,
  `secureboot-mok.sh disable-lockdown`) routes through
  **[`scripts/policy-auth.sh`](../scripts/policy-auth.sh)**:
  1. **Interactive `/dev/tty` required:** headless, cron, daemon, or agent RCE
     fails immediately.
  2. **Ticket wipe:** executes `sudo -k` both **before** and **after** the action.
  3. **Direct `libpam.so.0` verification even for `uid=0` (`root`):** normally
     `/usr/bin/sudo` skips PAM completely when `EUID == 0` (or `NOPASSWD: ALL`).
     `policy-auth.sh` invokes `libpam.so.0` (`pam_start("sudo", owner_user)`)
     directly over `/dev/tty`. Because `/etc/pam.d/sudo` has no `pam_rootok.so`,
     **even `root` must enter the human owner's password AND physically touch
     the enrolled YubiKey (`pam_u2f.so`)** to run those commands.

### 3. Offline-passphrase Ed25519 Policy Seal (`./local_setup.sh policy-key`)
Enroll a dedicated offline **Policy Passphrase** (separate from your Linux
login password and never stored in `/etc/shadow`):

```bash
./local_setup.sh policy-key      # creates AES-256-encrypted /etc/dotfiles/policy.key.enc
./local_setup.sh policy-verify   # zero-prompt live Ed25519 verification
```

- The encrypted Ed25519 private key (`/etc/dotfiles/policy.key.enc`, `0600 +i`)
  is decrypted only in RAM via an anonymous file-descriptor pipe (`-passin fd:<r>`,
  never on CLI argv or disk) to sign a canonical 8-file SHA-256 manifest
  (`/etc/dotfiles/policy.sig`) covering:
  `dotfiles.rules`, `allowlist-anchor.state`, `trusted-lan.conf`, `u2f_keys`,
  `usb-allowlist.conf`, `dotfiles-egress.nft`, `/etc/pam.d/sudo`, and
  `/etc/usbguard/rules.conf` (missing files serialize as `ABSENT`, so deleting
  a file also breaks the seal).
- The public-key SHA-256 fingerprint is pinned in
  `~/.local/state/dotfiles/policy-pubkey.fpr` and logged to Tier-2 seclog.
- Every 5 seconds, `health.py` (`policy seal` check) verifies `/etc/dotfiles/policy.sig`
  against live hashes from `critfile-hashes` with zero user prompts.

### 4. Honest single-kernel boundary when an attacker has unconstrained `root`
Inside a single Linux kernel, a fully unconstrained `uid=0` attacker holding
`CAP_NET_ADMIN` + `CAP_LINUX_IMMUTABLE` is not forced to call `./local_setup.sh` —
they can run `chattr -i`, edit files, or talk directly to netlink/sysfs (`nft`,
`systemctl stop usbguard`). No user-space script password can physically stop
unconstrained kernel-capable `root` from issuing syscalls. Instead, four
overlapping layers **constrain and expose** direct root tampering immediately:

1. **Capability-bounded root blocked by `chattr +i`:** containerized or
   systemd-sandboxed root exploits without `CAP_LINUX_IMMUTABLE` receive `EPERM`.
2. **Unforgeable cryptographic alert:** full `root` cannot forge
   `/etc/dotfiles/policy.sig` without knowing the offline Policy Passphrase, and
   replacing `policy.pub` trips the pinned fingerprint → instant RED `BAD` in
   `policy seal`.
3. **Live kernel state verification + `auditd`:** `net-defense-probe` inspects
   the live kernel `nft list table inet dotfiles_egress` ruleset and compares
   live `@trusted_lan4` elements against `/etc/nftables.d/dotfiles-egress.nft`,
   `health.py` checks `usbguard.service` against `/etc/dotfiles-hardened`, and
   `auditd` (`-k policy_tamper`) logs writes/attribute changes to `/etc/dotfiles`,
   `/etc/nftables.d`, `/etc/usbguard`, `/etc/pam.d/sudo`, and AppArmor policies.
4. **Kernel & external perimeter:** `lockdown=integrity` + Secure Boot blocks
   `uid=0` from loading unsigned kernel rootkits or patching kernel memory; for
   hard lateral-movement isolation that survives full local `root` compromise,
   enforce VLAN/egress firewall rules on an upstream router/switch outside the host.

### 5. Tamper-Proof Allowlist Ledger & Live Desktop Visibility (`ALLOWLISTS`)
- **`/var/log/dotfiles/allowlist-ledger.jsonl`** (`0640 root:<grp>`, `chattr +a`,
  never rotated) records every authorized (`policy-auth.sh`) and unauthorized
  (`net-defense-probe` live observer) change to LAN egress & USBGuard allowlists,
  chained with a root-only 256-bit HMAC secret (`/etc/dotfiles/ledger.hmac`, `0600 +i`)
  and anchored in `/etc/dotfiles/allowlist-anchor.state` (sealed inside the offline
  Ed25519 `policy.sig`).
- **Hit-and-run transient add+remove detection:** if a threat actor temporarily
  adds an IP or USB device and removes it seconds later to restore the original
  files, `allowlist-ledgerctl observe` permanently seals both the unauthorized
  `+add` and `-remove` records and latches a RED `TRANSIENT ADD+DEL` alert in
  `ALLOWLISTS (LAN & USB)` (Plasma widget, i3 Conky, `sectop`), `allowlist log`,
  and desktop notifications until the human investigates and runs
  `./local_setup.sh allowlist-ack` (gated by PAM/YubiKey + Policy Passphrase).

---

## Actual Security vs. Security Theater (Kerckhoffs Review)

Assuming an adversary has `git clone`d this entire repository and knows every
path, regex, and script:

| Category | Controls | Honest Assessment |
|---|---|---|
| **Actual Security** (kernel / hardware / cryptographic) | LUKS FDE; Secure Boot + MOK-signed DKMS + `lockdown=integrity`; UFW inbound deny + `nftables` `dotfiles_egress` RFC1918 block; USBGuard kernel authorization; hardware PAM U2F YubiKey + `libpam.so.0` `/dev/tty` step-up (`policy-auth.sh`); zero-wildcard regex-anchored sudoers (`^...$`) + `use_pty`/`tty_tickets`; hardened Bubblewrap `sbx` (`--new-session`, `--ro-bind $HOME`, no D-Bus/X11, fail-closed) + AppArmor 4.x; offline-passphrase Ed25519 `policy.sig`; root-owned `+a` HMAC-chained `allowlist-ledger.jsonl` & rate-limited `seclog-append`; SHA-256 + GPG `VALIDSIG` pin verification; kernel `auditd` | Holds even against a repo-aware attacker: bypass requires breaking cryptography, stealing physical hardware/offline passphrase, or a kernel/VFS exploit. |
| **Telemetry & Tripwires** (visibility, not hard prevention) | Plasma `org.dotfiles.securitypanel`, i3 Conky, `sectop`, `net-defense-probe`, `critfile-hashes`, `collector-hashes.sha256`, `DNSOverTLS=opportunistic` | Strong detection & root-verified tamper evidence, **but** UI processes run as UID 1000 (an *unconfined* UID-1000 attacker outside `sbx`/AppArmor shares your graphical session), opportunistic DoT degrades if an active MITM blocks port 853, and unconstrained `uid=0` can still talk directly to netlink/sysfs (exposed within seconds, not prevented at the router). |
| **Commodity-Only / Partial Obscurity** | Honeytoken sentinels (`~/.aws/credentials.bak`, `~/.ssh/id_rsa_old`, `~/Documents/passwords.txt` in `integrity.py`); Tier-1 unhardened user seclog (`~/.local/state/dotfiles/security.log`); `/proc` process-name blacklists (`chisel`, `frpc`) | Catches blind/automated commodity malware (honeytokens work *only* with `auditd` armed, since `O_NOATIME` bypasses the `atime` check). Does **not** stop a repo-aware targeted attacker who knows the public default sentinel paths or renames a binary — rely on `sbx`, `nftables` egress blocking, `fd→socket` reverse-shell detection, and Tier-2 root logs instead. |

---

## Security monitoring (always-on, top-right of screen)

The three security-oriented surfaces run continuously while you're
logged in — the native `org.dotfiles.securitypanel` widget on Plasma, the
Conky HUD + Polybar `security` pill + `$mod+Shift+s` `sectop` scratchpad on i3,
and the `btop`-style **`sectop`** (`secpanel`) interactive terminal console over
SSH / `tmux` on headless and developer servers (with `--once` / `--json` / `--mode`
snapshot modes, `[v]` live raw-socket view toggle, and OSC 52 clipboard copy). Same
checks, same helper scripts — still under `~/.config/conky/` so every profile shares
one data layer — and the same state files. They're not a replacement for proper EDR —
they're cheap visual indicators that complement auditd's forensic log, and the same
checks are also available from the CLI via `scripts/audit.sh` and
`scripts/dotfiles-doctor.sh` (see [`readme/system.md`](system.md) → "Drift monitoring"
and "Security monitoring").

### Telemetry modes (`workstation` vs. `server`) & App Traffic Profiling

Controlled by root-owned `/etc/dotfiles/telemetry-mode` (fallback `~/.config/dotfiles/telemetry-mode`),
set automatically during install/deploy and switchable anytime via
`./local_setup.sh telemetry-mode <workstation|server>` or `--telemetry-mode=`:

- **`workstation` mode** (default on `--plasma` / `--i3` with desktop apps):
  - **Provenance-verified App Traffic Verdicts (`netstat.py` + `proc_forensics.py`):**
    Browsers (Zen, Firefox, LibreWolf, Mullvad Browser, Chromium/Chrome/Brave/Vivaldi),
    chat/voice clients (Discord, Signal Desktop, Telegram, Element, Slack), mail clients
    (Thunderbird, aerc), and desktop apps (Obsidian, VSCodium, Spotify) are verified via
    `/proc/<pid>/exe` (root-owned immutable binary with a full root-owned non-user-writable
    ancestor chain under `/usr`, `/usr/share`, `/opt`, `/nix/store`, `/snap`, `/var/lib/flatpak`,
    a kernel-inode-verified read-only System Flatpak `/app/...` mount, or a device-bound
    root-owned `.AppImage` FUSE mount supporting modern Type-2 `zstd` `/proc/self/fd/<N>`
    runtimes) AND runtime integrity (zero `TracerPid`, zero unverified
    `LD_PRELOAD`/`LD_AUDIT`/`ELECTRON_RUN_AS_NODE`/`NODE_OPTIONS`/`--inspect`).
  - **Process-name vs. binary anti-masquerading (`verify_process_identity()`):**
    Validates that every socket-owning and live `/proc` process's visible `comm` and
    `argv[0]` genuinely match its real `/proc/<pid>/exe` binary — defeating `exec -a`,
    `prctl(PR_SET_NAME)`, fake kernel threads (`[kworker/0:1]` → `[SPOOF:KTHREAD!]`),
    unverified `/memfd:` payloads (`[MEMFD!]`), desktop app impersonators (`[FAKE!]zen←python3.13`),
    and protected system daemon spoofs (`[SPOOF!]`).
  - **Known local/LAN & `trusted-lan.conf` route awareness:** Parses `/proc/net/route`,
    `/proc/net/ipv6_route`, `/etc/resolv.conf`, and `/etc/dotfiles/trusted-lan.conf`
    so authorized local traffic from verified apps (router gateway like `192.168.1.1`,
    on-link LAN, Proxmox `:8006`, KVM `virbr*`) folds cleanly into `✓ [app ×N · M local]`
    (toggleable with `expand apps (N) ▾` / `collapse apps ▴` in `ConnectionsSection.qml`),
    while blocked lateral-movement pivot ports (`:22`, `:445`, `:3389`, `:5432`, etc. →
    `[PIVOT!]`) and unrecognized off-subnet private IPs (`[LAN?]`) break out immediately.
  - **Anomalous sockets never fold:** masquerading binaries (`[UNVERIFIED!]` / `[FAKE!]`),
    runtime hijacks (`ELECTRON_RUN_AS_NODE=1` / `LD_PRELOAD` → `[HIJACK!]`), cleartext ports
    (`:80` from Discord/Signal → `[CLEAR!:80]`), unexpected ports (`:4444` → `[PORT!:4444]`),
    blocked LAN pivots (`[PIVOT!]` / `[LAN?]`), Threat-Intel hits (`[TI:C2!]` / `[TI:DROP!]`),
    VPN bypasses (`[BYP]`), and non-profiled C2 beacons (`⏱`) break out individually at the
    top of `CONNECTIONS`. Inspect live widget state anytime with `./local_setup.sh widget-diag`.
  - **Ephemeral `UNCONN` UDP client suppression (`listenports.py`):** drops kernel ephemeral
    UDP client sockets (`32768..60999`: QUIC, STUN/ICE, DNS, notification fetches) **only**
    for provenance-verified, runtime-clean binaries. TCP `LISTEN` ports, non-ephemeral UDP
    ports (`< 32768`), and any unverified or hijacked binary still alert immediately as
    `ROGUE LISTENER`.
- **`server` mode** (default on `--headless`, `--dev-server`, `--profile=minimal`,
  `--no-apps` simple desktops, `install-shell.sh`, and `provision-server.sh`):
  - **100% raw socket-by-socket visibility:** zero app folding and zero ephemeral UDP
    filtering. On hardened servers (`/etc/dotfiles-hardened` + root-owned
    `/etc/dotfiles/telemetry-mode` = `server`), `DOTFILES_TELEMETRY_MODE` and user files
    cannot downgrade visibility to `workstation` (while workstations can always press `v`
    in `sectop` or pass `--mode=server` to inspect 100% raw sockets live).

### Local IP/CIDR Threat-Intelligence Engine (`threat_intel.py` + `dotfiles-threat-intel.timer`)

Matches every active public connection (`netstat.py`) and inbound probe (`inbound_data.py`)
100% locally against a pre-compiled index (`/var/lib/dotfiles/threat-intel/index.json`,
root-owned `0644`, refreshed every 12 hours over HTTPS TLS 1.2+ by the hardened
`dotfiles-threat-intel.timer` systemd unit — zero per-IP external API queries, zero browsing
leakage):

- **Tier 1 (`sev="bad"`, RED `⚠`, OSD alert + breaks out of app folding at bucket 0):**
  local custom IOCs (`local-deny.conf` `[TI:IOC!]`), abuse.ch Feodo Tracker (`[TI:C2!]`),
  Spamhaus DROP/DROPv6 (`[TI:DROP!]`), and Proofpoint Emerging Threats Block (`[TI:ET!]`).
- **Tier 2 (`sev="warn"`, YELLOW `⚠`, breaks out of app folding + `RECENT ALERTS`):**
  Emerging Threats Compromised IPs (`[TI:COMP]`), CINS Army (`[TI:CINS]`), and
  Blocklist.de 48h active attackers (`[TI:SCAN]`).
- **Tier 3 (Context):** Tor Bulk Exit List (`[TI:TOR]`) — annotates inbound probes and
  non-browser outbound traffic.
- **Anti-poisoning guards:** Rejects RFC1918/loopback/multicast/overbroad (`< /8` IPv4,
  `< /19` IPv6) remote feed entries, protects core DNS resolvers (`1.1.1.1`, `9.9.9.9`,
  `8.8.8.8`), and supports PAM/Policy-Seal-gated custom overrides via:
  ```bash
  ./local_setup.sh threat-intel status
  ./local_setup.sh threat-intel update
  ./local_setup.sh threat-intel lookup 162.243.103.246
  ./local_setup.sh threat-intel deny  198.51.100.77
  ./local_setup.sh threat-intel allow 198.51.100.77
  ```

### HEALTH panel — `~/.config/conky/health.py`

Forty checks total (the `CHECKS` list in `health.py`), including
the full defense-in-depth security stack:

| Check | What it tracks | Conky label |
|---|---|---|
| `check_threat_intel` | Verifies freshness & integrity of the local IP/CIDR Threat-Intelligence index (`/var/lib/dotfiles/threat-intel/index.json`, refreshed every 12 h by `dotfiles-threat-intel.timer`) used across `netstat.py` and `inbound_data.py`. | `threat intel` |
| `check_proc_masquerade` | Scans live `/proc` processes via `proc_forensics.scan_process_masquerades()` to flag `exec -a` / `prctl(PR_SET_NAME)` process-name vs. `/proc/<pid>/exe` mismatches, fake kernel threads (`[SPOOF:KTHREAD!]`), desktop app impersonators (`[FAKE!]`), and protected daemon spoofs (`[SPOOF!]`). | `proc identity` |
| `check_policy_seal` | Verifies the offline-passphrase Ed25519 signature (`/etc/dotfiles/policy.sig`) over live `critfile-hashes` of all 8 security policy/anchor files and checks `/etc/dotfiles/policy.pub` against `~/.local/state/dotfiles/policy-pubkey.fpr`. Flags unauthorized root edits or file deletions immediately as BAD. | `policy seal` |
| `check_allowlist_ledger` | Verifies the root-owned append-only (`chattr +a`) HMAC-chained LAN & USB allowlist ledger (`/var/log/dotfiles/allowlist-ledger.jsonl`) and user high-water mirror; flags hit-and-run transient add+remove edits or rollbacks as BAD until `./local_setup.sh allowlist-ack`. | `allowlist log` |
| `check_critical_file_drift` | sha256 of `/etc/passwd`, `/etc/shadow`, `/etc/sudoers`, every file under `/etc/sudoers.d/`, `/etc/pam.d/sudo`, `/etc/dotfiles/*`, `/etc/nftables.d/dotfiles-egress.nft`, `/etc/usbguard/rules.conf`, `~/.ssh/authorized_keys`, systemd unit files, `/etc/cron.d/` against a stored baseline. Any change is BAD. | `critical files` |
| `check_recent_sudo_invocations` | Successful `sudo` invocations in the last 24 h (from auth.log / journal). Pure visibility — high count isn't BAD by itself, but a spike when you weren't sudo'ing is. Distinct from the existing `failed sudo 24h` counter (which tracks **failed** sudo attempts, the brute-force indicator). | `sudo ok 24h` |
| `check_suid_drift` | Full-rootfs SUID/SGID inventory. New SUID binary appearing between runs is BAD. Cached for 23 h to avoid re-`find /` every poll cycle (the scan is ~seconds even with hot cache). | `suid drift` |
| `check_parent_anomaly` | Walks the process tree looking for interactive shells whose parent is a long-running daemon (`sshd`, `cron`, `apache2`, etc.) — the canonical post-exploit reverse-shell pattern. | `parent anomaly` |
| `check_runtime_integrity` | Flags `/etc/ld.so.preload`, unexpected per-process `LD_PRELOAD`, unexpected `TracerPid` ptrace attaches, `AF_PACKET` `ETH_P_ALL` / `IFF_PROMISC` sniffers, unprivileged BPF (`sysctl=0`), and live `auditd` `proc_inject`/`shm_exec`/`tmp_exec`/`ld_preload`/`ssh_persist`/`cred_tamper`/`policy_tamper` alerts. | `runtime guard` |
| `check_user_persist` | SHA-256 baseline of `~/.config/autostart`, `~/.config/systemd/user`, `~/.config/environment.d`, `~/.zshrc`/`~/.bashrc`, `~/.ssh/{config,rc}`, and user crontab. Auto-refreshed on `./local_setup.sh deploy`. | `user persist` |
| `check_usb_guard` | Baselines physical USB devices (`vid:pid` + interface classes), detects kernel-deauthorized (`authorized==0`) BadUSB blocks, alerts if `usbguard.service` stops while armed, and honors ONLY root-owned immutable `/etc/dotfiles/usb-allowlist.conf` (managed via `./local_setup.sh usb-allow <id\|vid:pid>`). | `USB guard` |
| `check_dma_iommu` | Checks `/sys/kernel/iommu_groups` and Thunderbolt DMA security (quietly `dim` in guest VMs without vIOMMU). | `DMA / IOMMU` |
| `check_boot_integrity` & `check_storage_health` | Uses the zero-arg `/usr/local/lib/dotfiles/disk-boot-probe` helper to baseline `/boot` kernels, initrd, `grub.cfg`, and EFI binaries + report Secure Boot and physical NVMe/SATA SMART health (quiet `dim` on virtual disks). | `boot integrity`, `disk SMART` |
| `check_pkg_integrity` | Verifies critical system binaries, PAM/auth libraries, and systemd units against `/var/lib/dpkg/info/*.md5sums` (cached 6 h). Catches pre-baseline package tampering before any baseline exists. | `pkg integrity` |
| `check_pivot_and_exec` | Detects live shell/interpreter reverse shells (stdin/stdout pointing at a socket), lateral pivot/tunnel tools (`chisel`, `ligolo`, `frpc`, `ngrok`, `socat`, `ssh -D/-R/-L`, `masscan`), and unexpected IPv4 forwarding. | `pivot / shells` |
| `check_egress_guard` | Tracks the live kernel `nftables` `table inet dotfiles_egress` RFC1918 lateral-pivot guard (`scripts/egress-lan-ctl.sh`), flags live table unloading or rogue `@trusted_lan4` kernel-memory edits as BAD, and alerts on `[DOTFILES PIVOT BLOCK]` attempts. Add trusted LAN hosts via `./local_setup.sh lan-allow <ip\|cidr>`. | `LAN egress` |
| `check_app_sandbox` | Verifies Bubblewrap (`bwrap`), `~/.local/bin/sbx` (`scripts/sandbox-run.sh` masking `~/.ssh`/`~/.gnupg`/histories and locking persistence paths read-only), and the AppArmor 4.x document-viewer profile (`dotfiles-sandboxed-viewers`). | `app sandbox` |
| `check_kernel_lockdown` | Tracks Linux Kernel Lockdown (`/sys/kernel/security/lockdown`) and DKMS MOK signing (`scripts/secureboot-mok.sh`). Automatically stages MOK signing instead of prematurely enforcing `lockdown=integrity` when unsigned NVIDIA DKMS modules are loaded (`./local_setup.sh enroll-mok`). | `lockdown / SB` |

Additional `harden` & opt-in hardware layers:
- **Hardware-touch PAM U2F `sudo` (`scripts/yubikey-pam.sh`):** stores enrolled FIDO2/U2F keys root-owned and immutable at `/etc/dotfiles/u2f_keys` (`0644 +i`). Zero-lockout guards refuse activation unless a valid key is enrolled and a hardware token is present. Enroll with `./local_setup.sh yubikey-enroll` and arm with `./local_setup.sh yubikey-enable` (disabling is gated by `policy-auth.sh`).
- **USBGuard daemon enforcement (`scripts/usbguard-ctl.sh`):** generates immutable `/etc/usbguard/rules.conf` (`0600 +i`) from connected peripherals (with a zero-lockout HID keyboard guard), blocks newly inserted unapproved HID/RNDIS devices at the kernel layer, and surfaces any `authorized=0` blocked device or stopped daemon immediately in `USB guard`. Approve a trusted device with `./local_setup.sh usb-allow <id|vid:pid>` (gated by `policy-auth.sh`).
- **Expanded `auditd` execution/injection/tamper rules (`dotfiles.rules`):** logs `/etc/ld.so.preload` writes (`ld_preload`), `PTRACE_ATTACH`/`PTRACE_SEIZE` (`proc_inject`), direct `/dev/shm` & `/tmp` execution (`shm_exec`/`tmp_exec`), `~/.ssh/authorized_keys` / private-key tampering (`ssh_persist`/`cred_tamper`), and writes/attribute changes to `/etc/dotfiles`, `/etc/nftables.d`, `/etc/usbguard`, `/etc/pam.d/sudo`, and AppArmor policies (`policy_tamper`), correlated live into `runtime guard`.

The baselines live next to the conky configs:
`~/.config/conky/baseline-{critical-files,suid,ports,modules,usb,user-persist,boot}.txt`,
paired with immutable Golden Anchors (`anchor-<name>.txt`, mode `0600`) written on
explicit human refresh:

```bash
./scripts/audit.sh --refresh-baseline critical-files
./scripts/audit.sh --refresh-baseline all
```

### Provenance-verified reboot auto-baselining (`auto_baseline.py`)

At login (`dotfiles-auto-baseline.service`, running once per kernel `boot_id`
before `dotfiles-security-panel.service`), `auto_baseline.py --boot` reconciles
expected OS/dotfiles drift **without blindly washing compromises into the baseline**:

- **Accepted automatically:** files matching `/var/lib/dpkg/info/*.md5sums`,
  generated `initrd.img`/`grub.cfg` rebuilt inside a `/var/log/dpkg.log*`
  kernel/grub/nvidia trigger window, `/etc` or user persistence files matching
  the local dotfiles repo / `~/.config/dotfiles-local/`, in-tree or signed
  NVIDIA kernel modules, and loopback-only (`127.0.0.1`/`::1`) listeners.
- **Refused (kept red in HEALTH + logged to `seclog`):** unverified `/etc` or
  binary modifications, rogue SUID binaries, non-anchored wildcard listeners,
  unverified autostart/systemd/shell persistence, and unanchored HID (`03`) USB
  devices.

### Inbound defense (`INBOUND DEFENSE`) — `~/.config/conky/inbound_data.py`

Combines the zero-arg `/usr/local/lib/dotfiles/net-defense-probe` helper
(15-minute `[UFW BLOCK]` port-scan aggregation + `sshd` auth/banner probes +
UFW/forwarding posture) with live unprivileged `ip neigh` ARP-spoof / gateway-MAC
flip checks and `/proc/net/tcp*` `TCP_SYN_RECV` half-open probe counts. Flags
RFC1918 LAN attackers (`[LAN!]`) and attaches a 1-click `sudo ufw insert 1 deny
from <ip>` command in the widget's forensic drawer.

### Live capture spy (`CAPTURE`) — `~/.config/conky/capture_data.py`

Queries PipeWire (`pw-dump`) plus `/proc/*/fd` (`/dev/video*` and ALSA capture
`/dev/snd/pcmC*D*c`) every 2 s (plus sub-second inotify wakeups on `/dev/video*`).
Stays dim when idle, lights amber when a microphone is live, and turns red with
the exact app name, PID, and clickable process forensic tree whenever a camera
or Wayland screencast portal is actively capturing.

### Beacon, LAN pivot, VPN bypass & recently-closed trail — `~/.config/conky/netstat.py`

In addition to periodic-reconnect beacon detection (`⏱`), `netstat.py` tags
processes in Mullvad's split-tunnel exclusion cgroup with `⚡` / `[BYP]` (never
hidden inside collapsed browser rows), tags first-seen public `/24` (or `/48`)
subnets for non-browser processes with `[N/24]` against a rolling 14-day
`~/.config/conky/known-subnets.json` cache, flags outbound RFC1918 lateral pivot
connections (`[PIVOT!]` / `[SWEEP!]` when a process probes ≥5 LAN hosts in 60 s),
and retains a 15-second recently-closed socket trail (`×` with total `↑`/`↓`
bytes) so short-lived probes remain visible.

Persistent JSON state under `$XDG_RUNTIME_DIR/conky/` records every
*newly appearing* `(ip, port, proc)` triple's timestamp. When the same
triple has fired ≥4 times with mean interval ≥30 s and
coefficient-of-variation (`stdev/mean`) under 0.15 — i.e. "too regular
for a human-driven workload" — the row renders with a `⏱` marker
(yellow) and the header summary adds `<n> beaconing`.

The thresholds (`BEACON_MIN_EVENTS`, `BEACON_CV_THRESHOLD`,
`BEACON_MIN_MEAN_SECS`, `BEACON_HISTORY_TTL`) are tunable at the top
of `netstat.py`. Sub-30 s mean intervals are excluded on purpose —
that's where most DNS / NTP / metrics-scrape noise lives. Triples
quiet for over an hour age out (`BEACON_HISTORY_TTL`) so a long-dead
binary doesn't stay flagged forever.

### Listener tagging — `~/.config/conky/listenports.py`

Every listening port renders its bound binary's `exe` path. Path is
rendered in red (`${color5}`) when:

- the resolved path is **outside** `/usr/`, `/snap/`,
  `/var/lib/flatpak/`, and friends (i.e. a listener bound by a binary
  that wasn't packaged by apt / snap / flatpak), **or**
- the path ends in `(deleted)` — the kernel's marker for a process
  whose binary was unlinked after exec, a classic post-exploit trick
  (delete the dropper, keep the listener resident).

This is a visual prompt, not a verdict. A development build of a tool
you wrote yourself living under `~/code/` will read as red here — and
that's correct, the panel is asking "are you sure that's supposed to
be listening?".

### Audit trail tied to harden

The conky panel is the always-visible surface; auditd (`-k identity` /
`sudoers` / `modules` / `mount`, see §4 of "What `harden` does" above)
is the forensic surface — the conky check fires fast, the auditd log
tells you exactly what changed and which UID did it. Run them
together.

---

## Security event log

The conky HEALTH panel is *live*: it tells you THAT a security check is
red right now, but it keeps no history and its drift rows can't show
WHAT changed. The **security event log** is the persistent companion —
an append-only JSONL record that the security checks write to on every
OK→WARN/BAD transition, capturing the *why*: which file drifted (old→new
sha), which port/SUID/module appeared, which daemon spawned a shell,
which connection started beaconing, which pin failed verification.

Implemented in [`~/.config/conky/seclog.py`](../config/conky/seclog.py),
written by the same processes that drive the panel
(`health.py`, `netstat.py`, `listenports.py`).

### Quick glance

```bash
seclog            # path + size + recent alerts, FULLY expanded + colourised
seclog -n 100     # last 100 events
seclog --all      # every event (includes the .1 rollover)
seclogf           # same view, then live-follow new alerts as they arrive
seclog-raw        # verbatim JSONL dump (pipe to jq/grep)
```

The view is one line per alert — a simple, lightly-coloured display of
the log (dim timestamp, coloured severity, bold check) with the full
detail kept inline, so nothing is hidden and nothing is exploded into
tabbed blocks. `seclog-raw` is there for machine processing
(`seclog-raw | jq 'select(.sev=="bad")'`). Aliases in
[`config/zsh/.zshrc`](../config/zsh/.zshrc); all wrap
`python3 ~/.config/conky/seclog.py`. The viewer auto-targets whichever
log is active — see the two tiers below.

### Clearing alerts after you investigate

Once you've looked into a drift alert and decided the current state is
fine, accept it as the new baseline so the conky panel goes back to
clean:

```bash
seclog-clear              # re-baseline ALL drift checks (critfile/suid/ports/modules)
seclog-clear suid         # just one: critfile | suid | ports | modules
```

This deletes the relevant `~/.config/conky/baseline-*.txt` so the next
health cycle rebuilds it; the row then renders green and its transition
logic emits a `resolved` event. The clear itself is logged as a
`user_ack` event recording exactly what you accepted — so "I cleared
this on this date" is part of the audit trail. It **never** deletes the
event log (that's the history; view it with `seclog`).

Note which alerts this does and doesn't address:
- **Drift** (critfile / SUID / ports / modules) → cleared by `seclog-clear`.
- **Live anomalies** (parent-anomaly, suspicious-exe, hidden-PIDs,
  beacons, rogue listeners) → can't be "acked"; they clear themselves
  when the condition is gone (by design — you shouldn't be able to
  silence a live reverse shell).
- **Supply-chain staleness** → clear by refreshing the pin date
  (`scripts/refresh-pins.sh`); a *failed* pin needs the manifest fixed.
- **sudo counters** → 24 h rolling windows; they age out on their own.

### What gets logged

The **security subset** of the checks, on transition only (a persistent
BAD writes ONE event, not one every 30 s cycle): critical-file / SUID /
kernel-module / listening-port drift, daemon→shell parent anomalies,
suspicious / deleted exe paths, hidden PIDs, failed-sudo spikes,
successful-sudo spikes, supply-chain pin failures, netstat beacons,
rogue (non-packaged / `(deleted)`) listeners — plus `seclog_tamper`
events (always). Clearing a condition logs one `info` "resolved" event
so the log shows when it went green again.

**Redaction.** For the auth crown jewels (`/etc/shadow`, `/etc/passwd`,
`/etc/sudoers*`) the event records path + old→new sha only, never
content (`"redacted": true`). Other paths carry full sha-level detail.
The only place real textual diffs are stored is the tamper watcher (it
keeps a shadow copy of the log's own last-good bytes — see below) — and
that content is the already-redacted log, so no secrets land on disk.

**Size cap.** 256 KiB per file with one `.1` rollover (≈512 KiB worst
case per tier), so the log can never grow unbounded. Rotation is a
legitimate write that updates the integrity baseline in the same step,
so it never self-triggers a tamper alert.

### Tamper-watching (conky guards its own log)

The new HEALTH row **`seclog`** is the watcher. Each cycle it re-reads
the active log and compares it against an integrity sidecar
(`sha256` + `size` + `mtime` + a shadow copy of the last-good bytes):

| `seclog` row | Meaning |
|---|---|
| `guarded (N)` / `guarded+a (N)` | log matches the sidecar; N events. `+a` = Tier-2 append-only verified. |
| `mtime touched` (WARN) | content identical but the timestamp moved — someone `touch`ed/`utime`'d it. The mtime must move ONLY when the writer writes. |
| `TAMPERED +A -B` (BAD) | the log content diverged from the last-good snapshot. A **unified diff** of exactly what was altered is written into the log as a `seclog_tamper` event. |
| `baseline (N)` / `module missing` (DIM) | first sight of the log (trust established) / `seclog.py` not deployed. |

Detection is wired into **every append path**, not just the watcher row,
so a tamper can never be silently absorbed by a later legitimate append
— whichever process writes next catches it and records the diff. (If a
concurrent appender catches it first, the row may read green while
`seclog` shows the recorded `seclog_tamper` event.)

To re-baseline after you *legitimately* edit the log (rare), just delete
the sidecar — `rm ~/.local/state/dotfiles/.seclog.state.json` — and the
next cycle re-establishes trust silently.

### Two integrity tiers

| | Writer | Log path | Guarantee |
|---|---|---|---|
| **Tier 1** — always-on | `health.py` etc., as your user | `~/.local/state/dotfiles/security.log` (0700 dir, 0600 files) | tamper-**evident** |
| **Tier 2** — after `harden` | root helper via NOPASSWD sudo | `/var/log/dotfiles/security.log`, root-owned + `chattr +a` | tamper-**resistant** |

**The same-UID ceiling (be honest about it).** At Tier 1 the log, sidecar
and shadow are all owned by your user, so a malicious process running as
*you* can edit the log AND rewrite the sidecar to match — Tier 1 is
genuine tamper-*evidence* (it catches corruption, unsophisticated
tampering, and anything that strikes before it can rewrite the sidecar),
not tamper-*proof*. We deliberately do **not** HMAC-chain the records:
against a same-UID adversary the key is readable too, so it would add
audit cost without changing the guarantee. The real guarantee comes from
Tier 2.

**Tier 2 (what `harden` adds).** `local_setup.sh harden`:
- installs the append-only helper to `/usr/local/lib/dotfiles/seclog-append`
  (root-owned 0755 — **not** user-writable, so the grant below can't be
  repurposed);
- creates `/var/log/dotfiles/security.log` root-owned and `chattr +a`;
- adds a single narrow NOPASSWD rule (alongside the existing
  `DOTFILES_VPN`/`APT`/`SVC`/`NET` aliases):

  ```
  DOTFILES_SECLOG → /usr/local/lib/dotfiles/seclog-append
  ```

The helper takes **no arguments** (the log path is hard-coded), reads
**one** validated JSON record from **stdin** (mirroring the repo's
"no secrets in argv" rule), and appends it. Because the log is root-owned
and append-only, a non-root process — including one running as your UID —
cannot edit, truncate, or backdate it; the watcher additionally asserts
the file is still root-owned and still `+a` (losing either takes root, so
it's a high-signal event). `seclog.py` routes to Tier 2 only when BOTH
the root log and the helper exist, so `unharden` (which drops the
append-only attribute, removes the helper, and leaves the old root log as
a historical artifact) cleanly falls back to the Tier-1 user log.

### Relationship to the rest of the stack

The `seclog` log is the **detailed, persistent** layer; the conky HEALTH
panel is the **live** layer; `auditd` (Tier-2 `harden`) is the
**kernel-level forensic** layer that records the UID behind a change.
The seclog drift events answer "what did my own checks see change, and
when"; cross-reference a `critfile_drift` event's timestamp against
`sudo ausearch -k sudoers --start <time>` to get the UID that did it.

---

## File-integrity sentinels (decoy honeypot)

A set of **decoy** files holding fake credentials that no legitimate
application should ever read or modify — a honeypot. Any access is a
high-signal compromise indicator (malware or an intruder enumerating
`$HOME` for secrets). Implemented in
[`~/.config/conky/integrity.py`](../config/conky/integrity.py), polled by
health.py's `file integrity` HEALTH row.

> **Deliberately neutral naming.** Nothing on the *live* system reveals
> this is a honeypot: the module, the conky label, the aliases, the audit
> key, the security-log entries, the state files, and the decoys' own
> contents all read as ordinary **file-integrity monitoring** (a normal
> control) plus real-looking credentials. An attacker grepping the box,
> listing `~/.config`, reading `~/.zshrc`, or `cat`-ing a decoy gets no
> hint it's bait. This README (in the repo, not deployed) is the only
> place the true intent is named — keep that in mind if you treat a repo
> checkout on the host as itself sensitive.

Three decoys are created on first run (manifest-driven — edit to
add/relocate):

| Path | Looks like | Why it's safe |
|---|---|---|
| `~/.aws/credentials.bak` | AWS keys | aws-cli reads `credentials`, never `.bak` |
| `~/.ssh/id_rsa_old` | an old SSH key | ssh only uses keys it's configured to |
| `~/Documents/passwords.txt` | a password dump | nothing daemon-reads it |

Each holds plausible-but-fake secrets with a unique token embedded **as a
credential value** (no give-away comment) — grep logs / network captures
for it to spot exfiltration. State files (all bland):
`~/.config/conky/.integrity-paths` (manifest),
`baseline-integrity.txt`, `~/.config/conky/.integrity-id` (the token).

### Detection — two layers (fast alert + process attribution)

- **Always-on (unprivileged):** the `file integrity` HEALTH row checks
  each file every cycle. It catches **modify** (sha256) and **delete**
  reliably, and **reads** via an atime trick — each cycle it parks the
  file's access-time at the epoch, so on a normal `relatime` mount any
  read bumps atime and is caught (the check reads its own copy with
  `O_NOATIME` so it never trips itself). A trip turns the row red and
  writes a `seclog` event (per-file, so a persistent *modified* state
  logs once while distinct *reads* each log).
- **Process attribution (the "who"):**
  - *Any mode, best-effort:* on a trip it scans `/proc/*/fd` for a process
    holding the file open **right then** (catches editors, `tail -f`, a
    backup pass, an mmap) and records it as `open_now` in the event.
  - *Hardened, authoritative:* `harden` adds an auditd watch
    (`-w <file> -p rwa -k integrity`, generated from the manifest). On a
    trip the check runs `sudo -n ausearch -k integrity -f <file>` (a
    read-only query, allow-listed via the `DOTFILES_AUDITQ` sudoers rule)
    and embeds the most recent **comm / pid / uid** as `audit` in the
    event — reliable even for a one-shot `cat` and even on `noatime`.

A one-shot read in *install* mode (no auditd) may log the actor as
`unknown` — that's expected; harden for guaranteed attribution.

### Triage & reset

```bash
fim                                       # list monitored files + state
sudo ausearch -k integrity --start recent # who touched it (hardened)
fim-reset                                 # regenerate + re-baseline
```

`fim-reset` overwrites the files — **investigate first** (it discards
whatever an attacker left).

> **False-positive note.** A desktop file indexer (KDE **baloo** on the
> Plasma box) reads files in indexed folders, so the first index pass of
> `~/Documents/passwords.txt` can register as a *read*. When hardened the
> `audit` actor in the event shows `baloo_file_extr` so you can tell it
> from a real intrusion; otherwise exclude that folder from KDE search,
> or relocate the entry in the manifest.

---

## Application install supply chain

Every third-party app the dotfiles install — 27 entries as of this
writing — rides a formal supply-chain layer. All entries live in a
single TOML manifest at [`config/apps/apps.toml`](../config/apps/apps.toml);
the CLI dispatcher ([`scripts/apps-cli.sh`](../scripts/apps-cli.sh))
filters by machine profile and shells out to one of four method
adapters under `scripts/install-methods/`. The Mullvad keyring
fingerprint pinning + starship / JetBrainsMono Nerd Font sha256 + GPG
checks documented above ("What's hardened out-of-the-box") are now the
**baseline**, not bespoke per-script logic: they're three entries in
that one manifest (`mullvad-vpn`, `starship`, `jetbrains-mono-nerd`),
verified by the same `scripts/verify-pins.sh` everything else uses.

The subsystem documentation lives at [`readme/apps.md`](apps.md) (trust
ordering, schema overview, lifecycle commands, per-machine overrides);
this section covers the security-relevant pieces — what the trust
pillars actually verify, what the exit codes mean, and how the
in-repo audit surface fits together.

### The three trust pillars

Different install methods carry different trust models. The dispatcher
matches each app to one of three:

1. **apt repo signing** — for `apt-pinned-repo` apps (currently Mullvad
   VPN). The keyring file under
   `config/system/etc/apt/keyrings/<name>-keyring.asc` is verified at
   install time against the 40-hex `key_fingerprint` pinned in the
   manifest; the matching DEB822 sources file under
   `config/system/etc/apt/sources.list.d/<name>.sources` carries
   `Signed-By:` pointing at that keyring. Apt's own Release-file
   signature verification covers everything downstream. The keyring
   fingerprint is the trust anchor; rotation is single-app, interactive,
   and routes through `scripts/refresh-keys.sh` with an append-only
   audit log at `~/.cache/dotfiles/key-rotations.log`.

2. **SHA-256 pinning** — for `github-release` and `direct-deb` apps
   (currently starship, JetBrains Mono Nerd Font). The manifest carries
   a 64-hex `sha256` (or `sha256_x86_64` / `sha256_aarch64` for
   multi-arch GitHub releases) that the adapter verifies after download
   and before install. A compromised CDN cannot ship a backdoored
   tarball without also bumping the hash — and the manifest is in git,
   so the hash bump is a reviewable diff. `sha256_aarch64 = ""` is the
   convention for "x86_64-only" (do not omit the key; `verify-pins.sh`
   checks for its presence).

3. **Optional GPG signature verification** — for `github-release` apps
   when the upstream maintainer signs release artifacts. Set in the
   manifest as a 40-hex `gpg_fingerprint`; the adapter imports the key
   into an ephemeral homedir, verifies the detached signature, and
   requires a `VALIDSIG` line from gpg (i.e. signed AND by the pinned
   key, not just "signed by anyone in the local ring"). An empty
   `gpg_fingerprint = ""` disables this layer for upstreams that don't
   sign — sha256 alone is then the only guard.

### Pin verification (`scripts/verify-pins.sh`)

A single read-only tool checks every pin: keyring fingerprint matches
the manifest, sha256 matches the on-disk artifact (when present), and
`last_refreshed + refresh_after_days` hasn't passed. The exit code is
the contract — cron and conky branch on it without parsing stdout:

| Exit | Meaning |
|---|---|
| `0` | every pin fresh AND verified (or no manifests on disk) |
| `1` | at least one pin is STALE (date drift only) |
| `2` | at least one pin failed VERIFICATION (sha / GPG / keyring mismatch — a security event) |
| `3` | `--app NAME` was given but no manifest matched (typo / missing file — distinct from 2) |

"Bad" dominates "stale" on purpose: a fingerprint mismatch should alert
even when half the manifests also happen to be stale. `--strict-fresh`
promotes stale → exit 2 for crons that want stale dates treated as
hard failures. The same exit codes feed `scripts/audit.sh`'s `pins`
pseudo-baseline row, `scripts/dotfiles-doctor.sh`'s new SUPPLY CHAIN
section (between DRIFT and SYSTEM), and the HEALTH overlay's
`supply chain` row — conky panel on i3, securitypanel widget on
plasma (`check_pins()` in
[`~/.config/conky/health.py`](../config/conky/health.py): green = all
fresh, yellow = N stale, red = N failed, dim when the script is missing
/ timed out — see "Security monitoring" below).

### Periodic refresh, no auto-commit

`scripts/refresh-pins.sh` is cron-driven and rewrites the TOMLs in
place — `last_refreshed` always, plus version + sha256 on a
`github-release` tag bump. It **never** commits. A real upstream
version bump should land as a reviewed `git diff` (release notes,
breaking-changes scan); the script intentionally stops at the TOML edit
so the human reviewing the diff is the one taking the trust step. Key
rotations are even stricter — they require `scripts/refresh-keys.sh
--app NAME`, interactive by default (`--yes` exists but is for
out-of-band-verified rotations only), single-app at a time. There is
no `--all` for key rotation by design: batching rotations would let a
typo or an MITM on one slip through under cover of the other.

### Bundle integrity vs per-pin verification

The two layers are independent:

- `INSTALL_SKIP_BUNDLE_CHECK=1` still works for the offline-bundle path
  (`scripts/install-shell.sh --offline`). That escape hatch covers
  `bundle/manifest.sha256` and the optional `manifest.sha256.asc`
  signature — see "Bundle tamper-evidence" in the top-level README.
- There is deliberately **no** equivalent per-pin "skip" env var. The
  per-app sha256 / GPG / keyring checks are non-bypassable; if upstream
  rotates a key or sha, the manifest must be updated by hand (the
  dispatcher refuses on `verify-pins.sh` exit 2). The keyring rotation
  is gated through `scripts/refresh-keys.sh`'s interactive prompt; the
  sha bumps land via `scripts/refresh-pins.sh` followed by a manual
  `git commit`.

### Manifest layout

| File | Role |
|---|---|
| `config/apps/apps.toml` | Primary manifest — every `[[apps]]` entry the repo installs (schema_version 2, array-of-tables). |
| `config/apps/schema.toml` | Authoritative field-by-field schema. |
| `config/apps/schema.example.toml` | Worked example exercising every install method. |
| `config/apps/<name>/` | Per-app source files referenced by `[apps.configs]` (policies.json, settings.json, ini files, …). |
| `config/apps/.locks/<name>.lock` | Lockfile sidecar — what was actually installed (TOML, one file per app, mode 0700 dir). |
| `config/apps/README.md` | Dev guide — add/remove an app, install-method semantics, machine profiles, file map. |
| `config/system/etc/apt/keyrings/<name>-keyring.{asc,gpg}` | Tracked source-of-truth keyring (apt-pinned-repo only). |
| `config/system/etc/apt/sources.list.d/<name>.sources` | DEB822 sources with `${distro_codename}` placeholder + `Signed-By:` pointer. |
| `scripts/apps-cli.sh` | Top-level lifecycle dispatcher (validate/install/freeze/unfreeze/refresh/verify/remove). |
| `scripts/install-methods/<method>.sh` | One adapter per install method (`apt`, `apt-pinned-repo`, `github-release`, `direct-deb`). |

See [`readme/apps.md`](apps.md) for the subsystem reference and
[`config/apps/README.md`](../config/apps/README.md) for the dev guide
+ the table of "files to modify when…".

---

## Verifying a hardened install

After `./local_setup.sh harden`, sanity-check each layer:

```bash
# 1. Sudoers — should show DOTFILES_* aliases, NOT "(ALL : ALL) NOPASSWD: ALL"
#    APT alias should NOT contain `install *` or `upgrade *`
sudo -l

# 2. ufw — should be active, default deny, ssh allowed
sudo ufw status verbose

# 3. unattended-upgrades — should be enabled and active,
#    and the Origins-Pattern should be Debian-Security ONLY
systemctl is-enabled unattended-upgrades.service
systemctl is-active  unattended-upgrades.service
grep -A20 'Origins-Pattern' /etc/apt/apt.conf.d/50unattended-upgrades \
    | grep -E 'Debian-Security|stable|backports|proposed'
# expected: only the Debian-Security line uncommented

# 3b. auditd — rules loaded, expected keys present
sudo auditctl -l | grep -E '\-k (identity|sudoers|modules|mount)'
sudo ausearch -k identity --start today --raw | head    # smoke-test

# 4. DNS — Cloudflare + Quad9 listed, per-link "+DNSOverTLS"/"+DNSSEC"
#    on the default-route iface (WARN on "-DNSOverTLS" — captive
#    portal or upstream RST-downgrade, see "opportunistic" trade-off).
resolvectl status | grep -E "DNS Servers|Protocols"
ls -la /etc/resolv.conf       # -> /run/systemd/resolve/stub-resolv.conf

# 5. Mullvad keyring PRIMARY fingerprint AND primary count
#    (subkeys are filtered out — `--show-keys` lists fpr for both
#    `pub:` (primary) and `sub:` (subkey) records).
fps=$(gpg --show-keys --with-colons /etc/apt/keyrings/mullvad-keyring.asc \
        | awk -F: '/^pub:/ {p=1; next} /^sub:/ {p=0} /^fpr:/ && p {print $10; p=0}')
echo "$fps" | wc -l   # expected: 1
echo "$fps"           # expected: A1198702FC3E0A09A9AE5B75D5A1D4F266DE8DDF

# 6. WireGuard config perms
sudo find /etc/wireguard -type f -name '*.conf' -exec ls -la {} \;
# expected:  -rw------- 1 root root  ...

# 7. Zsh + other tool history perms
for f in ~/.zsh_history ~/.fzf_history ~/.python_history ~/.lesshst \
         ~/.sqlite_history ~/.mysql_history ~/.psql_history \
         ~/.gdb_history ~/.lua_history; do
    [ -f "$f" ] && stat -c '%a %n' "$f"
done
# expected:  600 <path> for every existing file

# 8. Conky state files in /run/user/$UID, NOT /tmp
ls -la "${XDG_RUNTIME_DIR:-$HOME/.cache}/conky/"
# expected:  -rw------- on every entry

# 9. SSH key auth in use (if VM_PASS unset)
ssh -o BatchMode=yes generic@<vm-host> true && echo "key auth OK"

# 10. Plugin tag pinning (no rolling-branch refs in init.lua)
grep -E '"branch"\s*=\s*"(master|0\.1\.x)"' ~/.config/nvim/init.lua \
    && echo "WARNING: still on rolling branches" \
    || echo "tags only — good"

# 11. Defense-in-depth layers & Policy Seal
sudo nft list table inet dotfiles_egress        # RFC1918 lateral-pivot guard
./scripts/usbguard-ctl.sh status                # USBGuard daemon & blocked devices
./scripts/yubikey-pam.sh status                 # hardware PAM U2F sudo status
./scripts/secureboot-mok.sh status              # kernel lockdown & DKMS MOK status
./local_setup.sh policy-verify                  # Ed25519 Policy Seal verification
sbx --selftest                                  # Bubblewrap credential/persistence sandbox
lsattr /etc/dotfiles/trusted-lan.conf /etc/nftables.d/dotfiles-egress.nft 2>/dev/null
```

---

## Reverting

`./local_setup.sh unharden` (gated by `scripts/policy-auth.sh`: requires an
interactive `/dev/tty`, fresh PAM password + YubiKey touch even as `root`, and
your offline Policy Passphrase if `policy-key` is enrolled) flips every step back.
Specifically:

- `/etc/sudoers.d/<user>` → broad NOPASSWD ALL (or restored pre-baseline backup)
  and `/etc/sudoers.d/dotfiles-hardening-defaults` removed.
- Immutable flags (`chattr -i`) cleared on dotfiles policy files; `table inet dotfiles_egress`,
  AppArmor viewer profile, `usbguard.service`, GRUB `90-dotfiles-lockdown.cfg`,
  and PAM U2F `/etc/pam.d/sudo` lines cleanly disabled.
- `ufw --force disable`.
- `/etc/apt/apt.conf.d/20auto-upgrades` → both periodicities to "0",
  `/etc/apt/apt.conf.d/51unattended-upgrades-mail` removed,
  `unattended-upgrades.service` disabled.
- `/etc/audit/rules.d/dotfiles.rules` removed and `augenrules --load`
  re-applied. Other entries under `rules.d/` are deliberately left in
  place — if you added rules of your own, `unharden` won't strip them.
- `/etc/systemd/resolved.conf.d/cyberpunk-dot.conf` and
  `/etc/NetworkManager/conf.d/cyberpunk-dns.conf` removed; the
  `/etc/resolv.conf → stub-resolv.conf` symlink dropped *before*
  `systemd-resolved` is disabled (no window of missing nameservers);
  NetworkManager reloaded so it owns `/etc/resolv.conf` again, with a
  fall-back `nmcli connection up <active>` nudge if NM didn't rewrite
  on reload alone. (`unharden_dot()` — replaces the older
  `unharden_dns` path that touched `dhcpcd.conf`.)

### The chicken-and-egg with unharden

There's a built-in friction by design: after `harden`, the narrow
`sudoers.d/<user>` allowlist *blocks `sudo bash …`*.  `unharden` runs
its first step (rewriting the sudoers file) via `sudo bash`, so it
can't run unattended once you've hardened. This is the correct
behaviour — narrow NOPASSWD wouldn't be much of a guard if the script
that narrowed it could trivially un-narrow itself.

The workflow:

```bash
# 1. Re-broaden the sudoers file via su (asks for the ROOT password).
#    su's PATH is minimal so we use absolute paths.
su -c "cat > /etc/sudoers.d/$(whoami) <<EOF
$(whoami) ALL=(ALL) NOPASSWD: ALL
EOF
chmod 0440 /etc/sudoers.d/$(whoami) && /usr/sbin/visudo -c -f /etc/sudoers.d/$(whoami)"

# 2. Now unharden can run normally.
./local_setup.sh unharden          # local
python3 vm_automation.py unharden  # remote
```

If you don't have / don't know the root password (typical on Debian
where `root` is locked by default), you'll need to boot into rescue
mode or use a recovery image. **Don't lose your sudoers file.**

Alternative: keep the broad sudoers in place during major
re-provisioning windows (run `unharden`, then `setup`, then `harden`
again), and only narrow once your installation has stabilised.

Use `unharden` when you need to re-run `setup` (broad sudo makes the
install pipeline frictionless) and re-`harden` afterwards.

---

## Security-by-Design Architecture & Audit Proofing

Rather than relying on security-by-obscurity, hiding configurations, or trying to
conceal how the OS works from human or AI code auditors, this repository enforces
**verifiable Security-by-Design invariants** so an adversary with complete read
access to every file in `dotfiles` and `Generic-OS` still cannot bypass the
trust boundaries.

### Automated Invariant Gate (`./local_setup.sh security-audit`)

Run `./local_setup.sh security-audit` (or `./scripts/security-audit.sh --ci` in
GitHub Actions) before pushing any change. It fails closed across 7 classes of
structural guarantees:

1. **PII, Secret & Artifact Hygiene:** zero private keys, tokens, real hardware
   MACs (only IANA RFC 7042 documentation MACs), host report dumps, or tracked
   runtime `.locks/*.lock` state inside Git.
2. **Privilege-Boundary Static Invariants:**
   - Every root helper under `/usr/local/lib/dotfiles/` executes with
     `#!/usr/bin/python3 -I` (ignoring `PYTHONPATH`, user site-packages, and
     CWD imports) and an explicit sanitized `PATH`.
   - `forensic-scan.sh` root probes import libraries exclusively from root-owned
     `/usr/local/lib/dotfiles/forensics/` verified `uid == 0` & `go-w`.
   - Zero `QML_XHR_ALLOW_FILE_READ=1` in `plasmashell` (removed globally; the
     security HUD reads per-cell QML components directly via `Loader` with
     `.qmlc` pruning and `Text.PlainText` enforced on every `Text {}` element).
   - Every Conky renderer sanitizes untrusted telemetry (`comm`, `cmdline`,
     device names, clipboard snippets) through `conky_escape()` (`$` → `$$`,
     `#` → `\#`, control chars stripped) and `shlex.quote()` on clipboard `cmd`
     strings.
   - Every `--internal-unlocked` policy relaxation verifies a root-owned
     one-time gate token under `/run/dotfiles-gate/` minted exclusively by
     `policy-auth.sh gate` after interactive `/dev/tty` PAM + Ed25519
     passphrase verification, with `EXIT/INT/TERM/HUP` re-lock traps.
3. **Cryptographic & Policy-Seal Parity:**
   - All 15 critical policy surfaces (`/etc/sudoers`, `SUDOERS_D:/etc/sudoers.d`
     aggregate digest, `/etc/pam.d/{common-auth,polkit-1,sudo}`,
     `/etc/sysctl.d/90-dotfiles-hardening.conf`, `/etc/apparmor.d/...`,
     `/etc/audit/rules.d/dotfiles.rules`, `/etc/nftables.d/dotfiles-egress.nft`,
     `/etc/usbguard/{rules,usbguard-daemon}.conf`, and `/etc/dotfiles/*`) are
     identically enumerated across `policy-auth.sh`, `critfile-hashes`, and
     `health.py`.
   - The offline-passphrase Ed25519 Policy Key uses PKCS#8 AES-256-CBC with
     **`scrypt`** KDF (existing legacy PBKDF2 keys transparently upgrade on next
     reseal), and `health.py` never TOFU-trusts a missing fingerprint pin.
   - `gpg-helpers.sh` requires a committed keyring + `rc == 0` + `VALIDSIG`
     matching the pinned 40-hex fingerprint (zero `NO_PUBKEY`/`ERRSIG` fallback).
   - DKMS MOK certificates carry the Linux kernel-module-only EKU OID
     `1.3.6.1.4.1.2312.16.1.2` (`CA:FALSE`, `digitalSignature`), preventing a
     stolen DKMS key from signing UEFI bootloaders.
4. **Supply-Chain & Archive Extraction Invariants:**
   - Every binary app in `config/apps/apps.toml` is version- and SHA-256-pinned
     (no floating `"latest"`), tarballs extract via Python `tarfile(...,
     filter="data")` rejecting symlinks/hardlinks/devices with `realpath`
     containment checks, Nix installs from Debian 13's GPG-signed
     `nix-setup-systemd` package, `protontricks` installs hash-pinned wheels,
     and GitHub Actions workflows pin actions to 40-hex commit SHAs with
     `permissions: { contents: read }`.
5. **Least-Privilege Network, Kernel & Sandbox Defaults:**
   - Inbound UFW denies all traffic including SSH on local desktops/laptops
     unless `headless`, active `$SSH_CONNECTION`, or `/etc/dotfiles/allow-inbound-ssh`.
   - Outbound `dotfiles_egress` covers IPv4 RFC1918/APIPA/CGNAT and IPv6
     ULA/link-local/NAT64 on `ct state new,invalid` across TCP/UDP lateral-movement
     ports while preserving web/Proxmox (`80, 443, 8006`) and host `virbr*` KVM bridges.
   - `/etc/sysctl.d/90-dotfiles-hardening.conf` enforces `kptr_restrict=2`,
     `dmesg_restrict=1`, `yama.ptrace_scope=2`, `unprivileged_bpf_disabled=1`,
     `protected_hardlinks/symlinks/fifos/regular`, and network anti-spoofing.
   - `dotfiles-sandbox` (`sbx`) isolates PID/IPC/UTS/cgroup, drops all Linux
     capabilities (`--cap-drop ALL`), defaults `--profile=doc` to `--unshare-net`,
     gates audio behind `--allow-audio`, masks browser/AI/notes/messenger secrets,
     protects `.git/hooks`, `.git/config`, and `.envrc`, and blocks new RC files
     even under `--rw-home`.
6. **Filesystem Permission & Submodule Parity:** zero `go-w` files and zero
   drift between `dotfiles/` and `Generic-OS/dotfiles/`.

### Honest Threat-Model Boundaries & Host ↔ Dev-VM Isolation

- **What userspace & root controls CANNOT stop alone:** if an attacker achieves
  unrestricted kernel execution (Ring 0) or live `root` access while you are
  typing into an interactive TTY, local verification scripts and memory can be
  subverted. True tamper-resistance therefore pairs these controls with:
  1. **UEFI Secure Boot + `lockdown=integrity`** (enrolled per-machine MOK),
  2. **Hardware FIDO2/U2F (`yubikey-enroll`)** on both `sudo` and `polkit-1`,
  3. **LUKS2 full-disk encryption** + `0600` initramfs (`UMASK=0077`), and
  4. **Off-box verification / log shipping** (recording your Ed25519 public-key
     fingerprint off-host).
- **Host ↔ Dev-VM Trust Boundary (`virtiofs` / shared folders):** if a host
  mounts a folder read-write into a development VM (where AI agents or untrusted
  build scripts run), executing `./local_setup.sh` on the physical host directly
  out of that shared folder lets a compromised VM modify scripts before host
  `sudo` runs them. `local_setup.sh` detects shared/group-writable repo paths on
  physical hosts and warns you: always pull into a host-local `0700` clone
  (e.g. `~/.local/src/dotfiles`), inspect `git diff`, run
  `./local_setup.sh security-audit`, and only then run `deploy` / `harden`.

---

## Bug-bounty-style reporting

If you find a security issue in the dotfiles themselves (sudoers
allowlist too permissive, command-injection in a polybar helper,
predictable temp-file path, etc.), open a private discussion / DM
rather than a public issue. The threat model here doesn't include
"adversaries who already have your dotfiles" — but a CVE-grade bug in
the install scripts can affect anyone running them.

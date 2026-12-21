# Application Installer (`apps-cli.sh`)

Parent: [README.md](../README.md)

This subsystem installs and audits 28 third-party applications from a single Schema v2 manifest at `config/apps/apps.toml`.
Every application uses one of four verified trust paths (`apt`, `apt-pinned-repo`, `github-release`, or `direct-deb`) with pinned GPG fingerprints or SHA-256 hashes.

## Integration with `local_setup.sh`

The apps installer runs automatically as **stage 3 of 6** (`install -> deploy -> apps -> terminal -> validate -> security`) in `./local_setup.sh setup`.
Use these setup flags to adjust stage 3 behavior:

```bash
./local_setup.sh setup --no-apps             # skip stage 3 completely
./local_setup.sh setup --apps=tier1,tier4    # install selected tiers only
./local_setup.sh setup --apps-dry-run        # validate and plan without installing
```

## Lifecycle Commands (`scripts/apps-cli.sh`)

Every mutating command runs `scripts/apps-validate.py` first and aborts on any validation error.

| Command | Purpose |
|---|---|
| `./scripts/apps-cli.sh validate [--app NAME]` | Validate manifest schema and paths (exit `0` clean, `1` error, `2` warnings) |
| `./scripts/apps-cli.sh list [--tier 1,4]` | List `NAME`, `METHOD`, `TIER`, `PIN-MODE`, `VERSION`, and `INSTALLED` state |
| `./scripts/apps-cli.sh install [--tier N] [--app NAME] [--dry-run]` | Install matching enabled apps via `scripts/install-apps.sh` |
| `./scripts/apps-cli.sh status --app NAME` | Display manifest entry, runtime lockfile, and live on-disk state |
| `./scripts/apps-cli.sh freeze --app NAME` | Pin installed version and SHA-256 from lockfile into `apps.toml` |
| `./scripts/apps-cli.sh unfreeze --app NAME` | Switch `frozen` back to `track-latest` (refuses on `direct-deb`) |
| `./scripts/apps-cli.sh refresh [--app NAME]` | Re-fetch upstream metadata, update `last_refreshed` and SHAs (never commits) |
| `./scripts/apps-cli.sh verify [--app NAME]` | Read-only check via `verify-pins.sh` (exit `0` fresh, `1` stale, `2` bad, `3` typo) |
| `./scripts/apps-cli.sh remove --app NAME [--dry-run] [--yes]` | Uninstall app and delete its runtime lockfile (keeps manifest entry) |
| `./scripts/refresh-keys.sh --app NAME` | Interactively rotate a single `apt-pinned-repo` GPG keyring |

## Application Tiers

| Tier | Category | Included Entries (28 total) |
|---|---|---|
| **1** | Privacy and security | `age`, `firefox-esr`, `gopass`, `keepassxc`, `libpam-yubico`, `mosh`, `mullvad-browser`, `mullvad-vpn`, `pass`, `rage`, `signal-desktop`, `yubikey-manager`, `zen-browser` |
| **2** | Development tooling | `vscodium` (enabled), `code` (Microsoft VSCode, disabled by default), `starship`, `jetbrains-mono-nerd` |
| **3** | Virtualization | Reserved (no entries) |
| **4** | Work and productivity | `aerc`, `copyq`, `flameshot`, `libreoffice`, `mupdf`, `obsidian`, `okular`, `spectacle`, `syncthing`, `thunderbird`, `zathura` |
| **5** | System hygiene | Reserved (managed by `harden`) |

Entries with no `tier` field pass all `--tier` filters. Tiers do not depend on one another, so installing a single tier works cleanly.

## Machine Profiles

`resolve_profile()` in `scripts/install-apps.sh` builds the active profile set; an app installs when its `machines` array intersects this set.

| Profile | Detection Rule |
|---|---|
| `common` | Always included |
| `t14` | Laptop chassis (`/sys/class/dmi/id/chassis_type` in `8, 9, 10, 14`) |
| `desktop` | NVIDIA GPU (`/proc/driver/nvidia/version` or `lspci` NVIDIA VGA) |
| `i3` | Active or recorded i3 session (`~/.config/dotfiles-state/desktop`, `$XDG_CURRENT_DESKTOP`, `pgrep -x i3`) |
| `plasma` | Active or recorded Plasma session (`pgrep -x plasmashell`) |

## Pin Modes and Runtime Lockfiles

- **`track-latest`**: `apt` or the signed upstream repository manages versions; `last_refreshed` records your last review date (default freshness window: 90 days).
- **`frozen`**: `apps.toml` pins exact `version` and `sha256`; adapters abort on mismatch. Required for `direct-deb` (`gopass`, `rage`) and recommended for `github-release` (`obsidian`, `starship`, `jetbrains-mono-nerd`, `zen-browser`).
- **Runtime lockfiles**: Stored outside git in `~/.local/state/dotfiles/locks/<name>.lock` (mode `0700`, or `/var/lib/dotfiles/locks` when root). Override the directory with `DOTFILES_LOCKS_DIR`.
- **Drift visibility**: Stale or failing pins surface in the security panel / Conky `supply chain` row, `scripts/dotfiles-doctor.sh`, and `scripts/audit.sh`.

## Browsers and Editors Pattern

- **Browsers**: `firefox-esr` (six force-installed privacy extensions: uBlock Origin, KeePassXC-Browser, Privacy Badger, ClearURLs, LocalCDN, Multi-Account Containers) and `mullvad-browser` (uBlock Origin + KeePassXC-Browser only) generate `policies.json` automatically from `apps.toml` via `scripts/lib/browser-policies-gen.py` with a deny-by-default `*` extension rule. `zen-browser` installs as a SHA-256-pinned GitHub release.
- **Editors**: `vscodium` is enabled by default using Open VSX extensions (`config/apps/vscodium/extensions.txt`). Enable Microsoft `code` per machine in `~/.config/dotfiles-local/apps.toml` if you need Marketplace-only extensions (`ms-python.*`, `ms-toolsai.*`, `ms-vscode-remote.*`, `github.copilot-chat`).
- **Notable entries**: `obsidian` installs as a GitHub release AppImage with a `/usr/local/bin/obsidian` symlink (pairs cleanly with Syncthing). `gopass` and `rage` install as SHA-256-pinned `direct-deb` packages because Debian Trixie dropped them from main. `signal-desktop` deploys `config.json` with mode `0600` to protect its SQLCipher key.

## Per-Host Overrides (`~/.config/dotfiles-local/apps.toml`)

Create `~/.config/dotfiles-local/apps.toml` (with `schema_version = 2`) to enable opt-in apps, disable entries, or replace browser extension lists on one host:

```toml
schema_version = 2

[[apps]]
name    = "code"
enabled = true
```

Override files pass through the same validator gate before installation.

## Add or Remove an Application

### Add an App

1. Choose a unique kebab-case `name` (up to 64 characters) and copy a matching example from `config/apps/schema.example.toml`.
2. Append the `[[apps]]` block to `config/apps/apps.toml` under its method section (`apt`, `apt-pinned-repo`, `github-release`, `direct-deb`).
3. For `apt-pinned-repo`, commit the keyring to `config/system/etc/apt/keyrings/` and the deb822 source to `config/system/etc/apt/sources.list.d/`.
4. Place optional config files under `config/apps/<name>/` and reference them in `[apps.configs]`.
5. Run `./scripts/apps-cli.sh validate`, `./scripts/apps-cli.sh install --app <name> --dry-run`, and `./scripts/apps-cli.sh install --app <name>`.

### Remove an App

1. Run `./scripts/apps-cli.sh remove --app <name>` to uninstall the package and delete its runtime lockfile.
2. Delete the `[[apps]]` entry from `config/apps/apps.toml` (or set `enabled = false` to retain history) and remove `config/apps/<name>/`.
3. For `apt-pinned-repo`, delete the matching keyring and deb822 source files from `config/system/etc/apt/`.

See [config/apps/README.md](../config/apps/README.md) for the complete Schema v2 developer specification and validator contract.

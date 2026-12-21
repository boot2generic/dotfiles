# Application Manifest Specification (`config/apps/`)

Parent: [readme/apps.md](../../readme/apps.md)

This directory defines the Schema v2 manifest for all 28 third-party applications installed by `scripts/apps-cli.sh`.
`scripts/apps-validate.py` validates every loaded manifest before any mutating command runs.

## Directory Layout

| Path | Purpose |
|---|---|
| `apps.toml` | Primary manifest containing all 28 `[[apps]]` entries |
| `schema.toml` | Authoritative field-by-field contract (skipped by dispatcher) |
| `schema.example.toml` | Worked examples for every install method and pin mode |
| `<name>/` | Optional per-app configuration files referenced by `[apps.configs]` |
| `~/.local/state/dotfiles/locks/<name>.lock` | Runtime lockfile sidecars stored outside the repository (`/var/lib/dotfiles/locks` when root; override with `DOTFILES_LOCKS_DIR`) |

The dispatcher loads any `*.toml` file containing `[[apps]]` and skips `schema*.toml`, `_*.toml`, and `.*.toml`.
If `apps.toml` grows large (40+ entries), split entries across additional files such as `desktop.toml` or `dev.toml`; the validator enforces unique `name` values across the union with no precedence rule.

## Install Methods and Trust Ordering

Choose the first applicable method in this trust order (highest to lowest):

| Method | Trust Anchor | Allowed Pin Modes | Requirements and Notes |
|---|---|---|---|
| `apt` | Debian archive Release signature | `track-latest` only | Required: `name`, `install.method = "apt"`. Optional: `install.package` if apt name differs (for example, `batcat`). |
| `apt-pinned-repo` | 40-hex uppercase GPG fingerprint | `track-latest`, `frozen` (doc marker) | Requires `[apps.install.apt_pinned_repo]`. Supports `$(distro_codename)` in `suite`. Keyring and deb822 files must exist in `config/system/etc/apt/{keyrings,sources.list.d}/`. |
| `github-release` | 64-hex SHA-256 + optional GPG `VALIDSIG` | `frozen` (recommended), `track-latest` | Requires `[apps.install.github_release]`. Supports `{arch}` (`x86_64`/`aarch64`) and `{version}` in `asset_pattern`. Keep `sha256_aarch64 = ""` for x86_64-only apps. `extract_path` is relative with no leading slash. |
| `direct-deb` | 64-hex SHA-256 over HTTPS | `frozen` only | Requires `[apps.install.direct_deb]` (`url`, `sha256`, `version`). `version` is a label; `sha256` is the canonical trust anchor. |

### Tracked `apt-pinned-repo` GPG Fingerprints

Keyrings reside in `config/system/etc/apt/keyrings/` and rotate individually via `./scripts/refresh-keys.sh --app <name>` (audit log: `~/.cache/dotfiles/key-rotations.log`).

| App | 40-Hex Uppercase GPG Fingerprint |
|---|---|
| `mullvad-vpn` / `mullvad-browser` | `A1198702FC3E0A09A9AE5B75D5A1D4F266DE8DDF` |
| `signal-desktop` | `DBA36B5181D0C816F630E889D980A17457F6FB06` |
| `syncthing` | `FBA2E162F2F44657B38F0309E5665F9BD5970C47` |
| `vscodium` | `1302DE60231889FE1EBACADC54678CF75A278D9C` |
| `code` (Microsoft VSCode, opt-in) | `BC528686B50D79E339D3721CEB3E94ADBE1229CF` |

## Pin Modes

Every `[[apps]]` entry requires an `[apps.pin]` table with `mode`.

- **`track-latest`**: Carries no hard version or SHA-256 pin. Legal only for `apt` and `apt-pinned-repo` (plus unpinned `github-release` where `version`, `sha256_x86_64`, and `sha256_aarch64` are empty). `last_refreshed` is optional but recommended.
- **`frozen`**: Carries a hard version and SHA-256 pin; the adapter aborts on hash mismatch. Mandatory for `direct-deb`, recommended for `github-release`, and informational for `apt-pinned-repo`. Requires `pin.last_refreshed` (ISO-8601 date) plus method hash fields.

## Runtime Lockfile Sidecars

Every successful install writes a mode-`0700` lockfile under `~/.local/state/dotfiles/locks/<name>.lock` (via `scripts/lib/lockfile.sh`).
The manifest records desired state; the lockfile records actual installed state without polluting the repository tree.

```toml
schema_version = 1

[lock]
name              = "starship"
install_method    = "github-release"
installed_at      = "2026-05-23T14:30:00Z"
installed_version = "v1.25.1"
installed_sha256  = "<64-hex>"
install_path      = "/usr/local/bin/starship"
verified_by       = "sha256"           # apt-archive | gpg+sha256 | sha256 | direct-deb-sha256
manifest_pin_mode = "frozen"
```

Unused per-method fields remain empty strings to preserve a uniform schema. `freeze` re-validates lockfile hashes and version strings before modifying `apps.toml`.

## Validator Gate Rules

`scripts/apps-validate.py` gates every mutating `apps-cli.sh` command (`install`, `freeze`, `unfreeze`, `refresh`, `remove`).

| Exit Code | Meaning | Dispatcher Action |
|---|---|---|
| `0` | Clean | Proceed |
| `1` | Validation error | Abort before modifying disk |
| `2` | Warnings only | Proceed with warnings |

Validation errors include:
- Missing required fields or mismatched method subtables.
- Hard pins set under `track-latest`, or `frozen` missing `last_refreshed` or SHA-256 values.
- `direct-deb` configured with `pin.mode = "track-latest"`.
- Invalid GPG fingerprint (must be 40 uppercase hex characters without spaces) or invalid SHA-256 (must be 64 lowercase hex characters).
- Duplicate `name` across any loaded manifest, or missing `[apps.configs]` source paths.

## Browser Policies Generator

Do not hand-edit `policies.json` for `firefox-esr` or `mullvad-browser`.
`scripts/lib/browser-policies-gen.py` runs as a `pre_install` hook and merges each app's `policies.json.base` with `[[apps.browser_extensions]]`.

- Target paths: `/etc/firefox-esr/policies/policies.json` and `/usr/lib/mullvad-browser/distribution/policies.json`.
- `_check_browser_extensions` validates AMO slugs, GUID formats, and modes (`force_installed`, `allowed`, `blocked`).
- The generator appends a deny-by-default `*` rule so unlisted extensions are blocked automatically.

## Implementation Map

| Component | Path |
|---|---|
| CLI dispatcher & installer | `scripts/apps-cli.sh`, `scripts/install-apps.sh` |
| Validator & pre-flight gate | `scripts/apps-validate.py`, `scripts/lib/validator-gate.sh` |
| Install-method adapters | `scripts/install-methods/{apt,apt-pinned-repo,github-release,direct-deb}.sh` |
| Pin and key maintenance | `scripts/verify-pins.sh`, `scripts/refresh-pins.sh`, `scripts/refresh-keys.sh` |
| Helpers | `scripts/lib/{lockfile.sh,gpg-helpers.sh,browser-policies-gen.py,xdg-defaults.sh,setup-state.sh,setup-report.sh}` |
| Managed apt assets | `config/system/etc/apt/{keyrings,sources.list.d}/` |
| Monitoring hooks | `scripts/audit.sh`, `scripts/dotfiles-doctor.sh`, `config/conky/health.py` |

## Developer Constraints

- `[[apps]]` defines an array of tables; all `[apps.*]` tables below it belong to that entry until the next `[[apps]]`.
- `machines = []` installs nowhere; use `["common"]` for universal entries.
- Hook commands run as the invoking user, not `root`; use `sudo` inside hooks when required.
- `signal-desktop` deploys `config.json` with mode `0600` because Signal stores its SQLCipher key in that file.
- `jq` and `python3-tomlkit` ship in `BASE_PACKAGES` so stage-3 adapters and format-preserving TOML rewrites always work.

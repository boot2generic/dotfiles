#!/usr/bin/env bash
# scripts/install-methods/github-release.sh
#
# Install-method adapter: download a github-release asset, verify
# (sha256 + optional gpg), install to a target path.
#
# Why this method exists: lots of single-binary CLIs (starship,
# zoxide, lazygit, etc.) ship as github releases.  An adapter that
# pins {version, sha256_<arch>, gpg_fingerprint} per-arch is safer
# than `curl -fsSL .../install.sh | bash` because:
#   1. SHA is pinned in the manifest — bitrot or a Trojan in the
#      upstream artifact is caught.
#   2. GPG fingerprint is pinned — when the upstream maintainer signs
#      releases, we cryptographically anchor the artifact to their key.
#   3. version is pinned — no surprise upgrades.
#
# Pin-mode handling:
#   pin.mode = "frozen" (or unset): use the manifest's version +
#       sha256_<arch>.  Hash mismatch aborts the install.
#   pin.mode = "track-latest": query the GitHub Releases API for
#       /repos/<repo>/releases/latest, substitute the resolved tag
#       into {version} in asset_pattern, download, compute SHA-256 at
#       runtime, and (if gpg_fingerprint is non-empty) verify a .sig /
#       .asc detached signature against the pinned fingerprint.
#
#       Rate-limit note: the unauthenticated GitHub API allows 60
#       requests per hour per source IP.  We rely on that being plenty
#       for an interactive install on one machine; bulk-install paths
#       that loop over many entries are NOT optimised for this.
#       Adapters that need auth would pull GITHUB_TOKEN from env; this
#       adapter intentionally does NOT (minimal deps).
#
# Invocation contract: see scripts/install-methods/apt.sh.  Manifest
# fields under .install.github_release:
#   repo (org/name), asset_pattern, version, install_to,
#   sha256_x86_64, sha256_aarch64, gpg_fingerprint (opt),
#   extract_path (opt — relative path inside the tar to the binary).
#
# {arch} substitution in asset_pattern mirrors build-bundle.sh:176-181
# (uname -m mapping) so manifest authors use one canonical token.
# {version} substitution lets a track-latest entry build asset URLs
# from the GitHub-resolved tag without hard-coding the version into
# the pattern.

set -euo pipefail

if [[ -t 2 ]]; then
    C_OK=$'\e[32m'; C_WARN=$'\e[33m'; C_ERR=$'\e[31m'
    C_DIM=$'\e[2m'; C_RST=$'\e[0m'
else
    C_OK= ; C_WARN= ; C_ERR= ; C_DIM= ; C_RST=
fi
log()  { echo "${C_DIM}[*]${C_RST} $*" >&2; }
ok()   { echo "${C_OK}[ok]${C_RST} $*" >&2; }
warn() { echo "${C_WARN}[!]${C_RST} $*" >&2; }
err()  { echo "${C_ERR}[!!]${C_RST} $*" >&2; }

emit() { printf '%s\n' "$*"; }

manifest_json="${1:-}"
if [[ -z "$manifest_json" || ! -r "$manifest_json" ]]; then
    err "manifest JSON path missing or unreadable: ${manifest_json:-<unset>}"
    emit "installed=false skipped_reason=bad-args"
    exit 1
fi

if ! command -v jq >/dev/null 2>&1; then
    err "jq not on PATH — required to parse manifest JSON"
    emit "installed=false skipped_reason=jq-missing"
    exit 1
fi
for tool in curl sha256sum; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        err "$tool not on PATH — required for github-release method"
        emit "installed=false skipped_reason=${tool}-missing"
        exit 1
    fi
done

: "${DRY_RUN:=0}"
: "${REPO_DIR:=}"
: "${DOTFILES_MACHINE:=}"
: "${LOCKFILE_PATH:=}"

get() { jq -r "$1 // empty" "$manifest_json"; }

repo="$(get '.install.github_release.repo')"
asset_pattern="$(get '.install.github_release.asset_pattern')"
version="$(get '.install.github_release.version')"
install_to="$(get '.install.github_release.install_to')"
gpg_fingerprint="$(get '.install.github_release.gpg_fingerprint')"
extract_path="$(get '.install.github_release.extract_path')"
app_name="$(get '.meta.name')"

# Pin mode controls whether we trust manifest version+sha (frozen) or
# resolve them at runtime from the GitHub Releases API (track-latest).
# Default to "frozen" — strict fall-back when the field is absent or
# empty.
pin_mode="$(get '.pin.mode')"
[[ -z "$pin_mode" ]] && pin_mode="frozen"

# Required fields differ by pin mode.  In frozen mode the manifest must
# carry repo + asset_pattern + version + install_to.  In track-latest
# mode the manifest must carry repo + asset_pattern + install_to (the
# resolved version comes from GitHub).
case "$pin_mode" in
    frozen)
        for f in repo asset_pattern version install_to; do
            if [[ -z "${!f}" ]]; then
                err "manifest missing .install.github_release.$f (pin.mode=frozen)"
                emit "installed=false skipped_reason=manifest-incomplete"
                exit 1
            fi
        done
        ;;
    track-latest)
        for f in repo asset_pattern install_to; do
            if [[ -z "${!f}" ]]; then
                err "manifest missing .install.github_release.$f (pin.mode=track-latest)"
                emit "installed=false skipped_reason=manifest-incomplete"
                exit 1
            fi
        done
        ;;
    *)
        err "unsupported pin.mode for github-release: $pin_mode"
        emit "installed=false skipped_reason=bad-pin-mode"
        exit 1
        ;;
esac

[[ -z "$app_name" ]] && app_name="$(basename "$install_to")"

# ── Architecture resolution ───────────────────────────────────────
# Use dpkg --print-architecture (debian-aware) when available; fall
# back to uname -m for non-debian rescue environments.  Mapping:
#   amd64/x86_64  → x86_64
#   arm64/aarch64 → aarch64
# Manifest may use either form via {arch} — see below.
debian_arch="$(dpkg --print-architecture 2>/dev/null || uname -m)"
case "$debian_arch" in
    amd64|x86_64)   arch_canonical=x86_64 ;;
    arm64|aarch64)  arch_canonical=aarch64 ;;
    *)
        err "unsupported architecture: $debian_arch"
        emit "installed=false skipped_reason=unsupported-arch"
        exit 1
        ;;
esac

# ── Pin-mode-specific version + SHA resolution ────────────────────
# resolved_version  — the tag the asset URL targets (manifest in
#                     frozen mode, GitHub API in track-latest).
# expected_sha      — empty in track-latest (we compute at runtime);
#                     pinned manifest sha in frozen mode.
resolved_version=""
expected_sha=""

if [[ "$pin_mode" == "frozen" ]]; then
    resolved_version="$version"
    # Pick the per-arch SHA.  jq path is dynamic so we use --arg.
    expected_sha="$(jq -r --arg a "$arch_canonical" \
        '.install.github_release["sha256_" + $a] // empty' "$manifest_json")"
    if [[ -z "$expected_sha" ]]; then
        err "manifest missing sha256_$arch_canonical (pin.mode=frozen)"
        emit "installed=false skipped_reason=sha256-missing"
        exit 1
    fi
else
    # track-latest: query the unauthenticated GitHub Releases API for
    # /repos/<repo>/releases/latest and read tag_name.  Rate limit is
    # 60 req/hr per source IP; one interactive install hits this once.
    # We deliberately do NOT use jq for the response parse — python3
    # is already a hard dependency upstream and a single jq query
    # would still need defensive handling for missing fields.
    api_url="https://api.github.com/repos/${repo}/releases/latest"
    log "querying GitHub API for latest release: $api_url"
    api_response=""
    if ! api_response="$(curl --proto '=https' --tlsv1.2 -fsSL \
            -H 'Accept: application/vnd.github+json' \
            -H 'X-GitHub-Api-Version: 2022-11-28' \
            "$api_url" 2>/dev/null)"; then
        err "GitHub API request failed for $repo (rate-limited? offline?)"
        emit "installed=false skipped_reason=api-fetch-failed"
        exit 2
    fi
    resolved_version="$(python3 -c '
import json, sys
try:
    data = json.loads(sys.argv[1])
except json.JSONDecodeError:
    sys.exit(0)
tag = data.get("tag_name")
if isinstance(tag, str):
    print(tag)
' "$api_response")"
    if [[ -z "$resolved_version" ]]; then
        err "could not parse tag_name from GitHub API response for $repo"
        emit "installed=false skipped_reason=api-parse-failed"
        exit 2
    fi
    # tag_name is attacker-controllable (anyone with push access to the
    # upstream repo can create arbitrary refs).  Constrain to the
    # characters GitHub permits in tags in practice; reject "..",
    # slashes, control chars, and shell metas defensively.  If this
    # ever rejects a real tag the maintainer can pin frozen and submit
    # an issue.  Limit to 128 chars so a pathological tag doesn't blow
    # up downstream argv length.
    if [[ ! "$resolved_version" =~ ^[A-Za-z0-9._+-]{1,128}$ ]] || [[ "$resolved_version" == *".."* ]]; then
        err "GitHub tag_name failed sanity check: $resolved_version"
        err "  expected: ^[A-Za-z0-9._+-]{1,128}$"
        emit "installed=false skipped_reason=bad-tag-name"
        exit 2
    fi
    log "resolved latest tag: $resolved_version"
fi

# Resolve placeholders in the asset pattern:
#   {arch}           → resolved CPU arch (x86_64 / aarch64)
#   {version}        → resolved tag verbatim (e.g. "v1.12.7")
#   {version_no_v}   → resolved tag with a leading 'v' stripped
#                      (e.g. "1.12.7").  Needed for projects whose tag
#                      is `vX.Y.Z` but whose asset filename uses just
#                      `X.Y.Z` (Joplin, Obsidian, many Go releases).
# Frozen entries that don't use any of these placeholders just pass
# through unchanged.
resolved_version_no_v="${resolved_version#v}"
resolved_asset="${asset_pattern//\{arch\}/$arch_canonical}"
resolved_asset="${resolved_asset//\{version\}/$resolved_version}"
resolved_asset="${resolved_asset//\{version_no_v\}/$resolved_version_no_v}"

asset_url="https://github.com/$repo/releases/download/$resolved_version/$resolved_asset"

# ── Already-installed short-circuit (frozen only) ─────────────────
# 1) Bare-binary install: destination file's SHA matches expected_sha.
# 2) Archive install (.tar.*/.zip): archive SHA != extracted binary/dir,
#    so check lockfile's recorded sha256 + version AND confirm destination
#    exists in the right shape (for .zip font dirs, refuse to short-circuit
#    if a broken regular file sits at $install_to).
if [[ "$pin_mode" == "frozen" ]]; then
    if [[ -f "$install_to" && "$resolved_asset" != *.zip ]]; then
        have_sha="$(sha256sum "$install_to" | awk '{print $1}')"
        if [[ "$have_sha" == "$expected_sha" ]]; then
            ok "$install_to already at pinned SHA"
            emit "installed=false skipped_reason=already-installed"
            exit 0
        fi
    fi
    if [[ -n "$LOCKFILE_PATH" && -f "$LOCKFILE_PATH" ]]; then
        lock_sha="$(sed -nE 's/^[[:space:]]*(installed_)?sha256[[:space:]]*=[[:space:]]*"?([0-9a-fA-F]{64})"?.*$/\2/p' "$LOCKFILE_PATH" | head -n 1 || true)"
        lock_ver="$(sed -nE 's/^[[:space:]]*(installed_)?version[[:space:]]*=[[:space:]]*"?([^"#[:space:]]+)"?.*$/\2/p' "$LOCKFILE_PATH" | head -n 1 || true)"
        target_ok=0
        if [[ "$resolved_asset" == *.zip ]]; then
            [[ -d "$install_to" ]] && target_ok=1
        else
            [[ -e "$install_to" ]] && target_ok=1
        fi
        if [[ "$target_ok" -eq 1 && "$lock_sha" == "$expected_sha" && "$lock_ver" == "$resolved_version" ]]; then
            ok "$app_name already installed at pinned archive SHA ($resolved_version)"
            emit "installed=false skipped_reason=already-installed"
            exit 0
        fi
    fi
elif [[ "$pin_mode" == "track-latest" && -n "$LOCKFILE_PATH" && -f "$LOCKFILE_PATH" && -f "$install_to" ]]; then
    lock_sha="$(sed -nE 's/^[[:space:]]*(installed_)?sha256[[:space:]]*=[[:space:]]*"?([0-9a-fA-F]{64})"?.*$/\2/p' "$LOCKFILE_PATH" | head -n 1 || true)"
    lock_ver="$(sed -nE 's/^[[:space:]]*(installed_)?version[[:space:]]*=[[:space:]]*"?([^"#[:space:]]+)"?.*$/\2/p' "$LOCKFILE_PATH" | head -n 1 || true)"
    if [[ -n "$lock_ver" && "$lock_ver" == "$resolved_version" && -n "$lock_sha" ]]; then
        have_sha="$(sha256sum "$install_to" | awk '{print $1}')"
        if [[ "$have_sha" == "$lock_sha" ]]; then
            ok "$install_to already at latest release ($resolved_version)"
            emit "installed=false skipped_reason=already-installed"
            exit 0
        fi
    fi
fi

if [[ "$DRY_RUN" == "1" ]]; then
    log "would download: $asset_url"
    if [[ -n "$expected_sha" ]]; then
        log "would verify sha256: $expected_sha"
    else
        log "would compute sha256 at runtime (pin.mode=track-latest)"
    fi
    if [[ -n "$gpg_fingerprint" ]]; then
        log "would gpg-verify against: $gpg_fingerprint"
    elif [[ "$pin_mode" == "track-latest" ]]; then
        log "no gpg_fingerprint pinned — HTTPS is the only integrity check"
    fi
    log "would install → $install_to"
    [[ -n "$LOCKFILE_PATH" ]] && log "[github-release] would write lockfile at $LOCKFILE_PATH"
    emit "installed=false skipped_reason=dry-run"
    exit 0
fi

# All work happens in a private workdir we clean up on exit.  The
# trap covers SHA mismatch / GPG failure / interrupt — without it,
# /tmp would fill with half-downloads on a flaky network.
workdir="$(mktemp -d -t github-release.XXXXXX)"
cleanup() { rm -rf "$workdir"; }
trap cleanup EXIT INT TERM

asset_file="$workdir/$resolved_asset"
log "downloading $asset_url"
# --proto =https + --tlsv1.2 — refuse any downgrade attempt.
# -f fail on HTTP errors; -L follow github's redirect to S3.
if ! curl --proto '=https' --tlsv1.2 -fsSL "$asset_url" -o "$asset_file"; then
    err "download failed: $asset_url"
    emit "installed=false skipped_reason=download-failed"
    exit 2
fi

# ── SHA-256 handling ──────────────────────────────────────────────
# Frozen mode: verify the manifest's pinned sha.  Mismatch = hard fail.
# Track-latest mode: compute the runtime sha (gets recorded in the
#   lockfile).  We have no manifest value to compare against; integrity
#   for this mode comes from HTTPS + optional GPG verification below.
if [[ "$pin_mode" == "frozen" ]]; then
    log "verifying sha256 …"
    if ! echo "$expected_sha  $asset_file" | sha256sum -c - >/dev/null 2>&1; then
        actual_sha="$(sha256sum "$asset_file" | awk '{print $1}')"
        err "sha256 mismatch"
        err "  expected: $expected_sha"
        err "  actual:   $actual_sha"
        emit "installed=false skipped_reason=sha256-mismatch"
        exit 1
    fi
    ok "sha256 verified"
    runtime_sha="$expected_sha"
else
    runtime_sha="$(sha256sum "$asset_file" | awk '{print $1}')"
    log "computed sha256: $runtime_sha (pin.mode=track-latest, no manifest pin to compare)"
fi

# ── Optional GPG verification ─────────────────────────────────────
# When the manifest pins a gpg_fingerprint we try `.sig` first then
# `.asc` since upstream conventions vary.  Missing sig + pinned
# fingerprint = hard fail (silently skipping would defeat the pin).
#
# We use gpg_verify_pinned from scripts/lib/gpg-helpers.sh — the same
# helper verify-pins.sh uses for its audit pass, so the install path
# and the audit path apply identical trust criteria.
#
# track-latest with NO gpg_fingerprint: log a warning that HTTPS is
# the only integrity check (matches the existing-behavior contract for
# unsigned releases like starship).
verified_by="sha256"
if [[ -n "$gpg_fingerprint" ]]; then
    if ! command -v gpg >/dev/null 2>&1; then
        err "gpg_fingerprint pinned but gpg not on PATH"
        emit "installed=false skipped_reason=gpg-missing"
        exit 1
    fi
    sig_file=""
    for ext in sig asc; do
        if curl --proto '=https' --tlsv1.2 -fsSL \
                "${asset_url}.${ext}" -o "$asset_file.$ext" 2>/dev/null; then
            sig_file="$asset_file.$ext"
            break
        fi
    done
    if [[ -z "$sig_file" ]]; then
        err "no .sig or .asc available for $asset_url"
        emit "installed=false skipped_reason=signature-missing"
        exit 1
    fi
    # Source gpg-helpers.sh from the absolute REPO_DIR path so the
    # adapter works regardless of CWD or how it was invoked.  The
    # helper is sourced lazily here (post-download) so the static-only
    # pre-flight checks don't trigger a source error on misconfigured
    # boxes lacking the lib file.
    # shellcheck source=../lib/gpg-helpers.sh
    if ! source "${REPO_DIR}/scripts/lib/gpg-helpers.sh"; then
        err "could not source scripts/lib/gpg-helpers.sh"
        emit "installed=false skipped_reason=gpg-helpers-missing"
        exit 1
    fi
    local_kr=""
    for _kr_cand in "${REPO_DIR}/config/apps/${app_name}/signing-key.asc" \
                    "${REPO_DIR}/config/apps/${app_name}/signing-key.gpg"; do
        if [[ -f "$_kr_cand" ]]; then
            local_kr="$_kr_cand"
            break
        fi
    done
    if [[ -z "$local_kr" ]]; then
        err "gpg_fingerprint pinned for ${app_name} but no signing-key.{asc,gpg} found under config/apps/${app_name}/"
        emit "installed=false skipped_reason=gpg-keyring-missing"
        exit 1
    fi
    sig_status=""
    sig_rc=0
    sig_status="$(gpg_verify_pinned "$sig_file" "$asset_file" "$gpg_fingerprint" "$local_kr")" || sig_rc=$?
    if (( sig_rc != 0 )); then
        err "gpg verification failed: $sig_status"
        emit "installed=false skipped_reason=gpg-verify-failed"
        exit 1
    fi
    ok "gpg signature verified ($gpg_fingerprint)"
    verified_by="gpg-sig:${gpg_fingerprint}"
elif [[ "$pin_mode" == "track-latest" ]]; then
    warn "no gpg_fingerprint pinned for $repo — HTTPS is the only integrity check"
fi

# ── Install (root-only /run staging + root SHA-256 re-verification) ─
# Copy the verified asset into a root-owned 0700 /run directory and re-verify
# its SHA-256 AS ROOT before extracting or installing so a same-UID /tmp watcher
# cannot swap the archive or extracted binary between verification and `install`.
log "root-staging & installing → $install_to"
if ! sudo /usr/bin/python3 -I - \
    "$asset_file" "$resolved_asset" "$runtime_sha" "$install_to" "$extract_path" <<'PYEOF' 2>&2
import hashlib, os, shutil, stat, subprocess, sys, tarfile, tempfile, zipfile
from pathlib import Path

asset_src, asset_name, want_sha, install_to, extract_path = sys.argv[1:6]
td = tempfile.mkdtemp(prefix="dotfiles-ghrel-", dir="/run")
try:
    os.chmod(td, 0o700)
    staged = os.path.join(td, os.path.basename(asset_name) or "asset")
    shutil.copyfile(asset_src, staged)
    os.chmod(staged, 0o600)
    os.chown(staged, 0, 0)

    # Re-verify SHA-256 on the root-owned /run copy
    h = hashlib.sha256()
    with open(staged, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    if h.hexdigest().lower() != want_sha.lower():
        sys.stderr.write("REFUSED: root-staged asset SHA-256 mismatch (possible /tmp TOCTOU swap)\n")
        sys.exit(99)

    extract_dir = os.path.join(td, "extracted")
    binary_to_install = ""
    installed_zip_dir = False

    if asset_name.endswith(".zip"):
        os.makedirs(extract_dir, mode=0o700, exist_ok=True)
        out_dir = os.path.realpath(extract_dir)
        with zipfile.ZipFile(staged, "r") as zf:
            for info in zf.infolist():
                if stat.S_ISLNK(info.external_attr >> 16):
                    sys.stderr.write(f"refusing symlink in zip: {info.filename}\n")
                    sys.exit(1)
                dest = os.path.realpath(os.path.join(out_dir, info.filename))
                if dest != out_dir and not dest.startswith(out_dir + os.sep):
                    sys.stderr.write(f"ZipSlip path rejected: {info.filename}\n")
                    sys.exit(1)
                if info.is_dir():
                    os.makedirs(dest, exist_ok=True)
                else:
                    os.makedirs(os.path.dirname(dest), exist_ok=True)
                    with zf.open(info, "r") as src_f, open(dest, "wb") as dst_f:
                        dst_f.write(src_f.read())
        if extract_path:
            binary_to_install = os.path.join(out_dir, extract_path)
        else:
            fonts = [
                str(p) for p in Path(out_dir).rglob("*")
                if p.is_file() and not p.is_symlink() and p.suffix.lower() in (".ttf", ".otf")
            ]
            if fonts:
                it_p = Path(install_to)
                if it_p.is_file() or it_p.is_symlink():
                    it_p.unlink()
                it_p.mkdir(parents=True, exist_ok=True)
                os.chmod(it_p, 0o755)
                os.chown(it_p, 0, 0)
                for ff in fonts:
                    dst_f = it_p / os.path.basename(ff)
                    shutil.copyfile(ff, dst_f)
                    os.chmod(dst_f, 0o644)
                    os.chown(dst_f, 0, 0)
                installed_zip_dir = True
            else:
                bname = os.path.basename(install_to)
                cands = [
                    str(p) for p in Path(out_dir).rglob(bname)
                    if p.is_file() and not p.is_symlink()
                ]
                if len(cands) != 1:
                    sys.stderr.write(f"could not auto-locate binary in zip ({len(cands)} candidates)\n")
                    sys.exit(1)
                binary_to_install = cands[0]
    elif asset_name.endswith((".tar.gz", ".tgz", ".tar.xz")):
        os.makedirs(extract_dir, mode=0o700, exist_ok=True)
        out_dir = os.path.realpath(extract_dir)
        with tarfile.open(staged, "r:*") as tf:
            for m in tf.getmembers():
                if m.issym() or m.islnk() or m.isdev():
                    sys.stderr.write(f"refusing unsafe tar member ({m.type}): {m.name}\n")
                    sys.exit(1)
            tf.extractall(out_dir, filter="data")
        if extract_path:
            binary_to_install = os.path.join(out_dir, extract_path)
        else:
            bname = os.path.basename(install_to)
            cands = [
                str(p) for p in Path(out_dir).rglob("*")
                if p.is_file() and not p.is_symlink() and (os.stat(p).st_mode & 0o100)
            ]
            if not cands:
                cands = [str(p) for p in Path(out_dir).rglob(bname) if p.is_file() and not p.is_symlink()]
            if len(cands) != 1:
                sys.stderr.write(f"could not auto-locate binary in archive ({len(cands)} candidates)\n")
                sys.exit(1)
            binary_to_install = cands[0]
    else:
        binary_to_install = staged

    if not installed_zip_dir:
        if os.path.islink(binary_to_install) or not os.path.isfile(binary_to_install):
            sys.stderr.write(f"expected regular non-symlink binary not found: {binary_to_install}\n")
            sys.exit(2)
        rp_bin = os.path.realpath(binary_to_install)
        rp_td = os.path.realpath(td)
        if not rp_bin.startswith(rp_td + os.sep):
            sys.stderr.write(f"refusing binary outside root staging dir: {rp_bin}\n")
            sys.exit(2)
        dst_parent = os.path.dirname(install_to)
        if dst_parent:
            os.makedirs(dst_parent, mode=0o755, exist_ok=True)
        tmp_dst = f"{install_to}.tmp.{os.getpid()}"
        shutil.copyfile(rp_bin, tmp_dst)
        os.chmod(tmp_dst, 0o755)
        os.chown(tmp_dst, 0, 0)
        os.replace(tmp_dst, install_to)
finally:
    shutil.rmtree(td, ignore_errors=True)
PYEOF
then
    err "root-staged install failed (target: $install_to)"
    emit "installed=false skipped_reason=install-failed"
    exit 2
fi
if [[ "$resolved_asset" == *.zip && -d "$install_to" ]] && command -v fc-cache >/dev/null 2>&1; then
    fc-cache -f "$install_to" >/dev/null 2>&1 || fc-cache -f >/dev/null 2>&1 || true
fi

ok "$install_to installed (version $resolved_version)"

# ── Lockfile write ────────────────────────────────────────────────
# version  = resolved tag (manifest in frozen, GitHub API in track-latest)
# sha256   = runtime_sha (= expected_sha in frozen mode, computed sha in
#            track-latest mode)
# verified_by — "sha256" when no signature, "gpg-sig:FPR" when verified.
if [[ -n "$LOCKFILE_PATH" ]]; then
    # shellcheck source=../lib/lockfile.sh
    if ! source "${REPO_DIR}/scripts/lib/lockfile.sh"; then
        warn "could not source lockfile.sh — install succeeded but lockfile NOT written"
    elif ! lockfile_write \
            --path         "$LOCKFILE_PATH" \
            --name         "$app_name" \
            --method       "github-release" \
            --version      "$resolved_version" \
            --sha256       "$runtime_sha" \
            --install-path "$install_to" \
            --verified-by  "$verified_by" \
            --pin-mode     "$pin_mode"; then
        warn "lockfile_write failed — install succeeded but lockfile NOT written"
    fi
fi

emit "installed=true"
exit 0

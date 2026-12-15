#!/usr/bin/env bash
# scripts/refresh-keys.sh
#
# Manually rotate the GPG keyring file for ONE apt-pinned-repo app
# when upstream rolls its signing key.  Always interactive (unless
# --yes), single-app only.
#
# Usage:
#   ./scripts/refresh-keys.sh --app NAME
#   ./scripts/refresh-keys.sh --app NAME --yes
#   ./scripts/refresh-keys.sh --help

set -euo pipefail

if [[ -t 1 ]]; then
    C_OK=$'\e[32m'; C_WARN=$'\e[33m'; C_ERR=$'\e[31m'
    C_DIM=$'\e[2m'; C_RST=$'\e[0m'
else
    C_OK= ; C_WARN= ; C_ERR= ; C_DIM= ; C_RST=
fi
log()  { echo "${C_DIM}[*]${C_RST} $*" >&2; }
ok()   { echo "${C_OK}[ok]${C_RST} $*" >&2; }
warn() { echo "${C_WARN}[!]${C_RST} $*" >&2; }
err()  { echo "${C_ERR}[!!]${C_RST} $*" >&2; }
die()  { err "$*"; exit 2; }

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
APPS_TOML="${REPO_DIR}/config/apps/apps.toml"
KEYRINGS_DIR="${REPO_DIR}/config/system/etc/apt/keyrings"
LOG_DIR="${HOME}/.cache/dotfiles"
LOG_FILE="${LOG_DIR}/key-rotations.log"

APP=""
ASSUME_YES=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --app)     APP="${2:-}"; [[ -z "$APP" ]] && die "--app requires a name"; shift ;;
        --yes)     ASSUME_YES=1 ;;
        -h|--help) sed -n '2,/^$/p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *)         die "Unknown flag: $1 (try --help)" ;;
    esac
    shift
done

[[ -n "$APP" ]] || die "--app NAME is required (see --help)"
command -v python3 >/dev/null 2>&1 || die "python3 missing"
command -v curl    >/dev/null 2>&1 || die "curl missing"
command -v gpg     >/dev/null 2>&1 || die "gpg missing"
[[ -r "$APPS_TOML" ]] || die "manifest not found: ${APPS_TOML}"

# shellcheck source=lib/gpg-helpers.sh
source "${SCRIPT_DIR}/lib/gpg-helpers.sh"

mapfile -t _fields < <(python3 - "$APPS_TOML" "$APP" <<'PY'
import sys, tomllib
with open(sys.argv[1], "rb") as fh:
    doc = tomllib.load(fh)
app = sys.argv[2]
for idx, entry in enumerate(doc.get("apps", [])):
    if isinstance(entry, dict) and entry.get("name") == app:
        inst = entry.get("install") or {}
        apr = inst.get("apt_pinned_repo") or {}
        for v in (
            str(idx),
            str(inst.get("method", "")),
            str(apr.get("key_url", "")),
            str(apr.get("key_fingerprint", "")),
            str(apr.get("keyring_file", "")),
            str(entry.get("docs_url", "")),
        ):
            print(v)
        sys.exit(0)
sys.exit(1)
PY
) || die "no [[apps]] entry named '${APP}' in ${APPS_TOML}"

APP_IDX="${_fields[0]}"
INSTALL_METHOD="${_fields[1]}"
KEY_URL="${_fields[2]}"
KEY_FP_PINNED="${_fields[3]}"
KEYRING_FILE="${_fields[4]}"
DOCS_URL="${_fields[5]}"

if [[ "$INSTALL_METHOD" != "apt-pinned-repo" ]]; then
    die "${APP}: install.method is '${INSTALL_METHOD}', refresh-keys.sh only handles apt-pinned-repo"
fi
[[ -n "$KEY_URL" ]]      || die "${APP}: install.apt_pinned_repo.key_url unset"
[[ -n "$KEYRING_FILE" ]] || die "${APP}: install.apt_pinned_repo.keyring_file unset"
[[ -n "$KEY_FP_PINNED" ]] || warn "${APP}: no pinned fingerprint — first-run; any fetched key will be ACCEPTED if you confirm"

KEYRING_PATH="${KEYRINGS_DIR}/${KEYRING_FILE}"

TMPDIR_KEYS="$(mktemp -d -t refresh-keys.XXXXXX)"
trap 'rm -rf "$TMPDIR_KEYS"' EXIT

log "fetching ${KEY_URL}"
KEY_RAW="${TMPDIR_KEYS}/upstream.raw"
if ! curl --proto '=https' --tlsv1.2 -fsSL --max-time 30 -o "$KEY_RAW" "$KEY_URL"; then
    die "could not download ${KEY_URL}"
fi

# Enforce single primary key (pub: count == 1) and extract fingerprint via
# the shared gpg-helpers.sh logic.
NEW_FP="$(fingerprint_of "$KEY_RAW" || true)"
[[ -n "$NEW_FP" ]] || die "fetched key is invalid or contains != 1 primary key (refusing multi-key bundle)"

# Produce the destination format matching KEYRING_FILE's extension:
#   .asc → ASCII-armored public key
#   .gpg → binary dearmored keyring
KEY_OUT="${TMPDIR_KEYS}/upstream.out"
if [[ "$KEYRING_FILE" == *.asc ]]; then
    if head -c 64 "$KEY_RAW" | tr -d '\0' | grep -q '^-----BEGIN PGP'; then
        cp "$KEY_RAW" "$KEY_OUT"
    else
        gpg --batch --no-default-keyring --keyring "$KEY_RAW" --armor --export > "$KEY_OUT" 2>/dev/null \
            || die "failed to ASCII-armor fetched key for ${KEYRING_FILE}"
    fi
else
    if head -c 64 "$KEY_RAW" | tr -d '\0' | grep -q '^-----BEGIN PGP'; then
        gpg --dearmor --output "$KEY_OUT" --yes "$KEY_RAW" 2>/dev/null \
            || die "failed to dearmor fetched key for ${KEYRING_FILE}"
    else
        cp "$KEY_RAW" "$KEY_OUT"
    fi
fi

if [[ -n "$KEY_FP_PINNED" && "${NEW_FP^^}" == "${KEY_FP_PINNED^^}" ]]; then
    ok "${APP}: key unchanged; no rotation needed (fingerprint ${NEW_FP})"
    exit 0
fi

cat >&2 <<EOF

${C_WARN}KEY ROTATION DETECTED${C_RST} for ${APP}
  old fingerprint: ${KEY_FP_PINNED:-<unset — first run>}
  new fingerprint: ${NEW_FP}
  source URL:      ${KEY_URL}
EOF
[[ -n "$DOCS_URL" ]] && printf '  vendor docs:     %s\n' "$DOCS_URL" >&2 || true
cat >&2 <<EOF

Verify the new fingerprint out-of-band (vendor docs, signed announcement,
multiple trusted sources) BEFORE accepting.

EOF

if [[ $ASSUME_YES -eq 1 ]]; then
    warn "--yes given; skipping interactive confirmation"
    answer="y"
else
    if [[ ! -t 0 ]]; then
        die "stdin is not a TTY; refusing to rotate non-interactively without --yes"
    fi
    printf 'Accept rotation? [y/N] ' >&2
    read -r answer || answer="n"
fi

case "${answer,,}" in
    y|yes) ;;
    *)
        warn "rotation declined; leaving keyring and apps.toml untouched"
        exit 1
        ;;
esac

python3 -c 'import tomlkit' >/dev/null 2>&1 \
    || die "python3-tomlkit not installed (sudo apt install python3-tomlkit)"

mkdir -p "$KEYRINGS_DIR"
SIBLING="${KEYRING_PATH}.new.$$"
cp "$KEY_OUT" "$SIBLING"
chmod 0644 "$SIBLING"
mv -f "$SIBLING" "$KEYRING_PATH"
ok "keyring updated: ${KEYRING_PATH}"

python3 - "$APPS_TOML" "$APP_IDX" "$NEW_FP" <<'PY'
import pathlib, sys, tomlkit
path = pathlib.Path(sys.argv[1])
idx = int(sys.argv[2])
new_fp = sys.argv[3]
doc = tomlkit.parse(path.read_text(encoding="utf-8"))
entry = doc["apps"][idx]
entry["install"]["apt_pinned_repo"]["key_fingerprint"] = new_fp
path.write_text(tomlkit.dumps(doc), encoding="utf-8")
PY
ok "apps.toml updated: ${APPS_TOML}"

mkdir -p "$LOG_DIR"
{
    printf '%s\tapp=%s\told_fp=%s\tnew_fp=%s\taccepted_by=%s\tassume_yes=%d\n' \
        "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
        "$APP" \
        "${KEY_FP_PINNED:-<unset>}" \
        "$NEW_FP" \
        "${USER:-$(id -un)}" \
        "$ASSUME_YES"
} >>"$LOG_FILE"
ok "logged rotation to ${LOG_FILE}"

cat >&2 <<EOF

Next steps:
    $ git diff config/apps/apps.toml config/system/etc/apt/keyrings/${KEYRING_FILE}
    $ git add config/apps/apps.toml config/system/etc/apt/keyrings/${KEYRING_FILE}
    $ git commit -m "refresh-keys: rotate ${APP} signing key to ${NEW_FP}"
EOF

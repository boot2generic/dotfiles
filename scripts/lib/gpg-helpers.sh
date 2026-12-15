# scripts/lib/gpg-helpers.sh
#
# Shared GPG helpers used by verify-pins.sh, refresh-pins.sh, and the
# github-release install adapter so all three apply the same fingerprint-
# extraction + signature-verification logic against manifest pins.
# Sourced (not executed).
#
# Functions:
#   fingerprint_of      — primary-key fpr from a single-key binary/armored keyring.
#   gpg_verify_pinned   — detached-sig verification against a 40-hex pin.

if [[ -n "${_DOTFILES_GPG_HELPERS_SH:-}" ]]; then
    return 0
fi
_DOTFILES_GPG_HELPERS_SH=1

# Extract the single primary-key fingerprint from a keyring file via
# gpg --with-colons.  Enforces pub: count == 1 so an extra rogue key
# appended to a keyring file is rejected instead of silently ignored.
fingerprint_of() {
    local kf="$1"
    local tmp=""
    local first
    first=$(head -c 64 "$kf" 2>/dev/null | tr -d '\0' || true)
    if [[ "$first" == "-----BEGIN PGP"* ]]; then
        tmp=$(mktemp -t fp.XXXXXX)
        if ! gpg --dearmor --output "$tmp" --yes "$kf" 2>/dev/null; then
            rm -f "$tmp"; return 1
        fi
        kf="$tmp"
    fi
    local out pub_count fpr
    out="$(gpg --batch --no-default-keyring --keyring "$kf" --with-colons --fingerprint 2>/dev/null || true)"
    [[ -n "$tmp" ]] && rm -f "$tmp"
    pub_count="$(awk -F: '$1=="pub"{c++} END{print c+0}' <<<"$out")"
    if [[ "$pub_count" -ne 1 ]]; then
        return 1
    fi
    fpr="$(awk -F: '$1=="fpr" {print toupper($10); exit}' <<<"$out")"
    [[ -n "$fpr" ]] || return 1
    printf '%s\n' "$fpr"
    return 0
}

# Verify a detached signature against an artifact, asserting that the
# signing key matches a manifest-pinned 40-hex fingerprint.
#
# Args: <sig-file> <data-file> <pinned-fingerprint-40hex> <keyring-file>
#
# Cryptographic signature verification against a pinned 40-hex primary
# fingerprint using an explicit, committed public keyring file.
# Requires exit code 0 and a VALIDSIG whose primary/signing fingerprint matches
# the pinned 40-hex fingerprint. Never accepts unverified signatures.
gpg_verify_pinned() {
    local sig="$1" data="$2" want_fpr="$3" keyring="${4:-}"
    [[ -f "$sig" ]]  || { echo "no-sig";  return 1; }
    [[ -f "$data" ]] || { echo "no-data"; return 1; }
    [[ "$want_fpr" =~ ^[0-9A-Fa-f]{40}$ ]] || { echo "bad-pin"; return 1; }
    [[ -n "$keyring" && "$keyring" != "/dev/null" && -f "$keyring" ]] || { echo "no-keyring"; return 1; }
    want_fpr="${want_fpr^^}"

    local tmp_kr="" kr_arg="$keyring"
    local first
    first=$(head -c 64 "$keyring" 2>/dev/null | tr -d '\0' || true)
    if [[ "$first" == "-----BEGIN PGP"* ]]; then
        tmp_kr=$(mktemp -t kr.XXXXXX)
        if ! gpg --dearmor --output "$tmp_kr" --yes "$keyring" 2>/dev/null; then
            rm -f "$tmp_kr"; echo "bad-keyring"; return 1
        fi
        kr_arg="$tmp_kr"
    fi

    local status rc=0
    status="$(gpg --batch --status-fd 1 --no-default-keyring \
        --keyring "$kr_arg" \
        --verify "$sig" "$data" 2>/dev/null)" || rc=$?
    [[ -n "$tmp_kr" ]] && rm -f "$tmp_kr"

    # Never accept cryptographically bad, revoked, or expired signatures.
    if grep -qE '^\[GNUPG:\] (BADSIG|REVKEYSIG|EXPSIG|EXPKEYSIG) ' <<<"$status"; then
        local bad_tag
        bad_tag="$(awk '/^\[GNUPG:\] (BADSIG|REVKEYSIG|EXPSIG|EXPKEYSIG) /{print $2; exit}' <<<"$status")"
        echo "sig-rejected:${bad_tag}"
        return 1
    fi

    if (( rc != 0 )); then
        echo "gpg-verify-rc:${rc}"
        return 1
    fi

    # Require full cryptographic VALIDSIG: $3 is signing key/subkey fpr, $12 is primary key fpr.
    local vs_fpr1 vs_fpr2
    read -r vs_fpr1 vs_fpr2 < <(awk '/^\[GNUPG:\] VALIDSIG /{print toupper($3), toupper($12); exit}' <<<"$status")
    if [[ -n "${vs_fpr1:-}" ]]; then
        if [[ "$vs_fpr1" == "$want_fpr" || "${vs_fpr2:-}" == "$want_fpr" ]]; then
            echo "valid-sig"
            return 0
        fi
        echo "fpr-mismatch:expected=${want_fpr} got=${vs_fpr2:-$vs_fpr1}"
        return 1
    fi

    echo "no-valid-sig"
    return 1
}

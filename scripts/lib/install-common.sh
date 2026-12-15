# scripts/lib/install-common.sh
#
# Shared shell library for the four install paths.  This file is
# *sourced*, not executed — never invoke it directly.  Defines:
#   • Color/log helpers              (log, ok, warn, err, die, toast)
#   • Package lists                  (PKGS_SHELL_APT, PKGS_SHELL_DNF)
#   • Distro detection               (common_detect_pm)
#   • Bash hash refresh              (common_hash_refresh)
#   • fd/bat canonical symlinks      (common_link_debian_aliases)
#   • starship installer             (common_install_starship)
#   • oh-my-zsh + plugins            (common_install_omz, common_install_zsh_plugins)
#   • tpm + tmux plugin sync         (common_install_tpm)
#   • neovim plugin sync             (common_nvim_plugin_sync)
#   • Default shell switch           (common_set_default_shell_zsh)
#   • zsh history file perms         (common_tighten_zsh_history)
#
# Used by:
#   scripts/install-shell.sh         — sources this file directly
#   scripts/provision-server.sh      — scp's this file to the remote
#                                      and ssh-source's it there
#
# NOT used by:
#   local_setup.sh                   — its own logic is GUI-aware and
#                                      the package-list overlap is
#                                      small.  Kept independent.
#   vm_automation.py                 — pexpect-driven SSH automation,
#                                      not bash sourceable.  Calls the
#                                      same upstream sources directly.
#
# All function names are prefixed `common_` so callers can wrap or
# override individual steps without losing the rest.
# All variables not exported are scoped to the sourcing shell — caller
# can re-define them between sourcing the lib and calling the
# functions if needed.

# ── Logging helpers ────────────────────────────────────────────────
if [[ -t 1 ]]; then
    C_OK=$'\e[32m'; C_WARN=$'\e[33m'; C_ERR=$'\e[31m'
    C_DIM=$'\e[2m'; C_RST=$'\e[0m'
else
    C_OK= ; C_WARN= ; C_ERR= ; C_DIM= ; C_RST=
fi
log()  { echo "${C_DIM}[*]${C_RST} $*"; }
ok()   { echo "${C_OK}[ok]${C_RST} $*"; }
warn() { echo "${C_WARN}[!]${C_RST} $*" >&2; }
err()  { echo "${C_ERR}[!!]${C_RST} $*" >&2; }
die()  { err "$*"; exit 1; }

# ── Package lists ──────────────────────────────────────────────────
# Shell-only set.  Same intent on both PMs but names differ slightly.
# Keep these two lists in sync — adding a tool means editing both.
PKGS_SHELL_APT=(
    zsh tmux neovim fzf ripgrep fd-find bat
    git curl wget rsync htop unzip
    build-essential nodejs npm python3
    grc fastfetch direnv btop
    iproute2 jq debsums
)
PKGS_SHELL_DNF=(
    zsh tmux neovim fzf ripgrep fd-find bat
    git curl wget rsync htop unzip
    nodejs python3 grc direnv btop
    iproute jq
)

# ── Distro / package-manager detection ─────────────────────────────
# Reads /etc/os-release once; sets COMMON_PM to apt|dnf and exports
# COMMON_DISTRO_ID for diagnostic messages.  Caller decides what to
# do with `unsupported`.  Idempotent — safe to call multiple times.
common_detect_pm() {
    if [[ -z "${COMMON_PM:-}" ]]; then
        if [[ ! -r /etc/os-release ]]; then
            die "/etc/os-release missing — cannot identify distro"
        fi
        # shellcheck disable=SC1091
        . /etc/os-release
        COMMON_DISTRO_ID="${ID:-unknown}"
        COMMON_DISTRO_VERSION="${VERSION_ID:-unknown}"
        COMMON_DISTRO_CODENAME="${VERSION_CODENAME:-}"
        case "${ID:-}" in
            debian|ubuntu|raspbian)               COMMON_PM=apt ;;
            fedora|rhel|centos|rocky|almalinux)   COMMON_PM=dnf ;;
            *)
                case " ${ID_LIKE:-} " in
                    *' debian '*|*' ubuntu '*) COMMON_PM=apt ;;
                    *' rhel '*|*' fedora '*)   COMMON_PM=dnf ;;
                    *) die "Unsupported distro: ID=${ID:-?} ID_LIKE=${ID_LIKE:-?}" ;;
                esac
                ;;
        esac
    fi
}

# ── Refresh shell command-cache after package install ─────────────
# After `apt install`, bash's hash table may still report newly-
# installed binaries as "not found" if their absence was cached.
# Always call this once between install and the first `command -v`.
common_hash_refresh() {
    hash -r 2>/dev/null || true
}

# ── fd/bat canonical-name symlinks ─────────────────────────────────
# Debian renames fd→fdfind and bat→batcat.  Restore the upstream
# names so muscle memory and tooling that hardcodes `fd`/`bat` work.
common_link_debian_aliases() {
    mkdir -p "$HOME/.local/bin"
    if command -v fdfind >/dev/null 2>&1 && [[ ! -e "$HOME/.local/bin/fd" ]]; then
        ln -sf "$(command -v fdfind)" "$HOME/.local/bin/fd"
        ok "fd → fdfind symlink"
    fi
    if command -v batcat >/dev/null 2>&1 && [[ ! -e "$HOME/.local/bin/bat" ]]; then
        ln -sf "$(command -v batcat)" "$HOME/.local/bin/bat"
        ok "bat → batcat symlink"
    fi
}

# ── starship — apt/dnf if available, pinned tarball otherwise ─────
# Idempotent: skips if already on PATH or in ~/.local/bin/.
#
# Trust path:
#   • apt/dnf — distro-signed package.
#   • Tarball fallback — github release at a pinned version, sha256-
#     anchored via the upstream .sha256 sidecar.  This mirrors what
#     local_setup.sh::install_starship does on the workstation install
#     path so all 4 install entry-points share the same integrity model.
#   • We DO NOT pipe upstream's install.sh to a shell — the script bytes
#     are not pinned and a maintainer-account compromise of starship.rs
#     would yield silent RCE on every minimal install.
#
# Manifest-pin source-of-truth: config/apps/apps.toml::starship lists
# the same version + sha256.  When that pin bumps, bump _STARSHIP_*
# below in the same commit.
_STARSHIP_VERSION="v1.28.0"
_STARSHIP_SHA256_X86_64="354eb37cf2e7ccbaead900d07e7b2f20e3e981ad0b2e6ea1390572fc5cb1d136"

common_install_starship() {
    if command -v starship >/dev/null 2>&1 \
       || [[ -x "$HOME/.local/bin/starship" ]]; then
        ok "starship already installed ($(starship --version 2>/dev/null | head -1))"
        return 0
    fi
    common_detect_pm
    case "$COMMON_PM" in
        apt)
            if apt-cache show starship >/dev/null 2>&1; then
                sudo DEBIAN_FRONTEND=noninteractive apt-get install -y \
                    starship >/dev/null 2>&1 \
                    && { ok "starship via apt"; return 0; }
            fi
            ;;
        dnf)
            if dnf info starship >/dev/null 2>&1; then
                sudo dnf install -y starship >/dev/null 2>&1 \
                    && { ok "starship via dnf"; return 0; }
            fi
            ;;
    esac
    log "starship not in distro repos — installing from pinned tarball"

    local arch
    arch="$(uname -m)"
    # Only x86_64 has a pinned hash in this lib; arm64 falls through to
    # the upstream installer with TLS-pinning + post-download sha
    # verification disabled, because upstream doesn't publish an
    # arm64-gnu tarball (only musl).  Document this explicitly so the
    # caller knows the trust model degrades there.
    if [[ "$arch" != "x86_64" ]]; then
        warn "starship pinned tarball only covers x86_64 — refusing curl|sh on $arch"
        warn "  install starship manually for now; arm64-musl support is a follow-up"
        return 1
    fi

    local tarball_url sha_url tarball tmpdir
    tarball_url="https://github.com/starship/starship/releases/download/${_STARSHIP_VERSION}/starship-${arch}-unknown-linux-gnu.tar.gz"
    tmpdir="$(mktemp -d -t starship-install.XXXXXX)"
    # shellcheck disable=SC2064  # intentional early-binding of $tmpdir
    trap "rm -rf '$tmpdir'" RETURN
    tarball="$tmpdir/starship.tar.gz"
    if ! curl --proto '=https' --tlsv1.2 -fsSL "$tarball_url" -o "$tarball"; then
        warn "starship tarball download failed — prompt won't render correctly"
        return 1
    fi
    if ! echo "${_STARSHIP_SHA256_X86_64}  ${tarball}" \
            | sha256sum --check --quiet 2>/dev/null; then
        err "starship sha256 mismatch — refusing to install"
        err "  expected: $_STARSHIP_SHA256_X86_64"
        err "  got:      $(sha256sum "$tarball" | cut -d' ' -f1)"
        err "  if upstream cut a new release, bump _STARSHIP_VERSION + sha in the same commit"
        return 1
    fi
    if ! tar --no-same-owner --no-same-permissions --no-overwrite-dir \
              --no-acls --no-xattrs \
              -xzf "$tarball" -C "$tmpdir" starship 2>/dev/null; then
        warn "starship tarball extraction failed"
        return 1
    fi
    install -D -m 0755 "$tmpdir/starship" "$HOME/.local/bin/starship"
    ok "starship installed from pinned tarball ($_STARSHIP_VERSION)"
}

# ── oh-my-zsh — git clone (or copy from $1 if present) ────────────
# $1 (optional): a path to an existing oh-my-zsh checkout to copy
# from instead of git-cloning.  Used by install-shell.sh's --offline
# mode (passes bundle/git/oh-my-zsh).
# Pinned 40-hex commit SHAs for shell & tmux repos (zero mutable-HEAD clones or
# remote `tpm/bin/install_plugins` script execution).
_PIN_OMZ_SHA="2dee1cb94f5221de0bc13f4f3fa3680d58207f9e"
_PIN_ZSH_AUTOSUGGEST_SHA="85919cd1ffa7d2d5412f6d3fe437ebdbeeec4fc5"
_PIN_ZSH_SYNTAX_SHA="c4d95591843d49838b7ad30081e7aba3135a6703"
_PIN_TPM_SHA="e261deb1b47614eed3400089ce7197dc68acc4eb"
_PIN_TMUX_SENSIBLE_SHA="25cb91f42d020f675bb0a2ce3fbd3a5d96119efa"
_PIN_TMUX_YANK_SHA="acfd36e4fcba99f8310a7dfb432111c242fe7392"
_PIN_TMUX_RESURRECT_SHA="cff343cf9e81983d3da0c8562b01616f12e8d548"
_PIN_TMUX_CONTINUUM_SHA="0698e8f4b17d6454c71bf5212895ec055c578da0"
_PIN_TMUX_FZF_SHA="e5f427e9dcf180ca92e2f8af47ba07f644fd4585"

git_clone_pinned() {
    local url="$1" sha="$2" dest="$3"
    rm -rf "$dest"
    mkdir -p "$dest"
    if git -C "$dest" init -q >/dev/null 2>&1 \
       && git -C "$dest" remote add origin "$url" >/dev/null 2>&1 \
       && git -C "$dest" fetch --depth=1 -q origin "$sha" >/dev/null 2>&1 \
       && git -C "$dest" -c advice.detachedHead=false checkout -q FETCH_HEAD >/dev/null 2>&1 \
       && [[ "$(git -C "$dest" rev-parse HEAD 2>/dev/null)" == "$sha" ]]; then
        return 0
    fi
    rm -rf "$dest"
    return 1
}

common_install_omz() {
    local source_dir="${1:-}"
    if [[ -f "$HOME/.oh-my-zsh/oh-my-zsh.sh" ]]; then
        ok "oh-my-zsh already installed"
        return 0
    fi
    rm -rf "$HOME/.oh-my-zsh"
    if [[ -n "$source_dir" && -d "$source_dir" ]]; then
        cp -a "$source_dir" "$HOME/.oh-my-zsh"
        ok "oh-my-zsh copied from $source_dir"
    else
        if git_clone_pinned https://github.com/ohmyzsh/ohmyzsh.git \
            "$_PIN_OMZ_SHA" "$HOME/.oh-my-zsh"; then
            ok "oh-my-zsh cloned (pinned)"
        else
            warn "oh-my-zsh clone failed"
            return 1
        fi
    fi
}

# ── zsh-autosuggestions + zsh-syntax-highlighting plugins ─────────
# $1 (optional): path to a directory containing both plugins as
# subdirectories (offline-bundle layout).  When unset, git-clones
# from upstream at pinned 40-hex commit SHAs.
common_install_zsh_plugins() {
    local source_dir="${1:-}"
    local custom="$HOME/.oh-my-zsh/custom"
    [[ -d "$custom" ]] || return 0   # OMZ not installed; nothing to plug into
    local plugin repo sha dest
    for plugin in zsh-autosuggestions zsh-syntax-highlighting; do
        dest="$custom/plugins/$plugin"
        if [[ -d "$dest" ]]; then
            ok "$plugin already present"
            continue
        fi
        if [[ -n "$source_dir" && -d "$source_dir/$plugin" ]]; then
            cp -a "$source_dir/$plugin" "$dest"
            ok "$plugin copied from bundle"
            continue
        fi
        case "$plugin" in
            zsh-autosuggestions)
                repo=https://github.com/zsh-users/zsh-autosuggestions.git
                sha="$_PIN_ZSH_AUTOSUGGEST_SHA" ;;
            zsh-syntax-highlighting)
                repo=https://github.com/zsh-users/zsh-syntax-highlighting.git
                sha="$_PIN_ZSH_SYNTAX_SHA" ;;
        esac
        if git_clone_pinned "$repo" "$sha" "$dest"; then
            ok "$plugin cloned (pinned)"
        else
            warn "$plugin clone failed"
        fi
    done
}

# ── tmux plugin manager (tpm) + pinned tmux plugins ──────────────
# $1 (optional): existing tpm checkout (or plugins parent dir) to copy from.
# Clones tpm + all 5 plugins at pinned 40-hex SHAs directly instead of
# executing remote `tpm/bin/install_plugins`.
common_install_tpm() {
    local source_dir="${1:-}"
    local pdir="$HOME/.tmux/plugins"
    mkdir -p "$pdir"
    local spec name url sha dest
    for spec in \
        "tpm|https://github.com/tmux-plugins/tpm.git|${_PIN_TPM_SHA}" \
        "tmux-sensible|https://github.com/tmux-plugins/tmux-sensible.git|${_PIN_TMUX_SENSIBLE_SHA}" \
        "tmux-yank|https://github.com/tmux-plugins/tmux-yank.git|${_PIN_TMUX_YANK_SHA}" \
        "tmux-resurrect|https://github.com/tmux-plugins/tmux-resurrect.git|${_PIN_TMUX_RESURRECT_SHA}" \
        "tmux-continuum|https://github.com/tmux-plugins/tmux-continuum.git|${_PIN_TMUX_CONTINUUM_SHA}" \
        "tmux-fzf|https://github.com/sainnhe/tmux-fzf.git|${_PIN_TMUX_FZF_SHA}"; do
        IFS='|' read -r name url sha <<< "$spec"
        dest="$pdir/$name"
        if [[ -d "$dest" ]]; then
            ok "tmux plugin $name already present"
            continue
        fi
        if [[ "$name" == "tpm" && -n "$source_dir" && -d "$source_dir" && -f "$source_dir/tpm" ]]; then
            cp -a "$source_dir" "$dest"
            ok "tpm copied from $source_dir"
        elif [[ -n "$source_dir" && -d "$source_dir/$name" ]]; then
            cp -a "$source_dir/$name" "$dest"
            ok "tmux plugin $name copied from bundle"
        elif (( ${OFFLINE:-0} )); then
            warn "tmux plugin $name missing from offline bundle ($source_dir) — skipping network fetch"
        elif git_clone_pinned "$url" "$sha" "$dest"; then
            ok "tmux plugin $name cloned (pinned)"
        else
            warn "tmux plugin $name clone failed"
        fi
    done
}

# ── neovim plugin pre-sync ─────────────────────────────────────────
# Runs `nvim --headless +Lazy! sync +TSUpdateSync +qa` — pre-builds
# all plugins + treesitter parsers so the first interactive nvim
# start is fast.  Only runs when `nvim` is on PATH.  Skipped (with a
# warning) under offline because lazy.nvim reaches GitHub.
# $1: "online" or "offline" — controls behavior.
common_nvim_plugin_sync() {
    local mode="${1:-online}"
    if ! command -v nvim >/dev/null 2>&1; then
        return 0
    fi
    if [[ "$mode" == "offline" ]]; then
        warn "nvim plugin sync skipped under offline mode (lazy.nvim needs github.com)"
        warn "Bundle pre-built plugins separately, or use --no-nvim to silence."
        return 0
    fi
    log "pre-installing neovim plugins (headless) …"
    nvim --headless '+Lazy! sync' '+TSUpdateSync' +qa >/dev/null 2>&1 || true
    local n
    n="$(ls "$HOME/.local/share/nvim/lazy/" 2>/dev/null | wc -l)"
    if [[ "$n" -gt 0 ]]; then
        ok "$n nvim plugin(s) installed"
    else
        warn "nvim plugin sync produced no plugins"
    fi
}

# ── Default shell ──────────────────────────────────────────────────
common_set_default_shell_zsh() {
    local zsh_path current
    zsh_path="$(command -v zsh 2>/dev/null || true)"
    current="$(getent passwd "$USER" | cut -d: -f7)"
    if [[ "$current" == *zsh* ]]; then
        ok "zsh is already the default shell"
        return 0
    fi
    if [[ -z "$zsh_path" ]]; then
        warn "zsh not on PATH — can't change default shell"
        return 1
    fi
    sudo usermod -s "$zsh_path" "$USER" \
        && ok "default shell → zsh (relog to apply)" \
        || warn "usermod -s failed"
}

# ── zsh history file perms ─────────────────────────────────────────
# Matches local_setup.sh's deploy_phase tightening — closes the
# group/world-readable-credential-leak gap before the first new
# shell starts up.
common_tighten_zsh_history() {
    [[ -f "$HOME/.zsh_history" ]] && chmod 600 "$HOME/.zsh_history" \
        2>/dev/null || true
}

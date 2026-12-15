#!/usr/bin/env bash
# scripts/install-ai-tools.sh
#
# Opt-in user-space installer & updater for AI coding tools.
# Trust model: runs unprivileged (never sudo; explicitly revokes any cached sudo
# ticket via `sudo -k`) and executes vendor HTTPS TLS>=1.2 installer scripts
# after printing their SHA-256 digest and verifying shell syntax:
#   1) antigravity (agy)    — Google Antigravity CLI (~/.local/bin/agy)
#   2) claude-code (claude) — Anthropic Claude Code CLI (~/.local/bin/claude)
#   3) herdr (herdr)        — Persistent coding-agent runtime (~/.local/bin/herdr)
#
# Usage:
#   install-ai-tools.sh --prompt
#   install-ai-tools.sh --prompt-print-only
#   install-ai-tools.sh --tools=all|none|antigravity,claude-code,herdr
#   install-ai-tools.sh --validate-spec=<spec>
#   install-ai-tools.sh --status
#   install-ai-tools.sh --selftest
#
# Options:
#   --install-dir=<dir>  Target bin dir (default: ~/.local/bin)
#   --dry-run            Check installed vs latest versions without installing
set -euo pipefail

SELF_PATH="$(readlink -f "$0")"
INSTALL_DIR="${AI_TOOLS_INSTALL_DIR:-${HOME}/.local/bin}"
DRY_RUN=0
MODE=""
SPEC_ARG=""

# Colors only on stderr/stdout TTY
_log()  { printf '[*] %s\n' "$*"; }
_ok()   { printf '[ok] %s\n' "$*"; }
_warn() { printf '[!] %s\n' "$*" >&2; }
_err()  { printf '[ERR] %s\n' "$*" >&2; }

_curl_https() {
  local max_t="${1:-180}"
  shift
  curl --proto '=https' --tlsv1.2 -fsSL --connect-timeout 10 --max-time "$max_t" "$@"
}

# ── Tool spec parser ──────────────────────────────────────────
# Prints normalized comma-separated list ("none" or canonical subset of
# antigravity,claude-code,herdr). Returns 2 on any unknown token.
parse_tools_spec() {
  local raw="${1:-}"
  local norm
  norm="$(printf '%s' "$raw" | tr '[:upper:]' '[:lower:]' | tr ',' ' ')"
  local want_agy=0 want_claude=0 want_herdr=0
  local tok saw_any=0

  for tok in $norm; do
    saw_any=1
    case "$tok" in
      none|no|n|0)
        want_agy=0; want_claude=0; want_herdr=0
        ;;
      all|a|yes|y)
        want_agy=1; want_claude=1; want_herdr=1
        ;;
      1|antigravity|agy|antigravity-cli)
        want_agy=1
        ;;
      2|claude-code|claude|claudecode)
        want_claude=1
        ;;
      3|herdr|hrdr)
        want_herdr=1
        ;;
      *)
        _err "Unknown AI tool '${tok}' (expected: all, none, antigravity/agy, claude-code/claude, herdr, or 1..3)"
        return 2
        ;;
    esac
  done

  if (( ! saw_any )); then
    printf 'none\n'
    return 0
  fi

  local -a out=()
  (( want_agy ))    && out+=("antigravity")
  (( want_claude )) && out+=("claude-code")
  (( want_herdr ))  && out+=("herdr")

  if (( ${#out[@]} == 0 )); then
    printf 'none\n'
  else
    local IFS=','
    printf '%s\n' "${out[*]}"
  fi
}

# ── Interactive selector menu ─────────────────────────────────
# Writes menu/prompts to stderr so --prompt-print-only can emit ONLY the
# normalized spec on stdout for `VAR="$(install-ai-tools.sh --prompt-print-only)"`.
prompt_tools_interactive() {
  cat >&2 <<'MENU'

Optional AI coding tools (user-space ~/.local/bin via vendor HTTPS installers;
sudo tickets are revoked before running; vendor installer SHA-256 is logged):
  1) Antigravity CLI (agy)  — Google Antigravity terminal agent (~/.local/bin/agy)
  2) Claude Code (claude)   — Anthropic terminal coding agent (~/.local/bin/claude)
  3) Herdr (herdr)          — Persistent runtime & multiplexer for coding agents (~/.local/bin/herdr)

Install AI coding tools on this machine?
  [a]ll · [s]elect individually · 1,2,3 list · or [N]one (Enter = No):
MENU

  local attempt ans parsed
  for attempt in 1 2; do
    printf '> ' >&2
    if ! IFS= read -r ans; then
      printf 'none\n'
      return 0
    fi
    ans="$(printf '%s' "$ans" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
    case "$(printf '%s' "$ans" | tr '[:upper:]' '[:lower:]')" in
      ""|n|no|none|0)
        printf 'none\n'
        return 0
        ;;
      a|all|y|yes)
        printf 'antigravity,claude-code,herdr\n'
        return 0
        ;;
      s|select|custom|\?)
        local -a picked=()
        local yn
        printf '  • Install Antigravity CLI (agy, latest)? [Y/n] ' >&2
        IFS= read -r yn || yn="n"
        case "${yn:-Y}" in [Yy]*) picked+=("antigravity") ;; esac

        printf '  • Install Claude Code (claude, latest)? [Y/n] ' >&2
        IFS= read -r yn || yn="n"
        case "${yn:-Y}" in [Yy]*) picked+=("claude-code") ;; esac

        printf '  • Install Herdr (herdr, latest)? [Y/n] ' >&2
        IFS= read -r yn || yn="n"
        case "${yn:-Y}" in [Yy]*) picked+=("herdr") ;; esac

        if (( ${#picked[@]} == 0 )); then
          printf 'none\n'
        else
          local IFS=','
          printf '%s\n' "${picked[*]}"
        fi
        return 0
        ;;
      *)
        if parsed="$(parse_tools_spec "$ans")"; then
          printf '%s\n' "$parsed"
          return 0
        fi
        if (( attempt == 1 )); then
          printf 'Please enter a, s, n, or a list like 1,3 (Enter = No):\n' >&2
        fi
        ;;
    esac
  done

  _warn "invalid selection — defaulting to none"
  printf 'none\n'
}

# ── Platform & version helpers ────────────────────────────────
_detect_platforms() {
  local arch_raw
  arch_raw="$(uname -m)"
  local is_musl=0
  if [[ -f /lib/libc.musl-x86_64.so.1 || -f /lib/libc.musl-aarch64.so.1 ]] \
     || ldd /bin/ls 2>&1 | grep -qi musl; then
    is_musl=1
  fi

  case "$arch_raw" in
    x86_64|amd64)
      AGY_PLAT="linux_amd64"
      CLAUDE_PLAT="linux-x64"
      HERDR_PLAT="linux-x86_64"
      ;;
    aarch64|arm64)
      AGY_PLAT="linux_arm64"
      CLAUDE_PLAT="linux-arm64"
      HERDR_PLAT="linux-aarch64"
      ;;
    *)
      _err "Unsupported architecture: ${arch_raw}"
      return 1
      ;;
  esac
  if (( is_musl )); then
    AGY_PLAT="${AGY_PLAT}_musl"
    CLAUDE_PLAT="${CLAUDE_PLAT}-musl"
  fi
}

_installed_ver() {
  local bin="$1"
  local exe=""
  if [[ -x "${INSTALL_DIR}/${bin}" ]]; then
    exe="${INSTALL_DIR}/${bin}"
  elif [[ "$INSTALL_DIR" == "${HOME}/.local/bin" ]] && command -v "$bin" >/dev/null 2>&1; then
    exe="$(command -v "$bin")"
  fi
  [[ -n "$exe" ]] || return 0
  # Never execute user-writable binaries during --dry-run, or if owned by
  # another non-root UID / group-or-world-writable.
  if (( DRY_RUN )); then
    printf 'installed\n'
    return 0
  fi
  local st_uid st_mode
  st_uid="$(stat -c %u -- "$exe" 2>/dev/null || echo -1)"
  st_mode="$(stat -c %a -- "$exe" 2>/dev/null || echo 777)"
  if [[ "$st_uid" != "$(id -u)" && "$st_uid" != "0" ]]; then
    return 0
  fi
  if (( (8#$st_mode & 0022) != 0 )); then
    return 0
  fi
  "$exe" --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z]+)?' | head -n1 || true
}

_latest_agy_ver() {
  local url="https://antigravity-cli-auto-updater-974169037036.us-central1.run.app/manifests/${AGY_PLAT}.json"
  local json
  json="$(_curl_https 8 "$url" 2>/dev/null || true)"
  printf '%s\n' "$json" | sed -n 's/.*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n1
}

_latest_claude_ver() {
  local ver
  ver="$(_curl_https 8 "https://downloads.claude.ai/claude-code-releases/latest" 2>/dev/null | tr -d '[:space:]' || true)"
  [[ "$ver" =~ ^[0-9]+\.[0-9]+\.[0-9]+ ]] && printf '%s\n' "$ver" || true
}

_latest_herdr_ver() {
  local json
  json="$(_curl_https 8 "https://herdr.dev/latest.json" 2>/dev/null || true)"
  printf '%s\n' "$json" | awk -F '"' '/^[[:space:]]*"version"[[:space:]]*:/ { print $4; exit }'
}

# ── Guard against sudo / /etc/skel ────────────────────────────
_check_install_env() {
  if [[ "${HOME:-}" == "/etc/skel" ]]; then
    _log "skipping user-scoped AI coding tools during /etc/skel deploy"
    exit 0
  fi
  if [[ "$(id -u)" -eq 0 && -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]]; then
    _err "do not run install-ai-tools.sh under sudo — binaries install per-user into ~/.local/bin"
    exit 1
  fi
  if ! command -v curl >/dev/null 2>&1; then
    _err "curl is required to fetch AI coding tools"
    exit 1
  fi
  # Never let remote vendor installers inherit a cached sudo ticket.
  command -v sudo >/dev/null 2>&1 && sudo -k 2>/dev/null || true
}

# ── Individual installers ─────────────────────────────────────
install_antigravity() {
  local cur_ver latest_ver
  cur_ver="$(_installed_ver agy)"
  latest_ver="$(_latest_agy_ver)"

  if (( DRY_RUN )); then
    printf '[dry-run] antigravity (agy): installed=%s -> latest=%s (dir=%s)\n' \
      "${cur_ver:-none}" "${latest_ver:-unknown}" "$INSTALL_DIR"
    return 0
  fi

  if [[ -n "$cur_ver" && -n "$latest_ver" && "$cur_ver" == "$latest_ver" ]]; then
    _ok "Antigravity CLI (agy ${cur_ver}) already at latest version"
    return 0
  fi

  _log "Installing/updating Antigravity CLI (agy: ${cur_ver:-none} -> ${latest_ver:-latest}) …"
  local tmp_dir
  tmp_dir="$(mktemp -d)"
  chmod 0700 "$tmp_dir"
  local rc=0
  local script="${tmp_dir}/agy-install.sh"
  local stage_bin="${tmp_dir}/agy-bin"
  mkdir -p "$stage_bin"

  if ! _curl_https 60 "https://antigravity.google/cli/install.sh" -o "$script"; then
    _err "Failed to download Antigravity CLI installer from https://antigravity.google/cli/install.sh"
    rm -rf "$tmp_dir"
    return 1
  fi
  chmod 0700 "$script"
  if ! bash -n "$script"; then
    _err "Downloaded Antigravity CLI installer failed syntax verification"
    rm -rf "$tmp_dir"
    return 1
  fi
  _log "Antigravity installer SHA-256: $(sha256sum "$script" | awk '{print $1}')"

  if ! bash "$script" --dir "$stage_bin"; then
    _err "Antigravity CLI installer failed"
    rm -rf "$tmp_dir"
    return 1
  fi

  if [[ ! -x "${stage_bin}/agy" ]] || ! "${stage_bin}/agy" --version >/dev/null 2>&1; then
    _err "Staged agy binary missing or failed --version check"
    rm -rf "$tmp_dir"
    return 1
  fi

  mkdir -p "$INSTALL_DIR"
  local atomic_tmp="${INSTALL_DIR}/.agy.tmp.$$"
  install -m 0755 "${stage_bin}/agy" "$atomic_tmp"
  mv -f "$atomic_tmp" "${INSTALL_DIR}/agy"

  local final_ver
  final_ver="$("${INSTALL_DIR}/agy" --version 2>/dev/null | head -n1 || echo "installed")"
  _ok "Antigravity CLI installed: ${INSTALL_DIR}/agy (${final_ver})"
  rm -rf "$tmp_dir"
  return "$rc"
}

install_claude_code() {
  local cur_ver latest_ver
  cur_ver="$(_installed_ver claude)"
  latest_ver="$(_latest_claude_ver)"

  if (( DRY_RUN )); then
    printf '[dry-run] claude-code (claude): installed=%s -> latest=%s (dir=%s)\n' \
      "${cur_ver:-none}" "${latest_ver:-unknown}" "$INSTALL_DIR"
    return 0
  fi

  if [[ -n "$cur_ver" && -n "$latest_ver" && "$cur_ver" == "$latest_ver" ]]; then
    _ok "Claude Code (claude ${cur_ver}) already at latest version"
    return 0
  fi

  _log "Installing/updating Claude Code (claude: ${cur_ver:-none} -> ${latest_ver:-latest}) …"
  local tmp_dir
  tmp_dir="$(mktemp -d)"
  chmod 0700 "$tmp_dir"
  local script="${tmp_dir}/claude-install.sh"

  if ! _curl_https 60 "https://claude.ai/install.sh" -o "$script"; then
    _err "Failed to download Claude Code installer from https://claude.ai/install.sh"
    rm -rf "$tmp_dir"
    return 1
  fi
  chmod 0700 "$script"
  if ! bash -n "$script"; then
    _err "Downloaded Claude Code installer failed syntax verification"
    rm -rf "$tmp_dir"
    return 1
  fi
  _log "Claude Code installer SHA-256: $(sha256sum "$script" | awk '{print $1}')"

  if ! bash "$script" latest; then
    _err "Claude Code installer failed"
    rm -rf "$tmp_dir"
    return 1
  fi

  if [[ "$INSTALL_DIR" != "${HOME}/.local/bin" && -x "${HOME}/.local/bin/claude" ]]; then
    mkdir -p "$INSTALL_DIR"
    ln -sf "${HOME}/.local/bin/claude" "${INSTALL_DIR}/claude"
  fi

  local final_ver
  final_ver="$(_installed_ver claude)"
  _ok "Claude Code installed: ${INSTALL_DIR}/claude (${final_ver:-ok})"
  rm -rf "$tmp_dir"
}

install_herdr() {
  local cur_ver latest_ver
  cur_ver="$(_installed_ver herdr)"
  latest_ver="$(_latest_herdr_ver)"

  if (( DRY_RUN )); then
    printf '[dry-run] herdr: installed=%s -> latest=%s (dir=%s)\n' \
      "${cur_ver:-none}" "${latest_ver:-unknown}" "$INSTALL_DIR"
    return 0
  fi

  if [[ -n "$cur_ver" && -n "$latest_ver" && "$cur_ver" == "$latest_ver" ]]; then
    _ok "Herdr (herdr ${cur_ver}) already at latest version"
    return 0
  fi

  _log "Installing/updating Herdr (herdr: ${cur_ver:-none} -> ${latest_ver:-latest}) …"
  local tmp_dir
  tmp_dir="$(mktemp -d)"
  chmod 0700 "$tmp_dir"
  local script="${tmp_dir}/herdr-install.sh"

  if ! _curl_https 60 "https://herdr.dev/install.sh" -o "$script"; then
    _err "Failed to download Herdr installer from https://herdr.dev/install.sh"
    rm -rf "$tmp_dir"
    return 1
  fi
  chmod 0700 "$script"
  if ! sh -n "$script"; then
    _err "Downloaded Herdr installer failed syntax verification"
    rm -rf "$tmp_dir"
    return 1
  fi
  _log "Herdr installer SHA-256: $(sha256sum "$script" | awk '{print $1}')"

  mkdir -p "$INSTALL_DIR"
  if ! HERDR_INSTALL_DIR="$INSTALL_DIR" sh "$script"; then
    _err "Herdr installer failed"
    rm -rf "$tmp_dir"
    return 1
  fi

  local final_ver
  final_ver="$(_installed_ver herdr)"
  _ok "Herdr installed: ${INSTALL_DIR}/herdr (${final_ver:-ok})"
  rm -rf "$tmp_dir"
}

cmd_status() {
  _detect_platforms
  printf '%-22s %-18s %-18s %s\n' "TOOL" "INSTALLED" "LATEST" "PATH"
  printf '%-22s %-18s %-18s %s\n' "----" "---------" "------" "----"
  local agy_c agy_l cl_c cl_l hd_c hd_l
  agy_c="$(_installed_ver agy)";     agy_l="$(_latest_agy_ver)"
  cl_c="$(_installed_ver claude)";   cl_l="$(_latest_claude_ver)"
  hd_c="$(_installed_ver herdr)";    hd_l="$(_latest_herdr_ver)"
  printf '%-22s %-18s %-18s %s\n' "antigravity (agy)"   "${agy_c:-not installed}" "${agy_l:-offline}" "${INSTALL_DIR}/agy"
  printf '%-22s %-18s %-18s %s\n' "claude-code (claude)" "${cl_c:-not installed}"  "${cl_l:-offline}"  "${INSTALL_DIR}/claude"
  printf '%-22s %-18s %-18s %s\n' "herdr"               "${hd_c:-not installed}"  "${hd_l:-offline}"  "${INSTALL_DIR}/herdr"
}

run_selected_tools() {
  local spec="$1"
  local normalized
  normalized="$(parse_tools_spec "$spec")"
  if [[ "$normalized" == "none" ]]; then
    _log "No AI coding tools selected — nothing to install."
    return 0
  fi

  _check_install_env
  _detect_platforms

  local failures=0 tool
  local IFS=','
  for tool in $normalized; do
    case "$tool" in
      antigravity) install_antigravity || failures=$((failures + 1)) ;;
      claude-code) install_claude_code || failures=$((failures + 1)) ;;
      herdr)       install_herdr       || failures=$((failures + 1)) ;;
    esac
  done

  if (( failures > 0 )); then
    _warn "${failures} AI coding tool install(s) failed — re-run \`./local_setup.sh ai-tools\` to retry"
    return 1
  fi
  return 0
}

cmd_selftest() {
  # 1. Spec parser tests
  [[ "$(parse_tools_spec "all")" == "antigravity,claude-code,herdr" ]]
  [[ "$(parse_tools_spec "none")" == "none" ]]
  [[ "$(parse_tools_spec "")" == "none" ]]
  [[ "$(parse_tools_spec "1,3")" == "antigravity,herdr" ]]
  [[ "$(parse_tools_spec "agy claude")" == "antigravity,claude-code" ]]
  [[ "$(parse_tools_spec "2")" == "claude-code" ]]
  local bad_rc=0
  parse_tools_spec "bogus-tool" >/dev/null 2>&1 || bad_rc=$?
  [[ "$bad_rc" -eq 2 ]] || { _err "FAIL: expected rc=2 for unknown tool, got $bad_rc"; return 1; }
  echo "  [PASS] parse_tools_spec handles all, none, numbers, aliases, and rejects invalid tokens"

  # 2. Interactive prompt parser tests via piped stdin
  [[ "$(printf '\n'          | "$SELF_PATH" --prompt-print-only 2>/dev/null)" == "none" ]]
  [[ "$(printf 'n\n'         | "$SELF_PATH" --prompt-print-only 2>/dev/null)" == "none" ]]
  [[ "$(printf 'a\n'         | "$SELF_PATH" --prompt-print-only 2>/dev/null)" == "antigravity,claude-code,herdr" ]]
  [[ "$(printf 'y\n'         | "$SELF_PATH" --prompt-print-only 2>/dev/null)" == "antigravity,claude-code,herdr" ]]
  [[ "$(printf '1,3\n'       | "$SELF_PATH" --prompt-print-only 2>/dev/null)" == "antigravity,herdr" ]]
  [[ "$(printf 's\ny\nn\ny\n' | "$SELF_PATH" --prompt-print-only 2>/dev/null)" == "antigravity,herdr" ]]
  echo "  [PASS] interactive prompt handles Enter/n=none, a/y=all, 1,3 list, and s individual selection"

  # 3. /etc/skel guard test
  local skel_out
  skel_out="$(HOME=/etc/skel "$SELF_PATH" --tools=all 2>&1)"
  grep -q '/etc/skel' <<<"$skel_out"
  echo "  [PASS] /etc/skel guard skips user-scoped AI binaries cleanly"

  # 4. Up-to-date short-circuit test (offline, no network needed)
  local td
  td="$(mktemp -d)"
  trap 'rm -rf "${td:-}"; trap - RETURN' RETURN
  cat > "$td/agy" <<'EOF'
#!/usr/bin/env bash
echo "9.9.9"
EOF
  cat > "$td/claude" <<'EOF'
#!/usr/bin/env bash
echo "8.8.8 (Claude Code)"
EOF
  cat > "$td/herdr" <<'EOF'
#!/usr/bin/env bash
echo "herdr 7.7.7"
EOF
  chmod +x "$td/agy" "$td/claude" "$td/herdr"

  # Override version fetchers in subshell to confirm zero-download short-circuit
  (
    INSTALL_DIR="$td"
    DRY_RUN=0
    _latest_agy_ver()    { echo "9.9.9"; }
    _latest_claude_ver() { echo "8.8.8"; }
    _latest_herdr_ver()  { echo "7.7.7"; }
    _curl_https()        { echo "FAIL: unexpected network call" >&2; return 99; }
    out_a="$(install_antigravity)"
    out_c="$(install_claude_code)"
    out_h="$(install_herdr)"
    grep -q "already at latest version" <<<"$out_a"
    grep -q "already at latest version" <<<"$out_c"
    grep -q "already at latest version" <<<"$out_h"
  )
  echo "  [PASS] up-to-date version check short-circuits without re-downloading"

  echo "[PASS] install-ai-tools.sh selftest passed!"
}

# ── CLI argument parsing ──────────────────────────────────────
while [[ $# -gt 0 ]]; do
  case "$1" in
    --prompt)            MODE="prompt" ;;
    --prompt-print-only) MODE="prompt-print-only" ;;
    --tools=*)           MODE="install"; SPEC_ARG="${1#--tools=}" ;;
    --validate-spec=*)   MODE="validate"; SPEC_ARG="${1#--validate-spec=}" ;;
    --install-dir=*)     INSTALL_DIR="${1#--install-dir=}" ;;
    --status)            MODE="status" ;;
    --dry-run)           DRY_RUN=1 ;;
    --selftest)          MODE="selftest" ;;
    -h|--help)
      sed -n '2,24p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      _err "Unknown argument: $1"
      exit 2
      ;;
  esac
  shift
done

case "$MODE" in
  selftest)
    cmd_selftest
    ;;
  validate)
    parse_tools_spec "$SPEC_ARG" >/dev/null
    ;;
  status)
    cmd_status
    ;;
  prompt-print-only)
    prompt_tools_interactive
    ;;
  prompt)
    selected="$(prompt_tools_interactive)"
    run_selected_tools "$selected"
    ;;
  install)
    run_selected_tools "$SPEC_ARG"
    ;;
  "")
    if [[ -t 0 ]]; then
      selected="$(prompt_tools_interactive)"
      run_selected_tools "$selected"
    else
      cmd_status
    fi
    ;;
esac

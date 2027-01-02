#!/usr/bin/env bash
# scripts/lib/ebpf-guard.sh
# Sourced by local_setup.sh — compiles, seals, enables, and queries the
# first-party zero-telemetry Linux eBPF event collector & outbound C2 guard
# (`dotfiles-ebpf-guard.c` → `/usr/local/lib/dotfiles/dotfiles-ebpf-guard`).

EBPF_GUARD_SRC="${DOTFILES_DIR}/system/usr/local/lib/dotfiles/dotfiles-ebpf-guard.c"
EBPF_GUARD_DST="/usr/local/lib/dotfiles/dotfiles-ebpf-guard"
EBPF_GUARD_SVC_SRC="${DOTFILES_DIR}/system/etc/systemd/system/dotfiles-ebpf-guard.service"
EBPF_GUARD_SVC_DST="/etc/systemd/system/dotfiles-ebpf-guard.service"
EBPF_GUARD_ENV_DST="/etc/dotfiles/ebpf-guard.env"

harden_ebpf_guard() {
  local owner_uid owner_gid
  owner_uid="$(id -u 2>/dev/null || echo 1000)"
  owner_gid="$(id -g 2>/dev/null || echo 1000)"
  printf 'DOTFILES_OWNER_UID=%s\nDOTFILES_OWNER_GID=%s\n' "$owner_uid" "$owner_gid" \
    | sudo bash -c '
set -euo pipefail
install -d -m 0755 /etc/dotfiles
chattr -i "$1" 2>/dev/null || true
install -m 0600 -o root -g root /dev/stdin "$1"
chattr +i "$1" 2>/dev/null || true
' _ "$EBPF_GUARD_ENV_DST"

  if [[ ! -f "$EBPF_GUARD_SRC" ]]; then
    if [[ ! -x "$EBPF_GUARD_DST" ]]; then
      warn "dotfiles-ebpf-guard.c missing from repo ($EBPF_GUARD_SRC) — skipping eBPF guard"
      return 0
    fi
    log "Using pre-built eBPF guard binary at $EBPF_GUARD_DST"
  elif ! command -v gcc >/dev/null 2>&1; then
    if [[ ! -x "$EBPF_GUARD_DST" ]]; then
      warn "gcc not installed — skipping dotfiles-ebpf-guard compilation"
      return 0
    fi
    log "gcc not installed — reusing pre-built eBPF guard at $EBPF_GUARD_DST"
  else
    log "Compiling + sealing first-party zero-telemetry eBPF guard …"
    if ! sudo bash -c '
set -euo pipefail
src="$1"; dst="$2"
install -d -m 0755 -o root -g root /usr/local/lib/dotfiles
d="$(mktemp -d /usr/local/lib/dotfiles/.ebpf-cc.XXXXXX)"
trap "rm -rf \"\$d\"" EXIT
chmod 0700 "$d"
cp -- "$src" "$d/guard.c"
gcc -O2 -Wall -Wextra -Werror -fPIE -pie -Wl,-z,relro,-z,now "$d/guard.c" -o "$d/guard"
"$d/guard" --selftest >/dev/null
chattr -i "$dst" 2>/dev/null || true
install -D -m 0700 -o root -g root "$d/guard" "$dst"
chattr +i "$dst" 2>/dev/null || true
' _ "$EBPF_GUARD_SRC" "$EBPF_GUARD_DST"; then
      warn "could not compile/selftest dotfiles-ebpf-guard"
      return 1
    fi
    ok "compiled + sealed eBPF guard → $EBPF_GUARD_DST (0700 root:root, +i)"
  fi

  if [[ -f "$EBPF_GUARD_SVC_SRC" ]]; then
    sudo install -D -m 0644 -o root -g root "$EBPF_GUARD_SVC_SRC" "$EBPF_GUARD_SVC_DST"
    if [[ "${HOME:-}" != "/etc/skel" ]] && command -v systemctl >/dev/null 2>&1; then
      sudo systemctl daemon-reload >/dev/null 2>&1 || true
      sudo systemctl enable dotfiles-ebpf-guard.service >/dev/null 2>&1 || true
      if sudo systemctl restart dotfiles-ebpf-guard.service >/dev/null 2>&1; then
        ok "dotfiles-ebpf-guard.service active (cgroup/connect4+6 + sched_process_exec + SO_PEERCRED anti-sniff)"
      else
        warn "dotfiles-ebpf-guard.service enabled but kernel cgroup/BPF unavailable in this environment"
      fi
    fi
  fi
}

unharden_ebpf_guard() {
  if command -v systemctl >/dev/null 2>&1; then
    sudo systemctl disable --now dotfiles-ebpf-guard.service >/dev/null 2>&1 || true
  fi
  sudo rm -f "$EBPF_GUARD_SVC_DST" 2>/dev/null || true
  sudo chattr -i "$EBPF_GUARD_DST" "$EBPF_GUARD_ENV_DST" 2>/dev/null || true
  sudo rm -f "$EBPF_GUARD_DST" "$EBPF_GUARD_ENV_DST" 2>/dev/null || true
  sudo rm -rf /run/dotfiles-ebpf 2>/dev/null || true
  if command -v systemctl >/dev/null 2>&1; then
    sudo systemctl daemon-reload >/dev/null 2>&1 || true
  fi
  ok "dotfiles-ebpf-guard stopped and removed"
}

ebpf_guard_status() {
  echo "=== DOTFILES FIRST-PARTY eBPF GUARD ==="
  if [[ -x "$EBPF_GUARD_DST" || -f "$EBPF_GUARD_DST" ]] || sudo -n test -f "$EBPF_GUARD_DST" 2>/dev/null; then
    echo "  binary:  $EBPF_GUARD_DST (installed)"
  else
    echo "  binary:  not installed (run \`./local_setup.sh harden\`)"
  fi
  if command -v systemctl >/dev/null 2>&1; then
    local _svc_st
    _svc_st="$(systemctl is-active dotfiles-ebpf-guard.service 2>/dev/null || true)"
    echo "  service: ${_svc_st:-inactive}"
  fi
  if [[ -x /usr/local/lib/dotfiles/net-defense-probe ]] && sudo -n /usr/local/lib/dotfiles/net-defense-probe >/dev/null 2>&1; then
    local _ebpf_json
    _ebpf_json="$(sudo -n /usr/local/lib/dotfiles/net-defense-probe 2>/dev/null \
      | /usr/bin/python3 -I -B -X pycache_prefix=/dev/null/no-pyc -c 'import json,sys; d=json.load(sys.stdin).get("ebpf") or {}; print(json.dumps({k:d.get(k) for k in ("active","enforce","hooks_attached","ioc_v4","ioc_v6","ioc_v4_mapped","connects_total","execs_total","blocked_total","sniff_total")}) if d else "")' 2>/dev/null || true)"
    if [[ -n "$_ebpf_json" ]]; then
      echo "  stream:  ${_ebpf_json}"
      return 0
    fi
  fi
  local _ec_py="${HOME}/.config/conky/ebpf_client.py"
  local -a _ec_args=(--status --cache-only)
  if [[ ! -f "$_ec_py" ]]; then
    _ec_py="${DOTFILES_DIR}/conky/ebpf_client.py"
  fi
  if [[ -f "$_ec_py" ]]; then
    /usr/bin/python3 -I -B -X pycache_prefix=/dev/null/no-pyc "$_ec_py" "${_ec_args[@]}"
  fi
}

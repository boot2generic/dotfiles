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
  if [[ ! -f "$EBPF_GUARD_SRC" ]]; then
    warn "dotfiles-ebpf-guard.c missing from repo ($EBPF_GUARD_SRC) — skipping eBPF guard"
    return 0
  fi
  if ! command -v gcc >/dev/null 2>&1; then
    warn "gcc not installed — skipping dotfiles-ebpf-guard compilation"
    return 0
  fi
  log "Compiling + sealing first-party zero-telemetry eBPF guard …"
  if ! sudo bash -c '
set -euo pipefail
src="$1"; dst="$2"
d="$(mktemp -d /run/dotfiles-cc.XXXXXX)"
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

  if [[ -f "$EBPF_GUARD_SVC_SRC" ]]; then
    sudo install -D -m 0644 -o root -g root "$EBPF_GUARD_SVC_SRC" "$EBPF_GUARD_SVC_DST"
    if [[ "${HOME:-}" != "/etc/skel" ]] && command -v systemctl >/dev/null 2>&1; then
      sudo systemctl daemon-reload >/dev/null 2>&1 || true
      if sudo systemctl enable --now dotfiles-ebpf-guard.service >/dev/null 2>&1; then
        ok "dotfiles-ebpf-guard.service active (cgroup/connect4+6 + sched_process_exec + SO_PEERCRED anti-sniff)"
      else
        warn "dotfiles-ebpf-guard.service enabled but kernel cgroup/BPF unavailable in this environment"
        sudo systemctl enable dotfiles-ebpf-guard.service >/dev/null 2>&1 || true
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
  if [[ -x "$EBPF_GUARD_DST" ]]; then
    echo "  binary:  $EBPF_GUARD_DST (installed)"
  else
    echo "  binary:  not installed (run \`./local_setup.sh harden\`)"
  fi
  if command -v systemctl >/dev/null 2>&1; then
    local _svc_st
    _svc_st="$(systemctl is-active dotfiles-ebpf-guard.service 2>/dev/null || true)"
    echo "  service: ${_svc_st:-inactive}"
  fi
  local _ec_py="${DOTFILES_DIR}/conky/ebpf_client.py"
  [[ -f "$_ec_py" ]] || _ec_py="${HOME}/.config/conky/ebpf_client.py"
  if [[ -f "$_ec_py" ]]; then
    /usr/bin/python3 -I -B -X pycache_prefix=/dev/null/no-pyc - "$_ec_py" <<'PYEOF'
import importlib.util, json, os, sys
spec = importlib.util.spec_from_file_location("ebpf_client", sys.argv[1])
if spec and spec.loader:
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    xdg = os.environ.get("XDG_RUNTIME_DIR") or f"/run/user/{os.getuid()}"
    st = mod.get_status(os.path.join(xdg, "dotfiles", "securitypanel"))
    if st:
        print("  stream:  " + json.dumps({
            "active": st.get("active"),
            "enforce": st.get("enforce"),
            "hooks_attached": st.get("hooks_attached"),
            "ioc_v4": st.get("ioc_v4"),
            "ioc_v6": st.get("ioc_v6"),
            "connects_total": st.get("connects_total"),
            "execs_total": st.get("execs_total"),
            "blocked_total": st.get("blocked_total"),
            "sniff_total": st.get("sniff_total"),
        }))
    else:
        print("  stream:  unavailable (daemon inactive or peer not in collector-hashes.sha256)")
PYEOF
  fi
}

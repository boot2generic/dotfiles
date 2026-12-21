#!/usr/bin/env bash
# scripts/lib/hardened-malloc.sh
# Sourced by local_setup.sh — installs or checks GrapheneOS `hardened_malloc`
# for opt-in memory-corruption hardening (`sbx --hardened-malloc <cmd>`).
# Never modifies global `/etc/ld.so.preload` (which breaks Electron/JIT/NVIDIA GL).

# Pinned GrapheneOS hardened_malloc commit (tag 2025092000)
HARDENED_MALLOC_REPO="https://github.com/GrapheneOS/hardened_malloc.git"
HARDENED_MALLOC_COMMIT="f8b0c01552f59e064785b7444eb02f8b5bf35f1a"
HARDENED_MALLOC_DST="/usr/local/lib/libhardened_malloc.so"

_find_hardened_malloc_lib() {
  local p
  for p in \
    "$HARDENED_MALLOC_DST" \
    /usr/lib/x86_64-linux-gnu/libhardened_malloc.so \
    /usr/lib/x86_64-linux-gnu/libhardened_malloc-light.so; do
    if [[ -f "$p" && ! -L "$p" ]]; then
      printf '%s\n' "$p"
      return 0
    fi
  done
  return 1
}

hardened_malloc_status() {
  local lib=""
  if lib="$(_find_hardened_malloc_lib 2>/dev/null)"; then
    ok "hardened_malloc installed: ${lib}"
    echo "  usage: sbx --hardened-malloc -- <cmd>  (also sets GLIBC_TUNABLES heap checks)"
  else
    log "hardened_malloc not installed (sbx --hardened-malloc uses GLIBC_TUNABLES fallback)"
    echo "  install: ./local_setup.sh hardened-malloc install"
  fi
}

install_hardened_malloc() {
  local existing=""
  if existing="$(_find_hardened_malloc_lib 2>/dev/null)"; then
    ok "hardened_malloc already present at ${existing}"
    return 0
  fi

  # 1. Prefer Debian repository package when available
  if apt-cache show libhardened-malloc >/dev/null 2>&1; then
    log "Installing Debian libhardened-malloc package …"
    if sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq libhardened-malloc; then
      ok "libhardened-malloc installed from Debian apt"
      return 0
    fi
  fi

  # 2. Otherwise build pinned GrapheneOS hardened_malloc in root-only /run dir
  command -v gcc >/dev/null 2>&1 || { err "gcc required to build hardened_malloc"; return 1; }
  command -v make >/dev/null 2>&1 || { err "make required to build hardened_malloc"; return 1; }
  command -v git >/dev/null 2>&1 || { err "git required to fetch pinned hardened_malloc"; return 1; }

  log "Building pinned GrapheneOS hardened_malloc (${HARDENED_MALLOC_COMMIT:0:12}) …"
  sudo bash -c '
set -euo pipefail
repo="$1"; commit="$2"; dst="$3"
d="$(mktemp -d /run/dotfiles-hmalloc.XXXXXX)"
trap "rm -rf \"\$d\"" EXIT
chmod 0700 "$d"
git init -q "$d/src"
git -C "$d/src" remote add origin "$repo"
git -C "$d/src" fetch --depth 1 origin "$commit"
git -C "$d/src" checkout --detach FETCH_HEAD
got="$(git -C "$d/src" rev-parse HEAD)"
[[ "$got" == "$commit" ]] || { echo "commit mismatch: $got != $commit" >&2; exit 1; }
make -C "$d/src" -j"$(nproc 2>/dev/null || echo 2)" VARIANT=default
install -D -m 0644 -o root -g root "$d/src/out/libhardened_malloc.so" "$dst"
' _ "$HARDENED_MALLOC_REPO" "$HARDENED_MALLOC_COMMIT" "$HARDENED_MALLOC_DST" \
    || { err "hardened_malloc build failed"; return 1; }

  ok "installed ${HARDENED_MALLOC_DST} (0644 root:root) — use via \`sbx --hardened-malloc -- <cmd>\`"
}

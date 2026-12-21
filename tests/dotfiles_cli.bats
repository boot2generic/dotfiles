#!/usr/bin/env bats
# tests/dotfiles_cli.bats — Shell CLI, C helper, sandbox, and ISO packager tests.

setup() {
  REPO_ROOT="$(cd "$(dirname "$BATS_TEST_FILENAME")/.." && pwd)"
}

@test "local_setup.sh and modular scripts/lib/*.sh pass bash -n syntax checks" {
  bash -n "${REPO_ROOT}/local_setup.sh"
  for f in "${REPO_ROOT}"/scripts/lib/*.sh; do
    bash -n "$f"
  done
}

@test "local_setup.sh exposes ebpf-status and hardened-malloc subcommands cleanly" {
  run "${REPO_ROOT}/local_setup.sh" ebpf-status
  [ "$status" -eq 0 ]
  [[ "$output" == *"DOTFILES FIRST-PARTY eBPF GUARD"* ]]

  run "${REPO_ROOT}/local_setup.sh" hardened-malloc status
  [ "$status" -eq 0 ]
  [[ "$output" == *"hardened_malloc"* ]]
}

@test "dotfiles-seclog-rotate.c compiles cleanly under gcc -Werror PIE+RELRO" {
  td="$(mktemp -d)"
  trap 'rm -rf "${td:-}"' EXIT
  gcc -O2 -Wall -Wextra -Werror -fPIE -pie -Wl,-z,relro,-z,now \
    "${REPO_ROOT}/config/system/usr/local/lib/dotfiles/dotfiles-seclog-rotate.c" \
    -o "${td}/dotfiles-seclog-rotate"
  [ -x "${td}/dotfiles-seclog-rotate" ]
}

@test "dotfiles-ebpf-guard.c compiles cleanly and passes SO_PEERCRED + TAMPER_SNIFF selftest" {
  td="$(mktemp -d)"
  trap 'rm -rf "${td:-}"' EXIT
  gcc -O2 -Wall -Wextra -Werror -fPIE -pie -Wl,-z,relro,-z,now \
    "${REPO_ROOT}/config/system/usr/local/lib/dotfiles/dotfiles-ebpf-guard.c" \
    -o "${td}/dotfiles-ebpf-guard"
  run "${td}/dotfiles-ebpf-guard" --selftest
  [ "$status" -eq 0 ]
  [[ "$output" == *"selftest OK"* ]]
}

@test "sandbox-run.sh masks telemetry directories and supports --hardened-malloc" {
  grep -q '"/etc/dotfiles"' "${REPO_ROOT}/scripts/sandbox-run.sh"
  grep -q '"/run/dotfiles-ebpf"' "${REPO_ROOT}/scripts/sandbox-run.sh"
  grep -q -- '--hardened-malloc)' "${REPO_ROOT}/scripts/sandbox-run.sh"
  grep -q 'GLIBC_TUNABLES' "${REPO_ROOT}/scripts/sandbox-run.sh"
}

@test "Generic-OS iso/package-release.sh passes zero-PII and chunk-split selftest when present" {
  pkg=""
  for cand in "${REPO_ROOT}/../Generic-OS/iso/package-release.sh" "${REPO_ROOT}/../iso/package-release.sh"; do
    if [[ -x "$cand" ]]; then
      pkg="$cand"
      break
    fi
  done
  if [[ -z "$pkg" ]]; then
    skip "standalone dotfiles checkout without sibling Generic-OS"
  fi
  run "$pkg" --selftest
  [ "$status" -eq 0 ]
  [[ "$output" == *"selftest OK"* ]]
}

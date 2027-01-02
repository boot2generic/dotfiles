#!/usr/bin/env bash
# tests/run-tests.sh — Unified local & CI test runner for dotfiles.
# Runs exact GitHub Actions CI parity locally:
#   1. ShellCheck (-S warning) over every script listed in .github/workflows/ci.yml
#      (auto-discovers PATH / ~/.nix-profile / nix shell; FAILS if unavailable).
#   2. Python security & regression test suite (pytest or unittest).
#   3. Shell & CLI bats suite (bats or built-in TAP executor).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "$REPO_ROOT"

resolve_shellcheck() {
  if command -v shellcheck >/dev/null 2>&1; then
    command -v shellcheck
    return 0
  fi
  if [[ -x "${HOME}/.nix-profile/bin/shellcheck" ]]; then
    printf '%s\n' "${HOME}/.nix-profile/bin/shellcheck"
    return 0
  fi
  local cached
  cached="$(find /nix/store -maxdepth 3 -path '*-shellcheck-*/bin/shellcheck' 2>/dev/null | head -n 1 || true)"
  if [[ -n "$cached" && -x "$cached" ]]; then
    printf '%s\n' "$cached"
    return 0
  fi
  return 1
}

echo "=== 1/3 ShellCheck CI static analysis ==="
mapfile -t SC_FILES < <(/usr/bin/python3 -I -B -X pycache_prefix=/dev/null/no-pyc - "$REPO_ROOT/.github/workflows/ci.yml" <<'PYEOF'
import re, shlex, sys
from pathlib import Path

wf = Path(sys.argv[1])
files: list[str] = []
if wf.is_file():
    text = wf.read_text(encoding="utf-8", errors="ignore")
    # Collapse YAML shell line continuations (`\`) before scanning shellcheck args
    collapsed = re.sub(r"\\\r?\n[ \t]*", " ", text)
    for m in re.finditer(r"(?m)^[ \t]*shellcheck\b([^\n]+)$", collapsed):
        try:
            toks = shlex.split(m.group(1))
        except ValueError:
            toks = m.group(1).split()
        skip_next = False
        for t in toks:
            if skip_next:
                skip_next = False
                continue
            if t in ("-S", "-s", "-e", "-i", "-f", "-P"):
                skip_next = True
                continue
            if t.startswith("-"):
                continue
            if t not in files:
                files.append(t)
if not files:
    files = [
        "scripts/lib/detect-hw.sh",
        "scripts/lib/ebpf-guard.sh",
        "scripts/lib/hardened-malloc.sh",
        "scripts/lib/plasma-widgets.sh",
        "tests/run-tests.sh",
    ]
for f in files:
    print(f)
PYEOF
)

if SC_BIN="$(resolve_shellcheck)"; then
  "$SC_BIN" -S warning "${SC_FILES[@]}"
  echo "[ok] shellcheck -S warning passed (${#SC_FILES[@]} CI scripts)"
elif command -v nix >/dev/null 2>&1; then
  nix shell nixpkgs#shellcheck -c shellcheck -S warning "${SC_FILES[@]}"
  echo "[ok] shellcheck -S warning passed via nix (${#SC_FILES[@]} CI scripts)"
else
  echo "ERROR: shellcheck is required for CI parity — install via apt or 'nix profile install nixpkgs#shellcheck'" >&2
  exit 1
fi

echo
echo "=== 2/3 Python security test suite ==="
if command -v pytest >/dev/null 2>&1; then
  PYTHONDONTWRITEBYTECODE=1 pytest -v tests/
elif [[ "${DOTFILES_CI_PARITY:-0}" == "1" ]] && command -v nix >/dev/null 2>&1; then
  nix shell nixpkgs#python3Packages.pytest nixpkgs#python3Packages.tomlkit -c \
    env PYTHONDONTWRITEBYTECODE=1 pytest -v tests/
else
  /usr/bin/python3 -I -B -X pycache_prefix=/dev/null/no-pyc -m unittest discover -s tests -v
fi

if [[ "$(id -u)" -ne 0 ]] && command -v unshare >/dev/null 2>&1 && unshare -r true >/dev/null 2>&1; then
  echo
  echo "=== 2b/3 Root-UID container parity check (unshare -r) ==="
  unshare -r /usr/bin/python3 -I -B -X pycache_prefix=/dev/null/no-pyc tests/test_app_correlation_and_alerts.py -v
  unshare -r /usr/bin/python3 -I -B -X pycache_prefix=/dev/null/no-pyc tests/test_ci_uid0_and_crashpad.py -v
  unshare -r /usr/bin/python3 -I -B -X pycache_prefix=/dev/null/no-pyc tests/test_audit_regressions.py -v
  unshare -r /usr/bin/python3 -I -B -X pycache_prefix=/dev/null/no-pyc tests/test_purple_team_and_usability.py -v
fi

echo
echo "=== 3/3 Shell & CLI bats suite ==="
if command -v bats >/dev/null 2>&1; then
  bats tests/dotfiles_cli.bats
elif [[ -x "${HOME}/.nix-profile/bin/bats" ]]; then
  "${HOME}/.nix-profile/bin/bats" tests/dotfiles_cli.bats
else
  # Minimal compatible TAP executor for @test blocks in tests/dotfiles_cli.bats
  /usr/bin/python3 -I -B -X pycache_prefix=/dev/null/no-pyc - "${SCRIPT_DIR}/dotfiles_cli.bats" <<'PYEOF'
import re, subprocess, sys
from pathlib import Path

bats_file = Path(sys.argv[1])
src = bats_file.read_text(encoding="utf-8")

# Extract setup() body if present
setup_m = re.search(r"^setup\(\)\s*\{(.*?)^\}", src, re.S | re.M)
setup_body = setup_m.group(1) if setup_m else ""

tests = list(re.finditer(r'^@test\s+"([^"]+)"\s*\{(.*?)^\}', src, re.S | re.M))
if not tests:
    sys.stderr.write("No @test blocks found\n")
    sys.exit(1)

prelude = f"""
set -euo pipefail
BATS_TEST_FILENAME={str(bats_file)!r}
status=0
output=""
run() {{
  set +e
  output="$("$@" 2>&1)"
  status=$?
  set -e
}}
skip() {{
  echo "SKIP: ${{1:-}}"
  exit 77
}}
{setup_body}
"""

failed = 0
print(f"1..{len(tests)}")
for idx, m in enumerate(tests, 1):
    name, body = m.group(1), m.group(2)
    r = subprocess.run(
        ["bash", "-c", prelude + "\n" + body],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=60,
    )
    if r.returncode == 0:
        print(f"ok {idx} - {name}")
    elif r.returncode == 77:
        print(f"ok {idx} - {name} # SKIP {r.stdout.strip()}")
    else:
        print(f"not ok {idx} - {name}")
        for ln in r.stdout.splitlines():
            print(f"  # {ln}")
        failed += 1

sys.exit(1 if failed else 0)
PYEOF
fi

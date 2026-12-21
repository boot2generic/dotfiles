#!/usr/bin/env bash
# tests/run-tests.sh — Unified local & CI test runner for dotfiles.
# Uses native `pytest` and `bats` when available (e.g. GitHub Actions CI),
# and falls back to stdlib `python3 -m unittest` + a built-in pure-bash
# `@test` TAP executor on minimal hosts without pytest/bats preinstalled.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "$REPO_ROOT"

echo "=== 1/2 Python security test suite ==="
if command -v pytest >/dev/null 2>&1; then
  PYTHONDONTWRITEBYTECODE=1 pytest -v tests/
else
  /usr/bin/python3 -I -B -X pycache_prefix=/dev/null/no-pyc -m unittest discover -s tests -v
fi

echo
echo "=== 2/2 Shell & CLI bats suite ==="
if command -v bats >/dev/null 2>&1; then
  bats tests/dotfiles_cli.bats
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

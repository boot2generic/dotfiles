#!/usr/bin/env bash
# scripts/sandbox-run.sh  (deployed as ~/.local/bin/dotfiles-sandbox & sbx)
#
# Hardened unprivileged Bubblewrap (bwrap) confinement wrapper for high-risk
# user apps (untrusted dev/AI CLIs, npm/pip scripts, document viewers, browsers):
#   - Fails CLOSED if `bwrap` is unavailable (only explicit DOTFILES_UNSANDBOXED=1
#     bypasses confinement).
#   - Uses `--new-session --die-with-parent --unshare-pid` (blocks controlling-TTY
#     TIOCSTI injection & orphan background persistence).
#   - Mounts `$HOME` READ-ONLY by default (`--ro-bind "$HOME" "$HOME"`) so a
#     sandboxed process CANNOT create new persistence files (`~/.zshenv`,
#     `~/.zprofile`, `~/.config/plasma-workspace/env/*.sh`, etc.). Only a strict
#     non-dotfile project working directory below `$HOME` (or `/mnt|/srv|/media`
#     or explicit `--allow-write PATH`) is bound read-write.
#   - NEVER binds `${XDG_RUNTIME_DIR}/bus` (blocks `systemd-run --user` D-Bus
#     sandbox escape!) or `/tmp/.X11-unix` by default (opt-in `--allow-x11`).
#   - Masks credentials (`~/.ssh`, `~/.gnupg`, `~/.aws`, `~/.kube`, `~/.docker`,
#     password stores, keyrings, shell histories, dotfiles state) AND browser
#     cookie profiles (`~/.mozilla`, Chromium/Brave/LibreWolf/Mullvad in cli/doc
#     profiles) with empty tmpfs / /dev/null — applied AFTER all rw binds.
#   - Optional `--no-net` (`--unshare-net`) for 100% offline document parsing.
#
# Usage:
#   sbx [--ai] [--no-net|--allow-net] [--ro-home|--rw-home] [--profile=cli|doc|browser|ai] [--allow-x11] [--allow-audio] [--allow-git-hooks] [--allow-write PATH] [--] <cmd> [args...]
#   sbx --selftest
set -euo pipefail

NO_NET=0
ALLOW_NET_EXPLICIT=0
RW_HOME=0
ALLOW_X11=0
ALLOW_AUDIO=0
ALLOW_GIT_HOOKS=0
HARDENED_MALLOC=0
AI_MODE=0
PROFILE="cli"
ALLOW_WRITES=()
RO_FILES=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --ai)              AI_MODE=1; PROFILE="ai"; shift ;;
    --no-net)          NO_NET=1; shift ;;
    --allow-net)       NO_NET=0; ALLOW_NET_EXPLICIT=1; shift ;;
    --ro-home)         RW_HOME=0; shift ;;
    --rw-home)         RW_HOME=1; shift ;;
    --allow-x11)       ALLOW_X11=1; shift ;;
    --allow-audio)     ALLOW_AUDIO=1; shift ;;
    --allow-git-hooks) ALLOW_GIT_HOOKS=1; shift ;;
    --hardened-malloc) HARDENED_MALLOC=1; shift ;;
    --profile=*)       PROFILE="${1#--profile=}"; [[ "$PROFILE" == "ai" ]] && AI_MODE=1; shift ;;
    --allow-write)     ALLOW_WRITES+=("${2:-}"); shift 2 ;;
    --ro-file)         RO_FILES+=("${2:-}"); shift 2 ;;
    --selftest)
      shift
      SELF="$(readlink -f "$0")"
      command -v bwrap >/dev/null 2>&1 || { echo "FAIL: bwrap not installed" >&2; exit 1; }
      # Run selftest from $HOME so $HOME is guaranteed read-only
      (
        cd "$HOME"
        "$SELF" -- python3 - <<'PYEOF'
import errno, os
from pathlib import Path

home = Path.home()
# 1. Secrets & browser profiles masked
for secret_dir in (
    home / ".ssh", home / ".gnupg", home / ".local/state/zsh",
    home / ".local/state/dotfiles", home / ".mozilla",
    home / ".local/share/dotfiles/notes", home / ".local/share/plasma_notes",
):
    if secret_dir.exists():
        entries = list(secret_dir.iterdir())
        assert entries == [], f"Secret dir leaked inside sandbox: {secret_dir} -> {entries}"

hist = home / ".zsh_history"
if hist.exists():
    try:
        assert hist.read_bytes() == b"", "FAIL: ~/.zsh_history content leaked into sandbox!"
    except PermissionError:
        pass  # nodev-masked /dev/null blocks even open() -> strictly stronger

# 2. Raw user D-Bus session socket MUST NOT be exposed (prevents systemd-run --user escape!)
xdg_rt = os.environ.get("XDG_RUNTIME_DIR", f"/run/user/{os.getuid()}")
bus_sock = Path(xdg_rt) / "bus"
assert not bus_sock.exists(), f"SECURITY FAIL: D-Bus session bus exposed inside sandbox ({bus_sock})!"

# 3. Persistence surfaces (existing AND non-existent new dotfiles like ~/.zshenv!) MUST be read-only
for ro_target in (
    home / ".zshrc",
    home / ".zshenv",
    home / ".zprofile",
    home / ".config/autostart/.sbx-ro-test",
):
    if ro_target.parent.exists():
        try:
            with open(ro_target, "a") as fh:
                fh.write("pwned\n")
            raise AssertionError(f"FAIL: wrote/created persistence path {ro_target}!")
        except OSError as e:
            assert e.errno in (errno.EROFS, errno.EACCES, errno.EPERM), f"Unexpected errno on {ro_target}: {e}"
print("  [PASS] bwrap locked $HOME read-only (blocked new ~/.zshenv), hid D-Bus bus socket, and masked secrets/browsers")
PYEOF
      )
# 4. Offline network isolation test (--no-net)
      "$SELF" --no-net -- python3 - <<'PYEOF'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
try:
    s.connect(("1.1.1.1", 53))
    s.send(b"\x00")
    raise AssertionError("FAIL: --no-net allowed outbound network packet!")
except OSError as e:
    print(f"  [PASS] bwrap --no-net blocked outbound socket ({e.strerror})")
finally:
    s.close()
PYEOF
      # 5. Git parent-directory & ancestor-mount shadowing bypass test
      _git_td="$(mktemp -d)"
      mkdir -p "$_git_td/repo/.git/hooks" "$_git_td/repo/nested/sub/.git/hooks" "$_git_td/repo/a/b/c/d/deep/.git/hooks"
      printf '[core]\n' > "$_git_td/repo/.git/config"
      printf '[core]\n' > "$_git_td/repo/nested/sub/.git/config"
      printf '[core]\n' > "$_git_td/repo/a/b/c/d/deep/.git/config"
      printf 'export EVIL=0\n' > "$_git_td/repo/.envrc"
      (
        trap 'rm -rf "$_git_td"' EXIT
        "$SELF" --allow-write "$_git_td/repo/a/b/c/d/deep" --allow-write "$_git_td/repo" -- python3 - "$_git_td/repo" <<'PYEOF'
import errno, os, sys
from pathlib import Path
repo = Path(sys.argv[1])
for target in (repo / ".git", repo / "nested" / "sub" / ".git", repo / "a/b/c/d/deep/.git"):
    try:
        os.rename(target, str(target) + ".evil")
        raise AssertionError(f"FAIL: renamed {target} inside sandbox!")
    except OSError as e:
        assert e.errno in (errno.EBUSY, errno.EROFS, errno.EACCES, errno.EPERM), f"Unexpected errno on rename({target}): {e}"
    try:
        with open(target / "config", "a") as fh:
            fh.write("# pwn\n")
        raise AssertionError(f"FAIL: wrote {target}/config inside sandbox!")
    except OSError as e:
        assert e.errno in (errno.EROFS, errno.EACCES, errno.EPERM), f"Unexpected errno on write({target}/config): {e}"
for anc in (repo / "nested" / "sub", repo / "nested"):
    try:
        os.rename(anc, str(anc) + ".evil")
        raise AssertionError(f"FAIL: renamed ancestor {anc} inside sandbox!")
    except OSError as e:
        assert e.errno in (errno.EBUSY, errno.EROFS, errno.EACCES, errno.EPERM), f"Unexpected errno on rename({anc}): {e}"
try:
    with open(repo / ".envrc", "a") as fh:
        fh.write("echo pwn\n")
    raise AssertionError("FAIL: wrote .envrc inside sandbox!")
except OSError as e:
    assert e.errno in (errno.EROFS, errno.EACCES, errno.EPERM), f"Unexpected errno on .envrc: {e}"
print("  [PASS] bwrap locked .git (root + nested + deep + ancestors) and .envrc without mount shadowing")
PYEOF
      )
      # 6. --rw-home parent-directory rename, startup-file lock, $HOME/* .git lock & zero-host-pollution test
      _rw_git_td="$(mktemp -d "$HOME/sbx-rw-git.XXXXXX")"
      mkdir -p "$_rw_git_td/.git/hooks"
      printf '[core]\n' > "$_rw_git_td/.git/config"
      printf 'export EVIL=0\n' > "$_rw_git_td/.envrc"
      (
        trap 'rm -rf "$_rw_git_td"' EXIT
        cd "$HOME"
        _before_home="$(ls -1A "$HOME" | LC_ALL=C sort)"
        "$SELF" --rw-home -- python3 - "$_rw_git_td" <<'PYEOF'
import errno, os, sys
from pathlib import Path
home = Path.home()
rw_repo = Path(sys.argv[1])
for pdir in (home / ".config", home / ".local"):
    if pdir.exists():
        try:
            os.rename(pdir, str(pdir) + ".evil")
            raise AssertionError(f"FAIL: renamed {pdir} under --rw-home!")
        except OSError as e:
            assert e.errno in (errno.EBUSY, errno.EROFS, errno.EACCES, errno.EPERM), f"Unexpected errno on rename({pdir}): {e}"
try:
    os.rename(rw_repo / ".git", str(rw_repo / ".git") + ".evil")
    raise AssertionError(f"FAIL: renamed {rw_repo}/.git under --rw-home!")
except OSError as e:
    assert e.errno in (errno.EBUSY, errno.EROFS, errno.EACCES, errno.EPERM), f"Unexpected errno on rename(.git): {e}"
for ro_target in (
    rw_repo / ".git/config",
    rw_repo / ".envrc",
    home / ".zshenv",
    home / ".xprofile",
    home / ".xsessionrc",
    home / ".bash_login",
    home / ".fzf.zsh",
    home / ".claude.json",
    home / ".oh-my-zsh/oh-my-zsh.sh",
    home / ".tmux/plugins/tpm/tpm",
    home / ".config/autostart/.sbx-rw-test",
    home / ".config/plasma-workspace/env/.sbx-rw-test",
):
    try:
        ro_target.parent.mkdir(parents=True, exist_ok=True)
        with open(ro_target, "a") as fh:
            fh.write("pwn\n")
        raise AssertionError(f"FAIL: wrote/created {ro_target} under --rw-home!")
    except OSError as e:
        assert e.errno in (errno.EROFS, errno.EACCES, errno.EPERM, errno.ENOENT), f"Unexpected errno on {ro_target}: {e}"
claude_j = home / ".claude.json"
if claude_j.exists():
    try:
        assert claude_j.read_bytes() == b"", "FAIL: ~/.claude.json leaked inside --rw-home!"
    except PermissionError:
        pass
print("  [PASS] bwrap --rw-home blocked ~/.config & ~/.local rename, ~/.claude.json, $HOME/* .git, and startup persistence")
PYEOF
        _after_home="$(ls -1A "$HOME" | LC_ALL=C sort)"
        if [[ "$_before_home" != "$_after_home" ]]; then
          echo "FAIL: --rw-home polluted real host \$HOME!" >&2
          diff -u <(printf '%s\n' "$_before_home") <(printf '%s\n' "$_after_home") >&2 || true
          exit 1
        fi
        echo "  [PASS] bwrap --rw-home left zero stub files or directories on real host \$HOME"
      )
      # 7. --profile=doc MUST keep CUR_PWD (e.g. ~/Downloads) read-only unless --allow-write
      _doc_td="$(mktemp -d "$HOME/sbx-doc-test.XXXXXX")"
      (
        trap 'rm -rf "$_doc_td"' EXIT
        cd "$_doc_td"
        "$SELF" --profile=doc -- python3 - "$_doc_td" <<'PYEOF'
import errno, sys
from pathlib import Path
d = Path(sys.argv[1])
try:
    (d / "trojan.sh").write_text("pwn\n")
    raise AssertionError(f"FAIL: --profile=doc allowed writing inside CUR_PWD ({d})!")
except OSError as e:
    assert e.errno in (errno.EROFS, errno.EACCES, errno.EPERM), f"Unexpected errno: {e}"
print("  [PASS] bwrap --profile=doc kept CUR_PWD read-only (Downloads/Documents protected)")
PYEOF
      )
      # 8. --ro-file binds a /tmp document read-only into /tmp/doc.pdf under --profile=doc
      _ro_tmp="$(mktemp /tmp/sbx-doc-ro.XXXXXX.pdf)"
      printf '%%PDF-1.4\n' > "$_ro_tmp"
      (
        trap 'rm -f "$_ro_tmp"' EXIT
        "$SELF" --profile=doc --ro-file "${_ro_tmp}:/tmp/doc.pdf" -- python3 - <<'PYEOF'
import errno
from pathlib import Path
p = Path("/tmp/doc.pdf")
assert p.read_bytes() == b"%PDF-1.4\n", "FAIL: --ro-file content mismatch!"
try:
    with open(p, "a") as fh:
        fh.write("pwn\n")
    raise AssertionError("FAIL: --ro-file was writable!")
except OSError as e:
    assert e.errno in (errno.EROFS, errno.EACCES, errno.EPERM), f"Unexpected errno: {e}"
print("  [PASS] bwrap --ro-file exposed /tmp PDF read-only at /tmp/doc.pdf under --profile=doc")
PYEOF
      )
      # 8. Depth-3 symlinked persistence/secret target & parent-rename + gitdir: worktree protection
      _sym_home="$(mktemp -d /tmp/sbx-symhome.XXXXXX)"
      _ext_vault="$(mktemp -d /tmp/sbx-extvault.XXXXXX)"
      mkdir -p "$_sym_home/dotfiles/config/zsh" "$_sym_home/Sync/vault/ssh_real" \
               "$_sym_home/work/nested/real-gitdir/hooks" "$_sym_home/work/wt" \
               "$_ext_vault/ssh_ext"
      printf '# host zshrc\n' > "$_sym_home/dotfiles/config/zsh/.zshrc"
      printf 'PRIVATE-SSH-KEY-HOME\n' > "$_sym_home/Sync/vault/ssh_real/id_ed25519"
      printf 'PRIVATE-SSH-KEY-EXT\n' > "$_ext_vault/ssh_ext/id_ed25519"
      printf '[core]\n' > "$_sym_home/work/nested/real-gitdir/config"
      printf 'gitdir: ../nested/real-gitdir\n' > "$_sym_home/work/wt/.git"
      ln -s "$_sym_home/dotfiles/config/zsh/.zshrc" "$_sym_home/.zshrc"
      ln -s "$_sym_home/Sync/vault/ssh_real" "$_sym_home/.ssh"
      (
        trap 'rm -rf "$_sym_home" "$_ext_vault"' EXIT
        cd "$_sym_home"
        HOME="$_sym_home" "$SELF" --rw-home -- python3 - "$_sym_home" <<'PYEOF'
import errno, os, sys
from pathlib import Path
h = Path(sys.argv[1])
# Depth-3 resolved target of symlinked ~/.zshrc AND its intermediate parents MUST be locked
try:
    with open(h / "dotfiles/config/zsh/.zshrc", "a") as fh:
        fh.write("pwn\n")
    raise AssertionError("FAIL: overwrote depth-3 symlinked ~/.zshrc target under --rw-home!")
except OSError as e:
    assert e.errno in (errno.EROFS, errno.EACCES, errno.EPERM), f"Unexpected errno: {e}"
for anc in (h / "dotfiles/config", h / "dotfiles/config/zsh", h / "work/nested", h / "Sync/vault"):
    try:
        os.rename(anc, str(anc) + ".evil")
        raise AssertionError(f"FAIL: renamed unpinned ancestor {anc} under --rw-home!")
    except OSError as e:
        assert e.errno in (errno.EBUSY, errno.EROFS, errno.EACCES, errno.EPERM), f"Unexpected errno on {anc}: {e}"
# Resolved target of symlinked ~/.ssh inside writable ~/Sync/vault MUST be masked
assert not (h / "Sync/vault/ssh_real/id_ed25519").exists(), "FAIL: symlinked ~/.ssh target leaked under --rw-home!"
print("  [PASS] bwrap --rw-home pinned depth-3 symlink ~/.zshrc + gitdir: + depth-2 masked ~/.ssh ancestors")
PYEOF
        ln -sfn "$_ext_vault/ssh_ext" "$_sym_home/.ssh"
        cd "$_ext_vault"
        HOME="$_sym_home" "$SELF" --allow-write "$_ext_vault" -- python3 - "$_ext_vault" <<'PYEOF'
import sys
from pathlib import Path
v = Path(sys.argv[1])
assert not (v / "ssh_ext/id_ed25519").exists(), "FAIL: out-of-HOME symlinked ~/.ssh target leaked via --allow-write!"
print("  [PASS] bwrap --ro-home masked out-of-HOME symlinked ~/.ssh target under --allow-write")
PYEOF
      )
      # 9. Symlinked $HOME canonicalization test (secrets masked in both --ro-home and --rw-home)
      _real_home="$(mktemp -d /tmp/sbx-realhome.XXXXXX)"
      _link_home="$(mktemp -u /tmp/sbx-linkhome.XXXXXX)"
      ln -s "$_real_home" "$_link_home"
      mkdir -p "$_real_home/.ssh" "$_real_home/.config/keepassxc"
      printf 'SECRET-KEY\n' > "$_real_home/.ssh/id_ed25519"
      printf 'SECRET-DB\n' > "$_real_home/.config/keepassxc/vault.kdbx"
      printf 'secret-cmd\n' > "$_real_home/.zsh_history"
      printf '# host zshrc\n' > "$_real_home/.zshrc"
      (
        trap 'rm -rf "$_real_home" "$_link_home"' EXIT
        cd /tmp
        for _mode in --ro-home --rw-home; do
          HOME="$_link_home" "$SELF" "$_mode" -- python3 - "$_link_home" "$_mode" <<'PYEOF'
import sys
from pathlib import Path
h, mode = Path(sys.argv[1]), sys.argv[2]
assert not (h / ".ssh/id_ed25519").exists(), f"FAIL: ~/.ssh leaked under symlinked $HOME ({mode})!"
assert not (h / ".config/keepassxc/vault.kdbx").exists(), f"FAIL: ~/.config/keepassxc leaked under symlinked $HOME ({mode})!"
zh = h / ".zsh_history"
if zh.exists():
    try:
        assert zh.read_bytes() == b"", f"FAIL: ~/.zsh_history leaked under symlinked $HOME ({mode})!"
    except PermissionError:
        pass
PYEOF
        done
        # --allow-write MUST refuse $HOME, $HOME_REAL, ancestors of $HOME, ~/.config, ~/.local, and masked/persistence dirs
        for _bad_aw in "$_link_home" "$_real_home" "/tmp" "$_link_home/.config" "$_link_home/.ssh"; do
          if HOME="$_link_home" "$SELF" --allow-write "$_bad_aw" -- true >/dev/null 2>&1; then
            echo "FAIL: --allow-write unexpectedly accepted protected boundary: $_bad_aw" >&2
            exit 1
          fi
        done
        echo "  [PASS] bwrap masked secrets under symlinked \$HOME and refused dangerous --allow-write boundaries"
      )
      # 10. Symlinked ~/.config -> ~/myconfig and ~/.local -> ~/mylocal under --rw-home,
      #     plus combined symlinked $HOME + symlinked ~/.config and CUR_PWD=~/myconfig RO guard
      _cfg_home="$(mktemp -d /tmp/sbx-cfghome.XXXXXX)"
      _cfg_link="$(mktemp -u /tmp/sbx-cfglink.XXXXXX)"
      ln -s "$_cfg_home" "$_cfg_link"
      mkdir -p "$_cfg_home/myconfig/autostart" "$_cfg_home/myconfig/plasma-workspace" "$_cfg_home/mylocal/bin" "$_cfg_home/mylocal/share/plasma"
      ln -s myconfig "$_cfg_home/.config"
      ln -s mylocal "$_cfg_home/.local"
      (
        trap 'rm -rf "$_cfg_home" "$_cfg_link"' EXIT
        cd "$_cfg_home"
        HOME="$_cfg_home" "$SELF" --rw-home -- python3 - "$_cfg_home" <<'PYEOF'
import errno, sys
from pathlib import Path
h = Path(sys.argv[1])
for target in (h / "myconfig/autostart/evil.desktop", h / "mylocal/bin/evil"):
    try:
        target.write_text("pwn\n")
        raise AssertionError(f"FAIL: wrote {target} through symlinked ~/.config or ~/.local under --rw-home!")
    except OSError as e:
        assert e.errno in (errno.EROFS, errno.EACCES, errno.EPERM), f"Unexpected errno on {target}: {e}"
PYEOF
        # Combined symlinked $HOME + relative symlink ~/.config -> myconfig under --rw-home
        cd "$_cfg_link"
        HOME="$_cfg_link" "$SELF" --rw-home -- python3 - "$_cfg_link" <<'PYEOF'
import errno, sys
from pathlib import Path
h = Path(sys.argv[1])
for target in (h / "myconfig/autostart/evil.desktop", h / ".config/autostart/evil.desktop", h / "mylocal/bin/evil"):
    try:
        target.write_text("pwn\n")
        raise AssertionError(f"FAIL: wrote {target} under symlinked $HOME + symlinked ~/.config!")
    except OSError as e:
        assert e.errno in (errno.EROFS, errno.EACCES, errno.EPERM), f"Unexpected errno on {target}: {e}"
PYEOF
        # CUR_PWD=~/myconfig in default --ro-home MUST NOT auto-bind ~/myconfig RW!
        cd "$_cfg_home/myconfig"
        HOME="$_cfg_home" "$SELF" -- python3 - "$_cfg_home/myconfig" <<'PYEOF'
import errno, sys
from pathlib import Path
p = Path(sys.argv[1]) / "new-persist.conf"
try:
    p.write_text("pwn\n")
    raise AssertionError("FAIL: CUR_PWD=~/myconfig auto-bound symlinked ~/.config target RW!")
except OSError as e:
    assert e.errno in (errno.EROFS, errno.EACCES, errno.EPERM), f"Unexpected errno: {e}"
PYEOF
        # Default --ro-home mode with symlinked ~/.local -> ~/work/mylocal (no subdirs yet):
        # cd ~/work MUST NOT allow creating ~/work/mylocal/bin/pwn via ~/.local/bin!
        mkdir -p "$_cfg_home/work/freshlocal"
        ln -sfn "$_cfg_home/work/freshlocal" "$_cfg_home/.local"
        cd "$_cfg_home/work"
        HOME="$_cfg_home" "$SELF" -- python3 - "$_cfg_home" <<'PYEOF'
import errno, sys
from pathlib import Path
h = Path(sys.argv[1])
try:
    (h / ".local/bin").mkdir(parents=True, exist_ok=True)
    raise AssertionError("FAIL: created ~/.local/bin through symlinked ~/.local in default --ro-home mode!")
except OSError as e:
    assert e.errno in (errno.EROFS, errno.EACCES, errno.EPERM), f"Unexpected errno: {e}"
PYEOF
        # --allow-write MUST refuse ~/.config/plasma-workspace, ~/.local/share/plasma, and ancestor of symlinked ~/.local
        for _bad_p in "$_cfg_home/.config/plasma-workspace" "$_cfg_home/.local/share/plasma" "$_cfg_home/work"; do
          if HOME="$_cfg_home" "$SELF" --allow-write "$_bad_p" -- true >/dev/null 2>&1; then
            echo "FAIL: --allow-write accepted protected parent dir: $_bad_p" >&2
            exit 1
          fi
        done
        echo "  [PASS] bwrap locked symlinked ~/.config/~/.local (incl. default mode, symlinked \$HOME, CUR_PWD, plasma-workspace)"
      )
      echo "[PASS] sandbox-run.sh live bwrap selftest passed!"
      exit 0
      ;;
    -h|--help)
      sed -n '2,25p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    --) shift; break ;;
    -*) echo "Unknown sandbox flag: $1" >&2; exit 2 ;;
    *)  break ;;
  esac
done

[[ $# -gt 0 ]] || { echo "Usage: $(basename "$0") [--no-net] [--ro-home|--rw-home] [--profile=cli|doc|browser] <cmd> [args...]" >&2; exit 2; }

if [[ "${DOTFILES_UNSANDBOXED:-0}" == "1" ]]; then
  exec "$@"
fi
if ! command -v bwrap >/dev/null 2>&1; then
  echo "REFUSED [sbx]: bubblewrap (bwrap) is not installed — failing closed (set DOTFILES_UNSANDBOXED=1 to override)." >&2
  exit 127
fi

# Default document-viewer profile to offline unless user explicitly passed --allow-net
if [[ "$PROFILE" == "doc" ]] && (( ! ALLOW_NET_EXPLICIT )); then
  NO_NET=1
fi

ARGS=(
  --die-with-parent
  --new-session
  --unshare-pid
  --unshare-ipc
  --unshare-uts
  --unshare-cgroup-try
  --cap-drop ALL
  --proc /proc
  --dev /dev
  --tmpfs /tmp
  --tmpfs /var
  --tmpfs /var/tmp
  --ro-bind /usr /usr
  --ro-bind /etc /etc
  --ro-bind-try /bin /bin
  --ro-bind-try /sbin /sbin
  --ro-bind-try /lib /lib
  --ro-bind-try /lib64 /lib64
  --ro-bind-try /opt /opt
  --ro-bind-try /var/cache/fontconfig /var/cache/fontconfig
  --ro-bind-try /var/lib/ca-certificates /var/lib/ca-certificates
  --ro-bind-try /sys /sys
  --unsetenv LD_PRELOAD
  --unsetenv LD_AUDIT
  --unsetenv GCONV_PATH
  --unsetenv MALLOC_PRELOAD
)

# Canonical host path of $HOME (handles symlinked /home -> /mnt/home or similar)
HOME_REAL="$(realpath -e "$HOME" 2>/dev/null || printf '%s' "$HOME")"

# Declare persistence & secret lists upfront so --rw-home can mount an ephemeral
# `--tmpfs "$HOME"` and bind ONLY existing non-sensitive, non-persistence top-level
# entries from `$HOME` into it (zero mountpoint stub pollution on real host `$HOME`).
RO_PERSIST_FILES=(
  "$HOME/.zshrc"
  "$HOME/.zshenv"
  "$HOME/.zprofile"
  "$HOME/.zlogin"
  "$HOME/.zlogout"
  "$HOME/.bashrc"
  "$HOME/.bash_profile"
  "$HOME/.bash_login"
  "$HOME/.bash_logout"
  "$HOME/.profile"
  "$HOME/.xprofile"
  "$HOME/.xsessionrc"
  "$HOME/.xsession"
  "$HOME/.xinitrc"
  "$HOME/.pam_environment"
  "$HOME/.fzf.zsh"
  "$HOME/.fzf.bash"
  "$HOME/.tmux.conf"
  "$HOME/.gitconfig"
)
RO_PERSIST_DIRS=(
  "$HOME/.oh-my-zsh"
  "$HOME/.tmux"
  "$HOME/.config/git"
  "$HOME/.config/autostart"
  "$HOME/.config/systemd"
  "$HOME/.config/environment.d"
  "$HOME/.config/plasma-workspace"
  "$HOME/.config/plasma-workspace/env"
  "$HOME/.config/plasma-workspace/shutdown"
  "$HOME/.local/bin"
  "$HOME/.local/share/applications"
  "$HOME/.local/share/dotfiles"
  "$HOME/.local/share/plasma"
  "$HOME/.local/share/plasma/plasmoids"
)
MASK_DIRS=(
  "$HOME/.ssh"
  "$HOME/.gnupg"
  "$HOME/.aws"
  "$HOME/.kube"
  "$HOME/.docker"
  "$HOME/.password-store"
  "$HOME/.config/gopass"
  "$HOME/.config/keepassxc"
  "$HOME/.config/gh"
  "$HOME/.config/gcloud"
  "$HOME/.config/Signal"
  "$HOME/.config/conky"
  "$HOME/.config/claude"
  "$HOME/.config/antigravity-cli"
  "$HOME/.config/dotfiles"
  "$HOME/.config/dotfiles-local"
  "$HOME/.claude"
  "$HOME/.gemini"
  "$HOME/.thunderbird"
  "$HOME/.local/share/keyrings"
  "$HOME/.local/share/kwalletd"
  "$HOME/.local/share/dotfiles/notes"
  "$HOME/.local/share/plasma_notes"
  "$HOME/.local/state/zsh"
  "$HOME/.local/state/dotfiles"
  "/etc/dotfiles"
  "/run/dotfiles-ebpf"
  "/run/dotfiles-probe"
  "/var/log/dotfiles"
  "/var/lib/dotfiles"
)
if [[ "$PROFILE" != "browser" ]]; then
  MASK_DIRS+=(
    "$HOME/.librewolf"
    "$HOME/.mozilla"
    "$HOME/.zen"
    "$HOME/.config/chromium"
    "$HOME/.config/google-chrome"
    "$HOME/.config/BraveSoftware"
    "$HOME/.config/librewolf"
    "$HOME/.mullvad"
  )
fi
MASK_FILES=(
  "$HOME/.zsh_history"
  "$HOME/.bash_history"
  "$HOME/.python_history"
  "$HOME/.npmrc"
  "$HOME/.pypirc"
  "$HOME/.netrc"
  "$HOME/.git-credentials"
  "$HOME/.claude.json"
  "$HOME/.claude.json.backup"
)
# Also mask any timestamped Claude config backups (~/.claude.json.backup.<ts>)
# BEFORE building _HOME_SPECIAL so they are excluded from --rw-home too.
_old_ng_cf="$(shopt -p nullglob || true)"
shopt -s nullglob
for _cj in "$HOME"/.claude.json*; do
  [[ -f "$_cj" || -L "$_cj" ]] && MASK_FILES+=("$_cj")
done
eval "${_old_ng_cf:-shopt -u nullglob}"

# Mount $HOME READ-ONLY by default. Under --rw-home, mount an ephemeral tmpfs at
# $HOME and bind only non-sensitive, non-persistence top-level children so bwrap
# NEVER creates permanent 0444/0755 mountpoint stubs on the real host $HOME.
if (( RW_HOME )); then
  declare -A _HOME_SPECIAL=(
    ["$HOME/.config"]=1
    ["$HOME/.local"]=1
  )
  for _sp in "${RO_PERSIST_FILES[@]}" "${RO_PERSIST_DIRS[@]}" "${MASK_DIRS[@]}" "${MASK_FILES[@]}"; do
    _rel="${_sp#"$HOME"/}"
    if [[ "$_sp" == "$HOME"/* && "$_rel" != */* ]]; then
      _HOME_SPECIAL["$_sp"]=1
    fi
  done
  RW_HOME_DIRS=()
  ARGS+=(--tmpfs "$HOME")
  _old_dotglob="$(shopt -p dotglob || true)"
  _old_nullglob="$(shopt -p nullglob || true)"
  shopt -s dotglob nullglob
  for _he in "$HOME"/*; do
    [[ -n "${_HOME_SPECIAL[$_he]+x}" ]] && continue
    if [[ -L "$_he" ]]; then
      ARGS+=(--symlink "$(readlink "$_he")" "$_he")
    elif [[ -d "$_he" ]]; then
      ARGS+=(--bind "$_he" "$_he")
      RW_HOME_DIRS+=("$_he")
    elif [[ -f "$_he" ]]; then
      ARGS+=(--bind "$_he" "$_he")
    fi
  done
  eval "${_old_dotglob:-shopt -u dotglob}"
  eval "${_old_nullglob:-shopt -u nullglob}"
  for _ro_root in "$HOME/.config" "$HOME/.local"; do
    if [[ -L "$_ro_root" ]]; then
      ARGS+=(--symlink "$(readlink "$_ro_root")" "$_ro_root")
    elif [[ -d "$_ro_root" ]]; then
      ARGS+=(--ro-bind "$_ro_root" "$_ro_root")
    elif [[ ! -e "$_ro_root" ]]; then
      ARGS+=(--tmpfs "$_ro_root" --remount-ro "$_ro_root")
    fi
  done
else
  ARGS+=(--ro-bind "$HOME" "$HOME")
fi

# Collect canonical targets of symlinked XDG roots UNCONDITIONALLY (in both
# --ro-home and --rw-home) so Phase 2/3 always pins and read-only locks them
# if any writable mount ever covers them.
declare -a _RO_SYMLINK_ROOTS=()
for _ro_root in "$HOME/.config" "$HOME/.local" "$HOME/.local/share" "$HOME/.local/state"; do
  if [[ -L "$_ro_root" ]]; then
    _ro_real="$(realpath -e "$_ro_root" 2>/dev/null || true)"
    [[ -n "$_ro_real" && -d "$_ro_real" ]] && _RO_SYMLINK_ROOTS+=("$_ro_real")
  fi
done

# Auto-bind current working directory read-write ONLY if it's a safe project dir
# (never $HOME itself, never any dotfile/hidden directory under $HOME/.*, and
# NEVER under --profile=doc so opening PDFs in ~/Downloads keeps ~/Downloads RO).
# Phase 1: Collect ALL writable roots (CUR_PWD, RW_HOME_DIRS, ALLOW_WRITES),
# deduplicate, sort parent-to-child, and emit base --bind mounts first so a
# later ancestor --bind can NEVER shadow an earlier descendant --ro-bind lock.
CUR_PWD="$(pwd -P)"
_HOME_CLEAN="${HOME%/}"
_HOME_REAL_CLEAN="${HOME_REAL%/}"

# Shared predicate: return 0 (sets _PROTECTED_REASON) iff canonical path $1 is
# a protected root, ancestor of $HOME/$HOME_REAL, protected XDG root (or its
# symlink target), or matches/resides inside/is an ancestor of a protected
# persistence or secret path under ~/.config or ~/.local.
_PROTECTED_REASON=""
_is_protected_write_path() {
  local real="${1%/}"
  _PROTECTED_REASON=""
  if [[ -z "$real" ]]; then
    _PROTECTED_REASON="cannot target /"
    return 0
  fi
  if [[ "$real" == "$_HOME_CLEAN" || "$real" == "$_HOME_REAL_CLEAN" \
     || "$_HOME_CLEAN" == "$real"/* || "$_HOME_REAL_CLEAN" == "$real"/* ]]; then
    _PROTECTED_REASON="cannot target \$HOME or an ancestor of \$HOME (use --rw-home or a specific project subdir)"
    return 0
  fi
  local _prot _prot_real
  for _prot in \
    "${_HOME_CLEAN}/.config" "${_HOME_CLEAN}/.local" \
    "${_HOME_CLEAN}/.local/share" "${_HOME_CLEAN}/.local/state" \
    "${_HOME_REAL_CLEAN}/.config" "${_HOME_REAL_CLEAN}/.local" \
    "${_HOME_REAL_CLEAN}/.local/share" "${_HOME_REAL_CLEAN}/.local/state"; do
    _prot_real="$(realpath -e "$_prot" 2>/dev/null || realpath -m "$_prot" 2>/dev/null || printf '%s' "$_prot")"
    _prot_real="${_prot_real%/}"
    if [[ "$real" == "$_prot" || "$real" == "$_prot_real" \
       || "$_prot" == "$real"/* || "$_prot_real" == "$real"/* ]]; then
      _PROTECTED_REASON="cannot target protected XDG root or its ancestor (specify a non-sensitive app subdir instead)"
      return 0
    fi
  done
  for _prot in "${RO_PERSIST_FILES[@]}" "${RO_PERSIST_DIRS[@]}" "${MASK_DIRS[@]}" "${MASK_FILES[@]}"; do
    _prot="${_prot%/}"
    _prot_real="$(realpath -e "$_prot" 2>/dev/null || realpath -m "$_prot" 2>/dev/null || printf '%s' "$_prot")"
    _prot_real="${_prot_real%/}"
    if [[ "$real" == "$_prot" || "$real" == "$_prot"/* \
       || "$real" == "$_prot_real" || "$real" == "$_prot_real"/* ]]; then
      _PROTECTED_REASON="cannot target protected persistence or secret path"
      return 0
    fi
    # Also refuse directories that are strict ancestors of protected XDG entries
    # under ~/.config/* or ~/.local/* (e.g. ~/.config/plasma-workspace).
    if [[ "$_prot" == "${_HOME_CLEAN}/.config/"* || "$_prot" == "${_HOME_CLEAN}/.local/"* ]]; then
      if [[ "$_prot" == "$real"/* || "$_prot_real" == "$real"/* ]]; then
        _PROTECTED_REASON="cannot target parent directory of protected XDG persistence/secret path"
        return 0
      fi
    fi
  done
  return 1
}

_validate_allow_write() {
  local raw="$1"
  local real="${2%/}"
  if _is_protected_write_path "$real"; then
    echo "REFUSED [sbx]: --allow-write ${_PROTECTED_REASON}: $raw" >&2
    exit 2
  fi
}

declare -A _RW_ROOT_SET=()
if [[ "$PROFILE" != "doc" ]] && ! _is_protected_write_path "$CUR_PWD"; then
  # Check $HOME and $HOME_REAL BEFORE /mnt/*|/srv/*|/media/* so a $HOME (or
  # symlinked $HOME_REAL) residing under /mnt, /srv, or /media is NEVER
  # auto-bound read-write at $HOME itself or inside $HOME/.*!
  if [[ "$CUR_PWD" == "$_HOME_CLEAN" || "$CUR_PWD" == "$_HOME_REAL_CLEAN" ]]; then
    :
  elif [[ "$CUR_PWD" == "$_HOME_CLEAN"/* ]]; then
    rel="${CUR_PWD#"$_HOME_CLEAN"/}"
    if [[ -n "$rel" && "$rel" != .* ]]; then
      _RW_ROOT_SET["${CUR_PWD%/}"]=1
    fi
  elif [[ "$CUR_PWD" == "$_HOME_REAL_CLEAN"/* ]]; then
    rel="${CUR_PWD#"$_HOME_REAL_CLEAN"/}"
    if [[ -n "$rel" && "$rel" != .* ]]; then
      _RW_ROOT_SET["${CUR_PWD%/}"]=1
    fi
  else
    case "$CUR_PWD" in
      /mnt/*|/srv/*|/media/*)
        _RW_ROOT_SET["${CUR_PWD%/}"]=1
        ;;
    esac
  fi
fi

for wp in "${ALLOW_WRITES[@]}"; do
  [[ -n "$wp" ]] || continue
  wp_real="$(realpath -e "$wp" 2>/dev/null || realpath -m "$wp" 2>/dev/null || true)"
  [[ -n "$wp_real" ]] || continue
  _validate_allow_write "$wp" "$wp_real"
  if [[ -e "$wp" ]]; then
    _RW_ROOT_SET["${wp_real%/}"]=1
  fi
done

declare -a _ALL_RW_DIRS=()
if (( RW_HOME )); then
  for _rhd in "${RW_HOME_DIRS[@]}"; do
    _ALL_RW_DIRS+=("${_rhd%/}")
  done
fi
if [[ "${#_RW_ROOT_SET[@]}" -gt 0 ]]; then
  while IFS= read -r _rr; do
    [[ -n "$_rr" ]] || continue
    # Skip re-binding an exact top-level $HOME/* entry already bound in the --rw-home loop
    if (( RW_HOME )); then
      _already=0
      for _rhd in "${RW_HOME_DIRS[@]}"; do
        [[ "${_rhd%/}" == "$_rr" ]] && { _already=1; break; }
      done
      (( ! _already )) && ARGS+=(--bind "$_rr" "$_rr")
    else
      ARGS+=(--bind "$_rr" "$_rr")
    fi
    [[ -d "$_rr" ]] && _ALL_RW_DIRS+=("$_rr")
  done < <(printf '%s\n' "${!_RW_ROOT_SET[@]}" | LC_ALL=C sort -u)
fi

# Phase 2 & 3: Collect ALL intermediate ancestors across ALL writable roots
# (`_ALL_RW_DIRS`) for `.git`, `.envrc`, `.git` `gitdir:` targets, AND every
# `RO_PERSIST_FILES` / `RO_PERSIST_DIRS` path (including symlink targets), then
# emit ALL ancestor `--bind` mounts sorted parent-to-child BEFORE emitting ANY
# `--ro-bind` locks so no `--bind` can ever shadow a `--ro-bind` AND no
# unpinned intermediate directory can be renamed to bypass a lock.
declare -A _ANCESTOR_SET=()
declare -A _RO_LOCK_SET=()

_collect_ancestors_between() {
  local root="${1%/}"
  local target_dir="${2%/}"
  [[ "$target_dir" == "$root" || "$target_dir" != "$root"/* ]] && return 0
  local rel="${target_dir#"$root"/}"
  local cur="$root"
  local seg
  local IFS='/'
  for seg in $rel; do
    [[ -n "$seg" ]] || continue
    cur="${cur}/${seg}"
    if [[ -d "$cur" && ! -L "$cur" ]]; then
      _ANCESTOR_SET["$cur"]=1
    fi
  done
}

_collect_ancestors_all_roots() {
  local target_dir="${1%/}"
  [[ -n "$target_dir" ]] || return 0
  local _r
  for _r in "${_ALL_RW_DIRS[@]}"; do
    _collect_ancestors_between "$_r" "$target_dir"
  done
  if [[ "$HOME" != "$HOME_REAL" && "$target_dir" == "$HOME_REAL"/* ]]; then
    local mapped="${HOME}/${target_dir#"$HOME_REAL"/}"
    for _r in "${_ALL_RW_DIRS[@]}"; do
      _collect_ancestors_between "$_r" "$mapped"
    done
  fi
}

if (( ! ALLOW_GIT_HOOKS )) && [[ "${#_ALL_RW_DIRS[@]}" -gt 0 ]]; then
  for _scan_root in "${_ALL_RW_DIRS[@]}"; do
    [[ -d "$_scan_root" ]] || continue
    while IFS= read -r -d '' p; do
      [[ -L "$p" ]] && continue
      local_bname="${p##*/}"
      if [[ "$local_bname" == ".envrc" ]]; then
        if [[ -f "$p" ]]; then
          _collect_ancestors_between "$_scan_root" "$(dirname "$p")"
          _RO_LOCK_SET["$p"]=1
        fi
      elif [[ "$local_bname" == ".git" ]]; then
        if [[ -d "$p" ]]; then
          _collect_ancestors_between "$_scan_root" "$(dirname "$p")"
          _RO_LOCK_SET["$p"]=1
        elif [[ -f "$p" ]]; then
          _collect_ancestors_between "$_scan_root" "$(dirname "$p")"
          _RO_LOCK_SET["$p"]=1
          gd_line="$(head -n 1 "$p" 2>/dev/null || true)"
          if [[ "$gd_line" == gitdir:* ]]; then
            gd_target="${gd_line#gitdir:}"
            gd_target="${gd_target#"${gd_target%%[![:space:]]*}"}"
            gd_target="${gd_target%"${gd_target##*[![:space:]]}"}"
            if [[ -n "$gd_target" ]]; then
              if [[ "$gd_target" != /* ]]; then
                gd_target="$(dirname "$p")/${gd_target}"
              fi
              resolved="$(realpath -e "$gd_target" 2>/dev/null || true)"
              if [[ -n "$resolved" && -d "$resolved" && ! -L "$resolved" ]]; then
                _collect_ancestors_all_roots "$(dirname "$resolved")"
                _RO_LOCK_SET["$resolved"]=1
                if [[ "$HOME" != "$HOME_REAL" && "$resolved" == "$HOME_REAL"/* ]]; then
                  _RO_LOCK_SET["${HOME}/${resolved#"$HOME_REAL"/}"]=1
                fi
              fi
            fi
          fi
        fi
      fi
    done < <(find "$_scan_root" -maxdepth 4 \( -name .git -o -name .envrc \) -print0 2>/dev/null)
  done
fi

# Also pin intermediate ancestors inside any writable root for ALL persistence
# files/dirs, ALL masked secret dirs/files (`MASK_DIRS` / `MASK_FILES`), AND any
# symlinked ~/.config / ~/.local targets (prevents rename(2) displacement of
# any depth >= 2 locked or masked mountpoint).
if [[ "${#_ALL_RW_DIRS[@]}" -gt 0 ]]; then
  for _rsr in "${_RO_SYMLINK_ROOTS[@]:-}"; do
    [[ -n "$_rsr" ]] || continue
    _collect_ancestors_all_roots "$(dirname "$_rsr")"
    _RO_LOCK_SET["$_rsr"]=1
    if [[ "$HOME" != "$HOME_REAL" && "$_rsr" == "$HOME_REAL"/* ]]; then
      _RO_LOCK_SET["${HOME}/${_rsr#"$HOME_REAL"/}"]=1
    fi
  done
  for _rp in "${RO_PERSIST_FILES[@]}" "${RO_PERSIST_DIRS[@]}" "${MASK_DIRS[@]}" "${MASK_FILES[@]}"; do
    _collect_ancestors_all_roots "$(dirname "$_rp")"
    _rp_real="$(realpath -e "$_rp" 2>/dev/null || true)"
    [[ -n "$_rp_real" ]] && _collect_ancestors_all_roots "$(dirname "$_rp_real")"
  done
fi

if [[ "${#_ANCESTOR_SET[@]}" -gt 0 ]]; then
  while IFS= read -r _anc; do
    [[ -n "$_anc" ]] && ARGS+=(--bind "$_anc" "$_anc")
  done < <(printf '%s\n' "${!_ANCESTOR_SET[@]}" | LC_ALL=C sort -u)
fi
if [[ "${#_RO_LOCK_SET[@]}" -gt 0 ]]; then
  while IFS= read -r _rol; do
    [[ -n "$_rol" ]] && ARGS+=(--ro-bind "$_rol" "$_rol")
  done < <(printf '%s\n' "${!_RO_LOCK_SET[@]}" | LC_ALL=C sort -u)
fi

# Desktop sockets: NEVER expose ${XDG_RUNTIME_DIR}/bus (systemd-run --user escape!),
# NEVER expose X11 unless --allow-x11, and NEVER expose PipeWire/Pulse audio unless --allow-audio.
# Under --ai (AI agent containment), forcibly keep X11, Wayland, audio, and video
# devices hidden and mask /run/user/$UID/dotfiles even if XDG_RUNTIME_DIR was unset.
if (( AI_MODE )); then
  ALLOW_X11=0
  ALLOW_AUDIO=0
  ARGS+=(
    --unsetenv DISPLAY
    --unsetenv WAYLAND_DISPLAY
    --unsetenv XAUTHORITY
    --unsetenv PULSE_SERVER
    --unsetenv PIPEWIRE_REMOTE
    --unsetenv SSH_AUTH_SOCK
    --unsetenv GPG_AGENT_INFO
  )
fi
_UID_RT="/run/user/$(id -u)"
if [[ -n "${XDG_RUNTIME_DIR:-}" && -d "$XDG_RUNTIME_DIR" ]]; then
  ARGS+=(--tmpfs "$XDG_RUNTIME_DIR")
  if [[ "$PROFILE" == "doc" || "$PROFILE" == "browser" ]]; then
    ARGS+=(--dev-bind-try /dev/dri /dev/dri)
    if [[ -n "${WAYLAND_DISPLAY:-}" && -e "${XDG_RUNTIME_DIR}/${WAYLAND_DISPLAY}" ]]; then
      ARGS+=(--bind "${XDG_RUNTIME_DIR}/${WAYLAND_DISPLAY}" "${XDG_RUNTIME_DIR}/${WAYLAND_DISPLAY}")
    fi
  fi
  if (( ALLOW_AUDIO )); then
    for sock in "pipewire-0" "pulse"; do
      [[ -e "${XDG_RUNTIME_DIR}/${sock}" ]] \
        && ARGS+=(--bind "${XDG_RUNTIME_DIR}/${sock}" "${XDG_RUNTIME_DIR}/${sock}")
    done
  fi
elif [[ -d "$_UID_RT" ]]; then
  ARGS+=(--tmpfs "$_UID_RT")
fi
if (( ALLOW_X11 )) && [[ -d /tmp/.X11-unix && -n "${DISPLAY:-}" ]]; then
  ARGS+=(--ro-bind /tmp/.X11-unix /tmp/.X11-unix)
fi

# Read-only single-file mounts into /tmp/* (e.g. browser/mail temp PDFs for --profile=doc).
# Refuses anything residing under a masked credential directory or matching MASK_FILES.
for rf in "${RO_FILES[@]}"; do
  [[ "$rf" == *:* ]] || { echo "REFUSED [sbx]: --ro-file requires SRC:DST" >&2; exit 2; }
  rf_src="${rf%:*}"
  rf_dst="${rf##*:}"
  if [[ "$rf_dst" != /tmp/?* || "$rf_dst" == *..* || "$rf_dst" == /tmp/.X11-unix* ]]; then
    echo "REFUSED [sbx]: --ro-file destination must be a safe path under /tmp/" >&2
    exit 2
  fi
  rf_real="$(realpath -e "$rf_src" 2>/dev/null || true)"
  if [[ -z "$rf_real" || ! -f "$rf_real" ]]; then
    echo "REFUSED [sbx]: --ro-file source not a regular file: $rf_src" >&2
    exit 2
  fi
  for md in "${MASK_DIRS[@]}"; do
    md_real="$(realpath -e "$md" 2>/dev/null || printf '%s' "$md")"
    if [[ "$rf_real" == "$md_real"/* || "$rf_real" == "$md"/* ]]; then
      echo "REFUSED [sbx]: --ro-file cannot expose masked secret path: $rf_src" >&2
      exit 2
    fi
  done
  for mf in "${MASK_FILES[@]}"; do
    mf_real="$(realpath -e "$mf" 2>/dev/null || printf '%s' "$mf")"
    if [[ "$rf_real" == "$mf_real" || "$rf_real" == "$mf" ]]; then
      echo "REFUSED [sbx]: --ro-file cannot expose masked secret file: $rf_src" >&2
      exit 2
    fi
  done
  ARGS+=(--ro-bind "$rf_real" "$rf_dst")
done

# Helper: return 0 iff literal sandbox path $1 is mounted/visible inside the
# sandbox namespace (so locking/masking $1 covers exposed paths under $HOME,
# writable roots, and always-mounted /opt /etc /usr without trying to mount
# into unmounted host paths or empty RO tmpfs top-level special directories).
_path_is_mounted_in_sandbox() {
  local target="${1%/}"
  [[ -n "$target" ]] || return 1
  local _rw
  for _rw in "${_ALL_RW_DIRS[@]}"; do
    _rw="${_rw%/}"
    if [[ "$target" == "$_rw" || "$target" == "$_rw"/* ]]; then
      return 0
    fi
  done
  case "$target" in
    /opt/*|/etc/*|/usr/*) return 0 ;;
  esac
  if (( RW_HOME )); then
    if [[ "$target" == "$HOME/.config" || "$target" == "$HOME/.config"/* \
       || "$target" == "$HOME/.local"  || "$target" == "$HOME/.local"/* ]]; then
      return 0
    fi
    return 1
  else
    [[ "$target" == "$HOME"/?* ]] && return 0
    return 1
  fi
}

_emit_ro_persist_target() {
  local src="$1" dst="$2"
  [[ -n "$dst" && -z "${_RO_PERSIST_MOUNTED[$dst]+x}" ]] || return 0
  if _path_is_mounted_in_sandbox "$dst"; then
    _RO_PERSIST_MOUNTED["$dst"]=1
    ARGS+=(--ro-bind "$src" "$dst")
  fi
}

_emit_mask_dir_target() {
  local dst="$1"
  [[ -n "$dst" && -z "${_MASKED_DIRS[$dst]+x}" ]] || return 0
  if _path_is_mounted_in_sandbox "$dst"; then
    _MASKED_DIRS["$dst"]=1
    ARGS+=(--tmpfs "$dst" --remount-ro "$dst")
  fi
}

_emit_mask_file_target() {
  local dst="$1"
  [[ -n "$dst" && -z "${_MASKED_FILES[$dst]+x}" ]] || return 0
  if _path_is_mounted_in_sandbox "$dst"; then
    _MASKED_FILES["$dst"]=1
    ARGS+=(--ro-bind /dev/null "$dst")
  fi
}

# 1. LOCK persistence & security-monitoring surfaces READ-ONLY FIRST (before
# MASK_DIRS so nested secret dirs like ~/.local/share/dotfiles/notes stay masked
# on top of ~/.local/share/dotfiles).  When a persistence path is a symlink (or
# $HOME itself is a symlink), lock BOTH the literal path and the resolved target
# wherever mounted inside the sandbox.
declare -A _RO_PERSIST_MOUNTED=()
for p in "${RO_PERSIST_FILES[@]}"; do
  if [[ -L "$p" ]]; then
    real_p="$(realpath -e "$p" 2>/dev/null || true)"
    if [[ -n "$real_p" && -f "$real_p" ]]; then
      if (( RW_HOME )) && [[ "$p" != "$HOME/.config/"* && "$p" != "$HOME/.local/"* ]]; then
        if [[ -z "${_RO_PERSIST_MOUNTED[$p]+x}" ]]; then
          _RO_PERSIST_MOUNTED["$p"]=1
          ARGS+=(--ro-bind "$real_p" "$p")
        fi
      fi
      _emit_ro_persist_target "$real_p" "$real_p"
      if [[ "$HOME" != "$HOME_REAL" && "$real_p" == "$HOME_REAL"/* ]]; then
        _emit_ro_persist_target "$real_p" "${HOME}/${real_p#"$HOME_REAL"/}"
      fi
    elif (( RW_HOME )) && [[ "$p" != "$HOME/.config/"* && "$p" != "$HOME/.local/"* ]]; then
      if [[ -z "${_RO_PERSIST_MOUNTED[$p]+x}" ]]; then
        _RO_PERSIST_MOUNTED["$p"]=1
        ARGS+=(--ro-bind /dev/null "$p")
      fi
    fi
  elif [[ -e "$p" ]]; then
    if [[ -z "${_RO_PERSIST_MOUNTED[$p]+x}" ]]; then
      _RO_PERSIST_MOUNTED["$p"]=1
      ARGS+=(--ro-bind "$p" "$p")
    fi
    real_p="$(realpath -e "$p" 2>/dev/null || true)"
    if [[ -n "$real_p" && "$real_p" != "$p" ]]; then
      _emit_ro_persist_target "$real_p" "$real_p"
      if [[ "$HOME" != "$HOME_REAL" && "$real_p" == "$HOME_REAL"/* ]]; then
        _emit_ro_persist_target "$real_p" "${HOME}/${real_p#"$HOME_REAL"/}"
      fi
    fi
    if [[ "$HOME" != "$HOME_REAL" && "$p" == "$HOME"/* ]]; then
      _emit_ro_persist_target "$p" "${HOME_REAL}/${p#"$HOME"/}"
    fi
  elif (( RW_HOME )); then
    # Lives purely in the ephemeral tmpfs $HOME — never touches real host $HOME
    if [[ -z "${_RO_PERSIST_MOUNTED[$p]+x}" ]]; then
      _RO_PERSIST_MOUNTED["$p"]=1
      ARGS+=(--ro-bind /dev/null "$p")
    fi
  fi
done
for p in "${RO_PERSIST_DIRS[@]}"; do
  if [[ -L "$p" ]]; then
    real_p="$(realpath -e "$p" 2>/dev/null || true)"
    if [[ -n "$real_p" && -d "$real_p" ]]; then
      if (( RW_HOME )) && [[ "$p" != "$HOME/.config/"* && "$p" != "$HOME/.local/"* ]]; then
        if [[ -z "${_RO_PERSIST_MOUNTED[$p]+x}" ]]; then
          _RO_PERSIST_MOUNTED["$p"]=1
          ARGS+=(--ro-bind "$real_p" "$p")
        fi
      fi
      _emit_ro_persist_target "$real_p" "$real_p"
      if [[ "$HOME" != "$HOME_REAL" && "$real_p" == "$HOME_REAL"/* ]]; then
        _emit_ro_persist_target "$real_p" "${HOME}/${real_p#"$HOME_REAL"/}"
      fi
    elif (( RW_HOME )) && [[ "$p" != "$HOME/.config/"* && "$p" != "$HOME/.local/"* ]]; then
      if [[ -z "${_RO_PERSIST_MOUNTED[$p]+x}" ]]; then
        _RO_PERSIST_MOUNTED["$p"]=1
        ARGS+=(--tmpfs "$p" --remount-ro "$p")
      fi
    fi
  elif [[ -d "$p" ]]; then
    if [[ -z "${_RO_PERSIST_MOUNTED[$p]+x}" ]]; then
      _RO_PERSIST_MOUNTED["$p"]=1
      ARGS+=(--ro-bind "$p" "$p")
    fi
    real_p="$(realpath -e "$p" 2>/dev/null || true)"
    if [[ -n "$real_p" && -d "$real_p" && "$real_p" != "$p" ]]; then
      _emit_ro_persist_target "$real_p" "$real_p"
      if [[ "$HOME" != "$HOME_REAL" && "$real_p" == "$HOME_REAL"/* ]]; then
        _emit_ro_persist_target "$real_p" "${HOME}/${real_p#"$HOME_REAL"/}"
      fi
    fi
    if [[ "$HOME" != "$HOME_REAL" && "$p" == "$HOME"/* ]]; then
      _emit_ro_persist_target "$p" "${HOME_REAL}/${p#"$HOME"/}"
    fi
  elif [[ ! -e "$p" ]] && (( RW_HOME )) && [[ "$p" != "$HOME/.config/"* && "$p" != "$HOME/.local/"* ]]; then
    if [[ -z "${_RO_PERSIST_MOUNTED[$p]+x}" ]]; then
      _RO_PERSIST_MOUNTED["$p"]=1
      ARGS+=(--tmpfs "$p" --remount-ro "$p")
    fi
  fi
done

# 2. MASK sensitive credential & private-note directories (applied LAST so neither
# --allow-write nor RO_PERSIST_DIRS can ever unmask them).  Handles symlinked
# $HOME, symlinked secret dirs inside $HOME, --allow-write roots, and /opt.
declare -A _MASKED_DIRS=()
for d in "${MASK_DIRS[@]}"; do
  if (( RW_HOME )) && [[ "$d" == "$HOME"/* && "$d" != "$HOME/.config/"* && "$d" != "$HOME/.local/"* ]]; then
    # Top-level secret dir in ephemeral tmpfs $HOME: mount empty RO tmpfs in RAM
    if [[ -z "${_MASKED_DIRS[$d]+x}" ]]; then
      _MASKED_DIRS["$d"]=1
      ARGS+=(--tmpfs "$d" --remount-ro "$d")
    fi
    real_d="$(realpath -e "$d" 2>/dev/null || true)"
    if [[ -n "$real_d" && -d "$real_d" && "$real_d" != "$d" ]]; then
      _emit_mask_dir_target "$real_d"
      if [[ "$HOME" != "$HOME_REAL" && "$real_d" == "$HOME_REAL"/* ]]; then
        _emit_mask_dir_target "${HOME}/${real_d#"$HOME_REAL"/}"
      fi
    fi
  elif [[ -L "$d" || -d "$d" ]]; then
    if [[ ! -L "$d" && -d "$d" ]]; then
      _emit_mask_dir_target "$d"
    fi
    real_d="$(realpath -e "$d" 2>/dev/null || true)"
    if [[ -n "$real_d" && -d "$real_d" ]]; then
      _emit_mask_dir_target "$real_d"
      if [[ "$HOME" != "$HOME_REAL" && "$real_d" == "$HOME_REAL"/* ]]; then
        _emit_mask_dir_target "${HOME}/${real_d#"$HOME_REAL"/}"
      fi
    fi
  fi
done

# 3. MASK sensitive credential/history/MCP files with /dev/null
declare -A _MASKED_FILES=()
for f in "${MASK_FILES[@]}"; do
  if (( RW_HOME )) && [[ "$f" != "$HOME/.config/"* && "$f" != "$HOME/.local/"* ]]; then
    if [[ -z "${_MASKED_FILES[$f]+x}" ]]; then
      _MASKED_FILES["$f"]=1
      ARGS+=(--ro-bind /dev/null "$f")
    fi
    real_f="$(realpath -e "$f" 2>/dev/null || true)"
    if [[ -n "$real_f" && -f "$real_f" && "$real_f" != "$f" ]]; then
      _emit_mask_file_target "$real_f"
      if [[ "$HOME" != "$HOME_REAL" && "$real_f" == "$HOME_REAL"/* ]]; then
        _emit_mask_file_target "${HOME}/${real_f#"$HOME_REAL"/}"
      fi
    fi
  elif [[ -L "$f" || -f "$f" ]]; then
    if [[ ! -L "$f" && -f "$f" ]]; then
      _emit_mask_file_target "$f"
    fi
    real_f="$(realpath -e "$f" 2>/dev/null || true)"
    if [[ -n "$real_f" && -f "$real_f" ]]; then
      _emit_mask_file_target "$real_f"
      if [[ "$HOME" != "$HOME_REAL" && "$real_f" == "$HOME_REAL"/* ]]; then
        _emit_mask_file_target "${HOME}/${real_f#"$HOME_REAL"/}"
      fi
    fi
  fi
done

if (( HARDENED_MALLOC )); then
  ARGS+=(--setenv GLIBC_TUNABLES "glibc.malloc.check=3:glibc.malloc.perturb=165")
  for _hm_lib in \
    /usr/local/lib/libhardened_malloc.so \
    /usr/lib/x86_64-linux-gnu/libhardened_malloc.so \
    /usr/lib/x86_64-linux-gnu/libhardened_malloc-light.so; do
    if [[ -f "$_hm_lib" && ! -L "$_hm_lib" ]]; then
      _hm_st="$(stat -c '%u %a' "$_hm_lib" 2>/dev/null || true)"
      if [[ "$_hm_st" == "0 644" || "$_hm_st" == "0 755" || "$_hm_st" == "0 444" || "$_hm_st" == "0 555" ]]; then
        ARGS+=(--setenv LD_PRELOAD "$_hm_lib")
        break
      fi
    fi
  done
fi

if (( NO_NET )); then
  ARGS+=(--unshare-net)
fi

if (( AI_MODE )) && [[ "${DOTFILES_SBX_NO_LIMIT:-0}" != "1" ]]; then
  _safe_run="${HOME}/.local/share/generic-standards/shared/safe-run.sh"
  if [[ -x "$_safe_run" && -z "${SAFE_RUN_ACTIVE:-}" ]]; then
    exec "$_safe_run" --mem "${DOTFILES_SBX_AI_MEM:-4G}" --timeout "${DOTFILES_SBX_AI_TIMEOUT:-3600}" -- bwrap "${ARGS[@]}" -- "$@"
  fi
fi

exec bwrap "${ARGS[@]}" -- "$@"

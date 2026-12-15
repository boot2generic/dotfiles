# ============================================================
# Zsh Configuration — Cyberpunk Neon
# Deployed to: ~/.zshrc
# Requires: oh-my-zsh, zsh-autosuggestions, zsh-syntax-highlighting,
#           starship, fzf
# ============================================================

# ── tmux auto-start ──────────────────────────────────────────
# Every new terminal lands inside tmux.  This sits ABOVE oh-my-zsh on
# purpose: `exec` replaces this shell before any plugins load, and the
# shell tmux then spawns pays the full init cost exactly once.
#
# Session policy: reattach to the first *detached* session if one
# exists (so closing a terminal window never strands work — the next
# terminal you open picks it right back up), otherwise start a fresh
# session.  A second terminal opened while the first is attached gets
# its own session rather than mirroring the same one across monitors.
#
# Guards, in order:
#   $TMUX / $NO_TMUX       — already inside tmux or explicitly opted out
#   $SSH_CONNECTION / $SSH_TTY — incoming SSH session (use your workstation's
#                            local tmux instead of nesting a remote tmux;
#                            opt in per-host via ~/.config/dotfiles-local/ssh-auto-tmux)
#   $TERM = tmux* / screen* — already inside an outer terminal multiplexer
#   -o interactive         — scripts and scp/rsync-style non-interactive shells
#   command -v             — machine without tmux still gets a plain shell
#   $TERM = linux          — raw console/TTY (recovery logins stay simple)
#   embedded IDE/editor    — vscode, nvim :term, emacs, JetBrains, Kate/Dolphin Konsole
if [[ -z "${TMUX:-}" ]] && [[ -z "${NO_TMUX:-}" ]] && [[ -z "${HERDR_ENV:-}" ]] \
   && { [[ -z "${SSH_CONNECTION:-}" && -z "${SSH_TTY:-}" ]] || [[ -f "$HOME/.config/dotfiles-local/ssh-auto-tmux" ]]; } \
   && [[ "${TERM:-}" != tmux* && "${TERM:-}" != screen* ]] \
   && [[ -o interactive ]] && [[ -t 0 && -t 1 ]] \
   && command -v tmux &>/dev/null \
   && [[ "${TERM:-}" != "linux" ]] \
   && [[ "${TERM_PROGRAM:-}" != "vscode" ]] \
   && [[ -z "${VSCODE_PID:-}" ]] \
   && [[ -z "${NVIM:-}" ]] \
   && [[ -z "${INSIDE_EMACS:-}" ]] \
   && [[ "${TERMINAL_EMULATOR:-}" != *JetBrains* ]] \
   && [[ -z "${KONSOLE_DBUS_SERVICE:-}" ]]; then
    _detached="$(tmux list-sessions -F $'#{session_name}\t#{session_attached}' 2>/dev/null \
                 | awk -F'\t' '$2 == 0 { print $1; exit }')"
    if [[ -n "$_detached" ]]; then
        exec tmux attach-session -t "$_detached"
    else
        exec tmux new-session
    fi
fi

# ── oh-my-zsh setup ──────────────────────────────────────────
export ZSH="$HOME/.oh-my-zsh"

# Theme is handled by Starship — OMZ theme is left blank
ZSH_THEME=""

# Plugins (cloned to ~/.oh-my-zsh/custom/plugins/ by install script)
plugins=(
    git
    sudo                      # double-Escape to prepend sudo
    colored-man-pages         # color man pages
    command-not-found         # suggest package when command missing
    docker
    fzf                       # fzf key bindings and completion
    zsh-autosuggestions       # fish-style inline suggestions
    zsh-syntax-highlighting   # real-time command syntax coloring
)

# Enable Oh-My-Zsh's built-in herdr plugin when available (returns immediately if herdr isn't installed).
[[ -f "$ZSH/plugins/herdr/herdr.plugin.zsh" ]] && plugins+=(herdr)

[[ -f "$ZSH/oh-my-zsh.sh" ]] && source "$ZSH/oh-my-zsh.sh"

# ── Cyberpunk styling for the interactive plugins ────────────
# zsh-autosuggestions: the ghosted inline suggestion.  Dim slate-blue so
# it's clearly "not yet typed" but still legible against #0d0d1a.
ZSH_AUTOSUGGEST_HIGHLIGHT_STYLE='fg=#5555aa'
# zsh-syntax-highlighting: real-time validation in the cyberpunk palette —
# a command turns green the instant it resolves to something runnable,
# unknown commands go red, strings yellow, paths underlined cyan.
typeset -gA ZSH_HIGHLIGHT_STYLES
ZSH_HIGHLIGHT_STYLES[default]='fg=#e2e2ff'
ZSH_HIGHLIGHT_STYLES[unknown-token]='fg=#ff0055,bold'
ZSH_HIGHLIGHT_STYLES[reserved-word]='fg=#ff00cc'
ZSH_HIGHLIGHT_STYLES[alias]='fg=#00ff41'
ZSH_HIGHLIGHT_STYLES[builtin]='fg=#00ff41'
ZSH_HIGHLIGHT_STYLES[function]='fg=#00ff41'
ZSH_HIGHLIGHT_STYLES[command]='fg=#00ff41'
ZSH_HIGHLIGHT_STYLES[precommand]='fg=#00ff41,underline'
ZSH_HIGHLIGHT_STYLES[commandseparator]='fg=#9900ff'
ZSH_HIGHLIGHT_STYLES[path]='fg=#00e5ff,underline'
ZSH_HIGHLIGHT_STYLES[globbing]='fg=#ffcc00'
ZSH_HIGHLIGHT_STYLES[single-quoted-argument]='fg=#ffcc00'
ZSH_HIGHLIGHT_STYLES[double-quoted-argument]='fg=#ffcc00'
ZSH_HIGHLIGHT_STYLES[redirection]='fg=#ff00cc'
ZSH_HIGHLIGHT_STYLES[comment]='fg=#5555aa,italic'

# ── Environment ──────────────────────────────────────────────
# Respect the host's configured locale instead of forcing LC_ALL (which
# breaks perl/python/man on hosts where en_US.UTF-8 isn't generated).
export LANG="${LANG:-en_US.UTF-8}"
export GPG_TTY="${TTY:-$(tty 2>/dev/null || true)}"

# Default editor: neovim
export EDITOR=nvim
export VISUAL=nvim
export MANPAGER="nvim +Man!"   # use nvim to render man pages

# XDG base dirs
export XDG_CONFIG_HOME="$HOME/.config"
export XDG_DATA_HOME="$HOME/.local/share"
export XDG_CACHE_HOME="$HOME/.cache"
export XDG_STATE_HOME="$HOME/.local/state"

# Deduplicate PATH automatically across re-sources (`reload`).
typeset -U path PATH

# Local binaries
export PATH="$HOME/.local/bin:$PATH"

# VPN split-tunnel shim dir.
[[ -d "$HOME/.local/bin/vpn-excluded" ]] && \
  export PATH="$HOME/.local/bin/vpn-excluded:$PATH"

# /usr/sbin for regular-user diagnostic tools (tlp-stat, iw, rfkill, …).
case ":$PATH:" in
  *":/usr/sbin:"*) ;;
  *) export PATH="$PATH:/usr/sbin" ;;
esac

# Sync Wayland/X11/SSH/DBus env from tmux into long-lived panes after a
# reattach or graphical re-login so clipboard & GUI helpers keep working.
if [[ -n "${TMUX:-}" ]]; then
    _sync_tmux_env() {
        local _line _k _v
        while IFS= read -r _line; do
            case "$_line" in
                WAYLAND_DISPLAY=*|DISPLAY=*|SSH_AUTH_SOCK=*|DBUS_SESSION_BUS_ADDRESS=*)
                    _k="${_line%%=*}"
                    _v="${_line#*=}"
                    export "${_k}=${_v}"
                    ;;
                -WAYLAND_DISPLAY|-DISPLAY|-SSH_AUTH_SOCK|-DBUS_SESSION_BUS_ADDRESS)
                    unset "${_line#-}"
                    ;;
            esac
        done < <(tmux show-environment 2>/dev/null)
    }
    autoload -Uz add-zsh-hook
    add-zsh-hook preexec _sync_tmux_env
fi

# ── History (strictly isolated per terminal window / tmux pane) ──
# oh-my-zsh's lib/history.zsh enables SHARE_HISTORY by default — explicitly
# turn it OFF here so no other terminal's history ever leaks into Up-arrow.
unsetopt SHARE_HISTORY
unsetopt INC_APPEND_HISTORY_TIME 2>/dev/null || true

HISTSIZE=50000
SAVEHIST=50000

# Give every tmux pane (and every standalone terminal window) its OWN
# dedicated HISTFILE under ~/.local/state/zsh/history/ (mode 0700/0600).
# Up-arrow ONLY walks commands entered in THIS window/pane.
# Safe commands are also mirrored into $GLOBAL_HISTFILE (~/.zsh_history)
# via zshaddhistory() so Ctrl-R can still search across all terminals.
GLOBAL_HISTFILE="$HOME/.zsh_history"
_zsh_hist_dir="${XDG_STATE_HOME:-$HOME/.local/state}/zsh/history"
mkdir -p -m 0700 "$_zsh_hist_dir" 2>/dev/null
chmod 0700 "$_zsh_hist_dir" 2>/dev/null || true

if [[ -n "${TMUX_PANE:-}" ]]; then
    _pane_id="pane-${TMUX_PANE#%}"
    _pane_id="${_pane_id//[^A-Za-z0-9_-]/_}"
    HISTFILE="${_zsh_hist_dir}/tmux-${_pane_id}.hist"
    unset _pane_id
else
    HISTFILE="${_zsh_hist_dir}/term-$$.hist"
fi
if [[ ! -f "$HISTFILE" ]]; then
    (umask 077; : > "$HISTFILE") 2>/dev/null
fi
chmod 0600 "$HISTFILE" 2>/dev/null || true
if [[ ! -f "$GLOBAL_HISTFILE" ]]; then
    (umask 077; : > "$GLOBAL_HISTFILE") 2>/dev/null
fi
chmod 0600 "$GLOBAL_HISTFILE" 2>/dev/null || true

# Prune stale per-terminal/per-pane histfiles untouched for >30 days (quiet).
find "$_zsh_hist_dir" -maxdepth 1 -type f -name '*.hist' -mtime +30 -delete 2>/dev/null || true
unset _zsh_hist_dir

setopt APPEND_HISTORY
setopt INC_APPEND_HISTORY      # flush THIS pane's commands to its own HISTFILE
setopt HIST_IGNORE_DUPS
setopt HIST_IGNORE_ALL_DUPS
setopt HIST_IGNORE_SPACE       # leading space keeps command out of history
setopt HIST_REDUCE_BLANKS
setopt EXTENDED_HISTORY        # save timestamp + duration

# SECURITY: case-insensitive secret filter via zshaddhistory().  Returning 1
# prevents the command from entering RAM history, the per-pane HISTFILE, OR
# GLOBAL_HISTFILE (~/.zsh_history).  Safe commands are mirrored to
# GLOBAL_HISTFILE for Ctrl-R cross-terminal search.
zshaddhistory() {
    emulate -L zsh
    local line="${1%$'\n'}"
    [[ -z "$line" ]] && return 1
    # Honour HIST_IGNORE_SPACE for GLOBAL_HISTFILE too.
    [[ "$line" == [[:space:]]* ]] && return 1
    local lower="${line:l}"
    if [[ "$lower" =~ '(password|passwd|secret|api[_-]?key|token|bearer[[:space:]]+|authorization:|aws_secret|private[_-]?key|mullvad[[:space:]]+account[[:space:]]+login|wg[[:space:]]+set[[:space:]].*private-key|gpg[[:space:]]+--pinentry-mode|ghp_[a-z0-9]{20,}|sk-[a-z0-9]{20,}|xox[baprs]-)' ]]; then
        return 1
    fi
    if [[ -n "${GLOBAL_HISTFILE:-}" ]]; then
        local _ts="${EPOCHSECONDS:-$(date +%s)}"
        (umask 077; printf ': %s:0;%s\n' "$_ts" "$line" >> "$GLOBAL_HISTFILE") 2>/dev/null
    fi
    return 0
}

# Tighten history-file permissions on shell start.
for _hist in \
    "$HISTFILE" \
    "$GLOBAL_HISTFILE" \
    "$HOME/.fzf_history" \
    "$HOME/.python_history" \
    "$HOME/.lesshst" \
    "$HOME/.sqlite_history" \
    "$HOME/.mysql_history" \
    "$HOME/.psql_history" \
    "$HOME/.gdb_history" \
    "$HOME/.lua_history"; do
    [[ -f "$_hist" ]] && chmod 600 "$_hist" 2>/dev/null
done
unset _hist

# ── Completion ───────────────────────────────────────────────
setopt AUTO_MENU               # show menu after second Tab
setopt COMPLETE_IN_WORD
setopt ALWAYS_TO_END

zstyle ':completion:*' menu select
zstyle ':completion:*' matcher-list 'm:{a-zA-Z}={A-Za-z}'  # case-insensitive
zstyle ':completion:*' list-colors "${(s.:.)LS_COLORS}"

# ── fzf ──────────────────────────────────────────────────────
[ -f ~/.fzf.zsh ] && source ~/.fzf.zsh

# Cyberpunk fzf color palette
export FZF_DEFAULT_OPTS="
  --color=bg+:#1a1a2e,bg:#0d0d1a,spinner:#00e5ff,hl:#00e5ff
  --color=fg:#e2e2ff,header:#00e5ff,info:#ff00cc,pointer:#00e5ff
  --color=marker:#00ff41,fg+:#e2e2ff,prompt:#00e5ff,hl+:#00ff41
  --color=border:#00e5ff
  --border=rounded
  --prompt='  '
  --pointer=' '
  --marker='● '
  --height=60%
  --layout=reverse
  --info=inline
"

# Use ripgrep for fzf default command if available, else fd, else find
if command -v rg &>/dev/null; then
    export FZF_DEFAULT_COMMAND='rg --files --hidden --glob "!.git"'
elif command -v fd &>/dev/null; then
    export FZF_DEFAULT_COMMAND='fd --type f --hidden --exclude .git'
fi

export FZF_CTRL_T_COMMAND="$FZF_DEFAULT_COMMAND"

# Ctrl-T (file picker): always show a syntax-highlighted file preview (or
# a dir listing).  Scoped to the file/dir widgets — deliberately NOT in
# FZF_DEFAULT_OPTS, so Ctrl-R history (where {} is a command, not a path)
# stays clean.  bat→batcat→cat / eza→ls fallbacks keep it portable.
_fzf_preview='if [ -d {} ]; then (eza -la --icons --color=always {} 2>/dev/null || ls -la {}); \
else (bat --style=numbers --color=always --line-range :300 {} 2>/dev/null \
      || batcat --style=numbers --color=always --line-range :300 {} 2>/dev/null \
      || cat {} 2>/dev/null); fi'
export FZF_CTRL_T_OPTS="--preview \"$_fzf_preview\" --preview-window=right:60%:wrap"
export FZF_ALT_C_OPTS="--preview 'eza --tree --icons --level=2 --color=always {} 2>/dev/null || ls -la {}'"

# ── Aliases ──────────────────────────────────────────────────
# Editor
alias vim='nvim'
alias vi='nvim'
alias v='nvim'

# ls — prefer eza (icons + git status + tree) when installed, falling
# back to GNU ls so the config is safe on a box without eza.
if command -v eza &>/dev/null; then
    alias ls='eza --icons --group-directories-first'
    alias ll='eza -lah --icons --git --group-directories-first'
    alias la='eza -a --icons --group-directories-first'
    alias l='eza -lh --icons --git --group-directories-first'
    alias lt='eza -lah --icons --git --sort=modified'   # sort by time
    alias tree='eza --tree --icons --level=3'
else
    alias ls='ls --color=auto'
    alias ll='ls -alFh'
    alias la='ls -A'
    alias l='ls -lh'
    alias lt='ls -alFht'          # sort by time
fi

# Navigation
alias ..='cd ..'
alias ...='cd ../..'
alias ....='cd ../../..'
alias ~='cd ~'

# grep
alias grep='grep --color=auto'
alias fgrep='fgrep --color=auto'
alias egrep='egrep --color=auto'

# Git shortcuts
alias g='git'
alias gs='git status'
alias ga='git add'
alias gc='git commit'
alias gp='git push'
alias gl='git log --oneline --graph --all'
alias gd='git diff'

# tmux
alias t='tmux'
alias ta='tmux attach -t'
alias tl='tmux list-sessions'
alias tn='tmux new-session -s'

# System
alias free='free -h'
alias top='btop'
alias ports='ss -tulpn'

# Security event log — the detailed companion to the conky HEALTH panel.
# One line per alert: a simple, lightly-coloured display of the log file
# (dim timestamp, coloured severity, bold check) with the full detail
# kept inline — nothing hidden, nothing exploded into tabbed blocks.
# `seclog`      → path + size + colourised recent alerts (one line each)
# `seclog -n N` → last N events   ·   `seclog --all` → every event (+rollover)
# `seclogf`     → same view, then live-follow new alerts as they land
# `seclog-raw`  → verbatim JSONL dump (pipe to jq/grep)
# (auto-targets the active log: Tier-2 /var/log/dotfiles/security.log when
#  hardened, else the Tier-1 ~/.local/state/dotfiles/security.log)
alias seclog='python3 -I -B -X pycache_prefix=/dev/null/no-pyc ~/.config/conky/seclog.py --tail'
alias seclogf='python3 -I -B -X pycache_prefix=/dev/null/no-pyc ~/.config/conky/seclog.py --follow'
alias seclog-raw='python3 -I -B -X pycache_prefix=/dev/null/no-pyc ~/.config/conky/seclog.py --raw'
# Clear/ack a drift alert after you've investigated it: re-baselines the
# named check (critfile|suid|ports|modules, default all) so the conky row
# goes green next cycle.  Logs a `user_ack` event; never deletes history.
alias seclog-clear='python3 -I -B -X pycache_prefix=/dev/null/no-pyc ~/.config/conky/seclog.py --clear'

# File integrity monitor — checks a set of watched files for any access;
# the conky "file integrity" row goes red + a security-log event fires
# (with the responsible process where it can be determined).
# `fim`        → list monitored files + their state
# `fim-reset`  → re-baseline after investigating an alert (overwrites the
#                files; identify the actor first — when hardened:
#                `sudo ausearch -k integrity`)
alias fim='python3 -I -B -X pycache_prefix=/dev/null/no-pyc ~/.config/conky/integrity.py --status'
alias fim-reset='python3 -I -B -X pycache_prefix=/dev/null/no-pyc ~/.config/conky/integrity.py --reset'

# ── bat (pretty cat with syntax highlighting) ─────────────────
# Debian ships bat as 'batcat'; ~/.local/bin/bat is symlinked by install script
if command -v bat &>/dev/null; then
    alias cat='bat --paging=never'
    alias catp='bat'               # paged version
elif command -v batcat &>/dev/null; then
    alias cat='batcat --paging=never'
    alias bat='batcat'
    alias catp='batcat'
fi

# ── grc (generic colouriser) ─────────────────────────────────
if command -v grc &>/dev/null; then
    alias netstat='grc netstat'
    alias ping='grc ping'
    alias traceroute='grc traceroute'
    alias ps='grc ps'
    alias df='grc df -h'
    alias du='grc du -h'
    alias ifconfig='grc ifconfig'
    alias ip='grc ip'
    alias dig='grc dig'
    alias lsblk='grc lsblk'
    alias lspci='grc lspci'
else
    alias df='df -h'
    alias du='du -h'
fi

# Interactive terminal security & traffic console (btop-style widget for SSH/tmux/i3)
sectop() {
    if [[ -x "$HOME/.local/bin/sectop" ]]; then
        "$HOME/.local/bin/sectop" "$@"
    elif [[ -f "$HOME/.config/conky/sectop.py" ]]; then
        python3 -I -B -X pycache_prefix=/dev/null/no-pyc "$HOME/.config/conky/sectop.py" "$@"
    else
        echo "sectop not deployed — run ./local_setup.sh deploy or ./scripts/install-shell.sh" >&2
        return 1
    fi
}
alias secpanel='sectop'

# Bubblewrap credential/persistence sandbox helpers
alias sbx='dotfiles-sandbox'
alias sbx-offline='dotfiles-sandbox --no-net'

# Reload shell config
alias reload='source ~/.zshrc'
alias zshconfig='nvim ~/.zshrc'

# ── Functions ────────────────────────────────────────────────

# mkcd: mkdir -p + cd in one step.  Takes a single path (which may be
# nested, e.g. `mkcd foo/bar/baz`).  The previous implementation used
# "$@" for both mkdir and cd, which silently broke when called with
# multiple args (cd takes exactly one positional argument).
mkcd() { mkdir -p "$1" && cd "$1"; }

# set-title: rename the terminal window's title bar (the strip i3 /
# your task switcher show at the top of the alacritty window).  Emits
# OSC 0/2 escape sequences that any compliant terminal (alacritty,
# kitty, gnome-terminal, xterm, …) honours; that title flows into
# i3's title bar.
#
#   set-title "Working on widget feature"   # sticky title
#   set-title                                # restore auto-titling
#
# Why NOT named `title`: oh-my-zsh defines its own `title` function
# in lib/termsupport.zsh and calls it from precmd/preexec hooks every
# time you press Enter — passing prompt-escape format strings like
# `%15<..<%~%<<` as arguments.  An override of `title` named the same
# would be invoked by those hooks too, and a naive `printf` body
# would set the title bar to the literal `%~` text.  Using a
# different name keeps OMZ's `title` intact and avoids that bug.
#
# We toggle `DISABLE_AUTO_TITLE` so OMZ's `precmd_functions` skip
# their auto-update — without that, the title we just set would be
# overwritten on the next prompt.  `set-title` (no args) unsets the
# flag and OMZ resumes managing the title (showing cwd / current
# command).
#
# `print -Pn` (vs `printf`) handles the escape sequences AND zsh
# prompt-escape expansion correctly.  OSC 0 + OSC 2 are sent for
# maximum terminal compatibility, plus the tmux variant if we're
# inside a tmux session (so the tmux status bar shows the new name).
set-title() {
    # Accept the title as either a single quoted argument or as
    # whitespace-separated words: `set-title widget feature` and
    # `set-title "widget feature"` both work.  $* joins all
    # positional args with the first IFS char (default space).
    local _title="$*"
    if [[ -z "$_title" ]]; then
        unset DISABLE_AUTO_TITLE
        echo "set-title: oh-my-zsh auto-title restored"
    else
        export DISABLE_AUTO_TITLE=true
        printf '\033]0;%s\007' "$_title"
        printf '\033]2;%s\007' "$_title"
        if [[ -n "${TMUX:-}" ]]; then
            printf '\033k%s\033\\' "$_title"
        fi
    fi
}

# Hotkey: Ctrl-X t — prefill `set-title ` on the command line, ready
# for you to type the new title and press Enter.
#
# Why this combo: Ctrl-X starts an "extended" chord in zsh's default
# emacs key map, and Ctrl-X t is unbound in stock zsh and oh-my-zsh.
# Avoided alternatives:
#   • Alt-T  → bound to `transpose-words` (swap adjacent words)
#   • Ctrl-T → fzf file picker
#   • Alt-C  → fzf cd-to-directory
# So Ctrl-X t doesn't collide with anything you're already using.
#
# How it works: we replace the editor buffer with `set-title ` and
# put the cursor at the end.  Anything you'd already typed at the
# prompt is lost — but Ctrl-X t isn't easy to hit by accident.
_zle-set-title-prefix() {
    BUFFER='set-title '
    CURSOR=${#BUFFER}
}
zle -N _zle-set-title-prefix
bindkey '^Xt' _zle-set-title-prefix

# Wayland-first clipboard helper (used by fcp and ad-hoc piping)
_clip_copy() {
    if [[ -n "${WAYLAND_DISPLAY:-}" ]] && command -v wl-copy &>/dev/null; then
        wl-copy
    elif command -v xclip &>/dev/null; then
        xclip -selection clipboard
    elif command -v xsel &>/dev/null; then
        xsel --clipboard --input
    else
        return 1
    fi
}

# ff: fzf-find a file and open in nvim (prefers rg/fd, safe `--` for leading `-`)
ff() {
    local target="${1:-.}" file
    if command -v rg &>/dev/null; then
        file=$(rg --files --hidden --glob '!.git' -- "$target" 2>/dev/null \
            | fzf --preview 'head -100 -- {}' --preview-window=right:60%:wrap --prompt='Open > ')
    elif command -v fd &>/dev/null; then
        file=$(fd --type f --hidden --exclude .git . "$target" 2>/dev/null \
            | fzf --preview 'head -100 -- {}' --preview-window=right:60%:wrap --prompt='Open > ')
    else
        file=$(find "$target" -type f 2>/dev/null \
            | fzf --preview 'head -100 -- {}' --preview-window=right:60%:wrap --prompt='Open > ')
    fi
    [[ -n "$file" ]] && nvim -- "$file"
}

# fcd: fzf-find a directory and cd into it
fcd() {
    local target="${1:-.}" dir
    if command -v fd &>/dev/null; then
        dir=$(fd --type d --hidden --exclude .git . "$target" 2>/dev/null | fzf --prompt='cd > ')
    elif command -v fdfind &>/dev/null; then
        dir=$(fdfind --type d --hidden --exclude .git . "$target" 2>/dev/null | fzf --prompt='cd > ')
    else
        dir=$(find "$target" -type d 2>/dev/null | fzf --prompt='cd > ')
    fi
    [[ -n "$dir" ]] && cd -- "$dir"
}

# fcp: fzf-find a file and copy its path to clipboard (Wayland-first)
fcp() {
    local target="${1:-.}" picked
    if command -v fd &>/dev/null; then
        picked=$(fd --hidden --exclude .git . "$target" 2>/dev/null | fzf --prompt='Copy path > ')
    elif command -v fdfind &>/dev/null; then
        picked=$(fdfind --hidden --exclude .git . "$target" 2>/dev/null | fzf --prompt='Copy path > ')
    else
        picked=$(find "$target" 2>/dev/null | fzf --prompt='Copy path > ')
    fi
    [[ -n "$picked" ]] && printf '%s' "$picked" | _clip_copy && printf 'Copied: %s\n' "$picked"
}

# ── Nix package manager (optional, opt-in) ───────────────────
# Sourced by /etc/profile.d/nix.sh after a multi-user `local_setup.sh
# install_nix` run.  Plain `apt`-only systems silently skip — none of
# this fires unless Nix is installed.  The hook chain:
#   • /etc/profile.d/nix.sh         → puts `nix`, `~/.nix-profile/bin`
#                                      on PATH for every login shell.
#   • direnv hook                   → makes `cd <project>` notice an
#                                      .envrc file in the dir.
#   • ~/.config/direnv/direnvrc     → sources nix-direnv's `use flake`
#                                      so `.envrc` containing `use flake`
#                                      auto-activates the project's
#                                      Nix dev shell on cd, and tears
#                                      it down on cd-out.  Cached
#                                      between invocations so it's fast.
# Starter flakes live in <repo>/templates/.  See README for the model.
if command -v direnv >/dev/null 2>&1; then
    eval "$(direnv hook zsh)"
fi

# ── Ctrl-r: search FULL on-disk history (not just this pane) ──
# Pairs with the INC_APPEND_HISTORY / no-SHARE_HISTORY policy at the
# top of this file.  Up-arrow walks only commands typed in THIS pane
# (in-memory history); Ctrl-r reads $HISTFILE directly so it sees
# every command from every pane / session ever — without polluting
# the in-memory history (so up-arrow stays per-pane).
#
# Defined AFTER `~/.fzf.zsh` (which would otherwise bind ^R to the
# default fzf-history-widget that reads in-memory history only).
history-fzf-disk-widget() {
    local selected
    # Search BOTH this pane's HISTFILE and GLOBAL_HISTFILE (~/.zsh_history)
    # without polluting this pane's in-memory Up-arrow history.
    selected="$(
        cat -- "${GLOBAL_HISTFILE:-$HOME/.zsh_history}" "$HISTFILE" 2>/dev/null \
          | sed -E 's/^: [0-9]+:[0-9]+;//' \
          | tac \
          | awk '!seen[$0]++' \
          | fzf --height=40% --layout=reverse --tiebreak=index \
                --query "$LBUFFER" --no-multi --exit-0 \
                --prompt='history (all panes)> '
    )"
    if [[ -n "$selected" ]]; then
        LBUFFER="$selected"
    fi
    zle reset-prompt
}
zle -N history-fzf-disk-widget
bindkey '^R' history-fzf-disk-widget

# ── Starship prompt ───────────────────────────────────────────
export STARSHIP_CONFIG="$HOME/.config/starship/starship.toml"
if command -v starship &>/dev/null; then
    eval "$(starship init zsh)"
fi

# ── Security posture banner ───────────────────────────────────
# One-line "am I hardened?" indicator at session start.  The narrow
# sudoers file is root-only, so this world-readable marker (written by
# `local_setup.sh harden`, removed by `unharden`) is how an unprivileged
# shell knows the mode.  Shown ONCE per login session — the flag lives in
# $XDG_RUNTIME_DIR, which logind wipes at logout — so new tabs stay quiet.
if [[ -o interactive ]]; then
    _dot_banner_flag="${XDG_RUNTIME_DIR:-$HOME/.cache}/dotfiles-banner-shown"
    if [[ ! -e "$_dot_banner_flag" ]]; then
        : > "$_dot_banner_flag" 2>/dev/null
        if [[ -r /etc/dotfiles-hardened ]]; then
            print -P "%F{green}✓ hardened%f %F{8}· narrow sudo · ufw · DoT · auditd — \`./local_setup.sh status\`%f"
        else
            print -P "%F{yellow}⚠ INSTALL MODE%f %F{8}— broad sudo, no firewall ·%f harden: %F{cyan}./local_setup.sh harden%f"
        fi
    fi
    unset _dot_banner_flag
    # Headless / SSH provenance boot auto-baseliner (once per kernel boot_id;
    # pure <2ms stat/read no-op on subsequent shells after this boot reconciled).
    if [[ -f "$HOME/.local/share/dotfiles/securitypanel/auto_baseline.py" \
          && -r /proc/sys/kernel/random/boot_id ]]; then
        _cur_boot_id="$(< /proc/sys/kernel/random/boot_id)"
        _seen_boot_id=""
        [[ -r "$HOME/.local/state/dotfiles/last-auto-baseline-boot-id" ]] \
            && _seen_boot_id="$(< "$HOME/.local/state/dotfiles/last-auto-baseline-boot-id")"
        if [[ "$_cur_boot_id" != "$_seen_boot_id" ]]; then
            ( python3 -I -B -X pycache_prefix=/dev/null/no-pyc "$HOME/.local/share/dotfiles/securitypanel/auto_baseline.py" --boot >/dev/null 2>&1 &! )
        fi
        unset _cur_boot_id _seen_boot_id
    fi
fi

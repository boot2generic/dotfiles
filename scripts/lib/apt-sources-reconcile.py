#!/usr/bin/python3 -I
"""apt-sources-reconcile.py — Idempotent APT source deduplication & non-free drop-in reconciler.

Prevents and heals `W: Target ... is configured multiple times` warnings from
APT 3.0+ by:
  1. Retiring redundant legacy `/etc/apt/sources.list.d/*.list` (and duplicate
     `extrepo_*.sources`) files whose `(type, host/path, suite, component)`
     targets are already covered by `/etc/apt/sources.list` or a valid-keyring
     deb822 `.sources` file.
  2. Deduplicating repeated entries/components inside remaining `.list` files
     under `/etc/apt/sources.list.d/` (never modifying `/etc/apt/sources.list`
     or `/etc/apt/sources.list.d/debian.sources`).
  3. Computing per-suite missing components among `contrib`, `non-free`, and
     `non-free-firmware` for `/etc/apt/sources.list.d/dotfiles-non-free.sources`,
     writing ONLY the missing components (or removing the drop-in completely if
     base sources already cover all required components).

Exit codes:
  0  — clean / reconciled (or in --check mode: no changes needed)
  10 — in --check mode: one or more changes are needed
  1  — operational / configuration error
"""
from __future__ import annotations

import argparse
import dataclasses
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

sys.dont_write_bytecode = True
sys.pycache_prefix = "/dev/null/no-pyc"
os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"

DROP_NAME = "dotfiles-non-free.sources"
NONFREE_COMPONENTS = ("contrib", "non-free", "non-free-firmware")
DEFAULT_KEYRING = "/usr/share/keyrings/debian-archive-keyring.gpg"
PREFERRED_LIST_NAMES = frozenset({
    "mullvad.list",
    "librewolf.list",
    "signal-desktop.list",
    "syncthing.list",
    "vscodium.list",
    "vscode.list",
})

_LIST_LINE_RE = re.compile(
    r"^(deb(?:-src)?)\s+(?:\[([^\]]*)\]\s+)?(\S+)\s+(\S+)(?:\s+(.*))?$"
)


@dataclasses.dataclass(frozen=True)
class SourceEntry:
    pkg_type: str
    uri: str
    norm_uri: str
    suite: str
    components: tuple[str, ...]
    signed_by: str
    keyring_ok: bool

    def targets(self) -> set[tuple[str, str, str, str]]:
        comps = self.components if self.components else ("",)
        return {(self.pkg_type, self.norm_uri, self.suite, c) for c in comps}


def _norm_uri_key(uri: str) -> str:
    raw = uri.strip()
    sp = urlsplit(raw)
    if sp.scheme.lower() in ("http", "https") and sp.netloc:
        path = sp.path.rstrip("/")
        return f"{sp.netloc.lower()}{path}"
    return raw.rstrip("/")


def _is_debian_archive_entry(uri: str, signed_by: str, norm_uri: str) -> bool:
    low_uri = uri.strip().lower()
    if low_uri.startswith(("cdrom:", "file:", "copy:")):
        return False
    if norm_uri in (
        "deb.debian.org/debian",
        "security.debian.org/debian-security",
        "deb.debian.org/debian-security",
    ):
        return True
    sp = urlsplit(uri.strip())
    host = (sp.hostname or "").lower()
    path = sp.path.rstrip("/")
    sb = signed_by.strip()
    if sb:
        return "debian-archive-keyring" in sb
    return host.endswith("debian.org") or path.endswith(("/debian", "/debian-security"))


def _keyring_exists(signed_by: str) -> bool:
    sb = signed_by.strip()
    if not sb:
        return True
    # Inline PGP public key block in deb822 Signed-By
    if "BEGIN PGP PUBLIC KEY BLOCK" in sb or "\n" in sb:
        return True
    # Comma- or space-separated list of paths/fingerprints
    tokens = [t.strip() for t in re.split(r"[\s,]+", sb) if t.strip()]
    path_tokens = [t for t in tokens if t.startswith("/")]
    if not path_tokens:
        return True
    return all(os.path.exists(p) for p in path_tokens)


def _strip_list_comment(line: str) -> str:
    in_brackets = False
    for idx, ch in enumerate(line):
        if ch == "[":
            in_brackets = True
        elif ch == "]":
            in_brackets = False
        elif ch == "#" and not in_brackets:
            return line[:idx]
    return line


def _parse_list_options(opt_str: str) -> dict[str, str]:
    opts: dict[str, str] = {}
    if not opt_str:
        return opts
    for tok in opt_str.split():
        if "=" in tok:
            k, v = tok.split("=", 1)
            opts[k.strip().lower()] = v.strip()
    return opts


def _parse_list_file(path: Path) -> list[SourceEntry]:
    entries: list[SourceEntry] = []
    if not path.is_file():
        return entries
    text = path.read_text(encoding="utf-8", errors="ignore")
    for raw in text.splitlines():
        cleaned = _strip_list_comment(raw).strip()
        if not cleaned:
            continue
        m = _LIST_LINE_RE.match(cleaned)
        if not m:
            continue
        pkg_type, opt_str, uri, suite, comp_str = m.groups()
        opts = _parse_list_options(opt_str or "")
        signed_by = opts.get("signed-by", "")
        comps = tuple(comp_str.split()) if comp_str else ()
        entries.append(
            SourceEntry(
                pkg_type=pkg_type,
                uri=uri,
                norm_uri=_norm_uri_key(uri),
                suite=suite,
                components=comps,
                signed_by=signed_by,
                keyring_ok=_keyring_exists(signed_by),
            )
        )
    return entries


def _parse_deb822_stanzas(text: str) -> list[dict[str, str]]:
    stanzas: list[dict[str, str]] = []
    cur: dict[str, str] = {}
    cur_key: str | None = None
    for raw in text.splitlines():
        if raw.lstrip().startswith("#"):
            continue
        if not raw.strip():
            if cur:
                stanzas.append(cur)
                cur = {}
                cur_key = None
            continue
        if raw[0] in (" ", "\t") and cur_key is not None:
            cur[cur_key] = cur[cur_key] + "\n" + raw.strip()
            continue
        if ":" in raw:
            k, v = raw.split(":", 1)
            cur_key = k.strip().lower()
            cur[cur_key] = v.strip()
    if cur:
        stanzas.append(cur)
    return stanzas


def _parse_sources_file(path: Path) -> list[SourceEntry]:
    entries: list[SourceEntry] = []
    if not path.is_file():
        return entries
    text = path.read_text(encoding="utf-8", errors="ignore")
    for stanza in _parse_deb822_stanzas(text):
        enabled = stanza.get("enabled", "yes").strip().lower()
        if enabled in ("no", "false", "0"):
            continue
        types = stanza.get("types", "").split()
        uris = stanza.get("uris", "").split()
        suites = stanza.get("suites", "").split()
        comps = tuple(stanza.get("components", "").split())
        signed_by = stanza.get("signed-by", "").strip()
        if not types or not uris or not suites:
            continue
        kr_ok = _keyring_exists(signed_by)
        for t in types:
            if t not in ("deb", "deb-src"):
                continue
            for u in uris:
                nu = _norm_uri_key(u)
                for s in suites:
                    entries.append(
                        SourceEntry(
                            pkg_type=t,
                            uri=u,
                            norm_uri=nu,
                            suite=s,
                            components=comps,
                            signed_by=signed_by,
                            keyring_ok=kr_ok,
                        )
                    )
    return entries


def _file_targets(entries: list[SourceEntry], require_keyring: bool = False) -> set[tuple[str, str, str, str]]:
    out: set[tuple[str, str, str, str]] = set()
    for e in entries:
        if require_keyring and not e.keyring_ok:
            continue
        out.update(e.targets())
    return out


def _dedupe_list_file_text(path: Path) -> str | None:
    """Return deduplicated text for a `.list` file if it has duplicate targets, else None."""
    orig = path.read_text(encoding="utf-8", errors="ignore")
    seen_targets: set[tuple[str, str, str, str]] = set()
    out_lines: list[str] = []
    changed = False

    for raw in orig.splitlines():
        cleaned = _strip_list_comment(raw).strip()
        if not cleaned:
            out_lines.append(raw)
            continue
        m = _LIST_LINE_RE.match(cleaned)
        if not m:
            out_lines.append(raw)
            continue
        pkg_type, opt_str, uri, suite, comp_str = m.groups()
        nu = _norm_uri_key(uri)
        if not comp_str:
            key = (pkg_type, nu, suite, "")
            if key in seen_targets:
                changed = True
                continue
            seen_targets.add(key)
            out_lines.append(raw)
            continue

        orig_comps = comp_str.split()
        kept_comps: list[str] = []
        for comp in orig_comps:
            key = (pkg_type, nu, suite, comp)
            if key in seen_targets:
                changed = True
                continue
            seen_targets.add(key)
            kept_comps.append(comp)

        if not kept_comps:
            changed = True
            continue
        if kept_comps != orig_comps:
            changed = True
            opt_part = f"[{opt_str}] " if opt_str else ""
            out_lines.append(f"{pkg_type} {opt_part}{uri} {suite} {' '.join(kept_comps)}")
        else:
            out_lines.append(raw)

    if not changed:
        return None
    return "\n".join(out_lines).rstrip("\n") + "\n"


def _detect_codename() -> str:
    os_rel = Path("/etc/os-release")
    if os_rel.is_file():
        for line in os_rel.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = line.strip()
            if line.startswith("VERSION_CODENAME="):
                return line.split("=", 1)[1].strip().strip('"').strip("'")
    return ""


def _render_nonfree_dropin(stanzas: list[tuple[str, list[str], tuple[str, ...]]]) -> str:
    lines = [
        "# Managed by local_setup.sh (enable_nonfree / apt-sources-reconcile.py).",
        "# Adds only missing contrib / non-free / non-free-firmware components so",
        "# /etc/apt/sources.list and /etc/apt/sources.list.d/debian.sources are",
        "# never modified or duplicated.  Remove this file to disable:",
        "#   sudo rm /etc/apt/sources.list.d/dotfiles-non-free.sources && sudo apt update",
    ]
    for idx, (uri, suites, comps) in enumerate(stanzas):
        if idx > 0:
            lines.append("")
        lines.extend([
            "Types: deb",
            f"URIs: {uri}",
            f"Suites: {' '.join(suites)}",
            f"Components: {' '.join(comps)}",
            f"Signed-By: {DEFAULT_KEYRING}",
        ])
    return "\n".join(lines) + "\n"


def _atomic_write_0644(dest: Path, content: str) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.parent / f".{dest.name}.tmp.{os.getpid()}"
    try:
        tmp.write_text(content, encoding="utf-8")
        os.chmod(tmp, 0o644)
        os.replace(tmp, dest)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def reconcile(
    etc_apt: Path,
    mode: str,
    codename: str,
    check_only: bool = False,
) -> tuple[bool, list[str]]:
    """Compute and optionally apply APT source reconciliation.

    Returns (changed, actions_descriptions).
    """
    actions: list[str] = []
    sources_list = etc_apt / "sources.list"
    parts_dir = etc_apt / "sources.list.d"
    drop_path = parts_dir / DROP_NAME

    base_entries = _parse_list_file(sources_list)
    base_targets = _file_targets(base_entries, require_keyring=False)

    sources_entries: dict[Path, list[SourceEntry]] = {}
    list_entries: dict[Path, list[SourceEntry]] = {}

    if parts_dir.is_dir():
        for p in sorted(parts_dir.iterdir()):
            if not p.is_file() or p.name.startswith("."):
                continue
            if p.name == DROP_NAME:
                continue
            if p.suffix == ".sources":
                sources_entries[p] = _parse_sources_file(p)
            elif p.suffix == ".list":
                list_entries[p] = _parse_list_file(p)

    # 1a. Retire extrepo_*.sources if another valid-keyring *.sources file covers all its targets.
    remove_files: list[Path] = []
    kept_sources: dict[Path, list[SourceEntry]] = dict(sources_entries)
    for sp in list(sources_entries.keys()):
        if not sp.name.startswith("extrepo_"):
            continue
        sp_targets = _file_targets(sources_entries[sp], require_keyring=False)
        if not sp_targets:
            continue
        other_valid_targets: set[tuple[str, str, str, str]] = set()
        for op, oentries in kept_sources.items():
            if op == sp:
                continue
            other_valid_targets.update(_file_targets(oentries, require_keyring=True))
        if sp_targets <= other_valid_targets:
            remove_files.append(sp)
            del kept_sources[sp]
            actions.append(f"remove redundant {sp} (covered by pinned .sources)")

    # 1b. Build authoritative targets from sources.list + kept valid-keyring *.sources.
    authoritative_targets = set(base_targets)
    for oentries in kept_sources.values():
        authoritative_targets.update(_file_targets(oentries, require_keyring=True))

    # Retire any sources.list.d/*.list whose non-empty targets are 100% covered.
    remaining_lists: list[Path] = []
    for lp, lentries in list_entries.items():
        ltargets = _file_targets(lentries, require_keyring=False)
        if ltargets and ltargets <= authoritative_targets:
            remove_files.append(lp)
            actions.append(f"remove duplicate legacy {lp} (covered by active .sources/sources.list)")
        else:
            remaining_lists.append(lp)

    # 1c. Deduplicate remaining sources.list.d/*.list against each other.
    remaining_lists.sort(
        key=lambda p: (
            -len(_file_targets(list_entries[p], require_keyring=False)),
            p.name not in PREFERRED_LIST_NAMES,
            p.name,
        )
    )
    seen_list_targets: set[tuple[str, str, str, str]] = set()
    kept_lists: list[Path] = []
    for lp in remaining_lists:
        ltargets = _file_targets(list_entries[lp], require_keyring=False)
        if ltargets and ltargets <= seen_list_targets:
            remove_files.append(lp)
            actions.append(f"remove duplicate {lp} (covered by another .list file)")
        else:
            seen_list_targets.update(ltargets)
            kept_lists.append(lp)

    # 1d. Deduplicate repeated lines/components within remaining sources.list.d/*.list files.
    rewrite_lists: dict[Path, str] = {}
    for lp in kept_lists:
        deduped = _dedupe_list_file_text(lp)
        if deduped is not None:
            rewrite_lists[lp] = deduped
            actions.append(f"deduplicate repeated entries inside {lp}")

    # 2. Reconcile dotfiles-non-free.sources against all non-drop-in active Debian archive sources.
    all_non_drop_entries: list[SourceEntry] = list(base_entries)
    for oentries in kept_sources.values():
        all_non_drop_entries.extend(oentries)
    for lp in kept_lists:
        all_non_drop_entries.extend(list_entries[lp])

    covered_by_suite: dict[str, set[str]] = {}
    sec_uses_deb_debian = False
    for e in all_non_drop_entries:
        if e.pkg_type != "deb":
            continue
        if not _is_debian_archive_entry(e.uri, e.signed_by, e.norm_uri):
            continue
        covered_by_suite.setdefault(e.suite, set()).update(e.components)
        if e.norm_uri == "deb.debian.org/debian-security":
            sec_uses_deb_debian = True

    sec_uri = (
        "https://deb.debian.org/debian-security"
        if sec_uses_deb_debian
        else "https://security.debian.org/debian-security"
    )
    main_uri = "https://deb.debian.org/debian"

    def _uri_for_suite(suite: str) -> str:
        return sec_uri if suite.endswith("-security") else main_uri

    wanted_by_suite: list[tuple[str, list[str]]] = []
    if mode == "ensure-nonfree":
        if not codename:
            raise RuntimeError("could not determine Debian codename for ensure-nonfree mode")
        suites = (
            [codename]
            if codename in ("sid", "unstable")
            else [codename, f"{codename}-updates", f"{codename}-security"]
        )
        for s in suites:
            wanted_by_suite.append((s, list(NONFREE_COMPONENTS)))
    elif mode == "dedupe-only":
        if drop_path.is_file():
            existing_drop = _parse_sources_file(drop_path)
            seen_suites: list[str] = []
            suite_comps: dict[str, list[str]] = {}
            for e in existing_drop:
                if e.pkg_type != "deb":
                    continue
                if e.suite not in suite_comps:
                    seen_suites.append(e.suite)
                    suite_comps[e.suite] = []
                for c in e.components:
                    if c not in suite_comps[e.suite]:
                        suite_comps[e.suite].append(c)
            for s in seen_suites:
                wanted_by_suite.append((s, suite_comps[s]))

    # Compute missing components per suite and group adjacent/matching (uri, missing_tuple).
    grouped_stanzas: list[tuple[str, list[str], tuple[str, ...]]] = []
    group_index: dict[tuple[str, tuple[str, ...]], int] = {}
    for suite, wanted in wanted_by_suite:
        covered = covered_by_suite.get(suite, set())
        missing = tuple(c for c in wanted if c not in covered)
        if not missing:
            continue
        uri = _uri_for_suite(suite)
        key = (uri, missing)
        if key in group_index:
            grouped_stanzas[group_index[key]][1].append(suite)
        else:
            group_index[key] = len(grouped_stanzas)
            grouped_stanzas.append((uri, [suite], missing))

    drop_action: str | None = None
    desired_drop_text: str | None = None
    if mode == "ensure-nonfree" or drop_path.is_file():
        if not grouped_stanzas:
            if drop_path.is_file():
                drop_action = "remove"
                actions.append(
                    f"remove redundant {drop_path} (all non-free components already configured)"
                )
        else:
            desired_drop_text = _render_nonfree_dropin(grouped_stanzas)
            current_text = (
                drop_path.read_text(encoding="utf-8", errors="ignore")
                if drop_path.is_file()
                else None
            )
            if current_text != desired_drop_text:
                drop_action = "write"
                verb = "update" if current_text is not None else "write"
                summary = "; ".join(
                    f"{','.join(s)}:[{','.join(c)}]" for _, s, c in grouped_stanzas
                )
                actions.append(f"{verb} {drop_path} ({summary})")

    changed = bool(actions)
    if check_only or not changed:
        return changed, actions

    for fp in remove_files:
        fp.unlink(missing_ok=True)
    for fp, text in rewrite_lists.items():
        _atomic_write_0644(fp, text)
    if drop_action == "remove":
        drop_path.unlink(missing_ok=True)
    elif drop_action == "write" and desired_drop_text is not None:
        _atomic_write_0644(drop_path, desired_drop_text)

    return changed, actions


def _assert_apt_zero_warnings(etc_apt: Path, label: str) -> None:
    lists_dir = etc_apt / "_lists"
    (lists_dir / "partial").mkdir(parents=True, exist_ok=True)
    sources_list = etc_apt / "sources.list"
    if not sources_list.exists():
        sources_list.write_text("", encoding="utf-8")
    parts_dir = etc_apt / "sources.list.d"
    parts_dir.mkdir(parents=True, exist_ok=True)
    r = subprocess.run(
        [
            "apt-get",
            "indextargets",
            "-o",
            f"Dir::Etc::sourcelist={sources_list}",
            "-o",
            f"Dir::Etc::sourceparts={parts_dir}",
            "-o",
            f"Dir::State::lists={lists_dir}",
        ],
        capture_output=True,
        timeout=30,
        text=True,
        check=False,
    )
    if r.returncode != 0 or r.stderr.strip():
        raise AssertionError(
            f"[{label}] apt-get indextargets failed or warned (rc={r.returncode}):\n{r.stderr}"
        )


def _run_selftest() -> int:
    # Scenario 1: Standard Debian 13 http:// sources.list (main non-free-firmware)
    # + stale overlapping dotfiles-non-free.sources -> rewritten to contrib non-free only.
    with tempfile.TemporaryDirectory(prefix="apt-reconcile-s1-") as td:
        ea = Path(td)
        (ea / "sources.list.d").mkdir()
        (ea / "sources.list").write_text(
            "deb http://deb.debian.org/debian/ trixie main non-free-firmware\n"
            "deb http://deb.debian.org/debian/ trixie-updates main non-free-firmware\n"
            "deb http://security.debian.org/debian-security trixie-security main non-free-firmware\n",
            encoding="utf-8",
        )
        (ea / "sources.list.d" / DROP_NAME).write_text(
            "Types: deb\nURIs: https://deb.debian.org/debian\n"
            "Suites: trixie trixie-updates\n"
            "Components: contrib non-free non-free-firmware\n"
            f"Signed-By: {DEFAULT_KEYRING}\n\n"
            "Types: deb\nURIs: https://security.debian.org/debian-security\n"
            "Suites: trixie-security\n"
            "Components: contrib non-free non-free-firmware\n"
            f"Signed-By: {DEFAULT_KEYRING}\n",
            encoding="utf-8",
        )
        dirty, _ = reconcile(ea, "ensure-nonfree", "trixie", check_only=True)
        assert dirty, "s1: expected dirty before reconcile"
        changed, _ = reconcile(ea, "ensure-nonfree", "trixie", check_only=False)
        assert changed, "s1: expected changes applied"
        txt = (ea / "sources.list.d" / DROP_NAME).read_text(encoding="utf-8")
        assert "Components: contrib non-free\n" in txt, f"s1: unexpected components:\n{txt}"
        assert "non-free-firmware" not in "\n".join(
            ln for ln in txt.splitlines() if not ln.startswith("#")
        ), "s1: non-free-firmware must not be duplicated"
        assert (ea / "sources.list.d" / DROP_NAME).stat().st_mode & 0o777 == 0o644
        _assert_apt_zero_warnings(ea, "s1")
        # Scenario 7a: check idempotency immediately after reconcile
        dirty2, _ = reconcile(ea, "ensure-nonfree", "trixie", check_only=True)
        assert not dirty2, "s1: expected clean after reconcile"
    print("  [PASS] 1/7 http:// sources.list + overlapping drop-in -> contrib non-free only (0 apt warnings)")

    # Scenario 2: https:// sources.list already has contrib non-free non-free-firmware
    # + stale dotfiles-non-free.sources -> drop-in deleted completely.
    with tempfile.TemporaryDirectory(prefix="apt-reconcile-s2-") as td:
        ea = Path(td)
        (ea / "sources.list.d").mkdir()
        (ea / "sources.list").write_text(
            "deb https://deb.debian.org/debian trixie main contrib non-free non-free-firmware\n"
            "deb https://deb.debian.org/debian trixie-updates main contrib non-free non-free-firmware\n"
            "deb https://security.debian.org/debian-security trixie-security main contrib non-free non-free-firmware\n",
            encoding="utf-8",
        )
        (ea / "sources.list.d" / DROP_NAME).write_text(
            "Types: deb\nURIs: https://deb.debian.org/debian\n"
            "Suites: trixie trixie-updates\n"
            "Components: contrib non-free non-free-firmware\n"
            f"Signed-By: {DEFAULT_KEYRING}\n",
            encoding="utf-8",
        )
        changed, _ = reconcile(ea, "ensure-nonfree", "trixie", check_only=False)
        assert changed, "s2: expected stale drop-in removal"
        assert not (ea / "sources.list.d" / DROP_NAME).exists(), "s2: drop-in should be removed"
        _assert_apt_zero_warnings(ea, "s2")
    print("  [PASS] 2/7 complete base sources + stale drop-in -> drop-in removed (0 apt warnings)")

    # Scenario 3: deb822 debian.sources with deb.debian.org/debian-security -> matching security host.
    with tempfile.TemporaryDirectory(prefix="apt-reconcile-s3-") as td:
        ea = Path(td)
        (ea / "sources.list.d").mkdir()
        (ea / "sources.list").write_text("", encoding="utf-8")
        (ea / "sources.list.d" / "debian.sources").write_text(
            "Types: deb deb-src\n"
            "URIs: http://deb.debian.org/debian\n"
            "Suites: trixie trixie-updates\n"
            "Components: main non-free-firmware\n"
            f"Signed-By: {DEFAULT_KEYRING}\n\n"
            "Types: deb deb-src\n"
            "URIs: http://deb.debian.org/debian-security\n"
            "Suites: trixie-security\n"
            "Components: main non-free-firmware\n"
            f"Signed-By: {DEFAULT_KEYRING}\n",
            encoding="utf-8",
        )
        changed, _ = reconcile(ea, "ensure-nonfree", "trixie", check_only=False)
        assert changed
        txt = (ea / "sources.list.d" / DROP_NAME).read_text(encoding="utf-8")
        assert "URIs: https://deb.debian.org/debian-security\n" in txt, f"s3: wrong security URI:\n{txt}"
        assert "Components: contrib non-free\n" in txt
        _assert_apt_zero_warnings(ea, "s3")
    print("  [PASS] 3/7 deb822 debian.sources (deb.debian.org/debian-security) -> matching host (0 apt warnings)")

    # Scenario 4: Asymmetric per-suite components -> split stanzas, omitted full suite.
    with tempfile.TemporaryDirectory(prefix="apt-reconcile-s4-") as td:
        ea = Path(td)
        (ea / "sources.list.d").mkdir()
        (ea / "sources.list").write_text(
            "deb http://deb.debian.org/debian trixie main contrib non-free-firmware\n"
            "deb http://deb.debian.org/debian trixie-updates main non-free-firmware\n"
            "deb http://security.debian.org/debian-security trixie-security main contrib non-free non-free-firmware\n",
            encoding="utf-8",
        )
        changed, _ = reconcile(ea, "ensure-nonfree", "trixie", check_only=False)
        assert changed
        txt = (ea / "sources.list.d" / DROP_NAME).read_text(encoding="utf-8")
        assert "Suites: trixie\nComponents: non-free\n" in txt, f"s4:\n{txt}"
        assert "Suites: trixie-updates\nComponents: contrib non-free\n" in txt, f"s4:\n{txt}"
        assert "trixie-security" not in txt, f"s4: trixie-security should be omitted:\n{txt}"
        _assert_apt_zero_warnings(ea, "s4")
    print("  [PASS] 4/7 asymmetric per-suite components -> split stanzas + full suite omitted (0 apt warnings)")

    # Scenario 5: Third-party duplicate .list + .sources, extrepo_*.sources, dup .list, in-file dupes.
    with tempfile.TemporaryDirectory(prefix="apt-reconcile-s5-") as td:
        ea = Path(td)
        parts = ea / "sources.list.d"
        parts.mkdir()
        fake_key = ea / "test-keyring.asc"
        fake_key.write_text("dummy", encoding="utf-8")
        (ea / "sources.list").write_text(
            "deb https://deb.debian.org/debian trixie main non-free-firmware\n",
            encoding="utf-8",
        )
        (parts / "mullvad.list").write_text(
            f"deb [signed-by={fake_key} arch=amd64] https://repository.mullvad.net/deb/stable trixie main\n",
            encoding="utf-8",
        )
        (parts / "mullvad.sources").write_text(
            "Types: deb\nURIs: https://repository.mullvad.net/deb/stable\n"
            f"Suites: trixie\nComponents: main\nArchitectures: amd64\nSigned-By: {fake_key}\n",
            encoding="utf-8",
        )
        (parts / "signal-xenial.list").write_text(
            f"deb [arch=amd64 signed-by={fake_key}] https://updates.signal.org/desktop/apt xenial main\n",
            encoding="utf-8",
        )
        (parts / "signal-desktop.sources").write_text(
            "Types: deb\nURIs: https://updates.signal.org/desktop/apt\n"
            f"Suites: xenial\nComponents: main\nArchitectures: amd64\nSigned-By: {fake_key}\n",
            encoding="utf-8",
        )
        (parts / "extrepo_librewolf.sources").write_text(
            "Types: deb\nURIs: https://repo.librewolf.net\n"
            f"Suites: librewolf\nComponents: main\nSigned-By: {fake_key}\n",
            encoding="utf-8",
        )
        (parts / "librewolf.sources").write_text(
            "Types: deb\nURIs: https://repo.librewolf.net\n"
            f"Suites: librewolf\nComponents: main\nArchitectures: amd64\nSigned-By: {fake_key}\n",
            encoding="utf-8",
        )
        (parts / "dup1.list").write_text(
            f"deb [signed-by={fake_key}] https://example.invalid/repo stable main main\n"
            f"deb [signed-by={fake_key}] https://example.invalid/repo stable main\n",
            encoding="utf-8",
        )
        (parts / "dup2.list").write_text(
            f"deb [signed-by={fake_key}] https://example.invalid/repo stable main\n",
            encoding="utf-8",
        )
        changed, _ = reconcile(ea, "dedupe-only", "trixie", check_only=False)
        assert changed
        assert not (parts / "mullvad.list").exists()
        assert (parts / "mullvad.sources").exists()
        assert not (parts / "signal-xenial.list").exists()
        assert (parts / "signal-desktop.sources").exists()
        assert not (parts / "extrepo_librewolf.sources").exists()
        assert (parts / "librewolf.sources").exists()
        assert not (parts / "dup2.list").exists()
        assert (parts / "dup1.list").exists()
        dup1_lines = [ln for ln in (parts / "dup1.list").read_text(encoding="utf-8").splitlines() if ln.strip()]
        assert len(dup1_lines) == 1 and dup1_lines[0].endswith("stable main"), f"s5 dup1: {dup1_lines}"
        _assert_apt_zero_warnings(ea, "s5")
    print("  [PASS] 5/7 duplicate .list/.sources, extrepo_*.sources, dup .list, & in-file dupes cleaned (0 apt warnings)")

    # Scenario 6: Broken .sources with missing Signed-By keyring preserves working .list (fail-safe).
    with tempfile.TemporaryDirectory(prefix="apt-reconcile-s6-") as td:
        ea = Path(td)
        parts = ea / "sources.list.d"
        parts.mkdir()
        good_key = ea / "good-key.asc"
        good_key.write_text("dummy", encoding="utf-8")
        (ea / "sources.list").write_text("", encoding="utf-8")
        (parts / "mullvad.list").write_text(
            f"deb [signed-by={good_key} arch=amd64] https://repository.mullvad.net/deb/stable trixie main\n",
            encoding="utf-8",
        )
        (parts / "mullvad.sources").write_text(
            "Types: deb\nURIs: https://repository.mullvad.net/deb/stable\n"
            "Suites: trixie\nComponents: main\nArchitectures: amd64\n"
            "Signed-By: /nonexistent/missing-mullvad-keyring.asc\n",
            encoding="utf-8",
        )
        changed, _ = reconcile(ea, "dedupe-only", "trixie", check_only=False)
        assert not changed, "s6: must not remove working .list when .sources keyring is missing"
        assert (parts / "mullvad.list").exists()
    print("  [PASS] 6/7 broken .sources (missing Signed-By keyring) preserves working .list")

    # Scenario 7: CLI --check exit codes (10 when dirty, 0 once reconciled) & dedupe-only on existing drop-in.
    with tempfile.TemporaryDirectory(prefix="apt-reconcile-s7-") as td:
        ea = Path(td)
        parts = ea / "sources.list.d"
        parts.mkdir()
        (ea / "sources.list").write_text(
            "deb http://deb.debian.org/debian trixie main non-free-firmware\n",
            encoding="utf-8",
        )
        (parts / DROP_NAME).write_text(
            "Types: deb\nURIs: https://deb.debian.org/debian\n"
            "Suites: trixie\nComponents: contrib non-free non-free-firmware\n"
            f"Signed-By: {DEFAULT_KEYRING}\n",
            encoding="utf-8",
        )
        self_path = str(Path(__file__).resolve())
        r1 = subprocess.run(
            ["/usr/bin/python3", "-I", "-B", "-X", "pycache_prefix=/dev/null/no-pyc",
             self_path, "--etc-apt", str(ea), "--codename", "trixie", "--mode", "dedupe-only", "--check"],
            capture_output=True, text=True, check=False, timeout=30,
        )
        assert r1.returncode == 10, f"s7: expected rc=10 when dirty, got {r1.returncode}"
        r2 = subprocess.run(
            ["/usr/bin/python3", "-I", "-B", "-X", "pycache_prefix=/dev/null/no-pyc",
             self_path, "--etc-apt", str(ea), "--codename", "trixie", "--mode", "dedupe-only"],
            capture_output=True, text=True, check=False, timeout=30,
        )
        assert r2.returncode == 0, f"s7: apply failed rc={r2.returncode}: {r2.stderr}"
        r3 = subprocess.run(
            ["/usr/bin/python3", "-I", "-B", "-X", "pycache_prefix=/dev/null/no-pyc",
             self_path, "--etc-apt", str(ea), "--codename", "trixie", "--mode", "dedupe-only", "--check"],
            capture_output=True, text=True, check=False, timeout=30,
        )
        assert r3.returncode == 0, f"s7: expected rc=0 when clean, got {r3.returncode}"
        _assert_apt_zero_warnings(ea, "s7")
    print("  [PASS] 7/7 CLI --check returns 10 when dirty and 0 after dedupe-only apply (0 apt warnings)")

    print("[PASS] apt-sources-reconcile.py selftest passed (7/7)!")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Reconcile and deduplicate APT source entries.")
    ap.add_argument("--etc-apt", default="/etc/apt", help="Path to apt config dir (default: /etc/apt)")
    ap.add_argument("--codename", default="", help="Debian release codename (default: /etc/os-release)")
    ap.add_argument(
        "--mode",
        choices=("ensure-nonfree", "dedupe-only"),
        default="dedupe-only",
        help="ensure-nonfree adds missing contrib/non-free/non-free-firmware; dedupe-only heals duplicates",
    )
    ap.add_argument(
        "--check",
        action="store_true",
        help="Read-only check: exit 0 if clean, 10 if changes are required",
    )
    ap.add_argument("--selftest", action="store_true", help="Run hermetic selftest suite with live apt-get indextargets")
    args = ap.parse_args(argv)

    if args.selftest:
        return _run_selftest()

    codename = args.codename.strip() or _detect_codename()
    try:
        changed, actions = reconcile(
            etc_apt=Path(args.etc_apt),
            mode=args.mode,
            codename=codename,
            check_only=args.check,
        )
    except Exception as exc:
        print(f"[!!] apt-sources-reconcile: {exc}", file=sys.stderr)
        return 1

    if args.check:
        for act in actions:
            print(f"[*] pending: {act}")
        return 10 if changed else 0

    for act in actions:
        print(f"[ok] {act}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

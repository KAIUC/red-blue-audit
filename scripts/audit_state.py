#!/usr/bin/env python3
"""Read-only deterministic state, baseline, slug & ledger checker for red-blue-audit.

Zero third-party dependencies, Python 3.9+ compatible.
Never modifies <TARGET_PROJECT> or <EXCHANGE_DIR>; outputs deterministic diagnostics only.

Subcommands:
  resolve-root  Resolve writable exchange root (RED_BLUE_AUDIT_ROOT -> default -> fallback chain)
  slug          Normalize project/task slug safely for Windows/POSIX directories
  baseline      Compute Git or non-Git SHA-256 baseline manifest (JSON)
  diff-baseline Compare current target project against saved baseline in 00-task.md or JSON
  status        Determine active round k, check overwrite risks, parse R2+ sign-off, or locate active dir
  ledger-check  Verify all R1 A-xx / B-xx IDs remain tracked in latest round / final-plan.md
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import stat
import subprocess
import sys
from typing import Any, Optional

DEFAULT_EXCHANGE_ROOT: Optional[pathlib.Path] = None
ENV_EXCHANGE_ROOT = "RED_BLUE_AUDIT_ROOT"
PRUNE_DIRS = frozenset({".git", "node_modules", "__pycache__", ".venv", ".mypy_cache", ".pytest_cache"})
MAX_BASELINE_FILES = 2000
MAX_WALK_DEPTH = 16

WINDOWS_RESERVED_NAMES = frozenset({
    "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
    # V1-12②: superscript-digit device names (COM¹..³ / LPT¹..³)
    "COM¹", "COM²", "COM³", "LPT¹", "LPT²", "LPT³",
})

BASELINE_BEGIN = "<!-- BASELINE_MANIFEST_BEGIN -->"
BASELINE_END = "<!-- BASELINE_MANIFEST_END -->"

ROUND_FILE_RE = re.compile(r"^r([1-9]\d*)-agent-([ab])\.md$", re.IGNORECASE)
# V1-01①: anchored whole-line sign-off match (trailing `$` + fullmatch); strips
# Markdown decorations first (rejects 全面达成一致尚待确认-style prefix acceptances).
SIGN_OFF_RE = re.compile(r"^全面达成一致(?:\s*[（(]\s*零剩余纷争\s*[）)])?$")
# V1-10①: pure-Python lead/trail strip character sets (no regex backtracking).
_SIGN_OFF_LEAD_CHARS = " \t#>*+-•"
_SIGN_OFF_TRAIL_CHARS = " \t#>*+-•。．，,、：:；;！!"
BLIND_PROOF_RE = re.compile(r"盲审自证")
DISPUTE_HEADER_RE = re.compile(r"仍有\s*\d+\s*项")
# V1-01②/V3-05: dispute detection split in two -- unambiguous disagreement
# words match anywhere with NO left boundary. V3-05: 存在分歧 is guarded by a
# single preceding-char lookbehind so the normal sign-off 不存在分歧 stays
# exempt, while the explicit double negatives 并非/不是不存在分歧 still count
# as objections; no NL classifier or negation dictionary is introduced.
DISPUTE_AGREE_WORDS_RE = re.compile(
    r"不同意|(?<![不无])存在分歧|不予签收|(?:并非|不是)不存在分歧"
)
# V2-01①/V3-01: protocol-keyword boundaries symmetrically cover CJK and ASCII
# round parentheses AND CJK square brackets on BOTH sides, so ID-wrapping
# brackets adjacent to the keyword are caught: `（A-01）源码反驳：需修正`,
# `(B-01)更优折中方案：精简`, `【A-01】源码反驳：需修正`, `B-01【更优折中方案】`.
_DISPUTE_BOUNDARY = r"[\s`：:|*[\]「」，。、；（()）【】]"
DISPUTE_PROTOCOL_RE = re.compile(
    r"(?:^|" + _DISPUTE_BOUNDARY + r")"
    r"(?:源码反驳|更优折中方案)(?:$|" + _DISPUTE_BOUNDARY + r")"
)
_DISPUTE_META_MARKERS = ("表态栏", "不得签出")
# V2-01②: complete rule-explanation contexts for the (tightened) meta exemption.
_RULE_META_CONTEXT_RE = re.compile(r"所有表态栏仅含|若正文表态栏出现")
HEADING_LINE_RE = re.compile(r"^#{1,6}\s*\S")
DIVIDER_LINE_RE = re.compile(r"^[-=*_~]{3,}\s*$")

ID_A_RE = re.compile(r"(?<![A-Za-z0-9_-])(A-\d{1,3})(?![A-Za-z0-9_-])")
ID_B_RE = re.compile(r"(?<![A-Za-z0-9_-])(B-?\d{1,3})(?![A-Za-z0-9_-])")
# V1-07③: history-side extraction variant -- a circled/superscript suffix
# (①-⑳ / ²³¹ / superscript runs) marks a sub-item citation (e.g. the design-phase
# cross-reference `A-07③` inside a round report), not a standalone ledger ID.
# The target/tracking corpus keeps the base mention pattern above, so `A-07①`
# in a final plan still counts as covering A-07.
_ID_TAIL_GUARD = r"[A-Za-z0-9_\-\u2460-\u24ff\u00b2\u00b3\u00b9\u2070-\u209c]"
ID_A_REF_RE = re.compile(r"(?<![A-Za-z0-9_-])(A-\d{1,3})(?!" + _ID_TAIL_GUARD + r")")
ID_B_REF_RE = re.compile(r"(?<![A-Za-z0-9_-])(B-?\d{1,3})(?!" + _ID_TAIL_GUARD + r")")
# F-14: tolerate task files written with or without backticks around the target path.
# The no-backtick branch captures the raw line tail; leading/trailing Markdown
# decorations (**, ：, :, whitespace, backtick) are stripped in _check_dir().
# V1-12①: an optional （只读）/(只读) modifier may sit between the field name and
# the separator (task files annotated "目标项目绝对路径（只读）：<path>").
TASK_TARGET_RE = re.compile(
    r"目标项目绝对路径(?:（只读）|\(只读\))?[^\r\n]*?`([^`\r\n]+)`"
    r"|目标项目绝对路径(?:（只读）|\(只读\))?([^\r\n]+)"
)
TASK_PATH_DECOR_STRIP = "*：: \t`"
VERIFY_SUBDIR_RE = re.compile(r"^verify-v[1-9]\d*$")


def sanitize_slug(raw: str, *, max_len: int = 24, fallback: str = "item") -> str:
    cleaned = re.sub(r'[<>:"/\\|?*()\x00-\x1f]+', " ", raw.strip())
    cleaned = re.sub(r"\s+", "-", cleaned).strip(".- ")
    if not cleaned:
        cleaned = fallback
    if len(cleaned) > max_len:
        cleaned = cleaned[:max_len].rstrip(".- ") or fallback
    # F-18: append -x right after the reserved stem (nul.txt -> nul-x.txt), keeping
    # the extension intact; truncate + trim again so the result stays idempotent and
    # the Windows reserved-name check stays False (idempotent).
    for _ in range(4):
        stem = cleaned.split(".", 1)[0].upper()
        if stem not in WINDOWS_RESERVED_NAMES:
            break
        before, sep, after = cleaned.partition(".")
        cleaned = f"{before}-x{sep}{after}"
        if len(cleaned) > max_len:
            cleaned = cleaned[:max_len].rstrip(".- ") or fallback
    return cleaned


def _is_windows() -> bool:
    """Platform gate isolated for testability (F-08); do not mutate os.name globally."""
    return os.name == "nt"


def _is_writable_dir(path: pathlib.Path) -> bool:
    try:
        if path.exists():
            return path.is_dir() and os.access(path, os.W_OK)
        parent = path.parent
        while not parent.exists() and parent != parent.parent:
            parent = parent.parent
        return parent.exists() and parent.is_dir() and os.access(parent, os.W_OK)
    except OSError:
        return False


def _is_within_root(path_resolved: pathlib.Path, root_resolved: pathlib.Path) -> bool:
    """True when path_resolved is root_resolved itself or lives inside it."""
    try:
        path_resolved.relative_to(root_resolved)
        return True
    except ValueError:
        return False


def _probe_git_toplevel(target: pathlib.Path) -> tuple[str, Optional[pathlib.Path], Optional[str]]:
    """V1-08①: three-state git probe.

    Returns ("git", top_path, None) when the target lives inside a repo,
    ("non-git", None, None) when git explicitly says it is not a repository,
    or ("error", None, reason) on timeout / execution failure / unknown exit
    code -- such failures must never masquerade as a confirmed non-git state.
    """
    try:
        proc = subprocess.run(
            ["git", "--no-optional-locks", "-C", str(target), "rev-parse", "--show-toplevel"],
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
            check=False,
        )
    except Exception as exc:
        return "error", None, exc.__class__.__name__
    out = (proc.stdout or "").strip()
    if proc.returncode == 0 and out:
        return "git", pathlib.Path(out), None
    if proc.returncode == 128:
        # V2-05①: only git's canonical "not a git repository" failure counts as
        # a confirmed non-git state; other 128s (dubious ownership, permission
        # denied, ...) are errors and must never masquerade as non-git.
        stderr_l = (proc.stderr or "").lower()
        if "not a git repository" in stderr_l:
            return "non-git", None, None
        return "error", None, "exit-128-nonrepo-mismatch"
    if proc.returncode == 0:
        return "error", None, "empty-toplevel-output"
    return "error", None, f"exit-{proc.returncode}"


def resolve_exchange_root(target: Optional[pathlib.Path] = None) -> tuple[pathlib.Path, str, list[str]]:
    warnings: list[str] = []
    resolved_target: Optional[pathlib.Path] = None
    git_top: Optional[pathlib.Path] = None
    probe_state: Optional[str] = None
    if target is not None:
        try:
            resolved_target = target.resolve()
        except OSError:
            resolved_target = None
        if resolved_target is not None:
            probe_state, probe_top, _probe_reason = _probe_git_toplevel(resolved_target)
            if probe_state == "git":
                git_top = probe_top
            elif probe_state == "error":
                # V1-08①: an unusable probe must not vouch for in-repo safety;
                # the git-parent fallback candidate is simply never considered.
                warnings.append("Git probe failed for target; in-repo candidate guard weakened.")

    def _candidate_ok(cand: pathlib.Path) -> bool:
        # F-08: reject candidates equal to or inside the target / git repo
        try:
            cand_resolved = cand.resolve()
        except OSError:
            return False
        for guard in (resolved_target, git_top):
            if guard is not None and _is_within_root(cand_resolved, guard):
                warnings.append(f"Candidate {cand} is inside target/git root; skipped.")
                return False
        return True

    env_val = os.environ.get(ENV_EXCHANGE_ROOT, "").strip()
    if env_val:
        env_path = pathlib.Path(env_val)
        if _is_writable_dir(env_path) and _candidate_ok(env_path):
            return env_path, f"env:{ENV_EXCHANGE_ROOT}", warnings
        warnings.append(f"{ENV_EXCHANGE_ROOT} is not usable ({env_path}); falling back.")

    # F-08: optional fixed Windows default root only applies on Windows when configured
    if DEFAULT_EXCHANGE_ROOT is not None and _is_windows() and _is_writable_dir(DEFAULT_EXCHANGE_ROOT) and _candidate_ok(DEFAULT_EXCHANGE_ROOT):
        return DEFAULT_EXCHANGE_ROOT, "default", warnings

    if resolved_target is not None:
        if git_top is not None:
            cand = git_top.parent / "audit-exchange"
            if _is_writable_dir(cand) and _candidate_ok(cand):
                return cand, "fallback:git-parent", warnings
        # V2-05②: when the git probe failed we cannot confirm the target lives
        # outside a repo, so the target-parent candidate is NOT trusted either.
        if probe_state != "error":
            cand2 = resolved_target.parent / "audit-exchange"
            if _is_writable_dir(cand2) and _candidate_ok(cand2):
                return cand2, "fallback:target-parent", warnings

    home_cand = pathlib.Path.home() / ".gemini" / "audit-exchange"
    if _is_writable_dir(home_cand) and _candidate_ok(home_cand):
        return home_cand, "fallback:home", warnings

    return home_cand, "unwritable-fallback", warnings + ["No writable exchange root found automatically."]


def _sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _parse_porcelain_z(raw: str) -> tuple[list[str], list[tuple[str, str]]]:
    """Parse ``git status --porcelain -uall -z`` output (F-04).

    Returns (status_lines, dirty_records). With -z each record is ``XY <path>\\0``;
    rename/copy records carry the destination path first and the original path as
    the next NUL field (``R  <new>\\0<old>\\0``). Human-readable status lines render
    renames as ``XY <old> -> <new>``; only the destination path is hashed.
    Each dirty record is ``(XY, rel_path)`` so callers can distinguish normal
    worktree deletions (``D``) from genuine read failures (V1-05②).
    """
    parts = raw.split("\0")
    if parts and parts[-1] == "":
        parts.pop()
    status_lines: list[str] = []
    dirty: list[tuple[str, str]] = []
    i = 0
    while i < len(parts):
        rec = parts[i]
        if len(rec) < 4:
            i += 1
            continue
        xy = rec[:2]
        path = rec[3:]
        if "R" in xy or "C" in xy:
            dest = path
            orig = parts[i + 1] if i + 1 < len(parts) else ""
            status_lines.append(f"{xy} {orig} -> {dest}")
            if dest:
                dirty.append((xy, dest))
            i += 2
        else:
            status_lines.append(f"{xy} {path}")
            dirty.append((xy, path))
            i += 1
    return status_lines, dirty


def compute_baseline(target: pathlib.Path) -> dict[str, Any]:
    target = target.resolve()
    probe_state, git_top, probe_reason = _probe_git_toplevel(target)
    if probe_state == "error":
        # V1-08①: probe timeout/execution failure must NOT masquerade as a
        # confirmed non-git baseline -- mark incomplete so diff-baseline exits 2.
        return {
            "mode": "non-git",
            "target": str(target),
            "file_count": 0,
            "truncated": False,
            "depth_truncated": False,
            "read_errors": [],
            "files": {},
            "incomplete": True,
            "errors": [f"git probe failed: {probe_reason}"],
        }
    if git_top is not None:
        git_errors: list[str] = []

        def _git(*args: str, strip: bool = True) -> str:
            try:
                p = subprocess.run(
                    ["git", "--no-optional-locks", "-C", str(target), *args],
                    capture_output=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=8,
                    check=False,
                )
            except Exception as exc:
                git_errors.append(f"git {' '.join(args)} failed: {exc.__class__.__name__}")
                return ""
            if p.returncode != 0:
                git_errors.append(f"git {' '.join(args)} exited {p.returncode}")
                return ""
            return p.stdout.strip() if strip else p.stdout.rstrip("\r\n")

        # F-04: NUL-separated porcelain with quotepath off & untracked-file expansion
        status_raw = ""
        try:
            p = subprocess.run(
                ["git", "--no-optional-locks", "-C", str(target), "-c", "core.quotepath=false",
                 "status", "--porcelain", "-uall", "-z"],
                capture_output=True,
                encoding="utf-8",
                errors="replace",
                timeout=8,
                check=False,
            )
            if p.returncode == 0:
                status_raw = p.stdout
            else:
                git_errors.append(f"git status --porcelain -uall -z exited {p.returncode}")
        except Exception as exc:
            git_errors.append(f"git status --porcelain -uall -z failed: {exc.__class__.__name__}")

        status_lines, dirty_records = _parse_porcelain_z(status_raw)

        git_top_resolved = git_top
        try:
            git_top_resolved = git_top.resolve()
        except OSError:
            pass
        dirty_hashes: dict[str, str] = {}
        for xy, rel in dirty_records:
            fp = git_top / rel
            # V1-05②/V2-07: only a FileNotFoundError under a `D` status is a
            # normal worktree deletion; PermissionError & co. and non-regular
            # files are always errors (incomplete=True).
            deleted = "D" in xy
            try:
                lst = os.lstat(fp)
            except FileNotFoundError:
                if deleted:
                    dirty_hashes[rel] = "<deleted>"
                    continue
                dirty_hashes[rel] = "<unreadable>"
                git_errors.append(f"dirty file lstat failed: {rel}")
                continue
            except OSError:
                dirty_hashes[rel] = "<unreadable>"
                git_errors.append(f"dirty file lstat failed: {rel}")
                continue
            if not stat.S_ISREG(lst.st_mode):
                # F-04: links/special files are never read out of bounds
                dirty_hashes[rel] = "<not-regular>"
                git_errors.append(f"dirty file not regular: {rel}")
                continue
            try:
                fp_resolved = fp.resolve()
            except OSError:
                dirty_hashes[rel] = "<unreadable>"
                git_errors.append(f"dirty file resolve failed: {rel}")
                continue
            if not _is_within_root(fp_resolved, git_top_resolved):
                dirty_hashes[rel] = "<outside-repo>"
                git_errors.append(f"dirty file outside repo: {rel}")
                continue
            try:
                dirty_hashes[rel] = _sha256_file(fp)
            except OSError:
                dirty_hashes[rel] = "<unreadable>"
                git_errors.append(f"dirty file hash failed: {rel}")
        return {
            "mode": "git",
            "target": str(target),
            "git_root": str(git_top),
            "branch": _git("rev-parse", "--abbrev-ref", "HEAD"),
            "head": _git("rev-parse", "--short", "HEAD"),
            "head_full": _git("rev-parse", "HEAD"),
            "status_porcelain": status_lines,
            "dirty_sha256": dirty_hashes,
            "incomplete": bool(git_errors),
            "errors": git_errors,
        }

    files_map: dict[str, dict[str, Any]] = {}
    truncated = False
    depth_truncated = False
    read_errors: list[str] = []
    visited: set[pathlib.Path] = {target}
    base_parts = len(target.parts)

    def _on_walk_error(exc: OSError) -> None:
        # V1-05①: never silently swallow sub-directory read denials
        bad = getattr(exc, "filename", None)
        if bad is not None:
            try:
                rel_e = pathlib.Path(bad).resolve().relative_to(target).as_posix()
            except (OSError, ValueError):
                rel_e = str(bad)
        else:
            rel_e = str(target)
        read_errors.append(f"{rel_e}: {exc.__class__.__name__}")

    for dirpath, dirnames, filenames in os.walk(
        target, topdown=True, followlinks=False, onerror=_on_walk_error
    ):
        cur = pathlib.Path(dirpath)
        depth = len(cur.parts) - base_parts
        if depth >= MAX_WALK_DEPTH:
            if dirnames:
                depth_truncated = True
            dirnames[:] = []
        else:
            kept: list[str] = []
            for d in sorted(dirnames):
                if d in PRUNE_DIRS:
                    continue
                sub = cur / d
                if sub.is_symlink():
                    continue
                try:
                    sr = sub.resolve()
                except OSError as exc:
                    # V1-05①: directory resolve() failures are recorded, not swallowed
                    try:
                        rel_d = sub.relative_to(target).as_posix()
                    except ValueError:
                        rel_d = str(sub)
                    read_errors.append(f"{rel_d}: resolve {exc.__class__.__name__}")
                    continue
                if sr in visited:
                    continue
                # F-06: block external junctions/symlinks escaping the target
                if not _is_within_root(sr, target):
                    continue
                visited.add(sr)
                kept.append(d)
            dirnames[:] = kept

        for fname in sorted(filenames):
            if len(files_map) >= MAX_BASELINE_FILES:
                truncated = True
                break
            fp = cur / fname
            if fp.is_symlink():
                continue
            rel = fp.relative_to(target).as_posix()
            try:
                lst = os.lstat(fp)
                if not stat.S_ISREG(lst.st_mode):
                    read_errors.append(f"{rel}: not a regular file")
                    continue
                files_map[rel] = {
                    "bytes": lst.st_size,
                    "sha256": _sha256_file(fp),
                }
            except OSError as exc:
                files_map[rel] = {"error": exc.__class__.__name__}
                read_errors.append(f"{rel}: {exc.__class__.__name__}")
        if truncated:
            break

    return {
        "mode": "non-git",
        "target": str(target),
        "file_count": len(files_map),
        "truncated": truncated,
        "depth_truncated": depth_truncated,
        "read_errors": read_errors,
        "files": files_map,
    }


def load_saved_baseline(source: pathlib.Path) -> dict[str, Any]:
    raw = source.read_text(encoding="utf-8-sig")
    if BASELINE_BEGIN in raw or BASELINE_END in raw:
        # F-07: markers must each appear exactly once, BEGIN before END
        if raw.count(BASELINE_BEGIN) != 1 or raw.count(BASELINE_END) != 1:
            raise ValueError("BASELINE_MANIFEST markers must appear exactly once each")
        if raw.index(BASELINE_BEGIN) >= raw.index(BASELINE_END):
            raise ValueError("BASELINE_MANIFEST_END must follow BASELINE_MANIFEST_BEGIN")
        body = raw.split(BASELINE_BEGIN, 1)[1].split(BASELINE_END, 1)[0].strip()
        if body.startswith("```"):
            lines = body.splitlines()
            body = "\n".join(lines[1:-1] if lines[-1].strip().startswith("```") else lines[1:])
        data = json.loads(body)
    else:
        data = json.loads(raw)

    # F-07: structural validation so malformed baselines raise ValueError (CLI exit 2)
    # instead of crashing later with AttributeError on [] / null fields.
    # V1-09: error messages never echo untrusted JSON field values (field names,
    # structural error types or counts only).
    if not isinstance(data, dict):
        raise ValueError("baseline root must be a JSON object")
    for flag in ("truncated", "depth_truncated", "incomplete"):
        if flag in data and not isinstance(data[flag], bool):
            raise ValueError(f"baseline field '{flag}' must be a bool")
    for list_field in ("read_errors", "errors"):
        if list_field in data and not isinstance(data[list_field], list):
            raise ValueError(f"baseline field '{list_field}' must be a list")
    mode = data.get("mode")
    if mode == "git":
        if not isinstance(data.get("status_porcelain"), list):
            raise ValueError("git baseline requires 'status_porcelain' to be a list")
        if not isinstance(data.get("dirty_sha256"), dict):
            raise ValueError("git baseline requires 'dirty_sha256' to be a dict")
        if not isinstance(data.get("git_root"), str):
            raise ValueError("git baseline requires 'git_root' to be a string")
    elif mode == "non-git":
        files = data.get("files")
        if not isinstance(files, dict):
            raise ValueError("non-git baseline requires 'files' to be a dict")
        # V1-05③: nested file entries must be objects (index-based message only)
        for idx, entry in enumerate(files.values()):
            if not isinstance(entry, dict):
                raise ValueError(f"baseline 'files' entry #{idx} must be an object")
    else:
        raise ValueError("unsupported baseline mode (expected 'git' or 'non-git')")
    return data


def diff_baselines(saved: dict[str, Any], current: dict[str, Any]) -> list[str]:
    drifts: list[str] = []
    if saved.get("mode") != current.get("mode"):
        drifts.append(f"mode changed: {saved.get('mode')} -> {current.get('mode')}")
        return drifts

    if saved.get("mode") == "git":
        if saved.get("head_full") != current.get("head_full"):
            drifts.append(f"HEAD changed: {saved.get('head')} -> {current.get('head')}")
        if saved.get("status_porcelain") != current.get("status_porcelain"):
            drifts.append("git status --porcelain changed")
        if saved.get("dirty_sha256") != current.get("dirty_sha256"):
            drifts.append("working tree dirty file hashes changed")
        return drifts

    old_files = saved.get("files", {})
    new_files = current.get("files", {})
    old_keys = set(old_files.keys())
    new_keys = set(new_files.keys())
    for k in sorted(new_keys - old_keys):
        drifts.append(f"ADDED: {k}")
    for k in sorted(old_keys - new_keys):
        drifts.append(f"REMOVED: {k}")
    for k in sorted(old_keys & new_keys):
        if old_files[k].get("sha256") != new_files[k].get("sha256"):
            drifts.append(f"MODIFIED: {k}")
    return drifts


def _normalize_path_key(p: str) -> str:
    return os.path.normcase(os.path.normpath(p.strip()))


def find_active_exchange_dirs(root: pathlib.Path, target_project: pathlib.Path) -> list[pathlib.Path]:
    if not root.is_dir():
        return []
    want = _normalize_path_key(str(target_project.resolve()))
    matches: list[tuple[float, pathlib.Path]] = []

    def _check_dir(candidate: pathlib.Path) -> None:
        # F-14: active when no final-plan.md yet but a 00-task.md pointing at target exists
        if (candidate / "final-plan.md").exists():
            return
        task_file = candidate / "00-task.md"
        if not task_file.is_file():
            return
        try:
            text = task_file.read_text(encoding="utf-8-sig", errors="replace")
        except OSError:
            return
        m = TASK_TARGET_RE.search(text)
        if not m:
            return
        found_raw = (m.group(1) if m.group(1) is not None else (m.group(2) or ""))
        # F-14: strip Markdown/colon decorations around the no-backtick capture
        found_raw = found_raw.strip().strip(TASK_PATH_DECOR_STRIP).strip()
        if not found_raw:
            return
        # F-14: symmetric resolve() of the extracted path before comparison
        try:
            found_resolved = str(pathlib.Path(found_raw).resolve())
        except OSError:
            found_resolved = found_raw
        if _normalize_path_key(found_resolved) == want:
            try:
                mt = candidate.stat().st_mtime
            except OSError:
                mt = 0.0
            matches.append((mt, candidate))

    for child in root.iterdir():
        if not child.is_dir():
            continue
        _check_dir(child)
        # F-14: also scan direct verify-v{V} re-verification subdirectories
        try:
            sub_children = sorted(child.iterdir())
        except OSError:
            continue
        for sub in sub_children:
            if sub.is_dir() and VERIFY_SUBDIR_RE.match(sub.name):
                _check_dir(sub)

    matches.sort(key=lambda x: x[0], reverse=True)
    return [item[1] for item in matches]


def _is_sign_off_line(line: str) -> bool:
    """V1-01①/V1-10①: whole-line exact sign-off match.

    Lead/trail Markdown decorations are stripped with pure str.lstrip/rstrip
    (no regex backtracking), then the anchored SIGN_OFF_RE must fullmatch.
    """
    stripped = line.lstrip(_SIGN_OFF_LEAD_CHARS).rstrip(_SIGN_OFF_TRAIL_CHARS).strip()
    return bool(SIGN_OFF_RE.fullmatch(stripped))


def _has_item_id(line: str) -> bool:
    """V1-01③: True when the line carries an explicit A-xx / B-xx item ID."""
    return bool(ID_A_RE.search(line) or ID_B_RE.search(line))


def _is_dispute_signal(line: str) -> bool:
    """V1-01②: dispute keyword present (disagreement words anywhere,
    protocol keywords with boundary)."""
    return bool(DISPUTE_AGREE_WORDS_RE.search(line) or DISPUTE_PROTOCOL_RE.search(line))


def _is_rule_meta_line(line: str) -> bool:
    """V2-01②: tightened rule-meta exemption. A line is exempted ONLY when it
    carries no disagreement word, no item ID, and a complete rule-explanation
    context (所有表态栏仅含 / 若正文表态栏出现 / 表态栏+不得签出 together).
    `表态栏：我不同意` therefore stays substantive."""
    if DISPUTE_AGREE_WORDS_RE.search(line):
        return False
    if _has_item_id(line):
        return False
    if _RULE_META_CONTEXT_RE.search(line):
        return True
    return "表态栏" in line and "不得签出" in line


def _format_gap_ranges(gaps: list[tuple[int, int]]) -> str:
    """V2-11: format (start, end) gap intervals as 'R2-R3, R5' -- output size is
    O(number of gaps), never O(maximum round number)."""
    parts: list[str] = []
    for start, end in gaps:
        parts.append(f"R{start}" if start == end else f"R{start}-R{end}")
    return ", ".join(parts)


def _normalize_b_id(raw: str) -> str:
    digits = raw.lstrip("Bb").lstrip("-")
    try:
        return f"B-{int(digits)}"
    except ValueError:
        return raw


def _norm_a_id(raw: str) -> str:
    """V1-07③: normalize A-01 / A-001 / A1 to canonical A-{int} form."""
    digits = raw.lstrip("Aa").lstrip("-")
    try:
        return f"A-{int(digits)}"
    except ValueError:
        return raw


def inspect_exchange_status(exchange_dir: pathlib.Path, expected_round: Optional[int] = None) -> dict[str, Any]:
    a_rounds: list[int] = []
    b_rounds: list[int] = []
    # V1-03②: canonical round -> agent -> path map (fullmatch-anchored pattern);
    # non-canonical files like random-agent-a.md never enter this map.
    round_paths: dict[int, dict[str, pathlib.Path]] = {}
    anomalies: list[str] = []
    if exchange_dir.is_dir():
        try:
            entries = sorted(exchange_dir.iterdir())
        except OSError as exc:
            # V2-03①: a listing failure is a hard anomaly -- never a silent empty dir
            anomalies.append(f"exchange_dir listing failed ({exc.__class__.__name__})")
            entries = []
        for p in entries:
            if not p.is_file():
                continue
            m = ROUND_FILE_RE.fullmatch(p.name)
            if not m:
                continue
            rnum = int(m.group(1))
            agent = m.group(2).lower()
            if agent == "a":
                a_rounds.append(rnum)
            else:
                b_rounds.append(rnum)
            round_paths.setdefault(rnum, {})[agent] = p

    n_a = max(a_rounds) if a_rounds else 0
    n_b = max(b_rounds) if b_rounds else 0
    k = max(n_a, n_b)
    has_final = (exchange_dir / "final-plan.md").is_file()
    has_task = (exchange_dir / "00-task.md").is_file()

    # V3-04: single read of a present final plan; empty/whitespace content is
    # an anomaly, while overwrite_guards["final_plan_exists"] stays True below.
    if has_final:
        try:
            _fp_text = (exchange_dir / "final-plan.md").read_text(encoding="utf-8-sig", errors="replace")
            if not _fp_text.strip():
                anomalies.append("final-plan.md is empty")
        except OSError:
            anomalies.append("final-plan.md unreadable")

    if not has_task:
        anomalies.append("Missing 00-task.md")
    if n_b > n_a:
        anomalies.append(f"Agent B round (R{n_b}) exceeds Agent A round (R{n_a}); missing r{n_b}-agent-a.md")
    elif n_a - n_b > 1:
        anomalies.append(f"Round gap detected: Agent A at R{n_a}, Agent B at R{n_b}")

    # V1-03①/V2-11: every round strictly before k must have BOTH agent reports.
    # Missing rounds are derived by stepping over the sorted intersection of
    # actually-present bilateral rounds -- O(M log M) time, O(M) space, zero
    # allocation proportional to the maximum round number k (r100000-safe).
    present_a = set(a_rounds)
    present_b = set(b_rounds)
    complete_before_k = sorted(n for n in (present_a & present_b) if 1 <= n < k)
    gaps: list[tuple[int, int]] = []
    prev = 1
    for n in complete_before_k:
        if n > prev:
            gaps.append((prev, n - 1))
        prev = n + 1
    if prev <= k - 1:
        gaps.append((prev, k - 1))
    if gaps:
        anomalies.append(
            f"Historical rounds {_format_gap_ranges(gaps)} missing agent reports "
            f"(every round below R{k} requires both r{{n}}-agent-a.md and r{{n}}-agent-b.md)"
        )

    # F-03④: empty/unreadable anomalies for every existing round file (<= k)
    # V2-03②: every successfully read text is cached for the B-id pool and the
    # R{k} analysis below -- no second read, no read-inconsistency window.
    round_texts: dict[tuple[int, str], str] = {}
    for n in sorted(round_paths):
        if n > k:
            continue
        for label in ("a", "b"):
            p = round_paths[n].get(label)
            if p is None:
                continue
            try:
                txt = p.read_text(encoding="utf-8-sig", errors="replace")
            except OSError:
                anomalies.append(f"R{n} agent-{label} report unreadable")
                continue
            if not txt.strip():
                anomalies.append(f"R{n} agent-{label} report is empty")
            round_texts[(n, label)] = txt

    # F-03⑤: optional expected-round coverage validation
    if expected_round is not None and expected_round != k:
        anomalies.append(f"Expected round R{expected_round} but current k={k}; round coverage mismatch")

    b_file = exchange_dir / f"r{k}-agent-b.md" if k > 0 else None
    next_a_file = exchange_dir / f"r{k + 1}-agent-a.md" if k > 0 else None
    overwrite_guards = {
        "current_b_exists": bool(b_file and b_file.is_file()),
        "next_a_exists": bool(next_a_file and next_a_file.is_file()),
        "final_plan_exists": has_final,
    }

    b_analysis: dict[str, Any] = {}
    recommendation = "WAIT_OR_INIT"
    if has_final:
        recommendation = "STAGE_3_OR_4_FINAL_PLAN_EXISTS"
    elif k > 0 and b_file is not None and b_file.is_file():
        # V2-03②: reuse the cached text from the empty-check loop (same content,
        # zero second read); unreadable/empty files are already recorded.
        b_text = round_texts.get((k, "b"), "")
        b_lines = b_text.split("\n")  # F-13: cache once, no repeated full-text splits
        non_empty_lines = [ln.strip() for ln in b_lines if ln.strip()]
        head3 = "\n".join(non_empty_lines[:3])
        if k == 1:
            b_analysis = {
                "round": 1,
                "has_blind_proof": bool(BLIND_PROOF_RE.search(head3)),
                "note": "R1 requires bilateral cross-examination (cannot auto-close via R2+ header rule).",
            }
            recommendation = "PROCEED_TO_R2_CROSS_EXAM"
        else:
            # F-03①: whole-line exact sign-off match within the first 3 non-empty lines
            has_consensus_hdr = any(_is_sign_off_line(ln) for ln in non_empty_lines[:3])
            has_dispute_hdr = bool(DISPUTE_HEADER_RE.search(head3))
            body_dispute_lines = [
                idx
                for idx, ln in enumerate(b_lines, start=1)
                if _is_dispute_signal(ln)
            ]
            # V2-01②: rule-meta exemption applies ONLY to lines with no
            # disagreement word, no item ID, and a complete rule-explanation
            # context; every other dispute line stays substantive.
            substantive_disputes = [
                ln_no
                for ln_no in body_dispute_lines
                if not _is_rule_meta_line(b_lines[ln_no - 1])
            ]
            # F-03③/V1-01④/V2-01③: substantive body beyond sign-off / headings /
            # dividers. Nested quote prefixes (`> > ## 结论`) are stripped with a
            # single-index O(N) advancement + one slice (no repeated lstrip).
            has_substantive_body = False
            for ln in b_lines:
                t = ln.strip()
                if not t:
                    continue
                i = 0
                while i < len(t) and (t[i] == ">" or t[i].isspace()):
                    i += 1
                t = t[i:]
                if not t:
                    continue
                if HEADING_LINE_RE.match(t) or DIVIDER_LINE_RE.match(t):
                    continue
                if _is_sign_off_line(ln):
                    continue
                has_substantive_body = True
                break
            # V1-03②/V2-03②: known B-id pool built ONLY from canonical A files with
            # round <= k and canonical B files from rounds strictly < k
            # (round_paths is fullmatch-anchored, so stray names cannot pollute).
            # Texts come from the round_texts cache -- no second read; unreadable
            # files were already recorded by the empty-check loop.
            a_hist_b_ids: set[str] = set()
            for n in sorted(round_paths):
                if n <= k and "a" in round_paths[n]:
                    pool_text = round_texts.get((n, "a"))
                    if pool_text is None:
                        continue
                    for raw_id in ID_B_RE.findall(pool_text):
                        a_hist_b_ids.add(_normalize_b_id(raw_id))
                if n < k and "b" in round_paths[n]:
                    pool_text = round_texts.get((n, "b"))
                    if pool_text is None:
                        continue
                    for raw_id in ID_B_RE.findall(pool_text):
                        a_hist_b_ids.add(_normalize_b_id(raw_id))
            b_body_b_ids = {_normalize_b_id(raw_id) for raw_id in ID_B_RE.findall(b_text)}
            new_b_ids = sorted(b_body_b_ids - a_hist_b_ids)

            b_analysis = {
                "round": k,
                "consensus_header_matched": has_consensus_hdr,
                "dispute_header_matched": has_dispute_hdr,
                "body_dispute_signal_lines": substantive_disputes,
                "has_substantive_body": has_substantive_body,
                "new_unfrozen_b_ids": new_b_ids,
            }
            if (
                has_consensus_hdr
                and not has_dispute_hdr
                and not substantive_disputes
                and has_substantive_body
                and not new_b_ids
            ):
                recommendation = "BRANCH_B_READY_FOR_FINAL_PLAN"
            else:
                recommendation = "BRANCH_A_CONTINUE_NEXT_ROUND"
    elif k > 0 and n_a > n_b:
        recommendation = f"WAITING_FOR_AGENT_B_R{n_a}"

    # F-03④: any anomaly blocks finalization unconditionally
    if anomalies:
        recommendation = "RESOLVE_ANOMALIES_FIRST"

    return {
        "exchange_dir": str(exchange_dir),
        "n_a": n_a,
        "n_b": n_b,
        "k": k,
        "overwrite_guards": overwrite_guards,
        "anomalies": anomalies,
        "b_analysis": b_analysis,
        "recommendation": recommendation,
    }


def check_ledger(exchange_dir: pathlib.Path) -> dict[str, Any]:
    read_errors: list[str] = []

    def _read_track(p: pathlib.Path) -> Optional[str]:
        """Read a report file; None on refusal (recorded in read_errors, V1-07②)."""
        try:
            return p.read_text(encoding="utf-8-sig", errors="replace")
        except OSError:
            read_errors.append(p.name)
            return None

    # F-02①: symmetric R1 existence & non-blank check; a valid zero-finding report
    # may legitimately contain zero IDs, but missing/blank files are recorded.
    missing_r1: list[str] = []
    r1_texts: dict[str, str] = {}
    for name in ("r1-agent-a.md", "r1-agent-b.md"):
        p = exchange_dir / name
        if not p.is_file():
            missing_r1.append(name)
            continue
        text = _read_track(p)
        if text is None or not text.strip():
            missing_r1.append(name)
            continue
        r1_texts[name] = text

    # V1-07③: raw IDs stay in the informational output; comparisons use the
    # canonical A-{int} / B-{int} normalized sets (tolerates B01 / B-001 / A-001).
    # History-side extraction uses the REF variants so circled-suffix sub-item
    # citations (e.g. `A-07③`) never become phantom ledger IDs.
    r1_a_raw = set(ID_A_REF_RE.findall(r1_texts.get("r1-agent-a.md", "")))
    r1_b_raw = set(ID_B_REF_RE.findall(r1_texts.get("r1-agent-b.md", "")))

    round_files: dict[int, dict[str, pathlib.Path]] = {}
    if exchange_dir.is_dir():
        try:
            entries = sorted(exchange_dir.iterdir())
        except OSError as exc:
            # V2-03①: a listing failure blocks ok via read_errors -- never a
            # silent empty directory that would fake a clean ledger.
            read_errors.append(f"iterdir: {exc.__class__.__name__}")
            entries = []
        for p in entries:
            if not p.is_file():
                continue
            m = ROUND_FILE_RE.fullmatch(p.name)
            if m:
                round_files.setdefault(int(m.group(1)), {})[m.group(2).lower()] = p

    final_plan = exchange_dir / "final-plan.md"
    has_final = final_plan.is_file()

    # V3-04: read a present final plan exactly once through the existing
    # read-error path; an empty/whitespace plan must never pass as a valid
    # ledger (ok=False, reason recorded) and is never substituted by the
    # historical R2+ A mapping. The same text is reused for coverage below.
    final_plan_text: Optional[str] = None
    final_plan_empty = False
    if has_final:
        final_plan_text = _read_track(final_plan)
        final_plan_empty = final_plan_text is not None and not final_plan_text.strip()

    # V1-07①: without final-plan.md the coverage target is ONLY the latest round's
    # A mapping, and only when that round is >= 2 with a valid non-blank A map.
    # Never fall back to R1 or older A mappings; a B reply never substitutes.
    target_file: Optional[pathlib.Path] = None
    if has_final:
        target_file = final_plan
    else:
        max_round = max(round_files) if round_files else 0
        if max_round >= 2:
            pa = round_files[max_round].get("a")
            if pa is not None:
                atext = _read_track(pa)
                if atext is not None and atext.strip():
                    target_file = pa

    # F-02②: historical IDs from R1 and every round strictly before the target
    historical_files: list[pathlib.Path] = []
    if target_file is not None:
        if has_final:
            for n in sorted(round_files):
                for agent in ("a", "b"):
                    if agent in round_files[n]:
                        historical_files.append(round_files[n][agent])
        else:
            m = ROUND_FILE_RE.fullmatch(target_file.name)
            target_round = int(m.group(1)) if m else 0
            for n in sorted(round_files):
                if n >= target_round:
                    continue
                for agent in ("a", "b"):
                    if agent in round_files[n]:
                        historical_files.append(round_files[n][agent])

    hist_a_ids: set[str] = set()
    hist_b_ids: set[str] = set()
    # V1-07③: normalized keys drive the set difference; the display maps keep
    # the first raw form seen in history (A-02 / B1) for the external output.
    a_display: dict[str, str] = {}
    b_display: dict[str, str] = {}
    for p in historical_files:
        text = _read_track(p)
        if text is None:
            continue
        for raw_id in ID_A_REF_RE.findall(text):
            norm = _norm_a_id(raw_id)
            hist_a_ids.add(norm)
            a_display.setdefault(norm, raw_id)
        for raw_id in ID_B_REF_RE.findall(text):
            norm = _normalize_b_id(raw_id)
            hist_b_ids.add(norm)
            b_display.setdefault(norm, raw_id)

    tracked_a_ids: set[str] = set()
    tracked_b_ids: set[str] = set()
    if target_file is not None:
        # V3-04: reuse the single final-plan read above; other targets read here.
        if has_final and final_plan_text is not None:
            tracked_corpus = final_plan_text
        else:
            tracked_corpus = _read_track(target_file) or ""
        for raw_id in ID_A_RE.findall(tracked_corpus):
            tracked_a_ids.add(_norm_a_id(raw_id))
        for raw_id in ID_B_RE.findall(tracked_corpus):
            tracked_b_ids.add(_normalize_b_id(raw_id))

    def _display_sorted(missing_norm: set[str], display: dict[str, str]) -> list[str]:
        def _key(norm: str) -> tuple[int, int]:
            try:
                return (0, int(norm.split("-", 1)[1]))
            except (IndexError, ValueError):
                return (1, 0)
        return [display.get(norm, norm) for norm in sorted(missing_norm, key=_key)]

    missing_a = _display_sorted(hist_a_ids - tracked_a_ids, a_display)
    missing_b = _display_sorted(hist_b_ids - tracked_b_ids, b_display)

    return {
        "exchange_dir": str(exchange_dir),
        "r1_a_ids": sorted(r1_a_raw),
        "r1_b_ids": sorted(r1_b_raw),
        "missing_r1": missing_r1,
        "target_file": target_file.name if target_file else None,
        "historical_files": [p.name for p in historical_files],
        "downstream_files": [target_file.name] if target_file else [],
        "missing_a_ids": missing_a,
        "missing_b_ids": missing_b,
        "read_errors": read_errors,
        # V3-04: explicit empty-final-plan reason; blocks ok even when every
        # ID set is empty (a zero-finding ledger still needs a non-empty plan).
        "empty_final_plan": final_plan_empty,
        "ok": bool(
            not missing_r1
            and target_file is not None
            and not missing_a
            and not missing_b
            and not read_errors
            and not final_plan_empty
        ),
    }


def main(argv: Optional[list[str]] = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass

    parser = argparse.ArgumentParser(description="Deterministic read-only state helper for red-blue-audit.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_root = sub.add_parser("resolve-root", help="Resolve writable exchange root directory.")
    p_root.add_argument("--target", type=pathlib.Path, default=None, help="Optional target project path.")

    p_slug = sub.add_parser("slug", help="Normalize project and task slugs safely.")
    p_slug.add_argument("project", help="Project name or slug.")
    p_slug.add_argument("task", help="Task description or slug.")

    p_base = sub.add_parser("baseline", help="Compute deterministic baseline fingerprint JSON.")
    p_base.add_argument("target", type=pathlib.Path, help="Target project directory.")

    p_diff = sub.add_parser("diff-baseline", help="Check target project for drift against 00-task.md/JSON.")
    p_diff.add_argument("target", type=pathlib.Path, help="Target project directory.")
    p_diff.add_argument("saved", type=pathlib.Path, help="Path to 00-task.md or saved baseline JSON.")

    p_stat = sub.add_parser("status", help="Inspect exchange dir round/sign-off status or find active dir.")
    p_stat.add_argument("exchange_dir", nargs="?", type=pathlib.Path, help="Exchange directory path.")
    p_stat.add_argument("--find-active", type=pathlib.Path, default=None, help="Find active dir matching target project.")
    p_stat.add_argument("--root", type=pathlib.Path, default=None, help="Override root when using --find-active.")
    p_stat.add_argument(
        "--expected-round",
        type=int,
        default=None,
        help="Optional expected current round k; mismatch is recorded as an anomaly (F-03⑤).",
    )

    p_led = sub.add_parser("ledger-check", help="Check that all R1 A-xx/B-xx IDs appear in downstream files.")
    p_led.add_argument("exchange_dir", type=pathlib.Path, help="Exchange directory path.")

    args = parser.parse_args(argv)

    if args.cmd == "resolve-root":
        root, source, warns = resolve_exchange_root(args.target)
        for w in warns:
            print(f"[WARN] {w}", file=sys.stderr)
        print(json.dumps({"root": str(root), "source": source, "warnings": warns}, ensure_ascii=False, indent=2))
        return 0 if source != "unwritable-fallback" else 2

    if args.cmd == "slug":
        ps = sanitize_slug(args.project, fallback="project")
        ts = sanitize_slug(args.task, fallback="audit")
        print(json.dumps({"project_slug": ps, "task_slug": ts, "combined": f"{ps}-{ts}"}, ensure_ascii=False))
        return 0

    if args.cmd == "baseline":
        if not args.target.is_dir():
            print(f"[ERROR] Target directory not found: {args.target}", file=sys.stderr)
            return 2
        data = compute_baseline(args.target)
        print(json.dumps(data, ensure_ascii=False, indent=2))
        return 0

    if args.cmd == "diff-baseline":
        if not args.target.is_dir() or not args.saved.is_file():
            print("[ERROR] Target directory or saved baseline file not found.", file=sys.stderr)
            return 2
        try:
            saved = load_saved_baseline(args.saved)
        except Exception as exc:
            # V1-09: report the exception type only; never echo untrusted content
            print(f"[ERROR] Unable to parse baseline from {args.saved} ({exc.__class__.__name__})", file=sys.stderr)
            return 2
        try:
            resolved_target = args.target.resolve()
        except OSError as exc:
            print(f"[ERROR] Unable to resolve target ({exc.__class__.__name__})", file=sys.stderr)
            return 2
        # F-07③: saved baseline must describe the same target project (and git root)
        # V1-09: mismatch diagnostics never echo untrusted saved-baseline values.
        saved_target = saved.get("target")
        if not isinstance(saved_target, str) or _normalize_path_key(saved_target) != _normalize_path_key(str(resolved_target)):
            print("[ERROR] Baseline target mismatch: saved baseline describes a different project.", file=sys.stderr)
            return 2
        current = compute_baseline(args.target)
        if saved.get("mode") == "git":
            saved_root = saved.get("git_root")
            cur_root = current.get("git_root")
            if isinstance(saved_root, str) and isinstance(cur_root, str) and _normalize_path_key(saved_root) != _normalize_path_key(cur_root):
                print("[ERROR] Baseline git_root mismatch: saved git_root differs from current.", file=sys.stderr)
                return 2

        # F-06③: any incomplete / truncated / read-error baseline -> exit 2
        # V1-09: diagnostics carry field names / structural types / counts only.
        incomplete_reasons: list[str] = []
        for label, data in (("saved", saved), ("current", current)):
            # V3-02: a non-empty top-level errors list blocks on BOTH sides even
            # when the incomplete flag is missing or explicitly False (symmetric
            # with the read_errors check below); the count is reported exactly
            # once (no double counting) and diff_baselines is never reached.
            errs = data.get("errors")
            if isinstance(errs, list) and errs:
                incomplete_reasons.append(f"{label}: {len(errs)} baseline error entry/entries recorded")
            elif data.get("incomplete"):
                incomplete_reasons.append(f"{label}: git command failed")
            if data.get("truncated"):
                incomplete_reasons.append(f"{label}: baseline truncated (> {MAX_BASELINE_FILES} files)")
            if data.get("depth_truncated"):
                incomplete_reasons.append(f"{label}: walk depth truncated")
            rerr = data.get("read_errors")
            if isinstance(rerr, list) and rerr:
                incomplete_reasons.append(f"{label}: {len(rerr)} read error(s) recorded")
            files = data.get("files")
            if isinstance(files, dict):
                n_file_err = sum(1 for finfo in files.values() if isinstance(finfo, dict) and "error" in finfo)
                if n_file_err:
                    incomplete_reasons.append(f"{label}: {n_file_err} file-level error entries")

        # V2-06: an incomplete baseline never gets drift-computed -- untrusted
        # file names / head values from the saved JSON stay out of stdout entirely.
        if incomplete_reasons:
            print(json.dumps({"drifted": None, "drifts": [], "incomplete": incomplete_reasons}, ensure_ascii=False, indent=2))
            return 2
        drifts = diff_baselines(saved, current)
        print(json.dumps({"drifted": bool(drifts), "drifts": drifts}, ensure_ascii=False, indent=2))
        return 1 if drifts else 0

    if args.cmd == "status":
        if args.find_active is not None:
            if args.root is not None:
                root = args.root
            else:
                root, root_source, _root_warns = resolve_exchange_root(args.find_active)
                if root_source == "unwritable-fallback":
                    # V1-08②: every candidate failed -- never scan the rejected path
                    print("[ERROR] No writable exchange root could be resolved; refusing to scan.", file=sys.stderr)
                    return 2
            active = find_active_exchange_dirs(root, args.find_active)
            print(json.dumps({"root": str(root), "active_dirs": [str(p) for p in active]}, ensure_ascii=False, indent=2))
            return 0 if active else 1
        if args.exchange_dir is None or not args.exchange_dir.is_dir():
            print("[ERROR] Provide an existing exchange_dir or --find-active <target>.", file=sys.stderr)
            return 2
        info = inspect_exchange_status(args.exchange_dir, expected_round=args.expected_round)
        print(json.dumps(info, ensure_ascii=False, indent=2))
        return 1 if info["anomalies"] else 0

    if args.cmd == "ledger-check":
        if not args.exchange_dir.is_dir():
            print(f"[ERROR] Exchange directory not found: {args.exchange_dir}", file=sys.stderr)
            return 2
        res = check_ledger(args.exchange_dir)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0 if res["ok"] else 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main())

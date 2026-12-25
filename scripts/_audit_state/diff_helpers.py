"""Pure-leaf helpers for Git subdir path partitioning, hunk-aligned diff clipping, and verify tier resolution."""

from __future__ import annotations

import pathlib
from typing import Any, Optional

from _audit_state.common import _is_within_root


def _is_rename_status(status: Any) -> bool:
    """Return True strictly for git rename statuses ('renamed', 'R', 'R100'), never copies or removals."""
    if not isinstance(status, str):
        return False
    low = status.strip().lower()
    if not low or low == "copied" or (low.startswith("c") and (len(low) == 1 or low[1:].isdigit())):
        return False
    return low == "renamed" or (low.startswith("r") and (len(low) == 1 or low[1:].isdigit()))


def partition_subdir_changed_files(
    raw_changed: list[dict[str, Any]],
    base_root: pathlib.Path,
    resolved_target: pathlib.Path,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Partition repo-root changed entries into (in_target_repo, in_target_rel, out_of_target)."""
    if resolved_target == base_root or not _is_within_root(resolved_target, base_root):
        copied = [dict(e) for e in raw_changed]
        return copied, [dict(e) for e in raw_changed], []

    in_target_repo: list[dict[str, Any]] = []
    target_rel: list[dict[str, Any]] = []
    out_of_target: list[dict[str, Any]] = []

    def _to_target_rel(repo_rel: Any) -> Optional[str]:
        if not isinstance(repo_rel, str) or not repo_rel.strip():
            return None
        cand = base_root.joinpath(*repo_rel.replace("\\", "/").split("/"))
        try:
            return cand.relative_to(resolved_target).as_posix()
        except ValueError:
            return None

    for entry in raw_changed:
        p_rel = _to_target_rel(entry.get("path"))
        old_rel = _to_target_rel(entry.get("old_path"))
        if p_rel is not None:
            in_target_repo.append(dict(entry))
            rel_entry = dict(entry)
            rel_entry["path"] = p_rel
            if "old_path" in rel_entry:
                if old_rel is not None:
                    rel_entry["old_path"] = old_rel
                else:
                    rel_entry["old_path_repo"] = rel_entry.pop("old_path")
            target_rel.append(rel_entry)
        elif old_rel is not None and _is_rename_status(entry.get("status")):
            # File moved out of target subdir into another repo directory:
            # record target-relative removal/move-out by old path while keeping out_of_target tracking.
            in_target_repo.append(dict(entry))
            rel_entry = dict(entry)
            rel_entry["path"] = old_rel
            rel_entry["status"] = "removed"
            rel_entry["moved_out_to"] = entry.get("path")
            rel_entry.pop("old_path", None)
            target_rel.append(rel_entry)
            out_of_target.append(dict(entry))
        else:
            out_of_target.append(dict(entry))

    return in_target_repo, target_rel, out_of_target


def _split_diff_sections(collected: str) -> list[tuple[str, list[str]]]:
    """Split unified diff into [(file_header, [hunk, ...]), ...] without cutting any hunk."""
    lines = collected.splitlines(keepends=True)
    sections: list[tuple[str, list[str]]] = []
    cur_header: list[str] = []
    cur_hunks: list[str] = []
    cur_hunk: list[str] = []
    in_hunk = False

    def _flush_hunk() -> None:
        nonlocal cur_hunk, in_hunk
        if cur_hunk:
            cur_hunks.append("".join(cur_hunk))
            cur_hunk = []
        in_hunk = False

    def _flush_section() -> None:
        nonlocal cur_header, cur_hunks
        _flush_hunk()
        if cur_header or cur_hunks:
            sections.append(("".join(cur_header), cur_hunks))
            cur_header = []
            cur_hunks = []

    for ln in lines:
        if ln.startswith("diff --git "):
            _flush_section()
            cur_header.append(ln)
            continue
        if ln.startswith("--- ") and not cur_header and not cur_hunks and not in_hunk:
            cur_header.append(ln)
            continue
        if ln.startswith("--- /dev/null") and (in_hunk or cur_hunks):
            _flush_section()
            cur_header.append(ln)
            continue
        if ln.startswith("@@ "):
            _flush_hunk()
            in_hunk = True
            cur_hunk.append(ln)
            continue
        if in_hunk:
            cur_hunk.append(ln)
        else:
            cur_header.append(ln)

    _flush_section()
    return sections


def truncate_diff_by_hunk(collected: str, limit: int = 16000) -> tuple[str, bool]:
    """Clip unified diff strictly on complete hunk boundaries; returns (text, truncated)."""
    if len(collected) <= limit:
        return collected, False
    out_parts: list[str] = []
    total = 0
    for header, hunks in _split_diff_sections(collected):
        if not hunks:
            if header and total + len(header) <= limit:
                out_parts.append(header)
                total += len(header)
            else:
                return "".join(out_parts), True
            continue
        header_emitted = False
        for hunk in hunks:
            piece = ("" if header_emitted else header) + hunk
            if total + len(piece) > limit:
                return "".join(out_parts), True
            out_parts.append(piece)
            total += len(piece)
            header_emitted = True
    return "".join(out_parts), True


def resolve_verify_plan_review_tier(
    base_tier: str,
    advice: Optional[dict[str, Any]],
    diff_complete: bool,
) -> str:
    """Resolve verify 00-task.md review_tier without letting diff_complete=false pollute regular tasks to heavy."""
    if base_tier == "heavy":
        return "heavy"
    if not isinstance(advice, dict):
        return base_tier
    sigs = advice.get("signals") if isinstance(advice.get("signals"), dict) else {}
    content_tier = sigs.get("content_review_tier")
    if isinstance(content_tier, str) and content_tier:
        return "heavy" if content_tier == "heavy" else base_tier
    rec = advice.get("recommended") if isinstance(advice.get("recommended"), dict) else {}
    if diff_complete and rec.get("review_tier") == "heavy":
        return "heavy"
    return base_tier


def parse_numstat_z(raw: str) -> tuple[int, int, bool]:
    """Parse ``git diff --numstat -z`` output (renames/deletes/binary compatible)."""
    added, deleted, complete = 0, 0, True
    parts = raw.split("\0")
    if parts and parts[-1] == "":
        parts.pop()
    i = 0
    while i < len(parts):
        fields = parts[i].split("\t")
        if len(fields) < 2:
            complete = False
            i += 1
            continue
        a_s, d_s = fields[0], fields[1]
        if a_s == "-" or d_s == "-":
            a_val, d_val = 0, 0
        else:
            try:
                a_val, d_val = int(a_s), int(d_s)
            except ValueError:
                a_val, d_val, complete = 0, 0, False
        added += a_val
        deleted += d_val
        i += 1 if (len(fields) >= 3 and fields[2] != "") else 3
    return added, deleted, complete


def parse_merged_numstat_unified(out: str) -> tuple[int, int, bool, Optional[str]]:
    if not out:
        return 0, 0, True, ""
    pos = out.find("\ndiff --git ")
    num_block, uni_txt = (out[:pos], out[pos + 1:]) if pos >= 0 else (("", out) if out.startswith("diff --git ") else (out, ""))
    added, deleted, ok_parse = 0, 0, bool(num_block.strip())
    for ln in num_block.splitlines():
        if not ln.strip():
            continue
        parts = ln.split("\t", 2)
        if len(parts) < 3:
            ok_parse = False
            break
        if parts[0] != "-" and parts[1] != "-":
            try:
                added += int(parts[0])
                deleted += int(parts[1])
            except ValueError:
                ok_parse = False
                break
    return (added, deleted, True, uni_txt) if ok_parse else (0, 0, False, None)

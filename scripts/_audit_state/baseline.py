"""Target workspace baseline snapshot, diffing, changed files, and init-info CLI."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import stat
import subprocess
import sys
from typing import Any, Optional

from _audit_state.common import (
    _git_c_locale_env, _is_within_root, _is_writable_dir, _probe_git_toplevel,
    _resolve_whitelist_scan_paths, _summarize_whitelist_files, _write_json_exclusive_atomic,
    resolve_exchange_root, sanitize_slug,
)
from _audit_state.baseline_helpers import (
    inspect_git_submodules,
    parse_git_name_status_z as _parse_git_name_status_z,
    parse_porcelain_display_lines as _parse_porcelain_display_lines,
    parse_porcelain_z as _parse_porcelain_z,
    sha256_file as _sha256_file,
    submodule_dirty_token,
    symlink_entry_digest,
)

PRUNE_DIRS = frozenset({".git", "node_modules", "__pycache__", ".venv", ".mypy_cache", ".pytest_cache"})
MAX_BASELINE_FILES = 2000
MAX_WALK_DEPTH = 16


def baseline_incomplete_reasons(data: dict[str, Any], label: str = "") -> list[str]:
    """F-10: single source of truth for baseline completeness / diff-usability."""
    prefix = f"{label}: " if label else ""
    reasons: list[str] = []
    errs = data.get("errors")
    if isinstance(errs, list) and errs:
        reasons.append(f"{prefix}{len(errs)} baseline error entry/entries recorded")
    elif data.get("incomplete"):
        reasons.append(f"{prefix}git command failed")
    if data.get("truncated"):
        reasons.append(f"{prefix}baseline truncated (> {MAX_BASELINE_FILES} files)")
    if data.get("depth_truncated"):
        reasons.append(f"{prefix}walk depth truncated")
    rerr = data.get("read_errors")
    if isinstance(rerr, list) and rerr:
        reasons.append(f"{prefix}{len(rerr)} read error(s) recorded")
    files = data.get("files")
    if isinstance(files, dict):
        n_file_err = sum(1 for finfo in files.values() if isinstance(finfo, dict) and "error" in finfo)
        if n_file_err:
            reasons.append(f"{prefix}{n_file_err} file-level error entries")
    subs = data.get("submodules")
    if isinstance(subs, dict):
        for sm_rel, sm_info in sorted(subs.items()):
            if isinstance(sm_info, dict) and sm_info.get("incomplete"):
                sm_rs = sm_info.get("incomplete_reasons")
                detail = "; ".join(str(r) for r in sm_rs) if isinstance(sm_rs, list) and sm_rs else "inspection failed"
                reasons.append(f"{prefix}submodule {sm_rel} incomplete ({detail})")
    return reasons


def _compute_manifest_sha256(data: dict[str, Any]) -> str:
    """Compute a deterministic overall digest for compact baseline summaries (F-01)."""
    mode = data.get("mode")
    if mode == "git":
        payload = {
            "mode": "git",
            "git_root": data.get("git_root", ""),
            "head_full": data.get("head_full", ""),
            "status_porcelain": data.get("status_porcelain", []),
            "dirty_sha256": data.get("dirty_sha256", {}),
        }
        if data.get("submodules"):
            payload["submodules"] = data["submodules"]
    else:
        payload = {
            "mode": mode,
            "files": data.get("files", {}),
        }
    raw = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def summarize_baseline(data: dict[str, Any]) -> dict[str, Any]:
    """F-01: compact model-facing baseline summary without large file/hash maps."""
    reasons = baseline_incomplete_reasons(data)
    summary: dict[str, Any] = {
        "mode": data.get("mode"),
        "target": data.get("target"),
        "manifest_sha256": data.get("manifest_sha256") or _compute_manifest_sha256(data),
        "usable_for_diff": not bool(reasons),
        "incomplete_reasons": reasons,
    }
    if data.get("mode") == "git":
        summary["branch"] = data.get("branch", "")
        summary["head"] = data.get("head", "")
        summary["dirty_count"] = len(data.get("status_porcelain") or [])
    else:
        summary["file_count"] = data.get("file_count", len(data.get("files") or {}))
        summary["truncated"] = bool(data.get("truncated", False))
        summary["depth_truncated"] = bool(data.get("depth_truncated", False))
    return summary


def _is_hex40(s: str) -> bool:
    return len(s) == 40 and all(c in "0123456789abcdefABCDEF" for c in s)


def _read_local_git_head(target: pathlib.Path) -> Optional[tuple[str, Optional[pathlib.Path], str, str]]:
    """Fast pure-local .git/HEAD resolver returning (state, git_top, head_full, branch) or None to fallback."""
    if os.environ.get("GIT_DIR") or os.environ.get("GIT_WORK_TREE"):
        return None
    cur = target
    while True:
        dot = cur / ".git"
        if dot.exists():
            if dot.is_symlink() or not dot.is_dir():
                return None
            head_f = dot / "HEAD"
            if head_f.is_symlink() or not head_f.is_file():
                return None
            try:
                raw = head_f.read_bytes()[:512].decode("utf-8", errors="strict").strip()
            except (OSError, UnicodeDecodeError):
                return None
            if raw.startswith("ref: "):
                ref = raw[5:].strip()
                if not ref.startswith("refs/heads/") or ".." in ref or "\\" in ref:
                    return None
                ref_f = dot.joinpath(*ref.split("/"))
                if ref_f.is_symlink() or not ref_f.is_file():
                    return None
                try:
                    sha = ref_f.read_bytes()[:128].decode("utf-8", errors="strict").strip()
                except (OSError, UnicodeDecodeError):
                    return None
                return ("git", cur, sha, ref[len("refs/heads/"):]) if _is_hex40(sha) else None
            return ("git", cur, raw, "HEAD") if _is_hex40(raw) else None
        if cur.parent == cur:
            return ("non-git", None, "", "")
        cur = cur.parent


def _fast_probe_git_toplevel(target: pathlib.Path) -> tuple[str, Optional[pathlib.Path], Optional[str]]:
    local = _read_local_git_head(target)
    if local is not None:
        return local[0], local[1], None
    return _probe_git_toplevel(target)


def compute_baseline(
    target: pathlib.Path,
    *,
    _git_probe: Optional[tuple[str, Optional[pathlib.Path], Optional[str]]] = None,
) -> dict[str, Any]:
    target = target.resolve()
    local_head = _read_local_git_head(target)
    if _git_probe is not None:
        probe_state, git_top, probe_reason = _git_probe
    elif local_head is not None:
        probe_state, git_top, probe_reason = local_head[0], local_head[1], None
    else:
        probe_state, git_top, probe_reason = _probe_git_toplevel(target)
    if probe_state == "error":
        res: dict[str, Any] = {
            "mode": "non-git", "target": str(target), "file_count": 0,
            "truncated": False, "depth_truncated": False, "read_errors": [],
            "files": {}, "incomplete": True, "errors": [f"git probe failed: {probe_reason}"],
        }
        res["manifest_sha256"] = _compute_manifest_sha256(res)
        res["usable_for_diff"] = False
        return res

    if git_top is not None:
        git_errors: list[str] = []
        status_raw, branch, head_full, head_short = "", "", "", ""
        c_env = _git_c_locale_env()
        try:
            p_st = subprocess.run(
                ["git", "--no-optional-locks", "-C", str(target), "-c", "core.quotepath=false",
                 "status", "--porcelain", "-uall", "-z"],
                capture_output=True, encoding="utf-8", errors="replace", timeout=8, check=False, env=c_env,
            )
            if p_st.returncode == 0:
                status_raw = p_st.stdout or ""
            else:
                git_errors.append(f"git status --porcelain -uall -z exited {p_st.returncode}")
        except Exception as exc:
            git_errors.append(f"git status --porcelain -uall -z failed: {exc.__class__.__name__}")

        if local_head is not None and local_head[0] == "git" and local_head[2]:
            head_full, branch, head_short = local_head[2], local_head[3], local_head[2][:7]
        else:
            try:
                p_hd = subprocess.run(
                    ["git", "--no-optional-locks", "-C", str(target), "rev-parse", "HEAD", "--abbrev-ref", "HEAD"],
                    capture_output=True, encoding="utf-8", errors="replace", timeout=8, check=False, env=c_env,
                )
                if p_hd.returncode == 0:
                    head_lines = [ln.strip() for ln in (p_hd.stdout or "").splitlines() if ln.strip()]
                    if len(head_lines) >= 2:
                        head_full, branch, head_short = head_lines[0], head_lines[1], head_lines[0][:7]
                    else:
                        git_errors.append("git rev-parse HEAD --abbrev-ref HEAD returned incomplete output")
                else:
                    git_errors.append(f"git rev-parse HEAD --abbrev-ref HEAD exited {p_hd.returncode}")
            except Exception as exc:
                git_errors.append(f"git rev-parse HEAD --abbrev-ref HEAD failed: {exc.__class__.__name__}")

        status_lines, dirty_records = _parse_porcelain_z(status_raw)
        submod_errors: list[str] = []
        submodules = inspect_git_submodules(git_top, dirty_records, errors_out=submod_errors)
        git_errors.extend(submod_errors)
        for sm_rel, sm_info in sorted(submodules.items()):
            if sm_info.get("incomplete"):
                sm_rs = sm_info.get("incomplete_reasons") or ["inspection failed"]
                git_errors.append(f"submodule {sm_rel} incomplete: {'; '.join(str(r) for r in sm_rs)}")

        git_top_resolved = git_top
        try:
            git_top_resolved = git_top.resolve()
        except OSError:
            pass
        dirty_hashes: dict[str, str] = {}
        for xy, rel in dirty_records:
            fp = git_top / rel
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
            if stat.S_ISDIR(lst.st_mode) and rel in submodules:
                dirty_hashes[rel] = submodule_dirty_token(submodules[rel])
                continue
            if not stat.S_ISREG(lst.st_mode):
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
        res_git: dict[str, Any] = {
            "mode": "git",
            "target": str(target),
            "git_root": str(git_top),
            "branch": branch,
            "head": head_short,
            "head_full": head_full,
            "status_porcelain": status_lines,
            "dirty_sha256": dirty_hashes,
            "incomplete": bool(git_errors),
            "errors": git_errors,
        }
        if submodules:
            res_git["submodules"] = submodules
        res_git["manifest_sha256"] = _compute_manifest_sha256(res_git)
        res_git["usable_for_diff"] = not bool(baseline_incomplete_reasons(res_git))
        return res_git

    files_map: dict[str, dict[str, Any]] = {}
    truncated = False
    depth_truncated = False
    read_errors: list[str] = []
    visited: set[pathlib.Path] = {target}
    base_parts = len(target.parts)

    def _on_walk_error(exc: OSError) -> None:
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
                    if len(files_map) >= MAX_BASELINE_FILES:
                        truncated = True
                        break
                    rel_sym = sub.relative_to(target).as_posix()
                    try:
                        files_map[rel_sym] = symlink_entry_digest(sub)
                    except OSError as exc:
                        files_map[rel_sym] = {"error": exc.__class__.__name__}
                        read_errors.append(f"{rel_sym}: {exc.__class__.__name__}")
                    continue
                try:
                    sr = sub.resolve()
                except OSError as exc:
                    try:
                        rel_d = sub.relative_to(target).as_posix()
                    except ValueError:
                        rel_d = str(sub)
                    read_errors.append(f"{rel_d}: resolve {exc.__class__.__name__}")
                    continue
                if sr in visited:
                    continue
                if not _is_within_root(sr, target):
                    continue
                visited.add(sr)
                kept.append(d)
            dirnames[:] = kept
        if truncated:
            break

        for fname in sorted(filenames):
            if len(files_map) >= MAX_BASELINE_FILES:
                truncated = True
                break
            fp = cur / fname
            rel = fp.relative_to(target).as_posix()
            try:
                lst = os.lstat(fp)
                if stat.S_ISLNK(lst.st_mode):
                    files_map[rel] = symlink_entry_digest(fp)
                    continue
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

    res_ng: dict[str, Any] = {
        "mode": "non-git",
        "target": str(target),
        "file_count": len(files_map),
        "truncated": truncated,
        "depth_truncated": depth_truncated,
        "read_errors": read_errors,
        "files": files_map,
    }
    res_ng["manifest_sha256"] = _compute_manifest_sha256(res_ng)
    res_ng["usable_for_diff"] = not bool(baseline_incomplete_reasons(res_ng))
    return res_ng


def load_saved_baseline(source: pathlib.Path) -> dict[str, Any]:
    """F-03: load a saved baseline.json only (plain JSON). Legacy embedded
    BASELINE_MANIFEST markers (e.g. in 00-task.md) are no longer accepted."""
    raw = source.read_text(encoding="utf-8-sig")
    data = json.loads(raw)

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
        if (saved.get("submodules") or {}) != (current.get("submodules") or {}):
            drifts.append("git submodules state changed")
        inc_subs = sorted({
            sm for mp in (saved.get("submodules"), current.get("submodules"))
            if isinstance(mp, dict)
            for sm, info in mp.items()
            if isinstance(info, dict) and info.get("incomplete")
        })
        if inc_subs:
            drifts.append(f"git submodule inspection incomplete: {', '.join(inc_subs)}")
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


def compute_changed_files(
    saved: dict[str, Any],
    current: dict[str, Any],
    target: Optional[pathlib.Path] = None,
) -> tuple[list[dict[str, Any]], bool, list[str]]:
    """F-04: structured changed-file manifest for both non-git and git baselines.

    In Git mode:
    - When HEAD is unchanged, merges saved/current worktree status & dirty_sha256 diffs.
    - When HEAD changed, runs read-only ``git diff --name-status -z <old> <new>``
      and merges worktree deltas. If commit diff cannot be computed, sets
      ``diff_complete=False`` (never masquerades an empty list as zero changes).
    """
    warnings: list[str] = []
    if saved.get("mode") != current.get("mode"):
        return [], False, [f"mode changed: {saved.get('mode')} -> {current.get('mode')}"]

    base_incomplete = False
    for label, bdata in (("saved", saved), ("current", current)):
        b_reasons = baseline_incomplete_reasons(bdata, label=label)
        if bdata.get("usable_for_diff") is False and not b_reasons:
            b_reasons = [f"{label}: baseline marked usable_for_diff=false"]
        if b_reasons:
            base_incomplete = True
            warnings.extend(b_reasons)

    if saved.get("mode") == "non-git":
        old_files = saved.get("files", {})
        new_files = current.get("files", {})
        old_keys = set(old_files.keys())
        new_keys = set(new_files.keys())
        changed: list[dict[str, Any]] = []
        for k in sorted(new_keys - old_keys):
            changed.append({"path": k, "status": "added", "source": "non-git"})
        for k in sorted(old_keys - new_keys):
            changed.append({"path": k, "status": "removed", "source": "non-git"})
        for k in sorted(old_keys & new_keys):
            if old_files[k].get("sha256") != new_files[k].get("sha256"):
                changed.append({"path": k, "status": "modified", "source": "non-git"})
        return changed, not base_incomplete, warnings

    # Git mode
    by_path: dict[str, dict[str, Any]] = {}
    diff_complete = not base_incomplete

    old_head = saved.get("head_full") or ""
    new_head = current.get("head_full") or ""
    if old_head != new_head:
        if not old_head or not new_head or target is None:
            diff_complete = False
            warnings.append("HEAD changed but commit range or target repo unavailable for commit diff.")
        else:
            try:
                proc = subprocess.run(
                    [
                        "git", "--no-optional-locks", "-C", str(target),
                        "-c", "core.quotepath=false",
                        "diff", "--name-status", "-z", old_head, new_head,
                    ],
                    capture_output=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=8,
                    check=False,
                    env=_git_c_locale_env(),
                )
                if proc.returncode == 0:
                    for item in _parse_git_name_status_z(proc.stdout or ""):
                        by_path[item["path"]] = item
                else:
                    diff_complete = False
                    warnings.append(
                        f"git diff --name-status between {saved.get('head')} and {current.get('head')} "
                        f"exited {proc.returncode}; changed_files is incomplete."
                    )
            except Exception as exc:
                diff_complete = False
                warnings.append(f"git diff --name-status failed ({exc.__class__.__name__}); changed_files is incomplete.")

    old_stat = _parse_porcelain_display_lines(saved.get("status_porcelain") or [])
    new_stat = _parse_porcelain_display_lines(current.get("status_porcelain") or [])
    old_hash = saved.get("dirty_sha256") or {}
    new_hash = current.get("dirty_sha256") or {}
    all_wt_paths = sorted(set(old_stat) | set(new_stat) | set(old_hash) | set(new_hash))

    for p in all_wt_paths:
        in_old = p in old_stat or p in old_hash
        in_new = p in new_stat or p in new_hash
        same_status = old_stat.get(p) == new_stat.get(p)
        same_hash = old_hash.get(p) == new_hash.get(p)
        if same_status and same_hash:
            continue
        wt_entry: dict[str, Any] = {"path": p, "source": "worktree"}
        if in_new:
            xy, old_p = new_stat.get(p, (" M", None))
            if "R" in xy and old_p:
                wt_entry["status"] = "renamed"
                wt_entry["old_path"] = old_p
            elif "C" in xy and old_p:
                wt_entry["status"] = "copied"
                wt_entry["old_path"] = old_p
            elif "D" in xy or new_hash.get(p) == "<deleted>":
                wt_entry["status"] = "removed"
            elif "?" in xy or "A" in xy:
                wt_entry["status"] = "added" if not in_old else "modified"
            else:
                wt_entry["status"] = "modified"
        else:
            # Previously dirty, now absent from worktree status (committed or reverted)
            wt_entry["status"] = "worktree_cleared"
        if p in by_path:
            merged = dict(by_path[p])
            merged["source"] = "commit+worktree"
            if wt_entry["status"] != "worktree_cleared":
                merged["worktree_status"] = wt_entry["status"]
            by_path[p] = merged
        else:
            by_path[p] = wt_entry

    old_subs = saved.get("submodules") or {}
    new_subs = current.get("submodules") or {}
    for sm in sorted(set(old_subs) | set(new_subs)):
        old_info = old_subs.get(sm)
        new_info = new_subs.get(sm)
        sm_incomplete = bool(
            (isinstance(old_info, dict) and old_info.get("incomplete"))
            or (isinstance(new_info, dict) and new_info.get("incomplete"))
        )
        if sm_incomplete:
            diff_complete = False
            warnings.append(f"submodule {sm} inspection incomplete; changed_files is incomplete.")
            if sm not in by_path:
                by_path[sm] = {"path": sm, "status": "incomplete", "source": "submodule"}
        elif old_info != new_info and sm not in by_path:
            by_path[sm] = {"path": sm, "status": "modified", "source": "submodule"}

    changed_list = [by_path[k] for k in sorted(by_path)]
    return changed_list, diff_complete, warnings


def _compact_init_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Strip verbose display-only fields from init-info payload while preserving routing/baseline keys."""
    out: dict[str, Any] = {}
    for k in (
        "exchange_dir", "exchange_root", "source", "slugs",
        "baseline_summary", "baseline_file", "baseline_files_omitted",
        "task_file", "project_guardrails", "whitelist_summary",
    ):
        if k in payload:
            out[k] = payload[k]
    warns = list(payload.get("warnings") or [])
    for gw in payload.get("project_guardrails_warnings") or []:
        if gw not in warns:
            warns.append(gw)
    if warns:
        out["warnings"] = warns
    ra = payload.get("routing_advice")
    if isinstance(ra, dict):
        sigs = ra.get("signals") if isinstance(ra.get("signals"), dict) else {}
        out["routing_advice"] = {
            "tier": ra.get("tier"),
            "raw_tier": ra.get("raw_tier"),
            "tier_label": ra.get("tier_label"),
            "recommended": ra.get("recommended"),
            "locked_by_user": ra.get("locked_by_user"),
            "override_source": ra.get("override_source"),
            "quota_adjustment": ra.get("quota_adjustment"),
            "reasons": ra.get("reasons"),
            "summary_line": ra.get("summary_line"),
            "signals": {
                "scan_truncated": bool(sigs.get("scan_truncated", False)),
                "matched_hard": list(sigs.get("matched_hard") or []),
                "source_files_count": int(sigs.get("source_files_count") or 0),
            },
        }
    return out


def _resolve_init_runtime_tier(args: argparse.Namespace, routing_advice: dict[str, Any]) -> str:
    """Resolve effective runtime tier: CLI --review-tier > explicit user lock > risk routing > standard."""
    cli_tier = getattr(args, "review_tier", None)
    if isinstance(cli_tier, str) and cli_tier in ("fast", "standard", "heavy"):
        return cli_tier
    from _audit_state.prefs import _resolve_effective_prefs_snapshot
    snap = _resolve_effective_prefs_snapshot()
    if snap.get("review_tier_source") != "default":
        return str(snap.get("review_tier") or "standard")
    rec_tier = (routing_advice.get("recommended") or {}).get("review_tier")
    return rec_tier if (isinstance(rec_tier, str) and rec_tier in ("fast", "standard", "heavy")) else "standard"


def _prepare_optional_task(
    args: argparse.Namespace,
    *,
    write_dir: Optional[pathlib.Path],
    resolved: pathlib.Path,
    git_top: Optional[pathlib.Path],
    slugs: dict[str, str],
    summary: dict[str, Any],
    guardrails: list[str],
    runtime_tier: str,
    wl_summary: Optional[dict[str, Any]],
) -> tuple[Optional[dict[str, Any]], Optional[str]]:
    raw_wt = getattr(args, "write_task", None)
    if raw_wt is None:
        return None, None
    from _audit_state.task_writer import prepare_and_sanitize_design_task
    return prepare_and_sanitize_design_task(
        raw_write_task=raw_wt, write_dir=write_dir, resolved_target=resolved,
        git_top=git_top, slugs=slugs, baseline_summary=summary, guardrails=guardrails,
        review_tier=str(runtime_tier), goal=str(getattr(args, "goal", "") or ""),
        raw_constraints=getattr(args, "constraints", None),
        scope=str(getattr(args, "scope", "") or ""), whitelist_summary=wl_summary,
        allow_private_ip=bool(getattr(args, "allow_private_ip", False)),
    )


def _dump_init_payload(payload: dict[str, Any], compact: bool) -> str:
    if compact:
        return json.dumps(_compact_init_payload(payload), ensure_ascii=False, separators=(",", ":"))
    return json.dumps(payload, ensure_ascii=False, indent=2)


def cmd_init_info(args: argparse.Namespace) -> int:
    """Execute the `init-info` subcommand."""
    from _audit_state.memory import _load_project_guardrails
    from _audit_state.prefs import _build_startup_menu
    if not args.target.is_dir():
        print(f"[ERROR] Target directory not found: {args.target}", file=sys.stderr)
        return 2
    try:
        resolved = args.target.resolve()
    except OSError as exc:
        print(f"[ERROR] Unable to resolve target ({exc.__class__.__name__})", file=sys.stderr)
        return 2
    git_probe = _fast_probe_git_toplevel(resolved)
    ps = sanitize_slug(args.project, fallback="project")
    ts = sanitize_slug(args.task, fallback="audit")
    slugs = {"project_slug": ps, "task_slug": ts, "combined": f"{ps}-{ts}"}
    compact_mode = bool(getattr(args, "compact", False))
    raw_write_task = getattr(args, "write_task", None)

    if args.write_dir is not None:
        # F-08: exclusive atomic baseline.json write into an explicit repo-external dir.
        try:
            wd = args.write_dir.resolve()
        except OSError as exc:
            print(f"[ERROR] Unable to resolve --write-dir ({exc.__class__.__name__})", file=sys.stderr)
            return 2
        if _is_within_root(wd, resolved):
            print("[ERROR] --write-dir must be outside the target project (repo-external).", file=sys.stderr)
            return 2
        git_top = git_probe[1]
        if git_top is not None:
            try:
                git_top_resolved = git_top.resolve()
            except OSError:
                git_top_resolved = git_top
            if _is_within_root(wd, git_top_resolved):
                print("[ERROR] --write-dir must be outside the git root.", file=sys.stderr)
                return 2
        if not _is_writable_dir(wd):
            print(f"[ERROR] --write-dir is not writable: {wd}", file=sys.stderr)
            return 2
        baseline_path = wd / "baseline.json"
        if baseline_path.exists() or baseline_path.is_symlink():
            print(f"[ERROR] baseline.json already exists; refusing to overwrite: {baseline_path}", file=sys.stderr)
            return 2
        base = compute_baseline(resolved, _git_probe=git_probe)
        summary = summarize_baseline(base)
        if not base.get("usable_for_diff", True):
            print(
                f"[WARN] Baseline is NOT usable for diff-baseline: {'; '.join(summary['incomplete_reasons'])}",
                file=sys.stderr,
            )
        if args.memory_root is not None:
            try:
                mem_root = args.memory_root.resolve()
            except OSError as exc:
                print(f"[ERROR] Unable to resolve --memory-root ({exc.__class__.__name__})", file=sys.stderr)
                return 2
        else:
            mem_root, _mem_source, _mem_root_warns = resolve_exchange_root(resolved, _git_probe=git_probe)
        guardrails, guardrails_file, guard_warns = _load_project_guardrails(resolved, mem_root, git_probe)
        for w in guard_warns:
            print(f"[WARN] {w}", file=sys.stderr)
        wl_summary = _summarize_whitelist_files(resolved, args.whitelist_files) if args.whitelist_files is not None else None
        wl_scan = _resolve_whitelist_scan_paths(resolved, args.whitelist_files) if args.whitelist_files is not None else None
        from _audit_state.risk_router import assess_init_risk
        routing_advice = assess_init_risk(resolved, wl_scan, mem_root, _git_probe=git_probe)
        runtime_tier = _resolve_init_runtime_tier(args, routing_advice)
        startup_menu, startup_menu_meta = _build_startup_menu(runtime_tier=runtime_tier)
        prepared_task, task_err = _prepare_optional_task(
            args, write_dir=wd, resolved=resolved, git_top=git_top, slugs=slugs,
            summary=summary, guardrails=guardrails, runtime_tier=runtime_tier, wl_summary=wl_summary,
        )
        if task_err is not None:
            print(f"[ERROR] {task_err}", file=sys.stderr)
            return 2
        try:
            wd.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            print(f"[ERROR] Unable to create --write-dir ({exc.__class__.__name__})", file=sys.stderr)
            return 2
        try:
            write_status = _write_json_exclusive_atomic(baseline_path, base)
        except OSError as exc:
            print(f"[ERROR] Unable to write baseline.json ({exc.__class__.__name__})", file=sys.stderr)
            return 2
        if write_status == "exists":
            print(f"[ERROR] baseline.json already exists; refusing to overwrite: {baseline_path}", file=sys.stderr)
            return 2

        task_info: Optional[dict[str, Any]] = None
        if prepared_task is not None:
            from _audit_state.task_writer import commit_design_task
            task_info, c_err = commit_design_task(prepared_task)
            if c_err is not None or task_info is None:
                print(f"[ERROR] {c_err}", file=sys.stderr)
                return 2

        write_payload: dict[str, Any] = {
            "exchange_dir": str(wd),
            "slugs": slugs,
            "baseline_summary": summary,
            "baseline_file": str(baseline_path),
            "project_guardrails": guardrails,
            "project_guardrails_file": guardrails_file,
            "project_guardrails_warnings": guard_warns,
            "startup_menu": startup_menu,
            "startup_menu_meta": startup_menu_meta,
            "routing_advice": routing_advice,
        }
        if wl_summary is not None:
            write_payload["whitelist_summary"] = wl_summary
        if task_info is not None:
            write_payload["task_file"] = task_info
        print(_dump_init_payload(write_payload, compact_mode))
        return 0

    if raw_write_task == "__AUTO__":
        print("[ERROR] --write-task without an explicit path requires --write-dir.", file=sys.stderr)
        return 2

    root, source, warns = resolve_exchange_root(resolved, _git_probe=git_probe)
    for w in warns:
        print(f"[WARN] {w}", file=sys.stderr)
    if args.memory_root is not None:
        try:
            mem_root = args.memory_root.resolve()
        except OSError as exc:
            print(f"[ERROR] Unable to resolve --memory-root ({exc.__class__.__name__})", file=sys.stderr)
            return 2
    else:
        mem_root = root
    guardrails, guardrails_file, guard_warns = _load_project_guardrails(resolved, mem_root, git_probe)
    for w in guard_warns:
        print(f"[WARN] {w}", file=sys.stderr)
    base = compute_baseline(resolved, _git_probe=git_probe)
    summary = summarize_baseline(base)
    if not base.get("usable_for_diff", True):
        print(
            f"[WARN] Baseline is NOT usable for diff-baseline: {'; '.join(summary['incomplete_reasons'])}",
            file=sys.stderr,
        )
    wl_summary = _summarize_whitelist_files(resolved, args.whitelist_files) if args.whitelist_files is not None else None
    wl_scan = _resolve_whitelist_scan_paths(resolved, args.whitelist_files) if args.whitelist_files is not None else None
    from _audit_state.risk_router import assess_init_risk
    routing_advice = assess_init_risk(resolved, wl_scan, mem_root, _git_probe=git_probe)
    runtime_tier = _resolve_init_runtime_tier(args, routing_advice)
    startup_menu, startup_menu_meta = _build_startup_menu(runtime_tier=runtime_tier)
    task_info = None
    prepared_task, task_err = _prepare_optional_task(
        args, write_dir=None, resolved=resolved, git_top=git_probe[1], slugs=slugs,
        summary=summary, guardrails=guardrails, runtime_tier=runtime_tier, wl_summary=wl_summary,
    )
    if task_err is not None:
        print(f"[ERROR] {task_err}", file=sys.stderr)
        return 2
    if prepared_task is not None:
        from _audit_state.task_writer import commit_design_task
        task_info, c_err = commit_design_task(prepared_task)
        if c_err is not None or task_info is None:
            print(f"[ERROR] {c_err}", file=sys.stderr)
            return 2

    base_out: dict[str, Any] = base
    baseline_files_omitted = False
    if not getattr(args, "full_baseline", False):
        if base.get("mode") == "non-git":
            file_count_over = len(base.get("files") or {}) > 200
        else:
            file_count_over = (
                len(base.get("status_porcelain") or []) > 200
                or len(base.get("dirty_sha256") or {}) > 200
            )
        bytes_over = (
            len(json.dumps(base, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
            > 16384
        )
        if file_count_over or bytes_over:
            base_out = dict(base)
            base_out.pop("files", None)
            base_out.pop("status_porcelain", None)
            base_out.pop("dirty_sha256", None)
            base_out["files_omitted"] = True
            baseline_files_omitted = True
    payload: dict[str, Any] = {
        "exchange_root": str(root),
        "source": source,
        "warnings": warns,
        "slugs": slugs,
        "baseline_summary": summary,
        "baseline": base_out,
        "baseline_files_omitted": baseline_files_omitted,
        "project_guardrails": guardrails,
        "project_guardrails_file": guardrails_file,
        "project_guardrails_warnings": guard_warns,
        "startup_menu": startup_menu,
        "startup_menu_meta": startup_menu_meta,
        "routing_advice": routing_advice,
    }
    if wl_summary is not None:
        payload["whitelist_summary"] = wl_summary
    if task_info is not None:
        payload["task_file"] = task_info
    print(_dump_init_payload(payload, compact_mode))
    return 0 if source != "unwritable-fallback" else 2

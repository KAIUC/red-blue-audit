"""Read-only diff preflight metrics/sanitize/inline-diff and diff-baseline CLI."""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import re
import stat
import subprocess
import sys
from typing import Any, Optional

from _audit_state.common import _load_sanitize_gate_module, _normalize_path_key
from _audit_state.baseline import (
    _parse_porcelain_display_lines, baseline_incomplete_reasons, compute_baseline,
    compute_changed_files, diff_baselines, load_saved_baseline,
)


def _count_text_lines(path: pathlib.Path) -> Optional[int]:
    """Count lines of a readable regular text file; None when unavailable/binary."""
    try:
        lst = os.lstat(path)
    except OSError:
        return None
    if stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode):
        return None
    try:
        raw = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in raw:
        return None
    if not raw:
        return 0
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        text = raw.decode("utf-8", errors="replace")
    return len(text.splitlines())


def _parse_numstat_z(raw: str) -> tuple[int, int, bool]:
    """Parse ``git diff --numstat -z`` output (renames/deletes/binary compatible)."""
    added = 0
    deleted = 0
    complete = True
    parts = raw.split("\0")
    if parts and parts[-1] == "":
        parts.pop()
    i = 0
    while i < len(parts):
        rec = parts[i]
        fields = rec.split("\t")
        if len(fields) < 2:
            complete = False
            i += 1
            continue
        a_s, d_s = fields[0], fields[1]
        if a_s == "-" or d_s == "-":
            a_val, d_val = 0, 0
        else:
            try:
                a_val = int(a_s)
                d_val = int(d_s)
            except ValueError:
                a_val, d_val = 0, 0
                complete = False
        added += a_val
        deleted += d_val
        if len(fields) >= 3 and fields[2] != "":
            i += 1
        else:
            i += 3
    return added, deleted, complete


def _git_numstat_totals(
    base_root: pathlib.Path, old_head: str, paths: list[str]
) -> tuple[int, int, bool]:
    if not old_head:
        return 0, 0, False
    if not paths:
        return 0, 0, True
    try:
        proc = subprocess.run(
            [
                "git", "--no-optional-locks", "-C", str(base_root),
                "-c", "core.quotepath=false",
                "diff", "--numstat", "-z", old_head, "--", *paths,
            ],
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
            check=False,
        )
    except Exception:
        return 0, 0, False
    if proc.returncode != 0:
        return 0, 0, False
    return _parse_numstat_z(proc.stdout or "")


def _collect_inline_diff_text(
    current_mode: str,
    base_root: pathlib.Path,
    old_head: str,
    changed_files: list[dict[str, Any]],
    untracked_paths: set[str],
) -> Optional[str]:
    chunks: list[str] = []
    if current_mode == "git" and old_head:
        tracked_paths: set[str] = set()
        for entry in changed_files:
            p = entry.get("path")
            if not isinstance(p, str) or not p:
                continue
            if p in untracked_paths:
                continue
            tracked_paths.add(p)
            old_p = entry.get("old_path")
            if isinstance(old_p, str) and old_p:
                tracked_paths.add(old_p)
        if tracked_paths:
            try:
                proc = subprocess.run(
                    [
                        "git", "--no-optional-locks", "-C", str(base_root),
                        "-c", "core.quotepath=false",
                        "diff", "--no-color", "--unified=3", old_head, "--",
                        *sorted(tracked_paths),
                    ],
                    capture_output=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=15,
                    check=False,
                )
            except Exception:
                return None
            if proc.returncode != 0:
                return None
            if proc.stdout:
                chunks.append(proc.stdout)
    for entry in changed_files:
        p = entry.get("path")
        if not isinstance(p, str) or not p:
            continue
        is_untracked = p in untracked_paths
        is_added_non_git = current_mode != "git" and entry.get("status") == "added"
        if not (is_untracked or is_added_non_git):
            continue
        fp = base_root / p
        try:
            lst = os.lstat(fp)
        except OSError:
            continue
        if stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode):
            continue
        try:
            raw = fp.read_bytes()
        except OSError:
            continue
        if b"\x00" in raw:
            continue
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            text = raw.decode("utf-8", errors="replace")
        lines = text.splitlines()
        chunk = [f"--- /dev/null\n+++ b/{p}\n@@ -0,0 +1,{len(lines)} @@\n"]
        for ln in lines:
            chunk.append(f"+{ln}\n")
        chunks.append("".join(chunk))
    return "".join(chunks)


def _build_diff_preflight(
    args: Any,
    saved: dict[str, Any],
    current: dict[str, Any],
    resolved_target: pathlib.Path,
    changed_files: list[dict[str, Any]],
    diff_complete: bool,
    *,
    force_block_user_paths: bool = False,
) -> dict[str, Any]:
    """P3-07: read-only structured preflight for diff-baseline."""
    current_mode = current.get("mode")
    if current_mode == "git" and isinstance(current.get("git_root"), str) and current.get("git_root"):
        try:
            base_root = pathlib.Path(current["git_root"]).resolve()
        except OSError:
            base_root = resolved_target
    else:
        base_root = resolved_target

    baseline_status_map = _parse_porcelain_display_lines(current.get("status_porcelain") or [])
    untracked_paths = {
        p for p, (xy, _old) in baseline_status_map.items() if "?" in xy
    }

    lines_added = 0
    lines_deleted = 0
    stats_complete = True
    if current_mode == "git":
        saved_dirty = saved.get("dirty_count")
        if isinstance(saved_dirty, bool) or not isinstance(saved_dirty, int):
            saved_dirty = len(saved.get("status_porcelain") or [])
        if saved_dirty > 0:
            stats_complete = False
        else:
            old_head = saved.get("head_full") or ""
            tracked_paths: set[str] = set()
            for entry in changed_files:
                p = entry.get("path")
                if not isinstance(p, str) or not p:
                    continue
                if p in untracked_paths:
                    continue
                if entry.get("status") == "worktree_cleared":
                    continue
                tracked_paths.add(p)
                old_p = entry.get("old_path")
                if isinstance(old_p, str) and old_p:
                    tracked_paths.add(old_p)
            a_n, d_n, ok_diff = _git_numstat_totals(base_root, old_head, sorted(tracked_paths))
            lines_added += a_n
            lines_deleted += d_n
            if not ok_diff:
                stats_complete = False
            for entry in changed_files:
                p = entry.get("path")
                if not isinstance(p, str) or not p or p not in untracked_paths:
                    continue
                cnt = _count_text_lines(base_root / p)
                if cnt is None:
                    stats_complete = False
                else:
                    lines_added += cnt
    else:
        for entry in changed_files:
            p = entry.get("path")
            if not isinstance(p, str) or not p:
                continue
            status = entry.get("status")
            if status == "added":
                cnt = _count_text_lines(base_root / p)
                if cnt is None:
                    stats_complete = False
                else:
                    lines_added += cnt
            else:
                # Non-git modified/removed files cannot reconstruct old text -> never fake 0 lines.
                stats_complete = False
    changed_lines = lines_added + lines_deleted

    gate = _load_sanitize_gate_module()
    encoding = {
        "ok": True,
        "utf8": True,
        "bom_files": [],
        "crlf_files": [],
        "invalid_utf8_files": [],
    }
    sanitize_findings: list[dict[str, Any]] = []
    scanned_files = 0
    skipped_count = 0
    io_errors_count = 0
    seen_paths: set[str] = set()
    for entry in changed_files:
        rel = entry.get("path")
        if not isinstance(rel, str) or not rel or rel in seen_paths:
            continue
        seen_paths.add(rel)
        fp = base_root / rel
        try:
            lst = os.lstat(fp)
        except OSError:
            continue
        if stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode):
            skipped_count += 1
            continue
        f_list, e_list = gate.scan_file(
            fp,
            allow_private_ip=bool(args.allow_private_ip),
            block_user_paths=bool(args.block_user_paths),
        )
        file_skips = sum(1 for e in e_list if e.startswith("[SCAN-SKIP] "))
        file_io_errors = len(e_list) - file_skips
        skipped_count += file_skips
        io_errors_count += file_io_errors
        if not e_list:
            scanned_files += 1
        for finding in f_list:
            rule_m = re.search(r"\[([A-Za-z0-9_-]+)\]", finding)
            rule = rule_m.group(1) if rule_m else "UNKNOWN"
            line_m = re.search(r":(\d+) \[", finding)
            line_no = int(line_m.group(1)) if line_m else 1
            if rule == "ENC-BOM":
                if rel not in encoding["bom_files"]:
                    encoding["bom_files"].append(rel)
            elif rule == "ENC-CRLF":
                if rel not in encoding["crlf_files"]:
                    encoding["crlf_files"].append(rel)
            elif rule == "ENC-UTF8":
                if rel not in encoding["invalid_utf8_files"]:
                    encoding["invalid_utf8_files"].append(rel)
            else:
                sanitize_findings.append({"path": rel, "rule": rule, "line": line_no})
    encoding["utf8"] = len(encoding["invalid_utf8_files"]) == 0
    encoding["ok"] = bool(
        encoding["utf8"]
        and not encoding["bom_files"]
        and not encoding["crlf_files"]
    )
    sanitize_exit_code = (
        2 if (io_errors_count > 0 or skipped_count > 0)
        else (1 if sanitize_findings else 0)
    )
    sanitize = {
        "ok": sanitize_exit_code == 0 and len(sanitize_findings) == 0,
        "exit_code": sanitize_exit_code,
        "scanned_files": scanned_files,
        "skipped_count": skipped_count,
        "io_errors_count": io_errors_count,
        "findings_count": len(sanitize_findings),
        "findings": sanitize_findings,
    }

    pycache_skip_dirs = frozenset({
        ".git", "node_modules", ".venv", "venv", ".tox", ".mypy_cache", ".pytest_cache",
    })
    pycache_dirs = 0
    pyc_files = 0
    artifacts: list[str] = []
    scan_complete = True

    def _add_artifact(rel_path: str) -> None:
        if len(artifacts) < 50:
            artifacts.append(rel_path)

    def _on_scan_error(_exc: OSError) -> None:
        nonlocal scan_complete
        scan_complete = False

    try:
        for dirpath, dirnames, filenames in os.walk(
            resolved_target, topdown=True, followlinks=False, onerror=_on_scan_error
        ):
            cur = pathlib.Path(dirpath)
            kept: list[str] = []
            for dname in sorted(dirnames):
                sub = cur / dname
                if sub.is_symlink():
                    continue
                if dname in pycache_skip_dirs:
                    continue
                if dname == "__pycache__":
                    try:
                        rel_d = sub.relative_to(resolved_target).as_posix()
                    except ValueError:
                        rel_d = dname
                    pycache_dirs += 1
                    _add_artifact(rel_d)
                    kept.append(dname)
                    continue
                kept.append(dname)
            dirnames[:] = kept
            for fname in sorted(filenames):
                if not fname.endswith(".pyc"):
                    continue
                fp = cur / fname
                try:
                    lst = os.lstat(fp)
                except OSError:
                    scan_complete = False
                    continue
                if stat.S_ISLNK(lst.st_mode):
                    continue
                try:
                    rel_f = fp.relative_to(resolved_target).as_posix()
                except ValueError:
                    rel_f = fname
                pyc_files += 1
                _add_artifact(rel_f)
    except OSError:
        scan_complete = False
    pycache = {
        "ok": bool(scan_complete and pycache_dirs == 0 and pyc_files == 0),
        "scan_complete": scan_complete,
        "pycache_dirs": pycache_dirs,
        "pyc_files": pyc_files,
        "artifacts": artifacts,
    }

    inline_diff: Optional[str] = None
    inline_omitted_reason: Optional[str] = None
    if not diff_complete:
        inline_omitted_reason = "diff_incomplete"
    elif not stats_complete:
        inline_omitted_reason = "stats_incomplete"
    elif not sanitize["ok"]:
        inline_omitted_reason = "sanitize_not_ok"
    elif changed_lines >= 200:
        inline_omitted_reason = "changed_lines_gte_200"
    else:
        old_head = saved.get("head_full") or ""
        collected = _collect_inline_diff_text(
            current_mode if isinstance(current_mode, str) else "",
            base_root,
            old_head if current_mode == "git" else "",
            changed_files,
            untracked_paths,
        )
        if collected is None:
            inline_omitted_reason = "inline_diff_collection_failed"
        elif collected == "":
            inline_omitted_reason = "empty_diff"
        else:
            candidate = collected[:16000]
            inline_block_user_paths = bool(args.block_user_paths or force_block_user_paths)
            mem_findings = gate._scan_text_lines(
                candidate,
                "inline_diff",
                allow_private_ip=bool(args.allow_private_ip),
                block_user_paths=inline_block_user_paths,
            )
            if not mem_findings:
                # Unified diff prefixes add/del lines with '+'/'-', which would
                # hide 'key=value' anchors from the line scanner; scan a marker
                # stripped view as well so deleted/added secrets are caught.
                unprefixed = []
                for ln in candidate.split("\n"):
                    if ln.startswith(("+++", "---")):
                        unprefixed.append(ln)
                    elif ln.startswith(("+", "-")):
                        unprefixed.append(ln[1:])
                    else:
                        unprefixed.append(ln)
                mem_findings = gate._scan_text_lines(
                    "\n".join(unprefixed),
                    "inline_diff",
                    allow_private_ip=bool(args.allow_private_ip),
                    block_user_paths=inline_block_user_paths,
                )
            if mem_findings:
                inline_diff = None
                inline_omitted_reason = "suppressed_due_to_sanitize_findings"
            else:
                inline_diff = candidate

    complete = bool(
        diff_complete
        and stats_complete
        and pycache["scan_complete"]
        and sanitize["io_errors_count"] == 0
        and sanitize["skipped_count"] == 0
    )
    return {
        "stats_complete": stats_complete,
        "lines_added": lines_added,
        "lines_deleted": lines_deleted,
        "changed_lines": changed_lines,
        "encoding": encoding,
        "pycache": pycache,
        "sanitize": sanitize,
        "inline_diff": inline_diff,
        "inline_diff_omitted_reason": inline_omitted_reason,
        "complete": complete,
        "ok": bool(
            complete
            and encoding["ok"]
            and pycache["ok"]
            and sanitize["ok"]
        ),
    }


def cmd_diff_baseline(args: argparse.Namespace) -> int:
    """Execute the `diff-baseline` subcommand."""
    if not args.target.is_dir() or not args.saved.is_file():
        print("[ERROR] Target directory or saved baseline file not found.", file=sys.stderr)
        return 2
    try:
        saved = load_saved_baseline(args.saved)
    except Exception as exc:
        print(f"[ERROR] Unable to parse baseline from {args.saved} ({exc.__class__.__name__})", file=sys.stderr)
        return 2
    try:
        resolved_target = args.target.resolve()
    except OSError as exc:
        print(f"[ERROR] Unable to resolve target ({exc.__class__.__name__})", file=sys.stderr)
        return 2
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

    verify_plan: Optional[dict[str, Any]] = None
    _assemble_and_write_verify_task: Any = None
    if args.write_verify_task is not None:
        from _audit_state.verify_pack import (
            _assemble_and_write_verify_task,
            _prepare_verify_task_plan,
        )
        verify_plan, v_err = _prepare_verify_task_plan(
            args, resolved_target, saved, current
        )
        if v_err is not None or verify_plan is None:
            print(f"[ERROR] {v_err}", file=sys.stderr)
            return 2

    incomplete_reasons: list[str] = []
    for label, data in (("saved", saved), ("current", current)):
        incomplete_reasons.extend(baseline_incomplete_reasons(data, label=label))

    run_preflight = bool(args.preflight or verify_plan is not None)
    if incomplete_reasons:
        payload = {
            "drifted": None,
            "drifts": [],
            "changed_files": [],
            "diff_complete": False,
            "incomplete": incomplete_reasons,
        }
        if run_preflight:
            payload["preflight"] = _build_diff_preflight(
                args, saved, current, resolved_target, [], False
            )
        if verify_plan is not None:
            req_mode = verify_plan["requested_verify_mode"]
            override_reasons: list[str] = []
            if req_mode == "single_b":
                if verify_plan["review_tier"] == "heavy":
                    override_reasons.append(
                        "SINGLE_B_BLOCKED_HEAVY_TIER: review_tier=heavy requires dual-agent verification"
                    )
                override_reasons.append(
                    "SINGLE_B_BLOCKED_DIFF_INCOMPLETE: diff_complete=false requires dual-agent verification"
                )
            payload["verify_task"] = {
                "written": False,
                "path": str(verify_plan["task_file_path"]),
                "verify_version": verify_plan["verify_version"],
                "review_tier": verify_plan["review_tier"],
                "requested_verify_mode": req_mode,
                "effective_verify_mode": "dual",
                "verify_mode_overridden": bool(override_reasons),
                "override_reasons": override_reasons,
                "diff_complete": False,
                "inline_diff_included": False,
                "inline_diff_omitted_reason": "incomplete_baseline",
                "changed_files_count": 0,
            }
        if run_preflight:
            from _audit_state.risk_router import reassess_post_diff
            ex_root = args.saved.resolve().parent.parent
            payload["verify_routing_advice"] = reassess_post_diff(
                resolved_target, [], payload.get("preflight"), False, ex_root
            )
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 2
    drifts = diff_baselines(saved, current)
    changed_files, diff_complete, diff_warnings = compute_changed_files(saved, current, target=resolved_target)
    payload = {
        "drifted": bool(drifts),
        "drifts": drifts,
        "changed_files": changed_files,
        "diff_complete": diff_complete,
        "diff_warnings": diff_warnings,
    }
    preflight_data: Optional[dict[str, Any]] = None
    if run_preflight:
        preflight_data = _build_diff_preflight(
            args,
            saved,
            current,
            resolved_target,
            changed_files,
            diff_complete,
            force_block_user_paths=(verify_plan is not None),
        )
        payload["preflight"] = preflight_data
    if verify_plan is not None and preflight_data is not None:
        vt_info, vt_err = _assemble_and_write_verify_task(
            args=args,
            plan=verify_plan,
            drifted=bool(drifts),
            changed_files=changed_files,
            diff_complete=diff_complete,
            preflight=preflight_data,
        )
        if vt_err is not None or vt_info is None:
            print(f"[ERROR] {vt_err}", file=sys.stderr)
            return 2
        payload["verify_task"] = vt_info
    if run_preflight:
        from _audit_state.risk_router import reassess_post_diff
        ex_root = args.saved.resolve().parent.parent
        payload["verify_routing_advice"] = reassess_post_diff(
            resolved_target, changed_files, preflight_data, diff_complete, ex_root
        )
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 1 if drifts else 0

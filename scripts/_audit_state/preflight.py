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
    _parse_porcelain_display_lines, _read_local_git_head, baseline_incomplete_reasons,
    compute_baseline, compute_changed_files, diff_baselines, load_saved_baseline,
)


_SANITIZE_GATE_CACHE: Any = None


def _get_sanitize_gate() -> Any:
    global _SANITIZE_GATE_CACHE
    if _SANITIZE_GATE_CACHE is None:
        _SANITIZE_GATE_CACHE = _load_sanitize_gate_module()
    return _SANITIZE_GATE_CACHE


_PYCACHE_HARD_SKIP_DIRS = frozenset({".git"})
_PYCACHE_PRUNABLE_DIRS = frozenset({
    "node_modules", ".venv", "venv", ".tox", ".mypy_cache", ".pytest_cache",
    "dist", "build", ".next", ".nuxt", "target", "out", "coverage",
    "vendor", ".cache", ".parcel-cache", ".gradle", ".idea", ".vscode",
})


def _read_file_once_cached(
    path: pathlib.Path,
    cache: dict[tuple[str, int, int], dict[str, Any]],
    max_bytes: int,
) -> dict[str, Any]:
    """Single-pass bounded read keyed by (path, mtime_ns, size) for one preflight call."""
    try:
        lst = os.lstat(path)
    except OSError as exc:
        return {"status": "missing", "error": exc.__class__.__name__}
    if stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode):
        return {"status": "non_regular"}
    key = (str(path), int(lst.st_mtime_ns), int(lst.st_size))
    if (hit := cache.get(key)) is not None:
        return hit
    try:
        with path.open("rb") as fh:
            fst = os.fstat(fh.fileno())
            if not stat.S_ISREG(fst.st_mode):
                rec: dict[str, Any] = {"status": "non_regular"}
            elif fst.st_size > max_bytes:
                rec = {"status": "oversized"}
            else:
                raw = fh.read(max_bytes + 1)
                if len(raw) > max_bytes:
                    rec = {"status": "oversized"}
                elif b"\x00" in raw:
                    rec = {"status": "binary"}
                else:
                    has_bom, has_crlf = raw.startswith(b"\xef\xbb\xbf"), b"\r" in raw
                    try:
                        text, invalid_utf8 = raw.decode("utf-8-sig"), False
                        line_count = len(text.splitlines()) if raw else 0
                    except UnicodeDecodeError:
                        text, invalid_utf8 = None, True
                        line_count = len(raw.decode("utf-8", errors="replace").splitlines()) if raw else 0
                    rec = {"status": "ok", "has_bom": has_bom, "has_crlf": has_crlf,
                           "invalid_utf8": invalid_utf8, "text": text, "line_count": line_count}
    except OSError as exc:
        rec = {"status": "io_error", "error": exc.__class__.__name__}
    cache[key] = rec
    return rec


def _count_text_lines(
    path: pathlib.Path,
    *,
    file_cache: Optional[dict[tuple[str, int, int], dict[str, Any]]] = None,
    max_bytes: int = 5 * 1024 * 1024,
) -> Optional[int]:
    """Count lines of a readable regular text file via the single-pass bounded reader."""
    cache = file_cache if file_cache is not None else {}
    rec = _read_file_once_cached(path, cache, max_bytes)
    if rec.get("status") != "ok":
        return None
    return int(rec["line_count"])


def _compute_exempt_prunable_ancestors(
    changed_files: list[dict[str, Any]],
    base_root: pathlib.Path,
    resolved_target: pathlib.Path,
) -> set[str]:
    """Collect relative ancestor directories of all changed paths so pruning never hides them."""
    exempt: set[str] = set()
    for entry in changed_files:
        for field in ("path", "old_path"):
            rp = entry.get(field)
            if not isinstance(rp, str) or not rp.strip():
                continue
            rel_posix: Optional[str] = None
            try:
                rel_posix = (base_root / rp).relative_to(resolved_target).as_posix()
            except ValueError:
                rel_posix = rp.replace("\\", "/").strip("/")
            parts = [p for p in rel_posix.split("/") if p and p not in (".", "..")]
            for idx in range(1, len(parts) + 1):
                exempt.add("/".join(parts[:idx]))
    return exempt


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


def _parse_merged_numstat_unified(out: str) -> tuple[int, int, bool, Optional[str]]:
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


def _git_numstat_and_unified(
    base_root: pathlib.Path, old_head: str, paths: list[str], *,
    prefetch_unified: bool = False, prefetched_raw: Optional[str] = None,
) -> tuple[int, int, bool, Optional[str]]:
    """Run git diff --numstat (merged with -p --unified=3 in 1 subprocess when eligible)."""
    if not old_head:
        return 0, 0, False, None
    if not paths:
        return 0, 0, True, ""
    no_nl = not any("\n" in p or "\r" in p for p in paths)
    if prefetch_unified and no_nl and prefetched_raw is not None:
        a_p, d_p, ok_p, uni_p = _parse_merged_numstat_unified(prefetched_raw)
        if ok_p:
            return a_p, d_p, True, uni_p
    base_cmd = ["git", "--no-optional-locks", "-C", str(base_root), "-c", "core.quotepath=false", "diff"]
    if prefetch_unified and no_nl:
        try:
            proc = subprocess.run(
                base_cmd + ["--no-color", "--numstat", "-p", "--unified=3", old_head, "--", *paths],
                capture_output=True, encoding="utf-8", errors="replace", timeout=15, check=False,
            )
        except Exception:
            return 0, 0, False, None
        if proc.returncode != 0:
            return 0, 0, False, None
        a_m, d_m, ok_m, uni_m = _parse_merged_numstat_unified(proc.stdout or "")
        if ok_m:
            return a_m, d_m, True, uni_m
    try:
        proc = subprocess.run(
            base_cmd + ["--numstat", "-z", old_head, "--", *paths],
            capture_output=True, encoding="utf-8", errors="replace", timeout=15, check=False,
        )
    except Exception:
        return 0, 0, False, None
    if proc.returncode != 0:
        return 0, 0, False, None
    a_n, d_n, ok_d = _parse_numstat_z(proc.stdout or "")
    return a_n, d_n, ok_d, None


def _collect_inline_diff_text(
    current_mode: str,
    base_root: pathlib.Path,
    old_head: str,
    changed_files: list[dict[str, Any]],
    untracked_paths: set[str],
    *,
    file_cache: Optional[dict[tuple[str, int, int], dict[str, Any]]] = None,
    max_bytes: int = 5 * 1024 * 1024,
    prefetched_tracked_diff: Optional[str] = None,
) -> Optional[str]:
    chunks: list[str] = []
    if current_mode == "git" and old_head:
        if prefetched_tracked_diff is not None:
            if prefetched_tracked_diff:
                chunks.append(prefetched_tracked_diff)
        else:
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
        cache = file_cache if file_cache is not None else {}
        rec = _read_file_once_cached(fp, cache, max_bytes)
        if rec.get("status") != "ok" or rec.get("text") is None:
            continue
        text = rec["text"]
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
    preloaded_texts_out: Optional[dict[str, str]] = None,
    prefetched_diff_raw: Optional[str] = None,
) -> dict[str, Any]:
    """P3-07: read-only structured preflight for diff-baseline (single-pass per-file cache)."""
    current_mode = current.get("mode")
    if current_mode == "git" and isinstance(current.get("git_root"), str) and current.get("git_root"):
        try:
            base_root = pathlib.Path(current["git_root"]).resolve()
        except OSError:
            base_root = resolved_target
    else:
        base_root = resolved_target

    gate = _get_sanitize_gate()
    max_file_bytes = int(getattr(gate, "MAX_FILE_BYTES", 5 * 1024 * 1024))
    file_cache: dict[tuple[str, int, int], dict[str, Any]] = {}

    baseline_status_map = _parse_porcelain_display_lines(current.get("status_porcelain") or [])
    untracked_paths = {
        p for p, (xy, _old) in baseline_status_map.items() if "?" in xy
    }

    lines_added = 0
    lines_deleted = 0
    stats_complete = True
    prefetched_tracked_diff: Optional[str] = None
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
            sorted_tracked = sorted(tracked_paths)
            same_head = bool(old_head and old_head == (current.get("head_full") or ""))
            a_n, d_n, ok_diff, prefetched_tracked_diff = _git_numstat_and_unified(
                base_root, old_head, sorted_tracked,
                prefetch_unified=bool(diff_complete and 0 < len(sorted_tracked) <= 40),
                prefetched_raw=(prefetched_diff_raw if same_head else None),
            )
            lines_added += a_n
            lines_deleted += d_n
            if not ok_diff:
                stats_complete = False
            for entry in changed_files:
                p = entry.get("path")
                if not isinstance(p, str) or not p or p not in untracked_paths:
                    continue
                cnt = _count_text_lines(base_root / p, file_cache=file_cache, max_bytes=max_file_bytes)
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
                cnt = _count_text_lines(base_root / p, file_cache=file_cache, max_bytes=max_file_bytes)
                if cnt is None:
                    stats_complete = False
                else:
                    lines_added += cnt
            else:
                # Non-git modified/removed files cannot reconstruct old text -> never fake 0 lines.
                stats_complete = False
    changed_lines = lines_added + lines_deleted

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
        rec = _read_file_once_cached(fp, file_cache, max_file_bytes)
        st_kind = rec.get("status")
        if st_kind == "missing":
            continue
        if st_kind in ("non_regular", "oversized", "binary"):
            skipped_count += 1
            continue
        if st_kind == "io_error":
            io_errors_count += 1
            continue
        scanned_files += 1
        if rec.get("has_bom") and rel not in encoding["bom_files"]:
            encoding["bom_files"].append(rel)
        if rec.get("has_crlf") and rel not in encoding["crlf_files"]:
            encoding["crlf_files"].append(rel)
        if rec.get("invalid_utf8"):
            if rel not in encoding["invalid_utf8_files"]:
                encoding["invalid_utf8_files"].append(rel)
            continue
        text = rec.get("text")
        if text is None:
            continue
        if preloaded_texts_out is not None:
            try:
                rel_t = fp.relative_to(resolved_target).as_posix()
            except ValueError:
                rel_t = rel.replace("\\", "/")
            preloaded_texts_out[rel_t] = text
        f_list = gate._scan_text_lines(
            text,
            fp,
            allow_private_ip=bool(args.allow_private_ip),
            block_user_paths=bool(args.block_user_paths),
        )
        for finding in f_list:
            rule_m = re.search(r"\[([A-Za-z0-9_-]+)\]", finding)
            rule = rule_m.group(1) if rule_m else "UNKNOWN"
            line_m = re.search(r":(\d+) \[", finding)
            line_no = int(line_m.group(1)) if line_m else 1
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

    exempt_rel_dirs = _compute_exempt_prunable_ancestors(changed_files, base_root, resolved_target)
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
                if dname in _PYCACHE_HARD_SKIP_DIRS:
                    continue
                try:
                    rel_d = sub.relative_to(resolved_target).as_posix()
                except ValueError:
                    rel_d = dname
                if dname in _PYCACHE_PRUNABLE_DIRS and rel_d not in exempt_rel_dirs:
                    continue
                if dname == "__pycache__":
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
            file_cache=file_cache,
            max_bytes=max_file_bytes,
            prefetched_tracked_diff=prefetched_tracked_diff,
        )
        if collected is None:
            inline_omitted_reason = "inline_diff_collection_failed"
        elif collected == "":
            inline_omitted_reason = "empty_diff"
        else:
            candidate = collected[:16000]
            inline_block_user_paths = bool(args.block_user_paths or force_block_user_paths)
            mem_findings = gate._scan_text_lines(
                candidate, "inline_diff", allow_private_ip=bool(args.allow_private_ip), block_user_paths=inline_block_user_paths,
            )
            if not mem_findings:
                # Strip +/- unified diff markers so deleted/added secrets are caught too.
                unprefixed = [ln if ln.startswith(("+++", "---")) else (ln[1:] if ln.startswith(("+", "-")) else ln) for ln in candidate.split("\n")]
                mem_findings = gate._scan_text_lines(
                    "\n".join(unprefixed), "inline_diff", allow_private_ip=bool(args.allow_private_ip), block_user_paths=inline_block_user_paths,
                )
            inline_diff, inline_omitted_reason = (None, "suppressed_due_to_sanitize_findings") if mem_findings else (candidate, None)

    complete = bool(
        diff_complete and stats_complete and pycache["scan_complete"]
        and sanitize["io_errors_count"] == 0 and sanitize["skipped_count"] == 0
    )
    return {
        "stats_complete": stats_complete, "lines_added": lines_added,
        "lines_deleted": lines_deleted, "changed_lines": changed_lines,
        "encoding": encoding, "pycache": pycache, "sanitize": sanitize,
        "inline_diff": inline_diff, "inline_diff_omitted_reason": inline_omitted_reason,
        "complete": complete,
        "ok": bool(complete and encoding["ok"] and pycache["ok"] and sanitize["ok"]),
    }


def _detect_prev_round_blocked(session_dir: pathlib.Path, verify_plan: Optional[dict[str, Any]]) -> bool:
    """Read-only check whether the latest prior round in the session ended blocked."""
    from _audit_state.risk_router import _find_prev_round_dir, _is_round_status_blocked
    from _audit_state.round_parse import _extract_verify_version, _is_verify_exchange_dir
    cand = _find_prev_round_dir(session_dir, verify_plan, is_verify_fn=_is_verify_exchange_dir, version_fn=_extract_verify_version)
    if cand is None:
        return False
    from _audit_state.round_status import inspect_exchange_status
    return _is_round_status_blocked(inspect_exchange_status(cand))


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
    if args.write_verify_task is not None:
        from _audit_state.verify_pack import _prepare_verify_task_plan
        _pre_plan, _pre_err = _prepare_verify_task_plan(args, resolved_target, saved, saved)
        if _pre_err is not None or _pre_plan is None:
            print(f"[ERROR] {_pre_err}", file=sys.stderr)
            return 2
    diff_proc: Optional[subprocess.Popen[str]] = None
    if (args.preflight or args.write_verify_task is not None) and saved.get("mode") == "git" and not baseline_incomplete_reasons(saved):
        s_dirty = saved.get("dirty_count")
        s_dirty = len(saved.get("status_porcelain") or []) if (isinstance(s_dirty, bool) or not isinstance(s_dirty, int)) else s_dirty
        old_h, lh = saved.get("head_full") or "", _read_local_git_head(resolved_target)
        if (s_dirty == 0 and old_h and lh and lh[0] == "git" and lh[1] and lh[2] == old_h
                and isinstance(saved.get("git_root"), str)
                and _normalize_path_key(saved["git_root"]) == _normalize_path_key(str(lh[1]))):
            try:
                diff_proc = subprocess.Popen(
                    ["git", "--no-optional-locks", "-C", str(lh[1]), "-c", "core.quotepath=false",
                     "diff", "--no-color", "--numstat", "-p", "--unified=3", old_h],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, encoding="utf-8", errors="replace",
                )
            except OSError:
                diff_proc = None
    prefetched_diff_raw: Optional[str] = None
    try:
        current = compute_baseline(args.target)
    finally:
        if diff_proc is not None:
            try:
                d_out, _ = diff_proc.communicate(timeout=15)
                if diff_proc.returncode == 0:
                    prefetched_diff_raw = d_out or ""
            except Exception:
                try:
                    diff_proc.kill(); diff_proc.communicate(timeout=2)
                except Exception:
                    pass
    if saved.get("mode") == "git":
        saved_root = saved.get("git_root")
        cur_root = current.get("git_root")
        if isinstance(saved_root, str) and isinstance(cur_root, str) and _normalize_path_key(saved_root) != _normalize_path_key(cur_root):
            print("[ERROR] Baseline git_root mismatch: saved git_root differs from current.", file=sys.stderr)
            return 2

    verify_plan: Optional[dict[str, Any]] = None
    _assemble_and_write_verify_task: Any = None
    if args.write_verify_task is not None:
        from _audit_state.verify_pack import _assemble_and_write_verify_task, _prepare_verify_task_plan
        verify_plan, v_err = _prepare_verify_task_plan(args, resolved_target, saved, current)
        if v_err is not None or verify_plan is None:
            print(f"[ERROR] {v_err}", file=sys.stderr)
            return 2

    incomplete_reasons: list[str] = []
    for label, data in (("saved", saved), ("current", current)):
        incomplete_reasons.extend(baseline_incomplete_reasons(data, label=label))

    run_preflight = bool(args.preflight or verify_plan is not None)
    saved_session_dir = args.saved.resolve().parent
    prev_blocked = _detect_prev_round_blocked(saved_session_dir, verify_plan) if run_preflight else False
    if incomplete_reasons:
        payload: dict[str, Any] = {
            "drifted": None, "drifts": [], "changed_files": [],
            "diff_complete": False, "incomplete": incomplete_reasons,
        }
        advice_inc: Optional[dict[str, Any]] = None
        if run_preflight:
            payload["preflight"] = _build_diff_preflight(args, saved, current, resolved_target, [], False)
            from _audit_state.risk_router import reassess_post_diff
            advice_inc = reassess_post_diff(
                resolved_target, [], payload.get("preflight"), False, saved_session_dir.parent, prev_round_blocked=prev_blocked,
            )
            payload["verify_routing_advice"] = advice_inc
        if verify_plan is not None:
            rec_inc = (advice_inc or {}).get("recommended") if isinstance(advice_inc, dict) else {}
            eff_tier_inc = "heavy" if (isinstance(rec_inc, dict) and (rec_inc.get("review_tier") == "heavy" or rec_inc.get("verify_mode") == "dual")) else verify_plan["review_tier"]
            req_mode = verify_plan["requested_verify_mode"]
            override_reasons = (
                (["SINGLE_B_BLOCKED_HEAVY_TIER: review_tier=heavy requires dual-agent verification"] if eff_tier_inc == "heavy" else [])
                + ["SINGLE_B_BLOCKED_DIFF_INCOMPLETE: diff_complete=false requires dual-agent verification"]
            ) if req_mode == "single_b" else []
            payload["verify_task"] = {
                "written": False, "path": str(verify_plan["task_file_path"]),
                "verify_version": verify_plan["verify_version"], "review_tier": eff_tier_inc,
                "requested_verify_mode": req_mode, "effective_verify_mode": "dual",
                "verify_mode_overridden": bool(override_reasons), "override_reasons": override_reasons,
                "diff_complete": False, "inline_diff_included": False,
                "inline_diff_omitted_reason": "incomplete_baseline", "changed_files_count": 0,
                "b_verify_v1_effort": rec_inc.get("b_verify_v1_effort") if isinstance(rec_inc, dict) else None,
                "b_verify_v2_effort": rec_inc.get("b_verify_v2_effort") if isinstance(rec_inc, dict) else None,
            }
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 2
    drifts = diff_baselines(saved, current)
    changed_files, diff_complete, diff_warnings = compute_changed_files(saved, current, target=resolved_target)
    payload = {
        "drifted": bool(drifts), "drifts": drifts, "changed_files": changed_files,
        "diff_complete": diff_complete, "diff_warnings": diff_warnings,
    }
    preflight_data: Optional[dict[str, Any]] = None
    preloaded_texts: dict[str, str] = {}
    advice: Optional[dict[str, Any]] = None
    if run_preflight:
        preflight_data = _build_diff_preflight(
            args, saved, current, resolved_target, changed_files, diff_complete,
            force_block_user_paths=(verify_plan is not None),
            preloaded_texts_out=preloaded_texts, prefetched_diff_raw=prefetched_diff_raw,
        )
        payload["preflight"] = preflight_data
        from _audit_state.risk_router import reassess_post_diff
        c_root = current.get("git_root")
        cur_git_probe = ("git", pathlib.Path(c_root), None) if (current.get("mode") == "git" and isinstance(c_root, str) and c_root) else ("non-git", None, None)
        advice = reassess_post_diff(
            resolved_target, changed_files, preflight_data, diff_complete, saved_session_dir.parent,
            preloaded_texts=preloaded_texts, prev_round_blocked=prev_blocked, _git_probe=cur_git_probe,
        )
        payload["verify_routing_advice"] = advice
    if verify_plan is not None and preflight_data is not None:
        rec = (advice or {}).get("recommended") if isinstance(advice, dict) else None
        if isinstance(rec, dict) and (rec.get("review_tier") == "heavy" or rec.get("verify_mode") == "dual"):
            verify_plan["review_tier"] = "heavy"
        vt_info, vt_err = _assemble_and_write_verify_task(
            args=args, plan=verify_plan, drifted=bool(drifts),
            changed_files=changed_files, diff_complete=diff_complete, preflight=preflight_data,
        )
        if vt_err is not None or vt_info is None:
            print(f"[ERROR] {vt_err}", file=sys.stderr)
            return 2
        if isinstance(rec, dict):
            vt_info["b_verify_v1_effort"] = rec.get("b_verify_v1_effort")
            vt_info["b_verify_v2_effort"] = rec.get("b_verify_v2_effort")
        payload["verify_task"] = vt_info
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 1 if drifts else 0

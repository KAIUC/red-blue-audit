"""One-shot verify-vN 00-task.md planner, renderer, and atomic writer."""

from __future__ import annotations

import pathlib
import re
from typing import Any, Optional

from _audit_state.common import (
    MAX_VERIFY_VERSION, TASK_SLUG_FIELD_RE, _is_within_root, _is_writable_dir,
    _load_sanitize_gate_module, _probe_git_toplevel, _safe_rel_display,
    _write_text_exclusive_atomic, sanitize_slug,
)
from _audit_state.prefs import _resolve_effective_prefs_snapshot
from _audit_state.round_parse import _resolve_verify_review_tier, _task_fix_used


def _prepare_verify_task_plan(
    args: Any,
    resolved_target: pathlib.Path,
    saved: dict[str, Any],
    current: dict[str, Any],
) -> tuple[Optional[dict[str, Any]], Optional[str]]:
    """P4-05: validate --write-verify-task path/version/tier/slug before writing."""
    raw_dest: pathlib.Path = args.write_verify_task
    try:
        if raw_dest.suffix.lower() == ".md":
            task_file_path = raw_dest.resolve()
            verify_dir_path = task_file_path.parent
        else:
            verify_dir_path = raw_dest.resolve()
            task_file_path = verify_dir_path / "00-task.md"
    except OSError as exc:
        return None, f"Unable to resolve --write-verify-task ({exc.__class__.__name__})"

    if _is_within_root(verify_dir_path, resolved_target) or _is_within_root(
        task_file_path, resolved_target
    ):
        return None, "--write-verify-task must be outside the target project (repo-external)."

    git_roots: list[pathlib.Path] = []
    for src in (current.get("git_root"), saved.get("git_root")):
        if isinstance(src, str) and src:
            try:
                git_roots.append(pathlib.Path(src).resolve())
            except OSError:
                git_roots.append(pathlib.Path(src))
    if not git_roots:
        _gstate, gtop, _gerr = _probe_git_toplevel(resolved_target)
        if gtop is not None:
            try:
                git_roots.append(gtop.resolve())
            except OSError:
                git_roots.append(gtop)
    for gr in git_roots:
        if _is_within_root(verify_dir_path, gr) or _is_within_root(task_file_path, gr):
            return None, "--write-verify-task must be outside the git root."

    if not _is_writable_dir(verify_dir_path):
        return None, f"--write-verify-task directory is not writable: {verify_dir_path}"
    if task_file_path.exists() or task_file_path.is_symlink():
        return None, f"Verify task already exists; refusing to overwrite: {task_file_path}"

    if args.verify_version is not None:
        v_ver = int(args.verify_version)
    else:
        vm = re.fullmatch(r"verify-v(\d+)", verify_dir_path.name)
        v_ver = int(vm.group(1)) if vm else 1
    if v_ver < 1 or v_ver > MAX_VERIFY_VERSION:
        return None, f"--verify-version must be between 1 and {MAX_VERIFY_VERSION}, got {v_ver}"

    parent_task_text = ""
    parent_task_file = verify_dir_path.parent / "00-task.md"
    if parent_task_file.is_file():
        try:
            parent_task_text = parent_task_file.read_text(encoding="utf-8-sig", errors="replace")
        except OSError:
            parent_task_text = ""

    if args.fix_used is not None:
        if args.fix_used < 0:
            return None, "--fix-used must be >= 0"
        eff_fix_used = int(args.fix_used)
    elif parent_task_text:
        eff_fix_used = _task_fix_used(parent_task_text)
    else:
        eff_fix_used = 0

    eff_tier = _resolve_verify_review_tier(
        verify_dir_path,
        "",
        explicit_override=args.review_tier,
        default_fallback=_resolve_effective_prefs_snapshot()["review_tier"],
        force_check_parent=True,
    )

    eff_slug = ""
    if args.task_slug:
        eff_slug = sanitize_slug(args.task_slug, max_len=48, fallback="verify")
    elif parent_task_text:
        for tln in parent_task_text.splitlines():
            tm = TASK_SLUG_FIELD_RE.search(tln)
            if tm:
                cand = tm.group(1).strip().strip("`*_ ")
                if cand and not (cand.startswith("<") and cand.endswith(">")):
                    eff_slug = sanitize_slug(cand, max_len=48, fallback="verify")
                    break
    if not eff_slug:
        eff_slug = sanitize_slug(verify_dir_path.parent.name, max_len=48, fallback="verify")

    req_mode = args.verify_mode if args.verify_mode else ("dual" if eff_tier == "heavy" else "single_b")

    return {
        "verify_dir_path": verify_dir_path,
        "task_file_path": task_file_path,
        "verify_version": v_ver,
        "review_tier": eff_tier,
        "requested_verify_mode": req_mode,
        "task_slug": eff_slug,
        "fix_used": eff_fix_used,
    }, None


def _render_verify_task_markdown(
    *,
    verify_version: int,
    review_tier: str,
    requested_verify_mode: str,
    effective_verify_mode: str,
    override_reasons: list[str],
    diff_complete: bool,
    drifted: bool,
    fix_used: int,
    task_slug: str,
    changed_files: list[dict[str, Any]],
    preflight: dict[str, Any],
    inline_diff: Optional[str],
    inline_diff_omitted_reason: Optional[str],
) -> str:
    """Render sanitized UTF-8 LF verify-v{V}/00-task.md with zero host paths."""
    dc_str = "true" if diff_complete else "false"
    drifted_str = "true" if drifted else "false"
    mode_note = (
        f"请求 `{requested_verify_mode}`，已由脚本级硬拦截强制覆写为 `dual`（{'; '.join(override_reasons)}）"
        if override_reasons
        else f"请求 `{requested_verify_mode}`，按 `{effective_verify_mode}` 执行"
    )

    lines: list[str] = [
        f"# 红蓝对抗改后复验任务单（verify-v{verify_version}/00-task.md）",
        "",
        "protocol=v2",
        "审查端数：2",
        f"阶段：verify-v{verify_version}",
        f"review_tier={review_tier}",
        f"verify_mode={effective_verify_mode}",
        f"diff_complete={dc_str}",
        f"fix_used={fix_used}",
        "",
        f"- **任务标识（Slug）**：`{task_slug}`",
        f"- **复验分流**：`verify_mode={effective_verify_mode}`（{mode_note}）",
        f"- **基线变更摘要**：`drifted={drifted_str}`，`diff_complete={dc_str}`，变更文件数 `{len(changed_files)}`",
        "- **复验范围说明**：严格聚焦下方脱敏相对路径变更白名单及直接上下游调用链；`verify-v2` 锁纯回归验收（无 `verify-v3`）。",
        "",
        "## 本次审查目标（改后独立盲验）",
        "",
        "> 对照父目录 `final-plan.md` 与 `baseline.json`，直接消费下方真实变更白名单与 `--preflight` 体检单执行严格只读改后盲验；遵循「无真实可触发阻塞 Bug 即放行」与 `SKILL.md` SSOT 硬红线表。",
        "",
        "## 真实变更文件白名单（脱敏相对路径）",
        "",
    ]

    if changed_files:
        lines.append("| 状态 | 相对路径 | 旧路径 |")
        lines.append("| :--- | :--- | :--- |")
        for entry in changed_files:
            st = str(entry.get("status") or "modified").replace("|", "/")
            rp = _safe_rel_display(entry.get("path"))
            op = _safe_rel_display(entry.get("old_path")) or "—"
            lines.append(f"| `{st}` | `{rp}` | `{op}` |")
    else:
        lines.append("- （无变更文件）")

    enc = preflight.get("encoding") or {}
    pyc = preflight.get("pycache") or {}
    san = preflight.get("sanitize") or {}
    lines.extend([
        "",
        "## 结构化体检单摘要（`diff-baseline --preflight`）",
        "",
        f"- `complete`: `{str(bool(preflight.get('complete'))).lower()}`｜`ok`: `{str(bool(preflight.get('ok'))).lower()}`",
        f"- `stats`: `stats_complete={str(bool(preflight.get('stats_complete'))).lower()}`, `lines_added={preflight.get('lines_added', 0)}`, `lines_deleted={preflight.get('lines_deleted', 0)}`, `changed_lines={preflight.get('changed_lines', 0)}`",
        f"- `encoding`: `ok={str(bool(enc.get('ok'))).lower()}`, `utf8={str(bool(enc.get('utf8'))).lower()}`, `bom={len(enc.get('bom_files') or [])}`, `crlf={len(enc.get('crlf_files') or [])}`, `invalid_utf8={len(enc.get('invalid_utf8_files') or [])}`",
        f"- `pycache`: `ok={str(bool(pyc.get('ok'))).lower()}`, `scan_complete={str(bool(pyc.get('scan_complete'))).lower()}`, `pycache_dirs={pyc.get('pycache_dirs', 0)}`, `pyc_files={pyc.get('pyc_files', 0)}`",
        f"- `sanitize`: `ok={str(bool(san.get('ok'))).lower()}`, `exit_code={san.get('exit_code', 0)}`, `scanned_files={san.get('scanned_files', 0)}`, `findings_count={san.get('findings_count', 0)}`, `skipped_count={san.get('skipped_count', 0)}`, `io_errors_count={san.get('io_errors_count', 0)}`",
    ])
    for finding in (san.get("findings") or [])[:20]:
        fp_rel = _safe_rel_display(finding.get("path"))
        f_line = finding.get("line", 1)
        f_rule = finding.get("rule", "UNKNOWN")
        lines.append(f"  - `{fp_rel}:{f_line}` `[{f_rule}]`")

    if inline_diff:
        diff_lines_cnt = len(inline_diff.splitlines())
        trunc_note = "，已按完整 hunk 截断" if preflight.get("inline_diff_truncated") else ""
        lines.append(f"- `inline_diff`: `included`（{diff_lines_cnt} 行，`<200` 行净增删直嵌{trunc_note}）")
        # Choose a Markdown fence longer than any consecutive backtick run in inline_diff.
        runs = re.findall(r"`+", inline_diff)
        fence = "`" * max(3, max((len(r) for r in runs), default=0) + 1)
        lines.extend([
            "",
            "## 内联脱敏精简 Diff（<200 行）",
            "",
            f"{fence}diff",
            inline_diff.rstrip("\n"),
            fence,
        ])
    else:
        reason = inline_diff_omitted_reason or "omitted"
        lines.append(f"- `inline_diff`: `omitted`（原因：`{reason}`）")

    return "\n".join(lines) + "\n"


def _assemble_and_write_verify_task(
    *,
    args: Any,
    plan: dict[str, Any],
    drifted: bool,
    changed_files: list[dict[str, Any]],
    diff_complete: bool,
    preflight: dict[str, Any],
) -> tuple[Optional[dict[str, Any]], Optional[str]]:
    """P4-05: enforce hard-override, secondary sanitize gate, and exclusive atomic write."""
    eff_tier: str = plan["review_tier"]
    req_mode: str = plan["requested_verify_mode"]
    override_reasons: list[str] = []
    eff_mode = req_mode
    if req_mode == "single_b":
        if eff_tier == "heavy":
            override_reasons.append(
                "SINGLE_B_BLOCKED_HEAVY_TIER: review_tier=heavy requires dual-agent verification"
            )
        if not diff_complete:
            override_reasons.append(
                "SINGLE_B_BLOCKED_DIFF_INCOMPLETE: diff_complete=false requires dual-agent verification"
            )
        if not preflight.get("ok", True):
            override_reasons.append(
                "SINGLE_B_BLOCKED_PREFLIGHT_FAILED: preflight.ok=false requires dual-agent verification"
            )
        if override_reasons:
            eff_mode = "dual"

    inline_diff: Optional[str] = preflight.get("inline_diff")
    inline_reason: Optional[str] = preflight.get("inline_diff_omitted_reason")

    doc_text = _render_verify_task_markdown(
        verify_version=plan["verify_version"],
        review_tier=eff_tier,
        requested_verify_mode=req_mode,
        effective_verify_mode=eff_mode,
        override_reasons=override_reasons,
        diff_complete=diff_complete,
        drifted=drifted,
        fix_used=plan["fix_used"],
        task_slug=plan["task_slug"],
        changed_files=changed_files,
        preflight=preflight,
        inline_diff=inline_diff,
        inline_diff_omitted_reason=inline_reason,
    )

    gate = _load_sanitize_gate_module()
    doc_findings = gate._scan_text_lines(
        doc_text,
        "00-task.md",
        allow_private_ip=bool(args.allow_private_ip),
        block_user_paths=True,
    )
    if doc_findings and inline_diff is not None:
        inline_diff = None
        inline_reason = "suppressed_due_to_sanitize_findings"
        preflight["inline_diff"] = None
        preflight["inline_diff_omitted_reason"] = inline_reason
        doc_text = _render_verify_task_markdown(
            verify_version=plan["verify_version"],
            review_tier=eff_tier,
            requested_verify_mode=req_mode,
            effective_verify_mode=eff_mode,
            override_reasons=override_reasons,
            diff_complete=diff_complete,
            drifted=drifted,
            fix_used=plan["fix_used"],
            task_slug=plan["task_slug"],
            changed_files=changed_files,
            preflight=preflight,
            inline_diff=None,
            inline_diff_omitted_reason=inline_reason,
        )
        doc_findings = gate._scan_text_lines(
            doc_text,
            "00-task.md",
            allow_private_ip=bool(args.allow_private_ip),
            block_user_paths=True,
        )
    if doc_findings:
        rules = sorted({
            m.group(1)
            for f in doc_findings
            for m in (re.search(r"\[([A-Za-z0-9_-]+)\]", f),)
            if m
        })
        rule_summary = ",".join(rules) if rules else "SANITIZE_FINDING"
        return None, (
            f"Refusing to write verify task: rendered 00-task.md failed sanitize gate "
            f"({len(doc_findings)} finding(s): {rule_summary})"
        )

    verify_dir_path: pathlib.Path = plan["verify_dir_path"]
    task_file_path: pathlib.Path = plan["task_file_path"]
    try:
        verify_dir_path.mkdir(parents=True, exist_ok=True)
        w_status = _write_text_exclusive_atomic(task_file_path, doc_text)
    except OSError as exc:
        return None, f"Unable to write verify task ({exc.__class__.__name__})"
    if w_status == "exists":
        return None, f"Verify task already exists; refusing to overwrite: {task_file_path}"

    return {
        "written": True,
        "path": str(task_file_path),
        "verify_version": plan["verify_version"],
        "review_tier": eff_tier,
        "requested_verify_mode": req_mode,
        "effective_verify_mode": eff_mode,
        "verify_mode_overridden": bool(override_reasons),
        "override_reasons": override_reasons,
        "diff_complete": diff_complete,
        "inline_diff_included": inline_diff is not None,
        "inline_diff_omitted_reason": None if inline_diff is not None else inline_reason,
        "changed_files_count": len(changed_files),
    }, None

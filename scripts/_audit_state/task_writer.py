"""Repo-external 00-task.md planner, sanitizer, and exclusive atomic writer."""

from __future__ import annotations

import json
import pathlib
import re
from typing import Any, Optional

from _audit_state.common import (
    _is_within_root,
    _is_writable_dir,
    _load_sanitize_gate_module,
    _safe_rel_display,
    _write_text_exclusive_atomic,
)

MAX_CONSTRAINTS_ITEMS = 6
MAX_CONSTRAINT_LEN = 200
_LOCAL_META_PREFIXES = (
    "- **目标项目绝对路径**：",
    "- **交换目录绝对路径**：",
    "- **完整基线文件**：",
)


def _normalize_constraints(raw_items: Optional[list[str]]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for raw in raw_items or []:
        for line in str(raw).replace("\r\n", "\n").replace("\r", "\n").split("\n"):
            cleaned = re.sub(r"[\t]+", " ", line).strip().lstrip("-*• ").strip()
            if not cleaned:
                continue
            cleaned = cleaned[:MAX_CONSTRAINT_LEN]
            if cleaned not in seen:
                seen.add(cleaned)
                out.append(cleaned)
                if len(out) >= MAX_CONSTRAINTS_ITEMS:
                    return out
    return out


def prepare_task_write_target(
    raw_write_task: Any,
    write_dir: Optional[pathlib.Path],
    resolved_target: pathlib.Path,
    git_top: Optional[pathlib.Path],
) -> tuple[Optional[pathlib.Path], Optional[str]]:
    """Validate --write-task destination: repo-external, writable, non-symlink, non-existing."""
    if raw_write_task == "__AUTO__":
        if write_dir is None:
            return None, "--write-task without a path requires --write-dir."
        raw_dest = write_dir / "00-task.md"
    else:
        cand = pathlib.Path(str(raw_write_task))
        if cand.is_symlink():
            return None, f"--write-task refuses symlink path: {cand}"
        raw_dest = cand if cand.suffix.lower() == ".md" else (cand / "00-task.md")

    if raw_dest.is_symlink() or raw_dest.parent.is_symlink():
        return None, f"--write-task refuses symlink target or parent: {raw_dest}"
    try:
        parent_resolved = raw_dest.parent.resolve()
        task_path = parent_resolved / raw_dest.name
    except OSError as exc:
        return None, f"Unable to resolve --write-task ({exc.__class__.__name__})"

    if _is_within_root(parent_resolved, resolved_target) or _is_within_root(task_path, resolved_target):
        return None, "--write-task must be outside the target project (repo-external)."

    if git_top is not None:
        try:
            git_top_res = git_top.resolve()
        except OSError:
            git_top_res = git_top
        if _is_within_root(parent_resolved, git_top_res) or _is_within_root(task_path, git_top_res):
            return None, "--write-task must be outside the git root."

    if not _is_writable_dir(parent_resolved):
        return None, f"--write-task directory is not writable: {parent_resolved}"
    if task_path.exists() or task_path.is_symlink():
        return None, f"Task file already exists; refusing to overwrite: {task_path}"
    return task_path, None


def render_design_task_markdown(
    *,
    resolved_target: pathlib.Path,
    exchange_dir: pathlib.Path,
    slugs: dict[str, str],
    baseline_summary: dict[str, Any],
    guardrails: list[str],
    review_tier: str,
    goal: str,
    constraints: list[str],
    scope: str,
    whitelist_summary: Optional[dict[str, Any]] = None,
) -> str:
    """Render 00-task.md design skeleton aligned with templates-debate.md."""
    goal_clean = re.sub(r"\r\n?", "\n", (goal or "").strip())
    scope_clean = re.sub(r"[\r\n]+", " ", (scope or "").strip()) or "按白名单与基线确定"
    usable_str = "true" if baseline_summary.get("usable_for_diff", True) else "false"
    safe_summary = dict(baseline_summary)
    if isinstance(safe_summary.get("target"), str):
        safe_summary["target"] = "<TARGET_PROJECT>"
    if isinstance(safe_summary.get("git_root"), str):
        safe_summary["git_root"] = "<GIT_ROOT>"
    summary_json = json.dumps(safe_summary, ensure_ascii=False, indent=2)

    lines: list[str] = [
        "# 红蓝对抗审查任务单（00-task.md）",
        "",
        "protocol=v2",
        "审查端数：2",
        "阶段：design",
        "pending_publish=false",
        f"review_tier={review_tier}",
        "fix_used=0",
        "",
        f"- **目标项目绝对路径**：`{resolved_target}`",
        f"- **任务标识（Slug）**：`{slugs.get('task_slug', 'audit')}`",
        f"- **交换目录绝对路径**：`{exchange_dir}`",
        f"- **完整基线文件**：`{exchange_dir / 'baseline.json'}`",
        f"- **审查范围（Scope）**：`{scope_clean}`",
        "",
        "## 本次审查目标（原样透传，禁 A 线索；敏感字面量先脱敏）",
        "",
    ]
    if goal_clean:
        for gl in goal_clean.split("\n"):
            lines.append(f"> {gl}" if gl else ">")
    else:
        lines.append("> <待补充本次审查目标>")

    lines.extend([
        "",
        "### 历史项目保护点备忘（可选；`init-info` 带入，<=8 条）",
        "",
    ])
    if guardrails:
        for item in guardrails[:8]:
            clean_g = re.sub(r"[\r\n]+", " ", str(item)).strip()[:160]
            if clean_g:
                lines.append(f"- {clean_g}")
    else:
        lines.append("> （无历史保护点）")

    lines.extend([
        "",
        "### 用户已确认背景与硬约束（可选，3–6 条客观边界）",
        "",
    ])
    if constraints:
        for item in constraints:
            lines.append(f"- {item}")
    else:
        lines.append("> （无额外背景硬约束）")

    if isinstance(whitelist_summary, dict) and whitelist_summary.get("items"):
        lines.extend([
            "",
            "### 客观白名单元数据导航（仅路径/行数/字节，零源码正文）",
            "",
            "| 相对路径 | 行数 | 字节数 | 状态 |",
            "| :--- | ---: | ---: | :--- |",
        ])
        for it in whitelist_summary["items"]:
            rp = _safe_rel_display(it.get("rel_path"))
            lc = it.get("lines")
            sz = it.get("bytes")
            st_lbl = str(it.get("status") or "ok")
            lines.append(f"| `{rp}` | `{lc if lc is not None else '-'}` | `{sz if sz is not None else '-'}` | `{st_lbl}` |")

    lines.extend([
        "",
        "## 客观基线摘要与机械预检",
        "",
        "```json",
        summary_json,
        "```",
        "",
        f"- **基线可用性**：`usable_for_diff={usable_str}`",
        "- **只读机械预检**：`未执行`",
    ])
    return "\n".join(lines) + "\n"


_SANITIZE_GATE_CACHE: Any = None


def _get_sanitize_gate() -> Any:
    global _SANITIZE_GATE_CACHE
    if _SANITIZE_GATE_CACHE is None:
        _SANITIZE_GATE_CACHE = _load_sanitize_gate_module()
    return _SANITIZE_GATE_CACHE


def sanitize_and_validate_task_doc(
    doc_text: str,
    *,
    allow_private_ip: bool = False,
) -> list[str]:
    """Two-layer sanitize preflight: whole doc for secrets/IPs, free-text for user paths."""
    gate = _get_sanitize_gate()
    findings = list(gate._scan_text_lines(
        doc_text,
        "00-task.md",
        allow_private_ip=bool(allow_private_ip),
        block_user_paths=False,
    ))
    exempted: set[str] = set()
    in_header = True
    free_lines: list[str] = []
    for ln in doc_text.split("\n"):
        if ln.startswith("## 本次审查目标"):
            in_header = False
        if in_header:
            matched_prefix = next((p for p in _LOCAL_META_PREFIXES if ln.startswith(p) and p not in exempted), None)
            if matched_prefix is not None:
                exempted.add(matched_prefix)
                free_lines.append("")
                continue
        free_lines.append(ln)
    free_findings = gate._scan_text_lines(
        "\n".join(free_lines),
        "00-task.md:free-text",
        allow_private_ip=bool(allow_private_ip),
        block_user_paths=True,
    )
    for f in free_findings:
        if f not in findings:
            findings.append(f)
    return findings


def prepare_and_sanitize_design_task(
    *,
    raw_write_task: Any,
    write_dir: Optional[pathlib.Path],
    resolved_target: pathlib.Path,
    git_top: Optional[pathlib.Path],
    slugs: dict[str, str],
    baseline_summary: dict[str, Any],
    guardrails: list[str],
    review_tier: str,
    goal: str,
    raw_constraints: Optional[list[str]],
    scope: str,
    whitelist_summary: Optional[dict[str, Any]] = None,
    allow_private_ip: bool = False,
) -> tuple[Optional[dict[str, Any]], Optional[str]]:
    """Validate destination, render 00-task.md, and run sanitize preflight before any write."""
    task_path, path_err = prepare_task_write_target(
        raw_write_task, write_dir, resolved_target, git_top
    )
    if path_err is not None or task_path is None:
        return None, path_err

    constraints = _normalize_constraints(raw_constraints)
    exchange_dir = write_dir if write_dir is not None else task_path.parent
    doc_text = render_design_task_markdown(
        resolved_target=resolved_target,
        exchange_dir=exchange_dir,
        slugs=slugs,
        baseline_summary=baseline_summary,
        guardrails=guardrails,
        review_tier=review_tier,
        goal=goal,
        constraints=constraints,
        scope=scope,
        whitelist_summary=whitelist_summary,
    )
    findings = sanitize_and_validate_task_doc(doc_text, allow_private_ip=allow_private_ip)
    if findings:
        rules = sorted({
            m.group(1) for f in findings
            if (m := re.search(r"\[([A-Za-z0-9_-]+)\]", f))
        }) or ["SANITIZE"]
        return None, (
            f"Refusing to write 00-task.md due to sanitize preflight findings "
            f"({len(findings)} hit(s): {', '.join(rules)})."
        )
    return {
        "task_path": task_path,
        "doc_text": doc_text,
        "review_tier": review_tier,
        "constraints_count": len(constraints),
    }, None


def commit_design_task(prepared: dict[str, Any]) -> tuple[Optional[dict[str, Any]], Optional[str]]:
    """Atomically write prepared 00-task.md exclusively without overwriting."""
    task_path: pathlib.Path = prepared["task_path"]
    try:
        task_path.parent.mkdir(parents=True, exist_ok=True)
        status = _write_text_exclusive_atomic(task_path, prepared["doc_text"])
    except OSError as exc:
        return None, f"Unable to write 00-task.md ({exc.__class__.__name__})"
    if status == "exists":
        return None, f"Task file already exists; refusing to overwrite: {task_path}"
    return {
        "written": True,
        "path": str(task_path),
        "review_tier": prepared["review_tier"],
        "sanitized": True,
        "constraints_count": prepared["constraints_count"],
    }, None

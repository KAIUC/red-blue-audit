#!/usr/bin/env python3
"""Read-only deterministic state, baseline, slug & ledger checker for red-blue-audit.

Zero third-party dependencies, Python 3.9+ compatible.
Never modifies <TARGET_PROJECT> or <EXCHANGE_DIR>; outputs deterministic diagnostics only.

Subcommands (F-03: four orthogonal entries only):
  init-info     One-shot read-only bootstrap returning exchange root, slugs, baseline & summary
  diff-baseline Compare current target project against saved baseline.json (exit 0/1/2)
  check-round   Combined single-process status + ledger-check; supports --find-active/--root
  prefs         Inspect/manage the external skill preference file (show/set/reset/probe)
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import pathlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from typing import Any, Optional

ENV_EXCHANGE_ROOT = "RED_BLUE_AUDIT_ROOT"
USER_PREFS_PATH = pathlib.Path.home() / ".gemini" / "red-blue-audit.user.json"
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

ROUND_FILE_RE = re.compile(r"^r([1-9]\d*)-agent-([ab])\.md$", re.IGNORECASE)
# V1-01①: anchored whole-line sign-off match (trailing `$` + fullmatch); strips
# Markdown decorations first (rejects 全面达成一致尚待确认-style prefix acceptances).
SIGN_OFF_RE = re.compile(r"^全面达成一致(?:\s*[（(]\s*零剩余纷争\s*[）)])?$")
# V1-10①: pure-Python lead/trail strip character sets (no regex backtracking).
_SIGN_OFF_LEAD_CHARS = " \t#>*+-•"
_SIGN_OFF_TRAIL_CHARS = " \t#>*+-•。．，,、：:；;！!"
BLIND_PROOF_RE = re.compile(r"盲审自证")
DISPUTE_HEADER_RE = re.compile(r"仍有\s*\d+\s*项")
# Deterministic explicit ASCII protocol marker for line-leading body dispute signaling
# (replaces legacy Chinese natural-language negation / retraction regexes).
EXPLICIT_DISPUTE_TOKEN = "[DISPUTE]"
_DISPUTE_LEAD_CHARS = " \t#>*+-•`"
HEADING_LINE_RE = re.compile(r"^#{1,6}\s*\S")
DIVIDER_LINE_RE = re.compile(r"^[-=*_~]{3,}\s*$")
_GENERIC_EMPTY_BODY_RE = re.compile(
    r"^(?:见以上汇总|见上|同上|如上|略|无|ok|done|已阅|同意|全部同意|无异议)[。！!.\s]*$",
    re.IGNORECASE,
)

ID_A_RE = re.compile(r"(?<![A-Za-z0-9_-])(A-\d{1,3})(?![A-Za-z0-9_-])")
ID_B_RE = re.compile(r"(?<![A-Za-z0-9_-])(B-?\d{1,3})(?![A-Za-z0-9_-])")
# V1-07③: history-side extraction variant -- circled/superscript suffix marks a
# sub-item citation rather than a standalone ledger ID.
_ID_TAIL_GUARD = r"[A-Za-z0-9_\-\u2460-\u24ff\u00b2\u00b3\u00b9\u2070-\u209c]"
ID_A_REF_RE = re.compile(r"(?<![A-Za-z0-9_-])(A-\d{1,3})(?!" + _ID_TAIL_GUARD + r")")
ID_B_REF_RE = re.compile(r"(?<![A-Za-z0-9_-])(B-?\d{1,3})(?!" + _ID_TAIL_GUARD + r")")

# F-09: single-line task/stage/round/digest identity anchor binding.
ID_ANCHOR_RE = re.compile(
    r"\[ID-ANCHOR\]\s*task=([^|\r\n]+?)\s*\|\s*stage=([^|\r\n]+?)\s*\|\s*"
    r"round=R([1-9]\d*)\s*\|\s*digest=([0-9a-fA-F]{6,64})"
)

# F-05/B-04: strict standalone verdict-line patterns for verify-v{V} directories.
VERIFY_PASS_LINE_RE = re.compile(r"^改后复验(?:通过|零问题)(?:\s*[（(][^）)\r\n]*[）)])?$")
VERIFY_PENDING_LINE_RE = re.compile(r"^改后复验待核实(?:\s*[（(][^）)\r\n]*[）)])?$")
VERIFY_BLOCK_LINE_RE = re.compile(r"^改后复验(?:不通过|发现\s*[1-9]\d*\s*项)(?:[^\r\n]*)?$")
VERIFY_PASS_RE = VERIFY_PASS_LINE_RE
VERIFY_BLOCK_RE = VERIFY_BLOCK_LINE_RE
VERIFY_TASK_HINT_RE = re.compile(r"改后复验(?:轮次|独立目录)|verify-v[1-9]\d*")
_VERIFY_P0_SECTION_RE = re.compile(r"^#{1,4}\s*.*(?:P0|阻断清单|已证实问题|阻断项)")
_VERIFY_NON_P0_SECTION_RE = re.compile(r"^#{1,4}\s*.*(?:核销|驳回|保护点|辅助评分|剩余风险|未检项|脱敏门禁)")
_VERIFY_P0_ITEM_RE = re.compile(
    r"^(?:#{1,4}\s*|(?:[-*•]\s*|\d+[.)]\s*|\d+、\s*))"
    r"[\*`]*(?:(?:\[|【|\(|（)?\s*P0\s*(?:\]|】|\)|）)?[\*`]*\s*[:：\-—｜|]?\s*)?"
    r"[\*`]*([AB]-\d{1,3})(?![0-9A-Za-z_])"
)
_VERIFY_EXPLICIT_P0_TAG_RE = re.compile(r"(?:P0|阻断)")
# F-01: explicit bracketed [P0] protocol marker -- the ONLY P0 form allowed to count
# inside a non-P0 section (剩余风险/未检项/核销/保护点/辅助评分).
_VERIFY_EXPLICIT_BRACKET_P0_RE = re.compile(r"[\[（(【]\s*P0\s*[\]）)】]")
_VERIFY_NON_BLOCKER_TAG_RE = re.compile(
    r"(?:原\s*P0|0\s*项?\s*(?:P0|阻断)|零\s*(?:P0|阻断)|无\s*(?:P0|阻断)|非\s*(?:P0|阻断)|不\s*阻断|已核销|已修复|已驳回|已关闭|历史(?:遗留|引用))"
)
TASK_SLUG_FIELD_RE = re.compile(
    r"任务标识(?:（Slug）|\(Slug\))?[\*_`\s]*[：:][\*_\s]*`?([^`\r\n]+?)`?[\*_\s]*$"
)
# F-09: explicit ASCII marker for an incomplete R1 review (blocks fast-close).
REVIEW_INCOMPLETE_TOKEN = "[REVIEW-INCOMPLETE]"
# F-03: new-protocol task detection (explicit protocol header or formal skeleton).
_NEW_PROTOCOL_TASK_RE = re.compile(r"protocol\s*[=：:]\s*v2|##\s*本次审查目标")
# F-10/B-04: single-window (single-agent) mode explicit markers in 00-task.md metadata.
# The reviewer-count field (审查端数/reviewer_count) is authoritative and never
# overridden by prose; a bare '单窗口' only counts as a dedicated mode line, never
# as a substring of task slugs or review-scope prose. Tolerates Markdown bold/italic
# decorations and a digit boundary so '审查端数：10' is NOT mistaken for '审查端数：1'.
_REVIEWER_COUNT_RE = re.compile(r"(?:审查端数|reviewer_count)[*_`\s]*[：:][\s*_`]*(\d+)(?!\d)", re.IGNORECASE)
_SINGLE_AGENT_MODE_LINE_RE = re.compile(
    r"^(?:[-*•]\s*)?[*_`]*?(?:运行模式|审查模式|模式|mode)[*_`\s]*[：:][\s*_`]*单窗口|^(?:[-*•]\s*)?[*_`]*?单窗口(?:\s*[（(]single-agent[）)])?[*_`\s]*$",
    re.IGNORECASE | re.MULTILINE,
)
# F-11: explicit pending-implementation stage marker (top metadata area only).
_STAGE_PENDING_IMPL_RE = re.compile(r"stage[*_`\s]*[=：:][\s*_`]*pending_impl(?![A-Za-z0-9_])", re.IGNORECASE)
# F-04/B-09: explicit pending-publish marker in 00-task.md top metadata. While set,
# find_active_exchange_dirs() keeps the task recoverable even after verify-v*/final-plan.md exists.
_PENDING_PUBLISH_RE = re.compile(
    r"pending_publish[*_`\s]*[=：:][\s*_`]*(?:true|yes|1)(?![A-Za-z0-9_])"
    r"|待发布[*_`\s]*[：:][\s*_`]*(?:是|true|yes)(?![A-Za-z0-9_])",
    re.IGNORECASE,
)
# F-07: external per-project guardrails memory limits and deterministic validation.
MAX_GUARDRAILS_ITEMS = 8
MAX_GUARDRAIL_ITEM_LEN = 160
PROJECT_MEMORY_DIR_NAME = "_project-memory"
PROJECT_MEMORY_SCHEMA_VERSION = 1
_GUARDRAIL_FORBIDDEN_TOKENS = (
    "[user-approved]",
    "[re-signed]",
    "[user-revoked]",
    "[dispute]",
    "[id-anchor]",
    "protocol=",
)
_GUARDRAIL_USER_PATH_RE = re.compile(
    r"(?:^|[^A-Za-z0-9])(?:[A-Za-z]:[\\/]|\\\\[A-Za-z0-9]|/(?:Users|home|root)/|~/|%USERPROFILE%)",
    re.IGNORECASE,
)
_GUARDRAIL_EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+\-*])"
    r"([A-Za-z0-9][A-Za-z0-9._%+\-*]{0,63})@"
    r"((?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}|localhost)"
    r"(?![A-Za-z0-9\-])"
)
_SAFE_EMAIL_DOMAINS = frozenset({"example.com", "example.org", "example.net"})

# F-02/F-03: structured sign-off & disposition vocabularies.
SIGN_OFF_AGREE_STANCES = frozenset({"同意", "认账", "同意/认账", "agree"})
SIGN_OFF_DISPUTE_STANCES = frozenset({
    "反驳", "源码反驳", "折中", "更优折中方案", "解冻",
    "待核实", "暂缓", "不同意", "refute", "compromise", "unfreeze", "disputed",
})
_UNFREEZE_STANCES = frozenset({"解冻", "unfreeze"})
_DISPOSITION_MAP = {
    "采纳": "ADOPT",
    "实施": "ADOPT",
    "落地": "ADOPT",
    "保留采纳": "ADOPT",
    "adopt": "ADOPT",
    "accept": "ADOPT",
    "驳回": "REJECT",
    "不做": "REJECT",
    "否决": "REJECT",
    "不采纳": "REJECT",
    "reject": "REJECT",
    "暂缓": "DEFER",
    "备忘": "DEFER",
    "实验": "DEFER",
    "延后": "DEFER",
    "defer": "DEFER",
    "待拍板": "USER_DECIDE",
    "待用户拍板": "USER_DECIDE",
    "用户拍板": "USER_DECIDE",
    "user_decide": "USER_DECIDE",
}
# F-02: strict disposition-cell parsing -- split conflict candidates on '/' or '、',
# strip parenthetical supplements, then accept ONLY exact _DISPOSITION_MAP hits.
# No unbounded Chinese substring scan: '暂不实施'/'未采纳'/'暂不落地' are rejected.
_DISP_CONFLICT_SPLIT_RE = re.compile(r"[/、／]")
_DISP_PAREN_STRIP_RE = re.compile(r"[（(]")
_DISP_CELL_TAIL_STRIP = " \t#>*+-•。．，,：:；;！!？?"
# F-02: line-scan token boundary for A-state lines ('A-01 高 FROZEN 驳回') --
# token-split then exact map hits only (never substring-matches unknown words).
_DISP_LINE_TOKEN_RE = re.compile(r"[^0-9A-Za-z_\u4e00-\u9fff]+")
_A_STATE_TOKEN_RE = re.compile(r"\b(PENDING_B|DISPUTED|FROZEN|REJECTED|USER_DECIDE)\b")
_SEVERITY_TOKEN_RE = re.compile(r"(?:^|[\s|（(【])([高中低])(?:危|优|优先级)?(?:$|[\s|）)】])")
_EVIDENCE_LOC_RE = re.compile(
    r"[A-Za-z0-9_.\-/\\]+\.[A-Za-z0-9]{1,8}\s*[:：]\s*\d+|"
    r"\bL\d+(?:\s*[-–]\s*L?\d+)?\b|"
    r"第\s*\d+\s*行|"
    r"[A-Za-z_][A-Za-z0-9_]*\(\)"
)
# Deterministic explicit ASCII token contracts (no Chinese NLP regex classification).
E1_OBS_PREFIX_RE = re.compile(r"^[\*`]*\[E1-OBS\][\*`]*\s*[:：\-—｜|]?\s*(.*)$")
_E1_OBS_SUBSTANTIVE_CHAR_RE = re.compile(r"[0-9A-Za-z\u4e00-\u9fff]")
USER_APPROVE_TOKENS = ("[USER-APPROVED]", "[RE-SIGNED]")
USER_REVOKE_TOKEN = "[USER-REVOKED]"
_USER_REVISION_HEADING_RE = re.compile(r"^##\s+用户终审修订(?:\s*[（(][^）)\r\n]*[）)])?\s*$")
_REV_BLOCK_SPLIT_RE = re.compile(r"[，,；;。|\r\n]")

# F-14: tolerate task files written with or without backticks around the target path.
TASK_TARGET_RE = re.compile(
    r"目标项目绝对路径(?:（只读）|\(只读\))?[^\r\n]*?`([^`\r\n]+)`"
    r"|目标项目绝对路径(?:（只读）|\(只读\))?([^\r\n]+)"
)
TASK_PATH_DECOR_STRIP = "*：: \t`"
VERIFY_SUBDIR_RE = re.compile(r"^verify-v[1-9]\d*$")
MAX_VERIFY_VERSION = 2
_VERIFY_KV_LINE_RE = re.compile(
    r"^[ \t]*(?:[-*•][ \t]*)?[*_`]*([^:：=*\r\n]+?)[*_`]*[ \t]*[=：:][ \t]*[*_`]*(.*)$"
)
_VERIFY_VERSION_PREFIX_RE = re.compile(r"^verify-v([1-9]\d*)(?![0-9])")
_VERIFY_META_VERSION_KEYS = frozenset({
    "stage", "阶段", "改后复验轮次", "复验轮次", "verify_round",
})
_VERIFY_META_LAYOUT_KEYS = frozenset({
    "stage", "阶段", "改后复验轮次", "复验轮次", "verify_round",
    "改后复验独立目录", "复验独立目录",
})
_VERIFY_META_MARKER_RE = re.compile(r"改后复验(?:轮次|独立目录)")
_TIER_META_KEY_RE = re.compile(r"(?im)^[ \t]*(?:[-*•][ \t]*)?[*_`]*(?:review_tier|tier|intensity|审查档位|审查强度)[*_`]*[ \t]*[=：:][ \t]*[*_`]*([A-Za-z\u4e00-\u9fff-]+)")
_LAYOUT_META_KEY_RE = re.compile(r"(?im)^[ \t]*(?:[-*•][ \t]*)?[*_`]*review_layout[*_`]*[ \t]*[=：:][ \t]*[*_`]*([A-Za-z_]+)")
_FIX_USED_META_KEY_RE = re.compile(r"(?im)^[ \t]*(?:[-*•][ \t]*)?[*_`]*fix_used[*_`]*[ \t]*[=：:][ \t]*[*_`]*(\d+)")
_VERIFY_MODE_META_KEY_RE = re.compile(r"(?im)^[ \t]*(?:[-*•][ \t]*)?[*_`]*(?:verify_mode|复验模式)[*_`]*[ \t]*[=：:][ \t]*[*_`]*([A-Za-z_]+)")
_DIFF_COMPLETE_META_KEY_RE = re.compile(r"(?im)^[ \t]*(?:[-*•][ \t]*)?[*_`]*(?:diff_complete|变更完整|差异完整)[*_`]*[ \t]*[=：:][ \t]*[*_`]*([A-Za-z0-9]+)")
_PREFS_TIER_ENUM = frozenset({"fast", "standard", "heavy"})
_VERIFY_MODE_ENUM = frozenset({"single_b", "dual"})
MAX_WHITELIST_ITEMS = 20
MAX_WHITELIST_SUMMARY_BYTES = 4096
MAX_WHITELIST_FILE_BYTES = 5 * 1024 * 1024


def sanitize_slug(raw: str, *, max_len: int = 24, fallback: str = "item") -> str:
    cleaned = re.sub(r'[<>:"/\\|?*()\x00-\x1f]+', " ", raw.strip())
    cleaned = re.sub(r"\s+", "-", cleaned).strip(".- ")
    if not cleaned:
        cleaned = fallback
    if len(cleaned) > max_len:
        cleaned = cleaned[:max_len].rstrip(".- ") or fallback
    for _ in range(4):
        stem = cleaned.split(".", 1)[0].upper()
        if stem not in WINDOWS_RESERVED_NAMES:
            break
        before, sep, after = cleaned.partition(".")
        cleaned = f"{before}-x{sep}{after}"
        if len(cleaned) > max_len:
            cleaned = cleaned[:max_len].rstrip(".- ") or fallback
    return cleaned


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
    or ("error", None, reason) on timeout / execution failure / unknown exit code.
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
        stderr_l = (proc.stderr or "").lower()
        if "not a git repository" in stderr_l:
            return "non-git", None, None
        return "error", None, "exit-128-nonrepo-mismatch"
    if proc.returncode == 0:
        return "error", None, "empty-toplevel-output"
    return "error", None, f"exit-{proc.returncode}"


def resolve_exchange_root(
    target: Optional[pathlib.Path] = None,
    *,
    _git_probe: Optional[tuple[str, Optional[pathlib.Path], Optional[str]]] = None,
) -> tuple[pathlib.Path, str, list[str]]:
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
            if _git_probe is not None:
                probe_state, probe_top, _probe_reason = _git_probe
            else:
                probe_state, probe_top, _probe_reason = _probe_git_toplevel(resolved_target)
            if probe_state == "git":
                git_top = probe_top
            elif probe_state == "error":
                warnings.append("Git probe failed for target; in-repo candidate guard weakened.")

    def _candidate_ok(cand: pathlib.Path) -> bool:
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

    if USER_PREFS_PATH.is_file():
        pref_data: Any = None
        try:
            pref_data = json.loads(USER_PREFS_PATH.read_text(encoding="utf-8", errors="replace"))
        except (OSError, json.JSONDecodeError) as exc:
            warnings.append(f"User preferences unreadable ({USER_PREFS_PATH}): {exc.__class__.__name__}; falling back.")
        if isinstance(pref_data, dict):
            pref_val = pref_data.get("exchange_root")
            if isinstance(pref_val, str) and pref_val.strip():
                pref_path = pathlib.Path(os.path.expanduser(pref_val.strip()))
                if _is_writable_dir(pref_path) and _candidate_ok(pref_path):
                    return pref_path, "user-pref:exchange_root", warnings
                warnings.append(f"user-pref exchange_root is not usable ({pref_path}); falling back.")

    if resolved_target is not None:
        if git_top is not None:
            cand = git_top.parent / "audit-exchange"
            if _is_writable_dir(cand) and _candidate_ok(cand):
                return cand, "fallback:git-parent", warnings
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
    """Parse ``git status --porcelain -uall -z`` output (F-04, porcelain v1 kept per F-13)."""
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


def compute_baseline(
    target: pathlib.Path,
    *,
    _git_probe: Optional[tuple[str, Optional[pathlib.Path], Optional[str]]] = None,
) -> dict[str, Any]:
    target = target.resolve()
    if _git_probe is not None:
        probe_state, git_top, probe_reason = _git_probe
    else:
        probe_state, git_top, probe_reason = _probe_git_toplevel(target)
    if probe_state == "error":
        res: dict[str, Any] = {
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
        res["manifest_sha256"] = _compute_manifest_sha256(res)
        res["usable_for_diff"] = False
        return res

    if git_top is not None:
        git_errors: list[str] = []

        # F-04 / F-13 (Plan Y): keep porcelain v1 status parser; merge the 3 separate
        # rev-parse calls (branch, short HEAD, full HEAD) into a single subprocess.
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

        branch = ""
        head_full = ""
        head_short = ""
        try:
            # Place full HEAD BEFORE --abbrev-ref so line 1 is 40-char SHA and line 2 is branch/HEAD.
            p_head = subprocess.run(
                ["git", "--no-optional-locks", "-C", str(target), "rev-parse", "HEAD", "--abbrev-ref", "HEAD"],
                capture_output=True,
                encoding="utf-8",
                errors="replace",
                timeout=8,
                check=False,
            )
            if p_head.returncode == 0:
                head_lines = [ln.strip() for ln in (p_head.stdout or "").splitlines() if ln.strip()]
                if len(head_lines) >= 2:
                    head_full = head_lines[0]
                    branch = head_lines[1]
                    head_short = head_full[:7]
                else:
                    git_errors.append("git rev-parse HEAD --abbrev-ref HEAD returned incomplete output")
            else:
                git_errors.append(f"git rev-parse HEAD --abbrev-ref HEAD exited {p_head.returncode}")
        except Exception as exc:
            git_errors.append(f"git rev-parse HEAD --abbrev-ref HEAD failed: {exc.__class__.__name__}")

        status_lines, dirty_records = _parse_porcelain_z(status_raw)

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

        for fname in sorted(filenames):
            if len(files_map) >= MAX_BASELINE_FILES:
                truncated = True
                break
            fp = cur / fname
            rel = fp.relative_to(target).as_posix()
            try:
                # F-13: single lstat() handles symlink skipping and regular-file check.
                lst = os.lstat(fp)
                if stat.S_ISLNK(lst.st_mode):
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


def _parse_porcelain_display_lines(lines: list[str]) -> dict[str, tuple[str, Optional[str]]]:
    """Parse stored human-readable porcelain lines into {path: (xy, old_path)}."""
    out: dict[str, tuple[str, Optional[str]]] = {}
    for ln in lines:
        if not isinstance(ln, str) or len(ln) < 4:
            continue
        xy = ln[:2]
        rest = ln[3:]
        if ("R" in xy or "C" in xy) and " -> " in rest:
            old_p, new_p = rest.split(" -> ", 1)
            out[new_p] = (xy, old_p)
        else:
            out[rest] = (xy, None)
    return out


def _parse_git_name_status_z(raw: str) -> list[dict[str, str]]:
    """Parse ``git diff --name-status -z <old> <new>`` output (F-04)."""
    parts = raw.split("\0")
    if parts and parts[-1] == "":
        parts.pop()
    entries: list[dict[str, str]] = []
    i = 0
    while i < len(parts):
        status = parts[i]
        if not status:
            i += 1
            continue
        code = status[0]
        if code in ("R", "C") and i + 2 < len(parts):
            entries.append({
                "status": "renamed" if code == "R" else "copied",
                "old_path": parts[i + 1],
                "path": parts[i + 2],
                "source": "commit",
            })
            i += 3
        elif i + 1 < len(parts):
            st_name = {
                "A": "added",
                "M": "modified",
                "D": "removed",
                "T": "typechange",
            }.get(code, "modified")
            entries.append({"status": st_name, "path": parts[i + 1], "source": "commit"})
            i += 2
        else:
            break
    return entries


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
        return changed, True, warnings

    # Git mode
    by_path: dict[str, dict[str, Any]] = {}
    diff_complete = True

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

    changed_list = [by_path[k] for k in sorted(by_path)]
    return changed_list, diff_complete, warnings


def _normalize_path_key(p: str) -> str:
    return os.path.normcase(os.path.normpath(p.strip()))


def _task_meta_area(text: str) -> str:
    """F-11: top metadata area of 00-task.md (everything before '## 本次审查目标').

    When the formal skeleton heading is absent (legacy tasks) the whole file is
    treated as metadata, preserving backward compatibility.
    """
    m = re.search(r"^##\s*本次审查目标", text, re.MULTILINE)
    if m:
        return text[: m.start()]
    return text


def _task_review_tier(task_text: str) -> str:
    """P3-05: parse review tier from explicit top metadata key-value line only."""
    meta = _task_meta_area(task_text)
    m = _TIER_META_KEY_RE.search(meta)
    if m:
        val = m.group(1).strip().lower()
        aliases = {"闪电": "fast", "标准": "standard", "重装甲": "heavy"}
        val = aliases.get(val, val)
        if val in _PREFS_TIER_ENUM:
            return val
    return "standard"


def _task_review_layout(task_text: str) -> str:
    """P3-05: parse optional review_layout from top metadata (plan_only/b_only)."""
    meta = _task_meta_area(task_text)
    m = _LAYOUT_META_KEY_RE.search(meta)
    if m:
        val = m.group(1).strip().lower()
        if val in ("plan_only", "b_only"):
            return val
    return ""


def _task_fix_used(task_text: str) -> int:
    """P3-05: parse fix_used counter from top metadata (default 0)."""
    meta = _task_meta_area(task_text)
    m = _FIX_USED_META_KEY_RE.search(meta)
    if m:
        try:
            val = int(m.group(1))
        except ValueError:
            return 0
        return max(0, val)
    return 0


def _task_verify_mode(task_text: str) -> str:
    """P4-04: parse verify_mode (single_b | dual) from top metadata only."""
    meta = _task_meta_area(task_text)
    m = _VERIFY_MODE_META_KEY_RE.search(meta)
    if m:
        val = m.group(1).strip().lower()
        if val in _VERIFY_MODE_ENUM:
            return val
    return ""


def _task_diff_complete(task_text: str) -> Optional[bool]:
    """P4-04: parse diff_complete boolean from top metadata only."""
    meta = _task_meta_area(task_text)
    m = _DIFF_COMPLETE_META_KEY_RE.search(meta)
    if m:
        val = m.group(1).strip().lower()
        if val in ("true", "1", "yes"):
            return True
        if val in ("false", "0", "no"):
            return False
    return None


def _resolve_verify_review_tier(
    exchange_dir: pathlib.Path,
    task_text: str,
    *,
    explicit_override: Optional[str] = None,
    default_fallback: str = "standard",
    force_check_parent: bool = False,
    file_cache: Optional[dict[pathlib.Path, Optional[str]]] = None,
) -> str:
    """P4-04: resolve effective review_tier for verify subdirs, locking parent heavy tier.

    When exchange_dir is a verify-vN subdir (or force_check_parent=True for
    --write-verify-task) and parent 00-task.md exists:
      1. If parent declares heavy, always lock 'heavy' (cannot be omitted,
         tampered in child 00-task.md, or downgraded by CLI --review-tier).
      2. Otherwise honor explicit_override (CLI --review-tier), then explicit
         child metadata, then explicit parent metadata, else default_fallback.
    """
    parent_has_explicit_tier = False
    parent_tier = ""
    if force_check_parent or VERIFY_SUBDIR_RE.match(exchange_dir.name):
        parent_task_file = exchange_dir.parent / "00-task.md"
        if parent_task_file.is_file():
            parent_text: Optional[str]
            if file_cache is not None:
                parent_text = _read_cached(parent_task_file, file_cache)
            else:
                try:
                    parent_text = parent_task_file.read_text(encoding="utf-8-sig", errors="replace")
                except OSError:
                    parent_text = None
            if parent_text and _TIER_META_KEY_RE.search(_task_meta_area(parent_text)):
                parent_has_explicit_tier = True
                parent_tier = _task_review_tier(parent_text)

    if parent_tier == "heavy":
        return "heavy"
    if explicit_override:
        return explicit_override
    if task_text and _TIER_META_KEY_RE.search(_task_meta_area(task_text)):
        return _task_review_tier(task_text)
    if parent_has_explicit_tier:
        return parent_tier
    return default_fallback


def _resolve_verify_diff_complete(
    exchange_dir: pathlib.Path, task_text: str
) -> Optional[bool]:
    """P4-04: combine 00-task.md diff_complete metadata with ALL existing sibling/parent baseline.json.

    Checks both exchange_dir/baseline.json and (for verify-vN subdirs) parent/baseline.json
    without short-circuiting so a sibling baseline cannot mask a corrupt/incomplete parent baseline.
    If any existing baseline fails parsing, has usable_for_diff=False, or has incomplete reasons,
    returns False. If neither baseline.json nor task metadata exists, returns None for compatibility.
    """
    task_dc = _task_diff_complete(task_text)
    candidates: list[pathlib.Path] = []
    cand_local = exchange_dir / "baseline.json"
    if cand_local.exists() or cand_local.is_symlink():
        candidates.append(cand_local)
    if VERIFY_SUBDIR_RE.match(exchange_dir.name):
        cand_parent = exchange_dir.parent / "baseline.json"
        if (cand_parent.exists() or cand_parent.is_symlink()) and cand_parent != cand_local:
            candidates.append(cand_parent)

    baseline_ok: Optional[bool] = None
    if candidates:
        baseline_ok = True
        for bp in candidates:
            try:
                bdata = load_saved_baseline(bp)
            except Exception:
                baseline_ok = False
                break
            if bdata.get("usable_for_diff") is False or baseline_incomplete_reasons(
                bdata, label="saved"
            ):
                baseline_ok = False
                break

    if task_dc is False or baseline_ok is False:
        return False
    if task_dc is True:
        return True
    if baseline_ok is True:
        return True
    return None


def _resolve_single_b_verify_policy(
    *,
    is_verify_dir: bool,
    verify_budget_exhausted: bool,
    review_tier: str,
    verify_mode: str,
    diff_complete: Optional[bool],
    n_a: int,
    n_b: int,
) -> dict[str, Any]:
    """P4-04: single source of truth for single-B verify allowance & hard-block guard."""
    single_b_requested = bool(
        is_verify_dir
        and not verify_budget_exhausted
        and (review_tier == "fast" or verify_mode == "single_b")
    )
    raw_reasons: list[str] = []
    if review_tier == "heavy":
        raw_reasons.append(
            "SINGLE_B_BLOCKED_HEAVY_TIER: review_tier=heavy requires dual-agent verification"
        )
    if diff_complete is False:
        raw_reasons.append(
            "SINGLE_B_BLOCKED_DIFF_INCOMPLETE: diff_complete=false requires dual-agent verification"
        )
    block_reasons = raw_reasons if single_b_requested else []

    if n_a >= 1:
        return {
            "single_b_requested": single_b_requested,
            "fast_single_b_exempt": False,
            "single_b_denied": False,
            "single_b_block_reasons": block_reasons,
        }
    if single_b_requested and block_reasons:
        return {
            "single_b_requested": True,
            "fast_single_b_exempt": False,
            "single_b_denied": True,
            "single_b_block_reasons": block_reasons,
        }
    fast_single_b_exempt = bool(single_b_requested and not block_reasons and n_a == 0 and n_b >= 1)
    return {
        "single_b_requested": single_b_requested,
        "fast_single_b_exempt": fast_single_b_exempt,
        "single_b_denied": False,
        "single_b_block_reasons": block_reasons,
    }


def _extract_verify_version(exchange_dir: pathlib.Path, task_text: str) -> Optional[int]:
    """P3-06: verify-vN version; directory name is authoritative when standard."""
    m = re.fullmatch(r"verify-v([1-9]\d*)", exchange_dir.name)
    if m:
        return int(m.group(1))
    meta = _task_meta_area(task_text)
    for line in meta.splitlines():
        km = _VERIFY_KV_LINE_RE.match(line)
        if not km:
            continue
        key = km.group(1).strip().strip("*_`").strip().lower()
        if key not in _VERIFY_META_VERSION_KEYS:
            continue
        val = km.group(2).strip().strip("*_`").strip()
        vm = _VERIFY_VERSION_PREFIX_RE.match(val)
        if vm:
            return int(vm.group(1))
    return None


def _is_verify_exchange_dir(exchange_dir: pathlib.Path, task_text: str) -> bool:
    """P3-06: deterministic verify-directory detection (directory name or explicit meta KV line)."""
    if VERIFY_SUBDIR_RE.match(exchange_dir.name):
        return True
    meta = _task_meta_area(task_text)
    for line in meta.splitlines():
        km = _VERIFY_KV_LINE_RE.match(line)
        if not km:
            continue
        key = km.group(1).strip().strip("*_`").strip().lower()
        if key not in _VERIFY_META_LAYOUT_KEYS:
            continue
        val = km.group(2).strip().strip("*_`").strip()
        if _VERIFY_VERSION_PREFIX_RE.match(val):
            return True
        if _VERIFY_META_MARKER_RE.search(key) or _VERIFY_META_MARKER_RE.search(val):
            return True
    return False


def _is_new_protocol_task(task_text: str) -> bool:
    """F-03: True when 00-task.md carries the v2 protocol header or formal skeleton."""
    return bool(_NEW_PROTOCOL_TASK_RE.search(task_text))


def _is_single_agent_task(task_text: str) -> bool:
    """F-10/B-04: True when 00-task.md metadata explicitly declares single-window mode.

    An explicit reviewer-count field (审查端数/reviewer_count) is authoritative and
    never overridden by prose; without it only a dedicated mode line counts.
    """
    meta = _task_meta_area(task_text)
    m = _REVIEWER_COUNT_RE.search(meta)
    if m:
        return int(m.group(1)) == 1
    return bool(_SINGLE_AGENT_MODE_LINE_RE.search(meta))


def _has_pending_impl_stage(task_text: str) -> bool:
    """F-11: True when the top metadata area explicitly declares stage: pending_impl."""
    return bool(_STAGE_PENDING_IMPL_RE.search(_task_meta_area(task_text)))


def _has_pending_publish(task_text: str) -> bool:
    """F-04/B-09: True when top metadata carries pending_publish=true or 待发布：是."""
    return bool(_PENDING_PUBLISH_RE.search(_task_meta_area(task_text)))


def find_active_exchange_dirs(root: pathlib.Path, target_project: pathlib.Path) -> list[pathlib.Path]:
    if not root.is_dir():
        return []
    want = _normalize_path_key(str(target_project.resolve()))
    matches: list[tuple[float, pathlib.Path]] = []

    def _check_dir(candidate: pathlib.Path) -> None:
        task_file = candidate / "00-task.md"
        if not task_file.is_file():
            return
        try:
            text = task_file.read_text(encoding="utf-8-sig", errors="replace")
        except OSError:
            return
        # F-11: explicit stage: pending_impl in top metadata keeps a dir recoverable
        # even after the design-phase final-plan.md exists, unless a verify round
        # already closed it (verify-v*/final-plan.md present).
        # F-04/B-09: explicit pending_publish marker keeps the task recoverable until
        # the marker is cleared (publish done or user waiver), even if verify-v*/final-plan.md exists.
        pending_impl = _has_pending_impl_stage(text)
        pending_publish = _has_pending_publish(text)
        if (candidate / "final-plan.md").exists():
            if not (pending_impl or pending_publish):
                return
            if not pending_publish:
                try:
                    for sub in candidate.iterdir():
                        if (
                            sub.is_dir()
                            and VERIFY_SUBDIR_RE.match(sub.name)
                            and (sub / "final-plan.md").is_file()
                        ):
                            return
                except OSError:
                    pass
        m = TASK_TARGET_RE.search(text)
        if not m:
            return
        found_raw = (m.group(1) if m.group(1) is not None else (m.group(2) or ""))
        found_raw = found_raw.strip().strip(TASK_PATH_DECOR_STRIP).strip()
        if not found_raw:
            return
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
        # F-07: reserved '_'-prefixed directories (e.g. _project-memory) are never tasks.
        if child.name.startswith("_"):
            continue
        _check_dir(child)
        try:
            sub_children = sorted(child.iterdir())
        except OSError:
            continue
        for sub in sub_children:
            if sub.name.startswith("_"):
                continue
            if sub.is_dir() and VERIFY_SUBDIR_RE.match(sub.name):
                _check_dir(sub)

    matches.sort(key=lambda x: x[0], reverse=True)
    return [item[1] for item in matches]


def _is_sign_off_line(line: str) -> bool:
    stripped = line.lstrip(_SIGN_OFF_LEAD_CHARS).rstrip(_SIGN_OFF_TRAIL_CHARS).strip()
    return bool(SIGN_OFF_RE.fullmatch(stripped))


def _has_explicit_dispute_token(line: str) -> bool:
    return line.lstrip(_DISPUTE_LEAD_CHARS).startswith(EXPLICIT_DISPUTE_TOKEN)


def _frozen_ids_actionable_in_a(a_text: str, frozen_ids: set[str]) -> list[str]:
    """Return FROZEN IDs in a_text whose disposition is not unambiguously REJECT/DEFER."""
    if not frozen_ids:
        return []
    id_disps: dict[str, set[str]] = {nid: set() for nid in frozen_ids}
    for ln in a_text.splitlines():
        if not _A_STATE_TOKEN_RE.search(ln):
            continue
        ids = _extract_ids_in_order(ln, ref_only=True)
        matched = [nid for nid in ids if nid in id_disps]
        if not matched:
            continue
        disps = _extract_dispositions_in_line(ln)
        for nid in matched:
            id_disps[nid].update(disps)
    actionable: list[str] = []
    for nid in sorted(frozen_ids):
        disps = id_disps[nid]
        if not disps or any(d not in ("REJECT", "DEFER") for d in disps):
            actionable.append(nid)
    return actionable


def _format_gap_ranges(gaps: list[tuple[int, int]]) -> str:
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
    digits = raw.lstrip("Aa").lstrip("-")
    try:
        return f"A-{int(digits)}"
    except ValueError:
        return raw


def _norm_any_id(raw: str) -> Optional[str]:
    cleaned = raw.strip().strip("`*[]（）() ")
    ma = ID_A_RE.fullmatch(cleaned)
    if ma:
        return _norm_a_id(ma.group(1))
    mb = ID_B_RE.fullmatch(cleaned)
    if mb:
        return _normalize_b_id(mb.group(1))
    return None


def _extract_ids_in_order(text: str, *, ref_only: bool = False) -> list[str]:
    re_a = ID_A_REF_RE if ref_only else ID_A_RE
    re_b = ID_B_REF_RE if ref_only else ID_B_RE
    found: list[tuple[int, str]] = []
    for m in re_a.finditer(text):
        found.append((m.start(), _norm_a_id(m.group(1))))
    for m in re_b.finditer(text):
        found.append((m.start(), _normalize_b_id(m.group(1))))
    found.sort(key=lambda x: x[0])
    seen: set[str] = set()
    ordered: list[str] = []
    for _, nid in found:
        if nid not in seen:
            seen.add(nid)
            ordered.append(nid)
    return ordered


def parse_id_anchor(text: str) -> Optional[dict[str, Any]]:
    """F-09: parse the single-line [ID-ANCHOR] binding header if present."""
    m = ID_ANCHOR_RE.search(text)
    if not m:
        return None
    return {
        "task": m.group(1).strip(),
        "stage": m.group(2).strip(),
        "round": int(m.group(3)),
        "digest": m.group(4).strip().lower(),
    }


def _strip_md_cell(cell: str) -> str:
    return cell.strip().strip("`* ").strip()


def _normalize_stance(raw: str) -> tuple[str, str]:
    """Return (category, normalized_token) where category is 'agree'|'dispute'|'unfreeze'|'invalid'."""
    s = _strip_md_cell(raw)
    if s.startswith("[") and s.endswith("]"):
        s = s[1:-1].strip()
    s_low = s.lower()
    if s in SIGN_OFF_AGREE_STANCES or s_low in SIGN_OFF_AGREE_STANCES:
        return "agree", s
    if s in _UNFREEZE_STANCES or s_low in _UNFREEZE_STANCES:
        return "unfreeze", s
    if s in SIGN_OFF_DISPUTE_STANCES or s_low in SIGN_OFF_DISPUTE_STANCES:
        return "dispute", s
    return "invalid", s


def _extract_all_dispositions(raw: str) -> set[str]:
    """F-02/B-03: strict cell-level disposition extraction -- NO unbounded Chinese
    substring scan.

    Normalize: strip whitespace/Markdown decorations -> split conflict candidates on
    '/' or '、' -> per segment strip the parenthetical supplement -> accept ONLY an
    exact _DISPOSITION_MAP hit on the main word. Unknown expressions such as
    '暂不实施' / '未采纳' / '暂不落地' are rejected (empty set). '采纳/驳回'
    conflict detection and '采纳（最小修）' main-word acceptance are preserved.
    """
    s = _strip_md_cell(raw)
    if not s:
        return set()
    found: set[str] = set()
    for seg in _DISP_CONFLICT_SPLIT_RE.split(s):
        main = _DISP_PAREN_STRIP_RE.split(seg, 1)[0].strip(_DISP_CELL_TAIL_STRIP).strip()
        if not main:
            continue
        if main in _DISPOSITION_MAP:
            found.add(_DISPOSITION_MAP[main])
            continue
        low = main.lower()
        if low in _DISPOSITION_MAP:
            found.add(_DISPOSITION_MAP[low])
    return found


def _extract_dispositions_in_line(line: str) -> set[str]:
    """F-02: line-scan variant for A-state lines ('A-01 高 FROZEN 驳回'): split into
    word tokens, then exact _DISPOSITION_MAP hits only (never substring-matches
    unknown words like '暂不实施')."""
    found: set[str] = set()
    for tok in _DISP_LINE_TOKEN_RE.split(line):
        if not tok:
            continue
        if tok in _DISPOSITION_MAP:
            found.add(_DISPOSITION_MAP[tok])
            continue
        low = tok.lower()
        if low in _DISPOSITION_MAP:
            found.add(_DISPOSITION_MAP[low])
    return found


def _is_valid_evidence_cell(text: str) -> bool:
    """F-02: deterministic evidence gate — accept ONLY concrete code/symbol location or explicit '[E1-OBS]' prefix + >=6 non-ws substantive chars."""
    s = _strip_md_cell(text)
    if not s:
        return False
    if _EVIDENCE_LOC_RE.search(s):
        return True
    m_obs = E1_OBS_PREFIX_RE.match(s)
    if m_obs:
        non_ws = re.sub(r"\s+", "", m_obs.group(1))
        if len(non_ws) >= 6 and len(_E1_OBS_SUBSTANTIVE_CHAR_RE.findall(non_ws)) >= 3:
            return True
    return False


def _has_approve_token(text: str) -> bool:
    return any(tok in text for tok in USER_APPROVE_TOKENS)


def _has_revoke_token(text: str) -> bool:
    return USER_REVOKE_TOKEN in text


def _split_md_table_row(line: str) -> Optional[list[str]]:
    s = line.strip()
    if "|" not in s:
        return None
    if s.startswith("|"):
        s = s[1:]
    if s.endswith("|"):
        s = s[:-1]
    return [c.strip() for c in s.split("|")]


def _is_md_separator_cells(cells: list[str]) -> bool:
    return bool(cells) and all(re.fullmatch(r"[:\-\s]+", c or "-") for c in cells)


def _extract_a_pending_manifest(a_text: str) -> tuple[bool, dict[str, str], set[str]]:
    """Extract pending (non-FROZEN) item IDs & severities from Agent A's R{k} report.

    Returns (has_structured_states, pending_severity_map, frozen_ids).
    """
    pending: dict[str, str] = {}
    frozen: set[str] = set()
    has_states = False
    for ln in a_text.splitlines():
        st_m = _A_STATE_TOKEN_RE.search(ln)
        if not st_m:
            continue
        ids = _extract_ids_in_order(ln, ref_only=True)
        if not ids:
            continue
        has_states = True
        state = st_m.group(1)
        sev_m = _SEVERITY_TOKEN_RE.search(ln)
        sev = sev_m.group(1) if sev_m else "中"
        for nid in ids:
            if state == "FROZEN":
                if nid not in pending:
                    frozen.add(nid)
            else:
                frozen.discard(nid)
                pending[nid] = sev
    return has_states, pending, frozen


def parse_signoff_table(b_text: str) -> dict[str, Any]:
    """F-02/B-01/B-02: parse compact 4-column R2+ Markdown sign-off tables.

    Expected 4-column format:
      编号 | 表态枚举 | 独立定位或可描述E1观测 | 最终处置建议
    Sole deterministic authority alongside explicit ASCII protocol markers.
    """
    rows: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    duplicate_ids: list[str] = []
    table_line_nos: set[int] = set()
    has_formal_header = False
    pending_hdr: Optional[int] = None
    pending_sep: Optional[int] = None

    for lineno, ln in enumerate(b_text.splitlines(), start=1):
        cells = _split_md_table_row(ln)
        if cells is None:
            pending_hdr = None
            pending_sep = None
            continue
        if _is_md_separator_cells(cells):
            if pending_hdr is not None:
                pending_sep = lineno
            continue
        c0_low = _strip_md_cell(cells[0]).lower()
        row_ids = _extract_ids_in_order(cells[0], ref_only=True)
        # Detect sign-off table header row (no item IDs in col 0, mentions 编号/id + 表态/处置/依据)
        if not row_ids and len(cells) >= 3:
            joined_hdr = " ".join(cells)
            if ("编号" in c0_low or "id" in c0_low) and any(
                kw in joined_hdr for kw in ("表态", "依据", "证据", "处置", "建议")
            ):
                pending_hdr = lineno
                pending_sep = None
                continue
        if len(cells) < 3 or not row_ids:
            continue
        cleaned_c0 = re.sub(r"[A-Za-z0-9_\-,、，/\s`\[\]()（）+]+", "", cells[0])
        if len(cleaned_c0) > 6:
            continue
        if pending_hdr is not None:
            has_formal_header = True
            table_line_nos.add(pending_hdr)
        if pending_sep is not None:
            table_line_nos.add(pending_sep)
        table_line_nos.add(lineno)

        stance_cat, stance_tok = _normalize_stance(cells[1])
        evidence = cells[2] if len(cells) >= 3 else ""
        has_disp_col = len(cells) >= 4
        disposition_raw = cells[3] if has_disp_col else ""
        disp_set = _extract_all_dispositions(disposition_raw) if has_disp_col else set()
        disposition = next(iter(disp_set)) if len(disp_set) == 1 else None
        disposition_valid = has_disp_col and len(disp_set) == 1
        for nid in row_ids:
            if nid in seen_ids and nid not in duplicate_ids:
                duplicate_ids.append(nid)
            seen_ids.add(nid)
            rows.append({
                "line": lineno,
                "id": nid,
                "stance_category": stance_cat,
                "stance_raw": stance_tok,
                "evidence": evidence,
                "evidence_valid": _is_valid_evidence_cell(evidence),
                "has_disp_col": has_disp_col,
                "disposition": disposition,
                "disposition_valid": disposition_valid,
                "disposition_raw": disposition_raw,
            })
    return {
        "found": bool(rows),
        "has_formal_header": has_formal_header,
        "has_4col_row": any(r["has_disp_col"] for r in rows),
        "rows": rows,
        "duplicate_ids": duplicate_ids,
        "table_line_nos": table_line_nos,
    }


def parse_final_plan_dispositions(plan_text: str) -> dict[str, Any]:
    """F-03/B-03/B-01: parse structured ID -> disposition entries from final-plan.md tables.

    Explicitly identifies table header columns (disposition col + basis col),
    rejects multi-disposition cells like '采纳/驳回', and binds user-override
    authorization strictly per ID (never via document-wide keyword match).
    F-03: only tables whose header explicitly carries a disposition column are
    ever scanned; the headerless legacy fallback has been removed.
    """
    id_disps: dict[str, set[str]] = {}
    id_overrides: set[str] = set()
    id_revoked: set[str] = set()
    invalid_disp_ids: set[str] = set()
    has_table = False

    disp_col: Optional[int] = None
    basis_col: Optional[int] = None
    in_user_revision_sec = False
    last_rev_ids: list[str] = []

    def _split_id_blocks(line_text: str) -> list[tuple[list[str], list[str]]]:
        clauses = [c.strip() for c in _REV_BLOCK_SPLIT_RE.split(line_text) if c.strip()]
        blocks: list[tuple[list[str], list[str]]] = []
        leading: list[str] = []
        for clause in clauses:
            c_ids = _extract_ids_in_order(clause, ref_only=True)
            if c_ids:
                parts = leading + [clause] if leading else [clause]
                leading = []
                blocks.append((c_ids, parts))
            elif blocks:
                blocks[-1][1].append(clause)
            else:
                leading.append(clause)
        return blocks

    for ln in plan_text.splitlines():
        s = ln.strip()
        if not s:
            # Blank line ends an active table, but preserves last_rev_ids for CommonMark loose nested lists
            disp_col = None
            basis_col = None
            continue
        if HEADING_LINE_RE.match(s):
            in_user_revision_sec = bool(_USER_REVISION_HEADING_RE.match(s))
            disp_col = None
            basis_col = None
            last_rev_ids = []
            continue

        cells = _split_md_table_row(ln)
        if cells is not None and _is_md_separator_cells(cells):
            continue

        # Detect table header rows first (header rows NEVER grant or revoke tokens)
        if cells is not None:
            hdr_ids = _extract_ids_in_order(cells[0], ref_only=True)
            if not hdr_ids:
                c0_low = _strip_md_cell(cells[0]).lower()
                if len(cells) >= 2 and ("id" in c0_low or "编号" in c0_low):
                    d_idx: Optional[int] = None
                    b_idx: Optional[int] = None
                    for idx, c in enumerate(cells[1:], start=1):
                        c_clean = _strip_md_cell(c)
                        if d_idx is None and any(k in c_clean for k in ("实际处置", "最终处置", "处置")):
                            d_idx = idx
                        elif b_idx is None and "依据" in c_clean:
                            b_idx = idx
                    disp_col = d_idx
                    basis_col = b_idx
                    last_rev_ids = []
                    continue

        is_indented = ln.startswith((" ", "\t"))
        row_ids = _extract_ids_in_order(cells[0], ref_only=True) if cells is not None else []
        is_disp_table_row = (cells is not None) and (disp_col is not None) and bool(row_ids)
        id_blocks = [] if is_disp_table_row else _split_id_blocks(s)

        # 1) Universal revocation collection across ALL non-header item-bound lines (any section / separator / list / table)
        if _has_revoke_token(ln):
            if is_disp_table_row:
                id_revoked.update(row_ids)
            elif id_blocks:
                for b_ids, b_parts in id_blocks:
                    if _has_revoke_token("，".join(b_parts)):
                        id_revoked.update(b_ids)
            elif is_indented and last_rev_ids:
                id_revoked.update(last_rev_ids)

        # 2) Strict allowlisted authorization path A: non-indented, non-disposition-table line in exact '## 用户终审修订'
        if in_user_revision_sec and not is_disp_table_row and (cells is None or disp_col is None):
            if not is_indented and id_blocks:
                for b_ids, b_parts in id_blocks:
                    if _has_approve_token("，".join(b_parts)):
                        id_overrides.update(b_ids)
            if not is_indented:
                last_rev_ids = id_blocks[-1][0] if id_blocks else []
            continue

        if cells is None:
            disp_col = None
            basis_col = None
            if not is_indented:
                last_rev_ids = id_blocks[-1][0] if id_blocks else []
            continue

        if not row_ids:
            if not is_indented:
                last_rev_ids = id_blocks[-1][0] if id_blocks else []
            continue

        if not is_indented:
            last_rev_ids = row_ids

        if len(cells) < 3:
            continue

        # Extract disposition strictly from the identified disposition column when available
        found_disps: set[str] = set()
        if disp_col is not None:
            if disp_col < len(cells):
                found_disps = _extract_all_dispositions(cells[disp_col])
            has_table = True
            if not found_disps:
                for nid in row_ids:
                    invalid_disp_ids.add(nid)
                continue
        else:
            # F-03: headerless legacy fallback removed -- only tables with an
            # explicit disposition column (disp_col set) are ever scanned;
            # implementation-list/dissent tables are skipped as well.
            continue

        # Explicit ASCII token contract: approve token strictly in explicitly identified basis column (no positional fallback)
        basis_text = cells[basis_col] if (basis_col is not None and basis_col < len(cells)) else ""
        row_approved = _has_approve_token(basis_text)

        for nid in row_ids:
            id_disps.setdefault(nid, set()).update(found_disps)
            if row_approved:
                id_overrides.add(nid)

    effective_overrides = id_overrides - id_revoked
    conflicting = sorted(nid for nid, ds in id_disps.items() if len(ds) > 1)
    unique_map = {nid: next(iter(ds)) for nid, ds in id_disps.items() if len(ds) == 1}
    return {
        "found": has_table,
        "dispositions": unique_map,
        "all_dispositions": {nid: sorted(ds) for nid, ds in id_disps.items()},
        "conflicting_ids": conflicting,
        "invalid_disposition_ids": sorted(invalid_disp_ids),
        "override_ids": effective_overrides,
        "revoked_ids": id_revoked,
    }


def _parse_verify_verdict(text: str) -> dict[str, Any]:
    """B-04: parse standalone verify-v{V} conclusion line + explicit new P0 block items.

    Ignores historical A-xx/B-xx mentions in prose (e.g. 'B-13、A-10 未启用') and
    ignores quoted third-party claims in body lines.
    """
    verdict = "UNKNOWN"
    lines = text.splitlines()
    non_empty = [ln.strip() for ln in lines if ln.strip()]
    for raw_ln in non_empty[:5]:
        cleaned = raw_ln.lstrip(_SIGN_OFF_LEAD_CHARS).rstrip(_SIGN_OFF_TRAIL_CHARS).strip()
        if VERIFY_BLOCK_LINE_RE.match(cleaned):
            verdict = "BLOCKED"
            break
        if VERIFY_PENDING_LINE_RE.match(cleaned):
            verdict = "PENDING"
            break
        if VERIFY_PASS_LINE_RE.fullmatch(cleaned):
            verdict = "PASS"
            break

    # Detect explicit new P0 blocker entries (under a P0/blocker section or explicit P0 heading)
    p0_ids: list[str] = []
    in_p0_sec = False
    in_non_p0_sec = False
    for ln in lines:
        s = ln.strip()
        if not s:
            continue
        m_item = _VERIFY_P0_ITEM_RE.match(s)
        if m_item:
            is_heading = s.startswith("#")
            # F-09/B-19: explicit bracketed [P0] always wins over non-blocker prose
            # (e.g. "旧版已修复，本版回归" must never swallow an explicit [P0] marker).
            explicit_bracket_p0 = bool(_VERIFY_EXPLICIT_BRACKET_P0_RE.search(s))
            has_p0_tag = explicit_bracket_p0 or (
                bool(_VERIFY_EXPLICIT_P0_TAG_RE.search(s))
                and not bool(_VERIFY_NON_BLOCKER_TAG_RE.search(s))
            )
            is_non_p0_heading = is_heading and bool(_VERIFY_NON_P0_SECTION_RE.match(s)) and not has_p0_tag
            if is_non_p0_heading:
                in_p0_sec = False
                in_non_p0_sec = True
                continue
            if in_non_p0_sec:
                # F-01: inside a non-P0 section (剩余风险/未检项/核销/保护点/辅助评分),
                # plain items NEVER count; only an explicit bracketed [P0] protocol
                # marker may contribute (or flip the section back to P0).
                if has_p0_tag and _VERIFY_EXPLICIT_BRACKET_P0_RE.search(s):
                    nid = _norm_any_id(m_item.group(1))
                    if nid and nid not in p0_ids:
                        p0_ids.append(nid)
                    if is_heading and has_p0_tag:
                        in_p0_sec = True
                        in_non_p0_sec = False
                continue
            if has_p0_tag or (in_p0_sec or s.startswith("##")):
                nid = _norm_any_id(m_item.group(1))
                if nid and nid not in p0_ids:
                    p0_ids.append(nid)
                if is_heading and has_p0_tag:
                    in_p0_sec = True
                    in_non_p0_sec = False
            continue
        if _VERIFY_NON_P0_SECTION_RE.match(s):
            in_p0_sec = False
            in_non_p0_sec = True
            continue
        if _VERIFY_P0_SECTION_RE.match(s):
            in_p0_sec = True
            in_non_p0_sec = False
            continue
        if s.startswith("#"):
            in_p0_sec = False
            in_non_p0_sec = False

    # Contradiction guard: claiming PASS while listing explicit P0 items -> PENDING
    if verdict == "PASS" and p0_ids:
        verdict = "PENDING"
    return {"verdict": verdict, "p0_ids": p0_ids}


def _read_cached(path: pathlib.Path, cache: dict[pathlib.Path, Optional[str]]) -> Optional[str]:
    if path in cache:
        return cache[path]
    try:
        txt = path.read_text(encoding="utf-8-sig", errors="replace")
    except OSError:
        cache[path] = None
        return None
    cache[path] = txt
    return txt


def _has_review_incomplete_marker(text: str) -> bool:
    """F-09: True only when the FIRST non-empty line (Markdown decorations stripped)
    starts with the explicit [REVIEW-INCOMPLETE] protocol token. Mentions of the
    token elsewhere in body/tables/backticks never trip the block."""
    for ln in text.split("\n"):
        if not ln.strip():
            continue
        core = ln.lstrip(_DISPUTE_LEAD_CHARS)
        return core.startswith(REVIEW_INCOMPLETE_TOKEN)
    return False


def _r1_b_has_blind_proof(b_text: str) -> bool:
    """B-02/F-09: True when Agent B's R1 report carries its blind-review self-proof
    as a standalone line within the first 25 non-empty lines (tolerates headless-CLI
    multi-step preamble; still rejects end-of-document stuffed pseudo-proof)."""
    seen = 0
    for ln in b_text.split("\n"):
        s = ln.strip()
        if not s:
            continue
        seen += 1
        if seen > 25:
            return False
        if BLIND_PROOF_RE.match(ln.lstrip(_DISPUTE_LEAD_CHARS)):
            return True
    return False


def inspect_exchange_status(
    exchange_dir: pathlib.Path,
    expected_round: Optional[int] = None,
    expected_anchor: Optional[str] = None,
    *,
    file_cache: Optional[dict[pathlib.Path, Optional[str]]] = None,
    max_rounds: int = 2,
) -> dict[str, Any]:
    cache = file_cache if file_cache is not None else {}
    a_rounds: list[int] = []
    b_rounds: list[int] = []
    round_paths: dict[int, dict[str, pathlib.Path]] = {}
    anomalies: list[str] = []
    if exchange_dir.is_dir():
        try:
            entries = sorted(exchange_dir.iterdir())
        except OSError as exc:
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
    task_path = exchange_dir / "00-task.md"
    has_task = task_path.is_file()

    task_text = ""
    if has_task:
        t_cached = _read_cached(task_path, cache)
        if t_cached is not None:
            task_text = t_cached

    # F-10: single-window (single-agent) mode -- no Agent B exists by design.
    single_agent = _is_single_agent_task(task_text)
    review_tier = _resolve_verify_review_tier(exchange_dir, task_text, file_cache=cache)
    review_layout = _task_review_layout(task_text)
    fix_used = _task_fix_used(task_text)
    verify_version = _extract_verify_version(exchange_dir, task_text)
    verify_budget_exhausted = (
        verify_version is not None and verify_version > MAX_VERIFY_VERSION
    )
    # F-11: verify-dir detection only from the directory name or explicit top
    # metadata key-value lines (never free prose under 目标核心维度 or '无 verify-v3').
    is_verify_dir = _is_verify_exchange_dir(exchange_dir, task_text)
    verify_mode = _task_verify_mode(task_text)
    verify_diff_complete = (
        _resolve_verify_diff_complete(exchange_dir, task_text)
        if is_verify_dir
        else None
    )
    sb_policy = _resolve_single_b_verify_policy(
        is_verify_dir=is_verify_dir,
        verify_budget_exhausted=verify_budget_exhausted,
        review_tier=review_tier,
        verify_mode=verify_mode,
        diff_complete=verify_diff_complete,
        n_a=n_a,
        n_b=n_b,
    )
    fast_single_b_exempt = sb_policy["fast_single_b_exempt"]
    single_b_denied = sb_policy["single_b_denied"]
    single_b_block_reasons = sb_policy["single_b_block_reasons"]
    fast_single_b_verify = False

    if has_final:
        _fp_text = _read_cached(exchange_dir / "final-plan.md", cache)
        if _fp_text is None:
            anomalies.append("final-plan.md unreadable")
        elif not _fp_text.strip():
            anomalies.append("final-plan.md is empty")

    if not has_task:
        anomalies.append("Missing 00-task.md")
    if single_b_denied:
        anomalies.append(
            f"SINGLE_B_VERIFY_DENIED: {'; '.join(single_b_block_reasons)}"
        )
    if n_b > n_a and not fast_single_b_exempt:
        anomalies.append(f"Agent B round (R{n_b}) exceeds Agent A round (R{n_a}); missing r{n_b}-agent-a.md")
    elif n_a - n_b > 1 and not single_agent:
        # F-10: single-window mode has no Agent B, so an A-only round is not a gap.
        anomalies.append(f"Round gap detected: Agent A at R{n_a}, Agent B at R{n_b}")

    present_a = set(a_rounds)
    present_b = set(b_rounds)
    if fast_single_b_exempt:
        complete_before_k = sorted(n for n in present_b if 1 <= n < k)
    elif single_agent:
        # F-10: every round below R{k} requires only the Agent A report.
        complete_before_k = sorted(n for n in present_a if 1 <= n < k)
    else:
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

    round_texts: dict[tuple[int, str], str] = {}
    for n in sorted(round_paths):
        if n > k:
            continue
        for label in ("a", "b"):
            p = round_paths[n].get(label)
            if p is None:
                continue
            txt = _read_cached(p, cache)
            if txt is None:
                anomalies.append(f"R{n} agent-{label} report unreadable")
                continue
            if not txt.strip():
                anomalies.append(f"R{n} agent-{label} report is empty")
            round_texts[(n, label)] = txt

    if expected_round is not None and expected_round != k:
        anomalies.append(f"Expected round R{expected_round} but current k={k}; round coverage mismatch")

    # F-09: anchor overwrite guards to expected_round (when supplied) so checking
    # r{expected_round+1}-agent-a.md can genuinely detect an existing next-round A file.
    guard_base = expected_round if expected_round is not None else k
    b_file = exchange_dir / f"r{guard_base}-agent-b.md" if guard_base > 0 else None
    next_a_file = exchange_dir / f"r{guard_base + 1}-agent-a.md" if guard_base > 0 else None
    overwrite_guards = {
        "base_round": guard_base,
        "current_b_exists": bool(b_file and b_file.is_file()),
        "next_a_exists": bool(next_a_file and next_a_file.is_file()),
        "final_plan_exists": has_final,
    }

    b_analysis: dict[str, Any] = {}
    recommendation = "WAIT_OR_INIT"
    decision = "WAIT_B"
    cur_b_file = exchange_dir / f"r{k}-agent-b.md" if k > 0 else None

    if has_final:
        recommendation = "STAGE_3_OR_4_FINAL_PLAN_EXISTS"
        decision = "FINAL_PLAN_EXISTS"
    elif k > 0 and cur_b_file is not None and cur_b_file.is_file():
        a_text = round_texts.get((k, "a"), "")
        b_text = round_texts.get((k, "b"), "")
        b_lines = b_text.split("\n")
        non_empty_lines = [ln.strip() for ln in b_lines if ln.strip()]
        head3 = "\n".join(non_empty_lines[:3])

        # F-09/B-06: context-bound identity anchor validation (stage, round k, trusted task & A/B equality)
        actual_stage = exchange_dir.name if VERIFY_SUBDIR_RE.match(exchange_dir.name) else "design"
        trusted_task: Optional[str] = None
        task_anchor = parse_id_anchor(task_text)
        if task_anchor is not None:
            trusted_task = task_anchor["task"]
        else:
            for tln in task_text.splitlines():
                tm = TASK_SLUG_FIELD_RE.search(tln)
                if tm:
                    cand_t = tm.group(1).strip().strip("`*_ ")
                    if cand_t and not (cand_t.startswith("<") and cand_t.endswith(">")):
                        trusted_task = cand_t
                        break

        a_has_states_ctx, a_pending_sev_ctx, a_frozen_ctx = _extract_a_pending_manifest(a_text)
        table_ctx = (
            parse_signoff_table(b_text)
            if k >= 2
            else {
                "found": False,
                "has_formal_header": False,
                "has_4col_row": False,
                "rows": [],
                "duplicate_ids": [],
                "table_line_nos": set(),
            }
        )
        is_new_protocol_r2 = (k >= 2) and (
            a_has_states_ctx
            or table_ctx["has_formal_header"]
            or table_ctx["has_4col_row"]
            or expected_anchor is not None
        )

        a_anchor = parse_id_anchor(a_text)
        b_anchor = parse_id_anchor(b_text)
        exp_anchor = parse_id_anchor(expected_anchor) if expected_anchor else a_anchor
        anchor_check: dict[str, Any] = {
            "expected_stage": actual_stage,
            "expected_round": k,
            "trusted_task": trusted_task,
            "expected": exp_anchor,
            "a_actual": a_anchor,
            "actual": b_anchor,
            "matched": True,
            "mismatch_reason": None,
        }

        def _fail_anchor(reason: str) -> None:
            if anchor_check["matched"]:
                anchor_check["matched"] = False
                anchor_check["mismatch_reason"] = reason
            anomalies.append(f"Identity anchor mismatch: {reason}")

        any_anchor_present = (a_anchor is not None) or (b_anchor is not None) or (expected_anchor is not None)
        if is_new_protocol_r2 or any_anchor_present:
            if expected_anchor is not None and exp_anchor is None:
                _fail_anchor("provided --expected-anchor is malformed")
            if is_new_protocol_r2 and a_anchor is None and exp_anchor is None:
                _fail_anchor("Agent A missing required [ID-ANCHOR] header for structured R2+ round")
            if b_anchor is None and (is_new_protocol_r2 or a_anchor is not None or exp_anchor is not None):
                _fail_anchor("Agent B reply missing required [ID-ANCHOR] header")
            if a_anchor is None and b_anchor is not None and expected_anchor is None:
                _fail_anchor("Agent A missing [ID-ANCHOR] while Agent B provided one")

            for who, anc in (("Agent A", a_anchor), ("Agent B", b_anchor)):
                if anc is None:
                    continue
                if anc["round"] != k:
                    _fail_anchor(f"{who} anchor round R{anc['round']} != current round R{k}")
                if anc["stage"] != actual_stage:
                    _fail_anchor(f"{who} anchor stage {anc['stage']!r} != actual stage {actual_stage!r}")
                if trusted_task is not None and anc["task"] != trusted_task:
                    _fail_anchor(f"{who} anchor task {anc['task']!r} != trusted task {trusted_task!r}")

            if exp_anchor is not None and b_anchor is not None:
                for field in ("task", "stage", "round", "digest"):
                    if b_anchor.get(field) != exp_anchor.get(field):
                        _fail_anchor(
                            f"field '{field}' mismatch (expected {exp_anchor.get(field)!r}, got {b_anchor.get(field)!r})"
                        )
                        break

        if k == 1:
            a_ids_r1 = _extract_ids_in_order(a_text, ref_only=True)
            b_ids_r1 = _extract_ids_in_order(b_text, ref_only=True)
            zero_findings = (not a_ids_r1) and (not b_ids_r1)
            b_analysis = {
                "round": 1,
                "has_blind_proof": _r1_b_has_blind_proof(b_text),
                "r1_a_id_count": len(a_ids_r1),
                "r1_b_id_count": len(b_ids_r1),
                "r1_zero_findings": zero_findings,
                "anchor_check": anchor_check,
                "note": (
                    "R1 bilateral zero findings eligible for fast close."
                    if zero_findings
                    else "R1 requires bilateral cross-examination (or fast-close via Branch B2 if all high/medium items already match)."
                ),
            }
            if is_verify_dir:
                va = _parse_verify_verdict(a_text)
                vb = _parse_verify_verdict(b_text)
                b_analysis["verify_a"] = va
                b_analysis["verify_b"] = vb
                b_analysis["verify_a_pass"] = va["verdict"] == "PASS"
                b_analysis["verify_b_pass"] = vb["verdict"] == "PASS"
                if fast_single_b_exempt:
                    fast_single_b_verify = True
                    b_analysis["fast_single_b_verify"] = True
                    b_incomplete = (
                        _has_review_incomplete_marker(b_text)
                        or _has_review_incomplete_marker(a_text)
                        or (bool(b_text) and not _r1_b_has_blind_proof(b_text))
                    )
                    if b_incomplete:
                        b_analysis["r1_review_incomplete"] = True
                        anomalies.append(
                            "Verify B review incomplete ([REVIEW-INCOMPLETE] or missing blind-review proof)"
                        )
                        recommendation = "R1_INCOMPLETE_REVIEW"
                        decision = "R1_INCOMPLETE_REVIEW"
                    elif vb["verdict"] == "PASS":
                        recommendation = "VERIFY_PASS"
                        decision = "VERIFY_PASS"
                    elif vb["verdict"] == "BLOCKED" or vb["p0_ids"]:
                        recommendation = "VERIFY_BLOCKED"
                        decision = "VERIFY_BLOCKED"
                    else:
                        recommendation = "VERIFY_PENDING"
                        decision = "VERIFY_PENDING"
                elif va["verdict"] == "PASS" and vb["verdict"] == "PASS":
                    recommendation = "VERIFY_PASS"
                    decision = "VERIFY_PASS"
                elif va["verdict"] == "BLOCKED" or vb["verdict"] == "BLOCKED" or va["p0_ids"] or vb["p0_ids"]:
                    recommendation = "VERIFY_BLOCKED"
                    decision = "VERIFY_BLOCKED"
                else:
                    recommendation = "VERIFY_PENDING"
                    decision = "VERIFY_PENDING"
            else:
                # B-02: the incomplete-R1 check runs BEFORE the zero-findings
                # fast-close path so it blocks even when findings exist. Single-window
                # mode (F-10) has no Agent B, so the blind-proof requirement is waived.
                new_proto = _is_new_protocol_task(task_text)
                review_incomplete = (
                    _has_review_incomplete_marker(a_text)
                    or _has_review_incomplete_marker(b_text)
                    or (
                        not single_agent
                        and not b_analysis["has_blind_proof"]
                        and (zero_findings or new_proto)
                    )
                )
                b_analysis["r1_review_incomplete"] = review_incomplete
                if review_incomplete:
                    recommendation = "R1_INCOMPLETE_REVIEW"
                    decision = "R1_INCOMPLETE_REVIEW"
                elif zero_findings:
                    recommendation = "R1_FAST_CLOSE_ELIGIBLE"
                    decision = "R1_FAST_CLOSE_ELIGIBLE"
                else:
                    recommendation = "PROCEED_TO_R2_CROSS_EXAM"
                    decision = "R1_REVIEW_REQUIRED"
        else:
            # B-02: an incomplete R1 (token in either R1 report, or new-protocol dual
            # mode where B's R1 lacks its blind-review self-proof) blocks READY_FOR_FINAL.
            if not is_verify_dir:
                r1_a_text = round_texts.get((1, "a"), "")
                r1_b_text = round_texts.get((1, "b"), "")
                r1_incomplete = (
                    _has_review_incomplete_marker(r1_a_text)
                    or _has_review_incomplete_marker(r1_b_text)
                    or (
                        not single_agent
                        and _is_new_protocol_task(task_text)
                        and r1_b_text
                        and not _r1_b_has_blind_proof(r1_b_text)
                    )
                )
                if r1_incomplete:
                    anomalies.append(
                        "R1 review incomplete ([REVIEW-INCOMPLETE] or missing blind-review proof)"
                    )
            has_consensus_hdr = any(_is_sign_off_line(ln) for ln in non_empty_lines[:3])
            has_dispute_hdr = bool(DISPUTE_HEADER_RE.search(head3))
            a_has_states, a_pending_sev = a_has_states_ctx, a_pending_sev_ctx
            table = table_ctx
            # Deterministic explicit protocol dispute markers only (zero Chinese NLP regex guessing).
            explicit_dispute_lines = [
                idx
                for idx, ln in enumerate(b_lines, start=1)
                if _has_explicit_dispute_token(ln)
            ]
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
                if _is_sign_off_line(ln) or ID_ANCHOR_RE.search(t):
                    continue
                if _GENERIC_EMPTY_BODY_RE.fullmatch(t):
                    continue
                has_substantive_body = True
                break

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

            # F-02/B-02: strict 4-column structured sign-off verification
            signed_map: dict[str, dict[str, Any]] = {}
            invalid_stance_ids: list[str] = []
            invalid_disposition_ids: list[str] = []
            disputed_table_ids: list[str] = []
            unfreeze_ids: list[str] = []
            missing_evidence_ids: list[str] = []
            for row in table["rows"]:
                nid = row["id"]
                signed_map[nid] = row
                cat = row["stance_category"]
                if not row["disposition_valid"] and nid not in invalid_disposition_ids:
                    invalid_disposition_ids.append(nid)
                if cat == "invalid":
                    if nid not in invalid_stance_ids:
                        invalid_stance_ids.append(nid)
                elif cat == "unfreeze":
                    if nid not in unfreeze_ids:
                        unfreeze_ids.append(nid)
                elif cat == "dispute":
                    if nid not in disputed_table_ids:
                        disputed_table_ids.append(nid)
                elif cat == "agree":
                    sev = a_pending_sev.get(nid, "中")
                    if sev in ("高", "中") and not row["evidence_valid"]:
                        if nid not in missing_evidence_ids:
                            missing_evidence_ids.append(nid)

            missing_pending_ids: list[str] = []
            missing_table = False
            # Sole deterministic authority: R2+ MUST provide a valid 4-column structured sign-off table
            # (legacy prose-only format without a 4-column table is unconditionally blocked).
            if not table["found"] or not table["has_4col_row"]:
                missing_table = True
                missing_pending_ids = sorted(a_pending_sev) if a_has_states else []
            elif a_has_states:
                for pid in a_pending_sev:
                    if pid not in signed_map:
                        missing_pending_ids.append(pid)

            # F-03: new protocol -- every formal finding ID in Agent A's R2+ report
            # must be explicitly classified (PENDING_B/DISPUTED/USER_DECIDE or
            # FROZEN/REJECTED); silently untracked IDs block READY_FOR_FINAL.
            unclassified_ids: list[str] = []
            if _is_new_protocol_task(task_text):
                _classified = set(a_pending_sev) | a_frozen_ctx
                for nid in _extract_ids_in_order(a_text, ref_only=True):
                    if nid not in _classified and nid not in unclassified_ids:
                        unclassified_ids.append(nid)

            structured_ok = (
                not missing_table
                and not missing_pending_ids
                and not table["duplicate_ids"]
                and not invalid_stance_ids
                and not invalid_disposition_ids
                and not disputed_table_ids
                and not unfreeze_ids
                and not missing_evidence_ids
                and not unclassified_ids
            )
            effective_disputes = explicit_dispute_lines

            structured_info = {
                "table_found": table["found"],
                "missing_table": missing_table,
                "a_has_explicit_states": a_has_states,
                "pending_ids": sorted(a_pending_sev),
                "signed_ids": sorted(signed_map),
                "missing_pending_ids": sorted(missing_pending_ids),
                "duplicate_ids": sorted(table["duplicate_ids"]),
                "invalid_stance_ids": sorted(invalid_stance_ids),
                "invalid_disposition_ids": sorted(invalid_disposition_ids),
                "disputed_ids": sorted(disputed_table_ids),
                "unfreeze_ids": sorted(unfreeze_ids),
                "missing_evidence_ids": sorted(missing_evidence_ids),
                "unclassified_ids": unclassified_ids,
                "explicit_dispute_lines": explicit_dispute_lines,
                "ok": structured_ok,
            }

            # F-03/F-05: max_rounds caps design-phase convergence (default 2 trips
            # the USER_DECIDE circuit breaker at R2; the legacy R3 breaker is removed).
            circuit_breaker = False
            if k >= max_rounds and not (
                has_consensus_hdr
                and not has_dispute_hdr
                and not effective_disputes
                and has_substantive_body
                and not new_b_ids
                and structured_ok
            ):
                circuit_breaker = True

            b_analysis = {
                "round": k,
                "consensus_header_matched": has_consensus_hdr,
                "dispute_header_matched": has_dispute_hdr,
                "body_dispute_signal_lines": effective_disputes,
                "has_substantive_body": has_substantive_body,
                "new_unfrozen_b_ids": new_b_ids,
                "structured_signoff": structured_info,
                "anchor_check": anchor_check,
                "circuit_breaker_triggered": circuit_breaker,
            }
            if (
                has_consensus_hdr
                and not has_dispute_hdr
                and not effective_disputes
                and has_substantive_body
                and not new_b_ids
                and structured_ok
            ):
                recommendation = "BRANCH_B_READY_FOR_FINAL_PLAN"
                if is_verify_dir:
                    # Collect latest valid dispositions across R2..Rk inside verify-v{V}.
                    verify_disps: dict[str, str] = {}
                    for r_idx in range(2, k):
                        prev_b = round_texts.get((r_idx, "b"))
                        if prev_b:
                            prev_tbl = parse_signoff_table(prev_b)
                            for prow in prev_tbl["rows"]:
                                if prow["disposition_valid"] and prow["disposition"]:
                                    verify_disps[prow["id"]] = prow["disposition"]
                    for crow in table["rows"]:
                        if crow["disposition_valid"] and crow["disposition"]:
                            verify_disps[crow["id"]] = crow["disposition"]
                    untracked_frozen = a_frozen_ctx - set(verify_disps)
                    actionable_frozen = _frozen_ids_actionable_in_a(a_text, untracked_frozen)
                    b_analysis["verify_dispositions"] = dict(sorted(verify_disps.items()))
                    has_adopt = any(d == "ADOPT" for d in verify_disps.values())
                    has_user_decide = any(d == "USER_DECIDE" for d in verify_disps.values())
                    if has_adopt or bool(actionable_frozen) or not verify_disps:
                        decision = "VERIFY_FIX_PLAN_READY"
                        b_analysis["verify_passed"] = False
                    elif has_user_decide:
                        # F-04: a USER_DECIDE-only sign-off (no ADOPT) never auto-dispatches
                        # a fix; it returns its own decision for explicit user adjudication.
                        decision = "USER_DECIDE"
                        recommendation = "USER_DECIDE"
                        b_analysis["verify_passed"] = False
                    else:
                        decision = "VERIFY_PASS_NO_FIX_NEEDED"
                        b_analysis["verify_passed"] = True
                else:
                    decision = "READY_FOR_FINAL"
            elif circuit_breaker:
                recommendation = "USER_DECIDE"
                decision = "USER_DECIDE"
            else:
                recommendation = "BRANCH_A_CONTINUE_NEXT_ROUND"
                decision = "VERIFY_BLOCKED" if is_verify_dir else "CONTINUE_DISPUTE"
    elif single_agent and k > 0 and (k, "a") in round_texts:
        # B-03: single-window mode has no Agent B by design -- an existing Agent A
        # report at round k must reach its own verdict instead of waiting for B.
        a_text = round_texts.get((k, "a"), "")
        a_ids_cur = _extract_ids_in_order(a_text, ref_only=True)
        if _has_review_incomplete_marker(a_text):
            b_analysis = {"round": k, "single_agent": True, "r1_a_id_count": len(a_ids_cur), "r1_review_incomplete": True}
            recommendation = "R1_INCOMPLETE_REVIEW"
            decision = "R1_INCOMPLETE_REVIEW"
        elif is_verify_dir:
            va = _parse_verify_verdict(a_text)
            b_analysis = {"round": k, "single_agent": True, "verify_a": va, "verify_a_pass": va["verdict"] == "PASS"}
            if va["verdict"] == "PASS":
                recommendation = "VERIFY_PASS"
                decision = "VERIFY_PASS"
            elif va["verdict"] == "BLOCKED" or va["p0_ids"]:
                recommendation = "VERIFY_BLOCKED"
                decision = "VERIFY_BLOCKED"
            else:
                recommendation = "VERIFY_PENDING"
                decision = "VERIFY_PENDING"
        else:
            b_analysis = {"round": k, "single_agent": True, "r1_a_id_count": len(a_ids_cur), "r1_review_incomplete": False}
            recommendation = "BRANCH_B_READY_FOR_FINAL_PLAN"
            decision = "READY_FOR_FINAL"
    elif k > 0 and n_a > n_b:
        recommendation = f"WAITING_FOR_AGENT_B_R{n_a}"
        decision = "VERIFY_PENDING" if is_verify_dir else "WAIT_B"

    if verify_budget_exhausted:
        anomalies.append(
            f"VERIFY_BUDGET_EXHAUSTED: verify-v{verify_version} exceeds "
            f"MAX_VERIFY_VERSION={MAX_VERIFY_VERSION}; auto-continuation stopped, user decision required"
        )

    if anomalies:
        recommendation = "RESOLVE_ANOMALIES_FIRST"
        decision = "RESOLVE_ANOMALIES_FIRST"

    auto_fix_allowed = bool(
        not verify_budget_exhausted
        and verify_version != 2
        and fix_used < 1
    )
    if verify_budget_exhausted or verify_version == 2 or fix_used >= 1:
        fix_budget_remaining = 0
    else:
        fix_budget_remaining = max(0, 1 - fix_used)
    auto_continue = not verify_budget_exhausted

    if verify_budget_exhausted:
        recommendation = "STOP_VERIFY_BUDGET_EXHAUSTED_USER_DECIDE"
        decision = "VERIFY_BUDGET_EXHAUSTED"
        auto_continue = False
        auto_fix_allowed = False
        fix_budget_remaining = 0

    return {
        "exchange_dir": str(exchange_dir),
        "is_verify_dir": is_verify_dir,
        "single_agent": single_agent,
        "n_a": n_a,
        "n_b": n_b,
        "k": k,
        "overwrite_guards": overwrite_guards,
        "anomalies": anomalies,
        "b_analysis": b_analysis,
        "decision": decision,
        "recommendation": recommendation,
        "review_tier": review_tier,
        "verify_version": verify_version,
        "verify_max_version": MAX_VERIFY_VERSION,
        "verify_budget_exhausted": verify_budget_exhausted,
        "fix_budget_remaining": fix_budget_remaining,
        "auto_continue": auto_continue,
        "auto_fix_allowed": auto_fix_allowed,
        "fast_single_b_verify": fast_single_b_verify,
        "verify_mode": verify_mode,
        "verify_diff_complete": verify_diff_complete,
        "single_b_denied": single_b_denied,
        "single_b_block_reasons": single_b_block_reasons,
    }


def check_ledger(
    exchange_dir: pathlib.Path,
    *,
    file_cache: Optional[dict[pathlib.Path, Optional[str]]] = None,
) -> dict[str, Any]:
    cache = file_cache if file_cache is not None else {}
    read_errors: list[str] = []

    def _read_track(p: pathlib.Path) -> Optional[str]:
        """Read a report file once via shared cache; record refusal in read_errors."""
        if p in cache:
            val = cache[p]
            if val is None and p.name not in read_errors:
                read_errors.append(p.name)
            return val
        try:
            txt = p.read_text(encoding="utf-8-sig", errors="replace")
        except OSError:
            cache[p] = None
            read_errors.append(p.name)
            return None
        cache[p] = txt
        return txt

    # F-03/F-10: task metadata drives single-agent and new-protocol gating.
    task_text = ""
    task_path = exchange_dir / "00-task.md"
    if task_path.is_file():
        _tt = _read_cached(task_path, cache)
        if _tt:
            task_text = _tt
    single_agent = _is_single_agent_task(task_text)
    new_protocol = _is_new_protocol_task(task_text)
    review_tier = _resolve_verify_review_tier(exchange_dir, task_text, file_cache=cache)
    review_layout = _task_review_layout(task_text)
    verify_version = _extract_verify_version(exchange_dir, task_text)
    verify_budget_exhausted = (
        verify_version is not None and verify_version > MAX_VERIFY_VERSION
    )
    is_verify_dir = _is_verify_exchange_dir(exchange_dir, task_text)

    max_a_round = 0
    max_b_round = 0
    if exchange_dir.is_dir():
        try:
            for _p in exchange_dir.iterdir():
                if not _p.is_file():
                    continue
                _m = ROUND_FILE_RE.fullmatch(_p.name)
                if not _m:
                    continue
                if _m.group(2).lower() == "a":
                    max_a_round = max(max_a_round, int(_m.group(1)))
                else:
                    max_b_round = max(max_b_round, int(_m.group(1)))
        except OSError:
            pass
    verify_mode = _task_verify_mode(task_text)
    verify_diff_complete = (
        _resolve_verify_diff_complete(exchange_dir, task_text)
        if is_verify_dir
        else None
    )
    sb_policy = _resolve_single_b_verify_policy(
        is_verify_dir=is_verify_dir,
        verify_budget_exhausted=verify_budget_exhausted,
        review_tier=review_tier,
        verify_mode=verify_mode,
        diff_complete=verify_diff_complete,
        n_a=max_a_round,
        n_b=max_b_round,
    )
    fast_b_only_ledger = sb_policy["fast_single_b_exempt"]
    single_b_denied = sb_policy["single_b_denied"]
    single_b_block_reasons = sb_policy["single_b_block_reasons"]

    missing_r1: list[str] = []
    r1_texts: dict[str, str] = {}
    for name in ("r1-agent-a.md", "r1-agent-b.md"):
        if single_agent and not fast_b_only_ledger and name == "r1-agent-b.md":
            # F-10: single-window mode has no Agent B by design.
            continue
        p = exchange_dir / name
        if name == "r1-agent-a.md" and fast_b_only_ledger and not p.is_file():
            continue
        if not p.is_file():
            missing_r1.append(name)
            continue
        text = _read_track(p)
        if text is None or not text.strip():
            missing_r1.append(name)
            continue
        r1_texts[name] = text

    # B-02: an incomplete R1 (explicit token, or new-protocol dual mode without B's
    # blind-review self-proof) blocks the ledger even when every file exists.
    incomplete_r1: list[str] = []
    if _has_review_incomplete_marker(r1_texts.get("r1-agent-a.md", "")):
        incomplete_r1.append("r1-agent-a.md")
    if not single_agent or fast_b_only_ledger:
        r1_b_ledger_text = r1_texts.get("r1-agent-b.md", "")
        require_b_proof = new_protocol or fast_b_only_ledger
        if (
            _has_review_incomplete_marker(r1_b_ledger_text)
            or (require_b_proof and r1_b_ledger_text and not _r1_b_has_blind_proof(r1_b_ledger_text))
        ):
            incomplete_r1.append("r1-agent-b.md")

    r1_a_raw = set(ID_A_REF_RE.findall(r1_texts.get("r1-agent-a.md", "")))
    r1_b_raw = set(ID_B_REF_RE.findall(r1_texts.get("r1-agent-b.md", "")))

    round_files: dict[int, dict[str, pathlib.Path]] = {}
    if exchange_dir.is_dir():
        try:
            entries = sorted(exchange_dir.iterdir())
        except OSError as exc:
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

    final_plan_text: Optional[str] = None
    final_plan_empty = False
    if has_final:
        final_plan_text = _read_track(final_plan)
        final_plan_empty = final_plan_text is not None and not final_plan_text.strip()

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
        if has_final and final_plan_text is not None:
            tracked_corpus = final_plan_text
        else:
            tracked_corpus = _read_track(target_file) or ""
        for raw_id in ID_A_RE.findall(tracked_corpus):
            tracked_a_ids.add(_norm_a_id(raw_id))
        for raw_id in ID_B_RE.findall(tracked_corpus):
            tracked_b_ids.add(_normalize_b_id(raw_id))

    # F-03/B-03: verify final-plan disposition completeness, uniqueness & bilateral consistency
    conflicting_dispositions: list[str] = []
    missing_disposition_ids: list[str] = []
    disposition_mismatches: list[dict[str, str]] = []
    missing_disposition_table = False
    if has_final and final_plan_text and not final_plan_empty:
        fp_info = parse_final_plan_dispositions(final_plan_text)
        # F-03: new-protocol final draft must carry a disposition table whenever
        # historical finding IDs exist; prose-only plans are rejected outright.
        if new_protocol and (hist_a_ids or hist_b_ids) and not fp_info["found"]:
            missing_disposition_table = True
        conflicting_dispositions = fp_info["conflicting_ids"]
        latest_signed_disp: dict[str, str] = {}
        for n in sorted(round_files):
            if n < 2:
                continue
            pb = round_files[n].get("b")
            if pb is None:
                continue
            b_txt = _read_track(pb)
            if not b_txt:
                continue
            stbl = parse_signoff_table(b_txt)
            for row in stbl["rows"]:
                if row["stance_category"] == "agree" and row["disposition"] is not None:
                    latest_signed_disp[row["id"]] = row["disposition"]

        if fp_info["found"] or latest_signed_disp:
            all_hist_ids = hist_a_ids | hist_b_ids
            covered_disp_ids = set(fp_info["all_dispositions"])
            missing_norm = (all_hist_ids - covered_disp_ids) | set(fp_info["invalid_disposition_ids"])
            missing_disposition_ids = sorted(missing_norm)
            for nid, signed_disp in sorted(latest_signed_disp.items()):
                fp_disp = fp_info["dispositions"].get(nid)
                if fp_disp is not None and fp_disp != signed_disp:
                    # B-03: strictly per-ID override authorization (no document-wide keyword bypass)
                    if nid not in fp_info["override_ids"]:
                        disposition_mismatches.append({
                            "id": nid,
                            "signed_disposition": signed_disp,
                            "final_plan_disposition": fp_disp,
                        })

    def _display_sorted(missing_norm: set[str], display: dict[str, str]) -> list[str]:
        def _key(norm: str) -> tuple[int, int]:
            try:
                return (0, int(norm.split("-", 1)[1]))
            except (IndexError, ValueError):
                return (1, 0)
        return [display.get(norm, norm) for norm in sorted(missing_norm, key=_key)]

    missing_a = _display_sorted(hist_a_ids - tracked_a_ids, a_display)
    missing_b = _display_sorted(hist_b_ids - tracked_b_ids, b_display)

    fast_design_skip = bool(
        review_tier == "fast"
        and not is_verify_dir
        and not (exchange_dir / "r1-agent-a.md").exists()
        and not (exchange_dir / "r1-agent-b.md").exists()
        and has_final
        and final_plan_text is not None
        and bool(final_plan_text.strip())
    )
    if fast_design_skip:
        missing_r1 = []
    ok = bool(
        not missing_r1
        and not incomplete_r1
        and target_file is not None
        and not missing_disposition_table
        and not missing_a
        and not missing_b
        and not read_errors
        and not final_plan_empty
        and not conflicting_dispositions
        and not missing_disposition_ids
        and not disposition_mismatches
    )
    if fast_design_skip and not read_errors and not incomplete_r1:
        ok = True
        ledger_status = "FAST_SKIPPED_R1"
    elif read_errors:
        ledger_status = "READ_ERROR"
    elif missing_r1:
        ledger_status = "MISSING_R1"
    elif incomplete_r1:
        ledger_status = "INCOMPLETE_R1"
    elif final_plan_empty:
        ledger_status = "EMPTY_FINAL_PLAN"
    elif target_file is None:
        ledger_status = "NOT_READY"
    elif missing_disposition_table:
        ledger_status = "MISSING_DISPOSITION_TABLE"
    elif missing_a or missing_b:
        ledger_status = "DROPPED_IDS"
    elif conflicting_dispositions or missing_disposition_ids or disposition_mismatches:
        ledger_status = "DISPOSITION_MISMATCH"
    else:
        ledger_status = "OK"

    return {
        "exchange_dir": str(exchange_dir),
        "status": ledger_status,
        "single_agent": single_agent,
        "missing_disposition_table": missing_disposition_table,
        "r1_a_ids": sorted(r1_a_raw),
        "r1_b_ids": sorted(r1_b_raw),
        "missing_r1": missing_r1,
        "incomplete_r1": incomplete_r1,
        "target_file": target_file.name if target_file else None,
        "historical_files": [p.name for p in historical_files],
        "downstream_files": [target_file.name] if target_file else [],
        "missing_a_ids": missing_a,
        "missing_b_ids": missing_b,
        "conflicting_dispositions": conflicting_dispositions,
        "missing_disposition_ids": missing_disposition_ids,
        "disposition_mismatches": disposition_mismatches,
        "read_errors": read_errors,
        "empty_final_plan": final_plan_empty,
        "verify_mode": verify_mode,
        "verify_diff_complete": verify_diff_complete,
        "single_b_denied": single_b_denied,
        "single_b_block_reasons": single_b_block_reasons,
        "ok": ok,
    }


# F-07: deterministic external per-project guardrails memory helpers.
def _contains_real_email(text: str) -> bool:
    for m in _GUARDRAIL_EMAIL_RE.finditer(text):
        local = m.group(1)
        domain = m.group(2).lower()
        if "*" in local or "*" in domain:
            continue
        if domain == "localhost" or domain.endswith(".localhost"):
            continue
        if any(domain == d or domain.endswith("." + d) for d in _SAFE_EMAIL_DOMAINS):
            continue
        return True
    return False


def _contains_local_user_path(text: str) -> bool:
    if _GUARDRAIL_USER_PATH_RE.search(text):
        return True
    try:
        home_norm = os.path.normcase(str(pathlib.Path.home()))
    except Exception:
        return False
    if not home_norm:
        return False
    return home_norm in os.path.normcase(text)


def _validate_guardrail_point(raw: Any, *, normalize: bool) -> tuple[bool, str, str]:
    if not isinstance(raw, str):
        return False, "", "guardrail point must be a string"
    if "\x00" in raw:
        return False, "", "guardrail point contains a NUL character"
    text = raw
    if normalize:
        text = text.replace("\r", " ").replace("\n", " ")
        text = re.sub(r"[ \t]+", " ", text).strip()
    else:
        if "\r" in text or "\n" in text:
            return False, "", "guardrail point must be a single line"
        text = text.strip()
    if not text:
        return False, "", "guardrail point must not be empty"
    if len(text) > MAX_GUARDRAIL_ITEM_LEN:
        return False, "", f"guardrail point exceeds {MAX_GUARDRAIL_ITEM_LEN} characters"
    low = text.lower()
    for token in _GUARDRAIL_FORBIDDEN_TOKENS:
        if token in low:
            return False, "", f"guardrail point contains forbidden protocol token {token}"
    if _contains_local_user_path(text):
        return False, "", "guardrail point contains a local user path"
    if _contains_real_email(text):
        return False, "", "guardrail point contains a real email address"
    return True, text, ""


def _validate_guardrail_points(
    points: list[Any], *, normalize: bool
) -> tuple[bool, list[str], str]:
    if len(points) > MAX_GUARDRAILS_ITEMS:
        return False, [], f"at most {MAX_GUARDRAILS_ITEMS} guardrail points are allowed"
    normalized: list[str] = []
    seen: set[str] = set()
    for raw in points:
        ok, text, err = _validate_guardrail_point(raw, normalize=normalize)
        if not ok:
            return False, [], err
        if text in seen:
            continue
        seen.add(text)
        normalized.append(text)
    return True, normalized, ""


def _resolve_project_memory_location(
    target_resolved: pathlib.Path,
    memory_root: pathlib.Path,
    git_probe: tuple[str, Optional[pathlib.Path], Optional[str]],
) -> tuple[bool, str, Optional[pathlib.Path], Optional[pathlib.Path], str, str]:
    """Return (ok, error, memory_dir, memory_file, project_id, slug) with fail-closed guards."""
    norm_target = _normalize_path_key(str(target_resolved))
    project_id = hashlib.sha256(norm_target.encode("utf-8")).hexdigest()[:12]
    slug = sanitize_slug(target_resolved.name, fallback="project")
    state, git_top, _reason = git_probe
    if state == "error":
        return False, "cannot prove project memory is outside the git root (git probe failed)", None, None, project_id, slug
    if state not in ("git", "non-git"):
        return False, "cannot prove project memory is outside the git root (unknown git state)", None, None, project_id, slug
    try:
        root_resolved = memory_root.resolve()
    except OSError as exc:
        return False, f"unable to resolve memory root ({exc.__class__.__name__})", None, None, project_id, slug
    if _is_within_root(root_resolved, target_resolved):
        return False, "project memory root must be outside the target project", None, None, project_id, slug
    git_top_resolved: Optional[pathlib.Path] = None
    if state == "git":
        if git_top is None:
            return False, "cannot prove project memory is outside the git root (missing git root)", None, None, project_id, slug
        try:
            git_top_resolved = git_top.resolve()
        except OSError as exc:
            return False, f"unable to resolve git root ({exc.__class__.__name__})", None, None, project_id, slug
        if _is_within_root(root_resolved, git_top_resolved):
            return False, "project memory root must be outside the git root", None, None, project_id, slug
    mem_dir = root_resolved / PROJECT_MEMORY_DIR_NAME
    try:
        mem_dir_resolved = mem_dir.resolve()
    except OSError as exc:
        return False, f"unable to resolve memory directory ({exc.__class__.__name__})", None, None, project_id, slug
    if _is_within_root(mem_dir_resolved, target_resolved):
        return False, "project memory directory must be outside the target project", None, None, project_id, slug
    if git_top_resolved is not None and _is_within_root(mem_dir_resolved, git_top_resolved):
        return False, "project memory directory must be outside the git root", None, None, project_id, slug
    mem_path = mem_dir_resolved / f"{slug}-{project_id}.json"
    if mem_path.is_symlink():
        return False, "project memory file must not be a symbolic link", None, None, project_id, slug
    return True, "", mem_dir_resolved, mem_path, project_id, slug


def _read_project_memory_file(
    mem_path: pathlib.Path, project_id: str, slug: str
) -> tuple[list[str], dict[str, Any], list[str], Optional[str]]:
    """Read + deterministically validate a project memory file; bad data yields empty + warning."""
    warnings: list[str] = []
    if not mem_path.is_file():
        return [], {}, warnings, None
    try:
        raw = mem_path.read_text(encoding="utf-8")
        data = json.loads(raw)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        warnings.append(
            f"Project guardrails memory unreadable or corrupt ({exc.__class__.__name__}); returned empty."
        )
        return [], {}, warnings, None
    if not isinstance(data, dict):
        warnings.append("Project guardrails memory corrupt: expected a JSON object; returned empty.")
        return [], {}, warnings, None
    required = {"schema_version", "project_id", "slug", "updated_at", "points"}
    if set(data.keys()) != required:
        warnings.append("Project guardrails memory corrupt: unexpected schema keys; returned empty.")
        return [], {}, warnings, None
    schema_version = data.get("schema_version")
    if isinstance(schema_version, bool) or schema_version != PROJECT_MEMORY_SCHEMA_VERSION:
        warnings.append("Project guardrails memory corrupt: unsupported schema_version; returned empty.")
        return [], {}, warnings, None
    if data.get("project_id") != project_id:
        warnings.append("Project guardrails memory mismatch: project_id does not match target; returned empty.")
        return [], {}, warnings, None
    if data.get("slug") != slug:
        warnings.append("Project guardrails memory mismatch: slug does not match target; returned empty.")
        return [], {}, warnings, None
    updated_at = data.get("updated_at")
    if not isinstance(updated_at, str) or not updated_at.strip():
        warnings.append("Project guardrails memory corrupt: invalid updated_at; returned empty.")
        return [], {}, warnings, None
    raw_points = data.get("points")
    if not isinstance(raw_points, list):
        warnings.append("Project guardrails memory corrupt: points must be a list; returned empty.")
        return [], {}, warnings, None
    ok, points, err = _validate_guardrail_points(raw_points, normalize=False)
    if not ok:
        warnings.append(f"Project guardrails memory rejected ({err}); returned empty.")
        return [], {}, warnings, None
    return points, data, warnings, str(mem_path)


def _load_project_guardrails(
    target_resolved: pathlib.Path,
    memory_root: pathlib.Path,
    git_probe: tuple[str, Optional[pathlib.Path], Optional[str]],
) -> tuple[list[str], Optional[str], list[str]]:
    ok, err, _mem_dir, mem_path, project_id, slug = _resolve_project_memory_location(
        target_resolved, memory_root, git_probe
    )
    if not ok or mem_path is None:
        return [], None, [f"Project guardrails memory skipped: {err}"]
    points, _meta, warns, file_str = _read_project_memory_file(mem_path, project_id, slug)
    return points, file_str, warns


def _write_json_atomic_replace(target_path: pathlib.Path, data: Any) -> None:
    """Atomically write UTF-8 (no BOM, strict LF) JSON, replacing an existing file."""
    tmp_path: Optional[pathlib.Path] = None
    try:
        target_path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="\n",
            dir=str(target_path.parent),
            prefix=f".{target_path.name}.",
            suffix=".tmp",
            delete=False,
        ) as fh:
            tmp_path = pathlib.Path(fh.name)
            json.dump(data, fh, ensure_ascii=False, indent=2)
            fh.write("\n")
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
        os.replace(tmp_path, target_path)
    finally:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass


# F-06: external preference (prefs) deterministic subcommand helpers.
ENV_EXCHANGE_MODE = "RED_BLUE_AUDIT_MODE"
ENV_REVIEW_TIER = "RED_BLUE_AUDIT_TIER"
_PREFS_MODE_ENUM = frozenset({"smart", "ask", "auto", "semi", "manual", "single"})
_PREFS_REVIEWER_A_TOOLS = frozenset({
    "current_window",
    "subagent",
    "codexBridge",
    "dshHeadlessBridge",
    "opencodeHeadlessBridge",
    "opencodeBridge",
    "cli",
})
_PREFS_REVIEWER_B_TOOLS = frozenset({"codexBridge", "dshHeadlessBridge", "opencodeHeadlessBridge", "opencodeBridge", "cli", "manual"})
_PREFS_EXECUTOR_TOOLS = frozenset({
    "opencodeHeadlessBridge",
    "dshHeadlessBridge",
    "opencodeBridge",
    "codexBridge",
    "cli",
    "main_window",
    "self_subagent",
    "current_window",
    "manual",
})
_PREFS_EFFORT_ENUM = frozenset({"xhigh", "high", "medium", "low", ""})
_PREFS_EXECUTOR_VARIANT_ENUM = _PREFS_EFFORT_ENUM | frozenset({"auto"})
# F-03: ordered executor fallback list (empty [] = default legacy downgrade chain).
_PREFS_EXECUTOR_FALLBACK_TOKENS = _PREFS_EXECUTOR_TOOLS | frozenset({"pause"})
_FALLBACK_ORDER_SPLIT_RE = re.compile(r"\s*(?:->|=>|→|,|>)\s*")


def _validate_fallback_order_list(
    items: list[Any],
) -> tuple[bool, list[str], str]:
    if not items:
        return True, [], ""
    seen: set[str] = set()
    out: list[str] = []
    for idx, item in enumerate(items):
        if not isinstance(item, str) or not item:
            return False, [], "executor.fallback_order members must be non-empty tool names"
        if item not in _PREFS_EXECUTOR_FALLBACK_TOKENS:
            allowed = ", ".join(sorted(_PREFS_EXECUTOR_FALLBACK_TOKENS))
            return False, [], f"executor.fallback_order member {item!r} is invalid; allowed: {allowed}"
        if item in seen:
            return False, [], f"executor.fallback_order contains duplicate member: {item}"
        if item == "pause" and idx != len(items) - 1:
            return False, [], "executor.fallback_order only allows 'pause' as the final sentinel"
        seen.add(item)
        out.append(item)
    return True, out, ""


def _parse_fallback_order_value(raw: str) -> tuple[bool, list[str], str]:
    text = raw.strip()
    if not text:
        return True, [], ""
    if text.startswith("["):
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            return False, [], "executor.fallback_order must be a valid JSON array or separator-delimited string"
        if not isinstance(parsed, list):
            return False, [], "executor.fallback_order must be a JSON array of tool names"
        return _validate_fallback_order_list(parsed)
    parts = _FALLBACK_ORDER_SPLIT_RE.split(text)
    tokens: list[str] = []
    for part in parts:
        tok = part.strip()
        if not tok:
            return False, [], "executor.fallback_order contains an empty member"
        tokens.append(tok)
    return _validate_fallback_order_list(tokens)


def _resolve_executor_fallback_order(
    data: Optional[dict[str, Any]],
) -> tuple[list[str], str, list[str]]:
    warnings: list[str] = []
    if isinstance(data, dict):
        sec = data.get("executor")
        if isinstance(sec, dict) and "fallback_order" in sec:
            raw = sec.get("fallback_order")
            if isinstance(raw, list):
                ok, points, err = _validate_fallback_order_list(raw)
            elif isinstance(raw, str):
                ok, points, err = _parse_fallback_order_value(raw)
            else:
                ok, points, err = False, [], "executor.fallback_order must be a list of tool names"
            if not ok:
                warnings.append(f"Saved executor.fallback_order is invalid ({err}); fell back to default.")
                return [], "default", warnings
            if not points:
                return [], "default", warnings
            return points, "user-pref:executor.fallback_order", warnings
    return [], "default", warnings


def _load_prefs_file() -> tuple[Optional[dict[str, Any]], Optional[str]]:
    """F-06: load the skill preference file. Returns (data, error).

    data is None when the file is missing OR corrupt; error is None when the file
    is simply missing, and a clear message when it is corrupt/unreadable (never
    silently rebuilt).
    """
    if not USER_PREFS_PATH.is_file():
        return None, None
    try:
        raw = USER_PREFS_PATH.read_text(encoding="utf-8")
        data = json.loads(raw)
    except (OSError, json.JSONDecodeError) as exc:
        return None, f"prefs file corrupt or unreadable ({USER_PREFS_PATH}): {exc.__class__.__name__}"
    if not isinstance(data, dict):
        return None, f"prefs file corrupt: expected a JSON object at {USER_PREFS_PATH}"
    return data, None


def _prefs_set_validator(key: str) -> Optional[tuple[Any, str]]:
    """F-06: return (validator, error_message) for a prefs key, or None if unknown."""
    if key == "default_mode":
        return (lambda v: v in _PREFS_MODE_ENUM, "default_mode must be one of: smart, ask, auto, semi, manual, single")
    if key == "exchange_root":
        return (lambda v: bool(v.strip()) and "\x00" not in v, "exchange_root must be a non-empty path string")
    if key == "review_tier":
        return (lambda v: v in _PREFS_TIER_ENUM, "review_tier must be one of: fast, standard, heavy")
    if key == "reviewer_a.tool":
        return (
            lambda v: v in _PREFS_REVIEWER_A_TOOLS,
            "reviewer_a.tool must be one of: current_window, subagent, codexBridge, dshHeadlessBridge, opencodeHeadlessBridge, opencodeBridge, cli",
        )
    if key == "reviewer_a.model":
        return (lambda v: "\x00" not in v, "reviewer_a.model must be a string (empty to clear)")
    if key == "reviewer_b.tool":
        return (lambda v: v in _PREFS_REVIEWER_B_TOOLS, "reviewer_b.tool must be one of: codexBridge, dshHeadlessBridge, opencodeHeadlessBridge, opencodeBridge, cli, manual")
    if key == "reviewer_b.model":
        return (lambda v: "\x00" not in v, "reviewer_b.model must be a string (empty to clear)")
    if key in ("reviewer_a.effort", "reviewer_b.r1_effort", "reviewer_b.r2_effort"):
        return (lambda v: v in _PREFS_EFFORT_ENUM, "effort/variant must be one of: xhigh, high, medium, low, or empty (clear)")
    if key == "executor.variant":
        return (
            lambda v: v in _PREFS_EXECUTOR_VARIANT_ENUM,
            "executor.variant must be one of: auto, xhigh, high, medium, low, or empty (clear)",
        )
    if key == "executor.tool":
        return (
            lambda v: v in _PREFS_EXECUTOR_TOOLS,
            "executor.tool must be one of: opencodeHeadlessBridge, dshHeadlessBridge, opencodeBridge, codexBridge, cli, main_window, self_subagent, current_window, manual",
        )
    if key == "executor.model":
        return (lambda v: "\x00" not in v, "executor.model must be a string (empty to clear)")
    return None


def _resolve_role_pref(
    data: Optional[dict[str, Any]],
    section: str,
    field: str,
    default: str,
    *,
    allowed: Optional[frozenset[str]] = None,
) -> tuple[str, str]:
    """Read a nested role preference with safe fallback to default on missing/empty."""
    if isinstance(data, dict):
        sec = data.get(section)
        if isinstance(sec, dict):
            val = sec.get(field)
            if isinstance(val, str) and val != "":
                if allowed is None or val in allowed:
                    return val, f"user-pref:{section}.{field}"
    return default, "default"


def _resolve_effective_mode(data: Optional[dict[str, Any]]) -> tuple[str, str, list[str]]:
    """F-06: shared default_mode resolution with strict enum validation.

    Returns (effective_mode, source, warnings): an invalid RED_BLUE_AUDIT_MODE is
    ignored with a warning and falls through to saved_mode; an invalid saved_mode
    falls back to 'smart' with a warning.
    """
    env_mode = os.environ.get(ENV_EXCHANGE_MODE, "").strip()
    saved_mode = data.get("default_mode") if data else None
    warnings: list[str] = []
    if env_mode:
        if env_mode in _PREFS_MODE_ENUM:
            return env_mode, f"env:{ENV_EXCHANGE_MODE}", warnings
        warnings.append(f"Env {ENV_EXCHANGE_MODE}={env_mode!r} is invalid; ignored.")
    if isinstance(saved_mode, str) and saved_mode:
        if saved_mode in _PREFS_MODE_ENUM:
            return saved_mode, "user-pref:default_mode", warnings
        warnings.append(f"Saved default_mode {saved_mode!r} is invalid; fell back to 'smart'.")
    return "smart", "default", warnings


def _resolve_effective_tier(data: Optional[dict[str, Any]]) -> tuple[str, str, list[str]]:
    """P3-04: shared review_tier resolution with strict enum validation."""
    env_tier = os.environ.get(ENV_REVIEW_TIER, "").strip()
    saved_tier = data.get("review_tier") if data else None
    warnings: list[str] = []
    if env_tier:
        if env_tier in _PREFS_TIER_ENUM:
            return env_tier, f"env:{ENV_REVIEW_TIER}", warnings
        warnings.append(f"Env {ENV_REVIEW_TIER}={env_tier!r} is invalid; ignored.")
    if isinstance(saved_tier, str) and saved_tier:
        if saved_tier in _PREFS_TIER_ENUM:
            return saved_tier, "user-pref:review_tier", warnings
        warnings.append(f"Saved review_tier {saved_tier!r} is invalid; fell back to 'standard'.")
    return "standard", "default", warnings


def _resolve_effective_prefs_snapshot() -> dict[str, Any]:
    """P4-05: pure-local effective prefs snapshot (zero subprocesses / zero which / zero network)."""
    data, _err = _load_prefs_file()
    eff_mode, mode_src, _mw = _resolve_effective_mode(data)
    eff_tier, tier_src, _tw = _resolve_effective_tier(data)
    ra_tool, _ = _resolve_role_pref(
        data, "reviewer_a", "tool", "current_window", allowed=_PREFS_REVIEWER_A_TOOLS
    )
    rb_tool, _ = _resolve_role_pref(
        data, "reviewer_b", "tool", "", allowed=_PREFS_REVIEWER_B_TOOLS
    )
    ex_tool, _ = _resolve_role_pref(
        data, "executor", "tool", "", allowed=_PREFS_EXECUTOR_TOOLS
    )
    ex_variant, _ = _resolve_role_pref(
        data, "executor", "variant", "", allowed=_PREFS_EXECUTOR_VARIANT_ENUM
    )
    return {
        "default_mode": eff_mode,
        "default_mode_source": mode_src,
        "review_tier": eff_tier,
        "review_tier_source": tier_src,
        "reviewer_a": ra_tool,
        "reviewer_b": rb_tool,
        "executor": ex_tool,
        "executor_variant": ex_variant,
    }


def _build_startup_menu() -> tuple[str, dict[str, str]]:
    """P4-05: render compact 3-line startup control menu from pure-local prefs (zero paths/secrets)."""
    snap = _resolve_effective_prefs_snapshot()
    ra_labels = {
        "current_window": "当前窗口（只读）",
        "subagent": "后台子代理（只读·自动带前情）",
        "codexBridge": "Codex 只读",
        "dshHeadlessBridge": "DSH 无头只读",
        "opencodeHeadlessBridge": "无头 OpenCode 只读",
        "opencodeBridge": "桌面 OpenCode 只读",
        "cli": "CLI 只读",
    }
    rb_labels = {
        "": "自动探测",
        "codexBridge": "Codex 无头",
        "dshHeadlessBridge": "DSH 无头",
        "opencodeHeadlessBridge": "无头 OpenCode",
        "opencodeBridge": "桌面 OpenCode",
        "cli": "CLI",
        "manual": "纯手动",
    }
    ex_labels = {
        "": "自动探测",
        "dshHeadlessBridge": "DSH 无头",
        "opencodeHeadlessBridge": "无头 OpenCode",
        "opencodeBridge": "桌面 OpenCode",
        "codexBridge": "Codex 写码",
        "main_window": "主窗口",
        "self_subagent": "后台分身",
        "current_window": "本窗直改",
        "cli": "CLI",
        "manual": "纯手动",
    }
    mode_labels = {
        "smart": "智能直跑（明说改码→1，其余→0）",
        "ask": "每次询问",
        "auto": "全自动（1）",
        "semi": "半自动（2）",
        "manual": "纯手动（3）",
        "single": "单窗口（4）",
    }
    tier_labels = {
        "fast": "闪电（fast）",
        "standard": "标准（standard）",
        "heavy": "重装甲（heavy）",
    }
    ra_raw = snap["reviewer_a"]
    rb_raw = snap["reviewer_b"]
    ex_raw = snap["executor"]
    var_raw = snap["executor_variant"]
    mode_raw = snap["default_mode"]
    tier_raw = snap["review_tier"]

    ra_lbl = ra_labels.get(ra_raw, ra_raw or "当前窗口（只读）")
    rb_lbl = rb_labels.get(rb_raw, rb_raw or "自动探测")
    ex_lbl = ex_labels.get(ex_raw, ex_raw or "自动探测")
    var_lbl = "自动" if var_raw in ("", "auto") else f"锁定 {var_raw}"
    mode_lbl = mode_labels.get(mode_raw, mode_raw)
    tier_lbl = tier_labels.get(tier_raw, tier_raw)

    lines = [
        f"⚔️ 红蓝对抗｜Agent A：{ra_lbl}｜Agent B：{rb_lbl}｜🛠️ 写码端：{ex_lbl}（配速：{var_lbl}）｜默认：{mode_lbl}｜档位：{tier_lbl}",
        "模式：0 只审不改｜1 全自动（推荐）｜2 半自动｜3 纯手动｜4 单窗口（须亲口批「在本窗口直接修改」解锁）",
        "入口：菜单｜设置（看详情，回「修改」改配置）｜帮助｜退出｜codex账号",
    ]
    meta = {
        "default_mode": mode_raw,
        "review_tier": tier_raw,
        "reviewer_a": ra_raw,
        "reviewer_b": rb_raw or "auto",
        "executor": ex_raw or "auto",
        "executor_variant": var_raw or "auto",
    }
    return "\n".join(lines), meta


def _cmd_prefs_show() -> int:
    """F-06: strictly read-only; never writes the prefs file."""
    data, err = _load_prefs_file()
    env_mode = os.environ.get(ENV_EXCHANGE_MODE, "").strip()
    env_root = os.environ.get(ENV_EXCHANGE_ROOT, "").strip()
    env_tier = os.environ.get(ENV_REVIEW_TIER, "").strip()
    eff_mode, mode_src, pref_warnings = _resolve_effective_mode(data)
    eff_tier, tier_src, tier_warnings = _resolve_effective_tier(data)
    pref_warnings.extend(tier_warnings)
    eff_root_path, eff_root_src, _root_warns = resolve_exchange_root()
    ra_tool, ra_tool_src = _resolve_role_pref(
        data, "reviewer_a", "tool", "current_window", allowed=_PREFS_REVIEWER_A_TOOLS
    )
    ra_model, ra_model_src = _resolve_role_pref(data, "reviewer_a", "model", "")
    ra_effort, ra_effort_src = _resolve_role_pref(
        data, "reviewer_a", "effort", "", allowed=_PREFS_EFFORT_ENUM
    )
    rb_tool, rb_tool_src = _resolve_role_pref(
        data, "reviewer_b", "tool", "", allowed=_PREFS_REVIEWER_B_TOOLS
    )
    rb_model, rb_model_src = _resolve_role_pref(data, "reviewer_b", "model", "")
    rb_r1, rb_r1_src = _resolve_role_pref(
        data, "reviewer_b", "r1_effort", "high", allowed=_PREFS_EFFORT_ENUM
    )
    rb_r2, rb_r2_src = _resolve_role_pref(
        data, "reviewer_b", "r2_effort", "high", allowed=_PREFS_EFFORT_ENUM
    )
    ex_tool, ex_tool_src = _resolve_role_pref(
        data, "executor", "tool", "", allowed=_PREFS_EXECUTOR_TOOLS
    )
    ex_model, ex_model_src = _resolve_role_pref(data, "executor", "model", "")
    ex_variant, ex_variant_src = _resolve_role_pref(
        data, "executor", "variant", "", allowed=_PREFS_EXECUTOR_VARIANT_ENUM
    )
    ex_fallback_order, ex_fallback_src, fallback_warnings = _resolve_executor_fallback_order(data)
    pref_warnings.extend(fallback_warnings)
    out = {
        "prefs_path": str(USER_PREFS_PATH),
        "file_exists": USER_PREFS_PATH.is_file(),
        "corrupt": err is not None,
        "error": err,
        "warnings": pref_warnings,
        "saved": data,
        "env_overrides": {
            ENV_EXCHANGE_MODE: env_mode or None,
            ENV_EXCHANGE_ROOT: env_root or None,
            ENV_REVIEW_TIER: env_tier or None,
        },
        "effective": {
            "default_mode": eff_mode,
            "default_mode_source": mode_src,
            "review_tier": eff_tier,
            "review_tier_source": tier_src,
            "exchange_root": str(eff_root_path),
            "exchange_root_source": eff_root_src,
            "reviewer_a": {
                "tool": ra_tool,
                "tool_source": ra_tool_src,
                "model": ra_model,
                "model_source": ra_model_src,
                "effort": ra_effort,
                "effort_source": ra_effort_src,
            },
            "reviewer_b": {
                "tool": rb_tool,
                "tool_source": rb_tool_src,
                "model": rb_model,
                "model_source": rb_model_src,
                "r1_effort": rb_r1,
                "r1_effort_source": rb_r1_src,
                "r2_effort": rb_r2,
                "r2_effort_source": rb_r2_src,
            },
            "executor": {
                "tool": ex_tool,
                "tool_source": ex_tool_src,
                "model": ex_model,
                "model_source": ex_model_src,
                "variant": ex_variant,
                "variant_source": ex_variant_src,
                "fallback_order": ex_fallback_order,
                "fallback_order_source": ex_fallback_src,
            },
        },
    }
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0 if err is None else 2


def _cmd_prefs_set(key: str, value: str) -> int:
    """F-06: validate then atomically update a single key, preserving all others.

    Refuses to silently overwrite a corrupt prefs file.
    """
    stored_value: Any = value
    if key == "executor.fallback_order":
        ok_fo, parsed_fo, err_fo = _parse_fallback_order_value(value)
        if not ok_fo:
            print(f"[ERROR] {err_fo}", file=sys.stderr)
            return 2
        stored_value = parsed_fo
    else:
        validator = _prefs_set_validator(key)
        if validator is None:
            print(f"[ERROR] Unknown prefs key: {key}", file=sys.stderr)
            return 2
        check, err_msg = validator
        if not check(value):
            print(f"[ERROR] {err_msg}", file=sys.stderr)
            return 2
    data, err = _load_prefs_file()
    if err is not None:
        print(f"[ERROR] Refusing to overwrite corrupt prefs file: {err}", file=sys.stderr)
        return 2
    if data is None:
        data = {}
    if "." in key:
        section, sub = key.split(".", 1)
        sec = data.get(section)
        if not isinstance(sec, dict):
            sec = {}
        sec[sub] = stored_value
        data[section] = sec
    else:
        data[key] = stored_value
    tmp_path: Optional[pathlib.Path] = None
    try:
        USER_PREFS_PATH.parent.mkdir(parents=True, exist_ok=True)
        try:
            # F-02: unique temp file in the same directory + os.replace for a
            # race-safe atomic write (no fixed .tmp path that concurrent runs clash on).
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                newline="\n",
                dir=str(USER_PREFS_PATH.parent),
                prefix=f".{USER_PREFS_PATH.name}.",
                suffix=".tmp",
                delete=False,
            ) as fh:
                tmp_path = pathlib.Path(fh.name)
                json.dump(data, fh, ensure_ascii=False, indent=2)
                fh.write("\n")
                fh.flush()
                try:
                    os.fsync(fh.fileno())
                except OSError:
                    pass
            os.replace(tmp_path, USER_PREFS_PATH)
        finally:
            if tmp_path is not None:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass
    except OSError as exc:
        print(f"[ERROR] Unable to write prefs file ({exc.__class__.__name__})", file=sys.stderr)
        return 2
    print(json.dumps({"set": key, "value": stored_value, "prefs_path": str(USER_PREFS_PATH)}, ensure_ascii=False))
    return 0


def _cmd_prefs_reset() -> int:
    """F-06: reset ONLY the skill preference file (MCP/account-pool config untouched)."""
    existed = USER_PREFS_PATH.is_file()
    if existed:
        try:
            USER_PREFS_PATH.unlink()
        except OSError as exc:
            print(f"[ERROR] Unable to remove prefs file ({exc.__class__.__name__})", file=sys.stderr)
            return 2
    print(json.dumps(
        {"reset": True, "removed": existed, "prefs_path": str(USER_PREFS_PATH),
         "note": "only the skill preference file is reset; MCP/account-pool config untouched"},
        ensure_ascii=False,
    ))
    return 0


def _cmd_prefs_memory(
    action: str,
    target: Optional[pathlib.Path],
    root_arg: Optional[pathlib.Path],
    point_args: Optional[list[str]],
    from_stdin: bool,
) -> int:
    """F-07: show/set/clear external per-project guardrails memory (outside target/git root)."""
    if target is None:
        print("[ERROR] --target is required for prefs memory.", file=sys.stderr)
        return 2
    if not target.is_dir():
        print(f"[ERROR] Target directory not found: {target}", file=sys.stderr)
        return 2
    try:
        resolved = target.resolve()
    except OSError as exc:
        print(f"[ERROR] Unable to resolve target ({exc.__class__.__name__})", file=sys.stderr)
        return 2
    git_probe = _probe_git_toplevel(resolved)
    if root_arg is not None:
        try:
            memory_root = root_arg.resolve()
        except OSError as exc:
            print(f"[ERROR] Unable to resolve --root ({exc.__class__.__name__})", file=sys.stderr)
            return 2
    else:
        memory_root, root_source, _root_warns = resolve_exchange_root(resolved, _git_probe=git_probe)
        if root_source == "unwritable-fallback" and action in ("set", "clear"):
            print("[ERROR] No writable exchange root could be resolved; refusing memory write.", file=sys.stderr)
            return 2
    ok, err, _mem_dir, mem_path, project_id, slug = _resolve_project_memory_location(
        resolved, memory_root, git_probe
    )
    if not ok or mem_path is None:
        if action in ("set", "clear"):
            print(f"[ERROR] {err}", file=sys.stderr)
            return 2
        print(json.dumps({
            "project_id": project_id,
            "slug": slug,
            "project_guardrails": [],
            "project_guardrails_file": None,
            "memory_root": str(memory_root),
            "warnings": [f"Project guardrails memory skipped: {err}"],
            "corrupt": True,
        }, ensure_ascii=False, indent=2))
        return 0
    if action == "show":
        points, meta, warns, file_str = _read_project_memory_file(mem_path, project_id, slug)
        print(json.dumps({
            "project_id": project_id,
            "slug": slug,
            "schema_version": PROJECT_MEMORY_SCHEMA_VERSION,
            "updated_at": meta.get("updated_at"),
            "project_guardrails": points,
            "project_guardrails_file": file_str,
            "memory_root": str(memory_root),
            "warnings": warns,
            "corrupt": bool(warns),
        }, ensure_ascii=False, indent=2))
        return 0
    if action == "set":
        if from_stdin and point_args:
            print("[ERROR] Use either --point or --from-stdin, not both.", file=sys.stderr)
            return 2
        raw_points: list[Any] = []
        if from_stdin:
            stdin_text = sys.stdin.read()
            stripped = stdin_text.strip()
            if stripped.startswith("["):
                try:
                    parsed = json.loads(stripped)
                except json.JSONDecodeError:
                    print("[ERROR] --from-stdin JSON input must be a valid JSON array of strings.", file=sys.stderr)
                    return 2
                if not isinstance(parsed, list):
                    print("[ERROR] --from-stdin JSON input must be a JSON array of strings.", file=sys.stderr)
                    return 2
                raw_points = parsed
            else:
                raw_points = [ln for ln in stdin_text.splitlines() if ln.strip()]
        elif point_args:
            raw_points = list(point_args)
        else:
            print("[ERROR] prefs memory set requires at least one --point or --from-stdin.", file=sys.stderr)
            return 2
        ok_pts, points, err_msg = _validate_guardrail_points(raw_points, normalize=True)
        if not ok_pts:
            print(f"[ERROR] {err_msg}", file=sys.stderr)
            return 2
        if not points:
            print("[ERROR] prefs memory set requires at least one non-empty guardrail point.", file=sys.stderr)
            return 2
        updated_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        payload = {
            "schema_version": PROJECT_MEMORY_SCHEMA_VERSION,
            "project_id": project_id,
            "slug": slug,
            "updated_at": updated_at,
            "points": points,
        }
        try:
            _write_json_atomic_replace(mem_path, payload)
        except OSError as exc:
            print(f"[ERROR] Unable to write project memory ({exc.__class__.__name__})", file=sys.stderr)
            return 2
        print(json.dumps({
            "set": True,
            "project_id": project_id,
            "slug": slug,
            "updated_at": updated_at,
            "project_guardrails": points,
            "project_guardrails_file": str(mem_path),
            "memory_root": str(memory_root),
        }, ensure_ascii=False))
        return 0
    if action == "clear":
        removed = False
        if mem_path.exists() or mem_path.is_symlink():
            try:
                mem_path.unlink()
                removed = True
            except OSError as exc:
                print(f"[ERROR] Unable to clear project memory ({exc.__class__.__name__})", file=sys.stderr)
                return 2
        print(json.dumps({
            "cleared": True,
            "removed": removed,
            "project_id": project_id,
            "slug": slug,
            "project_guardrails": [],
            "project_guardrails_file": None,
            "memory_root": str(memory_root),
        }, ensure_ascii=False))
        return 0
    print(f"[ERROR] Unknown memory action: {action}", file=sys.stderr)
    return 2


def _cmd_prefs_probe(target: Optional[pathlib.Path] = None) -> int:
    """F-06: strictly read-only environment probe; never writes the prefs file.

    Returns one JSON document with the effective prefs state (incl. default_mode),
    local PATH CLI availability, exchange-root resolution, and a safe recommended
    fallback for the host-side MCP probe (which this script cannot reach itself).
    """
    data, err = _load_prefs_file()
    eff_mode, mode_src, pref_warnings = _resolve_effective_mode(data)
    eff_tier, tier_src, tier_warnings = _resolve_effective_tier(data)
    pref_warnings.extend(tier_warnings)
    env_mode = os.environ.get(ENV_EXCHANGE_MODE, "").strip()
    env_root = os.environ.get(ENV_EXCHANGE_ROOT, "").strip()
    env_tier = os.environ.get(ENV_REVIEW_TIER, "").strip()

    eff_root_path, eff_root_src, root_warns = resolve_exchange_root(target)
    pref_warnings.extend(root_warns)

    cli_probe = {name: shutil.which(name) for name in ("codex", "claude", "opencode")}
    # The host (not this script) owns the online MCP probe; we only flag the need.
    mcp_probe_required_by_host = True
    # Safe fallback when no online MCP is available: prefer a local CLI if present.
    recommended_fallback = "cli" if any(cli_probe.values()) else "manual"

    out = {
        "prefs_path": str(USER_PREFS_PATH),
        "file_exists": USER_PREFS_PATH.is_file(),
        "corrupt": err is not None,
        "error": err,
        "warnings": pref_warnings,
        "env_overrides": {
            ENV_EXCHANGE_MODE: env_mode or None,
            ENV_EXCHANGE_ROOT: env_root or None,
            ENV_REVIEW_TIER: env_tier or None,
        },
        "effective": {
            "default_mode": eff_mode,
            "default_mode_source": mode_src,
            "review_tier": eff_tier,
            "review_tier_source": tier_src,
        },
        "exchange_root": {
            "path": str(eff_root_path),
            "source": eff_root_src,
        },
        "cli_probe": cli_probe,
        "mcp_probe_required_by_host": mcp_probe_required_by_host,
        "recommended_fallback": recommended_fallback,
    }
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


def _write_json_exclusive_atomic(target_path: pathlib.Path, data: Any) -> str:
    """Atomically write UTF-8 (no BOM, strict LF) JSON without overwriting an existing file.

    Returns "ok" on success or "exists" if target_path already exists (including races).
    """
    if target_path.exists() or target_path.is_symlink():
        return "exists"
    tmp_path: Optional[pathlib.Path] = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="\n",
            dir=str(target_path.parent),
            prefix=f".{target_path.name}.",
            suffix=".tmp",
            delete=False,
        ) as fh:
            tmp_path = pathlib.Path(fh.name)
            json.dump(data, fh, ensure_ascii=False, indent=2)
            fh.write("\n")
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
        try:
            os.link(tmp_path, target_path)
            return "ok"
        except FileExistsError:
            return "exists"
        except (OSError, NotImplementedError) as link_exc:
            # 若底层文件系统不支持硬链接，退回 O_CREAT|O_EXCL ("x") 独占写入，
            # 依然保证并发竞态下绝不覆盖既有文件。
            if target_path.exists() or target_path.is_symlink():
                return "exists"
            created_x = False
            try:
                with target_path.open("x", encoding="utf-8", newline="\n") as xfh:
                    created_x = True
                    json.dump(data, xfh, ensure_ascii=False, indent=2)
                    xfh.write("\n")
                    xfh.flush()
                    try:
                        os.fsync(xfh.fileno())
                    except OSError:
                        pass
                return "ok"
            except FileExistsError:
                return "exists"
            except OSError as x_exc:
                if created_x:
                    try:
                        target_path.unlink(missing_ok=True)
                    except OSError:
                        pass
                raise x_exc from link_exc
    finally:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass


def _write_text_exclusive_atomic(target_path: pathlib.Path, content: str) -> str:
    """P4-05: atomically write UTF-8 (no BOM, strict LF) text without overwriting an existing file.

    Returns "ok" on success or "exists" if target_path already exists (including races).
    """
    if target_path.exists() or target_path.is_symlink():
        return "exists"
    normalized = content.replace("\r\n", "\n").replace("\r", "\n")
    tmp_path: Optional[pathlib.Path] = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="\n",
            dir=str(target_path.parent),
            prefix=f".{target_path.name}.",
            suffix=".tmp",
            delete=False,
        ) as fh:
            tmp_path = pathlib.Path(fh.name)
            fh.write(normalized)
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
        try:
            os.link(tmp_path, target_path)
            return "ok"
        except FileExistsError:
            return "exists"
        except (OSError, NotImplementedError) as link_exc:
            if target_path.exists() or target_path.is_symlink():
                return "exists"
            created_x = False
            try:
                with target_path.open("x", encoding="utf-8", newline="\n") as xfh:
                    created_x = True
                    xfh.write(normalized)
                    xfh.flush()
                    try:
                        os.fsync(xfh.fileno())
                    except OSError:
                        pass
                return "ok"
            except FileExistsError:
                return "exists"
            except OSError as x_exc:
                if created_x:
                    try:
                        target_path.unlink(missing_ok=True)
                    except OSError:
                        pass
                raise x_exc from link_exc
    finally:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass


def _load_sanitize_gate_module() -> Any:
    """P3-07: load sibling sanitize_gate.py without generating .pyc bytecode."""
    gate_path = pathlib.Path(__file__).resolve().parent / "sanitize_gate.py"
    old_flag = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec = importlib.util.spec_from_file_location("_rba_sanitize_gate", str(gate_path))
        if spec is None or spec.loader is None:
            raise ImportError("unable to build sanitize_gate module spec")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    finally:
        sys.dont_write_bytecode = old_flag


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


def _summarize_whitelist_files(
    resolved_target: pathlib.Path, raw_args: list[str]
) -> dict[str, Any]:
    """P4-05: pure-local read-only line/byte summary for whitelisted relative target files."""
    entries: list[str] = []
    seen_raw: set[str] = set()
    for arg in raw_args:
        for part in str(arg).split(","):
            s = part.strip()
            if s and s not in seen_raw:
                seen_raw.add(s)
                entries.append(s)

    truncated = False
    if len(entries) > MAX_WHITELIST_ITEMS:
        truncated = True
        entries = entries[:MAX_WHITELIST_ITEMS]

    items: list[dict[str, Any]] = []
    bytes_truncated = False
    total_bytes = 0

    for entry in entries:
        is_abs_or_bad = (
            "\x00" in entry
            or entry.startswith(("/", "\\"))
            or bool(re.match(r"^[A-Za-z]:", entry))
            or pathlib.Path(entry).is_absolute()
        )
        if is_abs_or_bad:
            item: dict[str, Any] = {
                "rel_path": "<out_of_scope>",
                "exists": False,
                "lines": None,
                "bytes": None,
                "binary": False,
                "status": "out_of_scope",
            }
            delta_bytes = 0
        else:
            cand = resolved_target / entry
            try:
                cand_resolved = cand.resolve(strict=False)
            except OSError:
                cand_resolved = None
            if cand_resolved is None or not _is_within_root(cand_resolved, resolved_target):
                item = {
                    "rel_path": "<out_of_scope>",
                    "exists": False,
                    "lines": None,
                    "bytes": None,
                    "binary": False,
                    "status": "out_of_scope",
                }
                delta_bytes = 0
            else:
                rel_posix = cand_resolved.relative_to(resolved_target).as_posix()
                try:
                    lst = os.lstat(cand)
                except FileNotFoundError:
                    item = {
                        "rel_path": rel_posix,
                        "exists": False,
                        "lines": None,
                        "bytes": None,
                        "binary": False,
                        "status": "missing",
                    }
                    delta_bytes = 0
                except OSError:
                    item = {
                        "rel_path": rel_posix,
                        "exists": False,
                        "lines": None,
                        "bytes": None,
                        "binary": False,
                        "status": "unreadable",
                    }
                    delta_bytes = 0
                else:
                    if stat.S_ISLNK(lst.st_mode):
                        item = {
                            "rel_path": rel_posix,
                            "exists": True,
                            "lines": None,
                            "bytes": None,
                            "binary": False,
                            "status": "symlink",
                        }
                        delta_bytes = 0
                    elif stat.S_ISDIR(lst.st_mode):
                        item = {
                            "rel_path": rel_posix,
                            "exists": True,
                            "lines": None,
                            "bytes": None,
                            "binary": False,
                            "status": "directory",
                        }
                        delta_bytes = 0
                    elif not stat.S_ISREG(lst.st_mode):
                        item = {
                            "rel_path": rel_posix,
                            "exists": True,
                            "lines": None,
                            "bytes": None,
                            "binary": False,
                            "status": "non_regular",
                        }
                        delta_bytes = 0
                    else:
                        sz = lst.st_size
                        if sz > MAX_WHITELIST_FILE_BYTES:
                            item = {
                                "rel_path": rel_posix,
                                "exists": True,
                                "lines": None,
                                "bytes": sz,
                                "binary": False,
                                "status": "oversized",
                            }
                            delta_bytes = sz
                        else:
                            try:
                                raw = cand.read_bytes()
                            except OSError:
                                item = {
                                    "rel_path": rel_posix,
                                    "exists": True,
                                    "lines": None,
                                    "bytes": sz,
                                    "binary": False,
                                    "status": "unreadable",
                                }
                                delta_bytes = 0
                            else:
                                if b"\x00" in raw:
                                    item = {
                                        "rel_path": rel_posix,
                                        "exists": True,
                                        "lines": None,
                                        "bytes": sz,
                                        "binary": True,
                                        "status": "binary",
                                    }
                                else:
                                    if not raw:
                                        line_cnt = 0
                                    else:
                                        try:
                                            txt = raw.decode("utf-8")
                                        except UnicodeDecodeError:
                                            txt = raw.decode("utf-8", errors="replace")
                                        line_cnt = len(txt.splitlines())
                                    item = {
                                        "rel_path": rel_posix,
                                        "exists": True,
                                        "lines": line_cnt,
                                        "bytes": sz,
                                        "binary": False,
                                        "status": "ok",
                                    }
                                delta_bytes = sz

        probe_payload = {
            "items": items + [item],
            "truncated": truncated,
            "bytes_truncated": bytes_truncated,
            "total_bytes": total_bytes + delta_bytes,
        }
        if len(json.dumps(probe_payload, ensure_ascii=False).encode("utf-8")) > MAX_WHITELIST_SUMMARY_BYTES:
            bytes_truncated = True
            break
        items.append(item)
        total_bytes += delta_bytes

    return {
        "items": items,
        "truncated": truncated,
        "bytes_truncated": bytes_truncated,
        "total_bytes": total_bytes,
    }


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


def _safe_rel_display(path_str: Any) -> str:
    """Return a clean POSIX relative path, never leaking an absolute host path."""
    if not isinstance(path_str, str) or not path_str.strip():
        return ""
    s = path_str.strip().replace("\\", "/")
    if s.startswith("/") or re.match(r"^[A-Za-z]:", s) or pathlib.Path(s).is_absolute():
        return "<out_of_scope>"
    return s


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
        lines.append(f"- `inline_diff`: `included`（{diff_lines_cnt} 行，`<200` 行净增删直嵌）")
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


def main(argv: Optional[list[str]] = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass

    parser = argparse.ArgumentParser(description="Deterministic read-only state helper for red-blue-audit.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init-info", help="One-shot root, slug, baseline & summary bootstrap (F-06).")
    p_init.add_argument("--target", required=True, type=pathlib.Path, help="Target project directory.")
    p_init.add_argument("--project", required=True, help="Project name or slug.")
    p_init.add_argument("--task", required=True, help="Task name or slug.")
    p_init.add_argument(
        "--write-dir",
        type=pathlib.Path,
        default=None,
        help="F-08: exclusive baseline.json write target (must be outside the target repo; "
        "refuses to overwrite an existing baseline.json). Compact output only.",
    )
    p_init.add_argument(
        "--memory-root",
        type=pathlib.Path,
        default=None,
        help="F-07: optional explicit exchange root override for reading project guardrails memory (testing isolation).",
    )
    p_init.add_argument(
        "--whitelist-files",
        action="append",
        default=None,
        help="P4-05: optional relative target file paths (repeatable or comma-separated) for read-only line/byte summary.",
    )

    p_diff = sub.add_parser("diff-baseline", help="Check target project for drift against a saved baseline.json.")
    p_diff.add_argument("target", type=pathlib.Path, help="Target project directory.")
    p_diff.add_argument("saved", type=pathlib.Path, help="Path to the saved baseline.json.")
    p_diff.add_argument(
        "--preflight",
        action="store_true",
        help="P3-07: attach structured read-only preflight (stats/encoding/pycache/sanitize/inline_diff).",
    )
    p_diff.add_argument(
        "--block-user-paths",
        action="store_true",
        help="P3-07: preflight sanitize scan blocks local OS username paths.",
    )
    p_diff.add_argument(
        "--allow-private-ip",
        action="store_true",
        help="P3-07: preflight sanitize scan allows private/CGNAT IPv4 and ULA IPv6.",
    )
    p_diff.add_argument(
        "--write-verify-task",
        type=pathlib.Path,
        default=None,
        help="P4-05: repo-external verify-v{V} directory (or .md path) to atomically write 00-task.md with preflight summary.",
    )
    p_diff.add_argument(
        "--verify-version",
        type=int,
        default=None,
        help="P4-05: verify round number (1..MAX_VERIFY_VERSION; inferred from verify-vN dir name if omitted).",
    )
    p_diff.add_argument(
        "--verify-mode",
        choices=("single_b", "dual"),
        default=None,
        help="P4-05: requested verify_mode (heavy tier or diff_complete=false forces dual).",
    )
    p_diff.add_argument(
        "--review-tier",
        choices=("fast", "standard", "heavy"),
        default=None,
        help="P4-05: review_tier override for generated verify task (defaults to parent 00-task.md or local prefs).",
    )
    p_diff.add_argument(
        "--task-slug",
        type=str,
        default=None,
        help="P4-05: optional task slug for generated verify task.",
    )
    p_diff.add_argument(
        "--fix-used",
        type=int,
        default=None,
        help="P4-05: optional fix_used counter for generated verify task (defaults to parent 00-task.md or 0).",
    )

    p_cr = sub.add_parser("check-round", help="Combined single-process status + ledger-check (F-03/F-14).")
    p_cr.add_argument("exchange_dir", nargs="?", type=pathlib.Path, default=None, help="Exchange directory path.")
    p_cr.add_argument("--find-active", type=pathlib.Path, default=None, help="Find the active exchange dir matching the target project instead of a direct path.")
    p_cr.add_argument("--root", type=pathlib.Path, default=None, help="Override root when using --find-active.")
    p_cr.add_argument("--expected-round", type=int, default=None, help="Optional expected current round k.")
    p_cr.add_argument("--expected-anchor", type=str, default=None, help="Optional expected [ID-ANCHOR] line.")
    p_cr.add_argument(
        "--max-rounds",
        type=int,
        default=2,
        help="F-03/F-05: design-phase convergence cap (USER_DECIDE circuit breaker at round >= max-rounds; default 2).",
    )

    p_prefs = sub.add_parser("prefs", help="Inspect and manage the external skill preference file (F-06).")
    prefs_sub = p_prefs.add_subparsers(dest="prefs_action", required=True)
    prefs_sub.add_parser("show", help="Read-only: saved values, effective values & env override sources.")
    p_prefs_set = prefs_sub.add_parser("set", help="Validate and atomically set a single preference key.")
    p_prefs_set.add_argument("key", help="Preference key (e.g. default_mode, reviewer_b.tool, executor.model).")
    p_prefs_set.add_argument("value", help="New value for the key.")
    prefs_sub.add_parser("reset", help="Reset ONLY the skill preference file (MCP/account pool untouched).")
    p_prefs_probe = prefs_sub.add_parser("probe", help="Read-only: probe prefs effective state, local CLI, exchange root & MCP fallback.")
    p_prefs_probe.add_argument("--target", type=pathlib.Path, default=None, help="Optional target project path for exchange-root resolution.")
    p_prefs_mem = prefs_sub.add_parser("memory", help="F-07: show/set/clear external per-project guardrails memory.")
    mem_sub = p_prefs_mem.add_subparsers(dest="memory_action", required=True)
    for mem_action in ("show", "set", "clear"):
        p_mem = mem_sub.add_parser(mem_action, help=f"{mem_action.capitalize()} per-project guardrails memory.")
        p_mem.add_argument("--target", required=True, type=pathlib.Path, help="Target project directory.")
        p_mem.add_argument("--root", type=pathlib.Path, default=None, help="Optional explicit exchange root override.")
        if mem_action == "set":
            p_mem.add_argument(
                "--point",
                action="append",
                default=None,
                help="Guardrail point (repeatable; max 8 items, <=160 chars each).",
            )
            p_mem.add_argument(
                "--from-stdin",
                action="store_true",
                help="Read guardrail points from stdin (JSON array or one per line).",
            )

    args = parser.parse_args(argv)

    if args.cmd == "init-info":
        if not args.target.is_dir():
            print(f"[ERROR] Target directory not found: {args.target}", file=sys.stderr)
            return 2
        try:
            resolved = args.target.resolve()
        except OSError as exc:
            print(f"[ERROR] Unable to resolve target ({exc.__class__.__name__})", file=sys.stderr)
            return 2
        git_probe = _probe_git_toplevel(resolved)
        ps = sanitize_slug(args.project, fallback="project")
        ts = sanitize_slug(args.task, fallback="audit")
        slugs = {"project_slug": ps, "task_slug": ts, "combined": f"{ps}-{ts}"}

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
            startup_menu, startup_menu_meta = _build_startup_menu()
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
            }
            if args.whitelist_files is not None:
                write_payload["whitelist_summary"] = _summarize_whitelist_files(
                    resolved, args.whitelist_files
                )
            print(json.dumps(
                write_payload,
                ensure_ascii=False,
                indent=2,
            ))
            return 0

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
        startup_menu, startup_menu_meta = _build_startup_menu()
        payload = {
            "exchange_root": str(root),
            "source": source,
            "warnings": warns,
            "slugs": slugs,
            "baseline_summary": summary,
            "baseline": base,
            "project_guardrails": guardrails,
            "project_guardrails_file": guardrails_file,
            "project_guardrails_warnings": guard_warns,
            "startup_menu": startup_menu,
            "startup_menu_meta": startup_menu_meta,
        }
        if args.whitelist_files is not None:
            payload["whitelist_summary"] = _summarize_whitelist_files(
                resolved, args.whitelist_files
            )
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0 if source != "unwritable-fallback" else 2

    if args.cmd == "diff-baseline":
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
        if args.write_verify_task is not None:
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
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 1 if drifts else 0

    if args.cmd == "check-round":
        target_dir = args.exchange_dir
        if args.find_active is not None:
            if args.root is not None:
                root = args.root
            else:
                root, root_source, _root_warns = resolve_exchange_root(args.find_active)
                if root_source == "unwritable-fallback":
                    print("[ERROR] No writable exchange root could be resolved; refusing to scan.", file=sys.stderr)
                    return 2
            active = find_active_exchange_dirs(root, args.find_active)
            if not active:
                print(json.dumps({"root": str(root), "active_dirs": []}, ensure_ascii=False, indent=2))
                return 1
            target_dir = active[0]
        if target_dir is None or not target_dir.is_dir():
            print("[ERROR] Provide an existing exchange_dir or --find-active <target>.", file=sys.stderr)
            return 2
        shared_cache: dict[pathlib.Path, Optional[str]] = {}
        st_info = inspect_exchange_status(
            target_dir,
            expected_round=args.expected_round,
            expected_anchor=args.expected_anchor,
            file_cache=shared_cache,
            max_rounds=args.max_rounds,
        )
        led_info = check_ledger(target_dir, file_cache=shared_cache)
        print(json.dumps({"status": st_info, "ledger": led_info}, ensure_ascii=False, indent=2))
        return 1 if (st_info["anomalies"] or (not led_info["ok"] and led_info["status"] != "NOT_READY")) else 0

    if args.cmd == "prefs":
        if args.prefs_action == "show":
            return _cmd_prefs_show()
        if args.prefs_action == "set":
            return _cmd_prefs_set(args.key, args.value)
        if args.prefs_action == "reset":
            return _cmd_prefs_reset()
        if args.prefs_action == "probe":
            return _cmd_prefs_probe(args.target)
        if args.prefs_action == "memory":
            return _cmd_prefs_memory(
                args.memory_action,
                args.target,
                args.root,
                getattr(args, "point", None),
                bool(getattr(args, "from_stdin", False)),
            )
        return 2

    return 2


if __name__ == "__main__":
    raise SystemExit(main())

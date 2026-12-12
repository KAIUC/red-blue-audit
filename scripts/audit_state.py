#!/usr/bin/env python3
"""Read-only deterministic state, baseline, slug & ledger checker for red-blue-audit.

Zero third-party dependencies, Python 3.9+ compatible.
Never modifies <TARGET_PROJECT> or <EXCHANGE_DIR>; outputs deterministic diagnostics only.

Subcommands:
  init-info     One-shot read-only bootstrap returning exchange root, slugs, baseline & summary
  resolve-root  Resolve writable exchange root (RED_BLUE_AUDIT_ROOT -> default -> fallback chain)
  slug          Normalize project/task slug safely for Windows/POSIX directories
  baseline      Compute Git or non-Git SHA-256 baseline manifest (JSON) with usable_for_diff
  diff-baseline Compare current target project against saved baseline in baseline.json / 00-task.md
  status        Determine active round k, overwrite guards, structured sign-off & unified decision
  ledger-check  Verify historical IDs coverage and final-plan disposition consistency
  check-round   Combined single-process status + ledger-check sharing directory & file read cache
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

DEFAULT_EXCHANGE_ROOT = pathlib.Path(r"F:\文档\谷歌\skill\双端优化")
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
# F-02: unambiguous disagreement + soft objection / conditional sign-off phrases
# (部分同意/有条件同意/保留意见/持异议/建议改为/暂缓/尚待核实/暂不同意/尚需修改).
# Preserves V3-05 lookbehind so 不存在分歧 stays exempt while 并非/不是不存在分歧 flags.
DISPUTE_AGREE_WORDS_RE = re.compile(
    r"不同意|(?<![不无])存在分歧|不予签收|(?:并非|不是)不存在分歧|"
    r"部分同意|有条件同意|保留意见|持异议|建议改为|暂缓|尚待核实|暂不同意|尚需修改"
)
# F-02: explicit retraction of a prior round's rebuttal/objection (e.g.
# "已同意并撤回此前的「源码反驳」") must not false-trigger DISPUTE_PROTOCOL_RE.
_RETRACT_DISPUTE_RE = re.compile(
    r"(?:撤回|撤销|放弃|收回)[^\r\n]{0,18}(?:此前|先前|之前|原|上一轮|上轮)?[^\r\n]{0,8}"
    r"(?:源码反驳|更优折中方案|反驳|异议)"
)
# V2-01①/V3-01: protocol-keyword boundaries symmetrically cover CJK and ASCII
# round parentheses AND CJK square brackets on BOTH sides.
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
_VERIFY_NON_BLOCKER_TAG_RE = re.compile(
    r"(?:原\s*P0|0\s*项?\s*(?:P0|阻断)|零\s*(?:P0|阻断)|无\s*(?:P0|阻断)|已核销|已修复|已驳回|已关闭|历史(?:遗留|引用))"
)
TASK_SLUG_FIELD_RE = re.compile(
    r"任务标识(?:（Slug）|\(Slug\))?[\*_`\s]*[：:][\*_\s]*`?([^`\r\n]+?)`?[\*_\s]*$"
)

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

    if _is_windows() and _is_writable_dir(DEFAULT_EXCHANGE_ROOT) and _candidate_ok(DEFAULT_EXCHANGE_ROOT):
        return DEFAULT_EXCHANGE_ROOT, "default", warnings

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
    raw = source.read_text(encoding="utf-8-sig")
    if BASELINE_BEGIN in raw or BASELINE_END in raw:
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


def find_active_exchange_dirs(root: pathlib.Path, target_project: pathlib.Path) -> list[pathlib.Path]:
    if not root.is_dir():
        return []
    want = _normalize_path_key(str(target_project.resolve()))
    matches: list[tuple[float, pathlib.Path]] = []

    def _check_dir(candidate: pathlib.Path) -> None:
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
        _check_dir(child)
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
    stripped = line.lstrip(_SIGN_OFF_LEAD_CHARS).rstrip(_SIGN_OFF_TRAIL_CHARS).strip()
    return bool(SIGN_OFF_RE.fullmatch(stripped))


def _has_item_id(line: str) -> bool:
    return bool(ID_A_RE.search(line) or ID_B_RE.search(line))


def _is_dispute_signal(line: str) -> bool:
    if DISPUTE_AGREE_WORDS_RE.search(line):
        return True
    if DISPUTE_PROTOCOL_RE.search(line):
        # F-02: explicitly retracting a prior rebuttal does not keep the dispute open
        if _RETRACT_DISPUTE_RE.search(line):
            return False
        return True
    return False


def _is_rule_meta_line(line: str) -> bool:
    if DISPUTE_AGREE_WORDS_RE.search(line):
        return False
    if _has_item_id(line):
        return False
    if _RULE_META_CONTEXT_RE.search(line):
        return True
    return "表态栏" in line and "不得签出" in line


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


def compute_anchor_digest(
    task: str,
    stage: str,
    round_num: int,
    baseline_fingerprint: str = "",
    pending_items: str = "",
) -> str:
    """F-09: deterministic 8-hex-char anchor digest binding task, stage, round, baseline & pending items."""
    raw = "\n".join([
        task.strip(),
        stage.strip(),
        f"R{round_num}",
        baseline_fingerprint.strip(),
        pending_items.strip(),
    ]).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:8]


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
    """B-03/B-02: return ALL matched canonical dispositions inside one cell (catches '采纳/驳回')."""
    s = _strip_md_cell(raw)
    if not s:
        return set()
    s_low = s.lower()
    if s in _DISPOSITION_MAP:
        return {_DISPOSITION_MAP[s]}
    if s_low in _DISPOSITION_MAP:
        return {_DISPOSITION_MAP[s_low]}
    found: set[str] = set()
    # Match longest tokens first and strip matched spans so '不采纳' does not also match '采纳'
    rem = s
    rem_low = s_low
    for k in sorted(_DISPOSITION_MAP, key=len, reverse=True):
        if k.isascii():
            pat = re.compile(r"(?<![A-Za-z_])" + re.escape(k) + r"(?![A-Za-z_])")
            if pat.search(rem_low):
                found.add(_DISPOSITION_MAP[k])
                rem_low = pat.sub(" ", rem_low)
        else:
            if k in rem:
                found.add(_DISPOSITION_MAP[k])
                rem = rem.replace(k, " ")
    return found


def _normalize_disposition(raw: str) -> Optional[str]:
    found = _extract_all_dispositions(raw)
    if len(found) == 1:
        return next(iter(found))
    return None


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
    Tracks table header/separator/data line numbers so prose soft-dispute scans
    never false-trigger on header '(采纳/驳回/暂缓/待拍板)' or legitimate DEFER cells.
    """
    rows: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    duplicate_ids: list[str] = []
    table_line_nos: set[int] = set()
    exempt_prose_lines: set[int] = set()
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
            exempt_prose_lines.add(pending_hdr)
        if pending_sep is not None:
            table_line_nos.add(pending_sep)
            exempt_prose_lines.add(pending_sep)
        table_line_nos.add(lineno)

        stance_cat, stance_tok = _normalize_stance(cells[1])
        evidence = cells[2] if len(cells) >= 3 else ""
        has_disp_col = len(cells) >= 4
        disposition_raw = cells[3] if has_disp_col else ""
        disp_set = _extract_all_dispositions(disposition_raw) if has_disp_col else set()
        disposition = next(iter(disp_set)) if len(disp_set) == 1 else None
        disposition_valid = has_disp_col and len(disp_set) == 1
        # B-01: exempt clean 4-column agree rows from prose soft-dispute scan (so a valid
        # DEFER/'暂缓' in col 4 never false-triggers), while dispute rows stay visible.
        if stance_cat == "agree" and disposition_valid:
            exempt_prose_lines.add(lineno)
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
        "exempt_prose_lines": exempt_prose_lines,
    }


def parse_final_plan_dispositions(plan_text: str) -> dict[str, Any]:
    """F-03/B-03: parse structured ID -> disposition entries from final-plan.md tables.

    Explicitly identifies table header columns (disposition col + basis col),
    rejects multi-disposition cells like '采纳/驳回', and binds user-override
    authorization strictly per ID (never via document-wide keyword match).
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
                if "id" in c0_low or "编号" in c0_low:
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
            # Fallback for headerless legacy tables: scan non-ID cells for first cell carrying disposition(s)
            for c in cells[1:]:
                ds = _extract_all_dispositions(c)
                if ds:
                    found_disps = ds
                    break
            if not found_disps:
                continue
            has_table = True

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
            has_p0_tag = bool(_VERIFY_EXPLICIT_P0_TAG_RE.search(s)) and not bool(
                _VERIFY_NON_BLOCKER_TAG_RE.search(s)
            )
            is_non_p0_heading = is_heading and bool(_VERIFY_NON_P0_SECTION_RE.match(s)) and not has_p0_tag
            if is_non_p0_heading:
                in_p0_sec = False
                in_non_p0_sec = True
                continue
            if has_p0_tag or (not in_non_p0_sec and (in_p0_sec or s.startswith("##"))):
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


def inspect_exchange_status(
    exchange_dir: pathlib.Path,
    expected_round: Optional[int] = None,
    expected_anchor: Optional[str] = None,
    *,
    file_cache: Optional[dict[pathlib.Path, Optional[str]]] = None,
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

    is_verify_dir = bool(VERIFY_SUBDIR_RE.match(exchange_dir.name) or VERIFY_TASK_HINT_RE.search(task_text))

    if has_final:
        _fp_text = _read_cached(exchange_dir / "final-plan.md", cache)
        if _fp_text is None:
            anomalies.append("final-plan.md unreadable")
        elif not _fp_text.strip():
            anomalies.append("final-plan.md is empty")

    if not has_task:
        anomalies.append("Missing 00-task.md")
    if n_b > n_a:
        anomalies.append(f"Agent B round (R{n_b}) exceeds Agent A round (R{n_a}); missing r{n_b}-agent-a.md")
    elif n_a - n_b > 1:
        anomalies.append(f"Round gap detected: Agent A at R{n_a}, Agent B at R{n_b}")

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

        a_has_states_ctx, a_pending_sev_ctx, _a_frozen_ctx = _extract_a_pending_manifest(a_text)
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
                "exempt_prose_lines": set(),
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
                "has_blind_proof": bool(BLIND_PROOF_RE.search(head3)),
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
                if va["verdict"] == "PASS" and vb["verdict"] == "PASS":
                    recommendation = "VERIFY_PASS"
                    decision = "VERIFY_PASS"
                elif va["verdict"] == "BLOCKED" or vb["verdict"] == "BLOCKED" or va["p0_ids"] or vb["p0_ids"]:
                    recommendation = "VERIFY_BLOCKED"
                    decision = "VERIFY_BLOCKED"
                else:
                    recommendation = "VERIFY_PENDING"
                    decision = "VERIFY_PENDING"
            elif zero_findings:
                recommendation = "R1_FAST_CLOSE_ELIGIBLE"
                decision = "R1_FAST_CLOSE_ELIGIBLE"
            else:
                recommendation = "PROCEED_TO_R2_CROSS_EXAM"
                decision = "R1_REVIEW_REQUIRED"
        else:
            has_consensus_hdr = any(_is_sign_off_line(ln) for ln in non_empty_lines[:3])
            has_dispute_hdr = bool(DISPUTE_HEADER_RE.search(head3))
            a_has_states, a_pending_sev = a_has_states_ctx, a_pending_sev_ctx
            table = table_ctx
            skip_table_lines: set[int] = table["exempt_prose_lines"]
            # B-01: exclude recognized sign-off table header/separator and clean 4-col agree lines
            # from prose soft-dispute scan while preserving dispute rows & prose soft objections.
            body_dispute_lines = [
                idx
                for idx, ln in enumerate(b_lines, start=1)
                if idx not in skip_table_lines and _is_dispute_signal(ln)
            ]
            substantive_disputes = [
                ln_no
                for ln_no in body_dispute_lines
                if not _is_rule_meta_line(b_lines[ln_no - 1])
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
            if a_has_states:
                if not table["found"]:
                    # B-02: when Agent A supplies explicit pending states, B MUST return a
                    # 4-column structured sign-off table (prose bypass is rejected).
                    missing_table = True
                    missing_pending_ids = sorted(a_pending_sev)
                else:
                    for pid in a_pending_sev:
                        if pid not in signed_map:
                            missing_pending_ids.append(pid)

            structured_ok = (
                not missing_table
                and not missing_pending_ids
                and not table["duplicate_ids"]
                and not invalid_stance_ids
                and not invalid_disposition_ids
                and not disputed_table_ids
                and not unfreeze_ids
                and not missing_evidence_ids
            )
            effective_disputes = substantive_disputes
            soft_warnings: list[int] = []
            if table["found"] and structured_ok and substantive_disputes:
                strong_lines: list[int] = []
                for ln_no in substantive_disputes:
                    ln_txt = b_lines[ln_no - 1]
                    if DISPUTE_AGREE_WORDS_RE.search(ln_txt):
                        strong_lines.append(ln_no)
                    else:
                        soft_warnings.append(ln_no)
                effective_disputes = strong_lines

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
                "soft_dispute_warning_lines": soft_warnings,
                "ok": structured_ok,
            }

            r3_circuit_breaker = False
            if k >= 3 and not (
                has_consensus_hdr
                and not has_dispute_hdr
                and not effective_disputes
                and has_substantive_body
                and not new_b_ids
                and structured_ok
            ):
                r3_circuit_breaker = True

            b_analysis = {
                "round": k,
                "consensus_header_matched": has_consensus_hdr,
                "dispute_header_matched": has_dispute_hdr,
                "body_dispute_signal_lines": effective_disputes,
                "has_substantive_body": has_substantive_body,
                "new_unfrozen_b_ids": new_b_ids,
                "structured_signoff": structured_info,
                "anchor_check": anchor_check,
                "r3_circuit_breaker": r3_circuit_breaker,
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
                # B-05: R2+ consensus inside verify-v{V} only freezes the FIX plan;
                # it must NEVER report VERIFY_PASS before code is fixed & re-verified.
                if is_verify_dir:
                    decision = "VERIFY_FIX_PLAN_READY"
                    b_analysis["verify_passed"] = False
                else:
                    decision = "READY_FOR_FINAL"
            elif r3_circuit_breaker:
                recommendation = "USER_DECIDE"
                decision = "USER_DECIDE"
            else:
                recommendation = "BRANCH_A_CONTINUE_NEXT_ROUND"
                decision = "VERIFY_BLOCKED" if is_verify_dir else "CONTINUE_DISPUTE"
    elif k > 0 and n_a > n_b:
        recommendation = f"WAITING_FOR_AGENT_B_R{n_a}"
        decision = "VERIFY_PENDING" if is_verify_dir else "WAIT_B"

    if anomalies:
        recommendation = "RESOLVE_ANOMALIES_FIRST"
        decision = "RESOLVE_ANOMALIES_FIRST"

    return {
        "exchange_dir": str(exchange_dir),
        "is_verify_dir": is_verify_dir,
        "n_a": n_a,
        "n_b": n_b,
        "k": k,
        "overwrite_guards": overwrite_guards,
        "anomalies": anomalies,
        "b_analysis": b_analysis,
        "decision": decision,
        "recommendation": recommendation,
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
    if has_final and final_plan_text and not final_plan_empty:
        fp_info = parse_final_plan_dispositions(final_plan_text)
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

    ok = bool(
        not missing_r1
        and target_file is not None
        and not missing_a
        and not missing_b
        and not read_errors
        and not final_plan_empty
        and not conflicting_dispositions
        and not missing_disposition_ids
        and not disposition_mismatches
    )
    if read_errors:
        ledger_status = "READ_ERROR"
    elif missing_r1:
        ledger_status = "MISSING_R1"
    elif final_plan_empty:
        ledger_status = "EMPTY_FINAL_PLAN"
    elif target_file is None:
        ledger_status = "NOT_READY"
    elif missing_a or missing_b:
        ledger_status = "DROPPED_IDS"
    elif conflicting_dispositions or missing_disposition_ids or disposition_mismatches:
        ledger_status = "DISPOSITION_MISMATCH"
    else:
        ledger_status = "OK"

    return {
        "exchange_dir": str(exchange_dir),
        "status": ledger_status,
        "r1_a_ids": sorted(r1_a_raw),
        "r1_b_ids": sorted(r1_b_raw),
        "missing_r1": missing_r1,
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
        "ok": ok,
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

    p_init = sub.add_parser("init-info", help="One-shot root, slug, baseline & summary bootstrap (F-06).")
    p_init.add_argument("--target", required=True, type=pathlib.Path, help="Target project directory.")
    p_init.add_argument("--project", required=True, help="Project name or slug.")
    p_init.add_argument("--task", required=True, help="Task name or slug.")

    p_root = sub.add_parser("resolve-root", help="Resolve writable exchange root directory.")
    p_root.add_argument("--target", type=pathlib.Path, default=None, help="Optional target project path.")

    p_slug = sub.add_parser("slug", help="Normalize project and task slugs safely.")
    p_slug.add_argument("project", help="Project name or slug.")
    p_slug.add_argument("task", help="Task description or slug.")

    p_base = sub.add_parser("baseline", help="Compute deterministic baseline fingerprint JSON.")
    p_base.add_argument("target", type=pathlib.Path, help="Target project directory.")
    p_base.add_argument(
        "--summary-only",
        action="store_true",
        help="Emit compact baseline summary only (without file map).",
    )

    p_diff = sub.add_parser("diff-baseline", help="Check target project for drift against baseline.json/00-task.md.")
    p_diff.add_argument("target", type=pathlib.Path, help="Target project directory.")
    p_diff.add_argument("saved", type=pathlib.Path, help="Path to baseline.json or 00-task.md.")

    p_stat = sub.add_parser("status", help="Inspect exchange dir round/sign-off status or find active dir.")
    p_stat.add_argument("exchange_dir", nargs="?", type=pathlib.Path, help="Exchange directory path.")
    p_stat.add_argument("--find-active", type=pathlib.Path, default=None, help="Find active dir matching target project.")
    p_stat.add_argument("--root", type=pathlib.Path, default=None, help="Override root when using --find-active.")
    p_stat.add_argument(
        "--expected-round",
        type=int,
        default=None,
        help="Optional expected current round k; mismatch is recorded as an anomaly.",
    )
    p_stat.add_argument(
        "--expected-anchor",
        type=str,
        default=None,
        help="Optional expected [ID-ANCHOR] line to enforce reply binding (F-09).",
    )

    p_led = sub.add_parser("ledger-check", help="Check that all R1 A-xx/B-xx IDs remain tracked and consistent.")
    p_led.add_argument("exchange_dir", type=pathlib.Path, help="Exchange directory path.")

    p_cr = sub.add_parser("check-round", help="Combined single-process status + ledger-check (F-14).")
    p_cr.add_argument("exchange_dir", type=pathlib.Path, help="Exchange directory path.")
    p_cr.add_argument("--expected-round", type=int, default=None, help="Optional expected current round k.")
    p_cr.add_argument("--expected-anchor", type=str, default=None, help="Optional expected [ID-ANCHOR] line.")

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
        root, source, warns = resolve_exchange_root(resolved, _git_probe=git_probe)
        for w in warns:
            print(f"[WARN] {w}", file=sys.stderr)
        ps = sanitize_slug(args.project, fallback="project")
        ts = sanitize_slug(args.task, fallback="audit")
        base = compute_baseline(resolved, _git_probe=git_probe)
        summary = summarize_baseline(base)
        if not base.get("usable_for_diff", True):
            print(
                f"[WARN] Baseline is NOT usable for diff-baseline: {'; '.join(summary['incomplete_reasons'])}",
                file=sys.stderr,
            )
        payload = {
            "exchange_root": str(root),
            "source": source,
            "warnings": warns,
            "slugs": {"project_slug": ps, "task_slug": ts, "combined": f"{ps}-{ts}"},
            "baseline_summary": summary,
            "baseline": base,
        }
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0 if source != "unwritable-fallback" else 2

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
        if not data.get("usable_for_diff", True):
            reasons = baseline_incomplete_reasons(data)
            print(
                f"[WARN] Baseline is NOT usable for diff-baseline: {'; '.join(reasons)}",
                file=sys.stderr,
            )
        out_obj = summarize_baseline(data) if args.summary_only else data
        print(json.dumps(out_obj, ensure_ascii=False, indent=2))
        return 0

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

        incomplete_reasons: list[str] = []
        for label, data in (("saved", saved), ("current", current)):
            incomplete_reasons.extend(baseline_incomplete_reasons(data, label=label))

        if incomplete_reasons:
            print(json.dumps({
                "drifted": None,
                "drifts": [],
                "changed_files": [],
                "diff_complete": False,
                "incomplete": incomplete_reasons,
            }, ensure_ascii=False, indent=2))
            return 2
        drifts = diff_baselines(saved, current)
        changed_files, diff_complete, diff_warnings = compute_changed_files(saved, current, target=resolved_target)
        print(json.dumps({
            "drifted": bool(drifts),
            "drifts": drifts,
            "changed_files": changed_files,
            "diff_complete": diff_complete,
            "diff_warnings": diff_warnings,
        }, ensure_ascii=False, indent=2))
        return 1 if drifts else 0

    if args.cmd == "status":
        if args.find_active is not None:
            if args.root is not None:
                root = args.root
            else:
                root, root_source, _root_warns = resolve_exchange_root(args.find_active)
                if root_source == "unwritable-fallback":
                    print("[ERROR] No writable exchange root could be resolved; refusing to scan.", file=sys.stderr)
                    return 2
            active = find_active_exchange_dirs(root, args.find_active)
            print(json.dumps({"root": str(root), "active_dirs": [str(p) for p in active]}, ensure_ascii=False, indent=2))
            return 0 if active else 1
        if args.exchange_dir is None or not args.exchange_dir.is_dir():
            print("[ERROR] Provide an existing exchange_dir or --find-active <target>.", file=sys.stderr)
            return 2
        info = inspect_exchange_status(
            args.exchange_dir,
            expected_round=args.expected_round,
            expected_anchor=args.expected_anchor,
        )
        print(json.dumps(info, ensure_ascii=False, indent=2))
        return 1 if info["anomalies"] else 0

    if args.cmd == "ledger-check":
        if not args.exchange_dir.is_dir():
            print(f"[ERROR] Exchange directory not found: {args.exchange_dir}", file=sys.stderr)
            return 2
        res = check_ledger(args.exchange_dir)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0 if res["ok"] else 1

    if args.cmd == "check-round":
        if not args.exchange_dir.is_dir():
            print(f"[ERROR] Exchange directory not found: {args.exchange_dir}", file=sys.stderr)
            return 2
        shared_cache: dict[pathlib.Path, Optional[str]] = {}
        st_info = inspect_exchange_status(
            args.exchange_dir,
            expected_round=args.expected_round,
            expected_anchor=args.expected_anchor,
            file_cache=shared_cache,
        )
        led_info = check_ledger(args.exchange_dir, file_cache=shared_cache)
        print(json.dumps({"status": st_info, "ledger": led_info}, ensure_ascii=False, indent=2))
        return 1 if (st_info["anomalies"] or (not led_info["ok"] and led_info["status"] != "NOT_READY")) else 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())

"""Round markdown parsing, metadata extraction, sign-off tables, and verify verdicts."""

from __future__ import annotations

import pathlib
import re
from typing import Any, Optional

from _audit_state.common import (
    VERIFY_SUBDIR_RE, _PREFS_TIER_ENUM, _VERIFY_MODE_ENUM, _read_cached,
)

ROUND_FILE_RE = re.compile(r"^r([1-9]\d*)-agent-([ab])\.md$", re.IGNORECASE)
# V1-01①: anchored whole-line sign-off match (trailing `$` + fullmatch); strips
# Markdown decorations first (rejects 全面达成一致尚待确认-style prefix acceptances).
SIGN_OFF_RE = re.compile(r"^全面达成一致(?:\s*[（(]\s*零剩余纷争\s*[）)])?$")
REFINE_SIGN_OFF_RE = re.compile(r"^同意主方案\s*[（(]\s*附\s*[1-9]\d*\s*项补充细则\s*[）)]$")
# V1-10①: pure-Python lead/trail strip character sets (no regex backtracking).
_SIGN_OFF_LEAD_CHARS = " \t#>*+-•"
_SIGN_OFF_TRAIL_CHARS = " \t#>*+-•。．，,、：:；;！!"
BLIND_PROOF_RE = re.compile(r"盲审自证")
# Deterministic explicit ASCII protocol marker for line-leading body dispute signaling
# (replaces legacy Chinese natural-language negation / retraction regexes).
EXPLICIT_DISPUTE_TOKEN = "[DISPUTE]"
_DISPUTE_LEAD_CHARS = " \t#>*+-•`"
HEADING_LINE_RE = re.compile(r"^#{1,6}\s*\S")
_POS_ID_NUM = r"(?:00[1-9]|0[1-9]\d?|[1-9]\d{0,2})"
_B_ID_CORE = r"(?:[Bb]-" + _POS_ID_NUM + r"|(?<!Branch )(?<!branch )(?<!BRANCH )(?<!分支 )(?<!分支)B(?:0[1-9]|[1-9]))"
ID_A_RE = re.compile(r"(?<![A-Za-z0-9_-])([Aa]-" + _POS_ID_NUM + r")(?![A-Za-z0-9_-])")
ID_B_RE = re.compile(r"(?<![A-Za-z0-9_-])(" + _B_ID_CORE + r")(?![A-Za-z0-9_-])")
# V1-07③: history-side extraction variant -- circled/superscript suffix marks a
# sub-item citation rather than a standalone ledger ID.
_ID_TAIL_GUARD = r"[A-Za-z0-9_\-\u2460-\u24ff\u00b2\u00b3\u00b9\u2070-\u209c]"
ID_A_REF_RE = re.compile(r"(?<![A-Za-z0-9_-])([Aa]-" + _POS_ID_NUM + r")(?!" + _ID_TAIL_GUARD + r")")
ID_B_REF_RE = re.compile(r"(?<![A-Za-z0-9_-])(" + _B_ID_CORE + r")(?!" + _ID_TAIL_GUARD + r")")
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
    r"[\*`]*([AaBb]-(?:00[1-9]|0[1-9]\d?|[1-9]\d{0,2}))(?![0-9A-Za-z_-])"
)
_VERIFY_EXPLICIT_P0_TAG_RE = re.compile(r"(?:P0|阻断)")
# F-01: explicit bracketed [P0] protocol marker -- the ONLY P0 form allowed to count
# inside a non-P0 section (剩余风险/未检项/核销/保护点/辅助评分).
_VERIFY_EXPLICIT_BRACKET_P0_RE = re.compile(r"[\[（(【]\s*P0\s*[\]）)】]")
_VERIFY_NON_BLOCKER_TAG_RE = re.compile(
    r"(?:原\s*P0|0\s*项?\s*(?:P0|阻断)|零\s*(?:P0|阻断)|无\s*(?:P0|阻断)|非\s*(?:P0|阻断)|不\s*阻断|已核销|已修复|已驳回|已关闭|历史(?:遗留|引用))"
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
# F-02/F-03: structured sign-off & disposition vocabularies.
SIGN_OFF_AGREE_STANCES = frozenset({"同意", "认账", "同意/认账", "agree"})
SIGN_OFF_REFINE_STANCES = frozenset({"补充细则", "refine"})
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


def _is_sign_off_line(line: str) -> bool:
    stripped = line.lstrip(_SIGN_OFF_LEAD_CHARS).rstrip(_SIGN_OFF_TRAIL_CHARS).strip()
    return bool(SIGN_OFF_RE.fullmatch(stripped))


def _is_refine_sign_off_line(line: str) -> bool:
    stripped = line.lstrip(_SIGN_OFF_LEAD_CHARS).rstrip(_SIGN_OFF_TRAIL_CHARS).strip()
    return "`" not in stripped and "仍有" not in stripped and bool(REFINE_SIGN_OFF_RE.fullmatch(stripped))


def _has_explicit_dispute_token(line: str) -> bool:
    return line.lstrip(_DISPUTE_LEAD_CHARS).startswith(EXPLICIT_DISPUTE_TOKEN)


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
    """Return (category, normalized_token) where category is 'agree'|'refine'|'dispute'|'unfreeze'|'invalid'."""
    s = _strip_md_cell(raw)
    if s.startswith("[") and s.endswith("]"):
        s = s[1:-1].strip()
    s_low = s.lower()
    if s in SIGN_OFF_AGREE_STANCES or s_low in SIGN_OFF_AGREE_STANCES:
        return "agree", s
    if s in _UNFREEZE_STANCES or s_low in _UNFREEZE_STANCES:
        return "unfreeze", s
    if s in SIGN_OFF_REFINE_STANCES or s_low in SIGN_OFF_REFINE_STANCES:
        return "refine", s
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
    from _audit_state import card_parse
    has_states, pending, frozen = card_parse.extract_a_card_manifest(a_text)
    card_ids = set(pending) | frozen
    for ln in card_parse.strip_rba_card_fences(a_text).splitlines():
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
            if nid in card_ids:
                continue
            if state == "FROZEN":
                if nid not in pending:
                    frozen.add(nid)
            else:
                frozen.discard(nid)
                pending[nid] = sev
    return has_states, pending, frozen


def parse_signoff_table(b_text: str, *, expected_round: Optional[int] = None) -> dict[str, Any]:
    """F-02/B-01/B-02: parse compact 4-column R2+ Markdown sign-off tables.

    Expected 4-column format:
      编号 | 表态枚举 | 独立定位或可描述E1观测 | 最终处置建议
    Sole deterministic authority alongside explicit ASCII protocol markers.
    """
    from _audit_state import card_parse
    card_meta = card_parse.extract_rba_card(b_text, expected_round=expected_round)
    card_rows = card_parse.extract_b_card_signoff_rows(b_text, expected_round=expected_round)
    rows: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    card_seen: set[str] = set()
    auth_card_idx: dict[str, int] = {}
    md_seen: set[str] = set()
    md_4col_seen = False
    fallback_card_rows: list[dict[str, Any]] = []
    duplicate_ids: list[str] = []
    for _cr in card_rows:
        _cid = _cr["id"]
        if _cid in card_seen and _cid not in duplicate_ids:
            duplicate_ids.append(_cid)
        card_seen.add(_cid)
        if _cr["stance_category"] == "invalid":
            _rcat, _ = _normalize_stance(_cr["stance_raw"])
            if _rcat != "invalid":
                _cr = {**_cr, "stance_category": _rcat}
        if _cr["has_disp_col"] and _cr["disposition_valid"] and _cr["stance_category"] != "invalid" and _cr["evidence_valid"]:
            if _cid not in auth_card_idx:
                auth_card_idx[_cid] = len(rows)
            rows.append(_cr)
            seen_ids.add(_cid)
        else:
            fallback_card_rows.append(_cr)
    table_line_nos: set[int] = set()
    has_formal_header = False
    pending_hdr: Optional[int] = None
    pending_sep: Optional[int] = None

    for lineno, ln in enumerate(card_parse.strip_rba_card_fences(b_text).splitlines(), start=1):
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
        if has_disp_col:
            md_4col_seen = True
        disposition_raw = cells[3] if has_disp_col else ""
        disp_set = _extract_all_dispositions(disposition_raw) if has_disp_col else set()
        disposition = next(iter(disp_set)) if len(disp_set) == 1 else None
        disposition_valid = has_disp_col and len(disp_set) == 1
        for nid in row_ids:
            if nid in md_seen and nid not in duplicate_ids:
                duplicate_ids.append(nid)
            md_seen.add(nid)
            md_row = {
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
            }
            if nid in auth_card_idx:
                if stance_cat == "refine":
                    _orig = rows[auth_card_idx[nid]]
                    if _orig["stance_category"] in ("agree", "refine") or _orig["stance_raw"].strip().lower() == "partial":
                        disp_ok = disposition_valid and disposition == _orig["disposition"]
                        md_row["disposition"] = disposition if disp_ok else None
                        md_row["disposition_valid"] = disp_ok
                        rows[auth_card_idx[nid]] = md_row
                continue
            if nid in seen_ids and nid not in duplicate_ids:
                duplicate_ids.append(nid)
            seen_ids.add(nid)
            rows.append(md_row)
    for _cr in fallback_card_rows:
        if _cr["id"] not in seen_ids:
            seen_ids.add(_cr["id"])
            rows.append(_cr)
    return {
        "found": bool(rows),
        "has_formal_header": has_formal_header,
        "has_4col_row": any(r["has_disp_col"] for r in rows),
        "has_md_table": md_4col_seen,
        "card_present": bool(card_meta["present"]),
        "card_valid": bool(card_meta["valid"] and isinstance(card_meta.get("card"), dict) and card_meta["card"].get("round", 0) >= 2),
        "card_error": card_meta["error"],
        "rows": rows,
        "duplicate_ids": duplicate_ids,
        "table_line_nos": table_line_nos,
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

"""Pure-leaf deterministic renderer, summary builder, and strict validator for RBA cards."""

from __future__ import annotations

import pathlib
import re
from typing import Any, Optional

from _audit_state import card_parse
from _audit_state.dir_snapshot import DirSnapshot, build_dir_snapshot

_HIGH_RISK_TASK_RE = re.compile(
    r"资金|支付|账务|结算|退款|加密|鉴权|认证|凭据|密钥|并发锁|死锁|竞态|"
    r"\b(?:payment|billing|ledger|wallet|crypto|auth|oauth|jwt|secret|mutex|deadlock|lock)\b",
    re.IGNORECASE,
)
_CORE_HARD_CATS = frozenset({"concurrency_lock", "auth_secret", "finance_migration_fsm", "atomic_io_injection"})
_STANCE_CN = {
    "accept": "同意", "agree": "同意", "同意": "同意", "认账": "认账",
    "partial": "折中", "compromise": "折中", "折中": "折中",
    "dispute": "反驳", "disputed": "反驳", "refute": "反驳", "反驳": "反驳",
    "unfreeze": "解冻", "解冻": "解冻", "refine": "补充细则", "补充细则": "补充细则",
}
_DISP_CN = {
    "ADOPT": "采纳", "REJECT": "驳回", "DEFER": "暂缓", "USER_DECIDE": "待拍板",
    "采纳": "采纳", "驳回": "驳回", "暂缓": "暂缓", "待拍板": "待拍板",
}
_SEV_CN = {"p0": "P0", "high": "高", "medium": "中", "low": "低"}


def _clean_cell(raw: Any, fallback: str = "-") -> str:
    txt = re.sub(r"[\r\n\t]+", " ", str(raw or "")).strip().replace("|", "/")
    return txt or fallback


def render_r1_card_markdown(card: dict[str, Any]) -> str:
    """Deterministically render a valid R1 card as compact 5-column Markdown findings."""
    findings = card.get("findings") or []
    agent = str(card.get("agent") or "a").upper()
    verdict = str(card.get("verdict") or "pass").lower()
    if not findings:
        status_line = "结论：放行（0 阻断发现）。" if verdict == "pass" else "结论：阻断（未附具体发现）。"
        return f"### R1 Agent {agent} 审查摘要\n\n- {status_line}\n"
    lines = [
        f"### R1 Agent {agent} 紧凑 5 列发现清单（verdict={verdict}）",
        "",
        "| 编号 | 严重度 | 文件:行号 | 1 句根因 | 1 句最小改法 |",
        "| :--- | :---: | :--- | :--- | :--- |",
    ]
    for it in findings:
        nid = _clean_cell(it.get("id"))
        sev = _SEV_CN.get(card_parse._norm_severity_bucket(it.get("severity")), "中")
        loc = _clean_cell(it.get("file_line") or it.get("evidence"))
        ev = _clean_cell(it.get("evidence"), "")
        claim = _clean_cell(it.get("claim"))
        if ev and ev not in claim and ev != loc:
            claim = f"[{ev}] {claim}"
        fix = _clean_cell(it.get("fix"))
        lines.append(f"| {nid} | {sev} | `{loc}` | {claim} | {fix} |")
    return "\n".join(lines) + "\n"


def render_r2_card_markdown(card: dict[str, Any]) -> str:
    """Deterministically render a valid R2 card as a strict 4-column sign-off Markdown table."""
    findings = card.get("findings") or []
    lines = [
        "| 编号 | 表态枚举 | 独立定位或可描述E1观测 | 最终处置建议 |",
        "| :--- | :---: | :--- | :---: |",
    ]
    for it in findings:
        nid = _clean_cell(it.get("id"))
        stance_raw = str(it.get("stance") or it.get("agree_with") or "").strip()
        stance = _STANCE_CN.get(stance_raw.lower(), _STANCE_CN.get(stance_raw, _clean_cell(stance_raw, "反驳")))
        ev_raw = str(it.get("evidence") or "").strip()
        fl_raw = str(it.get("file_line") or "").strip()
        loc = ev_raw if card_parse._is_valid_evidence(ev_raw) else (fl_raw if card_parse._is_valid_evidence(fl_raw) else (fl_raw or ev_raw))
        claim = str(it.get("claim") or "").strip()
        ev_cell = _clean_cell(f"{loc} {claim}".strip() if (loc and claim and claim not in loc) else (loc or claim))
        disp_raw = str(it.get("disposition") or "").strip()
        disp_set = card_parse._extract_dispositions_strict(disp_raw) if disp_raw else set()
        disp = _DISP_CN.get(next(iter(disp_set)), "待拍板") if len(disp_set) == 1 else _DISP_CN.get(disp_raw, "待拍板")
        lines.append(f"| {nid} | {stance} | {ev_cell} | {disp} |")
    return "\n".join(lines) + "\n"


def render_card_markdown(card: dict[str, Any]) -> str:
    """Dispatch R1 or R2+ card to its deterministic Markdown representation."""
    rnd = card.get("round")
    return render_r2_card_markdown(card) if (type(rnd) is int and rnd >= 2) else render_r1_card_markdown(card)


def render_report_from_text(
    text: str, *, expected_round: Optional[int] = None,
) -> tuple[Optional[str], Optional[str]]:
    """Parse a ```json:rba-card block from report text and render readable Markdown."""
    res = card_parse.extract_rba_card(text, expected_round=expected_round)
    if not res["valid"] or not isinstance(res["card"], dict):
        return None, str(res.get("error") or "card_not_found")
    return render_card_markdown(res["card"]), None


def render_final_plan_skeleton(
    cards: list[dict[str, Any]], *, task_slug: str = "audit", title: str = "终审合议方案",
) -> str:
    """Deterministically render a final-plan.md skeleton from validated R1/R2 cards."""
    by_id: dict[str, dict[str, Any]] = {}
    for card in cards:
        if not isinstance(card, dict):
            continue
        c_rnd = card.get("round")
        is_signoff_round = type(c_rnd) is int and c_rnd >= 2
        for it in card.get("findings") or []:
            if not isinstance(it, dict):
                continue
            nid = card_parse._norm_item_id(it.get("id"))
            if not nid:
                continue
            merged = dict(by_id.get(nid) or {})
            for k, v in it.items():
                if v not in (None, ""):
                    merged[k] = v
            merged["id"] = nid
            if is_signoff_round:
                st_raw = str(it.get("stance") or it.get("agree_with") or "").strip().strip("`*[] ")
                st_low = st_raw.lower()
                if st_raw in card_parse._AGREE_STANCES or st_low in card_parse._AGREE_STANCES:
                    merged["_signed_off"], merged["_is_refine"] = True, False
                elif st_raw in card_parse._REFINE_STANCES or st_low in card_parse._REFINE_STANCES:
                    merged["_signed_off"], merged["_is_refine"] = True, True
                elif st_raw:
                    merged["_signed_off"], merged["_is_refine"] = False, False
            by_id[nid] = merged

    sorted_items = sorted(
        by_id.values(),
        key=lambda x: (-card_parse._SEV_RANK.get(card_parse._norm_severity_bucket(x.get("severity")), 1), x["id"]),
    )
    lines = [
        f"# {title}（{task_slug}）",
        "",
        "## 1. 总览与全量历史 ID 终态处置核对表",
        "",
        "| 历史 ID | 归属终审编号 | 讨论状态 | 实际处置 | 双签或用户裁决依据 |",
        "| :--- | :--- | :---: | :---: | :--- |",
    ]
    adopted: list[tuple[str, dict[str, Any]]] = []
    for idx, it in enumerate(sorted_items, start=1):
        fid = f"F-{idx:02d}"
        disp_set = card_parse._extract_dispositions_strict(it.get("disposition"))
        is_signed_off = bool(it.get("_signed_off"))
        is_refine = bool(it.get("_is_refine"))
        disp_code = next(iter(disp_set)) if len(disp_set) == 1 else "USER_DECIDE"
        if not is_signed_off and disp_code == "ADOPT":
            disp_code = "USER_DECIDE"
        disp_cn = _DISP_CN.get(disp_code, "待拍板")
        state_col = "FROZEN" if (is_signed_off and disp_code != "USER_DECIDE") else "USER_DECIDE"
        basis = _clean_cell(it.get("file_line") or it.get("evidence"), "双签" if state_col == "FROZEN" else "待拍板")
        if is_signed_off and is_refine and "[ADOPTED-B-REFINE]" not in basis:
            basis = f"{basis} [ADOPTED-B-REFINE]"
        lines.append(f"| {it['id']} | {fid} | {state_col} | {disp_cn} | {basis} |")
        if disp_code == "ADOPT" and is_signed_off:
            adopted.append((fid, it))
    if not sorted_items:
        lines.append("| （无发现项） | - | FROZEN | 采纳 | 双端零发现通过 |")

    lines.extend([
        "",
        "## 2. 最终实施清单",
        "",
        "### 2.1 仓内改码与单测（WORKSPACE）",
        "",
        "| 编号(来源映射) | 严重度 | 文件:行号 | 根因 | 最终最小修复方案 | 验证方法 |",
        "| :--- | :---: | :--- | :--- | :--- | :--- |",
    ])
    if adopted:
        for fid, it in adopted:
            sev = _SEV_CN.get(card_parse._norm_severity_bucket(it.get("severity")), "中")
            loc = _clean_cell(it.get("file_line") or it.get("evidence"))
            claim = _clean_cell(it.get("claim"))
            fix = _clean_cell(it.get("fix"))
            lines.append(f"| {fid}({it['id']}) | {sev} | `{loc}` | {claim} | {fix} | 离线回归单测与脱敏门禁 |")
    else:
        lines.append("| （无实施项） | - | - | - | - | - |")
    return "\n".join(lines) + "\n"


def _read_text_for_summary(path: pathlib.Path, file_cache: Optional[dict[pathlib.Path, Optional[str]]]) -> str:
    if file_cache is not None and path in file_cache:
        return file_cache[path] or ""
    if not path.is_file() or path.is_symlink():
        return ""
    try:
        txt = path.read_text(encoding="utf-8-sig", errors="replace")
    except OSError:
        return ""
    if file_cache is not None:
        file_cache[path] = txt
    return txt


def build_check_round_card_summary(
    exchange_dir: pathlib.Path,
    st_info: dict[str, Any],
    stage_routing: Optional[dict[str, Any]] = None,
    *,
    file_cache: Optional[dict[pathlib.Path, Optional[str]]] = None,
    dir_snapshot: Optional[DirSnapshot] = None,
) -> dict[str, Any]:
    """Aggregate structured cards, R1 reconciliation, and report size metrics for check-round."""
    cards_meta: dict[str, Any] = {}
    r1_cards: dict[str, Optional[dict[str, Any]]] = {"a": None, "b": None}
    r1_proto_err: Optional[str] = None
    snap = dir_snapshot if dir_snapshot is not None else build_dir_snapshot(exchange_dir)
    if snap.is_dir and snap.error is None:
        for ent in snap.entries_by_lower_name():
            if not (m := card_parse._ROUND_REPORT_RE.fullmatch(ent.name)) or ent.is_symlink or not ent.is_file:
                continue
            rnd, ag = int(m.group(1)), m.group(2).lower()
            parsed = card_parse.extract_rba_card(_read_text_for_summary(ent.path, file_cache), expected_round=rnd)
            card = parsed["card"]
            cards_meta[ent.name] = {
                "present": parsed["present"],
                "valid": parsed["valid"],
                "fallback_used": parsed["fallback_used"],
                "error": parsed["error"],
                "protocol_error": parsed["protocol_error"],
                "round": card["round"] if card else rnd,
                "agent": card["agent"] if card else ag,
                "verdict": card["verdict"] if card else None,
                "findings_count": len(card["findings"]) if card else 0,
            }
            if rnd == 1:
                r1_proto_err = r1_proto_err or parsed["protocol_error"]
                if parsed["valid"] and card["agent"] == ag:
                    r1_cards[ag] = card

    sig = (stage_routing.get("signals") if isinstance(stage_routing, dict) else None) or {}
    raw_tier, matched_hard = str((stage_routing or {}).get("raw_tier") or ""), set(sig.get("matched_hard") or [])
    task_txt = _read_text_for_summary(exchange_dir / "00-task.md", file_cache)
    high_risk_locked = bool(
        st_info.get("review_tier") == "heavy"
        or st_info.get("single_b_block_reasons")
        or raw_tier.startswith("heavy")
        or bool(matched_hard & _CORE_HARD_CATS)
        or bool(matched_hard)
        or bool(_HIGH_RISK_TASK_RE.search(task_txt))
    )
    b_an = st_info.get("b_analysis") if isinstance(st_info.get("b_analysis"), dict) else {}
    blocked_reason = (
        "anomalies_present" if st_info.get("anomalies")
        else ("verify_budget_exhausted" if st_info.get("verify_budget_exhausted")
              else ("r1_review_incomplete" if b_an.get("r1_review_incomplete") else r1_proto_err))
    )
    large_repo = bool(
        int(sig.get("source_files_count") or 0) >= 10
        or int(sig.get("source_lines") or 0) >= 2000
        or int(sig.get("top_dirs_count") or 0) >= 4
    )
    report_bytes, size_warnings = card_parse.inspect_report_size_budget(
        exchange_dir, large_repo=large_repo, dir_snapshot=snap
    )
    return {
        "structured_cards": cards_meta,
        "r1_reconciliation": card_parse.reconcile_r1_cards(
            r1_cards["a"], r1_cards["b"], high_risk_locked=high_risk_locked, blocked_reason=blocked_reason
        ),
        "report_bytes": report_bytes,
        "size_budget_warnings": size_warnings,
    }


def _card_finding_ids(parsed: dict[str, Any]) -> list[str]:
    if not parsed.get("valid") or not isinstance(parsed.get("card"), dict):
        return []
    out: list[str] = []
    for it in parsed["card"].get("findings") or []:
        nid = card_parse._norm_item_id(it.get("id"))
        if nid and nid not in out:
            out.append(nid)
    return out


def validate_round_cards_strict(
    *,
    k: int,
    is_verify_dir: bool,
    a_text: str,
    b_text: str,
    a_md_ids: Optional[list[str]] = None,
    b_md_ids: Optional[list[str]] = None,
    a_has_md_states: bool = False,
    b_has_md_table: bool = False,
    verify_a_verdict: Optional[str] = None,
    verify_b_verdict: Optional[str] = None,
    has_consensus_hdr: bool = False,
) -> dict[str, Any]:
    """Strict single-source card health gate: never allow corrupt/contradictory cards to silent-pass."""
    anomalies: list[str] = []
    card_a = card_parse.extract_rba_card(a_text, expected_round=k) if a_text else card_parse._card_fail(None, present=False)
    card_b = card_parse.extract_rba_card(b_text, expected_round=k) if b_text else card_parse._card_fail(None, present=False)
    a_card_ids = _card_finding_ids(card_a)
    b_card_ids = _card_finding_ids(card_b)
    verify_blocked_by_card = False
    r2_blocked_conflict = False

    if k == 1:
        for side, parsed, md_ids, v_verdict in (
            ("A", card_a, a_md_ids or [], verify_a_verdict),
            ("B", card_b, b_md_ids or [], verify_b_verdict),
        ):
            if parsed["present"] and not parsed["valid"]:
                err = parsed.get("error") or "invalid_card"
                if is_verify_dir:
                    if v_verdict != "BLOCKED":
                        anomalies.append(f"Verify R1 Agent {side} card invalid ({err}); refusing silent VERIFY_PASS")
                elif not md_ids:
                    anomalies.append(f"R1 Agent {side} card invalid ({err}) without Markdown fallback; refusing silent zero-finding pass")
            elif parsed["valid"] and isinstance(parsed["card"], dict):
                c = parsed["card"]
                has_p0 = any(card_parse._norm_severity_bucket(it.get("severity")) == "p0" for it in c.get("findings") or [])
                if is_verify_dir and (c["verdict"] == "blocked" or has_p0):
                    verify_blocked_by_card = True
    else:
        if card_a["present"] and not card_a["valid"] and not a_has_md_states:
            anomalies.append(f"R{k} Agent A card invalid ({card_a.get('error')}) without Markdown state manifest")
        if card_b["present"] and not card_b["valid"] and not b_has_md_table:
            anomalies.append(f"R{k} Agent B card invalid ({card_b.get('error')}) without 4-column Markdown sign-off table")
        if card_b["valid"] and isinstance(card_b["card"], dict) and card_b["card"]["verdict"] == "blocked" and has_consensus_hdr:
            r2_blocked_conflict = True
            anomalies.append(f"R{k} Agent B card verdict='blocked' contradicts consensus header")

    return {
        "anomalies": anomalies,
        "a_card_ids": a_card_ids,
        "b_card_ids": b_card_ids,
        "verify_blocked_by_card": verify_blocked_by_card,
        "r2_blocked_conflict": r2_blocked_conflict,
    }

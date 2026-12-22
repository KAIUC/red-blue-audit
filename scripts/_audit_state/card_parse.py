"""Leaf parser for structured RBA JSON cards, R1 reconciliation, and report size budgets."""

from __future__ import annotations

import json, pathlib, re
from typing import Any, Optional

CARD_SCHEMA_VERSION, DEFAULT_REPORT_BYTE_BUDGET, LARGE_REPO_REPORT_BYTE_BUDGET, R1_LINE_CLUSTER_DISTANCE = 1, 8192, 16384, 10

_CARD_FENCE_RE = re.compile(r"(?m)^[ \t]*```json:rba-card[ \t]*\r?\n(.*?)^[ \t]*```[ \t]*\r?$", re.DOTALL)
_ROUND_REPORT_RE = re.compile(r"^r([1-9]\d*)-agent-([ab])\.md$", re.IGNORECASE)
_ID_RE = re.compile(r"^([AB])-?(\d{1,3})$", re.IGNORECASE)
_FILE_LINE_RE = re.compile(r"^(.*?)(?:\s*[:：]\s*[Ll]?(\d+)(?:\s*[-–~]\s*[Ll]?(\d+))?)?$")
_EVIDENCE_LOC_RE = re.compile(r"[A-Za-z0-9_.\-/\\]+\.[A-Za-z0-9]{1,8}\s*[:：]\s*\d+|\bL\d+(?:\s*[-–]\s*L?\d+)?\b|第\s*\d+\s*行|[A-Za-z_][A-Za-z0-9_]*\(\)")
_E1_OBS_RE = re.compile(r"^[\*`]*\[E1-OBS\][\*`]*\s*[:：\-—｜|]?\s*(.*)$")
_E1_SUBST_RE = re.compile(r"[0-9A-Za-z\u4e00-\u9fff]")
_DISP_SPLIT_RE, _DISP_PAREN_RE, _DISP_TAIL_STRIP = re.compile(r"[/、／]"), re.compile(r"[（(\[【]"), " \t#>*+-•。．，,：:；;！!？?"
_HIGH_RISK_TASK_RE = re.compile(
    r"资金|支付|账务|结算|退款|加密|鉴权|认证|凭据|密钥|并发锁|死锁|竞态|"
    r"\b(?:payment|billing|ledger|wallet|crypto|auth|oauth|jwt|secret|mutex|deadlock|lock)\b",
    re.IGNORECASE,
)
_CORE_HARD_CATS = frozenset({"concurrency_lock", "auth_secret", "finance_migration_fsm", "atomic_io_injection"})
_A_STATES = frozenset({"PENDING_B", "DISPUTED", "FROZEN", "REJECTED", "USER_DECIDE"})
_AGREE_STANCES = frozenset({"同意", "认账", "同意/认账", "agree", "accept"})
_UNFREEZE_STANCES = frozenset({"解冻", "unfreeze"})
_DISPUTE_STANCES = frozenset({"反驳", "源码反驳", "折中", "更优折中方案", "解冻", "待核实", "暂缓", "不同意", "refute", "compromise", "unfreeze", "disputed", "dispute", "partial"})
_DISMISS_TOKENS = frozenset({"reject", "refute", "dispute", "disputed", "false_positive", "no_issue", "pass", "ok", "dismiss", "驳回", "反驳", "无问题", "误报", "不同意"})
_DISP_MAP = {
    "采纳": "ADOPT", "实施": "ADOPT", "落地": "ADOPT", "保留采纳": "ADOPT", "adopt": "ADOPT", "accept": "ADOPT",
    "驳回": "REJECT", "不做": "REJECT", "否决": "REJECT", "不采纳": "REJECT", "reject": "REJECT",
    "暂缓": "DEFER", "备忘": "DEFER", "实验": "DEFER", "延后": "DEFER", "defer": "DEFER",
    "待拍板": "USER_DECIDE", "待用户拍板": "USER_DECIDE", "用户拍板": "USER_DECIDE", "user_decide": "USER_DECIDE",
}
_SEV_RANK = {"p0": 3, "high": 2, "medium": 1, "low": 0}
_FINDING_STR_FIELDS = ("id", "severity", "evidence", "file_line", "claim", "fix")


def _norm_item_id(raw: Any) -> Optional[str]:
    if not isinstance(raw, str):
        return None
    m = _ID_RE.fullmatch(raw.strip().strip("`*[]（）() "))
    return f"{m.group(1).upper()}-{int(m.group(2))}" if m else None


def _norm_severity_bucket(raw: Any) -> str:
    s = str(raw or "").strip().lower()
    return "p0" if s in ("p0", "blocker", "critical", "阻断", "严重") else ("high" if s in ("p1", "high", "高", "高危") else ("low" if s in ("p3", "low", "低", "低危", "info", "nit") else "medium"))

def _parse_file_line(raw: Any) -> tuple[str, Optional[int], Optional[int]]:
    if not isinstance(raw, str) or not (s := raw.strip().strip("` ")) or not (m := _FILE_LINE_RE.match(s)):
        return "", None, None
    path_raw = re.sub(r"/{2,}", "/", m.group(1).strip().replace("\\", "/"))
    while path_raw.startswith("./"):
        path_raw = path_raw[2:]
    s1, s2 = (int(m.group(2)) if m.group(2) else None), (int(m.group(3)) if m.group(3) else None)
    s2 = s1 if s2 is None else s2
    return path_raw.strip("/"), *((s2, s1) if (s1 is not None and s2 is not None and s1 > s2) else (s1, s2))

def _line_distance(a: tuple[str, Optional[int], Optional[int]], b: tuple[str, Optional[int], Optional[int]]) -> Optional[int]:
    if not a[0] or a[0].lower() != b[0].lower():
        return None
    if a[1] is None and b[1] is None:
        return 0
    return None if (a[1] is None or b[1] is None) else max(0, max(a[1], b[1]) - min(a[2] if a[2] is not None else a[1], b[2] if b[2] is not None else b[1]))

def _finding_direction(item: dict[str, Any]) -> str:
    return "dismiss" if any(str(item.get(k) or "").strip().lower() in _DISMISS_TOKENS for k in ("direction", "stance", "disposition", "verdict")) else "issue"


def _extract_dispositions_strict(raw: Any) -> set[str]:
    if not isinstance(raw, str) or not (s := raw.strip().strip("`* ").strip()):
        return set()
    out: set[str] = set()
    for seg in _DISP_SPLIT_RE.split(s):
        main = _DISP_PAREN_RE.split(seg, 1)[0].strip(_DISP_TAIL_STRIP).strip()
        if (mapped := _DISP_MAP.get(main) or _DISP_MAP.get(main.lower())) is not None:
            out.add(mapped)
    return out


def _is_valid_evidence(raw: Any) -> bool:
    if not isinstance(raw, str) or not (s := raw.strip().strip("`* ").strip()):
        return False
    if _EVIDENCE_LOC_RE.search(s):
        return True
    if m := _E1_OBS_RE.match(s):
        non_ws = re.sub(r"\s+", "", m.group(1))
        return len(non_ws) >= 6 and len(_E1_SUBST_RE.findall(non_ws)) >= 3
    return False


def _card_fail(error: Optional[str], *, present: bool = True, protocol_error: Optional[str] = None) -> dict[str, Any]:
    return {"present": present, "valid": False, "fallback_used": True, "error": error, "protocol_error": protocol_error, "card": None}


def strip_rba_card_fences(text: str) -> str:
    """Blank out ```json:rba-card blocks while preserving line numbers for legacy regexes."""
    return _CARD_FENCE_RE.sub(lambda m: "\n" * m.group(0).count("\n"), text) if isinstance(text, str) and text else ""


def extract_rba_card(text: str, *, expected_round: Optional[int] = None) -> dict[str, Any]:
    """Parse an exclusive ```json:rba-card fenced block with strict schema & R1 guard."""
    if not isinstance(text, str) or not text or not (m := _CARD_FENCE_RE.search(text)):
        return _card_fail(None, present=False)
    try:
        data = json.loads(m.group(1))
    except json.JSONDecodeError:
        return _card_fail("invalid_json")
    if not isinstance(data, dict):
        return _card_fail("root_not_object")
    sv, rnd, agent, verdict, findings = data.get("schema_version"), data.get("round"), data.get("agent"), data.get("verdict"), data.get("findings")
    for cond, err in (
        (type(sv) is not int or sv != CARD_SCHEMA_VERSION, "invalid_schema_version"),
        (type(rnd) is not int or rnd not in (1, 2), "invalid_round"),
        (expected_round is not None and rnd != expected_round, "round_mismatch"),
        (not isinstance(agent, str) or agent.strip().lower() not in ("a", "b"), "invalid_agent"),
        (not isinstance(verdict, str) or verdict.strip().lower() not in ("pass", "blocked"), "invalid_verdict"),
        (not isinstance(findings, list), "invalid_findings"),
    ):
        if cond:
            return _card_fail(err)

    clean_findings: list[dict[str, Any]] = []
    for item in findings:
        if not isinstance(item, dict):
            return _card_fail("invalid_finding_item")
        if rnd == 1 and "agree_with" in item:
            return _card_fail("r1_agree_with_forbidden", protocol_error="r1_agree_with_forbidden")
        if not isinstance(item.get("id"), str) or not item["id"].strip():
            return _card_fail("invalid_finding_id")
        norm_item = dict(item)
        for fld in _FINDING_STR_FIELDS:
            val = item.get(fld)
            if val is not None and not isinstance(val, str):
                return _card_fail(f"invalid_finding_field:{fld}")
            norm_item[fld] = "" if val is None else val.strip()
        clean_findings.append(norm_item)

    card = {"schema_version": CARD_SCHEMA_VERSION, "round": rnd, "agent": agent.strip().lower(), "verdict": verdict.strip().lower(), "findings": clean_findings}
    return {"present": True, "valid": True, "fallback_used": False, "error": None, "protocol_error": None, "card": card}


def _fmt_line_range(loc: tuple[str, Optional[int], Optional[int]]) -> str:
    return "" if loc[1] is None else (f"{loc[1]}" if loc[2] in (None, loc[1]) else f"{loc[1]}-{loc[2]}")


def reconcile_r1_cards(
    a_card: Optional[dict[str, Any]], b_card: Optional[dict[str, Any]],
    *, high_risk_locked: bool = False, blocked_reason: Optional[str] = None,
) -> dict[str, Any]:
    """Cluster bilateral R1 findings by normalized path + +/-10 lines and gate R2 skip."""
    valid_a = isinstance(a_card, dict) and a_card.get("round") == 1 and isinstance(a_card.get("findings"), list)
    valid_b = isinstance(b_card, dict) and b_card.get("round") == 1 and isinstance(b_card.get("findings"), list)
    base: dict[str, Any] = {
        "cards_ready": bool(valid_a and valid_b), "high_risk_locked": bool(high_risk_locked), "blocked_reason": blocked_reason,
        "a_verdict": a_card.get("verdict") if valid_a else None, "b_verdict": b_card.get("verdict") if valid_b else None,
        "consensus_items": [], "disputed_items": [], "non_blocking_unmatched": [],
        "skip_r2": False, "skip_r2_reason": "cards_incomplete_or_fallback",
    }
    if not base["cards_ready"]:
        return base

    a_list, b_list = a_card["findings"], b_card["findings"]
    a_locs = [_parse_file_line(it.get("file_line") or it.get("evidence")) for it in a_list]
    b_locs = [_parse_file_line(it.get("file_line") or it.get("evidence")) for it in b_list]
    pairs = sorted((d, ai, bi) for ai, al in enumerate(a_locs) for bi, bl in enumerate(b_locs) if (d := _line_distance(al, bl)) is not None and d <= R1_LINE_CLUSTER_DISTANCE)
    used_a, used_b, consensus, disputed, non_blocking = set(), set(), [], [], []
    for dist, ai, bi in pairs:
        if ai in used_a or bi in used_b:
            continue
        used_a.add(ai)
        used_b.add(bi)
        fa, fb = a_list[ai], b_list[bi]
        sa, sb = _norm_severity_bucket(fa.get("severity")), _norm_severity_bucket(fb.get("severity"))
        entry = {
            "file": a_locs[ai][0] or b_locs[bi][0], "line_range": _fmt_line_range(a_locs[ai]) or _fmt_line_range(b_locs[bi]),
            "line_distance": dist, "a_id": fa.get("id", ""), "b_id": fb.get("id", ""),
            "a_severity": sa, "b_severity": sb, "severity": sa if _SEV_RANK[sa] >= _SEV_RANK[sb] else sb,
            "claim": fa.get("claim") or fb.get("claim") or "",
        }
        if _finding_direction(fa) != _finding_direction(fb):
            disputed.append({**entry, "side": "both", "reason": "opposite_direction"})
        elif (_SEV_RANK[sa] >= 2) != (_SEV_RANK[sb] >= 2):
            disputed.append({**entry, "side": "both", "reason": "severity_mismatch"})
        else:
            consensus.append(entry)

    for side, items, locs, used in (("a", a_list, a_locs, used_a), ("b", b_list, b_locs, used_b)):
        for idx, it in enumerate(items):
            if idx in used:
                continue
            sev = _norm_severity_bucket(it.get("severity"))
            rec = {"side": side, "file": locs[idx][0], "line_range": _fmt_line_range(locs[idx]), "a_id": it.get("id", "") if side == "a" else None, "b_id": it.get("id", "") if side == "b" else None, "severity": sev, "claim": it.get("claim", "")}
            (disputed if _SEV_RANK[sev] >= 2 else non_blocking).append({**rec, "reason": "single_side_high_or_blocker"} if _SEV_RANK[sev] >= 2 else rec)

    a_v, b_v = str(a_card.get("verdict")), str(b_card.get("verdict"))
    if a_v != b_v and not disputed:
        disputed.append({"side": "both", "reason": "verdict_conflict", "file": "", "line_range": "", "a_id": None, "b_id": None, "severity": "high", "claim": f"R1 verdict mismatch: a={a_v}, b={b_v}"})

    base.update({"consensus_items": consensus, "disputed_items": disputed, "non_blocking_unmatched": non_blocking})
    if blocked_reason:
        base["skip_r2_reason"] = blocked_reason
    elif high_risk_locked:
        base["skip_r2_reason"] = "high_risk_locked"
    elif disputed:
        base["skip_r2_reason"] = "disputed_items_present"
    elif (a_v == "blocked" or b_v == "blocked") and not consensus:
        base["skip_r2_reason"] = "blocked_without_consensus"
    else:
        base["skip_r2"] = True
        base["skip_r2_reason"] = "r1_bilateral_pass" if (a_v == "pass" and b_v == "pass" and not consensus) else "r1_bilateral_consensus"
    return base


def inspect_report_size_budget(exchange_dir: pathlib.Path, *, large_repo: bool = False) -> tuple[dict[str, int], list[dict[str, Any]]]:
    """Measure exact raw byte size of round reports via stat().st_size (observation only)."""
    limit = LARGE_REPO_REPORT_BYTE_BUDGET if large_repo else DEFAULT_REPORT_BYTE_BUDGET
    report_bytes, warnings = {}, []
    if not exchange_dir.is_dir():
        return report_bytes, warnings
    try:
        entries = sorted(exchange_dir.iterdir(), key=lambda p: p.name.lower())
    except OSError:
        return report_bytes, warnings
    for p in entries:
        if not _ROUND_REPORT_RE.fullmatch(p.name) or p.is_symlink() or not p.is_file():
            continue
        try:
            size = int(p.stat().st_size)
        except OSError:
            continue
        report_bytes[p.name] = size
        if size > limit:
            warnings.append({"file": p.name, "bytes": size, "budget_bytes": limit, "over_bytes": size - limit, "severity": "warning", "message": f"{p.name} 体积 {size} B 超出软预算 {limit} B（仅观测，不阻断）"})
    return report_bytes, warnings


def extract_a_card_manifest(a_text: str) -> tuple[bool, dict[str, str], set[str]]:
    """Extract optional structured A-side R2+ state/severity manifest from a valid card."""
    res = extract_rba_card(a_text)
    if not res["valid"] or res["card"]["agent"] != "a":
        return False, {}, set()
    has_states, pending, frozen = False, {}, set()
    for it in res["card"]["findings"]:
        nid, state = _norm_item_id(it.get("id")), str(it.get("state") or "").strip().upper()
        if not nid or state not in _A_STATES:
            continue
        has_states = True
        b = _norm_severity_bucket(it.get("severity"))
        sev = "高" if b in ("p0", "high") else ("低" if b == "low" else "中")
        if state == "FROZEN":
            if nid not in pending:
                frozen.add(nid)
        else:
            frozen.discard(nid)
            pending[nid] = sev
    return has_states, pending, frozen


def extract_b_card_signoff_rows(b_text: str) -> list[dict[str, Any]]:
    """Convert a valid R2 Agent-B card into sign-off table rows (strict stance/evidence/disp)."""
    res = extract_rba_card(b_text, expected_round=2)
    if not res["valid"] or res["card"]["agent"] != "b":
        return []
    rows: list[dict[str, Any]] = []
    for it in res["card"]["findings"]:
        if not (nid := _norm_item_id(it.get("id"))):
            continue
        stance_raw = str(it.get("stance") or it.get("agree_with") or "").strip().strip("`*[] ")
        s_low = stance_raw.lower()
        stance_cat = "agree" if (stance_raw in _AGREE_STANCES or s_low in _AGREE_STANCES) else ("unfreeze" if (stance_raw in _UNFREEZE_STANCES or s_low in _UNFREEZE_STANCES) else ("dispute" if (stance_raw in _DISPUTE_STANCES or s_low in _DISPUTE_STANCES) else "invalid"))
        ev_raw, fl_raw = str(it.get("evidence") or "").strip(), str(it.get("file_line") or "").strip()
        ev = ev_raw if _is_valid_evidence(ev_raw) else (fl_raw if _is_valid_evidence(fl_raw) else (ev_raw or fl_raw))
        disp_raw = str(it.get("disposition") or "").strip()
        disp_set = _extract_dispositions_strict(disp_raw) if disp_raw else set()
        rows.append({"line": 0, "id": nid, "stance_category": stance_cat, "stance_raw": stance_raw, "evidence": ev, "evidence_valid": _is_valid_evidence(ev), "has_disp_col": bool(disp_raw), "disposition": next(iter(disp_set)) if len(disp_set) == 1 else None, "disposition_valid": bool(disp_raw) and len(disp_set) == 1, "disposition_raw": disp_raw})
    return rows


def extract_card_plan_dispositions(plan_text: str) -> tuple[dict[str, set[str]], set[str]]:
    """Extract final-plan card dispositions only (never grants USER_APPROVE_TOKENS)."""
    res = extract_rba_card(plan_text)
    if not res["valid"]:
        return {}, set()
    disps, invalid = {}, set()
    for it in res["card"]["findings"]:
        if not (nid := _norm_item_id(it.get("id"))) or "disposition" not in it:
            continue
        if found := _extract_dispositions_strict(it.get("disposition")):
            disps.setdefault(nid, set()).update(found)
        else:
            invalid.add(nid)
    return disps, invalid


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
    exchange_dir: pathlib.Path, st_info: dict[str, Any], stage_routing: Optional[dict[str, Any]] = None,
    *, file_cache: Optional[dict[pathlib.Path, Optional[str]]] = None,
) -> dict[str, Any]:
    """Aggregate structured cards, R1 reconciliation, and report size metrics for check-round."""
    cards_meta, r1_cards, r1_proto_err = {}, {"a": None, "b": None}, None
    if exchange_dir.is_dir():
        try:
            paths = sorted(exchange_dir.iterdir(), key=lambda p: p.name.lower())
        except OSError:
            paths = []
        for p in paths:
            if not (m := _ROUND_REPORT_RE.fullmatch(p.name)) or p.is_symlink() or not p.is_file():
                continue
            rnd, ag = int(m.group(1)), m.group(2).lower()
            parsed = extract_rba_card(_read_text_for_summary(p, file_cache), expected_round=rnd)
            card = parsed["card"]
            cards_meta[p.name] = {"present": parsed["present"], "valid": parsed["valid"], "fallback_used": parsed["fallback_used"], "error": parsed["error"], "protocol_error": parsed["protocol_error"], "round": card["round"] if card else rnd, "agent": card["agent"] if card else ag, "verdict": card["verdict"] if card else None, "findings_count": len(card["findings"]) if card else 0}
            if rnd == 1:
                r1_proto_err = r1_proto_err or parsed["protocol_error"]
                if parsed["valid"] and card["agent"] == ag:
                    r1_cards[ag] = card

    sig = (stage_routing.get("signals") if isinstance(stage_routing, dict) else None) or {}
    raw_tier, matched_hard = str((stage_routing or {}).get("raw_tier") or ""), set(sig.get("matched_hard") or [])
    task_txt = _read_text_for_summary(exchange_dir / "00-task.md", file_cache)
    high_risk_locked = bool(st_info.get("review_tier") == "heavy" or st_info.get("single_b_block_reasons") or raw_tier.startswith("heavy") or bool(matched_hard & _CORE_HARD_CATS) or bool(matched_hard) or bool(_HIGH_RISK_TASK_RE.search(task_txt)))
    b_an = st_info.get("b_analysis") if isinstance(st_info.get("b_analysis"), dict) else {}
    blocked_reason = "anomalies_present" if st_info.get("anomalies") else ("verify_budget_exhausted" if st_info.get("verify_budget_exhausted") else ("r1_review_incomplete" if b_an.get("r1_review_incomplete") else r1_proto_err))
    large_repo = bool(int(sig.get("source_files_count") or 0) >= 10 or int(sig.get("source_lines") or 0) >= 2000 or int(sig.get("top_dirs_count") or 0) >= 4)
    report_bytes, size_warnings = inspect_report_size_budget(exchange_dir, large_repo=large_repo)
    return {"structured_cards": cards_meta, "r1_reconciliation": reconcile_r1_cards(r1_cards["a"], r1_cards["b"], high_risk_locked=high_risk_locked, blocked_reason=blocked_reason), "report_bytes": report_bytes, "size_budget_warnings": size_warnings}

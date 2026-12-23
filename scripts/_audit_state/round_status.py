"""Exchange directory inspection, active-dir lookup, and check-round CLI."""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys
from typing import Any, Optional

from _audit_state.common import (
    MAX_VERIFY_VERSION, TASK_SLUG_FIELD_RE, VERIFY_SUBDIR_RE, _normalize_path_key, _read_cached,
    resolve_exchange_root,
)
from _audit_state.round_parse import (
    HEADING_LINE_RE, ID_ANCHOR_RE, ID_B_RE, ROUND_FILE_RE, _A_STATE_TOKEN_RE, _DISPOSITION_MAP,
    _extract_a_pending_manifest, _extract_ids_in_order, _extract_verify_version,
    _format_gap_ranges, _has_explicit_dispute_token, _has_review_incomplete_marker,
    _is_new_protocol_task, _is_refine_sign_off_line, _is_sign_off_line, _is_single_agent_task,
    _is_verify_exchange_dir, _normalize_b_id, _parse_verify_verdict, _r1_b_has_blind_proof,
    _resolve_verify_review_tier, _task_fix_used, _task_meta_area, _task_review_layout,
    _task_verify_mode, parse_id_anchor, parse_signoff_table,
)
from _audit_state.round_ledger import (
    _resolve_single_b_verify_policy, _resolve_verify_diff_complete, check_ledger,
)

DISPUTE_HEADER_RE = re.compile(r"仍有\s*\d+\s*项")
DIVIDER_LINE_RE = re.compile(r"^[-=*_~]{3,}\s*$")
_GENERIC_EMPTY_BODY_RE = re.compile(
    r"^(?:见以上汇总|见上|同上|如上|略|无|ok|done|已阅|同意|全部同意|无异议)[。！!.\s]*$",
    re.IGNORECASE,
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
# F-02: line-scan token boundary for A-state lines ('A-01 高 FROZEN 驳回') --
# token-split then exact map hits only (never substring-matches unknown words).
_DISP_LINE_TOKEN_RE = re.compile(r"[^0-9A-Za-z_\u4e00-\u9fff]+")
# F-14: tolerate task files written with or without backticks around the target path.
TASK_TARGET_RE = re.compile(
    r"目标项目绝对路径(?:（只读）|\(只读\))?[^\r\n]*?`([^`\r\n]+)`"
    r"|目标项目绝对路径(?:（只读）|\(只读\))?([^\r\n]+)"
)
TASK_PATH_DECOR_STRIP = "*：: \t`"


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
        found_raw = ""
        if m:
            found_raw = (m.group(1) if m.group(1) is not None else (m.group(2) or ""))
            found_raw = found_raw.strip().strip(TASK_PATH_DECOR_STRIP).strip()
        if not found_raw:
            bf = candidate / "baseline.json"
            if bf.is_file():
                try:
                    bdata = json.loads(bf.read_text(encoding="utf-8"))
                    if isinstance(bdata, dict) and isinstance(bdata.get("target"), str):
                        found_raw = bdata["target"].strip()
                except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                    found_raw = ""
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
    if has_task or task_path.is_symlink():
        t_cached = _read_cached(task_path, cache)
        if t_cached is not None:
            task_text = t_cached
        else:
            anomalies.append("00-task.md unreadable")

    # F-10: single-window (single-agent) mode -- no Agent B exists by design.
    single_agent = _is_single_agent_task(task_text)
    # F-11: verify-dir detection only from the directory name or explicit top
    # metadata key-value lines (never free prose under 目标核心维度 or '无 verify-v3').
    is_verify_dir = _is_verify_exchange_dir(exchange_dir, task_text)
    review_tier = _resolve_verify_review_tier(
        exchange_dir, task_text, force_check_parent=is_verify_dir, file_cache=cache
    )
    review_layout = _task_review_layout(task_text)
    fix_used = _task_fix_used(task_text)
    verify_version = _extract_verify_version(exchange_dir, task_text)
    verify_budget_exhausted = (
        verify_version is not None and verify_version > MAX_VERIFY_VERSION
    )
    verify_mode = _task_verify_mode(task_text)
    verify_diff_complete = (
        _resolve_verify_diff_complete(exchange_dir, task_text, is_verify_dir=is_verify_dir)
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
            from _audit_state import card_render
            a_ids_md = _extract_ids_in_order(card_render.card_parse.strip_rba_card_fences(a_text), ref_only=True)
            b_ids_md = _extract_ids_in_order(card_render.card_parse.strip_rba_card_fences(b_text), ref_only=True)
            va = _parse_verify_verdict(a_text) if is_verify_dir else None
            vb = _parse_verify_verdict(b_text) if is_verify_dir else None
            card_chk = card_render.validate_round_cards_strict(
                k=1, is_verify_dir=is_verify_dir, a_text=a_text, b_text=b_text,
                a_md_ids=a_ids_md, b_md_ids=b_ids_md,
                verify_a_verdict=va["verdict"] if va else None,
                verify_b_verdict=vb["verdict"] if vb else None,
            )
            anomalies.extend(card_chk["anomalies"])
            a_ids_r1 = list(dict.fromkeys(a_ids_md + card_chk["a_card_ids"]))
            b_ids_r1 = list(dict.fromkeys(b_ids_md + card_chk["b_card_ids"]))
            zero_findings = (not a_ids_r1) and (not b_ids_r1) and not card_chk["anomalies"]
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
            if is_verify_dir and va is not None and vb is not None:
                b_analysis["verify_a"] = va
                b_analysis["verify_b"] = vb
                b_analysis["verify_a_pass"] = va["verdict"] == "PASS" and not card_chk["verify_blocked_by_card"]
                b_analysis["verify_b_pass"] = vb["verdict"] == "PASS" and not card_chk["verify_blocked_by_card"]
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
                    elif card_chk["verify_blocked_by_card"] or vb["verdict"] == "BLOCKED" or vb["p0_ids"]:
                        recommendation = "VERIFY_BLOCKED"
                        decision = "VERIFY_BLOCKED"
                    elif vb["verdict"] == "PASS":
                        recommendation = "VERIFY_PASS"
                        decision = "VERIFY_PASS"
                    else:
                        recommendation = "VERIFY_PENDING"
                        decision = "VERIFY_PENDING"
                elif card_chk["verify_blocked_by_card"] or va["verdict"] == "BLOCKED" or vb["verdict"] == "BLOCKED" or va["p0_ids"] or vb["p0_ids"]:
                    recommendation = "VERIFY_BLOCKED"
                    decision = "VERIFY_BLOCKED"
                elif va["verdict"] == "PASS" and vb["verdict"] == "PASS":
                    recommendation = "VERIFY_PASS"
                    decision = "VERIFY_PASS"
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
            has_refine_hdr = any(_is_refine_sign_off_line(ln) for ln in non_empty_lines[:3])
            has_dispute_hdr = bool(DISPUTE_HEADER_RE.search(head3))
            a_has_states, a_pending_sev = a_has_states_ctx, a_pending_sev_ctx
            table = table_ctx
            from _audit_state import card_render
            card_r2_chk = card_render.validate_round_cards_strict(
                k=k, is_verify_dir=is_verify_dir, a_text=a_text, b_text=b_text,
                a_has_md_states=a_has_states, b_has_md_table=bool(table.get("has_md_table")),
                has_consensus_hdr=has_consensus_hdr,
            )
            anomalies.extend(card_r2_chk["anomalies"])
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
                if _is_sign_off_line(ln) or _is_refine_sign_off_line(ln) or ID_ANCHOR_RE.search(t):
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
            b_scan_for_ids = card_render.card_parse.strip_rba_card_fences(b_text) if not table.get("card_valid") else b_text
            b_body_b_ids = {_normalize_b_id(raw_id) for raw_id in ID_B_RE.findall(b_scan_for_ids)}
            new_b_ids = sorted(b_body_b_ids - a_hist_b_ids)

            # F-02/B-02: strict 4-column structured sign-off verification
            signed_map: dict[str, dict[str, Any]] = {}
            invalid_stance_ids: list[str] = []
            invalid_disposition_ids: list[str] = []
            disputed_table_ids: list[str] = []
            refined_table_ids: list[str] = []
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
                elif cat == "refine":
                    if nid not in refined_table_ids:
                        refined_table_ids.append(nid)
                    if a_pending_sev.get(nid, "中") in ("高", "中") and not row["evidence_valid"] and nid not in missing_evidence_ids:
                        missing_evidence_ids.append(nid)
                    if row["disposition"] == "USER_DECIDE" and nid not in disputed_table_ids:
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

            # F-03/F-05: max_rounds caps design-phase convergence; pure R2 refinement
            # (<=3 actionable refine items with 5 hard locks) passes without circuit breaker.
            base_body_ok = not has_dispute_hdr and not effective_disputes and has_substantive_body and not new_b_ids and structured_ok
            consensus_ok = has_consensus_hdr and not refined_table_ids and base_body_ok
            r2_refinement_ready = bool(
                not is_verify_dir and k >= 2
                and not has_consensus_hdr and not anomalies
                and 1 <= len(refined_table_ids) <= 3
                and has_refine_hdr and base_body_ok and anchor_check["matched"]
                and all(signed_map[rid]["disposition"] in ("ADOPT", "REJECT", "DEFER") for rid in refined_table_ids)
            )
            circuit_breaker = bool(k >= max_rounds and not consensus_ok and not r2_refinement_ready)

            b_analysis = {
                "round": k,
                "consensus_header_matched": has_consensus_hdr,
                "refine_header_matched": has_refine_hdr,
                "dispute_header_matched": has_dispute_hdr,
                "body_dispute_signal_lines": effective_disputes,
                "has_substantive_body": has_substantive_body,
                "new_unfrozen_b_ids": new_b_ids,
                "refined_ids": sorted(refined_table_ids),
                "r2_refinement_auto_adopt": r2_refinement_ready,
                "structured_signoff": structured_info,
                "anchor_check": anchor_check,
                "circuit_breaker_triggered": circuit_breaker,
            }
            if consensus_ok:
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
            elif r2_refinement_ready:
                recommendation = "BRANCH_B_ADOPT_REFINE_AND_FINAL_PLAN"
                decision = "R2_REFINEMENT_READY"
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
            from _audit_state import card_render
            va = _parse_verify_verdict(a_text)
            c_sa = card_render.validate_round_cards_strict(
                k=k, is_verify_dir=True, a_text=a_text, b_text="",
                verify_a_verdict=va["verdict"],
            )
            anomalies.extend(c_sa["anomalies"])
            b_analysis = {"round": k, "single_agent": True, "verify_a": va, "verify_a_pass": va["verdict"] == "PASS" and not c_sa["verify_blocked_by_card"]}
            if c_sa["verify_blocked_by_card"] or va["verdict"] == "BLOCKED" or va["p0_ids"]:
                recommendation = "VERIFY_BLOCKED"
                decision = "VERIFY_BLOCKED"
            elif va["verdict"] == "PASS":
                recommendation = "VERIFY_PASS"
                decision = "VERIFY_PASS"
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


def cmd_check_round(args: argparse.Namespace) -> int:
    """Execute the `check-round` subcommand."""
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
    from _audit_state.risk_router import handle_check_round_routing
    stage_routing = handle_check_round_routing(target_dir, st_info, led_info)
    from _audit_state import card_render
    st_info.update(card_render.build_check_round_card_summary(target_dir, st_info, stage_routing, file_cache=shared_cache))
    print(json.dumps({"status": st_info, "ledger": led_info, "stage_routing_advice": stage_routing}, ensure_ascii=False, indent=2))
    return 1 if (st_info["anomalies"] or (not led_info["ok"] and led_info["status"] != "NOT_READY")) else 0

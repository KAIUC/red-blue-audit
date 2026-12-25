"""Pure lower-layer helpers for exchange metadata, anchor checks, and final-plan anomaly validation."""

from __future__ import annotations

import json
import pathlib
import re
from typing import Any, Optional

from _audit_state.common import TASK_SLUG_FIELD_RE, VERIFY_SUBDIR_RE
from _audit_state.round_parse import (
    _A_STATE_TOKEN_RE, _DISPOSITION_MAP, _extract_ids_in_order, _parse_verify_verdict,
    _task_meta_area, parse_id_anchor,
)
from _audit_state.round_ledger import parse_final_plan_dispositions

_STAGE_PENDING_IMPL_RE = re.compile(
    r"stage[*_`\s]*[=：:][\s*_`]*pending_impl(?![A-Za-z0-9_])", re.IGNORECASE
)
_PENDING_PUBLISH_RE = re.compile(
    r"pending_publish[*_`\s]*[=：:][\s*_`]*(?:true|yes|1)(?![A-Za-z0-9_])"
    r"|待发布[*_`\s]*[：:][\s*_`]*(?:是|true|yes)(?![A-Za-z0-9_])",
    re.IGNORECASE,
)
TASK_TARGET_RE = re.compile(
    r"目标项目绝对路径(?:（只读）|\(只读\))?[^\r\n]*?`([^`\r\n]+)`"
    r"|目标项目绝对路径(?:（只读）|\(只读\))?([^\r\n]+)"
)
TASK_PATH_DECOR_STRIP = "*：: \t`"
_VERIFY_VER_RE = re.compile(r"^verify-v([1-9]\d*)$")
# F-02: line-scan token boundary for A-state lines ('A-01 高 FROZEN 驳回') --
# token-split then exact map hits only (never substring-matches unknown words).
_DISP_LINE_TOKEN_RE = re.compile(r"[^0-9A-Za-z_\u4e00-\u9fff]+")


def _has_pending_impl_stage(task_text: str) -> bool:
    return bool(_STAGE_PENDING_IMPL_RE.search(_task_meta_area(task_text)))


def _has_pending_publish(task_text: str) -> bool:
    return bool(_PENDING_PUBLISH_RE.search(_task_meta_area(task_text)))


def _extract_target_from_dir(directory: pathlib.Path, task_text: Optional[str] = None) -> str:
    txt = task_text
    if txt is None:
        tf = directory / "00-task.md"
        if tf.is_file():
            try:
                txt = tf.read_text(encoding="utf-8-sig", errors="replace")
            except OSError:
                txt = ""
        else:
            txt = ""
    m = TASK_TARGET_RE.search(txt)
    if m:
        raw = m.group(1) if m.group(1) is not None else (m.group(2) or "")
        cleaned = raw.strip().strip(TASK_PATH_DECOR_STRIP).strip()
        if cleaned:
            return cleaned
    bf = directory / "baseline.json"
    if bf.is_file():
        try:
            bdata = json.loads(bf.read_text(encoding="utf-8"))
            if isinstance(bdata, dict) and isinstance(bdata.get("target"), str):
                return bdata["target"].strip()
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            pass
    return ""


def _extract_dispositions_in_line(line: str) -> set[str]:
    """F-02: token-split A-state line and collect exact _DISPOSITION_MAP hits only."""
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


def validate_round_identity_anchor(
    *,
    exchange_dir: pathlib.Path,
    k: int,
    task_text: str,
    a_text: str,
    b_text: str,
    expected_anchor: Optional[str],
    is_new_protocol_r2: bool,
) -> tuple[dict[str, Any], list[str]]:
    """F-09/B-06: context-bound identity anchor validation (stage, round k, trusted task & A/B equality)."""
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
    anchor_anomalies: list[str] = []

    def _fail_anchor(reason: str) -> None:
        if anchor_check["matched"]:
            anchor_check["matched"] = False
            anchor_check["mismatch_reason"] = reason
        anchor_anomalies.append(f"Identity anchor mismatch: {reason}")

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
    return anchor_check, anchor_anomalies


def validate_final_plan_anomalies(
    *, k: int, n_a: int, n_b: int, single_agent: bool, is_verify_dir: bool,
    raw_decision: str, b_analysis: dict[str, Any], final_plan_text: Optional[str],
    round_texts: dict[tuple[int, str], str],
) -> list[str]:
    """Ensure final-plan.md never short-circuits missing B replies, corrupt R1/R2 cards, or unconverged disputes."""
    extra: list[str] = []
    if k >= 2:
        r1_a = round_texts.get((1, "a"), "")
        r1_b = round_texts.get((1, "b"), "")
        if r1_a or r1_b:
            from _audit_state import card_render
            a_md = _extract_ids_in_order(card_render.card_parse.strip_rba_card_fences(r1_a), ref_only=True) if r1_a else []
            b_md = _extract_ids_in_order(card_render.card_parse.strip_rba_card_fences(r1_b), ref_only=True) if r1_b else []
            va = _parse_verify_verdict(r1_a) if (is_verify_dir and r1_a) else None
            vb = _parse_verify_verdict(r1_b) if (is_verify_dir and r1_b) else None
            r1_chk = card_render.validate_round_cards_strict(
                k=1, is_verify_dir=is_verify_dir, a_text=r1_a, b_text=r1_b,
                a_md_ids=a_md, b_md_ids=b_md,
                verify_a_verdict=va["verdict"] if va else None,
                verify_b_verdict=vb["verdict"] if vb else None,
            )
            extra.extend(r1_chk["anomalies"])

    if k > 0 and n_a > n_b and not single_agent:
        extra.append(f"final-plan.md exists while Agent B reply for R{n_a} is missing (r{n_a}-agent-b.md)")
    if raw_decision == "R1_INCOMPLETE_REVIEW":
        extra.append("final-plan.md exists while R1 review is incomplete")
    elif is_verify_dir and k == 1 and raw_decision == "VERIFY_PENDING":
        extra.append("final-plan.md exists while verify R1 verdict is pending/unresolved")
    elif k >= 2 and raw_decision in ("CONTINUE_DISPUTE", "USER_DECIDE", "VERIFY_BLOCKED"):
        st_info = b_analysis.get("structured_signoff") if isinstance(b_analysis.get("structured_signoff"), dict) else {}
        structural_bad = (
            any(st_info.get(k_) for k_ in (
                "missing_table", "missing_pending_ids", "duplicate_ids", "invalid_stance_ids",
                "invalid_disposition_ids", "missing_evidence_ids", "unclassified_ids",
            ))
            or not b_analysis.get("has_substantive_body", True)
            or bool(b_analysis.get("new_unfrozen_b_ids"))
        )
        if structural_bad:
            extra.append(f"final-plan.md exists with invalid/incomplete R{k} sign-off structure")
        else:
            fp_info = parse_final_plan_dispositions(final_plan_text or "")
            overrides = fp_info["override_ids"]
            disputed = set(st_info.get("disputed_ids") or []) | set(st_info.get("unfreeze_ids") or [])
            vdisps = b_analysis.get("verify_dispositions") if isinstance(b_analysis.get("verify_dispositions"), dict) else {}
            disputed |= {nid for nid, d in vdisps.items() if d == "USER_DECIDE"}
            unresolved = sorted(disputed - overrides)
            has_body_dispute = bool(b_analysis.get("body_dispute_signal_lines") or b_analysis.get("dispute_header_matched"))
            if unresolved:
                extra.append(
                    f"final-plan.md exists with unconverged disputes lacking user adjudication: {', '.join(unresolved)}"
                )
            elif has_body_dispute and not overrides:
                extra.append(f"final-plan.md exists with unconverged R{k} dispute markers")
    return extra

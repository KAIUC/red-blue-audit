"""Active exchange directory discovery (with verify-vN parent inheritance) and final-plan integrity checks."""

from __future__ import annotations

import json
import pathlib
import re
from typing import Any, Optional

from _audit_state.common import VERIFY_SUBDIR_RE, _normalize_path_key
from _audit_state.round_parse import (
    ROUND_FILE_RE, _extract_ids_in_order, _is_new_protocol_task, _is_single_agent_task,
    _parse_verify_verdict, _task_meta_area,
)
from _audit_state.round_ledger import check_ledger, parse_final_plan_dispositions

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


def _is_final_plan_clean(directory: pathlib.Path, task_text: str) -> bool:
    """Only allow final-plan.md to exclude a session when ledger, round files, and rba-cards are all clean."""
    fp = directory / "final-plan.md"
    try:
        if not fp.is_file() or not fp.read_text(encoding="utf-8-sig").strip():
            return False
    except (OSError, UnicodeDecodeError):
        return False
    from _audit_state import card_parse
    single_agent = _is_single_agent_task(task_text)
    a_rounds, b_rounds = [], []
    try:
        entries = list(directory.iterdir())
    except OSError:
        return False
    for ent in entries:
        m = ROUND_FILE_RE.fullmatch(ent.name) if ent.is_file() else None
        if not m:
            continue
        rnum, agent = int(m.group(1)), m.group(2).lower()
        (a_rounds if agent == "a" else b_rounds).append(rnum)
        try:
            txt = ent.read_text(encoding="utf-8-sig")
        except (OSError, UnicodeDecodeError):
            return False
        if not txt.strip() or (
            "json:rba-card" in txt and not card_parse.extract_rba_card(txt, expected_round=rnum)["valid"]
        ):
            return False
    if not a_rounds and not b_rounds and not _is_new_protocol_task(task_text):
        return True
    if not single_agent and (max(a_rounds) if a_rounds else 0) > (max(b_rounds) if b_rounds else 0):
        return False
    led = check_ledger(directory)
    return bool(led.get("ok") and not led.get("single_b_denied"))


def find_active_exchange_dirs(root: pathlib.Path, target_project: pathlib.Path) -> list[pathlib.Path]:
    """Find active exchange dirs, letting verify-vN inherit parent target identity and outrank parent mtime."""
    if not root.is_dir():
        return []
    want = _normalize_path_key(str(target_project.resolve()))
    # Records: (session_key, is_verify, ver_num, mt, candidate)
    raw_matches: list[tuple[pathlib.Path, int, int, float, pathlib.Path]] = []

    def _check_dir(candidate: pathlib.Path, *, parent_session: Optional[pathlib.Path] = None) -> None:
        task_file = candidate / "00-task.md"
        if not task_file.is_file():
            return
        try:
            text = task_file.read_text(encoding="utf-8-sig", errors="replace")
        except OSError:
            return
        found_raw = _extract_target_from_dir(candidate, task_text=text)
        if not found_raw and parent_session is not None:
            found_raw = _extract_target_from_dir(parent_session)
        if not found_raw:
            return
        try:
            found_resolved = str(pathlib.Path(found_raw).resolve())
        except OSError:
            found_resolved = found_raw
        if _normalize_path_key(found_resolved) != want:
            return
        pending_impl = _has_pending_impl_stage(text)
        pending_publish = _has_pending_publish(text)
        if (candidate / "final-plan.md").exists():
            if not (pending_impl or pending_publish):
                if _is_final_plan_clean(candidate, text):
                    return
            elif not pending_publish:
                try:
                    for sub in candidate.iterdir():
                        if sub.is_dir() and VERIFY_SUBDIR_RE.match(sub.name) and (sub / "final-plan.md").is_file():
                            sub_task = sub / "00-task.md"
                            sub_txt = sub_task.read_text(encoding="utf-8-sig", errors="replace") if sub_task.is_file() else ""
                            if _is_final_plan_clean(sub, sub_txt):
                                return
                except OSError:
                    pass
        try:
            mt = candidate.stat().st_mtime
        except OSError:
            mt = 0.0
        vm = _VERIFY_VER_RE.fullmatch(candidate.name) if parent_session is not None else None
        is_v = 1 if vm else 0
        v_num = int(vm.group(1)) if vm else 0
        sess_dir = parent_session if parent_session is not None else candidate
        raw_matches.append((sess_dir, is_v, v_num, mt, candidate))

    for child in root.iterdir():
        if not child.is_dir() or child.name.startswith("_"):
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
                _check_dir(sub, parent_session=child)

    session_max_mt: dict[pathlib.Path, float] = {}
    for sess_dir, _is_v, _v_num, mt, _cand in raw_matches:
        prev_mt = session_max_mt.get(sess_dir, -1.0)
        if mt > prev_mt:
            session_max_mt[sess_dir] = mt

    raw_matches.sort(
        key=lambda item: (session_max_mt[item[0]], item[1], item[2], item[3]),
        reverse=True,
    )
    return [item[4] for item in raw_matches]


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

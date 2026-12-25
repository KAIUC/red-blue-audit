"""Final-plan disposition ledger verification and verify single-B policy helpers."""

from __future__ import annotations

import pathlib
import re
from typing import Any, Optional

from _audit_state.common import MAX_VERIFY_VERSION, VERIFY_SUBDIR_RE, _read_cached
from _audit_state.round_parse import (
    HEADING_LINE_RE, ID_A_RE, ID_A_REF_RE, ID_B_RE, ID_B_REF_RE, ROUND_FILE_RE,
    _extract_all_dispositions, _extract_ids_in_order, _extract_verify_version,
    _has_review_incomplete_marker, _is_md_separator_cells, _is_new_protocol_task,
    _is_single_agent_task, _is_verify_exchange_dir, _norm_a_id, _normalize_b_id,
    _r1_b_has_blind_proof, _resolve_verify_review_tier, _split_md_table_row, _strip_md_cell,
    _task_meta_area, _task_review_layout, _task_verify_mode, parse_signoff_table,
)

USER_APPROVE_TOKENS = ("[USER-APPROVED]", "[RE-SIGNED]")
USER_REVOKE_TOKEN = "[USER-REVOKED]"
REFINE_ADOPT_TOKEN = "[ADOPTED-B-REFINE]"
_USER_REVISION_HEADING_RE = re.compile(r"^##\s+用户终审修订(?:\s*[（(][^）)\r\n]*[）)])?\s*$")
_REV_BLOCK_SPLIT_RE = re.compile(r"[，,；;。|\r\n]")
_DIFF_COMPLETE_META_KEY_RE = re.compile(r"(?im)^[ \t]*(?:[-*•][ \t]*)?[*_`]*(?:diff_complete|变更完整|差异完整)[*_`]*[ \t]*[=：:][ \t]*[*_`]*([A-Za-z0-9]+)")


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


def _resolve_verify_diff_complete(
    exchange_dir: pathlib.Path,
    task_text: str,
    *,
    is_verify_dir: bool = False,
) -> Optional[bool]:
    """P4-04: combine 00-task.md diff_complete metadata with ALL existing sibling/parent baseline.json.

    Checks both exchange_dir/baseline.json and (for verify subdirs) parent/baseline.json
    without short-circuiting so a sibling baseline cannot mask a corrupt/incomplete parent baseline.
    If any existing baseline fails parsing, has usable_for_diff=False, or has incomplete reasons,
    returns False. If neither baseline.json nor task metadata exists, returns None for compatibility.
    """
    task_dc = _task_diff_complete(task_text)
    candidates: list[pathlib.Path] = []
    cand_local = exchange_dir / "baseline.json"
    if cand_local.exists() or cand_local.is_symlink():
        candidates.append(cand_local)
    if is_verify_dir or VERIFY_SUBDIR_RE.match(exchange_dir.name):
        cand_parent = exchange_dir.parent / "baseline.json"
        if (cand_parent.exists() or cand_parent.is_symlink()) and cand_parent != cand_local:
            candidates.append(cand_parent)

    baseline_ok: Optional[bool] = None
    if candidates:
        from _audit_state.baseline import (
            baseline_incomplete_reasons,
            load_saved_baseline,
        )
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
        and verify_mode != "dual"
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


def _has_approve_token(text: str) -> bool:
    return any(tok in text for tok in USER_APPROVE_TOKENS)


def _has_revoke_token(text: str) -> bool:
    return USER_REVOKE_TOKEN in text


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
    id_refine_adopted: set[str] = set()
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

    from _audit_state import card_parse
    for ln in card_parse.strip_rba_card_fences(plan_text).splitlines():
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
        row_refine_adopted = REFINE_ADOPT_TOKEN in basis_text

        for nid in row_ids:
            id_disps.setdefault(nid, set()).update(found_disps)
            if row_approved:
                id_overrides.add(nid)
            if row_refine_adopted:
                id_refine_adopted.add(nid)

    c_disps, c_invalid = card_parse.extract_card_plan_dispositions(plan_text)
    if c_disps or c_invalid:
        has_table = True
        for nid, ds in c_disps.items():
            id_disps.setdefault(nid, set()).update(ds)
        invalid_disp_ids.update(c_invalid)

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
        "refine_adopted_ids": id_refine_adopted - id_revoked,
        "revoked_ids": id_revoked,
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
    if task_path.is_file() or task_path.is_symlink():
        _tt = _read_track(task_path)
        if _tt:
            task_text = _tt
    single_agent = _is_single_agent_task(task_text)
    new_protocol = _is_new_protocol_task(task_text)
    is_verify_dir = _is_verify_exchange_dir(exchange_dir, task_text)
    review_tier = _resolve_verify_review_tier(
        exchange_dir, task_text, force_check_parent=is_verify_dir, file_cache=cache
    )
    review_layout = _task_review_layout(task_text)
    verify_version = _extract_verify_version(exchange_dir, task_text)
    verify_budget_exhausted = (
        verify_version is not None and verify_version > MAX_VERIFY_VERSION
    )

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
    conflicting_dispositions, missing_disposition_ids, disposition_mismatches = [], [], []
    missing_disposition_table, missing_b_rounds = False, []
    if has_final and final_plan_text and not final_plan_empty:
        fp_info = parse_final_plan_dispositions(final_plan_text)
        if new_protocol and (hist_a_ids or hist_b_ids) and not fp_info["found"]:
            missing_disposition_table = True
        conflicting_dispositions = fp_info["conflicting_ids"]
        latest_signed_disp, latest_refined_ids, latest_disputed_ids = {}, set(), set()
        for n in sorted(round_files):
            if n < 2:
                continue
            if not single_agent and "a" in round_files[n] and "b" not in round_files[n]:
                missing_b_rounds.append(f"r{n}-agent-b.md")
                continue
            pb = round_files[n].get("b")
            b_txt = _read_track(pb) if pb is not None else None
            if not b_txt:
                continue
            for row in parse_signoff_table(b_txt, expected_round=n)["rows"]:
                nid, cat, disp = row["id"], row["stance_category"], row["disposition"]
                if cat == "agree" and disp is not None:
                    latest_signed_disp[nid] = disp
                    latest_refined_ids.discard(nid)
                    latest_disputed_ids.discard(nid)
                elif cat == "refine" and disp not in (None, "USER_DECIDE"):
                    latest_signed_disp[nid] = disp
                    latest_refined_ids.add(nid)
                    latest_disputed_ids.discard(nid)
                elif cat in ("dispute", "unfreeze") or disp == "USER_DECIDE":
                    latest_disputed_ids.add(nid)
                    latest_signed_disp.pop(nid, None)
                    latest_refined_ids.discard(nid)

        if fp_info["found"] or latest_signed_disp or latest_disputed_ids:
            all_hist_ids = hist_a_ids | hist_b_ids
            covered_disp_ids = set(fp_info["all_dispositions"])
            missing_disposition_ids = sorted((all_hist_ids - covered_disp_ids) | set(fp_info["invalid_disposition_ids"]))
            for nid, signed_disp in sorted(latest_signed_disp.items()):
                fp_disp = fp_info["dispositions"].get(nid)
                if fp_disp is None or nid in fp_info["override_ids"]:
                    continue
                if fp_disp != signed_disp or (nid in latest_refined_ids and nid not in fp_info["refine_adopted_ids"]):
                    entry = {"id": nid, "signed_disposition": signed_disp, "final_plan_disposition": fp_disp}
                    if fp_disp == signed_disp:
                        entry["reason"] = "missing_adopted_b_refine_token"
                    disposition_mismatches.append(entry)
            for nid in sorted(latest_disputed_ids):
                if nid not in fp_info["override_ids"]:
                    disposition_mismatches.append({
                        "id": nid, "signed_disposition": "DISPUTED",
                        "final_plan_disposition": fp_info["dispositions"].get(nid) or "MISSING",
                        "reason": "unresolved_dispute_requires_user_override",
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

    r1_a_path = exchange_dir / "r1-agent-a.md"
    r1_b_path = exchange_dir / "r1-agent-b.md"
    fast_design_skip = bool(
        review_tier == "fast"
        and not is_verify_dir
        and not round_files
        and not (r1_a_path.exists() or r1_a_path.is_symlink())
        and not (r1_b_path.exists() or r1_b_path.is_symlink())
        and has_final
        and final_plan_text is not None
        and bool(final_plan_text.strip())
    )
    if fast_design_skip:
        missing_r1 = []
    ok = bool(
        not missing_r1
        and not missing_b_rounds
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
    if fast_design_skip and ok:
        ledger_status = "FAST_SKIPPED_R1"
    elif read_errors:
        ledger_status = "READ_ERROR"
    elif missing_r1:
        ledger_status = "MISSING_R1"
    elif missing_b_rounds:
        ledger_status = "MISSING_B_REPORT"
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
        "exchange_dir": str(exchange_dir), "status": ledger_status, "single_agent": single_agent,
        "missing_disposition_table": missing_disposition_table,
        "r1_a_ids": sorted(r1_a_raw), "r1_b_ids": sorted(r1_b_raw),
        "missing_r1": missing_r1, "missing_b_rounds": missing_b_rounds, "incomplete_r1": incomplete_r1,
        "target_file": target_file.name if target_file else None,
        "historical_files": [p.name for p in historical_files],
        "downstream_files": [target_file.name] if target_file else [],
        "missing_a_ids": missing_a, "missing_b_ids": missing_b,
        "conflicting_dispositions": conflicting_dispositions,
        "missing_disposition_ids": missing_disposition_ids,
        "disposition_mismatches": disposition_mismatches,
        "read_errors": read_errors, "empty_final_plan": final_plan_empty,
        "verify_mode": verify_mode, "verify_diff_complete": verify_diff_complete,
        "single_b_denied": single_b_denied, "single_b_block_reasons": single_b_block_reasons,
        "ok": ok,
    }

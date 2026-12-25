"""Offline regression tests for Stage 1 hardening (all 7 work items).

Pure stdlib unittest, isolated temp dirs, zero real host paths, zero private model names.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import pathlib
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPTS_DIR = ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import audit_state as st  # noqa: E402
import sanitize_gate as sg  # noqa: E402
from _audit_state import (  # noqa: E402
    card_parse,
    card_render,
    diff_helpers,
    preflight,
    risk_router as rr,
    risk_scan,
    round_ledger,
    round_parse,
    round_status,
)


def _write_lf(path: pathlib.Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def _rmtree_force(path: pathlib.Path) -> None:
    if not path.exists():
        return

    def _onerr(func, p, _exc) -> None:
        try:
            os.chmod(p, stat.S_IWRITE | stat.S_IREAD)
        except OSError:
            pass
        func(p)

    shutil.rmtree(path, onerror=_onerr)


def _run_main(argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    iso_env = dict(os.environ)
    iso_env.pop("RED_BLUE_AUDIT_PREFS_PATH", None)
    iso_env.pop("RED_BLUE_AUDIT_READONLY_CHECK", None)
    try:
        with mock.patch.dict(os.environ, iso_env, clear=True):
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = st.main(argv)
    except SystemExit as exc:
        code = exc.code
        rc = code if isinstance(code, int) else (0 if code is None else 2)
    return rc, out.getvalue(), err.getvalue()


def _anchor(task: str, stage: str, rnd: int) -> str:
    raw = "\n".join([task.strip(), stage.strip(), f"R{rnd}", "", ""]).encode("utf-8")
    digest = hashlib.sha256(raw).hexdigest()[:8]
    return f"[ID-ANCHOR] task={task} | stage={stage} | round=R{rnd} | digest={digest}"


def _card_fence(obj: dict) -> str:
    return "```json:rba-card\n" + json.dumps(obj, ensure_ascii=False) + "\n```\n"


def _init_git_repo(repo: pathlib.Path, files: dict[str, str]) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env.update({
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.com",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
    })
    tpl = repo.parent / f".empty_tpl_{repo.name}"
    tpl.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q", f"--template={tpl}"], cwd=repo, env=env, check=True)
    for rel, content in files.items():
        _write_lf(repo / rel, content)
    subprocess.run(["git", "add", "."], cwd=repo, env=env, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, env=env, check=True)


class TestItem1FinalPlanNoShortCircuitAndBlockedPenetration(unittest.TestCase):
    """Item 1: final-plan.md must never mask broken cards, missing B, unconverged disputes, or prior blocks."""

    def test_final_plan_blocks_corrupt_card_missing_b_and_unconverged_disputes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            # Case A: corrupt R1 card with final-plan.md -> blocked, never silent 0
            ex_corrupt = base / "ex-corrupt"
            _write_lf(ex_corrupt / "00-task.md", "protocol=v2\n审查端数：2\n")
            _write_lf(ex_corrupt / "r1-agent-a.md", "无发现\n" + _card_fence({
                "schema_version": 1, "round": 1, "agent": "a", "verdict": "pass", "findings": [],
            }))
            _write_lf(ex_corrupt / "r1-agent-b.md", "盲审自证：独立读取。\n" + _card_fence({
                "schema_version": 1, "round": 1, "agent": "b", "verdict": "blocked",
                "findings": [{"id": "B-01a", "severity": "high", "file_line": "app.py:1", "claim": "bad"}],
            }))
            _write_lf(ex_corrupt / "final-plan.md", "# Final\n")
            rc_c, out_c, _ = _run_main(["check-round", str(ex_corrupt)])
            dc = json.loads(out_c)
            self.assertEqual(rc_c, 1)
            self.assertEqual(dc["status"]["decision"], "RESOLVE_ANOMALIES_FIRST")
            self.assertTrue(any("invalid_finding_id" in a for a in dc["status"]["anomalies"]))

            # Case B: R2 missing Agent B reply with final-plan.md -> blocked in both status and ledger
            ex_miss_b = base / "ex-miss-b"
            _write_lf(ex_miss_b / "00-task.md", "protocol=v2\n审查端数：2\n")
            _write_lf(ex_miss_b / "r1-agent-a.md", "A-01 high\n")
            _write_lf(ex_miss_b / "r1-agent-b.md", "盲审自证：独立读取。\nB-01 high\n")
            _write_lf(ex_miss_b / "r2-agent-a.md", f"{_anchor('demo', 'design', 2)}\n| A-01 | 高 | PENDING_B |\n| B-01 | 高 | FROZEN |\n")
            _write_lf(ex_miss_b / "final-plan.md", (
                "# Final\n| 历史 ID | 实际处置 | 依据 |\n| --- | --- | --- |\n"
                "| A-01 | 采纳 | ok |\n| B-01 | 采纳 | ok |\n"
            ))
            rc_mb, out_mb, _ = _run_main(["check-round", str(ex_miss_b)])
            dmb = json.loads(out_mb)
            self.assertEqual(rc_mb, 1)
            self.assertEqual(dmb["status"]["decision"], "RESOLVE_ANOMALIES_FIRST")
            self.assertTrue(any("r2-agent-b.md" in a for a in dmb["status"]["anomalies"]))
            self.assertEqual(dmb["ledger"]["status"], "MISSING_B_REPORT")
            self.assertFalse(dmb["ledger"]["ok"])

            # Case C: R2 unconverged dispute with final-plan.md lacking [USER-APPROVED] -> blocked;
            # adding [USER-APPROVED] resolves cleanly to FINAL_PLAN_EXISTS + OK.
            ex_disp = base / "ex-disp"
            anc = _anchor("demo", "design", 2)
            _write_lf(ex_disp / "00-task.md", "protocol=v2\n审查端数：2\n")
            _write_lf(ex_disp / "r1-agent-a.md", "A-01 high\n")
            _write_lf(ex_disp / "r1-agent-b.md", "盲审自证：独立读取。\n无新增\n")
            _write_lf(ex_disp / "r2-agent-a.md", f"{anc}\n| A-01 | 高 | PENDING_B |\n")
            _write_lf(ex_disp / "r2-agent-b.md", (
                f"{anc}\n仍有 1 项实质纷争待收敛\n"
                "| 编号 | 表态枚举 | 独立依据 | 最终处置建议 |\n"
                "| --- | --- | --- | --- |\n"
                "| A-01 | 反驳 | 已核验 app.py:12 链路 | 驳回 |\n"
            ))
            _write_lf(ex_disp / "final-plan.md", (
                "# Final\n| 历史 ID | 实际处置 | 依据 |\n| --- | --- | --- |\n"
                "| A-01 | 采纳 | 强行定稿 |\n"
            ))
            rc_d1, out_d1, _ = _run_main(["check-round", str(ex_disp)])
            dd1 = json.loads(out_d1)
            self.assertEqual(rc_d1, 1)
            self.assertEqual(dd1["status"]["decision"], "RESOLVE_ANOMALIES_FIRST")
            self.assertFalse(dd1["ledger"]["ok"])
            self.assertEqual(dd1["ledger"]["status"], "DISPOSITION_MISMATCH")

            _write_lf(ex_disp / "final-plan.md", (
                "# Final\n| 历史 ID | 实际处置 | 依据 |\n| --- | --- | --- |\n"
                "| A-01 | 采纳 | [USER-APPROVED] 用户裁决采纳 |\n"
            ))
            rc_d2, out_d2, _ = _run_main(["check-round", str(ex_disp)])
            dd2 = json.loads(out_d2)
            self.assertEqual(rc_d2, 0, dd2)
            self.assertEqual(dd2["status"]["decision"], "FINAL_PLAN_EXISTS")
            self.assertTrue(dd2["ledger"]["ok"])

    def test_prev_round_blocked_penetrates_final_plan_md(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sess = pathlib.Path(td) / "sess"
            v1 = sess / "verify-v1"
            v1.mkdir(parents=True)
            _write_lf(v1 / "00-task.md", "protocol=v2\n审查端数：2\n阶段：verify-v1\nreview_tier=standard\n")
            _write_lf(v1 / "r1-agent-a.md", "改后复验不通过（发现 1 项 P0 阻断）\n### P0 阻断清单\n- [P0] A-01 崩溃\n")
            _write_lf(v1 / "r1-agent-b.md", "盲审自证：独立读取。\n改后复验不通过（发现 1 项 P0 阻断）\n### P0 阻断清单\n- [P0] B-01 崩溃\n")
            # Writing fix plan final-plan.md into verify-v1 must NOT flip prev_round_blocked to False!
            _write_lf(v1 / "final-plan.md", (
                "# Fix Plan\n| 历史 ID | 实际处置 | 依据 |\n| --- | --- | --- |\n"
                "| A-01 | 采纳 | 修复 |\n| B-01 | 采纳 | 修复 |\n"
            ))
            st_v1 = round_status.inspect_exchange_status(v1)
            self.assertEqual(st_v1["decision"], "FINAL_PLAN_EXISTS")
            self.assertEqual(st_v1["b_analysis"]["historical_decision"], "VERIFY_BLOCKED")
            self.assertTrue(rr._is_round_status_blocked(st_v1))
            self.assertTrue(preflight._detect_prev_round_blocked(sess, {"verify_dir_path": sess / "verify-v2", "verify_version": 2}))


class TestItem2IdsCardsDynamicRoundsAndSkeleton(unittest.TestCase):
    """Item 2: strict ID validation, case normalization, refine & R3+ support, safe skeleton, tightened B-ID regex."""

    def test_sub_id_rejected_and_case_normalized_end_to_end(self) -> None:
        bad = _card_fence({
            "schema_version": 1, "round": 1, "agent": "b", "verdict": "blocked",
            "findings": [{"id": "B-01a", "severity": "high", "file_line": "a.py:1", "claim": "sub id"}],
        })
        res_bad = card_parse.extract_rba_card(bad, expected_round=1)
        self.assertFalse(res_bad["valid"])
        self.assertEqual(res_bad["error"], "invalid_finding_id")

        good_lower = _card_fence({
            "schema_version": 1, "round": 1, "agent": "b", "verdict": "blocked",
            "findings": [{"id": "b-01", "severity": "high", "file_line": "a.py:1", "claim": "lower id"}],
        })
        res_ok = card_parse.extract_rba_card(good_lower, expected_round=1)
        self.assertTrue(res_ok["valid"])
        self.assertEqual(res_ok["card"]["findings"][0]["id"], "B-1")

        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            anc = _anchor("demo", "design", 2)
            _write_lf(ex / "00-task.md", "protocol=v2\n审查端数：2\n")
            _write_lf(ex / "r1-agent-a.md", "a-01 high\n")
            _write_lf(ex / "r1-agent-b.md", "盲审自证：独立读取。\nb-01 high\n")
            _write_lf(ex / "r2-agent-a.md", f"{anc}\n| A-01 | 高 | PENDING_B |\n| B-01 | 高 | FROZEN |\n")
            _write_lf(ex / "r2-agent-b.md", (
                f"{anc}\n全面达成一致（零剩余纷争）\n"
                "| 编号 | 表态枚举 | 独立依据 | 最终处置建议 |\n"
                "| --- | --- | --- | --- |\n"
                "| a-01 | 同意 | 已核验 foo.py:10 | 采纳 |\n"
            ))
            _write_lf(ex / "final-plan.md", (
                "# Final\n| 历史 ID | 实际处置 | 依据 |\n| --- | --- | --- |\n"
                "| A-1 | 采纳 | 双签 |\n| B-1 | 采纳 | 双签 |\n"
            ))
            rc, out, err = _run_main(["check-round", str(ex)])
            data = json.loads(out)
            self.assertEqual(rc, 0, err + out)
            self.assertTrue(data["ledger"]["ok"])

    def test_refine_native_and_dynamic_round_3_rendering_and_parsing(self) -> None:
        r3_card = {
            "schema_version": 1, "round": 3, "agent": "b", "verdict": "pass",
            "findings": [{
                "id": "A-01", "severity": "medium", "stance": "refine",
                "file_line": "core.py:22", "claim": "add timeout guard", "disposition": "采纳",
            }],
        }
        r3_txt = _card_fence(r3_card)
        parsed = card_parse.extract_rba_card(r3_txt, expected_round=3)
        self.assertTrue(parsed["valid"])
        rows = card_parse.extract_b_card_signoff_rows(r3_txt, expected_round=3)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["stance_category"], "refine")
        self.assertEqual(rows[0]["disposition"], "ADOPT")

        tbl = round_parse.parse_signoff_table(r3_txt, expected_round=3)
        self.assertTrue(tbl["found"])
        self.assertTrue(tbl["card_valid"])
        self.assertEqual(tbl["rows"][0]["stance_category"], "refine")

        md3 = card_render.render_card_markdown(r3_card)
        self.assertIn("| 编号 | 表态枚举 |", md3)
        self.assertIn("| A-01 | 补充细则 |", md3)

    def test_render_final_plan_skeleton_defaults_unsigned_to_user_decide(self) -> None:
        r1_only = {
            "schema_version": 1, "round": 1, "agent": "a", "verdict": "blocked",
            "findings": [{"id": "A-1", "severity": "high", "file_line": "a.py:5", "claim": "bug", "fix": "fix"}],
        }
        r2_disputed = {
            "schema_version": 1, "round": 2, "agent": "b", "verdict": "blocked",
            "findings": [{"id": "B-1", "severity": "high", "stance": "反驳", "file_line": "b.py:9", "claim": "dispute", "disposition": "采纳"}],
        }
        r2_signed = {
            "schema_version": 1, "round": 2, "agent": "b", "verdict": "pass",
            "findings": [{"id": "A-2", "severity": "medium", "stance": "同意", "file_line": "c.py:3", "claim": "ok", "fix": "patch", "disposition": "采纳"}],
        }
        md = card_render.render_final_plan_skeleton([r1_only, r2_disputed, r2_signed], task_slug="skel")
        self.assertIn("| A-1 | F-01 | USER_DECIDE | 待拍板 |", md)
        self.assertIn("| B-1 | F-02 | USER_DECIDE | 待拍板 |", md)
        self.assertIn("| A-2 | F-03 | FROZEN | 采纳 |", md)
        sec21 = md[md.index("### 2.1"):]
        self.assertNotIn("A-1", sec21)
        self.assertNotIn("B-1", sec21)
        self.assertIn("A-2", sec21)

    def test_tightened_id_b_regex_rejects_prose_abbreviations(self) -> None:
        prose = "Fast-close via Branch B2, encode with B64, register B0, and ignore B-0 or B-01a."
        self.assertEqual(round_parse.ID_B_RE.findall(prose), [])
        self.assertEqual(round_parse.ID_B_REF_RE.findall(prose), [])
        valid = "Real items: B-01, b-02, B-64, and legacy | B2 |."
        self.assertEqual(
            [round_parse._normalize_b_id(x) for x in round_parse.ID_B_RE.findall(valid)],
            ["B-1", "B-2", "B-64", "B-2"],
        )


class TestItem3AutoHeavyEscalationAndFullWhitelistScan(unittest.TestCase):
    """Item 3: runtime_tier propagates high-risk escalation; whitelist risk scan is never truncated at 20."""

    def test_high_risk_auto_escalates_startup_menu_and_task_and_scans_beyond_20_files(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            proj = root / "proj"
            ex_root = root / "exchange"
            fake_prefs = root / "prefs.json"
            for i in range(1, 22):
                _write_lf(proj / f"mod_{i:02d}.py", f"def f{i}():\n    return {i}\n")
            # File #22 (past the 20-item display cap) contains hard high-risk auth code
            _write_lf(proj / "auth_guard.py", "def verify_password(a, b):\n    secret_key = 'k'\n    return a == b\n")
            wl_22 = ",".join([f"mod_{i:02d}.py" for i in range(1, 22)] + ["auth_guard.py"])

            wdir = ex_root / "sess-heavy"
            with mock.patch.object(st, "USER_PREFS_PATH", fake_prefs), \
                 mock.patch.dict(os.environ, {"RED_BLUE_AUDIT_ROOT": str(ex_root), "RED_BLUE_AUDIT_TIER": ""}, clear=False):
                rc, out, err = _run_main([
                    "init-info", "--target", str(proj), "--project", "demo", "--task", "wl",
                    "--write-dir", str(wdir), "--write-task", "--whitelist-files", wl_22,
                ])
            self.assertEqual(rc, 0, err + out)
            data = json.loads(out)
            self.assertEqual(len(data["whitelist_summary"]["items"]), 20)
            self.assertTrue(data["whitelist_summary"]["truncated"])
            self.assertIn("auth_secret", data["routing_advice"]["signals"]["matched_hard"])
            self.assertEqual(data["routing_advice"]["recommended"]["review_tier"], "heavy")
            self.assertIn("档位：自动-重装甲（标准/高危升重装甲）", data["startup_menu"])
            task_text = (wdir / "00-task.md").read_text(encoding="utf-8")
            self.assertIn("review_tier=heavy", task_text)

            # 45 source files trigger MAX_SCAN_FILES=40 and scan_truncated=True
            for i in range(22, 46):
                _write_lf(proj / f"mod_{i:02d}.py", f"def f{i}():\n    return {i}\n")
            wl_45 = ",".join(f"mod_{i:02d}.py" for i in range(1, 46))
            with mock.patch.object(st, "USER_PREFS_PATH", fake_prefs), \
                 mock.patch.dict(os.environ, {"RED_BLUE_AUDIT_ROOT": str(ex_root), "RED_BLUE_AUDIT_TIER": ""}, clear=False):
                rc2, out2, err2 = _run_main([
                    "init-info", "--target", str(proj), "--project", "demo", "--task", "wl45",
                    "--whitelist-files", wl_45,
                ])
            self.assertEqual(rc2, 0, err2 + out2)
            d2 = json.loads(out2)
            self.assertTrue(d2["routing_advice"]["signals"]["scan_truncated"])
            self.assertEqual(d2["routing_advice"]["signals"]["total_source_candidates"], 45)


class TestItem4GitSubdirIoErrorHunkClipAndVerifyPack(unittest.TestCase):
    """Item 4: git subdir path alignment, PermissionError->io_error, hunk clip, non-heavy diff_complete=false & preflight.ok=false."""

    def test_git_subdir_target_aligns_paths_scans_content_and_splits_out_of_target(self) -> None:
        if shutil.which("git") is None:
            self.skipTest("git not available")
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            repo = root / "monorepo"
            _init_git_repo(repo, {
                "packages/app/auth.py": "def ok():\n    return 1\n",
                "packages/other/util.py": "VAL = 1\n",
            })
            sub_target = repo / "packages" / "app"
            sess = root / "exchange" / "sess-sub"
            rc_i, out_i, err_i = _run_main([
                "init-info", "--target", str(sub_target), "--project", "app", "--task", "sub", "--write-dir", str(sess),
            ])
            self.assertEqual(rc_i, 0, err_i + out_i)

            _write_lf(sub_target / "auth.py", "def verify_password(a, b):\n    secret_key = 'k'\n    return a == b\n")
            _write_lf(repo / "packages" / "other" / "util.py", "VAL = 2\n")

            rc_d, out_d, err_d = _run_main([
                "diff-baseline", str(sub_target), str(sess / "baseline.json"), "--preflight",
            ])
            self.assertEqual(rc_d, 1, err_d + out_d)
            data = json.loads(out_d)
            self.assertEqual([c["path"] for c in data["changed_files"]], ["auth.py"])
            self.assertEqual([c["path"] for c in data["out_of_target_changed_files"]], ["packages/other/util.py"])
            adv = data["verify_routing_advice"]
            self.assertGreater(adv["signals"]["source_lines"], 0)
            self.assertIn("auth_secret", adv["signals"]["matched_hard"])
            self.assertEqual(adv["recommended"]["verify_mode"], "dual")

    def test_read_file_once_cached_distinguishes_missing_and_permission_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td) / "a.py"
            rec_miss = preflight._read_file_once_cached(p, {}, 1024)
            self.assertEqual(rec_miss["status"], "missing")
            with mock.patch("os.lstat", side_effect=PermissionError("denied")):
                rec_io = preflight._read_file_once_cached(p, {}, 1024)
            self.assertEqual(rec_io["status"], "io_error")

    def test_hunk_aligned_diff_clipping_and_no_small_diff_downgrade(self) -> None:
        hunk1 = "diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n@@ -1,2 +1,2 @@\n-" + ("x" * 7000) + "\n+" + ("y" * 7000) + "\n"
        hunk2 = "@@ -10,2 +10,2 @@\n-" + ("z" * 4000) + "\n+" + ("w" * 4000) + "\n"
        clipped, truncated = diff_helpers.truncate_diff_by_hunk(hunk1 + hunk2, limit=16000)
        self.assertTrue(truncated)
        self.assertEqual(clipped, hunk1)
        self.assertNotIn("@@ -10,2", clipped)

        with tempfile.TemporaryDirectory() as td:
            proj = pathlib.Path(td) / "proj"
            _write_lf(proj / "src" / "small.py", "def f(x):\n    return x + 1\n")
            adv = rr.reassess_post_diff(
                proj, ["src/small.py"],
                {"stats_complete": True, "changed_lines": 10, "inline_diff_truncated": True},
                True, pathlib.Path(td) / "ex",
            )
            self.assertTrue(adv["signals"]["inline_diff_truncated"])
            self.assertFalse(adv["signals"]["verify_downgrade_eligible"])
            self.assertNotEqual(adv["tier"], "base_light")
            self.assertEqual(adv["recommended"]["b_verify_v2_effort"], "high")

    def test_diff_complete_false_preserves_standard_tier_and_preflight_not_ok_blocks_single_b(self) -> None:
        if shutil.which("git") is None:
            self.skipTest("git not available")
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            repo = root / "repo"
            _init_git_repo(repo, {"app.py": "x = 1\n"})
            sess = root / "exchange" / "sess"
            rc_i, _, err_i = _run_main([
                "init-info", "--target", str(repo), "--project", "demo", "--task", "t", "--write-dir", str(sess),
            ])
            self.assertEqual(rc_i, 0, err_i)

            # Case 1: regular task with diff_complete=False -> dual verify, but review_tier stays standard!
            bad_head = sess / "bad-head-baseline.json"
            bdata = json.loads((sess / "baseline.json").read_text(encoding="utf-8"))
            bdata["head_full"] = "0" * 40
            _write_lf(bad_head, json.dumps(bdata))
            _write_lf(repo / "app.py", "x = 2\n")
            v1 = sess / "verify-v1"
            rc_dc, out_dc, err_dc = _run_main([
                "diff-baseline", str(repo), str(bad_head),
                "--preflight", "--block-user-paths", "--write-verify-task", str(v1),
                "--review-tier", "standard", "--verify-mode", "single_b",
            ])
            self.assertEqual(rc_dc, 1, err_dc + out_dc)
            vt_dc = json.loads(out_dc)["verify_task"]
            self.assertEqual(vt_dc["review_tier"], "standard")
            self.assertEqual(vt_dc["effective_verify_mode"], "dual")
            self.assertTrue(any("SINGLE_B_BLOCKED_DIFF_INCOMPLETE" in r for r in vt_dc["override_reasons"]))

            # Case 2: preflight.ok=False (CRLF file) -> verify_pack refuses single_b!
            (repo / "app.py").write_bytes(b"x = 3\r\n")
            v2 = sess / "verify-v2"
            rc_pf, out_pf, err_pf = _run_main([
                "diff-baseline", str(repo), str(sess / "baseline.json"),
                "--preflight", "--block-user-paths", "--write-verify-task", str(v2),
                "--review-tier", "standard", "--verify-mode", "single_b",
            ])
            self.assertEqual(rc_pf, 1, err_pf + out_pf)
            dpf = json.loads(out_pf)
            self.assertFalse(dpf["preflight"]["ok"])
            vt_pf = dpf["verify_task"]
            self.assertEqual(vt_pf["effective_verify_mode"], "dual")
            self.assertTrue(any("SINGLE_B_BLOCKED_PREFLIGHT_FAILED" in r for r in vt_pf["override_reasons"]))


class TestItem5CommentsMinefieldsQuotaAndPrefsShow(unittest.TestCase):
    """Item 5: comment stripping, repo-bound minefields, role-separated quota pools, prefs show auto/locked."""

    def test_strip_comment_lines_preserves_pointers_args_decrement_and_trailing_code(self) -> None:
        src = "\n".join([
            "# secret_key comment",
            "// threading.Lock comment",
            "-- SQL comment about payment",
            "/* block comment */ os.replace(a, b)",
            "/* multi",
            " * inside comment",
            " */ secret_key = 1",
            "def f(*args, **kwargs):",
            "    *mutex.Lock()",
            "    --counter",
        ])
        stripped = risk_scan._strip_comment_lines(src)
        self.assertNotIn("SQL comment", stripped)
        self.assertNotIn("inside comment", stripped)
        self.assertIn("os.replace(a, b)", stripped)
        self.assertIn("secret_key = 1", stripped)
        self.assertIn("*args, **kwargs", stripped)
        self.assertIn("*mutex.Lock()", stripped)
        self.assertIn("--counter", stripped)

    def test_external_minefields_repo_binding_and_legacy_compat(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            proj = root / "target-repo"
            _write_lf(proj / "src" / "helper.py", "def ok():\n    return 1\n")
            mf = root / "minefields.json"
            _write_lf(mf, json.dumps([
                {"key": "other-repo-hit", "repo": "unrelated-repo", "pattern": "src/helper.py", "severity": "high"},
                {"key": "same-repo-hit", "repo": "target-repo", "pattern": "src/helper.py", "severity": "high"},
                {"key": "legacy-global-hit", "pattern": "helper.py", "severity": "medium"},
            ]))
            adv = rr.assess_init_risk(proj, ["src/helper.py"], root / "ex", prefs_snapshot={}, external_minefields_path=mf)
            hit_keys = [h["key"] for h in adv["external_minefield_hits"]]
            self.assertNotIn("other-repo-hit", hit_keys)
            self.assertIn("same-repo-hit", hit_keys)
            self.assertIn("legacy-global-hit", hit_keys)

    def test_quota_role_separation_all_candidates_and_zero_config_default_pool(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            proj = root / "proj"
            _write_lf(proj / "multi" / "core.py", "import os, threading\nmu = threading.Lock()\nsecret_key = 'k'\nos.replace('a', 'b')\n")
            qpath = root / "quota.json"
            _write_lf(qpath, json.dumps({
                "quotas": {
                    "meta": {"isStale": False, "refreshFailed": False, "fetchedAtMs": int(time.time() * 1000) - 1000},
                    "pools": [
                        {
                            "family": "HostPool", "poolKey": "host_pool", "isDefault": True,
                            "models": ["HostPool (High)"], "has5h": True, "remainingPct": 5.0,
                            "hasWeekly": True, "weeklyRemainingPct": 5.0,
                        },
                    ],
                }
            }))
            with mock.patch.dict(os.environ, {"RED_BLUE_AUDIT_QUOTA_SNAPSHOT": str(qpath)}, clear=False):
                # 1) Heterogeneous B (codexBridge) MUST NOT be clamped by low-quota HostPool
                prefs_het = {
                    "reviewer_a": {"heavy_model": "UnknownAlias", "model": "HostPool (High)"},
                    "reviewer_b": {"tool": "codexBridge", "model": "ExternalBModel"},
                }
                adv_het = rr.assess_init_risk(proj, ["multi/core.py"], root / "ex", prefs_snapshot=prefs_het)
                self.assertTrue(adv_het["quota_status"]["low_quota"])
                self.assertFalse(adv_het["quota_status"]["b_low_quota"])
                self.assertEqual(adv_het["recommended"]["b_effort"], "max")
                self.assertEqual(adv_het["recommended"]["b_r1_effort"], "max")

                # 2) Zero-config prefs {} matches explicit isDefault pool
                adv_zero = rr.assess_init_risk(proj, ["multi/core.py"], root / "ex", prefs_snapshot={})
                self.assertTrue(adv_zero["quota_status"]["low_quota"])
                self.assertEqual(adv_zero["quota_adjustment"], "low_quota_clamped_b_max_to_xhigh")

    def test_prefs_show_distinguishes_auto_vs_locked(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            prefs_path = pathlib.Path(td) / "prefs.json"
            with mock.patch.object(st, "USER_PREFS_PATH", prefs_path), \
                 mock.patch.dict(os.environ, {"RED_BLUE_AUDIT_TIER": ""}, clear=False):
                rc1, out1, _ = _run_main(["prefs", "show"])
                self.assertEqual(rc1, 0)
                d1 = json.loads(out1)["effective"]
                self.assertEqual(d1["review_tier_mode"], "auto")
                self.assertEqual(d1["reviewer_b"]["r1_effort"], "")
                self.assertEqual(d1["reviewer_b"]["r1_effort_mode"], "auto")
                self.assertEqual(d1["reviewer_b"]["r2_effort"], "")
                self.assertEqual(d1["reviewer_b"]["r2_effort_mode"], "auto")

                rc_set, _, _ = _run_main(["prefs", "set", "reviewer_b.r1_effort", "xhigh"])
                self.assertEqual(rc_set, 0)
                rc2, out2, _ = _run_main(["prefs", "show"])
                self.assertEqual(rc2, 0)
                d2 = json.loads(out2)["effective"]
                self.assertEqual(d2["reviewer_b"]["r1_effort"], "xhigh")
                self.assertEqual(d2["reviewer_b"]["r1_effort_mode"], "locked")
                self.assertEqual(d2["reviewer_b"]["r2_effort_mode"], "auto")


class TestItem6SanitizeGateAndMemoryHardening(unittest.TestCase):
    """Item 6: camelCase secrets, slash-prefixed quoted secrets, Cookie credentials, and memory sanitize guard."""

    def test_camelcase_slash_secret_and_cookie_detection_with_safe_exemptions(self) -> None:
        bad_lines = [
            ('clientSecret = "x9K2mN8pQ4rS"', "LEAK-PASSWORD"),
            ('dbPassword = "MyP@ssw0rd2026"', "LEAK-PASSWORD"),
            ('clientSecret = "/8kZ9+pQ4mN2xR7vW=="', "LEAK-PASSWORD"),
            ('api_key = "/Ab9xK2mN7pQ4rS"', "LEAK-PASSWORD"),
            ('Cookie: sessionid=a1b2c3d4e5f67890; theme=dark', "LEAK-TOKEN"),
            ('Set-Cookie: JSESSIONID=9F8E7D6C5B4A3210; HttpOnly; Path=/', "LEAK-TOKEN"),
        ]
        for line, expected_tag in bad_lines:
            with self.subTest(bad=line):
                hits = sg._scan_text_lines(line, "sample.txt", allow_private_ip=False, block_user_paths=True)
                self.assertTrue(any(expected_tag in h for h in hits), f"expected {expected_tag} for {line!r}, got {hits}")

        safe_lines = [
            'password = "/etc/secrets/db.key"',
            'clientSecret = "./config/client.pem"',
            'Cookie: theme=dark; lang=zh-CN',
            'Cookie: sessionid=<REDACTED>; HttpOnly',
        ]
        for line in safe_lines:
            with self.subTest(safe=line):
                hits = sg._scan_text_lines(line, "sample.txt", allow_private_ip=False, block_user_paths=True)
                self.assertEqual(hits, [], f"unexpected finding for safe line {line!r}: {hits}")

    def test_memory_blocks_secrets_on_both_write_and_read(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            proj = root / "proj"
            proj.mkdir()
            mem_root = root / "ex"
            secret_point = 'keep clientSecret = "x9K2mN8pQ4rS" unchanged'
            rc_w, _, err_w = _run_main([
                "prefs", "memory", "set", "--target", str(proj), "--root", str(mem_root), "--point", secret_point,
            ])
            self.assertEqual(rc_w, 2)
            self.assertIn("LEAK-PASSWORD", err_w)

            # Write a clean point, then tamper the JSON file with a session cookie secret -> read must reject!
            rc_ok, out_ok, err_ok = _run_main([
                "prefs", "memory", "set", "--target", str(proj), "--root", str(mem_root), "--point", "keep atomic write",
            ])
            self.assertEqual(rc_ok, 0, err_ok + out_ok)
            mem_file = pathlib.Path(json.loads(out_ok)["project_guardrails_file"])
            tampered = json.loads(mem_file.read_text(encoding="utf-8"))
            tampered["points"] = ["Cookie: sessionid=a1b2c3d4e5f67890"]
            _write_lf(mem_file, json.dumps(tampered, ensure_ascii=False, indent=2) + "\n")

            rc_r, out_r, _ = _run_main([
                "prefs", "memory", "show", "--target", str(proj), "--root", str(mem_root),
            ])
            self.assertEqual(rc_r, 0)
            dr = json.loads(out_r)
            self.assertEqual(dr["project_guardrails"], [])
            self.assertTrue(any("LEAK-TOKEN" in w for w in dr["warnings"]))


class TestItem7FindActiveVerifyInheritanceAndColdShards(unittest.TestCase):
    """Item 7: verify-vN inherits parent target identity, outranks parent mtime, and cold shards align."""

    def test_find_active_inherits_parent_target_and_prioritizes_latest_unclosed_verify(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            proj = root / "proj"
            proj.mkdir()
            ex_root = root / "exchange"
            sess = ex_root / "2026-12-25-demo"
            v1 = sess / "verify-v1"
            v2 = sess / "verify-v2"
            v1.mkdir(parents=True)
            v2.mkdir(parents=True)

            # Parent has stage: pending_impl and baseline.json target; verify-v1/v2 have sanitized 00-task.md (no path!)
            _write_lf(sess / "00-task.md", "protocol=v2\nstage=pending_impl\n")
            _write_lf(sess / "baseline.json", json.dumps({"target": str(proj)}))
            _write_lf(sess / "final-plan.md", "# final\n")
            _write_lf(v1 / "00-task.md", "protocol=v2\n阶段：verify-v1\n")
            _write_lf(v2 / "00-task.md", "protocol=v2\n阶段：verify-v2\n")

            # Make parent mtime artificially NEWER than verify-v2 and verify-v1
            now = time.time()
            os.utime(v2, (now - 120, now - 120))
            os.utime(v1, (now - 60, now - 60))
            os.utime(sess, (now + 60, now + 60))

            found = round_status.find_active_exchange_dirs(ex_root, proj)
            self.assertEqual(found[0].resolve(), v2.resolve())
            self.assertEqual(found[1].resolve(), v1.resolve())
            self.assertEqual(found[2].resolve(), sess.resolve())

    def test_cold_shards_aligned_and_hot_docs_preserved(self) -> None:
        proto = (ROOT / "references" / "protocol-details.md").read_text(encoding="utf-8")
        ch_exec = (ROOT / "references" / "channel-mcp-execution.md").read_text(encoding="utf-8")
        self.assertIn("FAST_SKIPPED_R1", proto)
        self.assertIn("inline_diff_truncated=true", ch_exec)
        self.assertIn("base_light", ch_exec)


if __name__ == "__main__":
    unittest.main()

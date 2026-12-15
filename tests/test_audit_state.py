"""External-behavior regression suite for scripts/audit_state.py.

Every assertion goes through the public ``main()`` CLI seam (the four orthogonal
subcommands ``init-info`` / ``diff-baseline`` / ``check-round`` / ``prefs``) with
real temp files, directories and subprocess-free argv. No ``st._*`` private-symbol
calls and no ``mock.patch`` of internals; the only module attribute redirected is
the public ``USER_PREFS_PATH`` (the external preference file location), which is
equivalent to pointing the CLI at a different prefs file on disk.

Covers: repo-external root priority, Windows reserved-name slug sanitising,
diff-baseline exit codes 0/1/2 with ``usable_for_diff=false``, check-round
``--find-active`` / default ``--max-rounds 2`` circuit breaker / 4-column sign-off
/ ``[ID-ANCHOR]`` / ledger / ``[DISPUTE]`` / ``[USER-APPROVED]`` / ``[USER-REVOKED]``
/ single-window mode / ``NOT_READY`` returns 0 / F-09 first-line block + body
mention no-false-positive + headless-preamble blind-proof recognition, prefs
show/set/reset/probe defaults & compat & corrupt-refusal, and argparse rejection
of the five removed legacy subcommands.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import audit_state as st  # noqa: E402


def _write_lf(path: pathlib.Path, text: str) -> None:
    """Python 3.9-compatible strict-LF UTF-8 write."""
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def _anchor_digest(task: str, stage: str, round_num: int) -> str:
    """Replicate compute_anchor_digest locally (no private-symbol call)."""
    raw = "\n".join([task.strip(), stage.strip(), f"R{round_num}", "", ""]).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:8]


def _run_main(argv: list[str]) -> tuple[int, str, str]:
    """Run st.main(argv) capturing stdout/stderr; argparse errors surface as rc=2."""
    out, err = io.StringIO(), io.StringIO()
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = st.main(argv)
    except SystemExit as exc:  # argparse invalid-choice / --help
        code = exc.code
        rc = code if isinstance(code, int) else (0 if code is None else 2)
    return rc, out.getvalue(), err.getvalue()


def _check_round(ex_dir: pathlib.Path, *extra: str) -> tuple[int, dict | None, str, str]:
    rc, out, err = _run_main(["check-round", str(ex_dir), *extra])
    data = json.loads(out) if out.strip() else None
    return rc, data, out, err


def _build_ready_fixture(ex: pathlib.Path) -> None:
    """Dual-agent R1->R2 consensus exchange dir that reaches READY_FOR_FINAL."""
    ex.mkdir(parents=True, exist_ok=True)
    _write_lf(ex / "00-task.md", "- **目标项目绝对路径**：`C:\\demo\\proj`\n")
    _write_lf(ex / "r1-agent-a.md", "A-01 high\nA-02 med\n")
    _write_lf(ex / "r1-agent-b.md", "盲审自证：未读取对端目录。\nB-01 high\nB2 med\n")
    digest = _anchor_digest("demo", "design", 2)
    anchor = f"[ID-ANCHOR] task=demo | stage=design | round=R2 | digest={digest}"
    _write_lf(ex / "r2-agent-a.md", (
        f"{anchor}\n"
        "| ID | 严重度 | 状态 |\n"
        "| --- | --- | --- |\n"
        "| A-01 | 高 | PENDING_B |\n"
        "| A-02 | 中 | FROZEN |\n"
        "| B-01 | 高 | FROZEN |\n"
        "| B2 | 中 | PENDING_B |\n"
    ))
    _write_lf(ex / "r2-agent-b.md", (
        f"{anchor}\n"
        "全面达成一致 (零剩余纷争)\n"
        "| 编号 | 表态枚举 | 独立依据 | 最终处置建议 |\n"
        "| --- | --- | --- | --- |\n"
        "| A-01 | 同意/认账 | 已核验 foo.py:12 链路 | 采纳 |\n"
        "| B2 | 同意 | 已核验 bar.py:34 边界 | 采纳 |\n"
    ))


class TestInitInfo(unittest.TestCase):
    def test_missing_target_returns_two(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            missing = pathlib.Path(td) / "nope"
            rc, _out, err = _run_main(
                ["init-info", "--target", str(missing), "--project", "p", "--task", "t"]
            )
        self.assertEqual(rc, 2)
        self.assertIn("[ERROR]", err)

    def test_write_dir_inside_target_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            target = pathlib.Path(td) / "target"
            target.mkdir()
            rc, _out, err = _run_main(
                ["init-info", "--target", str(target), "--project", "p", "--task", "t",
                 "--write-dir", str(target / "sub")]
            )
        self.assertEqual(rc, 2)
        self.assertIn("outside the target project", err)

    def test_write_dir_creates_baseline_and_returns_zero(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            target = pathlib.Path(td) / "target"
            target.mkdir()
            _write_lf(target / "a.txt", "hello\n")
            wdir = pathlib.Path(td) / "wdir"
            rc, out, _err = _run_main(
                ["init-info", "--target", str(target), "--project", "proj", "--task", "task",
                 "--write-dir", str(wdir)]
            )
            self.assertEqual(rc, 0, out)
            data = json.loads(out)
            self.assertTrue((wdir / "baseline.json").is_file())
            self.assertEqual(data["slugs"]["project_slug"], "proj")
            self.assertEqual(data["slugs"]["task_slug"], "task")
            self.assertTrue(data["baseline_summary"]["usable_for_diff"])

    def test_write_dir_existing_baseline_refuses_overwrite(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            target = pathlib.Path(td) / "target"
            target.mkdir()
            wdir = pathlib.Path(td) / "wdir"
            wdir.mkdir()
            _write_lf(wdir / "baseline.json", "{}\n")
            rc, _out, err = _run_main(
                ["init-info", "--target", str(target), "--project", "p", "--task", "t",
                 "--write-dir", str(wdir)]
            )
        self.assertEqual(rc, 2)
        self.assertIn("refusing to overwrite", err)

    def test_env_root_takes_priority(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            target = pathlib.Path(td) / "target"
            target.mkdir()
            env_root = pathlib.Path(td) / "env-root"
            env_root.mkdir()
            env = {**os.environ, st.ENV_EXCHANGE_ROOT: str(env_root)}
            out_io, err_io = io.StringIO(), io.StringIO()
            with mock.patch.dict(os.environ, env, clear=True):
                with contextlib.redirect_stdout(out_io), contextlib.redirect_stderr(err_io):
                    rc = st.main(
                        ["init-info", "--target", str(target), "--project", "p", "--task", "t"]
                    )
            data = json.loads(out_io.getvalue())
        self.assertEqual(rc, 0)
        self.assertEqual(data["source"], f"env:{st.ENV_EXCHANGE_ROOT}")

    def test_windows_reserved_names_sanitized(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            target = pathlib.Path(td) / "target"
            target.mkdir()
            rc, out, _err = _run_main(
                ["init-info", "--target", str(target), "--project", "CON", "--task", "NUL"]
            )
            data = json.loads(out)
        self.assertEqual(rc, 0)
        self.assertNotEqual(data["slugs"]["project_slug"].upper(), "CON")
        self.assertNotEqual(data["slugs"]["task_slug"].upper(), "NUL")


class TestDiffBaseline(unittest.TestCase):
    def _make_target_and_baseline(self, td: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path]:
        target = td / "target"
        target.mkdir()
        _write_lf(target / "a.txt", "hello\n")
        wdir = td / "wdir"
        rc, _out, _err = _run_main(
            ["init-info", "--target", str(target), "--project", "p", "--task", "t",
             "--write-dir", str(wdir)]
        )
        self.assertEqual(rc, 0)
        return target, wdir / "baseline.json"

    def test_missing_saved_returns_two(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            target = td / "target"
            target.mkdir()
            rc, _out, _err = _run_main(
                ["diff-baseline", str(target), str(td / "nope.json")]
            )
        self.assertEqual(rc, 2)

    def test_no_drift_returns_zero(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            target, saved = self._make_target_and_baseline(td)
            rc, out, _err = _run_main(["diff-baseline", str(target), str(saved)])
            data = json.loads(out)
        self.assertEqual(rc, 0, out)
        self.assertFalse(data["drifted"])
        self.assertTrue(data["diff_complete"])

    def test_drift_returns_one(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            target, saved = self._make_target_and_baseline(td)
            _write_lf(target / "a.txt", "changed\n")
            rc, out, _err = _run_main(["diff-baseline", str(target), str(saved)])
            data = json.loads(out)
        self.assertEqual(rc, 1, out)
        self.assertTrue(data["drifted"])

    def test_target_mismatch_returns_two(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            target, saved = self._make_target_and_baseline(td)
            other = td / "other"
            other.mkdir()
            rc, _out, err = _run_main(["diff-baseline", str(other), str(saved)])
        self.assertEqual(rc, 2)
        self.assertIn("mismatch", err)

    def test_unusable_baseline_returns_two(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            target, saved = self._make_target_and_baseline(td)
            data = json.loads(saved.read_text(encoding="utf-8"))
            data["truncated"] = True
            _write_lf(saved, json.dumps(data))
            rc, out, _err = _run_main(["diff-baseline", str(target), str(saved)])
            parsed = json.loads(out)
        self.assertEqual(rc, 2, out)
        self.assertFalse(parsed["diff_complete"])
        self.assertTrue(parsed["incomplete"])


class TestCheckRoundBasics(unittest.TestCase):
    def test_missing_exchange_dir_returns_two(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rc, _out, err = _run_main(["check-round", str(pathlib.Path(td) / "nope")])
        self.assertEqual(rc, 2)
        self.assertIn("[ERROR]", err)

    def test_not_ready_returns_zero(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            _write_lf(ex / "00-task.md", "# task\n")
            _write_lf(ex / "r1-agent-a.md", "A-01 high\n")
            _write_lf(ex / "r1-agent-b.md", "盲审自证：未读取对端。\nB-01\n")
            rc, data, _out, _err = _check_round(ex)
        self.assertEqual(rc, 0)
        self.assertEqual(data["ledger"]["status"], "NOT_READY")

    def test_ready_for_final_via_cli(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            _build_ready_fixture(ex)
            rc, data, _out, _err = _check_round(ex)
        self.assertEqual(rc, 0)
        status = data["status"]
        self.assertEqual(status["decision"], "READY_FOR_FINAL")
        self.assertEqual(status["recommendation"], "BRANCH_B_READY_FOR_FINAL_PLAN")
        self.assertTrue(status["b_analysis"]["structured_signoff"]["ok"])
        self.assertTrue(data["ledger"]["ok"])

    def test_find_active_no_match_returns_one(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            target = td / "target"
            target.mkdir()
            empty_root = td / "root"
            empty_root.mkdir()
            rc, out, _err = _run_main(
                ["check-round", "--find-active", str(target), "--root", str(empty_root)]
            )
            data = json.loads(out) if out.strip() else None
        self.assertEqual(rc, 1)
        self.assertEqual(data["active_dirs"], [])

    def test_find_active_match_locates_dir(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            target = td / "target"
            target.mkdir()
            root = td / "root"
            ex = root / "2026-12-11-active"
            ex.mkdir(parents=True)
            _write_lf(ex / "00-task.md", f"- **目标项目绝对路径**：`{target}`\n")
            _write_lf(ex / "r1-agent-a.md", "A-01\n")
            _write_lf(ex / "r1-agent-b.md", "盲审自证\nB-01\n")
            rc, out, _err = _run_main(
                ["check-round", "--find-active", str(target), "--root", str(root)]
            )
            data = json.loads(out) if out.strip() else None
        self.assertIsNotNone(data)
        self.assertEqual(data["status"]["k"], 1)
        self.assertEqual(data["ledger"]["status"], "NOT_READY")


class TestCheckRoundConvergence(unittest.TestCase):
    def test_default_max_rounds_two_trips_circuit_breaker(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            _build_ready_fixture(ex)
            _write_lf(ex / "r2-agent-b.md", (
                "[ID-ANCHOR] task=demo | stage=design | round=R2 | digest="
                + _anchor_digest("demo", "design", 2) + "\n"
                "全面达成一致 (零剩余纷争)\n"
                "[DISPUTE] A-01 仍有分歧\n"
                "| 编号 | 表态枚举 | 独立依据 | 最终处置建议 |\n"
                "| --- | --- | --- | --- |\n"
                "| A-01 | 同意/认账 | 已核验 foo.py:12 链路 | 采纳 |\n"
                "| B2 | 同意 | 已核验 bar.py:34 边界 | 采纳 |\n"
            ))
            rc, data, _out, _err = _check_round(ex)
        self.assertEqual(data["status"]["decision"], "USER_DECIDE")
        self.assertTrue(data["status"]["b_analysis"]["circuit_breaker_triggered"])

    def test_explicit_max_rounds_three_does_not_trip_at_r2(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            _build_ready_fixture(ex)
            _write_lf(ex / "r2-agent-b.md", (
                "[ID-ANCHOR] task=demo | stage=design | round=R2 | digest="
                + _anchor_digest("demo", "design", 2) + "\n"
                "全面达成一致 (零剩余纷争)\n"
                "[DISPUTE] A-01 仍有分歧\n"
                "| 编号 | 表态枚举 | 独立依据 | 最终处置建议 |\n"
                "| --- | --- | --- | --- |\n"
                "| A-01 | 同意/认账 | 已核验 foo.py:12 链路 | 采纳 |\n"
                "| B2 | 同意 | 已核验 bar.py:34 边界 | 采纳 |\n"
            ))
            rc, data, _out, _err = _check_round(ex, "--max-rounds", "3")
        self.assertEqual(data["status"]["decision"], "CONTINUE_DISPUTE")
        self.assertFalse(data["status"]["b_analysis"]["circuit_breaker_triggered"])

    def test_dispute_token_recorded(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            _build_ready_fixture(ex)
            b_text = (ex / "r2-agent-b.md").read_text(encoding="utf-8")
            _write_lf(ex / "r2-agent-b.md", b_text + "[DISPUTE] B2 需复议\n")
            rc, data, _out, _err = _check_round(ex)
        self.assertTrue(data["status"]["b_analysis"]["body_dispute_signal_lines"])

    def test_missing_anchor_blocks_with_anomaly(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            _build_ready_fixture(ex)
            _write_lf(ex / "r2-agent-a.md", (
                "| ID | 严重度 | 状态 |\n"
                "| --- | --- | --- |\n"
                "| A-01 | 高 | PENDING_B |\n"
                "| B2 | 中 | PENDING_B |\n"
            ))
            _write_lf(ex / "r2-agent-b.md", (
                "全面达成一致 (零剩余纷争)\n"
                "| 编号 | 表态枚举 | 独立依据 | 最终处置建议 |\n"
                "| --- | --- | --- | --- |\n"
                "| A-01 | 同意/认账 | 已核验 foo.py:12 链路 | 采纳 |\n"
                "| B2 | 同意 | 已核验 bar.py:34 边界 | 采纳 |\n"
            ))
            rc, data, _out, _err = _check_round(ex)
        self.assertEqual(data["status"]["decision"], "RESOLVE_ANOMALIES_FIRST")
        self.assertTrue(any("anchor" in a.lower() for a in data["status"]["anomalies"]))

    def test_expected_round_mismatch_anomaly(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            _build_ready_fixture(ex)
            rc, data, _out, _err = _check_round(ex, "--expected-round", "5")
        self.assertTrue(data["status"]["anomalies"])
        self.assertEqual(data["status"]["decision"], "RESOLVE_ANOMALIES_FIRST")


class TestCheckRoundLedger(unittest.TestCase):
    def test_dropped_id_detected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            _build_ready_fixture(ex)
            _write_lf(ex / "r2-agent-a.md", "A-01 B-01 B2\n")
            rc, data, _out, _err = _check_round(ex)
        self.assertEqual(data["ledger"]["status"], "DROPPED_IDS")
        self.assertIn("A-02", data["ledger"]["missing_a_ids"])

    def test_user_approved_overrides_disposition_mismatch(self) -> None:
        def build(td: pathlib.Path, basis: str) -> dict:
            ex = td / "ex"
            ex.mkdir(parents=True, exist_ok=True)
            _write_lf(ex / "00-task.md", "# task\n")
            _write_lf(ex / "r1-agent-a.md", "A-01\n")
            _write_lf(ex / "r1-agent-b.md", "盲审自证\n")
            digest = _anchor_digest("demo", "design", 2)
            anchor = f"[ID-ANCHOR] task=demo | stage=design | round=R2 | digest={digest}"
            _write_lf(ex / "r2-agent-a.md", f"{anchor}\n(无新增)\n")
            _write_lf(ex / "r2-agent-b.md", (
                f"{anchor}\n"
                "全面达成一致 (零剩余纷争)\n"
                "| 编号 | 表态枚举 | 独立依据 | 最终处置建议 |\n"
                "| --- | --- | --- | --- |\n"
                "| A-01 | 同意/认账 | 已核验 foo.py:1 | 采纳 |\n"
            ))
            _write_lf(ex / "final-plan.md", (
                "# final\n"
                "| ID | 实际处置 | 依据 |\n"
                "| --- | --- | --- |\n"
                f"| A-01 | 驳回 | {basis} |\n"
            ))
            return ex

        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            ex = build(td, "已核验")  # no token -> mismatch
            rc, data, _out, _err = _check_round(ex)
            self.assertEqual(data["ledger"]["status"], "DISPOSITION_MISMATCH")
            self.assertTrue(data["ledger"]["disposition_mismatches"])
            self.assertEqual(rc, 1)

        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            ex = build(td, "[USER-APPROVED] 已核验")  # override -> ok
            rc, data, _out, _err = _check_round(ex)
            self.assertEqual(data["ledger"]["status"], "OK")
            self.assertEqual(rc, 0)

        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            ex = build(td, "[USER-APPROVED] [USER-REVOKED] 已核验")  # revoked -> mismatch
            rc, data, _out, _err = _check_round(ex)
            self.assertEqual(data["ledger"]["status"], "DISPOSITION_MISMATCH")
            self.assertEqual(rc, 1)


class TestCheckRoundSingleWindow(unittest.TestCase):
    def test_single_window_mode_detected_no_b_required(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            _write_lf(ex / "00-task.md", "审查端数：1\n")
            _write_lf(ex / "r1-agent-a.md", "A-01\n")
            rc, data, _out, _err = _check_round(ex)
        self.assertTrue(data["status"]["single_agent"])
        self.assertEqual(data["ledger"]["missing_r1"], [])
        self.assertNotIn("r1-agent-b.md", data["ledger"]["missing_r1"])


class TestCheckRoundF09Markers(unittest.TestCase):
    def test_body_mention_of_review_incomplete_not_false_positive(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            _write_lf(ex / "00-task.md", "# task\n")
            _write_lf(ex / "r1-agent-a.md", "A-01 high\n说明：参见 `[REVIEW-INCOMPLETE]` 协议名。\n")
            _write_lf(ex / "r1-agent-b.md", "盲审自证\nB-01\n")
            rc, data, _out, _err = _check_round(ex)
        self.assertNotEqual(data["status"]["decision"], "R1_INCOMPLETE_REVIEW")
        self.assertEqual(data["status"]["recommendation"], "PROCEED_TO_R2_CROSS_EXAM")

    def test_first_line_review_incomplete_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            _write_lf(ex / "00-task.md", "# task\n")
            _write_lf(ex / "r1-agent-a.md", "[REVIEW-INCOMPLETE] 无法读取源码\nA-01\n")
            _write_lf(ex / "r1-agent-b.md", "盲审自证\nB-01\n")
            rc, data, _out, _err = _check_round(ex)
        self.assertEqual(data["status"]["decision"], "R1_INCOMPLETE_REVIEW")
        self.assertEqual(data["ledger"]["status"], "INCOMPLETE_R1")
        self.assertIn("r1-agent-a.md", data["ledger"]["incomplete_r1"])
        self.assertEqual(rc, 1)

    def test_blind_proof_within_preamble_recognized_by_ledger(self) -> None:
        preamble = "".join(f"Step {i}: progress log line\n" for i in range(1, 15))
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            _write_lf(ex / "00-task.md", "## 本次审查目标\nprotocol=v2\n")
            _write_lf(ex / "r1-agent-a.md", "A-01\n")
            _write_lf(ex / "r1-agent-b.md", preamble + "盲审自证：未读取对端目录。\nB-01\n")
            rc, data, _out, _err = _check_round(ex)
        self.assertEqual(data["ledger"]["incomplete_r1"], [])
        self.assertNotEqual(data["ledger"]["status"], "INCOMPLETE_R1")

    def test_blind_proof_beyond_window_not_recognized(self) -> None:
        preamble = "".join(f"Step {i}: progress log line\n" for i in range(1, 31))
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            _write_lf(ex / "00-task.md", "## 本次审查目标\nprotocol=v2\n")
            _write_lf(ex / "r1-agent-a.md", "A-01\n")
            _write_lf(ex / "r1-agent-b.md", preamble + "盲审自证：未读取对端目录。\nB-01\n")
            rc, data, _out, _err = _check_round(ex)
        self.assertEqual(data["ledger"]["incomplete_r1"], ["r1-agent-b.md"])
        self.assertEqual(data["ledger"]["status"], "INCOMPLETE_R1")

    def test_blind_proof_line15_not_incomplete_and_ledger_ok(self) -> None:
        preamble = "".join(f"Step {i}: progress log line\n" for i in range(1, 15))
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir(parents=True, exist_ok=True)
            _write_lf(ex / "00-task.md", "## 本次审查目标\nprotocol=v2\n")
            _write_lf(ex / "r1-agent-a.md", "A-01 high\nA-02 med\n")
            _write_lf(ex / "r1-agent-b.md", preamble + "盲审自证：未读取对端目录。\nB-01 high\nB2 med\n")
            digest = _anchor_digest("demo", "design", 2)
            anchor = f"[ID-ANCHOR] task=demo | stage=design | round=R2 | digest={digest}"
            _write_lf(ex / "r2-agent-a.md", (
                f"{anchor}\n"
                "| ID | 严重度 | 状态 |\n"
                "| --- | --- | --- |\n"
                "| A-01 | 高 | PENDING_B |\n"
                "| A-02 | 中 | FROZEN |\n"
                "| B-01 | 高 | FROZEN |\n"
                "| B2 | 中 | PENDING_B |\n"
            ))
            _write_lf(ex / "r2-agent-b.md", (
                f"{anchor}\n"
                "全面达成一致 (零剩余纷争)\n"
                "| 编号 | 表态枚举 | 独立依据 | 最终处置建议 |\n"
                "| --- | --- | --- | --- |\n"
                "| A-01 | 同意/认账 | 已核验 foo.py:12 链路 | 采纳 |\n"
                "| B2 | 同意 | 已核验 bar.py:34 边界 | 采纳 |\n"
            ))
            rc, data, _out, _err = _check_round(ex)
        self.assertNotEqual(data["status"]["decision"], "R1_INCOMPLETE_REVIEW")
        self.assertTrue(data["ledger"]["ok"])


class TestCheckRoundVerifyDir(unittest.TestCase):
    def test_verify_pass_verdict_both_ends_pass(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "verify-v1"
            ex.mkdir()
            _write_lf(ex / "00-task.md", "# task\n")
            _write_lf(ex / "r1-agent-a.md", "改后复验通过\n")
            _write_lf(ex / "r1-agent-b.md", "改后复验通过\n")
            rc, data, _out, _err = _check_round(ex)
        self.assertEqual(rc, 0)
        self.assertEqual(data["status"]["decision"], "VERIFY_PASS")
        self.assertEqual(data["status"]["recommendation"], "VERIFY_PASS")

    def test_explicit_bracket_p0_not_swallowed_by_historical_fixed_prose(self) -> None:
        report = (
            "改后复验通过（0 阻断，95/100）\n"
            "## 核心保护点\n"
            "- [P0] A-01 旧版已修复，本版回归\n"
        )
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "verify-v1"
            ex.mkdir()
            _write_lf(ex / "00-task.md", "# task\n")
            _write_lf(ex / "r1-agent-a.md", report)
            _write_lf(ex / "r1-agent-b.md", report)
            rc, data, _out, _err = _check_round(ex)
        verify_a = data["status"]["b_analysis"]["verify_a"]
        verify_b = data["status"]["b_analysis"]["verify_b"]
        self.assertEqual(verify_a["verdict"], "PENDING")
        self.assertEqual(verify_b["verdict"], "PENDING")
        self.assertIn("A-1", verify_a["p0_ids"])
        self.assertIn("A-1", verify_b["p0_ids"])
        self.assertNotEqual(data["status"]["decision"], "VERIFY_PASS")


class TestCheckRoundPendingPublish(unittest.TestCase):
    def _make_final_fixture(self, td: pathlib.Path, marker_line: str) -> tuple[pathlib.Path, pathlib.Path]:
        td = pathlib.Path(td)
        target = td / "target"
        target.mkdir()
        root = td / "root"
        ex = root / "2026-12-15-task"
        (ex / "verify-v1").mkdir(parents=True)
        _write_lf(ex / "00-task.md", (
            f"{marker_line}\n"
            f"- **目标项目绝对路径**：`{target}`\n"
        ))
        _write_lf(ex / "final-plan.md", "# final\n")
        _write_lf(ex / "verify-v1" / "final-plan.md", "改后复验通过\n")
        return root, ex

    def test_pending_publish_true_keeps_task_active_after_verify_final_plan(self) -> None:
        for marker in ("pending_publish=true", "待发布：是"):
            with self.subTest(marker=marker):
                with tempfile.TemporaryDirectory() as td:
                    root, ex = self._make_final_fixture(pathlib.Path(td), marker)
                    target = pathlib.Path(td) / "target"
                    rc, out, _err = _run_main(
                        ["check-round", "--find-active", str(target), "--root", str(root)]
                    )
                    data = json.loads(out) if out.strip() else None
                self.assertNotEqual(rc, 2)
                self.assertIsNotNone(data)
                self.assertTrue(data.get("status"))
                self.assertTrue(data.get("ledger"))
                self.assertEqual(pathlib.Path(data["status"]["exchange_dir"]).resolve(), ex.resolve())

    def test_cleared_pending_publish_excludes_task(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root, ex = self._make_final_fixture(pathlib.Path(td), "pending_publish=false")
            target = pathlib.Path(td) / "target"
            rc, out, _err = _run_main(
                ["check-round", "--find-active", str(target), "--root", str(root)]
            )
            data = json.loads(out) if out.strip() else None
        self.assertEqual(rc, 1)
        self.assertEqual(data["active_dirs"], [])

    def test_find_active_skips_underscore_reserved_dirs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            target = td / "target"
            target.mkdir()
            root = td / "root"
            reserved = root / "_project-memory"
            reserved.mkdir(parents=True)
            _write_lf(reserved / "00-task.md", f"- **目标项目绝对路径**：`{target}`\n")
            rc, out, _err = _run_main(
                ["check-round", "--find-active", str(target), "--root", str(root)]
            )
            data = json.loads(out) if out.strip() else None
        self.assertEqual(rc, 1)
        self.assertEqual(data["active_dirs"], [])


class TestFinalPlanSplitNoMisScan(unittest.TestCase):
    def test_2_2_publish_table_without_disposition_header_does_not_pollute_ledger(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            _build_ready_fixture(ex)
            _write_lf(ex / "final-plan.md", (
                "# final\n"
                "| 历史 ID | 归属终审编号 | 讨论状态(FROZEN) | 实际处置(采纳/驳回/暂缓/待拍板) | 双签或用户裁决依据 |\n"
                "| --- | --- | --- | --- | --- |\n"
                "| A-01 | F-01 | FROZEN | 采纳 | 双签 |\n"
                "| A-02 | F-01 | FROZEN | 采纳 | 双签 |\n"
                "| B-01 | F-02 | FROZEN | 采纳 | 双签 |\n"
                "| B2 | F-02 | FROZEN | 采纳 | 双签 |\n"
                "\n"
                "## 2.1 仓内改码与单测（WORKSPACE）\n"
                "\n"
                "## 2.2 仓外发布/迁移（PUBLISH）\n"
                "| 关联编号 | 写入范围 | 仓外目标路径（脱敏占位） | 动作摘要 | 前置条件 | 执行方式 |\n"
                "| --- | --- | --- | --- | --- | --- |\n"
                "| A-02 | PUBLISH | <EXCHANGE_ROOT>/global | 同步 | 仓内全绿 | 主窗确认 |\n"
            ))
            rc, data, _out, _err = _check_round(ex)
        self.assertEqual(rc, 0, data)
        self.assertEqual(data["ledger"]["status"], "OK")
        self.assertEqual(data["ledger"]["invalid_disposition_ids"] if "invalid_disposition_ids" in data["ledger"] else [], [])
        self.assertEqual(data["ledger"]["conflicting_dispositions"], [])


class TestPrefs(unittest.TestCase):
    def _prefs(self, td: pathlib.Path) -> pathlib.Path:
        return td / "red-blue-audit.user.json"

    def test_show_default_smart_when_absent(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            prefs = self._prefs(pathlib.Path(td))
            with mock.patch.object(st, "USER_PREFS_PATH", prefs):
                rc, out, _err = _run_main(["prefs", "show"])
                data = json.loads(out)
        self.assertEqual(rc, 0)
        self.assertFalse(data["file_exists"])
        self.assertEqual(data["effective"]["default_mode"], "smart")

    def test_show_legacy_modes_compatible(self) -> None:
        for legacy in ("ask", "auto", "semi", "manual", "single"):
            with self.subTest(mode=legacy):
                with tempfile.TemporaryDirectory() as td:
                    prefs = self._prefs(pathlib.Path(td))
                    _write_lf(prefs, json.dumps({"default_mode": legacy}))
                    with mock.patch.object(st, "USER_PREFS_PATH", prefs):
                        rc, out, _err = _run_main(["prefs", "show"])
                        data = json.loads(out)
                self.assertEqual(rc, 0)
                self.assertEqual(data["effective"]["default_mode"], legacy)

    def test_show_invalid_mode_falls_back_to_smart(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            prefs = self._prefs(pathlib.Path(td))
            _write_lf(prefs, json.dumps({"default_mode": "bogus"}))
            with mock.patch.object(st, "USER_PREFS_PATH", prefs):
                rc, out, _err = _run_main(["prefs", "show"])
                data = json.loads(out)
        self.assertEqual(rc, 0)
        self.assertEqual(data["effective"]["default_mode"], "smart")
        self.assertTrue(data["warnings"])

    def test_show_corrupt_returns_two(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            prefs = self._prefs(pathlib.Path(td))
            _write_lf(prefs, "{not valid json")
            with mock.patch.object(st, "USER_PREFS_PATH", prefs):
                rc, out, _err = _run_main(["prefs", "show"])
                data = json.loads(out)
        self.assertEqual(rc, 2)
        self.assertTrue(data["corrupt"])

    def test_set_valid_then_show(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            prefs = self._prefs(pathlib.Path(td))
            with mock.patch.object(st, "USER_PREFS_PATH", prefs):
                rc, out, _err = _run_main(["prefs", "set", "default_mode", "smart"])
                self.assertEqual(rc, 0, out)
                self.assertTrue(prefs.is_file())
                rc2, out2, _err2 = _run_main(["prefs", "show"])
                data = json.loads(out2)
        self.assertEqual(rc2, 0)
        self.assertEqual(data["effective"]["default_mode"], "smart")

    def test_set_unknown_key_returns_two(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            prefs = self._prefs(pathlib.Path(td))
            with mock.patch.object(st, "USER_PREFS_PATH", prefs):
                rc, _out, err = _run_main(["prefs", "set", "no_such_key", "x"])
        self.assertEqual(rc, 2)
        self.assertIn("Unknown prefs key", err)

    def test_set_invalid_value_returns_two(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            prefs = self._prefs(pathlib.Path(td))
            with mock.patch.object(st, "USER_PREFS_PATH", prefs):
                rc, _out, err = _run_main(["prefs", "set", "default_mode", "bogus"])
        self.assertEqual(rc, 2)
        self.assertIn("default_mode", err)

    def test_set_refuses_overwrite_corrupt_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            prefs = self._prefs(pathlib.Path(td))
            _write_lf(prefs, "{corrupt")
            with mock.patch.object(st, "USER_PREFS_PATH", prefs):
                rc, _out, err = _run_main(["prefs", "set", "default_mode", "smart"])
                self.assertEqual(rc, 2)
                self.assertIn("corrupt", err)
                self.assertEqual(prefs.read_text(encoding="utf-8"), "{corrupt")

    def test_reset_removes_only_prefs_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            prefs = self._prefs(pathlib.Path(td))
            _write_lf(prefs, json.dumps({"default_mode": "smart"}))
            with mock.patch.object(st, "USER_PREFS_PATH", prefs):
                rc, out, _err = _run_main(["prefs", "reset"])
                data = json.loads(out)
            self.assertEqual(rc, 0)
            self.assertTrue(data["removed"])
            self.assertFalse(prefs.exists())

    def test_probe_readonly_and_complete(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            prefs = self._prefs(pathlib.Path(td))
            with mock.patch.object(st, "USER_PREFS_PATH", prefs):
                rc, out, _err = _run_main(["prefs", "probe"])
                data = json.loads(out)
            self.assertEqual(rc, 0)
            self.assertFalse(prefs.exists(), "probe must stay strictly read-only")
            self.assertEqual(data["effective"]["default_mode"], "smart")
            self.assertIn("codex", data["cli_probe"])
            self.assertIn("claude", data["cli_probe"])
            self.assertIn("opencode", data["cli_probe"])
            self.assertTrue(data["mcp_probe_required_by_host"])
            self.assertIn(data["recommended_fallback"], ("cli", "manual"))
            self.assertIn("path", data["exchange_root"])

    def test_invalid_env_mode_falls_back_with_warning(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            prefs = self._prefs(pathlib.Path(td))
            with mock.patch.dict(os.environ, {"RED_BLUE_AUDIT_MODE": "bogus"}):
                with mock.patch.object(st, "USER_PREFS_PATH", prefs):
                    rc, out, _err = _run_main(["prefs", "show"])
                    data = json.loads(out)
                    rc2, out2, _err2 = _run_main(["prefs", "probe"])
                    data2 = json.loads(out2)
        self.assertEqual(rc, 0)
        self.assertEqual(data["effective"]["default_mode"], "smart")
        self.assertEqual(data["effective"]["default_mode_source"], "default")
        self.assertTrue(data["warnings"])
        self.assertIn("RED_BLUE_AUDIT_MODE", data["warnings"][0])
        self.assertEqual(rc2, 0)
        self.assertEqual(data2["effective"]["default_mode"], "smart")
        self.assertEqual(data2["effective"]["default_mode_source"], "default")
        self.assertTrue(data2["warnings"])
        self.assertIn("RED_BLUE_AUDIT_MODE", data2["warnings"][0])

    def test_set_role_pref_keys_valid_and_invalid(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            prefs = self._prefs(pathlib.Path(td))
            with mock.patch.object(st, "USER_PREFS_PATH", prefs):
                rc, out, _err = _run_main(["prefs", "set", "reviewer_b.tool", "codexBridge"])
                self.assertEqual(rc, 0, out)
                saved = json.loads(prefs.read_text(encoding="utf-8"))
                self.assertEqual(saved["reviewer_b"]["tool"], "codexBridge")
                rc2, _out2, err2 = _run_main(["prefs", "set", "reviewer_b.tool", "bogus"])
                self.assertEqual(rc2, 2)
                self.assertIn("reviewer_b.tool", err2)
                rc3, out3, _err3 = _run_main(["prefs", "set", "reviewer_b.r1_effort", "high"])
                self.assertEqual(rc3, 0, out3)
                saved2 = json.loads(prefs.read_text(encoding="utf-8"))
                self.assertEqual(saved2["reviewer_b"]["r1_effort"], "high")
                rc4, _out4, err4 = _run_main(["prefs", "set", "reviewer_b.r1_effort", "bogus"])
                self.assertEqual(rc4, 2)
                self.assertIn("effort", err4)
                for role_key in ("reviewer_a.tool", "reviewer_b.tool", "executor.tool"):
                    rc_dsh, out_dsh, _err_dsh = _run_main(["prefs", "set", role_key, "dshHeadlessBridge"])
                    self.assertEqual(rc_dsh, 0, out_dsh)
                saved3 = json.loads(prefs.read_text(encoding="utf-8"))
                self.assertEqual(saved3["reviewer_a"]["tool"], "dshHeadlessBridge")
                self.assertEqual(saved3["reviewer_b"]["tool"], "dshHeadlessBridge")
                self.assertEqual(saved3["executor"]["tool"], "dshHeadlessBridge")

    def test_executor_fallback_order_parse_set_show_clear_and_legacy(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            prefs = self._prefs(pathlib.Path(td))
            with mock.patch.object(st, "USER_PREFS_PATH", prefs):
                rc, out, err = _run_main(
                    ["prefs", "set", "executor.fallback_order",
                     "dshHeadlessBridge -> codexBridge, pause"]
                )
                self.assertEqual(rc, 0, out + err)
                saved = json.loads(prefs.read_text(encoding="utf-8"))
                self.assertEqual(
                    saved["executor"]["fallback_order"],
                    ["dshHeadlessBridge", "codexBridge", "pause"],
                )
                rc_show, out_show, _err_show = _run_main(["prefs", "show"])
                shown = json.loads(out_show)
                self.assertEqual(rc_show, 0)
                self.assertEqual(
                    shown["effective"]["executor"]["fallback_order"],
                    ["dshHeadlessBridge", "codexBridge", "pause"],
                )
                self.assertEqual(
                    shown["effective"]["executor"]["fallback_order_source"],
                    "user-pref:executor.fallback_order",
                )
                # JSON array input is accepted and normalized to a real list.
                rc_json, out_json, err_json = _run_main(
                    ["prefs", "set", "executor.fallback_order", '["codexBridge", "pause"]']
                )
                self.assertEqual(rc_json, 0, out_json + err_json)
                saved_json = json.loads(prefs.read_text(encoding="utf-8"))
                self.assertEqual(saved_json["executor"]["fallback_order"], ["codexBridge", "pause"])
                # Empty string clears back to the default downgrade chain.
                rc_clear, out_clear, err_clear = _run_main(
                    ["prefs", "set", "executor.fallback_order", ""]
                )
                self.assertEqual(rc_clear, 0, out_clear + err_clear)
                saved_cleared = json.loads(prefs.read_text(encoding="utf-8"))
                self.assertEqual(saved_cleared["executor"]["fallback_order"], [])
                rc_show2, out_show2, _err_show2 = _run_main(["prefs", "show"])
                shown2 = json.loads(out_show2)
                self.assertEqual(rc_show2, 0)
                self.assertEqual(shown2["effective"]["executor"]["fallback_order"], [])
                self.assertEqual(shown2["effective"]["executor"]["fallback_order_source"], "default")
                # Invalid members, duplicates and non-final pause are rejected.
                bad_values = [
                    "bogus",
                    "codexBridge -> bogus",
                    "codexBridge -> pause -> dshHeadlessBridge",
                    "pause -> codexBridge",
                    "codexBridge -> codexBridge",
                    "codexBridge ->",
                    "[not-valid-json",
                ]
                for bad in bad_values:
                    with self.subTest(bad=bad):
                        rc_bad, _out_bad, err_bad = _run_main(
                            ["prefs", "set", "executor.fallback_order", bad]
                        )
                        self.assertEqual(rc_bad, 2, bad)
                        self.assertIn("fallback_order", err_bad)
            # Legacy user.json without fallback_order stays fully compatible.
            legacy = pathlib.Path(td) / "legacy.json"
            _write_lf(legacy, json.dumps({"default_mode": "smart", "executor": {"tool": "codexBridge"}}))
            with mock.patch.object(st, "USER_PREFS_PATH", legacy):
                rc_legacy, out_legacy, _err_legacy = _run_main(["prefs", "show"])
                legacy_data = json.loads(out_legacy)
        self.assertEqual(rc_legacy, 0)
        self.assertEqual(legacy_data["effective"]["executor"]["fallback_order"], [])
        self.assertEqual(legacy_data["effective"]["executor"]["fallback_order_source"], "default")


class TestPrefsMemory(unittest.TestCase):
    def _setup(self, td: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path]:
        td = pathlib.Path(td)
        target = td / "project-a"
        target.mkdir()
        _write_lf(target / "keep.txt", "hello\n")
        root = td / "exchange-root"
        root.mkdir()
        return target, root

    def _set_points(
        self, target: pathlib.Path, root: pathlib.Path, *points: str
    ) -> tuple[int, dict | None, str, str]:
        argv = ["prefs", "memory", "set", "--target", str(target), "--root", str(root)]
        for point in points:
            argv.extend(["--point", point])
        rc, out, err = _run_main(argv)
        data = json.loads(out) if out.strip().startswith("{") else None
        return rc, data, out, err

    def test_set_show_clear_repo_external_and_json_clean(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            target, root = self._setup(td)
            before = sorted(p.relative_to(target).as_posix() for p in target.rglob("*"))
            points = ["保持十项硬红线与三终态", "保持 UTF-8 无 BOM 与严格 LF"]
            rc, data, out, err = self._set_points(target, root, *points)
            self.assertEqual(rc, 0, out + err)
            self.assertIsNotNone(data)
            mem_file = pathlib.Path(data["project_guardrails_file"])
            self.assertTrue(mem_file.is_file())
            self.assertEqual(mem_file.parent.name, "_project-memory")
            self.assertEqual(mem_file.parent.parent.resolve(), root.resolve())
            self.assertRegex(mem_file.stem, r"^[^/]*-[0-9a-f]{12}$")
            after = sorted(p.relative_to(target).as_posix() for p in target.rglob("*"))
            self.assertEqual(before, after, "project memory must not add files to the target repo")
            raw_text = mem_file.read_text(encoding="utf-8")
            saved = json.loads(raw_text)
            self.assertEqual(
                set(saved.keys()),
                {"schema_version", "project_id", "slug", "updated_at", "points"},
            )
            self.assertEqual(saved["points"], points)
            self.assertNotIn(str(target), raw_text)
            self.assertNotIn(str(root), raw_text)

            rc_show, out_show, _err_show = _run_main(
                ["prefs", "memory", "show", "--target", str(target), "--root", str(root)]
            )
            shown = json.loads(out_show)
            self.assertEqual(rc_show, 0)
            self.assertEqual(shown["project_guardrails"], points)
            self.assertEqual(shown["project_guardrails_file"], str(mem_file))
            self.assertEqual(shown["warnings"], [])

            rc_clear, out_clear, _err_clear = _run_main(
                ["prefs", "memory", "clear", "--target", str(target), "--root", str(root)]
            )
            cleared = json.loads(out_clear)
            self.assertEqual(rc_clear, 0)
            self.assertTrue(cleared["removed"])
            self.assertFalse(mem_file.exists())
            rc_show2, out_show2, _err_show2 = _run_main(
                ["prefs", "memory", "show", "--target", str(target), "--root", str(root)]
            )
            shown2 = json.loads(out_show2)
            self.assertEqual(rc_show2, 0)
            self.assertEqual(shown2["project_guardrails"], [])
            self.assertIsNone(shown2["project_guardrails_file"])

    def test_init_info_both_branches_load_project_guardrails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            target, root = self._setup(td)
            points = ["保护点一", "保护点二"]
            rc, data, out, err = self._set_points(target, root, *points)
            self.assertEqual(rc, 0, out + err)
            mem_file = data["project_guardrails_file"]

            rc_non, out_non, err_non = _run_main(
                ["init-info", "--target", str(target), "--project", "proj", "--task", "task",
                 "--memory-root", str(root)]
            )
            self.assertEqual(rc_non, 0, out_non + err_non)
            non_data = json.loads(out_non)
            self.assertEqual(non_data["project_guardrails"], points)
            self.assertEqual(non_data["project_guardrails_file"], mem_file)

            wdir = td / "wdir"
            env = {**os.environ, st.ENV_EXCHANGE_ROOT: str(root)}
            with mock.patch.dict(os.environ, env, clear=True):
                rc_wd, out_wd, err_wd = _run_main(
                    ["init-info", "--target", str(target), "--project", "proj", "--task", "task",
                     "--write-dir", str(wdir)]
                )
            self.assertEqual(rc_wd, 0, out_wd + err_wd)
            wd_data = json.loads(out_wd)
            self.assertEqual(wd_data["project_guardrails"], points)
            self.assertEqual(wd_data["project_guardrails_file"], mem_file)

    def test_same_name_different_dirs_do_not_collide(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            root = td / "root"
            root.mkdir()
            target_a = td / "repo-a" / "app"
            target_b = td / "repo-b" / "app"
            target_a.mkdir(parents=True)
            target_b.mkdir(parents=True)
            rc_a, data_a, _out_a, err_a = self._set_points(target_a, root, "A 项目保护点")
            rc_b, data_b, _out_b, err_b = self._set_points(target_b, root, "B 项目保护点")
            self.assertEqual(rc_a, 0, err_a)
            self.assertEqual(rc_b, 0, err_b)
            self.assertNotEqual(data_a["project_guardrails_file"], data_b["project_guardrails_file"])
            rc_sa, out_sa, _err_sa = _run_main(
                ["prefs", "memory", "show", "--target", str(target_a), "--root", str(root)]
            )
            rc_sb, out_sb, _err_sb = _run_main(
                ["prefs", "memory", "show", "--target", str(target_b), "--root", str(root)]
            )
            shown_a = json.loads(out_sa)
            shown_b = json.loads(out_sb)
        self.assertEqual(rc_sa, 0)
        self.assertEqual(rc_sb, 0)
        self.assertEqual(shown_a["project_guardrails"], ["A 项目保护点"])
        self.assertEqual(shown_b["project_guardrails"], ["B 项目保护点"])

    def test_memory_validation_rejects_bad_points_and_normalizes_newlines(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            target, root = self._setup(td)
            bad_points = [
                "[USER-APPROVED] 越权令牌",
                "[RE-SIGNED] 令牌",
                "[USER-REVOKED] 令牌",
                "[DISPUTE] 令牌",
                "[ID-ANCHOR] task=x",
                "protocol=v2 元数据",
                "X:\\workspace\\secret.txt",
                "tester" + "@" + "corp-mail.invalid",
                "a" * 161,
            ]
            for bad in bad_points:
                with self.subTest(bad=bad[:30]):
                    rc, _out, err = _run_main(
                        ["prefs", "memory", "set", "--target", str(target),
                         "--root", str(root), "--point", bad]
                    )
                    self.assertEqual(rc, 2, err)
            rc_many, _out_many, err_many = _run_main(
                ["prefs", "memory", "set", "--target", str(target), "--root", str(root)]
                + [arg for i in range(9) for arg in ("--point", f"保护点{i}")]
            )
            self.assertEqual(rc_many, 2, err_many)

            rc_ok, data_ok, out_ok, err_ok = self._set_points(
                target, root, "第一行\n第二行  \t 说明", "示例联系 owner@example.org"
            )
            self.assertEqual(rc_ok, 0, out_ok + err_ok)
            self.assertEqual(data_ok["project_guardrails"], ["第一行 第二行 说明", "示例联系 owner@example.org"])

    def test_corrupt_memory_read_returns_empty_with_warning(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            target, root = self._setup(td)
            rc, data, out, err = self._set_points(target, root, "保护点")
            self.assertEqual(rc, 0, out + err)
            mem_file = pathlib.Path(data["project_guardrails_file"])
            _write_lf(mem_file, "{corrupt json")
            rc_show, out_show, _err_show = _run_main(
                ["prefs", "memory", "show", "--target", str(target), "--root", str(root)]
            )
            shown = json.loads(out_show)
            self.assertEqual(rc_show, 0)
            self.assertEqual(shown["project_guardrails"], [])
            self.assertIsNone(shown["project_guardrails_file"])
            self.assertTrue(shown["warnings"])
            self.assertTrue(shown["corrupt"])
            rc_init, out_init, err_init = _run_main(
                ["init-info", "--target", str(target), "--project", "proj", "--task", "task",
                 "--memory-root", str(root)]
            )
            self.assertEqual(rc_init, 0, out_init + err_init)
            init_data = json.loads(out_init)
            self.assertEqual(init_data["project_guardrails"], [])
            self.assertIsNone(init_data["project_guardrails_file"])
            self.assertTrue(init_data["project_guardrails_warnings"])

    def test_guard_rejects_memory_root_inside_target_or_git_root(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            target, _root = self._setup(td)
            rc, _out, err = _run_main(
                ["prefs", "memory", "set", "--target", str(target), "--root", str(target),
                 "--point", "保护点"]
            )
            self.assertEqual(rc, 2)
            self.assertIn("outside the target", err)
            self.assertFalse((target / "_project-memory").exists())

        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            repo = td / "repo"
            repo.mkdir()
            try:
                proc = subprocess.run(
                    ["git", "init", "-q", str(repo)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
            except OSError:
                self.skipTest("git not available")
            if proc.returncode != 0:
                self.skipTest("git init unavailable in this environment")
            target = repo / "subproject"
            target.mkdir()
            root = repo / "exchange-root"
            root.mkdir()
            rc2, _out2, err2 = _run_main(
                ["prefs", "memory", "set", "--target", str(target), "--root", str(root),
                 "--point", "保护点"]
            )
            self.assertEqual(rc2, 2)
            self.assertIn("git root", err2)
            self.assertFalse((root / "_project-memory").exists())

    def test_prefs_reset_never_deletes_project_memory(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            target, root = self._setup(td)
            prefs = td / "red-blue-audit.user.json"
            _write_lf(prefs, json.dumps({"default_mode": "smart"}))
            rc, data, out, err = self._set_points(target, root, "保护点")
            self.assertEqual(rc, 0, out + err)
            mem_file = pathlib.Path(data["project_guardrails_file"])
            with mock.patch.object(st, "USER_PREFS_PATH", prefs):
                rc_reset, out_reset, err_reset = _run_main(["prefs", "reset"])
                self.assertEqual(rc_reset, 0, out_reset + err_reset)
                self.assertFalse(prefs.exists())
                self.assertTrue(mem_file.is_file(), "prefs reset must not delete project memory")

    def test_memory_set_from_stdin_json_and_lines(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            target, root = self._setup(td)
            with mock.patch.object(sys, "stdin", io.StringIO('["保护点甲", "保护点乙"]\n')):
                rc, out, err = _run_main(
                    ["prefs", "memory", "set", "--target", str(target), "--root", str(root),
                     "--from-stdin"]
                )
            data = json.loads(out)
            self.assertEqual(rc, 0, out + err)
            self.assertEqual(data["project_guardrails"], ["保护点甲", "保护点乙"])
            with mock.patch.object(sys, "stdin", io.StringIO("保护点丙\n\n保护点丁\n")):
                rc2, out2, err2 = _run_main(
                    ["prefs", "memory", "set", "--target", str(target), "--root", str(root),
                     "--from-stdin"]
                )
            data2 = json.loads(out2)
            self.assertEqual(rc2, 0, out2 + err2)
            self.assertEqual(data2["project_guardrails"], ["保护点丙", "保护点丁"])


class TestRemovedSubcommands(unittest.TestCase):
    def test_legacy_subcommands_rejected_by_argparse(self) -> None:
        for legacy in ("resolve-root", "slug", "baseline", "status", "ledger-check"):
            with self.subTest(cmd=legacy):
                rc, _out, err = _run_main([legacy, "--help"])
                self.assertEqual(rc, 2)
                self.assertIn("invalid choice", err)


if __name__ == "__main__":
    unittest.main()
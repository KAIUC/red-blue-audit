"""Zero-dependency unit tests for scripts/audit_state.py."""

from __future__ import annotations

import atexit
import contextlib
import errno
import io
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time
import tracemalloc
import unittest
from unittest import mock

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import audit_state as st  # noqa: E402


def _write_lf(path: pathlib.Path, text: str) -> None:
    """Python 3.9-compatible LF write (Path.write_text's newline kwarg needs 3.10+)."""
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


_GIT_TEMPLATE_DIR: pathlib.Path | None = None


def _clone_empty_git_repo(dest: pathlib.Path) -> None:
    """Create a fresh isolated Git repo by copying a once-initialized template (saves repeated git init/config forks)."""
    global _GIT_TEMPLATE_DIR
    if _GIT_TEMPLATE_DIR is None or not (_GIT_TEMPLATE_DIR / ".git").is_dir():
        tmp = pathlib.Path(tempfile.mkdtemp(prefix="rba_git_tpl_"))
        atexit.register(shutil.rmtree, tmp, True)
        p = subprocess.run(["git", "-C", str(tmp), "init", "-q"], capture_output=True, text=True, check=False)
        if p.returncode != 0:
            raise AssertionError(f"git init template failed: {p.stderr}")
        cfg_path = tmp / ".git" / "config"
        with cfg_path.open("a", encoding="utf-8", newline="\n") as fh:
            fh.write("\n[user]\n\tname = Test User\n\temail = test@example.org\n")
        _GIT_TEMPLATE_DIR = tmp
    shutil.copytree(_GIT_TEMPLATE_DIR, dest)


class TestSlugAndRootResolution(unittest.TestCase):
    def test_sanitize_slug_windows_edge_cases(self) -> None:
        self.assertEqual(st.sanitize_slug("my proj: v1.2."), "my-proj-v1.2")
        self.assertEqual(st.sanitize_slug("CON"), "CON-x")
        # F-18: -x goes right after the reserved stem, extension kept intact
        self.assertEqual(st.sanitize_slug("nul.txt"), "nul-x.txt")
        # V1-12③: verify the -x insertion against the project's own reservation
        # table (the pathlib reserved-name API is deprecated on 3.13+/3.14+).
        stem = st.sanitize_slug("nul.txt").split(".", 1)[0].upper()
        self.assertNotIn(stem, st.WINDOWS_RESERVED_NAMES)
        # idempotent: re-sanitizing the result is a no-op
        once = st.sanitize_slug("nul.txt")
        self.assertEqual(st.sanitize_slug(once), once)
        self.assertEqual(st.sanitize_slug("   ???   ", fallback="task"), "task")
        self.assertLessEqual(len(st.sanitize_slug("a" * 40)), 24)

    def test_resolve_exchange_root_env_override_and_fallback(self) -> None:
        old = os.environ.get(st.ENV_EXCHANGE_ROOT)
        try:
            with tempfile.TemporaryDirectory() as td:
                os.environ[st.ENV_EXCHANGE_ROOT] = td
                root, src, warns = st.resolve_exchange_root()
                self.assertEqual(root, pathlib.Path(td))
                self.assertEqual(src, f"env:{st.ENV_EXCHANGE_ROOT}")
                self.assertEqual(warns, [])

                # Point env to an unwritable file (not a dir) to verify graceful fallback
                blocker = pathlib.Path(td) / "not_a_dir"
                blocker.write_text("x", encoding="utf-8")
                os.environ[st.ENV_EXCHANGE_ROOT] = str(blocker)
                _, src2, warns2 = st.resolve_exchange_root(target=pathlib.Path(td))
                self.assertNotEqual(src2, f"env:{st.ENV_EXCHANGE_ROOT}")
                self.assertTrue(warns2)
        finally:
            if old is None:
                os.environ.pop(st.ENV_EXCHANGE_ROOT, None)
            else:
                os.environ[st.ENV_EXCHANGE_ROOT] = old

    def test_resolve_exchange_root_user_pref_priority_and_guards(self) -> None:
        old = os.environ.get(st.ENV_EXCHANGE_ROOT)
        os.environ.pop(st.ENV_EXCHANGE_ROOT, None)
        try:
            with tempfile.TemporaryDirectory() as td:
                tdp = pathlib.Path(td)
                target_dir = tdp / "target_proj"
                target_dir.mkdir()
                pref_root = tdp / "pref_exchange"
                pref_root.mkdir()
                env_root = tdp / "env_exchange"
                env_root.mkdir()
                prefs_file = tdp / "red-blue-audit.user.json"

                # 1) user.json overrides default root when RED_BLUE_AUDIT_ROOT is unset
                _write_lf(prefs_file, json.dumps({"exchange_root": str(pref_root)}))
                with mock.patch.object(st, "USER_PREFS_PATH", prefs_file):
                    root, src, warns = st.resolve_exchange_root(target=target_dir)
                self.assertEqual(root, pref_root)
                self.assertEqual(src, "user-pref:exchange_root")
                self.assertEqual(warns, [])

                # 2) RED_BLUE_AUDIT_ROOT has higher priority than user.json
                os.environ[st.ENV_EXCHANGE_ROOT] = str(env_root)
                with mock.patch.object(st, "USER_PREFS_PATH", prefs_file):
                    root2, src2, warns2 = st.resolve_exchange_root(target=target_dir)
                self.assertEqual(root2, env_root)
                self.assertEqual(src2, f"env:{st.ENV_EXCHANGE_ROOT}")
                self.assertEqual(warns2, [])
                os.environ.pop(st.ENV_EXCHANGE_ROOT, None)

                # 3) In-repo user.json exchange_root is blocked and falls back with warning
                in_repo = target_dir / "nested_exchange"
                in_repo.mkdir()
                _write_lf(prefs_file, json.dumps({"exchange_root": str(in_repo)}))
                with mock.patch.object(st, "USER_PREFS_PATH", prefs_file):
                    root3, src3, warns3 = st.resolve_exchange_root(target=target_dir)
                self.assertNotEqual(src3, "user-pref:exchange_root")
                self.assertNotEqual(root3.resolve(), in_repo.resolve())
                self.assertTrue(warns3)

                # 4) Corrupted JSON safely falls back with warning
                _write_lf(prefs_file, "{not-valid-json")
                with mock.patch.object(st, "USER_PREFS_PATH", prefs_file):
                    _root4, src4, warns4 = st.resolve_exchange_root(target=target_dir)
                self.assertNotEqual(src4, "user-pref:exchange_root")
                self.assertTrue(warns4)
        finally:
            if old is None:
                os.environ.pop(st.ENV_EXCHANGE_ROOT, None)
            else:
                os.environ[st.ENV_EXCHANGE_ROOT] = old


class TestBaselineAndDrift(unittest.TestCase):
    def test_non_git_sha256_baseline_and_drift_detection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj = pathlib.Path(td) / "proj"
            proj.mkdir()
            f1 = proj / "a.py"
            f1.write_text("print(1)\n", encoding="utf-8")

            saved = st.compute_baseline(proj)
            self.assertEqual(saved["mode"], "non-git")
            self.assertEqual(saved["file_count"], 1)

            task_md = pathlib.Path(td) / "00-task.md"
            task_md.write_text(
                f"# Task\n{st.BASELINE_BEGIN}\n```json\n{json.dumps(saved)}\n```\n{st.BASELINE_END}\n",
                encoding="utf-8",
            )
            loaded = st.load_saved_baseline(task_md)
            self.assertEqual(st.diff_baselines(loaded, st.compute_baseline(proj)), [])

            # Modify & add file -> drift detected
            f1.write_text("print(2)\n", encoding="utf-8")
            (proj / "b.py").write_text("print(3)\n", encoding="utf-8")
            drifts = st.diff_baselines(loaded, st.compute_baseline(proj))
            self.assertIn("MODIFIED: a.py", drifts)
            self.assertIn("ADDED: b.py", drifts)

    def test_git_porcelain_leading_space_and_rename_dirty_sha256(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = pathlib.Path(td) / "repo"
            _clone_empty_git_repo(repo)

            def _run_git(*args: str) -> None:
                p = subprocess.run(
                    ["git", "-C", str(repo), *args],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(p.returncode, 0, f"git {args} failed: {p.stderr}")

            _write_lf(repo / "SKILL.md", "v1\n")
            _write_lf(repo / "old.txt", "old\n")
            _run_git("add", "SKILL.md", "old.txt")
            _run_git("commit", "-q", "-m", "init")

            # Unstaged modify produces leading-space line " M SKILL.md" as first porcelain line
            _write_lf(repo / "SKILL.md", "v2\n")
            base1 = st.compute_baseline(repo)
            self.assertEqual(base1["mode"], "git")
            self.assertIn(" M SKILL.md", base1["status_porcelain"])
            self.assertIn("SKILL.md", base1["dirty_sha256"])
            self.assertNotIn("KILL.md", base1["dirty_sha256"])

            # Staged rename produces "R  old.txt -> new.txt"
            _run_git("mv", "old.txt", "new.txt")
            base2 = st.compute_baseline(repo)
            self.assertTrue(any("old.txt -> new.txt" in ln for ln in base2["status_porcelain"]))
            self.assertIn("new.txt", base2["dirty_sha256"])

            # Further edit to SKILL.md must be detected as dirty hash drift
            _write_lf(repo / "SKILL.md", "v3\n")
            drifts = st.diff_baselines(base2, st.compute_baseline(repo))
            self.assertTrue(any("dirty file hashes" in d for d in drifts))


class TestExchangeStatusAndLedger(unittest.TestCase):
    def test_r1_vs_r2_status_and_overwrite_guards(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "2026-12-11-demo-audit"
            ex.mkdir()
            (ex / "00-task.md").write_text("- **目标项目绝对路径**：`C:\\demo\\proj`\n", encoding="utf-8")
            (ex / "r1-agent-a.md").write_text("A-01 high\nA-02 med\n", encoding="utf-8")
            (ex / "r1-agent-b.md").write_text(
                "盲审自证：未读取对端目录。\nB-01 high\nB2 med\n",
                encoding="utf-8",
            )

            s1 = st.inspect_exchange_status(ex)
            self.assertEqual(s1["k"], 1)
            self.assertTrue(s1["overwrite_guards"]["current_b_exists"])
            self.assertTrue(s1["b_analysis"]["has_blind_proof"])
            self.assertEqual(s1["recommendation"], "PROCEED_TO_R2_CROSS_EXAM")

            # F-02/F-09: structured A pending manifest + identity anchor + complete 4-col B sign-off table
            anc_r2 = f"[ID-ANCHOR] task=demo | stage=design | round=R2 | digest={st.compute_anchor_digest('demo', 'design', 2)}"
            (ex / "r2-agent-a.md").write_text(
                f"{anc_r2}\n"
                "| ID | 严重度 | 状态 |\n"
                "| --- | --- | --- |\n"
                "| A-01 | 高 | PENDING_B |\n"
                "| A-02 | 中 | FROZEN |\n"
                "| B-01 | 高 | FROZEN |\n"
                "| B2 | 中 | PENDING_B |\n",
                encoding="utf-8",
            )
            (ex / "r2-agent-b.md").write_text(
                f"{anc_r2}\n"
                "全面达成一致 (零剩余纷争)\n"
                "| 编号 | 表态枚举 | 独立依据 | 最终处置建议 |\n"
                "| --- | --- | --- | --- |\n"
                "| A-01 | 同意/认账 | 已核验 foo.py:12 链路 | 采纳 |\n"
                "| B2 | 同意 | 已核验 bar.py:34 边界 | 采纳 |\n",
                encoding="utf-8",
            )
            s2 = st.inspect_exchange_status(ex)
            self.assertEqual(s2["k"], 2)
            self.assertEqual(s2["recommendation"], "BRANCH_B_READY_FOR_FINAL_PLAN")
            self.assertEqual(s2["decision"], "READY_FOR_FINAL")
            self.assertTrue(s2["b_analysis"]["structured_signoff"]["ok"])

            # Ledger check passes when all IDs covered
            led_ok = st.check_ledger(ex)
            self.assertTrue(led_ok["ok"])
            self.assertEqual(led_ok["missing_a_ids"], [])
            self.assertEqual(led_ok["missing_b_ids"], [])

            # Silent drop detected when A-02 disappears from downstream
            (ex / "r2-agent-a.md").write_text("A-01 B-01 B2\n", encoding="utf-8")
            led_drop = st.check_ledger(ex)
            self.assertFalse(led_drop["ok"])
            self.assertEqual(led_drop["missing_a_ids"], ["A-02"])

    def test_ledger_check_boundary_no_substring_false_match(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex_ledger"
            ex.mkdir()
            (ex / "r1-agent-a.md").write_text("A-1 first\nA-10 tenth\n", encoding="utf-8")
            (ex / "r1-agent-b.md").write_text("B1 first\nB10 tenth\n", encoding="utf-8")

            # Downstream mentions only A-10 and B10 -> must NOT falsely match A-1 or B1
            (ex / "r2-agent-a.md").write_text("A-10 resolved\nB10 resolved\n", encoding="utf-8")
            res1 = st.check_ledger(ex)
            self.assertFalse(res1["ok"])
            self.assertEqual(res1["missing_a_ids"], ["A-1"])
            self.assertEqual(res1["missing_b_ids"], ["B1"])

            # Symmetric normalization: A-01 matches A-1 and B-01 matches B1
            (ex / "r2-agent-a.md").write_text("A-01 A-10 B-01 B-10\n", encoding="utf-8")
            res2 = st.check_ledger(ex)
            self.assertTrue(res2["ok"])
            self.assertEqual(res2["missing_a_ids"], [])
            self.assertEqual(res2["missing_b_ids"], [])

    def test_anomaly_when_b_exceeds_a_and_dispute_body_detection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            (ex / "00-task.md").write_text("# task\n", encoding="utf-8")
            (ex / "r1-agent-a.md").write_text("A-01\n", encoding="utf-8")
            (ex / "r2-agent-b.md").write_text(
                "全面达成一致（零剩余纷争）\n- A-01: 源码反驳：仍有 bug\n",
                encoding="utf-8",
            )
            s = st.inspect_exchange_status(ex)
            self.assertEqual(s["k"], 2)
            self.assertTrue(s["anomalies"])
            # F-03④: anomalies present -> RESOLVE_ANOMALIES_FIRST blocks finalization
            # (body also contains 源码反驳, so BRANCH_B must never be recommended)
            self.assertEqual(s["recommendation"], "RESOLVE_ANOMALIES_FIRST")

    def test_find_active_exchange_dir_matches_target_across_workspaces(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td) / "exchange_root"
            root.mkdir()
            target = pathlib.Path(td) / "my_target"
            target.mkdir()

            d1 = root / "2026-12-10-other"
            d1.mkdir()
            (d1 / "00-task.md").write_text(f"- **目标项目绝对路径**：`{target}`\n", encoding="utf-8")
            (d1 / "final-plan.md").write_text("# done\n", encoding="utf-8")

            d2 = root / "2026-12-11-active"
            d2.mkdir()
            (d2 / "00-task.md").write_text(f"- **目标项目绝对路径**：`{target}`\n", encoding="utf-8")

            found = st.find_active_exchange_dirs(root, target)
            self.assertEqual(found, [d2])

    def test_find_active_recovers_verify_subdir_when_outer_finalized(self) -> None:
        # F-14: outer dir has final-plan.md (closed) but verify-v1/ is still active
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td) / "exchange_root"
            root.mkdir()
            target = pathlib.Path(td) / "my_target"
            target.mkdir()
            outer = root / "2026-12-12-done"
            outer.mkdir()
            (outer / "00-task.md").write_text(f"- **目标项目绝对路径**：`{target}`\n", encoding="utf-8")
            (outer / "final-plan.md").write_text("# done\n", encoding="utf-8")
            v1 = outer / "verify-v1"
            v1.mkdir()
            (v1 / "00-task.md").write_text(f"- **目标项目绝对路径**：`{target}`\n", encoding="utf-8")
            found = st.find_active_exchange_dirs(root, target)
            self.assertEqual(found, [v1])

    def test_find_active_multiple_verify_rounds_and_no_backticks(self) -> None:
        # F-14: verify-v1 / verify-v2 coexist; task file written without backticks
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td) / "exchange_root"
            root.mkdir()
            target = pathlib.Path(td) / "my_target"
            target.mkdir()
            outer = root / "2026-12-12-done"
            outer.mkdir()
            (outer / "final-plan.md").write_text("# done\n", encoding="utf-8")
            v1 = outer / "verify-v1"
            v1.mkdir()
            (v1 / "00-task.md").write_text(f"- **目标项目绝对路径**：`{target}`\n", encoding="utf-8")
            v2 = outer / "verify-v2"
            v2.mkdir()
            (v2 / "00-task.md").write_text(f"- **目标项目绝对路径**：{target}\n", encoding="utf-8")
            found = st.find_active_exchange_dirs(root, target)
            self.assertEqual(set(found), {v1, v2})

            # non-verify sibling dirs are never scanned as re-verification rounds
            stray = outer / "verify-v0"
            stray.mkdir()
            (stray / "00-task.md").write_text(f"- **目标项目绝对路径**：`{target}`\n", encoding="utf-8")
            found2 = st.find_active_exchange_dirs(root, target)
            self.assertEqual(set(found2), {v1, v2})


class TestSignOffAndAnomalyGating(unittest.TestCase):
    """F-03: exact sign-off matching, dispute detection, anomaly blocking."""

    def _setup_rounds(self, ex: pathlib.Path) -> None:
        (ex / "00-task.md").write_text("# task\n", encoding="utf-8")
        (ex / "r1-agent-a.md").write_text("A-01\n", encoding="utf-8")
        (ex / "r1-agent-b.md").write_text("盲审自证\nB-01\n", encoding="utf-8")
        (ex / "r2-agent-a.md").write_text("A-01 B-01\n", encoding="utf-8")

    def test_negated_sign_off_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            self._setup_rounds(ex)
            (ex / "r2-agent-b.md").write_text(
                "尚未全面达成一致\n- A-01: 同意\n", encoding="utf-8")
            s = st.inspect_exchange_status(ex)
            self.assertFalse(s["b_analysis"]["consensus_header_matched"])
            self.assertEqual(s["recommendation"], "BRANCH_A_CONTINUE_NEXT_ROUND")

    def _setup_structured_r2(self, ex: pathlib.Path) -> str:
        anc = f"[ID-ANCHOR] task=demo | stage=design | round=R2 | digest={st.compute_anchor_digest('demo', 'design', 2)}"
        (ex / "00-task.md").write_text("# task\n- **任务标识（Slug）**：`demo`\n", encoding="utf-8")
        (ex / "r1-agent-a.md").write_text("A-01\n", encoding="utf-8")
        (ex / "r1-agent-b.md").write_text("盲审自证\nB-01\n", encoding="utf-8")
        (ex / "r2-agent-a.md").write_text(f"{anc}\nA-01 高 PENDING_B\nB-01 中 FROZEN\n", encoding="utf-8")
        return anc

    def test_markdown_decorated_sign_off_accepted(self) -> None:
        # F-03①: bold / heading / quote / bullet decorations stripped before exact match
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            anc = self._setup_structured_r2(ex)
            (ex / "r2-agent-b.md").write_text(
                f"{anc}\n"
                "## **全面达成一致（零剩余纷争）**\n"
                "| 编号 | 表态枚举 | 独立依据 | 最终处置建议 |\n"
                "| --- | --- | --- | --- |\n"
                "| A-01 | 同意/认账 | 已核验 foo.py:1 链路 | 采纳 |\n",
                encoding="utf-8",
            )
            s = st.inspect_exchange_status(ex)
            self.assertTrue(s["b_analysis"]["consensus_header_matched"])
            self.assertEqual(s["recommendation"], "BRANCH_B_READY_FOR_FINAL_PLAN")

    def test_structured_table_enums_explicit_dispute_and_prose_block(self) -> None:
        # Deterministic sole authority: 4-col table enums + explicit [DISPUTE] marker; prose-only rejected.
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            anc = self._setup_structured_r2(ex)
            hdr = (
                "| 编号 | 表态枚举 | 独立依据 | 最终处置建议 |\n"
                "| --- | --- | --- | --- |\n"
            )
            cases = (
                ("table_rebuttal", f"{hdr}| A-01 | 反驳 | foo.py:1 仍有问题 | 采纳 |\n", True, False),
                ("table_compromise", f"{hdr}| A-01 | 折中 | foo.py:1 改用方案 B | 采纳 |\n", True, False),
                ("table_unfreeze", f"{hdr}| A-01 | 解冻 | foo.py:1 合并丢失约束 | 采纳 |\n", True, False),
                ("explicit_token", f"{hdr}| A-01 | 同意 | foo.py:1 已核验 | 采纳 |\n[DISPUTE] A-01 需再议\n", True, True),
                ("prose_without_table", "- A-01: 同意/认账（已核验 foo.py:2）\n", True, False),
                ("valid_4col_agree", f"{hdr}| A-01 | 同意/认账 | foo.py:2 已核验 | 采纳 |\n", False, False),
            )
            for label, body, expect_block, expect_signal in cases:
                with self.subTest(case=label):
                    (ex / "r2-agent-b.md").write_text(
                        f"{anc}\n全面达成一致（零剩余纷争）\n{body}", encoding="utf-8")
                    s = st.inspect_exchange_status(ex)
                    if expect_signal:
                        self.assertTrue(s["b_analysis"]["body_dispute_signal_lines"], label)
                    else:
                        self.assertEqual(s["b_analysis"]["body_dispute_signal_lines"], [], label)
                    if expect_block:
                        self.assertEqual(s["recommendation"], "BRANCH_A_CONTINUE_NEXT_ROUND", label)
                    else:
                        self.assertEqual(s["recommendation"], "BRANCH_B_READY_FOR_FINAL_PLAN", label)

    def test_prose_citations_not_regex_blocked_explicit_token_blocks(self) -> None:
        # Plain Chinese prose (rule quotes / retraction / double negative) never triggers NLP regex;
        # explicit [DISPUTE] marker deterministically blocks with exact line number.
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            anc = self._setup_structured_r2(ex)
            (ex / "r2-agent-b.md").write_text(
                f"{anc}\n"
                "全面达成一致（零剩余纷争）\n"
                "> 规则说明：仅结构化签收表与显式标记生效，普通讨论（如并非不存在分歧/源码反驳）不误拦截\n"
                "| 编号 | 表态枚举 | 独立依据 | 最终处置建议 |\n"
                "| --- | --- | --- | --- |\n"
                "| A-01 | 同意 | foo.py:3 已核实 | 采纳 |\n"
                "[DISPUTE] A-01 存在未解决冲突\n",
                encoding="utf-8",
            )
            s = st.inspect_exchange_status(ex)
            self.assertEqual(s["b_analysis"]["body_dispute_signal_lines"], [7])
            self.assertEqual(s["recommendation"], "BRANCH_A_CONTINUE_NEXT_ROUND")

    def test_pure_heading_body_blocks_final(self) -> None:
        # F-03③: sign-off + headings/dividers only -> no substantive body
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            self._setup_rounds(ex)
            (ex / "r2-agent-b.md").write_text(
                "全面达成一致（零剩余纷争）\n## 结论\n---\n", encoding="utf-8")
            s = st.inspect_exchange_status(ex)
            self.assertFalse(s["b_analysis"]["has_substantive_body"])
            self.assertEqual(s["recommendation"], "BRANCH_A_CONTINUE_NEXT_ROUND")

    def test_new_unfrozen_b_id_blocks_final(self) -> None:
        # F-03③: B body introduces B-09 absent from all A history
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            self._setup_rounds(ex)
            (ex / "r2-agent-b.md").write_text(
                "全面达成一致（零剩余纷争）\n- A-01: 同意\n- B-09: 新增未冻结问题\n",
                encoding="utf-8",
            )
            s = st.inspect_exchange_status(ex)
            self.assertEqual(s["b_analysis"]["new_unfrozen_b_ids"], ["B-9"])
            self.assertEqual(s["recommendation"], "BRANCH_A_CONTINUE_NEXT_ROUND")

    def test_missing_round_and_empty_report_anomalies(self) -> None:
        # F-03④: R1 absent while R2 exists -> anomaly; empty report -> anomaly
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            (ex / "00-task.md").write_text("# task\n", encoding="utf-8")
            (ex / "r2-agent-a.md").write_text("A-01\n", encoding="utf-8")
            (ex / "r2-agent-b.md").write_text("盲审自证\nB-01\n", encoding="utf-8")
            s = st.inspect_exchange_status(ex)
            self.assertTrue(any("R1 missing" in a for a in s["anomalies"]), s["anomalies"])
            self.assertEqual(s["recommendation"], "RESOLVE_ANOMALIES_FIRST")

            ex2 = pathlib.Path(td) / "ex2"
            ex2.mkdir()
            (ex2 / "00-task.md").write_text("# task\n", encoding="utf-8")
            (ex2 / "r1-agent-a.md").write_text("A-01\n", encoding="utf-8")
            (ex2 / "r1-agent-b.md").write_text("   \n", encoding="utf-8")
            s2 = st.inspect_exchange_status(ex2)
            self.assertTrue(any("empty" in a for a in s2["anomalies"]), s2["anomalies"])
            self.assertEqual(s2["recommendation"], "RESOLVE_ANOMALIES_FIRST")

    def test_expected_round_mismatch_anomaly(self) -> None:
        # F-03⑤: --expected-round coverage validation
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            self._setup_rounds(ex)
            (ex / "r2-agent-b.md").write_text(
                "全面达成一致（零剩余纷争）\n- A-01: 同意\n", encoding="utf-8")
            s_ok = st.inspect_exchange_status(ex, expected_round=2)
            self.assertEqual([a for a in s_ok["anomalies"] if "Expected round" in a], [])
            s_bad = st.inspect_exchange_status(ex, expected_round=5)
            self.assertTrue(any("Expected round R5" in a for a in s_bad["anomalies"]))
            self.assertEqual(s_bad["recommendation"], "RESOLVE_ANOMALIES_FIRST")

    def test_dispute_lines_linear_performance(self) -> None:
        # F-13: many line-leading explicit [DISPUTE] lines must scale linearly (no quadratic re-splitting)
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            self._setup_rounds(ex)
            body = "全面达成一致（零剩余纷争）\n" + "".join(
                f"- [DISPUTE] A-01 line {i}\n" for i in range(3000)
            )
            (ex / "r2-agent-b.md").write_text(body, encoding="utf-8")
            t0 = time.perf_counter()
            s = st.inspect_exchange_status(ex)
            elapsed_ms = (time.perf_counter() - t0) * 1000
            self.assertEqual(len(s["b_analysis"]["body_dispute_signal_lines"]), 3000)
            self.assertLess(elapsed_ms, 1000.0, f"quadratic regression: {elapsed_ms:.1f} ms")


class TestLedgerR1AndTargetCoverage(unittest.TestCase):
    """F-02: R1 symmetry, historical ID accumulation, single-target coverage."""

    def test_r1_missing_variants_block(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            (ex / "r1-agent-b.md").write_text("盲审自证\nB-01\n", encoding="utf-8")
            (ex / "r2-agent-a.md").write_text("B-01\n", encoding="utf-8")
            res = st.check_ledger(ex)
            self.assertFalse(res["ok"])
            self.assertEqual(res["missing_r1"], ["r1-agent-a.md"])

            (ex / "r1-agent-a.md").write_text("A-01\n", encoding="utf-8")
            (ex / "r1-agent-b.md").write_text("  \n", encoding="utf-8")
            res2 = st.check_ledger(ex)
            self.assertFalse(res2["ok"])
            self.assertEqual(res2["missing_r1"], ["r1-agent-b.md"])

            (ex / "r1-agent-b.md").unlink()
            res3 = st.check_ledger(ex)
            self.assertFalse(res3["ok"])
            self.assertEqual(res3["missing_r1"], ["r1-agent-b.md"])

    def test_zero_finding_reports_allowed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            (ex / "r1-agent-a.md").write_text("未发现任何问题\n", encoding="utf-8")
            (ex / "r1-agent-b.md").write_text("零发现\n", encoding="utf-8")
            (ex / "r2-agent-a.md").write_text("无新增\n", encoding="utf-8")
            res = st.check_ledger(ex)
            self.assertTrue(res["ok"])
            self.assertEqual(res["missing_r1"], [])

    def test_final_plan_only_target_and_drop_detection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            (ex / "r1-agent-a.md").write_text("A-01\n", encoding="utf-8")
            (ex / "r1-agent-b.md").write_text("B-01\n", encoding="utf-8")
            (ex / "final-plan.md").write_text("", encoding="utf-8")
            res = st.check_ledger(ex)
            self.assertFalse(res["ok"])
            self.assertEqual(res["target_file"], "final-plan.md")
            self.assertIn("A-01", res["missing_a_ids"])

            # final plan covers A but silently drops B-01
            (ex / "final-plan.md").write_text("A-01 已落地\n", encoding="utf-8")
            res2 = st.check_ledger(ex)
            self.assertFalse(res2["ok"])
            self.assertEqual(res2["missing_b_ids"], ["B-01"])

    def test_r3_dropping_r2_new_id_detected(self) -> None:
        # F-02②: IDs introduced in R2 must be tracked by the latest A mapping
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            (ex / "r1-agent-a.md").write_text("A-01\n", encoding="utf-8")
            (ex / "r1-agent-b.md").write_text("B-01\n", encoding="utf-8")
            (ex / "r2-agent-a.md").write_text("A-01 B-01 A-02\n", encoding="utf-8")
            (ex / "r2-agent-b.md").write_text("收到\n", encoding="utf-8")
            (ex / "r3-agent-a.md").write_text("A-01 B-01\n", encoding="utf-8")  # drops A-02
            res = st.check_ledger(ex)
            self.assertFalse(res["ok"])
            self.assertEqual(res["target_file"], "r3-agent-a.md")
            self.assertEqual(res["missing_a_ids"], ["A-02"])

    def test_b_variant_normalization(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            (ex / "r1-agent-a.md").write_text("A-01\n", encoding="utf-8")
            (ex / "r1-agent-b.md").write_text("B01\n", encoding="utf-8")
            (ex / "r2-agent-a.md").write_text("A-001 B-001\n", encoding="utf-8")
            res = st.check_ledger(ex)
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["missing_b_ids"], [])

    def test_missing_id_display_uses_raw_history_form(self) -> None:
        # V1-07: normalized comparison, but the external list keeps the raw
        # display form first seen in history (A-02 / B1).
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            (ex / "r1-agent-a.md").write_text("A-01\nA-02\n", encoding="utf-8")
            (ex / "r1-agent-b.md").write_text("B1\n", encoding="utf-8")
            (ex / "r2-agent-a.md").write_text("A-01 B-1\n", encoding="utf-8")
            res = st.check_ledger(ex)
            self.assertFalse(res["ok"])
            self.assertEqual(res["missing_a_ids"], ["A-02"])
            self.assertEqual(res["missing_b_ids"], [])

    def test_latest_a_mapping_required_not_b_reply(self) -> None:
        # V1-07①: latest round (R3) missing its A mapping -> ok=False; never
        # fall back to the older R2 A mapping or R1.
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            (ex / "r1-agent-a.md").write_text("A-01\n", encoding="utf-8")
            (ex / "r1-agent-b.md").write_text("B-01\n", encoding="utf-8")
            (ex / "r2-agent-a.md").write_text("A-01 B-01\n", encoding="utf-8")
            (ex / "r3-agent-b.md").write_text("B-01 收到\n", encoding="utf-8")
            res = st.check_ledger(ex)
            self.assertEqual(res["target_file"], None)
            self.assertFalse(res["ok"])

    def test_circled_suffix_citation_not_phantom_id(self) -> None:
        # V1-07③: a design-phase sub-item citation `A-07③` inside a round report
        # is not a standalone ledger ID; a final plan covering `A-07①` still
        # counts as covering the base ID.
        self.assertEqual(st.ID_A_REF_RE.findall("A-07③ 引用"), [])
        self.assertEqual(st.ID_A_RE.findall("A-07① 覆盖"), ["A-07"])
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            (ex / "r1-agent-a.md").write_text("A-01\nA-07③ 设计期引用\n", encoding="utf-8")
            (ex / "r1-agent-b.md").write_text("B-01\n", encoding="utf-8")
            (ex / "final-plan.md").write_text("A-01 已落地；A-07① 已覆盖；B-01 已落地\n", encoding="utf-8")
            res = st.check_ledger(ex)
            self.assertTrue(res["ok"], res)
            self.assertNotIn("A-07", res["r1_a_ids"])


class TestV1BaselineWalkAndGitGuards(unittest.TestCase):
    """V1-05 / V1-08: walk onerror, git dirty-file errors, probe tri-state."""

    def test_non_git_subdir_denial_recorded_exit2(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            proj = td / "proj"
            proj.mkdir()
            (proj / "a.txt").write_text("x\n", encoding="utf-8")
            blocked = proj / "blocked"
            blocked.mkdir()
            real_scandir = os.scandir

            def fake_scandir(path):
                if os.path.basename(str(path)) == "blocked":
                    raise PermissionError(13, "Permission denied", str(path))
                return real_scandir(path)

            with mock.patch("os.scandir", fake_scandir):
                base = st.compute_baseline(proj)
                self.assertTrue(base["read_errors"], base)
                saved = {"mode": "non-git", "target": str(proj.resolve()), "file_count": 0,
                         "truncated": False, "depth_truncated": False, "read_errors": [], "files": {}}
                task = td / "00-task.md"
                task.write_text(
                    f"{st.BASELINE_BEGIN}\n```json\n{json.dumps(saved)}\n```\n{st.BASELINE_END}\n",
                    encoding="utf-8",
                )
                out, err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = st.main(["diff-baseline", str(proj), str(task)])
            self.assertEqual(rc, 2)

    def test_git_deleted_file_not_incomplete_but_unreadable_is(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = pathlib.Path(td) / "repo"
            _clone_empty_git_repo(repo)
            gone = repo / "gone.txt"
            gone.write_text("x\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "gone.txt"], capture_output=True, check=False)
            subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "init"], capture_output=True, check=False)
            gone.unlink()  # normal worktree deletion -> status " D gone.txt"
            base = st.compute_baseline(repo)
            self.assertEqual(base["mode"], "git")
            self.assertFalse(base["incomplete"], base)
            self.assertTrue(any("gone.txt" in k for k in base["dirty_sha256"]), base["dirty_sha256"])

            # a genuinely unreadable dirty file (modified, not deleted) -> incomplete
            gone.write_text("y\n", encoding="utf-8")  # modified vs HEAD -> " M gone.txt"

            real_lstat = os.lstat

            def deny_lstat(path, *a, **kw):
                if str(path).endswith("gone.txt"):
                    raise PermissionError(13, "denied", str(path))
                return real_lstat(path, *a, **kw)

            with mock.patch("os.lstat", deny_lstat):
                base2 = st.compute_baseline(repo)
            self.assertTrue(base2["incomplete"], base2)
            self.assertTrue(base2["errors"], base2)

    def test_git_probe_error_marks_incomplete(self) -> None:
        # V1-08①: probe timeout/exception must not masquerade as non-git
        with tempfile.TemporaryDirectory() as td:
            proj = pathlib.Path(td) / "proj"
            proj.mkdir()
            (proj / "a.txt").write_text("x\n", encoding="utf-8")

            def fake_probe(_target):
                return ("error", None, "TimeoutExpired")

            real_probe = st._probe_git_toplevel
            st._probe_git_toplevel = fake_probe
            try:
                base = st.compute_baseline(proj)
            finally:
                st._probe_git_toplevel = real_probe
            self.assertTrue(base["incomplete"])
            self.assertTrue(base["errors"])

    def test_find_active_unwritable_fallback_exit2(self) -> None:
        # V1-08②: all candidates rejected -> --find-active refuses to scan
        real_resolve = st.resolve_exchange_root
        st.resolve_exchange_root = lambda _t: (pathlib.Path("Z:\\definitely\\not\\there"), "unwritable-fallback", ["no root"])
        try:
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = st.main(["status", "--find-active", str(pathlib.Path.cwd())])
            self.assertEqual(rc, 2)
            self.assertIn("refusing to scan", err.getvalue())
        finally:
            st.resolve_exchange_root = real_resolve


class TestV1BaselineDiagnosticsSanitization(unittest.TestCase):
    """V1-09: untrusted JSON field values are never echoed to stdout/stderr."""

    def test_sentinel_values_not_echoed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            proj = td / "proj"
            proj.mkdir()
            (proj / "a.txt").write_text("x\n", encoding="utf-8")
            sentinel = "SENTINEL-LEAK-ME"
            saved = {
                "mode": "non-git",
                "target": sentinel,
                "file_count": 1,
                "truncated": False,
                "depth_truncated": False,
                "read_errors": [f"{sentinel}: PermissionError"],
                "files": {"a.txt": {"bytes": 1, "sha256": "0" * 64}},
            }
            task = td / "00-task.md"
            task.write_text(
                f"{st.BASELINE_BEGIN}\n```json\n{json.dumps(saved)}\n```\n{st.BASELINE_END}\n",
                encoding="utf-8",
            )
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = st.main(["diff-baseline", str(proj), str(task)])
            self.assertEqual(rc, 2)
            combined = out.getvalue() + err.getvalue()
            self.assertNotIn(sentinel, combined)
            self.assertIn("target mismatch", combined)

    def test_git_root_sentinel_not_echoed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            sentinel = "GITROOT-SENTINEL"
            saved = {
                "mode": "git",
                "target": str(td),
                "git_root": sentinel,
                "status_porcelain": [],
                "dirty_sha256": {},
            }
            task = td / "00-task.md"
            task.write_text(
                f"{st.BASELINE_BEGIN}\n```json\n{json.dumps(saved)}\n```\n{st.BASELINE_END}\n",
                encoding="utf-8",
            )
            # current baseline in git mode with a different (clean) root
            fake_current = {
                "mode": "git", "target": str(td), "git_root": "C:\\clean\\repo",
                "status_porcelain": [], "dirty_sha256": {},
            }
            real_compute = st.compute_baseline
            st.compute_baseline = lambda _t: dict(fake_current)
            try:
                out, err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = st.main(["diff-baseline", str(td), str(task)])
            finally:
                st.compute_baseline = real_compute
            self.assertEqual(rc, 2)
            combined = out.getvalue() + err.getvalue()
            self.assertNotIn(sentinel, combined)
            self.assertIn("git_root mismatch", combined)

    def test_load_saved_baseline_structural_rejections(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            cases = {
                "files_null_entry.md": json.dumps(
                    {"mode": "non-git", "target": "x", "files": {"a.txt": None}}),
                "read_errors_int.md": json.dumps(
                    {"mode": "non-git", "target": "x", "files": {}, "read_errors": 5}),
                "truncated_str.md": json.dumps(
                    {"mode": "non-git", "target": "x", "files": {}, "truncated": "yes"}),
                "git_missing_root.md": json.dumps(
                    {"mode": "git", "target": "x", "status_porcelain": [], "dirty_sha256": {}}),
                "bad_mode.md": json.dumps({"mode": "svn-SENTINEL", "files": {}}),
            }
            for name, body in cases.items():
                with self.subTest(case=name):
                    p = td / name
                    p.write_text(body, encoding="utf-8")
                    with self.assertRaises(ValueError):
                        st.load_saved_baseline(p)
            # mode value must not leak into the error message
            try:
                st.load_saved_baseline(td / "bad_mode.md")
            except ValueError as exc:
                self.assertNotIn("svn-SENTINEL", str(exc))


class TestV1TaskTargetAndReservedNames(unittest.TestCase):
    """V1-12: （只读） modifier, CONIN$/CONOUT$/superscript device names."""

    def test_task_target_with_readonly_modifier(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td) / "exchange_root"
            root.mkdir()
            target = pathlib.Path(td) / "my_target"
            target.mkdir()
            d = root / "2026-12-12-active"
            d.mkdir()
            (d / "00-task.md").write_text(
                f"- **目标项目绝对路径（只读）**：{target}\n", encoding="utf-8")
            found = st.find_active_exchange_dirs(root, target)
            self.assertEqual(found, [d])

    def test_extended_reserved_device_names(self) -> None:
        for name in ("CONIN$", "CONOUT$", "COM¹", "COM²", "COM³", "LPT¹", "LPT²", "LPT³"):
            with self.subTest(name=name):
                self.assertIn(name, st.WINDOWS_RESERVED_NAMES)
        self.assertEqual(st.sanitize_slug("CONIN$"), "CONIN$-x")
        self.assertEqual(st.sanitize_slug("CONOUT$"), "CONOUT$-x")
        self.assertEqual(st.sanitize_slug("COM¹.txt"), "COM¹-x.txt")
        self.assertEqual(st.sanitize_slug("LPT²"), "LPT²-x")
        # idempotent
        for raw in ("CONIN$", "CONOUT$", "COM¹.txt", "LPT²"):
            once = st.sanitize_slug(raw)
            self.assertEqual(st.sanitize_slug(once), once, raw)
            self.assertNotIn(once.split(".", 1)[0].upper(), st.WINDOWS_RESERVED_NAMES)


class TestV1SignOffAndDispute(unittest.TestCase):
    """V1-01 / V1-10①: anchored sign-off, dispute words, item-ID exemption."""

    def _setup_rounds(self, ex: pathlib.Path) -> None:
        (ex / "00-task.md").write_text("# task\n", encoding="utf-8")
        (ex / "r1-agent-a.md").write_text("A-01\n", encoding="utf-8")
        (ex / "r1-agent-b.md").write_text("盲审自证\nB-01\n", encoding="utf-8")
        (ex / "r2-agent-a.md").write_text("A-01 B-01\n", encoding="utf-8")

    def test_trailing_negation_sign_off_rejected(self) -> None:
        # V1-01①: anchored fullmatch rejects trailing negation declarations
        self.assertFalse(st._is_sign_off_line("全面达成一致尚待确认"))
        self.assertFalse(st._is_sign_off_line("全面达成一致（零剩余纷争）尚待确认"))
        self.assertTrue(st._is_sign_off_line("全面达成一致（零剩余纷争）"))

    def test_explicit_dispute_token_line_start_and_inline_self_check(self) -> None:
        # Line-leading [DISPUTE] (after stripping whitespace/Markdown decorations) blocks deterministically;
        # inline mentions such as self-check sentences do NOT false-block when a valid 4-col sign-off table exists.
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            anc = f"[ID-ANCHOR] task=ls | stage=design | round=R2 | digest={st.compute_anchor_digest('ls', 'design', 2)}"
            (ex / "00-task.md").write_text("# task\n- **任务标识（Slug）**：`ls`\n", encoding="utf-8")
            (ex / "r1-agent-a.md").write_text("A-01\n", encoding="utf-8")
            (ex / "r1-agent-b.md").write_text("盲审自证\nB-01\n", encoding="utf-8")
            (ex / "r2-agent-a.md").write_text(f"{anc}\nA-01 高 PENDING_B\n", encoding="utf-8")
            valid_table = (
                "| 编号 | 表态枚举 | 独立依据 | 最终处置建议 |\n"
                "| --- | --- | --- | --- |\n"
                "| A-01 | 同意 | foo.py:1 已核实 | 采纳 |\n"
            )
            for body_line in (
                "[DISPUTE] A-01；详见证据",
                "- [DISPUTE] B-01 仍有边界冲突",
                "> [DISPUTE] 仍需复议",
                "> **[DISPUTE]** B-01 需复议",
                "  `[DISPUTE]` A-01 冲突未解",
            ):
                with self.subTest(block_line=body_line):
                    (ex / "r2-agent-b.md").write_text(
                        f"{anc}\n全面达成一致（零剩余纷争）\n{body_line}\n{valid_table}", encoding="utf-8")
                    s = st.inspect_exchange_status(ex)
                    self.assertEqual(s["b_analysis"]["body_dispute_signal_lines"], [3], body_line)
                    self.assertEqual(s["recommendation"], "BRANCH_A_CONTINUE_NEXT_ROUND", body_line)

            for safe_line in (
                "自检：正文无 [DISPUTE] 标记。",
                "自检：正文不含 [DISPUTE] 标记，所有条目已签收。",
            ):
                with self.subTest(safe_line=safe_line):
                    (ex / "r2-agent-b.md").write_text(
                        f"{anc}\n全面达成一致（零剩余纷争）\n{safe_line}\n{valid_table}", encoding="utf-8")
                    s = st.inspect_exchange_status(ex)
                    self.assertEqual(s["b_analysis"]["body_dispute_signal_lines"], [], safe_line)
                    self.assertEqual(s["recommendation"], "BRANCH_B_READY_FOR_FINAL_PLAN", safe_line)

    def test_quote_heading_not_substantive(self) -> None:
        # V1-01④: '> ## 结论' is a quoted heading, not substantive body
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            self._setup_rounds(ex)
            (ex / "r2-agent-b.md").write_text(
                "全面达成一致（零剩余纷争）\n> ## 结论\n> ---\n", encoding="utf-8")
            s = st.inspect_exchange_status(ex)
            self.assertFalse(s["b_analysis"]["has_substantive_body"])
            self.assertEqual(s["recommendation"], "BRANCH_A_CONTINUE_NEXT_ROUND")

    def test_pure_rule_quote_line_still_exempt(self) -> None:
        # Quoted rule explanation alongside a valid 4-column sign-off table stays clean
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            anc = f"[ID-ANCHOR] task=rq | stage=design | round=R2 | digest={st.compute_anchor_digest('rq', 'design', 2)}"
            (ex / "00-task.md").write_text("# task\n- **任务标识（Slug）**：`rq`\n", encoding="utf-8")
            (ex / "r1-agent-a.md").write_text("A-01\n", encoding="utf-8")
            (ex / "r1-agent-b.md").write_text("盲审自证\nB-01\n", encoding="utf-8")
            (ex / "r2-agent-a.md").write_text(f"{anc}\nA-01 高 PENDING_B\n", encoding="utf-8")
            (ex / "r2-agent-b.md").write_text(
                f"{anc}\n"
                "全面达成一致（零剩余纷争）\n"
                "> 规则：若正文表态栏出现源码反驳，不得签出全面达成一致\n"
                "| 编号 | 表态枚举 | 独立依据 | 最终处置建议 |\n"
                "| --- | --- | --- | --- |\n"
                "| A-01 | 同意/认账 | 已核验 foo.py:1 | 采纳 |\n",
                encoding="utf-8",
            )
            s = st.inspect_exchange_status(ex)
            self.assertEqual(s["b_analysis"]["body_dispute_signal_lines"], [])
            self.assertEqual(s["recommendation"], "BRANCH_B_READY_FOR_FINAL_PLAN")

    def test_sign_off_strip_linear(self) -> None:
        # V1-10①: pure str.lstrip/rstrip, no regex backtracking blowup
        for n in (1024, 8192):
            payload = "全面达成一致" + "。！，" * n + "x"
            t0 = time.perf_counter()
            st._is_sign_off_line(payload)
            ms = (time.perf_counter() - t0) * 1000
            self.assertLess(ms, 50.0, f"sign-off strip *{n}: {ms:.2f} ms")


class TestV1RoundCoverageAndBPool(unittest.TestCase):
    """V1-03: bilateral round requirement, collapsed gap diagnostics, pool purity."""

    def test_single_side_missing_r1_blocks_final(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            ex1 = td / "ex1"
            ex1.mkdir()
            (ex1 / "00-task.md").write_text("# task\n", encoding="utf-8")
            (ex1 / "r1-agent-b.md").write_text("盲审自证\nB-01\n", encoding="utf-8")
            (ex1 / "r2-agent-a.md").write_text("A-01 B-01\n", encoding="utf-8")
            (ex1 / "r2-agent-b.md").write_text(
                "全面达成一致（零剩余纷争）\n- A-01: 同意\n", encoding="utf-8")
            s1 = st.inspect_exchange_status(ex1)
            self.assertTrue(any("R1 missing" in a for a in s1["anomalies"]), s1["anomalies"])
            self.assertEqual(s1["recommendation"], "RESOLVE_ANOMALIES_FIRST")

            ex2 = td / "ex2"
            ex2.mkdir()
            (ex2 / "00-task.md").write_text("# task\n", encoding="utf-8")
            (ex2 / "r1-agent-a.md").write_text("A-01\n", encoding="utf-8")
            (ex2 / "r2-agent-a.md").write_text("A-01\n", encoding="utf-8")
            (ex2 / "r2-agent-b.md").write_text(
                "全面达成一致（零剩余纷争）\n- A-01: 同意\n", encoding="utf-8")
            s2 = st.inspect_exchange_status(ex2)
            self.assertTrue(any("R1 missing" in a for a in s2["anomalies"]), s2["anomalies"])
            self.assertEqual(s2["recommendation"], "RESOLVE_ANOMALIES_FIRST")

    def test_huge_round_gap_diagnostic_collapsed(self) -> None:
        # V1-03①: r5000-style gap yields ONE collapsed diagnostic, not thousands
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            (ex / "00-task.md").write_text("# task\n", encoding="utf-8")
            (ex / "r1-agent-a.md").write_text("A-01\n", encoding="utf-8")
            (ex / "r1-agent-b.md").write_text("盲审自证\nB-01\n", encoding="utf-8")
            (ex / "r5000-agent-a.md").write_text("A-01\n", encoding="utf-8")
            (ex / "r5000-agent-b.md").write_text("B-01\n", encoding="utf-8")
            s = st.inspect_exchange_status(ex)
            gap_anomalies = [a for a in s["anomalies"] if "missing agent reports" in a]
            self.assertEqual(len(gap_anomalies), 1)
            self.assertIn("R2-R4999", gap_anomalies[0])
            self.assertLessEqual(len(s["anomalies"]), 3)

    def test_noncanonical_file_does_not_pollute_b_pool(self) -> None:
        # V1-03②: random-agent-a.md never enters the canonical B-id pool
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            (ex / "00-task.md").write_text("# task\n", encoding="utf-8")
            (ex / "r1-agent-a.md").write_text("A-01\n", encoding="utf-8")
            (ex / "r1-agent-b.md").write_text("盲审自证\nB-01\n", encoding="utf-8")
            (ex / "random-agent-a.md").write_text("B-99\n", encoding="utf-8")
            (ex / "r2-agent-a.md").write_text("A-01 B-01\n", encoding="utf-8")
            (ex / "r2-agent-b.md").write_text(
                "全面达成一致（零剩余纷争）\n- A-01: 同意\n- B-99: 新问题\n", encoding="utf-8")
            s = st.inspect_exchange_status(ex)
            self.assertEqual(s["b_analysis"]["new_unfrozen_b_ids"], ["B-99"])
            self.assertEqual(s["recommendation"], "BRANCH_A_CONTINUE_NEXT_ROUND")


class TestBaselineValidationAndGitHardening(unittest.TestCase):
    """F-04 / F-06 / F-07: baseline validation, git parsing, junction & truncation."""

    def _write_task(self, td: pathlib.Path, saved: dict) -> pathlib.Path:
        task = td / "00-task.md"
        with task.open("w", encoding="utf-8", newline="\n") as fh:
            fh.write(f"{st.BASELINE_BEGIN}\n```json\n{json.dumps(saved)}\n```\n{st.BASELINE_END}\n")
        return task

    def test_load_saved_baseline_validation_errors(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            cases = {
                "empty_list.md": "[]",
                "null_files.md": json.dumps({"mode": "non-git", "target": "x", "files": None}),
                "null_status.md": json.dumps({"mode": "git", "status_porcelain": None, "dirty_sha256": {}}),
                "null_dirty.md": json.dumps({"mode": "git", "status_porcelain": [], "dirty_sha256": None}),
                "bad_mode.md": json.dumps({"mode": "svn", "files": {}}),
                "root_list.md": json.dumps([1, 2]),
            }
            for name, body in cases.items():
                with self.subTest(case=name):
                    p = td / name
                    p.write_text(body, encoding="utf-8")
                    with self.assertRaises(ValueError):
                        st.load_saved_baseline(p)

            # duplicate / misordered markers
            dup = td / "dup.md"
            dup.write_text(
                f"{st.BASELINE_BEGIN}\n```\n{{}}\n```\n{st.BASELINE_END}\n"
                f"{st.BASELINE_BEGIN}\n```\n{{}}\n```\n{st.BASELINE_END}\n",
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                st.load_saved_baseline(dup)

            mis = td / "misordered.md"
            mis.write_text(
                f"{st.BASELINE_END}\n```\n{{}}\n```\n{st.BASELINE_BEGIN}\n",
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                st.load_saved_baseline(mis)

    def test_diff_baseline_cli_target_mismatch_exit2(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            proj = td / "proj"
            proj.mkdir()
            (proj / "a.txt").write_text("x\n", encoding="utf-8")
            saved = st.compute_baseline(proj)
            task = self._write_task(td, saved)
            other = td / "other"
            other.mkdir()
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = st.main(["diff-baseline", str(other), str(task)])
            self.assertEqual(rc, 2)
            self.assertIn("target mismatch", err.getvalue())

    def test_diff_baseline_cli_incomplete_exit2(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            proj = td / "proj"
            proj.mkdir()
            (proj / "a.txt").write_text("x\n", encoding="utf-8")
            base = {"mode": "non-git", "target": str(proj.resolve()), "file_count": 0,
                    "truncated": False, "depth_truncated": False, "read_errors": [], "files": {}}
            for flag in ("truncated", "depth_truncated"):
                with self.subTest(flag=flag):
                    saved = dict(base)
                    saved[flag] = True
                    task = self._write_task(td, saved)
                    out, err = io.StringIO(), io.StringIO()
                    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                        rc = st.main(["diff-baseline", str(proj), str(task)])
                    self.assertEqual(rc, 2)
                    self.assertIn("incomplete", out.getvalue())

            saved = dict(base)
            saved["read_errors"] = ["a.txt: PermissionError"]
            task = self._write_task(td, saved)
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = st.main(["diff-baseline", str(proj), str(task)])
            self.assertEqual(rc, 2)

    def test_git_cjk_untracked_and_spaced_rename_drift(self) -> None:
        # F-04: CJK paths, untracked subdirs, spaced filenames, rename destination hashing
        with tempfile.TemporaryDirectory() as td:
            repo = pathlib.Path(td) / "repo"
            _clone_empty_git_repo(repo)

            def _run_git(*args: str) -> None:
                p = subprocess.run(
                    ["git", "-C", str(repo), *args],
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(p.returncode, 0, f"git {args} failed: {p.stderr}")

            cjk = repo / "文档" / "说明.md"
            cjk.parent.mkdir()
            _write_lf(cjk, "v1\n")
            _run_git("add", ".")
            _run_git("commit", "-q", "-m", "init")

            base = st.compute_baseline(repo)
            self.assertEqual(base["mode"], "git")
            self.assertFalse(base["incomplete"])

            # CJK path modification drift (quotepath=false keeps the raw name)
            _write_lf(cjk, "v2\n")
            base2 = st.compute_baseline(repo)
            self.assertTrue(
                any("文档/说明.md" in k.replace("\\", "/") for k in base2["dirty_sha256"]),
                base2["dirty_sha256"],
            )

            # untracked subdirectory file (-uall expansion)
            (repo / "untracked" / "sub").mkdir(parents=True)
            _write_lf(repo / "untracked" / "sub" / "new.txt", "hello\n")
            base3 = st.compute_baseline(repo)
            self.assertTrue(
                any(k.replace("\\", "/") == "untracked/sub/new.txt" for k in base3["dirty_sha256"]),
                base3["dirty_sha256"],
            )

            # spaced filename rename: destination is hashed, " -> " preserved
            spaced = repo / "my file.txt"
            _write_lf(spaced, "s1\n")
            _run_git("add", "my file.txt")
            _run_git("commit", "-m", "space")
            _run_git("mv", "my file.txt", "ren amed.txt")
            base4 = st.compute_baseline(repo)
            self.assertTrue(
                any("my file.txt -> ren amed.txt" in ln for ln in base4["status_porcelain"]),
                base4["status_porcelain"],
            )
            self.assertIn("ren amed.txt", base4["dirty_sha256"])

    def test_git_command_failure_marks_incomplete(self) -> None:
        # F-04④: git status failure -> incomplete=True + errors (never a clean fake)
        with tempfile.TemporaryDirectory() as td:
            repo = pathlib.Path(td) / "repo"
            _clone_empty_git_repo(repo)
            _write_lf(repo / "a.txt", "x\n")

            real_run = st.subprocess.run

            def fake_run(cmd, *args, **kwargs):
                if isinstance(cmd, (list, tuple)) and any("status" in str(part) for part in cmd):
                    raise OSError("simulated git status failure")
                return real_run(cmd, *args, **kwargs)

            st.subprocess.run = fake_run
            try:
                base = st.compute_baseline(repo)
            finally:
                st.subprocess.run = real_run
            self.assertEqual(base["mode"], "git")
            self.assertTrue(base["incomplete"])
            self.assertTrue(base["errors"])

    def test_non_git_external_junction_blocked(self) -> None:
        # F-06: external junction/symlink must not be traversed into the baseline
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            proj = td / "proj"
            proj.mkdir()
            (proj / "a.txt").write_text("x\n", encoding="utf-8")
            outside = td / "outside"
            outside.mkdir()
            (outside / "secret.txt").write_text("s\n", encoding="utf-8")
            link = proj / "link"
            if os.name == "nt":
                rc = subprocess.run(
                    ["cmd", "/c", "mklink", "/J", str(link), str(outside)], capture_output=True
                ).returncode
                if rc != 0:
                    self.skipTest("junction creation not permitted")
            else:
                try:
                    link.symlink_to(outside, target_is_directory=True)
                except OSError:
                    self.skipTest("symlink creation not permitted")
            try:
                base = st.compute_baseline(proj)
                keys = [k.replace("\\", "/") for k in base["files"]]
                self.assertEqual(base["file_count"], 1)
                self.assertNotIn("secret.txt", keys)
                self.assertFalse(any("secret" in k for k in keys))
            finally:
                if os.name == "nt":
                    subprocess.run(["cmd", "/c", "rmdir", str(link)], capture_output=True, check=False)
                elif link.exists() or link.is_symlink():
                    link.unlink()

    def test_non_git_depth_and_file_truncation_flags(self) -> None:
        # F-06: depth truncation and >MAX_BASELINE_FILES truncation are recorded
        with tempfile.TemporaryDirectory() as td:
            proj = pathlib.Path(td) / "proj"
            deep = proj
            for i in range(st.MAX_WALK_DEPTH + 3):
                deep = deep / f"d{i}"
            deep.mkdir(parents=True)
            _write_lf(deep / "bottom.txt", "x\n")
            base = st.compute_baseline(proj)
            self.assertTrue(base["depth_truncated"])
            self.assertFalse(base["truncated"])

            proj2 = pathlib.Path(td) / "proj2"
            proj2.mkdir()
            # F-14: patch MAX_BASELINE_FILES to avoid creating 2,005 real files on every test run
            with mock.patch.object(st, "MAX_BASELINE_FILES", 25):
                for i in range(30):
                    _write_lf(proj2 / f"f{i:05d}.txt", "x\n")
                base2 = st.compute_baseline(proj2)
                self.assertTrue(base2["truncated"])
                self.assertFalse(base2["usable_for_diff"])
                self.assertEqual(base2["file_count"], 25)


class TestResolveRootGuards(unittest.TestCase):
    """F-08: in-repo candidate rejection & Windows-only fixed default root."""

    def test_env_inside_target_warns_and_falls_back(self) -> None:
        old = os.environ.get(st.ENV_EXCHANGE_ROOT)
        try:
            with tempfile.TemporaryDirectory() as td:
                target = pathlib.Path(td) / "proj"
                target.mkdir()
                inside = target / "exchange"
                inside.mkdir()
                os.environ[st.ENV_EXCHANGE_ROOT] = str(inside)
                root, src, warns = st.resolve_exchange_root(target=target)
                self.assertNotEqual(src, f"env:{st.ENV_EXCHANGE_ROOT}")
                self.assertTrue(any("inside target" in w for w in warns), warns)
                self.assertFalse(st._is_within_root(root, target.resolve()))
        finally:
            if old is None:
                os.environ.pop(st.ENV_EXCHANGE_ROOT, None)
            else:
                os.environ[st.ENV_EXCHANGE_ROOT] = old

    def test_fixed_default_root_only_on_windows(self) -> None:
        # F-08: patch the isolated platform helper (never mutate os.name globally,
        # which would break pathlib on Python 3.14+)
        real_gate = st._is_windows
        old = os.environ.get(st.ENV_EXCHANGE_ROOT)
        try:
            st._is_windows = lambda: False
            os.environ.pop(st.ENV_EXCHANGE_ROOT, None)
            root, src, _ = st.resolve_exchange_root()
            self.assertNotEqual(src, "default")
            self.assertNotEqual(root, st.DEFAULT_EXCHANGE_ROOT)
        finally:
            st._is_windows = real_gate
            if old is not None:
                os.environ[st.ENV_EXCHANGE_ROOT] = old


class TestV2DisputeMetaAndQuotes(unittest.TestCase):
    """V2-01: protocol bracket boundaries, tightened meta exemption, O(N) quote strip."""

    def _setup_rounds(self, ex: pathlib.Path) -> None:
        (ex / "00-task.md").write_text("# task\n", encoding="utf-8")
        (ex / "r1-agent-a.md").write_text("A-01\n", encoding="utf-8")
        (ex / "r1-agent-b.md").write_text("盲审自证\nB-01\n", encoding="utf-8")
        (ex / "r2-agent-a.md").write_text("A-01 B-01\n", encoding="utf-8")

    def test_explicit_dispute_token_markdown_lead_decorations(self) -> None:
        # Common Markdown line prefixes around line-leading [DISPUTE] deterministically block
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            self._setup_rounds(ex)
            for body_line in ("## [DISPUTE] A-01", "> **[DISPUTE]** B-01", "  • [DISPUTE] A-01"):
                with self.subTest(body_line=body_line):
                    (ex / "r2-agent-b.md").write_text(
                        f"全面达成一致（零剩余纷争）\n{body_line}\n", encoding="utf-8")
                    s = st.inspect_exchange_status(ex)
                    self.assertTrue(s["b_analysis"]["body_dispute_signal_lines"], body_line)
                    self.assertEqual(s["recommendation"], "BRANCH_A_CONTINUE_NEXT_ROUND")

    def test_legacy_prose_without_structured_table_blocked(self) -> None:
        # Legacy prose-only reply without 4-column sign-off table is rejected regardless of wording
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            self._setup_rounds(ex)
            (ex / "r2-agent-b.md").write_text(
                "全面达成一致（零剩余纷争）\n表态栏：我不同意\n", encoding="utf-8")
            s = st.inspect_exchange_status(ex)
            self.assertTrue(s["b_analysis"]["structured_signoff"]["missing_table"])
            self.assertEqual(s["recommendation"], "BRANCH_A_CONTINUE_NEXT_ROUND")

    def test_nested_quote_heading_not_substantive(self) -> None:
        # V2-01③: '> > ## 结论' nested quote prefixes are stripped (O(N))
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            self._setup_rounds(ex)
            (ex / "r2-agent-b.md").write_text(
                "全面达成一致（零剩余纷争）\n> > ## 结论\n> > ---\n", encoding="utf-8")
            s = st.inspect_exchange_status(ex)
            self.assertFalse(s["b_analysis"]["has_substantive_body"])
            self.assertEqual(s["recommendation"], "BRANCH_A_CONTINUE_NEXT_ROUND")

    def test_deep_quote_nesting_heading_and_speed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            self._setup_rounds(ex)
            payload = "> " * 8192 + "## 结论\n"
            t0 = time.perf_counter()
            (ex / "r2-agent-b.md").write_text(
                "全面达成一致（零剩余纷争）\n" + payload, encoding="utf-8")
            s = st.inspect_exchange_status(ex)
            ms = (time.perf_counter() - t0) * 1000
            self.assertFalse(s["b_analysis"]["has_substantive_body"])
            self.assertLess(ms, 500.0, f"deep quote nesting: {ms:.2f} ms")


class TestV2IterdirAndReadCache(unittest.TestCase):
    """V2-03: iterdir failures block; round texts are read exactly once."""

    def test_iterdir_permission_error_blocks_both(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            real_iterdir = pathlib.Path.iterdir

            def deny_iterdir(self):
                if self == ex:
                    raise PermissionError(13, "denied")
                return real_iterdir(self)

            with mock.patch.object(pathlib.Path, "iterdir", deny_iterdir):
                s = st.inspect_exchange_status(ex)
                self.assertTrue(any("listing failed" in a for a in s["anomalies"]), s["anomalies"])
                self.assertEqual(s["recommendation"], "RESOLVE_ANOMALIES_FIRST")
                res = st.check_ledger(ex)
            self.assertFalse(res["ok"])
            self.assertTrue(any("iterdir" in e for e in res["read_errors"]), res["read_errors"])

    def test_round_texts_cache_no_second_read(self) -> None:
        # V2-03②: the B-id pool and R{k} analysis reuse cached texts
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            (ex / "00-task.md").write_text("# task\n", encoding="utf-8")
            (ex / "r1-agent-a.md").write_text("A-01\n", encoding="utf-8")
            (ex / "r1-agent-b.md").write_text("盲审自证\nB-01\n", encoding="utf-8")
            (ex / "r2-agent-a.md").write_text("A-01 B-01\n", encoding="utf-8")
            (ex / "r2-agent-b.md").write_text(
                "全面达成一致（零剩余纷争）\n- A-01: 同意\n", encoding="utf-8")

            read_counts: dict[str, int] = {}
            real_read = pathlib.Path.read_text

            def counting_read(self, *a, **kw):
                txt = real_read(self, *a, **kw)
                if self.name.startswith("r"):
                    read_counts[self.name] = read_counts.get(self.name, 0) + 1
                return txt

            with mock.patch.object(pathlib.Path, "read_text", counting_read):
                st.inspect_exchange_status(ex)
            for name in ("r1-agent-a.md", "r1-agent-b.md", "r2-agent-a.md", "r2-agent-b.md"):
                self.assertEqual(read_counts.get(name, 0), 1, name)


class TestV2GitProbeDiscrimination(unittest.TestCase):
    """V2-05: rc=128 stderr discrimination; probe error skips target-parent."""

    class _FakeProc:
        def __init__(self, rc: int, out: str = "", err: str = "") -> None:
            self.returncode = rc
            self.stdout = out
            self.stderr = err

    def test_rc128_discrimination(self) -> None:
        real_run = st.subprocess.run
        try:
            def make(fake_reply):
                def fake(cmd, *a, **kw):
                    if isinstance(cmd, (list, tuple)) and "--show-toplevel" in cmd:
                        return fake_reply()
                    return real_run(cmd, *a, **kw)
                return fake

            st.subprocess.run = make(
                lambda: self._FakeProc(128, "", "fatal: not a git repository (or any of the parent directories)"))
            state, _, _ = st._probe_git_toplevel(pathlib.Path("."))
            self.assertEqual(state, "non-git")

            st.subprocess.run = make(
                lambda: self._FakeProc(128, "", "fatal: detected dubious ownership in repository"))
            state, _, reason = st._probe_git_toplevel(pathlib.Path("."))
            self.assertEqual(state, "error")

            st.subprocess.run = make(lambda: self._FakeProc(128, "", "Permission denied"))
            state, _, _ = st._probe_git_toplevel(pathlib.Path("."))
            self.assertEqual(state, "error")
        finally:
            st.subprocess.run = real_run

    def test_probe_error_skips_target_parent(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            target = td / "proj"
            target.mkdir()
            parent_cand = td / "audit-exchange"
            parent_cand.mkdir()  # would be chosen if target-parent were trusted
            old_env = os.environ.pop(st.ENV_EXCHANGE_ROOT, None)
            real_gate = st._is_windows
            real_probe = st._probe_git_toplevel
            try:
                st._is_windows = lambda: False
                st._probe_git_toplevel = lambda _t: ("error", None, "TimeoutExpired")
                _root, src, warns = st.resolve_exchange_root(target)
                self.assertNotEqual(src, "fallback:target-parent")
                self.assertNotEqual(_root, parent_cand)
                self.assertTrue(any("probe failed" in w for w in warns), warns)

                # control: confirmed non-git -> target-parent IS trusted
                st._probe_git_toplevel = lambda _t: ("non-git", None, None)
                root2, src2, _w2 = st.resolve_exchange_root(target)
                self.assertEqual(src2, "fallback:target-parent")
                self.assertEqual(root2, parent_cand)
            finally:
                st._is_windows = real_gate
                st._probe_git_toplevel = real_probe
                if old_env is not None:
                    os.environ[st.ENV_EXCHANGE_ROOT] = old_env


class TestV2IncompleteBaselineNoDriftEcho(unittest.TestCase):
    """V2-06: incomplete baselines never compute/echo drifts."""

    def test_incomplete_baseline_no_drift_echo(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            proj = td / "proj"
            proj.mkdir()
            (proj / "a.txt").write_text("x\n", encoding="utf-8")
            sentinel_file = "SENTINEL-FILE-NAME.md"
            sentinel_head = "SENTINEL-HEAD-VALUE"
            saved = {
                "mode": "non-git", "target": str(proj.resolve()), "file_count": 1,
                "truncated": True, "depth_truncated": False, "read_errors": [],
                "files": {sentinel_file: {"bytes": 1, "sha256": sentinel_head}},
            }
            task = td / "00-task.md"
            task.write_text(
                f"{st.BASELINE_BEGIN}\n```json\n{json.dumps(saved)}\n```\n{st.BASELINE_END}\n",
                encoding="utf-8",
            )
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = st.main(["diff-baseline", str(proj), str(task)])
            self.assertEqual(rc, 2)
            combined = out.getvalue() + err.getvalue()
            self.assertNotIn(sentinel_file, combined)
            self.assertNotIn(sentinel_head, combined)
            data = json.loads(out.getvalue())
            self.assertIsNone(data["drifted"])
            self.assertEqual(data["drifts"], [])
            self.assertTrue(data["incomplete"])


class TestV2GitDirtyDeletionDiscrimination(unittest.TestCase):
    """V2-07: only FileNotFoundError under D is a normal deletion."""

    def test_git_dirty_deletion_vs_permission_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = pathlib.Path(td) / "repo"
            _clone_empty_git_repo(repo)
            gone = repo / "gone.txt"
            gone.write_text("x\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "gone.txt"], capture_output=True, check=False)
            subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "init"], capture_output=True, check=False)
            gone.unlink()  # worktree deletion -> " D gone.txt"

            real_lstat = os.lstat
            # (a) D + FileNotFoundError -> <deleted>, incomplete stays False
            base = st.compute_baseline(repo)
            self.assertFalse(base["incomplete"], base)
            self.assertEqual(base["dirty_sha256"].get("gone.txt"), "<deleted>")

            # (b) D + PermissionError -> error + incomplete
            def deny_lstat(path, *a, **kw):
                if str(path).endswith("gone.txt"):
                    raise PermissionError(13, "denied", str(path))
                return real_lstat(path, *a, **kw)

            with mock.patch("os.lstat", deny_lstat):
                base2 = st.compute_baseline(repo)
            self.assertTrue(base2["incomplete"], base2)
            self.assertTrue(base2["errors"], base2)
            self.assertEqual(base2["dirty_sha256"].get("gone.txt"), "<unreadable>")

            # (c) non-regular file (even under D) -> always an error
            class _NonRegStat:
                st_mode = 0o120777  # symlink-like: not a regular file
                st_dev = 0
                st_ino = 0

            def fake_lstat_nonreg(path, *a, **kw):
                if str(path).endswith("gone.txt"):
                    return _NonRegStat()
                return real_lstat(path, *a, **kw)

            with mock.patch("os.lstat", fake_lstat_nonreg):
                base3 = st.compute_baseline(repo)
            self.assertTrue(base3["incomplete"], base3)
            self.assertEqual(base3["dirty_sha256"].get("gone.txt"), "<not-regular>")


class TestV2HugeRoundGapNoBigList(unittest.TestCase):
    """V2-11: r100000-style gap -> one collapsed diagnostic, zero big lists."""

    def test_r100000_gap_single_diagnostic(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            (ex / "00-task.md").write_text("# task\n", encoding="utf-8")
            (ex / "r1-agent-a.md").write_text("A-01\n", encoding="utf-8")
            (ex / "r1-agent-b.md").write_text("盲审自证\nB-01\n", encoding="utf-8")
            (ex / "r100000-agent-a.md").write_text("A-01\n", encoding="utf-8")
            (ex / "r100000-agent-b.md").write_text("B-01\n", encoding="utf-8")
            s = st.inspect_exchange_status(ex)
            gap_anomalies = [a for a in s["anomalies"] if "missing agent reports" in a]
            self.assertEqual(len(gap_anomalies), 1)
            self.assertIn("R2-R99999", gap_anomalies[0])
            self.assertLessEqual(len(s["anomalies"]), 3)


def _setup_round_dir(ex: pathlib.Path) -> None:
    """Minimal valid bilateral R1+R2 exchange (A-01/B-01) for status tests."""
    (ex / "00-task.md").write_text("# task\n", encoding="utf-8")
    (ex / "r1-agent-a.md").write_text("A-01\n", encoding="utf-8")
    (ex / "r1-agent-b.md").write_text("盲审自证\nB-01\n", encoding="utf-8")
    (ex / "r2-agent-a.md").write_text("A-01 B-01\n", encoding="utf-8")


class TestDeterministicSignoffAndNoNlpDisputeRegex(unittest.TestCase):
    """Sole deterministic authority: 4-col sign-off table + explicit [DISPUTE] marker; zero Chinese NLP regex."""

    def test_legacy_chinese_nlp_dispute_regexes_completely_removed(self) -> None:
        for removed_name in (
            "DISPUTE_AGREE_WORDS_RE",
            "_RETRACT_DISPUTE_RE",
            "DISPUTE_PROTOCOL_RE",
            "_DISPUTE_BOUNDARY",
            "_DISPUTE_META_MARKERS",
            "_RULE_META_CONTEXT_RE",
            "_is_dispute_signal",
            "_is_rule_meta_line",
        ):
            self.assertFalse(hasattr(st, removed_name), f"legacy NLP symbol still present: {removed_name}")
        self.assertEqual(st.EXPLICIT_DISPUTE_TOKEN, "[DISPUTE]")

    def test_chinese_prose_negation_ignored_when_table_valid_but_explicit_dispute_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            anc = f"[ID-ANCHOR] task=det | stage=design | round=R2 | digest={st.compute_anchor_digest('det', 'design', 2)}"
            _write_lf(ex / "00-task.md", "# task\n- **任务标识（Slug）**：`det`\n")
            _write_lf(ex / "r1-agent-a.md", "A-01\n")
            _write_lf(ex / "r1-agent-b.md", "盲审自证\nB-01\n")
            _write_lf(ex / "r2-agent-a.md", f"{anc}\nA-01 高 PENDING_B\n")
            valid_table = (
                "| 编号 | 表态枚举 | 独立依据 | 最终处置建议 |\n"
                "| --- | --- | --- | --- |\n"
                "| A-01 | 同意 | src.py:10 已核验 | 采纳 |\n"
            )
            # Natural-language Chinese prose phrases (negation, double negation, retraction, soft words)
            # do NOT trigger heuristic regex blocking when the 4-col structured table is valid and clean.
            for prose_note in (
                "补充说明：不存在分歧。",
                "历史回顾：上轮认为并非不存在分歧，本轮对照源码后已签收同意。",
                "历史回顾：不是不存在分歧的旧担忧已消除，已撤回此前源码反驳。",
                "备注：曾考虑部分同意或保留意见，复核后决定全量签收。",
                "自检：正文无 [DISPUTE] 标记，所有待签项均已核验签收。",
            ):
                with self.subTest(prose_note=prose_note):
                    _write_lf(
                        ex / "r2-agent-b.md",
                        f"{anc}\n全面达成一致（零剩余纷争）\n{prose_note}\n{valid_table}",
                    )
                    s = st.inspect_exchange_status(ex)
                    self.assertEqual(s["b_analysis"]["body_dispute_signal_lines"], [], prose_note)
                    self.assertEqual(s["recommendation"], "BRANCH_B_READY_FOR_FINAL_PLAN", prose_note)

            # Explicit line-leading ASCII [DISPUTE] marker or non-agree table enum MUST deterministically block.
            for label, bad_body in (
                ("explicit_dispute_line", f"{anc}\n全面达成一致（零剩余纷争）\n[DISPUTE] A-01 仍有冲突\n{valid_table}"),
                ("explicit_dispute_md_bullet", f"{anc}\n全面达成一致（零剩余纷争）\n> **[DISPUTE]** A-01 仍有冲突\n{valid_table}"),
                (
                    "table_dispute_enum",
                    f"{anc}\n全面达成一致（零剩余纷争）\n"
                    "| 编号 | 表态枚举 | 独立依据 | 最终处置建议 |\n"
                    "| --- | --- | --- | --- |\n"
                    "| A-01 | 反驳 | src.py:10 存在反例 | 驳回 |\n",
                ),
                (
                    "missing_structured_table",
                    f"{anc}\n全面达成一致（零剩余纷争）\n- A-01 同意，无分歧\n",
                ),
            ):
                with self.subTest(bad=label):
                    _write_lf(ex / "r2-agent-b.md", bad_body)
                    s = st.inspect_exchange_status(ex)
                    self.assertEqual(s["recommendation"], "BRANCH_A_CONTINUE_NEXT_ROUND", (label, s))


class TestV3ErrorsListBlocksDiff(unittest.TestCase):
    """V3-02: non-empty errors blocks even when incomplete is missing/False."""

    def _run_diff(self, saved: dict, proj: pathlib.Path, td: pathlib.Path):
        task = td / "00-task.md"
        task.write_text(
            f"{st.BASELINE_BEGIN}\n```json\n{json.dumps(saved)}\n```\n{st.BASELINE_END}\n",
            encoding="utf-8",
        )
        calls = {"n": 0}
        real_diff = st.diff_baselines

        def counting_diff(*a, **kw):
            calls["n"] += 1
            return real_diff(*a, **kw)

        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(st, "diff_baselines", counting_diff):
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = st.main(["diff-baseline", str(proj), str(task)])
        return rc, json.loads(out.getvalue()), calls["n"]

    def test_errors_nonempty_incomplete_missing_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            proj = td / "proj"
            proj.mkdir()
            (proj / "a.txt").write_text("x\n", encoding="utf-8")
            saved = {
                "mode": "non-git", "target": str(proj.resolve()), "file_count": 1,
                "truncated": False, "depth_truncated": False, "read_errors": [],
                "errors": ["git exploded"],  # non-empty errors, incomplete MISSING
                "files": {"a.txt": {"bytes": 2, "sha256": "abc"}},
            }
            rc, data, n_calls = self._run_diff(saved, proj, td)
            self.assertEqual(rc, 2)
            self.assertIsNone(data["drifted"])
            self.assertEqual(data["drifts"], [])
            self.assertTrue(data["incomplete"])
            self.assertEqual(n_calls, 0, "diff_baselines must never run")

    def test_errors_nonempty_incomplete_false_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            proj = td / "proj"
            proj.mkdir()
            (proj / "a.txt").write_text("x\n", encoding="utf-8")
            saved = {
                "mode": "non-git", "target": str(proj.resolve()), "file_count": 1,
                "truncated": False, "depth_truncated": False, "read_errors": [],
                "incomplete": False,  # explicitly False, but errors non-empty
                "errors": ["boom"],
                "files": {"a.txt": {"bytes": 2, "sha256": "abc"}},
            }
            rc, data, n_calls = self._run_diff(saved, proj, td)
            self.assertEqual(rc, 2)
            self.assertIsNone(data["drifted"])
            self.assertEqual(n_calls, 0)

    def test_clean_baseline_still_diffs(self) -> None:
        # control: no errors, incomplete False -> diff runs normally
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            proj = td / "proj"
            proj.mkdir()
            (proj / "a.txt").write_text("x\n", encoding="utf-8")
            base = st.compute_baseline(proj)
            base["errors"] = []
            base["incomplete"] = False
            rc, data, n_calls = self._run_diff(base, proj, td)
            self.assertEqual(n_calls, 1)
            self.assertIn("drifted", data)


class TestV3EmptyFinalPlanLedger(unittest.TestCase):
    """V3-04: empty/whitespace final plan blocks the ledger; non-empty passes."""

    def _make_ledger(self, ex: pathlib.Path, final_content) -> None:
        _setup_round_dir(ex)
        (ex / "r2-agent-b.md").write_text(
            "全面达成一致（零剩余纷争）\n- A-01: 同意\n- B-01: 同意\n", encoding="utf-8")
        if final_content is not None:
            (ex / "final-plan.md").write_text(final_content, encoding="utf-8")

    def test_zero_byte_and_whitespace_final_block_ok(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            for label, content in (("empty", ""), ("whitespace", "   \n\n\t\n")):
                with self.subTest(label=label):
                    ex = pathlib.Path(td) / label
                    ex.mkdir()
                    self._make_ledger(ex, content)
                    res = st.check_ledger(ex)
                    self.assertFalse(res["ok"], label)
                    self.assertTrue(res["empty_final_plan"], label)
                    # never falls back to the historical R2+ A mapping
                    self.assertEqual(res["target_file"], "final-plan.md", label)

    def test_nonempty_zero_finding_final_passes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ok"
            ex.mkdir()
            # non-empty, full ID coverage, no dispute/status words -> valid ledger
            self._make_ledger(ex, "# 终稿\nA-01 B-01 全部采纳，无剩余纷争。\n")
            res = st.check_ledger(ex)
            self.assertTrue(res["ok"], res)
            self.assertFalse(res["empty_final_plan"])

    def test_status_records_empty_final_anomaly(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            self._make_ledger(ex, "")
            s = st.inspect_exchange_status(ex)
            self.assertTrue(any("final-plan.md is empty" in a for a in s["anomalies"]), s["anomalies"])
            # overwrite guard stays True even though the plan is empty
            self.assertTrue(s["overwrite_guards"]["final_plan_exists"])

    def test_no_final_plan_has_no_empty_anomaly(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            self._make_ledger(ex, None)  # no final-plan.md
            s = st.inspect_exchange_status(ex)
            self.assertFalse(any("final-plan.md is empty" in a for a in s["anomalies"]), s["anomalies"])
            res = st.check_ledger(ex)
            self.assertFalse(res["empty_final_plan"])
            # falls back to the R2 A map legitimately
            self.assertTrue(res["ok"], res)


class TestV3HugeRoundMemoryFlat(unittest.TestCase):
    """V3-06: fixed report count, 10x max round number -> flat memory (no O(k))."""

    def _make_exchange(self, ex: pathlib.Path, max_round: int) -> None:
        (ex / "00-task.md").write_text("# task\n", encoding="utf-8")
        (ex / "r1-agent-a.md").write_text("A-01\n", encoding="utf-8")
        (ex / "r1-agent-b.md").write_text("盲审自证\nB-01\n", encoding="utf-8")
        (ex / f"r{max_round}-agent-a.md").write_text("A-01\n", encoding="utf-8")
        (ex / f"r{max_round}-agent-b.md").write_text("B-01\n", encoding="utf-8")

    @staticmethod
    def _peak(ex: pathlib.Path) -> int:
        tracemalloc.start()
        try:
            st.inspect_exchange_status(ex)
            _cur, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        return peak

    def test_memory_does_not_scale_with_max_round(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            ex_small = td / "small"
            ex_small.mkdir()
            self._make_exchange(ex_small, 100_000)
            ex_big = td / "big"
            ex_big.mkdir()
            self._make_exchange(ex_big, 1_000_000)
            peak_small = self._peak(ex_small)
            peak_big = self._peak(ex_big)
            # 10x the round number must NOT multiply memory (O(M) interval step,
            # not O(k)). Generous 4x relative bound + absolute floor for jitter.
            self.assertLess(peak_big, max(peak_small * 4, 500_000),
                            f"small={peak_small} big={peak_big}")


class TestF02StructuredSignOffAndSoftDisputes(unittest.TestCase):
    """F-02: structured sign-off coverage, evidence gate, soft objections & retraction."""

    def _setup_r2(self, ex: pathlib.Path, b_body: str) -> dict:
        anc = f"[ID-ANCHOR] task=f02-demo | stage=design | round=R2 | digest={st.compute_anchor_digest('f02-demo', 'design', 2)}"
        _write_lf(ex / "00-task.md", "# task\n- **任务标识（Slug）**：`f02-demo`\n")
        _write_lf(ex / "r1-agent-a.md", "A-01 high\nA-02 med\n")
        _write_lf(ex / "r1-agent-b.md", "盲审自证\nB-01 med\n")
        _write_lf(
            ex / "r2-agent-a.md",
            f"{anc}\nA-01 高 PENDING_B\nA-02 中 DISPUTED\nB-01 中 FROZEN\n",
        )
        _write_lf(ex / "r2-agent-b.md", f"{anc}\n{b_body}")
        return st.inspect_exchange_status(ex)

    def test_seven_signoff_scenarios(self) -> None:
        cases = [
            (
                "missing_pending_a02",
                "全面达成一致（零剩余纷争）\n"
                "| 编号 | 表态枚举 | 独立依据 | 最终处置建议 |\n"
                "| --- | --- | --- | --- |\n"
                "| A-01 | 同意 | src.py:12 链路实证 | 采纳 |\n",
                "BRANCH_A_CONTINUE_NEXT_ROUND",
                "missing_pending_ids",
            ),
            (
                "bare_e1_without_observation",
                "全面达成一致（零剩余纷争）\n"
                "| 编号 | 表态枚举 | 独立依据 | 最终处置建议 |\n"
                "| --- | --- | --- | --- |\n"
                "| A-01 | 同意 | E1 | 采纳 |\n"
                "| A-02 | 认账 | 已核实 | 采纳 |\n",
                "BRANCH_A_CONTINUE_NEXT_ROUND",
                "missing_evidence_ids",
            ),
            (
                "generic_empty_body",
                "全面达成一致（零剩余纷争）\n见以上汇总\n",
                "BRANCH_A_CONTINUE_NEXT_ROUND",
                "missing_pending_ids",
            ),
            (
                "prose_only_missing_table",
                "全面达成一致（零剩余纷争）\n"
                "- A-01：部分同意，建议改为方案Y，保留意见（src.py:12）\n"
                "- A-02：暂缓，尚待核实（src.py:45）\n",
                "BRANCH_A_CONTINUE_NEXT_ROUND",
                "missing_table",
            ),
            (
                "unknown_stance_enum",
                "全面达成一致（零剩余纷争）\n"
                "| 编号 | 表态枚举 | 独立依据 | 最终处置建议 |\n"
                "| --- | --- | --- | --- |\n"
                "| A-01 | 勉强接受 | src.py:12 | 采纳 |\n"
                "| A-02 | 同意 | src.py:45 | 采纳 |\n",
                "BRANCH_A_CONTINUE_NEXT_ROUND",
                "invalid_stance_ids",
            ),
            (
                "complete_valid_signoff",
                "全面达成一致（零剩余纷争）\n"
                "| 编号 | 表态枚举 | 独立依据 | 最终处置建议 |\n"
                "| --- | --- | --- | --- |\n"
                "| A-01 | 同意 | src.py:12 核验确认 | 采纳 |\n"
                "| A-02 | 认账 | test_demo.py:36 复现确认 | 采纳 |\n",
                "BRANCH_B_READY_FOR_FINAL_PLAN",
                None,
            ),
            (
                "retracted_prior_rebuttal_closes",
                "全面达成一致（零剩余纷争）\n"
                "已同意并撤回此前的「源码反驳」。\n"
                "| 编号 | 表态枚举 | 独立依据 | 最终处置建议 |\n"
                "| --- | --- | --- | --- |\n"
                "| A-01 | 同意 | src.py:12 核验确认 | 采纳 |\n"
                "| A-02 | 认账 | test_demo.py:36 复现确认 | 采纳 |\n",
                "BRANCH_B_READY_FOR_FINAL_PLAN",
                None,
            ),
        ]
        for label, body, expected_rec, check_field in cases:
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory() as td:
                    ex = pathlib.Path(td) / "ex"
                    ex.mkdir()
                    res = self._setup_r2(ex, body)
                    self.assertEqual(res["recommendation"], expected_rec, (label, res))
                    if check_field:
                        self.assertTrue(res["b_analysis"]["structured_signoff"][check_field], (label, res))


class TestF03FinalPlanDispositionConsistency(unittest.TestCase):
    """F-03: B unfreeze right + final-plan disposition consistency vs latest bilateral sign-off."""

    def test_unfreeze_pulls_back_to_dispute(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            anc = f"[ID-ANCHOR] task=f03-demo | stage=design | round=R2 | digest={st.compute_anchor_digest('f03-demo', 'design', 2)}"
            _write_lf(ex / "00-task.md", "# task\n- **任务标识（Slug）**：`f03-demo`\n")
            _write_lf(ex / "r1-agent-a.md", "A-01\n")
            _write_lf(ex / "r1-agent-b.md", "盲审自证\nB-01\n")
            _write_lf(ex / "r2-agent-a.md", f"{anc}\nA-01 高 FROZEN\nB-01 高 PENDING_B\n")
            _write_lf(
                ex / "r2-agent-b.md",
                f"{anc}\n"
                "全面达成一致（零剩余纷争）\n"
                "| 编号 | 表态枚举 | 独立依据 | 最终处置建议 |\n"
                "| --- | --- | --- | --- |\n"
                "| A-01 | 解冻 | src.py:99 合并方案丢失约束 | 采纳 |\n"
                "| B-01 | 同意 | src.py:20 核验一致 | 采纳 |\n",
            )
            s = st.inspect_exchange_status(ex)
            self.assertEqual(s["b_analysis"]["structured_signoff"]["unfreeze_ids"], ["A-1"])
            self.assertEqual(s["recommendation"], "BRANCH_A_CONTINUE_NEXT_ROUND")

    def test_final_plan_reversal_and_conflict_blocked_override_allowed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            _write_lf(ex / "r1-agent-a.md", "A-01\n")
            _write_lf(ex / "r1-agent-b.md", "盲审自证\nB-01\n")
            _write_lf(ex / "r2-agent-a.md", "A-01 高 PENDING_B\nB-01 高 PENDING_B\n")
            _write_lf(
                ex / "r2-agent-b.md",
                "全面达成一致（零剩余纷争）\n"
                "| 编号 | 表态枚举 | 独立依据 | 最终处置建议 |\n"
                "| --- | --- | --- | --- |\n"
                "| A-01 | 同意 | src.py:10 | 采纳 |\n"
                "| B-01 | 同意 | src.py:20 | 采纳 |\n",
            )
            # 1) Unilateral reversal of B-01 (ADOPT -> REJECT) without user decision -> blocked
            _write_lf(
                ex / "final-plan.md",
                "| 历史 ID | 讨论状态 | 实际处置 | 双签依据 |\n"
                "| --- | --- | --- | --- |\n"
                "| A-01 | FROZEN | 采纳 | r2 |\n"
                "| B-01 | FROZEN | 驳回 | r2 |\n",
            )
            led1 = st.check_ledger(ex)
            self.assertFalse(led1["ok"])
            self.assertEqual(led1["status"], "DISPOSITION_MISMATCH")
            self.assertEqual(len(led1["disposition_mismatches"]), 1)

            # 2) Same ID listed with conflicting dispositions -> blocked
            _write_lf(
                ex / "final-plan.md",
                "| 历史 ID | 讨论状态 | 实际处置 | 双签依据 |\n"
                "| --- | --- | --- | --- |\n"
                "| A-01 | FROZEN | 采纳 | r2 |\n"
                "| B-01 | FROZEN | 采纳 | r2 |\n"
                "| B-01 | FROZEN | 驳回 | r2 |\n",
            )
            led2 = st.check_ledger(ex)
            self.assertFalse(led2["ok"])
            self.assertEqual(led2["conflicting_dispositions"], ["B-1"])

            # 3) Explicit ASCII approval token justifies override -> allowed
            _write_lf(
                ex / "final-plan.md",
                "| 历史 ID | 讨论状态 | 实际处置 | 双签依据 |\n"
                "| --- | --- | --- | --- |\n"
                "| A-01 | FROZEN | 采纳 | r2 |\n"
                "| B-01 | FROZEN | 驳回 | [USER-APPROVED] 用户拍板取消该项 |\n",
            )
            led3 = st.check_ledger(ex)
            self.assertTrue(led3["ok"], led3)
            self.assertEqual(led3["status"], "OK")


class TestF04GitChangedFilesManifest(unittest.TestCase):
    """F-04: structured changed_files across committed changes, worktree edits & missing commits."""

    def test_committed_worktree_and_missing_commit_diff(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = pathlib.Path(td) / "repo"
            _clone_empty_git_repo(repo)
            _write_lf(repo / "keep.txt", "v1\n")
            _write_lf(repo / "dirty.txt", "d1\n")
            subprocess.run(["git", "-C", str(repo), "add", "."], capture_output=True, check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "c1"], capture_output=True, check=True)
            # Dirty file modified before baseline
            _write_lf(repo / "dirty.txt", "d2\n")
            saved = st.compute_baseline(repo)

            # 1) HEAD unchanged: existing dirty file modified again + new untracked file
            _write_lf(repo / "dirty.txt", "d3\n")
            _write_lf(repo / "added.txt", "new\n")
            cur1 = st.compute_baseline(repo)
            cf1, comp1, _w1 = st.compute_changed_files(saved, cur1, target=repo)
            self.assertTrue(comp1)
            paths1 = {c["path"]: c["status"] for c in cf1}
            self.assertEqual(paths1.get("dirty.txt"), "modified")
            self.assertEqual(paths1.get("added.txt"), "added")

            # 2) HEAD changed & clean worktree: commit diff still recovers changed files
            _write_lf(repo / "keep.txt", "v2\n")
            subprocess.run(["git", "-C", str(repo), "add", "."], capture_output=True, check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "c2"], capture_output=True, check=True)
            cur2 = st.compute_baseline(repo)
            self.assertEqual(cur2["status_porcelain"], [])
            cf2, comp2, _w2 = st.compute_changed_files(saved, cur2, target=repo)
            self.assertTrue(comp2)
            paths2 = {c["path"] for c in cf2}
            self.assertIn("keep.txt", paths2)
            self.assertIn("added.txt", paths2)

            # 3) Unreachable old commit -> diff_complete=False (never masquerade as zero changes)
            fake_saved = dict(saved, head_full="0" * 40, head="0000000")
            _cf3, comp3, warns3 = st.compute_changed_files(fake_saved, cur2, target=repo)
            self.assertFalse(comp3)
            self.assertTrue(warns3)


class TestF05F09UnifiedDecisionsAndAnchor(unittest.TestCase):
    """F-05 & F-09: R1 zero-finding fast-close, NOT_READY ledger, R3 breaker, verify dir & anchor."""

    def test_r1_zero_findings_and_ledger_not_ready(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            _write_lf(ex / "00-task.md", "# task\n")
            _write_lf(ex / "r1-agent-a.md", "本轮独立审查 0 项问题。\n")
            _write_lf(ex / "r1-agent-b.md", "盲审自证：零发现。\n")
            s = st.inspect_exchange_status(ex)
            self.assertEqual(s["decision"], "R1_FAST_CLOSE_ELIGIBLE")
            self.assertEqual(s["recommendation"], "R1_FAST_CLOSE_ELIGIBLE")
            led = st.check_ledger(ex)
            self.assertFalse(led["ok"])
            self.assertEqual(led["status"], "NOT_READY")

    def test_r3_circuit_breaker_and_verify_states(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = pathlib.Path(td)
            # R3 still disputed -> USER_DECIDE circuit breaker
            ex = td_p / "design"
            ex.mkdir()
            _write_lf(ex / "00-task.md", "# task\n- **任务标识（Slug）**：`r3-demo`\n")
            for r in (1, 2, 3):
                anc_r = f"[ID-ANCHOR] task=r3-demo | stage=design | round=R{r} | digest={st.compute_anchor_digest('r3-demo', 'design', r)}"
                prefix = f"{anc_r}\n" if r >= 2 else ""
                _write_lf(ex / f"r{r}-agent-a.md", f"{prefix}A-01 高 DISPUTED\n")
                _write_lf(ex / f"r{r}-agent-b.md", f"{prefix}盲审自证\n仍有 1 项实质纷争\n- A-01: 源码反驳\n")
            s3 = st.inspect_exchange_status(ex)
            self.assertEqual(s3["decision"], "USER_DECIDE")
            self.assertEqual(s3["recommendation"], "USER_DECIDE")

            # verify-v1 bilateral pass -> VERIFY_PASS
            v1 = td_p / "verify-v1"
            v1.mkdir()
            _write_lf(v1 / "00-task.md", "# 改后复验轮次 verify-v1\n")
            _write_lf(v1 / "r1-agent-a.md", "改后复验通过（0 阻断）\n")
            _write_lf(v1 / "r1-agent-b.md", "盲审自证\n改后复验通过（0 阻断）\n")
            sv = st.inspect_exchange_status(v1)
            self.assertEqual(sv["decision"], "VERIFY_PASS")
            self.assertEqual(sv["recommendation"], "VERIFY_PASS")

            # verify-v1 with P0 -> VERIFY_BLOCKED
            _write_lf(v1 / "r1-agent-b.md", "盲审自证\n改后复验不通过（发现 1 项 P0 阻断）\nB-01 高\n")
            sv2 = st.inspect_exchange_status(v1)
            self.assertEqual(sv2["decision"], "VERIFY_BLOCKED")

    def test_anchor_binding_and_expected_round_overwrite_guard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            dig_a = st.compute_anchor_digest("proj-a", "design", 2, "abc123", "A-01")
            dig_b = st.compute_anchor_digest("proj-b", "design", 2, "abc123", "A-01")
            _write_lf(ex / "00-task.md", "# task\n")
            _write_lf(ex / "r1-agent-a.md", "A-01\n")
            _write_lf(ex / "r1-agent-b.md", "盲审自证\nB-01\n")
            _write_lf(
                ex / "r2-agent-a.md",
                f"[ID-ANCHOR] task=proj-a | stage=design | round=R2 | digest={dig_a}\nA-01 高 PENDING_B\n",
            )
            # Wrong task anchor pasted -> anomaly blocks sign-off
            _write_lf(
                ex / "r2-agent-b.md",
                f"[ID-ANCHOR] task=proj-b | stage=design | round=R2 | digest={dig_b}\n"
                "全面达成一致（零剩余纷争）\n"
                "| 编号 | 表态枚举 | 独立依据 | 最终处置建议 |\n"
                "| --- | --- | --- | --- |\n"
                "| A-01 | 同意 | src.py:12 | 采纳 |\n",
            )
            s_bad = st.inspect_exchange_status(ex, expected_round=2)
            self.assertFalse(s_bad["b_analysis"]["anchor_check"]["matched"])
            self.assertEqual(s_bad["recommendation"], "RESOLVE_ANOMALIES_FIRST")

            # Matching anchor + existing r3-agent-a.md -> expected_round=2 detects next_a_exists=True (F-09)
            _write_lf(
                ex / "r2-agent-b.md",
                f"[ID-ANCHOR] task=proj-a | stage=design | round=R2 | digest={dig_a}\n"
                "全面达成一致（零剩余纷争）\n"
                "| 编号 | 表态枚举 | 独立依据 | 最终处置建议 |\n"
                "| --- | --- | --- | --- |\n"
                "| A-01 | 同意 | src.py:12 | 采纳 |\n",
            )
            _write_lf(ex / "r3-agent-a.md", "A-01\n")
            s_guard = st.inspect_exchange_status(ex, expected_round=2)
            self.assertTrue(s_guard["overwrite_guards"]["next_a_exists"])
            self.assertEqual(s_guard["overwrite_guards"]["base_round"], 2)


class TestF06F10F13F14BootstrapUsableAndCache(unittest.TestCase):
    """F-06/F-10/F-13/F-14: init-info, usable_for_diff, Plan Y git proc budget & read cache."""

    def test_init_info_and_usable_for_diff_warn(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj = pathlib.Path(td) / "proj"
            proj.mkdir()
            with mock.patch.object(st, "MAX_BASELINE_FILES", 5):
                for i in range(6):
                    _write_lf(proj / f"f{i}.txt", "ok\n")
                out, err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = st.main(["init-info", "--target", str(proj), "--project", "demo", "--task", "opt"])
                self.assertEqual(rc, 0)
                data = json.loads(out.getvalue())
                self.assertFalse(data["baseline"]["usable_for_diff"])
                self.assertFalse(data["baseline_summary"]["usable_for_diff"])
                self.assertIn("NOT usable for diff-baseline", err.getvalue())

    def test_plan_y_git_subprocess_count_and_check_round_single_read(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = pathlib.Path(td)
            repo = td_p / "repo"
            _clone_empty_git_repo(repo)
            _write_lf(repo / "a.txt", "hello\n")
            subprocess.run(["git", "-C", str(repo), "add", "a.txt"], capture_output=True, check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "init"], capture_output=True, check=True)

            calls: list[list[str]] = []
            real_run = st.subprocess.run

            def spy_run(cmd, *a, **kw):
                calls.append(list(cmd))
                return real_run(cmd, *a, **kw)

            with mock.patch.object(st.subprocess, "run", spy_run):
                base = st.compute_baseline(repo)
            self.assertEqual(base["mode"], "git")
            self.assertTrue(base["usable_for_diff"])
            self.assertEqual(len(base["head_full"]), 40)
            self.assertEqual(base["head"], base["head_full"][:7])
            self.assertNotEqual(base["head_full"], base["branch"])
            # Plan Y: <=3 git subprocesses (probe + status v1 + single merged rev-parse)
            self.assertLessEqual(len(calls), 3, calls)
            self.assertTrue(all("--porcelain=v2" not in c for c in calls))

            # check-round shares one file cache -> each report read at most once
            ex = td_p / "ex"
            ex.mkdir()
            anc2 = f"[ID-ANCHOR] task=cr-demo | stage=design | round=R2 | digest={st.compute_anchor_digest('cr-demo', 'design', 2)}"
            _write_lf(ex / "00-task.md", "# task\n- **任务标识（Slug）**：`cr-demo`\n")
            _write_lf(ex / "r1-agent-a.md", "A-01\n")
            _write_lf(ex / "r1-agent-b.md", "盲审自证\nB-01\n")
            _write_lf(ex / "r2-agent-a.md", f"{anc2}\nA-01 高 PENDING_B\nB-01 高 FROZEN\n")
            _write_lf(
                ex / "r2-agent-b.md",
                f"{anc2}\n"
                "全面达成一致（零剩余纷争）\n"
                "| 编号 | 表态枚举 | 独立依据 | 最终处置建议 |\n"
                "| --- | --- | --- | --- |\n"
                "| A-01 | 同意 | a.txt:1 确认 | 采纳 |\n",
            )
            reads: dict[str, int] = {}
            real_read_text = pathlib.Path.read_text

            def counting_read(self, *a, **kw):
                reads[self.name] = reads.get(self.name, 0) + 1
                return real_read_text(self, *a, **kw)

            out, err = io.StringIO(), io.StringIO()
            with mock.patch.object(pathlib.Path, "read_text", counting_read):
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = st.main(["check-round", str(ex)])
            self.assertEqual(rc, 0)
            payload = json.loads(out.getvalue())
            self.assertEqual(payload["status"]["decision"], "READY_FOR_FINAL")
            self.assertTrue(payload["ledger"]["ok"])
            for fname in ("r1-agent-a.md", "r1-agent-b.md", "r2-agent-a.md", "r2-agent-b.md"):
                self.assertEqual(reads.get(fname, 0), 1, (fname, reads))


class TestVerifyV1FormalTemplateContracts(unittest.TestCase):
    """B-01..B-06 end-to-end contract tests using REAL formal headers from references/templates-debate.md."""

    @classmethod
    def setUpClass(cls) -> None:
        tpl_path = pathlib.Path(__file__).resolve().parent.parent / "references" / "templates-debate.md"
        tpl = tpl_path.read_text(encoding="utf-8")
        # Extract the exact formal sign-off header & final-plan header from the live template
        signoff_hdr = next(ln.strip() for ln in tpl.splitlines() if "表态枚举(" in ln and "最终处置建议(" in ln)
        final_hdr = next(ln.strip() for ln in tpl.splitlines() if "讨论状态(FROZEN)" in ln and "实际处置(" in ln)
        task_slug_line = next(ln.strip() for ln in tpl.splitlines() if "任务标识（Slug）" in ln and "<TASK_SLUG>" in ln)
        cls.FORMAL_SIGNOFF_HDR = signoff_hdr.strip("` ")
        cls.FORMAL_FINAL_HDR = final_hdr.strip("` ")
        cls.FORMAL_TASK_SLUG_LINE = task_slug_line

    def test_b01_formal_signoff_header_and_defer_disposition_converge(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            anc2 = f"[ID-ANCHOR] task=tpl | stage=design | round=R2 | digest={st.compute_anchor_digest('tpl', 'design', 2)}"
            _write_lf(ex / "00-task.md", "# task\n- **任务标识（Slug）**：`tpl`\n")
            _write_lf(ex / "r1-agent-a.md", "A-01\n")
            _write_lf(ex / "r1-agent-b.md", "盲审自证\nB-01\n")
            _write_lf(ex / "r2-agent-a.md", f"{anc2}\nA-01 高 PENDING_B\nB-01 中 PENDING_B\n")
            # Formal header contains '暂缓' AND B-01 legitimately agrees on disposition '暂缓'
            _write_lf(
                ex / "r2-agent-b.md",
                f"{anc2}\n"
                "全面达成一致（零剩余纷争）\n"
                f"{self.FORMAL_SIGNOFF_HDR}\n"
                "| :--- | :---: | :--- | :---: |\n"
                "| A-01 | 同意 | scripts/audit_state.py:12 核验成立 | 采纳 |\n"
                "| B-01 | 认账 | [E1-OBS] 内存复现 3 次均返回 ok=True，暂不开启回调 | 暂缓 |\n",
            )
            s = st.inspect_exchange_status(ex)
            self.assertEqual(s["anomalies"], [])
            self.assertEqual(s["b_analysis"]["body_dispute_signal_lines"], [])
            self.assertEqual(s["decision"], "READY_FOR_FINAL")
            self.assertEqual(s["recommendation"], "BRANCH_B_READY_FOR_FINAL_PLAN")

    def test_b02_missing_table_missing_disp_and_explicit_evidence_token_gate(self) -> None:
        anc2 = f"[ID-ANCHOR] task=b02 | stage=design | round=R2 | digest={st.compute_anchor_digest('b02', 'design', 2)}"
        bad_bodies = [
            ("prose_bypass", "全面达成一致（零剩余纷争）\nA-01 勉强接受，依据 src.py:12\n"),
            (
                "missing_disp_col",
                "全面达成一致（零剩余纷争）\n"
                "| 编号 | 表态枚举 | 独立依据 |\n"
                "| --- | --- | --- |\n"
                "| A-01 | 同意 | src.py:12 |\n",
            ),
            (
                "plain_chinese_boilerplate",
                "全面达成一致（零剩余纷争）\n"
                f"{self.FORMAL_SIGNOFF_HDR}\n"
                "| :--- | :---: | :--- | :---: |\n"
                "| A-01 | 同意 | 已核验确认无误 | 采纳 |\n",
            ),
            (
                "plain_chinese_untested",
                "全面达成一致（零剩余纷争）\n"
                f"{self.FORMAL_SIGNOFF_HDR}\n"
                "| :--- | :---: | :--- | :---: |\n"
                "| A-01 | 同意 | 暂未测试 | 采纳 |\n",
            ),
            (
                "plain_chinese_not_actually_tested",
                "全面达成一致（零剩余纷争）\n"
                f"{self.FORMAL_SIGNOFF_HDR}\n"
                "| :--- | :---: | :--- | :---: |\n"
                "| A-01 | 同意 | 未实际测试 | 采纳 |\n",
            ),
            (
                "plain_chinese_plan_with_digits",
                "全面达成一致（零剩余纷争）\n"
                f"{self.FORMAL_SIGNOFF_HDR}\n"
                "| :--- | :---: | :--- | :---: |\n"
                "| A-01 | 同意 | 计划之后再测试 3 次 | 采纳 |\n",
            ),
            (
                "plain_chinese_without_token_or_loc",
                "全面达成一致（零剩余纷争）\n"
                f"{self.FORMAL_SIGNOFF_HDR}\n"
                "| :--- | :---: | :--- | :---: |\n"
                "| A-01 | 同意 | 实测 3 次均返回 ok=True | 采纳 |\n",
            ),
            (
                "e1_obs_token_empty",
                "全面达成一致（零剩余纷争）\n"
                f"{self.FORMAL_SIGNOFF_HDR}\n"
                "| :--- | :---: | :--- | :---: |\n"
                "| A-01 | 同意 | [E1-OBS] | 采纳 |\n",
            ),
            (
                "e1_obs_token_too_short",
                "全面达成一致（零剩余纷争）\n"
                f"{self.FORMAL_SIGNOFF_HDR}\n"
                "| :--- | :---: | :--- | :---: |\n"
                "| A-01 | 同意 | [E1-OBS] ok=1 | 采纳 |\n",
            ),
            (
                "e1_obs_token_punctuation_only",
                "全面达成一致（零剩余纷争）\n"
                f"{self.FORMAL_SIGNOFF_HDR}\n"
                "| :--- | :---: | :--- | :---: |\n"
                "| A-01 | 同意 | [E1-OBS] -------- | 采纳 |\n",
            ),
            (
                "e1_obs_token_single_digit_and_dots",
                "全面达成一致（零剩余纷争）\n"
                f"{self.FORMAL_SIGNOFF_HDR}\n"
                "| :--- | :---: | :--- | :---: |\n"
                "| A-01 | 同意 | [E1-OBS] 1..... | 采纳 |\n",
            ),
            (
                "e1_obs_token_not_at_start",
                "全面达成一致（零剩余纷争）\n"
                f"{self.FORMAL_SIGNOFF_HDR}\n"
                "| :--- | :---: | :--- | :---: |\n"
                "| A-01 | 同意 | 补充说明 [E1-OBS] 内存复现返回 ok=True | 采纳 |\n",
            ),
            (
                "multi_disp_in_signoff_cell",
                "全面达成一致（零剩余纷争）\n"
                f"{self.FORMAL_SIGNOFF_HDR}\n"
                "| :--- | :---: | :--- | :---: |\n"
                "| A-01 | 同意 | src.py:12 核验成立 | 采纳/驳回 |\n",
            ),
        ]
        for label, body in bad_bodies:
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory() as td:
                    ex = pathlib.Path(td) / "ex"
                    ex.mkdir()
                    _write_lf(ex / "00-task.md", "# task\n- **任务标识（Slug）**：`b02`\n")
                    _write_lf(ex / "r1-agent-a.md", "A-01\n")
                    _write_lf(ex / "r1-agent-b.md", "盲审自证\n")
                    _write_lf(ex / "r2-agent-a.md", f"{anc2}\nA-01 高 PENDING_B\n")
                    _write_lf(ex / "r2-agent-b.md", f"{anc2}\n{body}")
                    s = st.inspect_exchange_status(ex)
                    self.assertNotEqual(s["decision"], "READY_FOR_FINAL", (label, s))
                    self.assertFalse(s["b_analysis"]["structured_signoff"]["ok"], (label, s))
        # Positive guards: concrete code/symbol locations OR explicit '[E1-OBS]' + >=6 non-ws substantive chars
        for good_ev in (
            "scripts/audit_state.py:12 核验成立",
            "L12-L20 链路核实",
            "第12行边界条件",
            "check_ledger() 逻辑确认",
            "[E1-OBS] 实测退出码 0，耗时 15ms",
            "[E1-OBS] 内存复现 3 次均返回 ok=True",
            "[E1-OBS] ok=123",
            "**[E1-OBS]** 测试未通过，退出码 1",
        ):
            self.assertTrue(st._is_valid_evidence_cell(good_ev), good_ev)
        # Formal template headers MUST NOT contain explicit tokens
        for tok in ("USER-APPROVED", "RE-SIGNED", "USER-REVOKED", "E1-OBS"):
            self.assertNotIn(tok, self.FORMAL_SIGNOFF_HDR)
            self.assertNotIn(tok, self.FORMAL_FINAL_HDR)

    def test_b03_formal_final_plan_explicit_tokens_and_revocation_override(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            anc2 = f"[ID-ANCHOR] task=b03 | stage=design | round=R2 | digest={st.compute_anchor_digest('b03', 'design', 2)}"
            _write_lf(ex / "00-task.md", "# task\n- **任务标识（Slug）**：`b03`\n")
            _write_lf(ex / "r1-agent-a.md", "A-01\n")
            _write_lf(ex / "r1-agent-b.md", "盲审自证\nB-01\n")
            _write_lf(ex / "r2-agent-a.md", f"{anc2}\nA-01 高 PENDING_B\nB-01 高 PENDING_B\n")
            _write_lf(
                ex / "r2-agent-b.md",
                f"{anc2}\n全面达成一致（零剩余纷争）\n"
                f"{self.FORMAL_SIGNOFF_HDR}\n"
                "| :--- | :---: | :--- | :---: |\n"
                "| A-01 | 同意 | src.py:10 | 采纳 |\n"
                "| B-01 | 同意 | src.py:20 | 采纳 |\n",
            )
            # 1) Plain natural-language Chinese without explicit ASCII token MUST fail (both table and revision section)
            for plain_cn in (
                "r2 签收",
                "用户裁决驳回",
                "已获用户裁决取消",
                "用户裁决：审批中",
                "待用户裁决",
                "未获用户裁决",
                "已撤回用户裁决",
            ):
                with self.subTest(plain_cn=plain_cn):
                    _write_lf(
                        ex / "final-plan.md",
                        f"{self.FORMAL_FINAL_HDR}\n"
                        "| :--- | :--- | :---: | :---: | :--- |\n"
                        "| A-01 | F-01 | FROZEN | 采纳 | r2 签收 |\n"
                        f"| B-01 | F-02 | FROZEN | 驳回 | {plain_cn} |\n\n"
                        "## 用户终审修订\n\n"
                        f"- B-01：{plain_cn}\n",
                    )
                    led_cn = st.check_ledger(ex)
                    self.assertFalse(led_cn["ok"], (plain_cn, led_cn))
                    self.assertEqual(led_cn["status"], "DISPOSITION_MISMATCH", (plain_cn, led_cn))
                    self.assertEqual([m["id"] for m in led_cn["disposition_mismatches"]], ["B-1"])

            # 2) Only A-01 carries [USER-APPROVED] -> B-01 reversal STILL blocked; token in non-basis column MUST NOT grant
            _write_lf(
                ex / "final-plan.md",
                f"{self.FORMAL_FINAL_HDR}\n"
                "| :--- | :--- | :---: | :---: | :--- |\n"
                "| A-01 | F-01 | FROZEN | 驳回 | [USER-APPROVED] 取消 A-01 |\n"
                "| B-01 | F-02 [USER-APPROVED] | FROZEN | 驳回 | r2 签收 |\n",
            )
            led2 = st.check_ledger(ex)
            self.assertFalse(led2["ok"], led2)
            self.assertEqual([m["id"] for m in led2["disposition_mismatches"]], ["B-1"])

            # 3) Single cell '采纳/驳回' -> conflicting disposition blocked
            _write_lf(
                ex / "final-plan.md",
                f"{self.FORMAL_FINAL_HDR}\n"
                "| :--- | :--- | :---: | :---: | :--- |\n"
                "| A-01 | F-01 | FROZEN | 采纳 | r2 签收 |\n"
                "| B-01 | F-02 | FROZEN | 采纳/驳回 | r2 签收 |\n",
            )
            led3 = st.check_ledger(ex)
            self.assertFalse(led3["ok"], led3)
            self.assertEqual(led3["conflicting_dispositions"], ["B-1"])

            # 4) B-01 only mentioned in prose but missing from disposition table -> blocked
            _write_lf(
                ex / "final-plan.md",
                f"{self.FORMAL_FINAL_HDR}\n"
                "| :--- | :--- | :---: | :---: | :--- |\n"
                "| A-01 | F-01 | FROZEN | 采纳 | r2 签收 |\n\n"
                "正文中顺带提及 B-01 [USER-APPROVED] 但未在核对表给处置。\n",
            )
            led4 = st.check_ledger(ex)
            self.assertFalse(led4["ok"], led4)
            self.assertIn("B-1", led4["missing_disposition_ids"])

            # 5) Exact [USER-APPROVED] or [RE-SIGNED] in basis column OR in '## 用户终审修订' pointing to B-01 -> passes
            for tok in ("[USER-APPROVED]", "[RE-SIGNED]"):
                with self.subTest(table_token=tok):
                    _write_lf(
                        ex / "final-plan.md",
                        f"{self.FORMAL_FINAL_HDR}\n"
                        "| :--- | :--- | :---: | :---: | :--- |\n"
                        "| A-01 | F-01 | FROZEN | 采纳 | r2 签收 |\n"
                        f"| B-01 | F-02 | FROZEN | 驳回 | {tok} 用户拍板取消 |\n",
                    )
                    self.assertTrue(st.check_ledger(ex)["ok"])

                with self.subTest(section_token=tok):
                    _write_lf(
                        ex / "final-plan.md",
                        f"{self.FORMAL_FINAL_HDR}\n"
                        "| :--- | :--- | :---: | :---: | :--- |\n"
                        "| A-01 | F-01 | FROZEN | 采纳 | r2 签收 |\n"
                        "| B-01 | F-02 | FROZEN | 驳回 | 见末尾修订 |\n\n"
                        "## 用户终审修订\n\n"
                        f"- B-01：{tok} 用户拍板取消\n",
                    )
                    self.assertTrue(st.check_ledger(ex)["ok"])

            # 6) Token outside exact '## 用户终审修订', indented child grant, or unrecognized '备注' column MUST NOT grant (verify-v9 B-01)
            out_of_scope_cases = [
                (
                    "plain_heading",
                    f"{self.FORMAL_FINAL_HDR}\n"
                    "| :--- | :--- | :---: | :---: | :--- |\n"
                    "| A-01 | F-01 | FROZEN | 采纳 | r2 签收 |\n"
                    "| B-01 | F-02 | FROZEN | 驳回 | r2 签收 |\n\n"
                    "## 普通说明\n\n- B-01：[USER-APPROVED]\n",
                ),
                (
                    "wrong_heading_user_decision",
                    f"{self.FORMAL_FINAL_HDR}\n"
                    "| :--- | :--- | :---: | :---: | :--- |\n"
                    "| A-01 | F-01 | FROZEN | 采纳 | r2 签收 |\n"
                    "| B-01 | F-02 | FROZEN | 驳回 | r2 签收 |\n\n"
                    "## 用户裁决\n\n- B-01：[USER-APPROVED]\n",
                ),
                (
                    "wrong_heading_user_decide",
                    f"{self.FORMAL_FINAL_HDR}\n"
                    "| :--- | :--- | :---: | :---: | :--- |\n"
                    "| A-01 | F-01 | FROZEN | 采纳 | r2 签收 |\n"
                    "| B-01 | F-02 | FROZEN | 驳回 | r2 签收 |\n\n"
                    "## 用户拍板\n\n- B-01：[USER-APPROVED]\n",
                ),
                (
                    "wrong_heading_pending_items",
                    f"{self.FORMAL_FINAL_HDR}\n"
                    "| :--- | :--- | :---: | :---: | :--- |\n"
                    "| A-01 | F-01 | FROZEN | 采纳 | r2 签收 |\n"
                    "| B-01 | F-02 | FROZEN | 驳回 | r2 签收 |\n\n"
                    "## 待用户裁决事项\n\n- B-01：[USER-APPROVED]\n",
                ),
                (
                    "indented_child_cannot_grant",
                    f"{self.FORMAL_FINAL_HDR}\n"
                    "| :--- | :--- | :---: | :---: | :--- |\n"
                    "| A-01 | F-01 | FROZEN | 采纳 | r2 签收 |\n"
                    "| B-01 | F-02 | FROZEN | 驳回 | r2 签收 |\n\n"
                    "## 用户终审修订\n\n"
                    "- B-01：背景说明\n"
                    "  - 补注：[USER-APPROVED]\n",
                ),
                (
                    "indented_child_repeating_id_cannot_grant",
                    f"{self.FORMAL_FINAL_HDR}\n"
                    "| :--- | :--- | :---: | :---: | :--- |\n"
                    "| A-01 | F-01 | FROZEN | 采纳 | r2 签收 |\n"
                    "| B-01 | F-02 | FROZEN | 驳回 | r2 签收 |\n\n"
                    "## 用户终审修订\n\n"
                    "- B-01：记录\n"
                    "  - B-01：[USER-APPROVED]\n",
                ),
                (
                    "signer_col_must_not_hijack_basis_col",
                    "| 历史 ID | 签收人 | 讨论状态(FROZEN) | 实际处置(采纳/驳回/暂缓/待拍板) | 双签或用户裁决依据 |\n"
                    "| :--- | :--- | :---: | :---: | :--- |\n"
                    "| A-01 | F-01 | FROZEN | 采纳 | r2 签收 |\n"
                    "| B-01 | 张三 [USER-APPROVED] | FROZEN | 驳回 | r2 签收 |\n",
                ),
                (
                    "unrecognized_remark_col_no_fallback",
                    "| 历史 ID | 归属终审编号 | 讨论状态(FROZEN) | 实际处置(采纳/驳回/暂缓/待拍板) | 备注 |\n"
                    "| :--- | :--- | :---: | :---: | :--- |\n"
                    "| A-01 | F-01 | FROZEN | 采纳 | r2 签收 |\n"
                    "| B-01 | F-02 | FROZEN | 驳回 | [USER-APPROVED] |\n",
                ),
            ]
            for label, plan_md in out_of_scope_cases:
                with self.subTest(out_of_scope=label):
                    _write_lf(ex / "final-plan.md", plan_md)
                    led_out = st.check_ledger(ex)
                    self.assertFalse(led_out["ok"], (label, led_out))
                    self.assertEqual([m["id"] for m in led_out["disposition_mismatches"]], ["B-1"])

            # 6b) Paired check: when '签收人' precedes real '双签或用户裁决依据', token in real basis col STILL grants
            _write_lf(
                ex / "final-plan.md",
                "| 历史 ID | 签收人 | 讨论状态(FROZEN) | 实际处置(采纳/驳回/暂缓/待拍板) | 双签或用户裁决依据 |\n"
                "| :--- | :--- | :---: | :---: | :--- |\n"
                "| A-01 | F-01 | FROZEN | 采纳 | r2 签收 |\n"
                "| B-01 | 张三 | FROZEN | 驳回 | [USER-APPROVED] 取消 |\n",
            )
            self.assertTrue(st.check_ledger(ex)["ok"])

            # 7) [USER-REVOKED] anywhere on item row or revision entry (incl. 2-col tables & '|' lines) ALWAYS overrides
            revoke_cases = [
                (
                    "same_cell_coexist",
                    f"{self.FORMAL_FINAL_HDR}\n"
                    "| :--- | :--- | :---: | :---: | :--- |\n"
                    "| A-01 | F-01 | FROZEN | 采纳 | r2 签收 |\n"
                    "| B-01 | F-02 | FROZEN | 驳回 | [USER-APPROVED] [USER-REVOKED] |\n",
                ),
                (
                    "same_row_other_col_revoke",
                    f"{self.FORMAL_FINAL_HDR}\n"
                    "| :--- | :--- | :---: | :---: | :--- |\n"
                    "| A-01 | F-01 | FROZEN | 采纳 | r2 签收 |\n"
                    "| B-01 | F-02 [USER-REVOKED] | FROZEN | 驳回 | [USER-APPROVED] |\n",
                ),
                (
                    "table_approve_then_section_revoke",
                    f"{self.FORMAL_FINAL_HDR}\n"
                    "| :--- | :--- | :---: | :---: | :--- |\n"
                    "| A-01 | F-01 | FROZEN | 采纳 | r2 签收 |\n"
                    "| B-01 | F-02 | FROZEN | 驳回 | [USER-APPROVED] |\n\n"
                    "## 用户终审修订\n\n"
                    "- B-01：[USER-REVOKED] 撤回先前裁决\n",
                ),
                (
                    "section_2col_table_revoke",
                    f"{self.FORMAL_FINAL_HDR}\n"
                    "| :--- | :--- | :---: | :---: | :--- |\n"
                    "| A-01 | F-01 | FROZEN | 采纳 | r2 签收 |\n"
                    "| B-01 | F-02 | FROZEN | 驳回 | [USER-APPROVED] |\n\n"
                    "## 用户终审修订\n\n"
                    "| 编号 | 令牌 |\n"
                    "| --- | --- |\n"
                    "| B-01 | [USER-REVOKED] |\n",
                ),
                (
                    "section_pipe_bullet_revoke",
                    f"{self.FORMAL_FINAL_HDR}\n"
                    "| :--- | :--- | :---: | :---: | :--- |\n"
                    "| A-01 | F-01 | FROZEN | 采纳 | r2 签收 |\n"
                    "| B-01 | F-02 | FROZEN | 驳回 | [USER-APPROVED] |\n\n"
                    "## 用户终审修订\n\n"
                    "- B-01 | [USER-REVOKED]\n",
                ),
                (
                    "indented_pipe_child_revoke",
                    f"{self.FORMAL_FINAL_HDR}\n"
                    "| :--- | :--- | :---: | :---: | :--- |\n"
                    "| A-01 | F-01 | FROZEN | 采纳 | r2 签收 |\n"
                    "| B-01 | F-02 | FROZEN | 驳回 | [USER-APPROVED] |\n\n"
                    "## 用户终审修订\n\n"
                    "- B-01：状态更新\n"
                    "  - 撤回 | [USER-REVOKED]\n",
                ),
                (
                    "loose_list_blank_line_indented_revoke",
                    f"{self.FORMAL_FINAL_HDR}\n"
                    "| :--- | :--- | :---: | :---: | :--- |\n"
                    "| A-01 | F-01 | FROZEN | 采纳 | r2 签收 |\n"
                    "| B-01 | F-02 | FROZEN | 驳回 | r2 签收 |\n\n"
                    "## 用户终审修订\n\n"
                    "- B-01：[USER-APPROVED]\n\n"
                    "  - 撤回 | [USER-REVOKED]\n",
                ),
                (
                    "non_revision_section_colon_revoke",
                    f"{self.FORMAL_FINAL_HDR}\n"
                    "| :--- | :--- | :---: | :---: | :--- |\n"
                    "| A-01 | F-01 | FROZEN | 采纳 | r2 签收 |\n"
                    "| B-01 | F-02 | FROZEN | 驳回 | [USER-APPROVED] |\n\n"
                    "## 普通说明\n\n"
                    "- B-01：[USER-REVOKED]\n",
                ),
                (
                    "non_revision_section_pipe_revoke",
                    f"{self.FORMAL_FINAL_HDR}\n"
                    "| :--- | :--- | :---: | :---: | :--- |\n"
                    "| A-01 | F-01 | FROZEN | 采纳 | r2 签收 |\n"
                    "| B-01 | F-02 | FROZEN | 驳回 | [USER-APPROVED] |\n\n"
                    "## 变更记录\n\n"
                    "- B-01 | [USER-REVOKED]\n",
                ),
                (
                    "section_revoke_then_later_approve_still_blocked",
                    f"{self.FORMAL_FINAL_HDR}\n"
                    "| :--- | :--- | :---: | :---: | :--- |\n"
                    "| A-01 | F-01 | FROZEN | 采纳 | r2 签收 |\n"
                    "| B-01 | F-02 | FROZEN | 驳回 | 见末尾修订 |\n\n"
                    "## 用户终审修订\n\n"
                    "- B-01：[USER-REVOKED]\n"
                    "- B-01：[USER-APPROVED]\n",
                ),
                (
                    "indented_child_revoke",
                    f"{self.FORMAL_FINAL_HDR}\n"
                    "| :--- | :--- | :---: | :---: | :--- |\n"
                    "| A-01 | F-01 | FROZEN | 采纳 | r2 签收 |\n"
                    "| B-01 | F-02 | FROZEN | 驳回 | 见末尾修订 |\n\n"
                    "## 用户终审修订\n\n"
                    "- B-01：[RE-SIGNED]\n"
                    "  - 撤回：[USER-REVOKED]\n",
                ),
            ]
            for label, plan_md in revoke_cases:
                with self.subTest(revoke_case=label):
                    _write_lf(ex / "final-plan.md", plan_md)
                    led_r = st.check_ledger(ex)
                    self.assertFalse(led_r["ok"], (label, led_r))
                    self.assertEqual(led_r["status"], "DISPOSITION_MISMATCH", (label, led_r))
                    self.assertEqual([m["id"] for m in led_r["disposition_mismatches"]], ["B-1"])
                    fp_parsed = st.parse_final_plan_dispositions(plan_md)
                    self.assertIn("B-1", fp_parsed["revoked_ids"])
                    self.assertNotIn("B-1", fp_parsed["override_ids"])

            # 8) Multi-ID line in '## 用户终审修订': A-01 approved, B-01 revoked -> A-01 passes, only B-01 blocked
            _write_lf(
                ex / "final-plan.md",
                f"{self.FORMAL_FINAL_HDR}\n"
                "| :--- | :--- | :---: | :---: | :--- |\n"
                "| A-01 | F-01 | FROZEN | 驳回 | 见末尾修订 |\n"
                "| B-01 | F-02 | FROZEN | 驳回 | [USER-APPROVED] |\n\n"
                "## 用户终审修订\n\n"
                "- A-01：[USER-APPROVED]；B-01：[USER-REVOKED]\n",
            )
            led_mix = st.check_ledger(ex)
            self.assertFalse(led_mix["ok"], led_mix)
            self.assertEqual([m["id"] for m in led_mix["disposition_mismatches"]], ["B-1"])

            # 9) Revoking unrelated A-01 does NOT revoke B-01's [USER-APPROVED]
            _write_lf(
                ex / "final-plan.md",
                f"{self.FORMAL_FINAL_HDR}\n"
                "| :--- | :--- | :---: | :---: | :--- |\n"
                "| A-01 | F-01 | FROZEN | 采纳 | r2 签收 |\n"
                "| B-01 | F-02 | FROZEN | 驳回 | [USER-APPROVED] |\n\n"
                "## 用户终审修订\n\n"
                "- A-01：[USER-REVOKED]\n",
            )
            self.assertTrue(st.check_ledger(ex)["ok"])

    def test_b04_b05_verify_verdicts_historical_refs_and_r2_fix_plan(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            v1 = pathlib.Path(td) / "verify-v1"
            v1.mkdir()
            _write_lf(v1 / "00-task.md", "# 改后复验轮次 verify-v1\n- **任务标识（Slug）**：`v-demo`\n")

            # B-04①: PASS report mentioning historical rejected items & non-P0 resolved section stays VERIFY_PASS
            _write_lf(v1 / "r1-agent-a.md", "改后复验通过（0 阻断）\n核销确认 B-13、A-10 均未误启用。\n")
            _write_lf(
                v1 / "r1-agent-b.md",
                "盲审自证\n改后复验通过（0 阻断）\n"
                "已核实 B-13、A-10 保持暂缓。\n"
                "## 三、已核销通过\n"
                "1. B-13 保持暂缓未启用\n"
                "2. B-13保持暂缓\n"
                "### B-01 已核销（原 P0 已修复）\n",
            )
            s1 = st.inspect_exchange_status(v1)
            self.assertEqual(s1["decision"], "VERIFY_PASS")
            self.assertEqual(s1["b_analysis"]["verify_b"]["p0_ids"], [])

            # B-04③ (verify-v2/v3 B-03): PASS header contradicted by explicit P0 heading (ASCII/CJK) or ordered list -> VERIFY_BLOCKED
            for case_name, b_conflict in (
                (
                    "p0_heading_not_swallowed",
                    "盲审自证\n改后复验通过（0 阻断）\n## B-01（P0）启动崩溃\nE1 实测启动退出码 1。\n",
                ),
                (
                    "p0_fullwidth_paren_prefix",
                    "盲审自证\n改后复验通过（0 阻断）\n## （P0）B-01 启动崩溃\nE1 实测启动退出码 1。\n",
                ),
                (
                    "p0_ordered_list",
                    "盲审自证\n改后复验通过（0 阻断）\n## 二、已证实 P0 阻断清单\n1. B-01 启动崩溃\n",
                ),
                (
                    "p0_ordered_list_cjk_no_space",
                    "盲审自证\n改后复验通过（0 阻断）\n## 二、已证实 P0 阻断清单\n1. B-01启动崩溃\n",
                ),
                (
                    "p0_chinese_enumeration_no_space",
                    "盲审自证\n改后复验通过（0 阻断）\n## 二、已证实 P0 阻断清单\n1、B-01 启动崩溃\n",
                ),
                (
                    "p0_heading_with_non_p0_keyword",
                    "盲审自证\n改后复验通过（0 阻断）\n## B-01（P0）脱敏门禁漏报\nE1 实测退出码 0。\n",
                ),
            ):
                with self.subTest(case=case_name):
                    _write_lf(v1 / "r1-agent-b.md", b_conflict)
                    sc = st.inspect_exchange_status(v1)
                    self.assertEqual(sc["decision"], "VERIFY_BLOCKED", (case_name, sc))
                    self.assertIn("B-1", sc["b_analysis"]["verify_b"]["p0_ids"], (case_name, sc))

            # B-04②: PENDING report mentioning A-10 & quoting executor claim "改后复验通过" stays VERIFY_PENDING
            _write_lf(
                v1 / "r1-agent-b.md",
                "盲审自证\n"
                "改后复验待核实\n"
                "执行端声称「改后复验通过」，但缺少 A-10 与原生 Git 实测记录。\n",
            )
            s2 = st.inspect_exchange_status(v1)
            self.assertEqual(s2["decision"], "VERIFY_PENDING")

            # B-05: R1 finds P0 -> VERIFY_BLOCKED; R2 agrees on fix plan -> VERIFY_FIX_PLAN_READY (NEVER VERIFY_PASS!)
            _write_lf(v1 / "r1-agent-a.md", "改后复验不通过（发现 1 项 P0 阻断）\n## A-01 漏改\n")
            _write_lf(v1 / "r1-agent-b.md", "盲审自证\n改后复验不通过（发现 1 项 P0 阻断）\n## B-01 崩溃\n")
            s3 = st.inspect_exchange_status(v1)
            self.assertEqual(s3["decision"], "VERIFY_BLOCKED")

            anc_v2 = f"[ID-ANCHOR] task=v-demo | stage=verify-v1 | round=R2 | digest={st.compute_anchor_digest('v-demo', 'verify-v1', 2)}"
            _write_lf(v1 / "r2-agent-a.md", f"{anc_v2}\nA-01 高 PENDING_B\nB-01 高 PENDING_B\n")
            _write_lf(
                v1 / "r2-agent-b.md",
                f"{anc_v2}\n全面达成一致（零剩余纷争）\n"
                f"{self.FORMAL_SIGNOFF_HDR}\n"
                "| :--- | :---: | :--- | :---: |\n"
                "| A-01 | 同意 | scripts/audit_state.py:100 确认需补修 | 采纳 |\n"
                "| B-01 | 同意 | scripts/audit_state.py:200 确认需补修 | 采纳 |\n",
            )
            s4 = st.inspect_exchange_status(v1)
            self.assertEqual(s4["anomalies"], [])
            self.assertEqual(s4["decision"], "VERIFY_FIX_PLAN_READY")
            self.assertNotEqual(s4["decision"], "VERIFY_PASS")
            self.assertFalse(s4["b_analysis"]["verify_passed"])

    def test_verify_r2_pass_no_fix_needed_vs_fix_plan_ready(self) -> None:
        """Verify R2+ dual branches: all REJECT/DEFER -> VERIFY_PASS_NO_FIX_NEEDED; any ADOPT -> VERIFY_FIX_PLAN_READY; USER_DECIDE-only (no ADOPT) -> USER_DECIDE (F-04)."""
        with tempfile.TemporaryDirectory() as td:
            # 1) All signed rows downgraded to 驳回 / 暂缓 -> VERIFY_PASS_NO_FIX_NEEDED (verify_passed=True)
            v_pass = pathlib.Path(td) / "verify-v1"
            v_pass.mkdir()
            _write_lf(v_pass / "00-task.md", "# 改后复验轮次 verify-v1\n- **任务标识（Slug）**：`vp`\n")
            _write_lf(v_pass / "r1-agent-a.md", "改后复验不通过（发现 1 项 P0 阻断）\n## A-01 疑似边角\n")
            _write_lf(v_pass / "r1-agent-b.md", "盲审自证\n改后复验不通过（发现 1 项 P0 阻断）\n## B-01 疑似边角\n")
            anc_vp = f"[ID-ANCHOR] task=vp | stage=verify-v1 | round=R2 | digest={st.compute_anchor_digest('vp', 'verify-v1', 2)}"
            _write_lf(v_pass / "r2-agent-a.md", f"{anc_vp}\nA-01 高 PENDING_B\nB-01 高 PENDING_B\n")
            _write_lf(
                v_pass / "r2-agent-b.md",
                f"{anc_vp}\n全面达成一致（零剩余纷争）\n"
                f"{self.FORMAL_SIGNOFF_HDR}\n"
                "| :--- | :---: | :--- | :---: |\n"
                "| A-01 | 认账 | scripts/audit_state.py:100 不满足 P0 准入三问 | 驳回 |\n"
                "| B-01 | 同意 | [E1-OBS] 仅极端对抗语料触发，记入剩余风险备忘 | 暂缓 |\n",
            )
            sp = st.inspect_exchange_status(v_pass)
            self.assertEqual(sp["anomalies"], [])
            self.assertEqual(sp["recommendation"], "BRANCH_B_READY_FOR_FINAL_PLAN")
            self.assertEqual(sp["decision"], "VERIFY_PASS_NO_FIX_NEEDED")
            self.assertTrue(sp["b_analysis"]["verify_passed"])
            self.assertEqual(sp["b_analysis"]["verify_dispositions"], {"A-1": "REJECT", "B-1": "DEFER"})

            # 2) Mixed 采纳 + 驳回 -> VERIFY_FIX_PLAN_READY; 待拍板-only (no 采纳) -> USER_DECIDE (F-04)
            for label, disp_a, disp_b, expected_decision in (
                ("mixed_adopt_reject", "采纳", "驳回", "VERIFY_FIX_PLAN_READY"),
                ("user_decide_blocks_direct_pass", "待拍板", "暂缓", "USER_DECIDE"),
            ):
                with self.subTest(case=label):
                    _write_lf(
                        v_pass / "r2-agent-b.md",
                        f"{anc_vp}\n全面达成一致（零剩余纷争）\n"
                        f"{self.FORMAL_SIGNOFF_HDR}\n"
                        "| :--- | :---: | :--- | :---: |\n"
                        f"| A-01 | 同意 | scripts/audit_state.py:100 核实 | {disp_a} |\n"
                        f"| B-01 | 同意 | scripts/audit_state.py:200 核实 | {disp_b} |\n",
                    )
                    sm = st.inspect_exchange_status(v_pass)
                    self.assertEqual(sm["decision"], expected_decision, (label, sm))
                    self.assertFalse(sm["b_analysis"]["verify_passed"], (label, sm))

            # 3) R2 froze A-01 as 采纳 while R3 only signs B-01 as 驳回 -> MUST stay VERIFY_FIX_PLAN_READY
            v_r3 = pathlib.Path(td) / "verify-v2"
            v_r3.mkdir()
            _write_lf(v_r3 / "00-task.md", "# 改后复验轮次 verify-v2\n- **任务标识（Slug）**：`vr3`\n")
            _write_lf(v_r3 / "r1-agent-a.md", "改后复验不通过（发现 1 项 P0 阻断）\n## A-01 真崩溃\n")
            _write_lf(v_r3 / "r1-agent-b.md", "盲审自证\n改后复验不通过（发现 1 项 P0 阻断）\n## B-01 疑似边角\n")
            anc2 = f"[ID-ANCHOR] task=vr3 | stage=verify-v2 | round=R2 | digest={st.compute_anchor_digest('vr3', 'verify-v2', 2)}"
            _write_lf(v_r3 / "r2-agent-a.md", f"{anc2}\nA-01 高 PENDING_B\nB-01 高 DISPUTED\n")
            _write_lf(
                v_r3 / "r2-agent-b.md",
                f"{anc2}\n仍有 1 项实质纷争待收敛\n"
                f"{self.FORMAL_SIGNOFF_HDR}\n"
                "| :--- | :---: | :--- | :---: |\n"
                "| A-01 | 同意 | scripts/audit_state.py:100 确认需修 | 采纳 |\n"
                "| B-01 | 反驳 | scripts/audit_state.py:200 需复核 | 采纳 |\n",
            )
            anc3 = f"[ID-ANCHOR] task=vr3 | stage=verify-v2 | round=R3 | digest={st.compute_anchor_digest('vr3', 'verify-v2', 3)}"
            _write_lf(v_r3 / "r3-agent-a.md", f"{anc3}\nA-01 高 FROZEN 采纳\nB-01 高 PENDING_B\n")
            _write_lf(
                v_r3 / "r3-agent-b.md",
                f"{anc3}\n全面达成一致（零剩余纷争）\n"
                f"{self.FORMAL_SIGNOFF_HDR}\n"
                "| :--- | :---: | :--- | :---: |\n"
                "| B-01 | 认账 | scripts/audit_state.py:200 降级备忘 | 驳回 |\n",
            )
            sr3 = st.inspect_exchange_status(v_r3)
            self.assertEqual(sr3["anomalies"], [])
            self.assertEqual(sr3["decision"], "VERIFY_FIX_PLAN_READY")
            self.assertFalse(sr3["b_analysis"]["verify_passed"])

            # 4) Explicit FROZEN 驳回 in R2 A + B signs remaining PENDING_B as 暂缓 -> VERIFY_PASS_NO_FIX_NEEDED
            v_frz = pathlib.Path(td) / "verify-v3"
            v_frz.mkdir()
            _write_lf(v_frz / "00-task.md", "# 改后复验轮次 verify-v3\n- **任务标识（Slug）**：`vfrz`\n")
            _write_lf(v_frz / "r1-agent-a.md", "改后复验不通过（发现 1 项 P0 阻断）\n## A-01 误报\n")
            _write_lf(v_frz / "r1-agent-b.md", "盲审自证\n改后复验不通过（发现 1 项 P0 阻断）\n## B-01 边角\n")
            anc_f = f"[ID-ANCHOR] task=vfrz | stage=verify-v3 | round=R2 | digest={st.compute_anchor_digest('vfrz', 'verify-v3', 2)}"
            _write_lf(v_frz / "r2-agent-a.md", f"{anc_f}\nA-01 高 FROZEN 驳回\nB-01 高 PENDING_B\n")
            _write_lf(
                v_frz / "r2-agent-b.md",
                f"{anc_f}\n全面达成一致（零剩余纷争）\n"
                f"{self.FORMAL_SIGNOFF_HDR}\n"
                "| :--- | :---: | :--- | :---: |\n"
                "| B-01 | 认账 | scripts/audit_state.py:200 记入备忘 | 暂缓 |\n",
            )
            sf = st.inspect_exchange_status(v_frz)
            self.assertEqual(sf["anomalies"], [])
            self.assertEqual(sf["decision"], "VERIFY_PASS_NO_FIX_NEEDED")
            self.assertTrue(sf["b_analysis"]["verify_passed"])

    def test_b06_anchor_context_binding_stage_round_and_missing_checks(self) -> None:
        # 1) R2 both carry R3 anchor -> blocked
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            bad_round_anc = f"[ID-ANCHOR] task=t1 | stage=design | round=R3 | digest={st.compute_anchor_digest('t1', 'design', 3)}"
            _write_lf(ex / "00-task.md", "# task\n- **任务标识（Slug）**：`t1`\n")
            _write_lf(ex / "r1-agent-a.md", "A-01\n")
            _write_lf(ex / "r1-agent-b.md", "盲审自证\n")
            _write_lf(ex / "r2-agent-a.md", f"{bad_round_anc}\nA-01 高 PENDING_B\n")
            _write_lf(
                ex / "r2-agent-b.md",
                f"{bad_round_anc}\n全面达成一致（零剩余纷争）\n"
                f"{self.FORMAL_SIGNOFF_HDR}\n| :--- | :---: | :--- | :---: |\n"
                "| A-01 | 同意 | src.py:10 | 采纳 |\n",
            )
            s = st.inspect_exchange_status(ex)
            self.assertFalse(s["b_analysis"]["anchor_check"]["matched"])
            self.assertEqual(s["decision"], "RESOLVE_ANOMALIES_FIRST")

        # 2) verify-v1 dir both carry stage=design -> blocked
        with tempfile.TemporaryDirectory() as td:
            v1 = pathlib.Path(td) / "verify-v1"
            v1.mkdir()
            wrong_stage = f"[ID-ANCHOR] task=t1 | stage=design | round=R2 | digest={st.compute_anchor_digest('t1', 'design', 2)}"
            _write_lf(v1 / "00-task.md", "# verify-v1\n- **任务标识（Slug）**：`t1`\n")
            _write_lf(v1 / "r1-agent-a.md", "改后复验不通过\n## A-01\n")
            _write_lf(v1 / "r1-agent-b.md", "盲审自证\n改后复验不通过\n")
            _write_lf(v1 / "r2-agent-a.md", f"{wrong_stage}\nA-01 高 PENDING_B\n")
            _write_lf(
                v1 / "r2-agent-b.md",
                f"{wrong_stage}\n全面达成一致（零剩余纷争）\n"
                f"{self.FORMAL_SIGNOFF_HDR}\n| :--- | :---: | :--- | :---: |\n"
                "| A-01 | 同意 | src.py:10 | 采纳 |\n",
            )
            s = st.inspect_exchange_status(v1)
            self.assertFalse(s["b_analysis"]["anchor_check"]["matched"])
            self.assertEqual(s["decision"], "RESOLVE_ANOMALIES_FIRST")

        # 3) New-protocol R2 both missing anchor -> blocked; A missing anchor while B carries one -> blocked
        for case, a_prefix, b_prefix in (
            ("both_missing", "", ""),
            ("a_missing_b_foreign", "", "[ID-ANCHOR] task=other | stage=design | round=R2 | digest=deadbeef\n"),
        ):
            with self.subTest(case=case):
                with tempfile.TemporaryDirectory() as td:
                    ex = pathlib.Path(td) / "ex"
                    ex.mkdir()
                    _write_lf(ex / "00-task.md", "# task\n- **任务标识（Slug）**：`t1`\n")
                    _write_lf(ex / "r1-agent-a.md", "A-01\n")
                    _write_lf(ex / "r1-agent-b.md", "盲审自证\n")
                    _write_lf(ex / "r2-agent-a.md", f"{a_prefix}A-01 高 PENDING_B\n")
                    _write_lf(
                        ex / "r2-agent-b.md",
                        f"{b_prefix}全面达成一致（零剩余纷争）\n"
                        f"{self.FORMAL_SIGNOFF_HDR}\n| :--- | :---: | :--- | :---: |\n"
                        "| A-01 | 同意 | src.py:10 | 采纳 |\n",
                    )
                    s = st.inspect_exchange_status(ex)
                    self.assertFalse(s["b_analysis"]["anchor_check"]["matched"], (case, s))
                    self.assertEqual(s["decision"], "RESOLVE_ANOMALIES_FIRST", (case, s))

        # 4) Formal bold task slug field from live template binds trusted_task & rejects paired wrong task (verify-v2 B-04)
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            live_task_line = self.FORMAL_TASK_SLUG_LINE.replace("<TASK_SLUG>", "right")
            _write_lf(ex / "00-task.md", f"# 00-task\n{live_task_line}\n")
            _write_lf(ex / "r1-agent-a.md", "A-01\n")
            _write_lf(ex / "r1-agent-b.md", "盲审自证\n")
            wrong_task_anc = f"[ID-ANCHOR] task=wrong | stage=design | round=R2 | digest={st.compute_anchor_digest('wrong', 'design', 2)}"
            _write_lf(ex / "r2-agent-a.md", f"{wrong_task_anc}\nA-01 高 PENDING_B\n")
            _write_lf(
                ex / "r2-agent-b.md",
                f"{wrong_task_anc}\n全面达成一致（零剩余纷争）\n"
                f"{self.FORMAL_SIGNOFF_HDR}\n| :--- | :---: | :--- | :---: |\n"
                "| A-01 | 同意 | src.py:10 | 采纳 |\n",
            )
            s_wrong = st.inspect_exchange_status(ex, expected_round=2)
            self.assertEqual(s_wrong["b_analysis"]["anchor_check"]["trusted_task"], "right", s_wrong)
            self.assertFalse(s_wrong["b_analysis"]["anchor_check"]["matched"], s_wrong)
            self.assertEqual(s_wrong["decision"], "RESOLVE_ANOMALIES_FIRST", s_wrong)

            right_task_anc = f"[ID-ANCHOR] task=right | stage=design | round=R2 | digest={st.compute_anchor_digest('right', 'design', 2)}"
            _write_lf(ex / "r2-agent-a.md", f"{right_task_anc}\nA-01 高 PENDING_B\n")
            _write_lf(
                ex / "r2-agent-b.md",
                f"{right_task_anc}\n全面达成一致（零剩余纷争）\n"
                f"{self.FORMAL_SIGNOFF_HDR}\n| :--- | :---: | :--- | :---: |\n"
                "| A-01 | 同意 | src.py:10 | 采纳 |\n",
            )
            s_right = st.inspect_exchange_status(ex, expected_round=2)
            self.assertEqual(s_right["b_analysis"]["anchor_check"]["trusted_task"], "right", s_right)
            self.assertTrue(s_right["b_analysis"]["anchor_check"]["matched"], s_right)
            self.assertEqual(s_right["decision"], "READY_FOR_FINAL", s_right)


class TestFinalAuditF01ToF12(unittest.TestCase):
    """F-01..F-12 终审合议轮：确定性门禁契约（全部离线、零第三方依赖）。"""

    # ---- F-01：非阻断备注不得误判 VERIFY_BLOCKED ----
    def test_f01_non_blocker_note_in_residual_risk_not_p0(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            v = pathlib.Path(td) / "verify-v1"
            v.mkdir()
            _write_lf(v / "00-task.md", "# 改后复验轮次 verify-v1\n- **任务标识（Slug）**：`nb`\n")
            _write_lf(v / "r1-agent-a.md", "改后复验通过（0 阻断）\n")
            _write_lf(
                v / "r1-agent-b.md",
                "盲审自证\n改后复验通过（0 阻断）\n## 剩余风险备忘\n- B-01 非阻断，建议缩短说明\n",
            )
            s = st.inspect_exchange_status(v)
            self.assertEqual(s["decision"], "VERIFY_PASS", s)
            self.assertEqual(s["b_analysis"]["verify_b"]["p0_ids"], [], s)
            # 非 P0 节内显式 [P0] 协议标记仍须计入：verify_b verdict 由 PASS 翻为 PENDING，
            # 且 p0_ids 非空 -> 顶层 decision 按契约为 VERIFY_BLOCKED（而非 VERIFY_PENDING）。
            _write_lf(
                v / "r1-agent-b.md",
                "盲审自证\n改后复验通过（0 阻断）\n## 剩余风险备忘\n- B-02 [P0] 显式协议标记\n",
            )
            s2 = st.inspect_exchange_status(v)
            self.assertEqual(s2["b_analysis"]["verify_b"]["verdict"], "PENDING", s2)
            self.assertEqual(s2["decision"], "VERIFY_BLOCKED", s2)
            self.assertIn("B-2", s2["b_analysis"]["verify_b"]["p0_ids"], s2)

    # ---- F-02：处置单元格无边界中文子串扫描已取消 ----
    def test_f02_disposition_cell_strict_no_substring_scan(self) -> None:
        for bad in ("暂不实施", "未采纳", "暂不落地", "不实施", "尚未落地"):
            self.assertEqual(st._extract_all_dispositions(bad), set(), bad)
        self.assertEqual(st._extract_all_dispositions("采纳"), {"ADOPT"})
        self.assertEqual(st._extract_all_dispositions("驳回"), {"REJECT"})
        self.assertEqual(st._extract_all_dispositions("暂缓"), {"DEFER"})
        self.assertEqual(st._extract_all_dispositions("待拍板"), {"USER_DECIDE"})
        self.assertEqual(st._extract_all_dispositions("采纳（最小修）"), {"ADOPT"})
        self.assertEqual(st._extract_all_dispositions("驳回(用户确认)"), {"REJECT"})
        self.assertEqual(st._extract_all_dispositions("采纳/驳回"), {"ADOPT", "REJECT"})
        self.assertEqual(st._extract_all_dispositions("采纳、驳回"), {"ADOPT", "REJECT"})
        self.assertEqual(st._extract_dispositions_in_line("A-01 高 FROZEN 驳回"), {"REJECT"})
        self.assertEqual(st._extract_dispositions_in_line("A-01 高 FROZEN 采纳"), {"ADOPT"})
        self.assertEqual(st._extract_dispositions_in_line("A-01 高 FROZEN 暂不实施"), set())

    def test_f02_impl_list_table_not_scanned_as_disposition(self) -> None:
        plan = (
            "# 终稿\n"
            "| 编号 | 严重度 | 文件:行号 | 根因 | 最终最小修复方案 | 验证方法 | 回滚预案 |\n"
            "| --- | --- | --- | --- | --- | --- | --- |\n"
            "| A-01 | 高 | src.py:10 | 崩溃 | 加边界检查 | 单测 | 回退 |\n"
        )
        fp = st.parse_final_plan_dispositions(plan)
        self.assertFalse(fp["found"], fp)
        self.assertEqual(fp["dispositions"], {}, fp)

    # ---- F-03：新协议待签未分类拦截 + 终稿缺处置表拦截 ----
    def test_f03_new_protocol_unclassified_ids_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            anc = f"[ID-ANCHOR] task=fp | stage=design | round=R2 | digest={st.compute_anchor_digest('fp', 'design', 2)}"
            _write_lf(ex / "00-task.md", f"# task\n- **任务标识（Slug）**：`fp`\n## 本次审查目标\n\n> 审查目标\n")
            _write_lf(ex / "r1-agent-a.md", "A-01\n")
            _write_lf(ex / "r1-agent-b.md", "盲审自证\nB-01\n")
            _write_lf(ex / "r2-agent-a.md", f"{anc}\nA-01 高 PENDING_B\nB-01 疑似漏标\n")
            _write_lf(
                ex / "r2-agent-b.md",
                f"{anc}\n全面达成一致（零剩余纷争）\n"
                "| 编号 | 表态枚举 | 独立依据 | 最终处置建议 |\n"
                "| --- | --- | --- | --- |\n"
                "| A-01 | 同意 | src.py:10 核验 | 采纳 |\n"
                "| B-01 | 同意 | src.py:20 核验 | 采纳 |\n",
            )
            s = st.inspect_exchange_status(ex)
            self.assertEqual(s["b_analysis"]["structured_signoff"]["unclassified_ids"], ["B-1"], s)
            self.assertFalse(s["b_analysis"]["structured_signoff"]["ok"], s)
            self.assertNotEqual(s["decision"], "READY_FOR_FINAL", s)
        # 旧协议（无 本次审查目标 标题）同构仍放行 READY_FOR_FINAL（兼容 test:654/1767）
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            anc = f"[ID-ANCHOR] task=fp | stage=design | round=R2 | digest={st.compute_anchor_digest('fp', 'design', 2)}"
            _write_lf(ex / "00-task.md", "# task\n- **任务标识（Slug）**：`fp`\n")
            _write_lf(ex / "r1-agent-a.md", "A-01\n")
            _write_lf(ex / "r1-agent-b.md", "盲审自证\nB-01\n")
            _write_lf(ex / "r2-agent-a.md", f"{anc}\nA-01 高 PENDING_B\nB-01 疑似漏标\n")
            _write_lf(
                ex / "r2-agent-b.md",
                f"{anc}\n全面达成一致（零剩余纷争）\n"
                "| 编号 | 表态枚举 | 独立依据 | 最终处置建议 |\n"
                "| --- | --- | --- | --- |\n"
                "| A-01 | 同意 | src.py:10 核验 | 采纳 |\n"
                "| B-01 | 同意 | src.py:20 核验 | 采纳 |\n",
            )
            s = st.inspect_exchange_status(ex)
            self.assertEqual(s["b_analysis"]["structured_signoff"]["unclassified_ids"], [], s)
            self.assertEqual(s["decision"], "READY_FOR_FINAL", s)

    def test_f03_new_protocol_final_missing_disposition_table(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            _write_lf(ex / "00-task.md", "# task\n- **任务标识（Slug）**：`fp`\n## 本次审查目标\n\n> 审查\n")
            _write_lf(ex / "r1-agent-a.md", "A-01\n")
            _write_lf(ex / "r1-agent-b.md", "盲审自证\nB-01\n")
            _write_lf(ex / "final-plan.md", "# 终稿\nA-01 B-01 全部采纳，无剩余纷争。\n")
            led = st.check_ledger(ex)
            self.assertFalse(led["ok"], led)
            self.assertEqual(led["status"], "MISSING_DISPOSITION_TABLE", led)
            self.assertTrue(led["missing_disposition_table"], led)
        # 旧协议无标题纯文本终稿仍放行（兼容 test:1767 无表极简旧单测）
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            _write_lf(ex / "r1-agent-a.md", "A-01\n")
            _write_lf(ex / "r1-agent-b.md", "盲审自证\nB-01\n")
            _write_lf(ex / "final-plan.md", "# 终稿\nA-01 B-01 全部采纳，无剩余纷争。\n")
            led = st.check_ledger(ex)
            self.assertTrue(led["ok"], led)
            self.assertFalse(led["missing_disposition_table"], led)

    # ---- F-04：复验 USER_DECIDE 独立返回 ----
    def test_f04_verify_user_decide_only_returns_user_decide(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            v = pathlib.Path(td) / "verify-v1"
            v.mkdir()
            _write_lf(v / "00-task.md", "# 改后复验轮次 verify-v1\n- **任务标识（Slug）**：`ud`\n")
            _write_lf(v / "r1-agent-a.md", "改后复验不通过（发现 1 项 P0 阻断）\n## A-01 疑似边角\n")
            _write_lf(v / "r1-agent-b.md", "盲审自证\n改后复验不通过（发现 1 项 P0 阻断）\n## B-01 疑似边角\n")
            anc = f"[ID-ANCHOR] task=ud | stage=verify-v1 | round=R2 | digest={st.compute_anchor_digest('ud', 'verify-v1', 2)}"
            _write_lf(v / "r2-agent-a.md", f"{anc}\nA-01 高 PENDING_B\nB-01 高 PENDING_B\n")
            # 仅 待拍板 + 暂缓（无 采纳）-> 独立 USER_DECIDE，禁止自动派单修复
            _write_lf(
                v / "r2-agent-b.md",
                f"{anc}\n全面达成一致（零剩余纷争）\n"
                "| 编号 | 表态枚举 | 独立依据 | 最终处置建议 |\n"
                "| --- | --- | --- | --- |\n"
                "| A-01 | 同意 | scripts/audit_state.py:100 核实 | 待拍板 |\n"
                "| B-01 | 同意 | scripts/audit_state.py:200 核实 | 暂缓 |\n",
            )
            s = st.inspect_exchange_status(v)
            self.assertEqual(s["decision"], "USER_DECIDE", s)
            self.assertEqual(s["recommendation"], "USER_DECIDE", s)
            self.assertFalse(s["b_analysis"]["verify_passed"], s)

    # ---- F-05：--max-rounds 2 在 R2 未收敛即熔断 ----
    def test_f05_max_rounds_2_trips_user_decide_at_r2(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "design"
            ex.mkdir()
            _write_lf(ex / "00-task.md", "# task\n- **任务标识（Slug）**：`mr2`\n")
            for r in (1, 2):
                anc_r = f"[ID-ANCHOR] task=mr2 | stage=design | round=R{r} | digest={st.compute_anchor_digest('mr2', 'design', r)}"
                prefix = f"{anc_r}\n" if r >= 2 else ""
                _write_lf(ex / f"r{r}-agent-a.md", f"{prefix}A-01 高 DISPUTED\n")
                _write_lf(ex / f"r{r}-agent-b.md", f"{prefix}盲审自证\n仍有 1 项实质纷争\n- A-01: 源码反驳\n")
            # 默认 max_rounds=3：R2 未收敛不熔断（继续对抗）
            s_default = st.inspect_exchange_status(ex)
            self.assertFalse(s_default["b_analysis"]["circuit_breaker_triggered"], s_default)
            self.assertNotEqual(s_default["decision"], "USER_DECIDE", s_default)
            # --max-rounds 2：R2 未收敛即触发 USER_DECIDE 熔断（兼容旧字段 r3_circuit_breaker）
            s_capped = st.inspect_exchange_status(ex, max_rounds=2)
            self.assertTrue(s_capped["b_analysis"]["circuit_breaker_triggered"], s_capped)
            self.assertTrue(s_capped["b_analysis"]["r3_circuit_breaker"], s_capped)
            self.assertEqual(s_capped["decision"], "USER_DECIDE", s_capped)
            self.assertEqual(s_capped["recommendation"], "USER_DECIDE", s_capped)

    def test_f05_max_rounds_cli_status_and_check_round(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "design"
            ex.mkdir()
            _write_lf(ex / "00-task.md", "# task\n- **任务标识（Slug）**：`mrc`\n")
            for r in (1, 2):
                anc_r = f"[ID-ANCHOR] task=mrc | stage=design | round=R{r} | digest={st.compute_anchor_digest('mrc', 'design', r)}"
                prefix = f"{anc_r}\n" if r >= 2 else ""
                _write_lf(ex / f"r{r}-agent-a.md", f"{prefix}A-01 高 DISPUTED\n")
                _write_lf(ex / f"r{r}-agent-b.md", f"{prefix}盲审自证\n仍有 1 项实质纷争\n- A-01: 源码反驳\n")
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = st.main(["status", str(ex), "--max-rounds", "2"])
            data = json.loads(out.getvalue())
            self.assertTrue(data["b_analysis"]["circuit_breaker_triggered"], data)
            self.assertEqual(data["decision"], "USER_DECIDE", data)
            out2, err2 = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out2), contextlib.redirect_stderr(err2):
                rc2 = st.main(["check-round", str(ex), "--max-rounds", "2"])
            payload = json.loads(out2.getvalue())
            self.assertTrue(payload["status"]["b_analysis"]["circuit_breaker_triggered"], payload)
            self.assertEqual(payload["status"]["decision"], "USER_DECIDE", payload)

    # ---- F-06：prefs show/set/reset 全离线单测 ----
    def test_f06_prefs_show_readonly_and_env_override(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = pathlib.Path(td)
            prefs = td_p / "user.json"
            old_env = os.environ.get(st.ENV_EXCHANGE_ROOT)
            old_mode = os.environ.get("RED_BLUE_AUDIT_MODE")
            try:
                with mock.patch.object(st, "USER_PREFS_PATH", prefs):
                    # 无文件：show 只读、不写盘
                    out, err = io.StringIO(), io.StringIO()
                    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                        rc = st.main(["prefs", "show"])
                    self.assertEqual(rc, 0)
                    data = json.loads(out.getvalue())
                    self.assertFalse(data["file_exists"])
                    self.assertFalse(prefs.exists(), "prefs show must never write")
                    self.assertEqual(data["effective"]["default_mode"], "ask")
                    # 环境变量覆写来源
                    os.environ["RED_BLUE_AUDIT_MODE"] = "auto"
                    os.environ[st.ENV_EXCHANGE_ROOT] = str(td_p)
                    out2, err2 = io.StringIO(), io.StringIO()
                    with contextlib.redirect_stdout(out2), contextlib.redirect_stderr(err2):
                        rc2 = st.main(["prefs", "show"])
                    data2 = json.loads(out2.getvalue())
                    self.assertEqual(data2["effective"]["default_mode"], "auto")
                    self.assertEqual(data2["effective"]["default_mode_source"], "env:RED_BLUE_AUDIT_MODE")
                    self.assertEqual(data2["env_overrides"]["RED_BLUE_AUDIT_MODE"], "auto")
                    self.assertEqual(data2["env_overrides"][st.ENV_EXCHANGE_ROOT], str(td_p))
                    self.assertFalse(prefs.exists())
            finally:
                if old_env is None:
                    os.environ.pop(st.ENV_EXCHANGE_ROOT, None)
                else:
                    os.environ[st.ENV_EXCHANGE_ROOT] = old_env
                if old_mode is None:
                    os.environ.pop("RED_BLUE_AUDIT_MODE", None)
                else:
                    os.environ["RED_BLUE_AUDIT_MODE"] = old_mode

    def test_f06_prefs_set_atomic_single_key_preservation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            prefs = pathlib.Path(td) / "user.json"
            _write_lf(prefs, json.dumps({"default_mode": "auto", "exchange_root": "F:/keep"}, ensure_ascii=False))
            with mock.patch.object(st, "USER_PREFS_PATH", prefs):
                # 单键更新，保留其他已有键
                out, err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = st.main(["prefs", "set", "default_mode", "semi"])
                self.assertEqual(rc, 0)
                data = json.loads(prefs.read_text(encoding="utf-8"))
                self.assertEqual(data["default_mode"], "semi")
                self.assertEqual(data["exchange_root"], "F:/keep", "other keys must be preserved")
                # 嵌套键
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    rc2 = st.main(["prefs", "set", "reviewer_b.tool", "codexBridge"])
                self.assertEqual(rc2, 0)
                data2 = json.loads(prefs.read_text(encoding="utf-8"))
                self.assertEqual(data2["reviewer_b"]["tool"], "codexBridge")
                self.assertEqual(data2["default_mode"], "semi")
                # 非法值拒收
                out3, err3 = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out3), contextlib.redirect_stderr(err3):
                    rc3 = st.main(["prefs", "set", "default_mode", "ultra"])
                self.assertEqual(rc3, 2)
                self.assertIn("default_mode must be", err3.getvalue())
                # 未知键拒收
                out4, err4 = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out4), contextlib.redirect_stderr(err4):
                    rc4 = st.main(["prefs", "set", "bogus.key", "x"])
                self.assertEqual(rc4, 2)

    def test_f06_prefs_corrupt_json_refuses_overwrite(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            prefs = pathlib.Path(td) / "user.json"
            _write_lf(prefs, "{ this is not valid json ")
            with mock.patch.object(st, "USER_PREFS_PATH", prefs):
                # set 拒绝静默覆盖损坏文件
                out, err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = st.main(["prefs", "set", "default_mode", "auto"])
                self.assertEqual(rc, 2)
                self.assertIn("Refusing to overwrite corrupt", err.getvalue())
                self.assertEqual(prefs.read_text(encoding="utf-8"), "{ this is not valid json ")
                # show 清晰返回错误、不静默重建
                out2, err2 = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out2), contextlib.redirect_stderr(err2):
                    rc2 = st.main(["prefs", "show"])
                self.assertEqual(rc2, 2)
                data = json.loads(out2.getvalue())
                self.assertTrue(data["corrupt"])
                self.assertIsNone(data["saved"])

    def test_f06_prefs_reset_only_skill_prefs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            prefs = pathlib.Path(td) / "user.json"
            _write_lf(prefs, json.dumps({"default_mode": "auto"}, ensure_ascii=False))
            with mock.patch.object(st, "USER_PREFS_PATH", prefs):
                out, err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = st.main(["prefs", "reset"])
                self.assertEqual(rc, 0)
                data = json.loads(out.getvalue())
                self.assertTrue(data["removed"])
                self.assertFalse(prefs.exists())
                # 幂等：再次 reset 不报错
                out2, err2 = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out2), contextlib.redirect_stderr(err2):
                    rc2 = st.main(["prefs", "reset"])
                self.assertEqual(rc2, 0)
                self.assertFalse(json.loads(out2.getvalue())["removed"])

    def test_f06_prefs_three_role_free_combo_and_legacy_compat(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            prefs = pathlib.Path(td) / "user.json"
            legacy_payload = {
                "default_mode": "ask",
                "exchange_root": "",
                "reviewer_b": {"tool": "codexBridge", "model": "", "r1_effort": "high", "r2_effort": "medium"},
                "executor": {"tool": "opencodeHeadlessBridge", "model": "", "variant": "high"},
            }
            legacy_raw = json.dumps(legacy_payload, ensure_ascii=False, indent=2) + "\n"
            _write_lf(prefs, legacy_raw)
            with mock.patch.object(st, "USER_PREFS_PATH", prefs):
                # 旧版无 reviewer_a：只读补齐默认且不改写磁盘
                out, err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = st.main(["prefs", "show"])
                self.assertEqual(rc, 0, err.getvalue())
                self.assertEqual(prefs.read_text(encoding="utf-8"), legacy_raw)
                eff = json.loads(out.getvalue())["effective"]
                self.assertEqual(eff["reviewer_a"]["tool"], "current_window")
                self.assertEqual(eff["reviewer_a"]["tool_source"], "default")
                self.assertEqual(eff["reviewer_a"]["model"], "")
                self.assertEqual(eff["reviewer_a"]["effort"], "")
                self.assertEqual(eff["reviewer_b"]["tool"], "codexBridge")
                self.assertEqual(eff["reviewer_b"]["tool_source"], "user-pref:reviewer_b.tool")
                self.assertEqual(eff["reviewer_b"]["r2_effort"], "medium")
                self.assertEqual(eff["executor"]["tool"], "opencodeHeadlessBridge")
                self.assertEqual(eff["executor"]["variant"], "high")

                # 审查 A 全白名单 + 模型/深度原子更新且保留既有键
                for tool in ("current_window", "subagent", "codexBridge", "opencodeHeadlessBridge", "opencodeBridge", "cli"):
                    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                        self.assertEqual(st.main(["prefs", "set", "reviewer_a.tool", tool]), 0)
                for eff_val in ("xhigh", "high", "medium", "low", ""):
                    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                        self.assertEqual(st.main(["prefs", "set", "reviewer_a.effort", eff_val]), 0)
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(st.main(["prefs", "set", "reviewer_a.tool", "subagent"]), 0)
                    self.assertEqual(st.main(["prefs", "set", "reviewer_a.model", "demo-model-a"]), 0)
                    self.assertEqual(st.main(["prefs", "set", "reviewer_a.effort", "high"]), 0)

                # 新增写码端白名单枚举（codexBridge / cli / manual）全放行
                for ex_tool in ("codexBridge", "cli", "manual"):
                    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                        self.assertEqual(st.main(["prefs", "set", "executor.tool", ex_tool]), 0)

                # prefs show 回显三角色最新生效值与来源，既有键未丢失
                out2, err2 = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out2), contextlib.redirect_stderr(err2):
                    rc2 = st.main(["prefs", "show"])
                self.assertEqual(rc2, 0, err2.getvalue())
                eff2 = json.loads(out2.getvalue())["effective"]
                self.assertEqual(eff2["default_mode"], "ask")
                self.assertEqual(eff2["reviewer_a"]["tool"], "subagent")
                self.assertEqual(eff2["reviewer_a"]["tool_source"], "user-pref:reviewer_a.tool")
                self.assertEqual(eff2["reviewer_a"]["model"], "demo-model-a")
                self.assertEqual(eff2["reviewer_a"]["effort"], "high")
                self.assertEqual(eff2["reviewer_b"]["tool"], "codexBridge")
                self.assertEqual(eff2["executor"]["tool"], "manual")

                # 非法值严格拦截
                for bad_key, bad_val in (
                    ("reviewer_a.tool", "manual"),
                    ("reviewer_a.tool", "bogus"),
                    ("reviewer_a.effort", "ultra"),
                    ("executor.tool", "danger-exec"),
                    ("reviewer_a.model", "bad\x00model"),
                ):
                    err_bad = io.StringIO()
                    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err_bad):
                        rc_bad = st.main(["prefs", "set", bad_key, bad_val])
                    self.assertEqual(rc_bad, 2, (bad_key, bad_val))
                    self.assertTrue(err_bad.getvalue().strip())

    # ---- F-08：init-info --write-dir 独占写入 ----
    def test_f08_init_info_write_dir_exclusive_and_repo_guard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = pathlib.Path(td)
            proj = td_p / "proj"
            proj.mkdir()
            _write_lf(proj / "a.txt", "x\n")
            wd = td_p / "exchange-out"
            old_env = os.environ.get(st.ENV_EXCHANGE_ROOT)
            try:
                os.environ.pop(st.ENV_EXCHANGE_ROOT, None)
                with mock.patch.object(st, "USER_PREFS_PATH", td_p / "absent-user.json"):
                    # 正常独占写入
                    out, err = io.StringIO(), io.StringIO()
                    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                        rc = st.main(["init-info", "--target", str(proj), "--project", "demo", "--task", "opt", "--write-dir", str(wd)])
                    self.assertEqual(rc, 0, err.getvalue())
                    data = json.loads(out.getvalue())
                    self.assertEqual(data["exchange_dir"], str(wd.resolve()))
                    self.assertIn("baseline_summary", data)
                    self.assertTrue((wd / "baseline.json").is_file())
                    self.assertNotIn("baseline", data, "compact output must not echo full baseline")
                    # 独占防覆盖：baseline.json 已存在 -> 报错拒静默覆盖
                    out2, err2 = io.StringIO(), io.StringIO()
                    with contextlib.redirect_stdout(out2), contextlib.redirect_stderr(err2):
                        rc2 = st.main(["init-info", "--target", str(proj), "--project", "demo", "--task", "opt", "--write-dir", str(wd)])
                    self.assertEqual(rc2, 2)
                    self.assertIn("refusing to overwrite", err2.getvalue())
                    # 仓内路径拒绝
                    inside = proj / "inside-exchange"
                    out3, err3 = io.StringIO(), io.StringIO()
                    with contextlib.redirect_stdout(out3), contextlib.redirect_stderr(err3):
                        rc3 = st.main(["init-info", "--target", str(proj), "--project", "demo", "--task", "opt", "--write-dir", str(inside)])
                    self.assertEqual(rc3, 2)
                    self.assertIn("outside the target project", err3.getvalue())
            finally:
                if old_env is not None:
                    os.environ[st.ENV_EXCHANGE_ROOT] = old_env

    def test_f08_init_info_without_write_dir_keeps_full_output(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = pathlib.Path(td)
            proj = td_p / "proj"
            proj.mkdir()
            _write_lf(proj / "a.txt", "x\n")
            old_env = os.environ.get(st.ENV_EXCHANGE_ROOT)
            try:
                os.environ.pop(st.ENV_EXCHANGE_ROOT, None)
                with mock.patch.object(st, "USER_PREFS_PATH", td_p / "absent-user.json"):
                    out, err = io.StringIO(), io.StringIO()
                    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                        rc = st.main(["init-info", "--target", str(proj), "--project", "demo", "--task", "opt"])
                    self.assertEqual(rc, 0)
                    data = json.loads(out.getvalue())
                    # 未传 --write-dir：维持原全量输出（含 baseline 与 slugs）
                    self.assertIn("baseline", data)
                    self.assertIn("slugs", data)
                    self.assertIn("baseline_summary", data)
            finally:
                if old_env is not None:
                    os.environ[st.ENV_EXCHANGE_ROOT] = old_env

    def test_write_dir_nested_auto_mkdir_atomic_json_and_compact_stdout(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = pathlib.Path(td)
            proj = td_p / "proj"
            proj.mkdir()
            _write_lf(proj / "a.txt", "hello\n")
            _write_lf(proj / "sub.py", "print('ok')\n")
            wd = td_p / "nested" / "level2" / "exchange-out"
            self.assertFalse(wd.parent.parent.exists())
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = st.main([
                    "init-info",
                    "--target", str(proj),
                    "--project", "Demo App",
                    "--task", "Cache Opt",
                    "--write-dir", str(wd),
                ])
            self.assertEqual(rc, 0, err.getvalue())
            self.assertTrue(wd.is_dir())
            data = json.loads(out.getvalue())
            self.assertEqual(
                set(data.keys()),
                {"exchange_dir", "slugs", "baseline_summary", "baseline_file"},
                data,
            )
            self.assertNotIn("baseline", data)
            self.assertNotIn("files", data)
            self.assertEqual(data["exchange_dir"], str(wd.resolve()))
            self.assertEqual(
                data["slugs"],
                {"project_slug": "Demo-App", "task_slug": "Cache-Opt", "combined": "Demo-App-Cache-Opt"},
            )
            baseline_path = wd.resolve() / "baseline.json"
            self.assertEqual(data["baseline_file"], str(baseline_path))
            self.assertEqual([p.name for p in wd.iterdir()], ["baseline.json"])
            raw = baseline_path.read_bytes()
            self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), "baseline.json must have no UTF-8 BOM")
            self.assertNotIn(b"\r", raw, "baseline.json must use strict LF")
            self.assertIn(b"\n", raw)
            saved = json.loads(raw.decode("utf-8"))
            self.assertTrue(saved["usable_for_diff"])
            self.assertIn("a.txt", saved["files"])
            self.assertIn("sub.py", saved["files"])
            self.assertEqual(data["baseline_summary"]["file_count"], len(saved["files"]))
            # 验证落盘的 baseline.json 可直接被 diff-baseline 消费
            out_diff, err_diff = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out_diff), contextlib.redirect_stderr(err_diff):
                rc_diff = st.main(["diff-baseline", str(proj), str(baseline_path)])
            self.assertEqual(rc_diff, 0, err_diff.getvalue())
            self.assertFalse(json.loads(out_diff.getvalue())["drifted"])

    def test_write_dir_atomic_race_no_overwrite_and_tmp_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = pathlib.Path(td)
            proj = td_p / "proj"
            proj.mkdir()
            _write_lf(proj / "a.txt", "x\n")

            # 场景 A：TOCTOU 竞态下另一进程抢先创建 baseline.json -> 拒覆盖且无临时文件残留
            wd_race = td_p / "race-out"
            real_link = st.os.link
            sentinel_text = '{"sentinel": true}\n'

            def racing_link(src, dst, *a, **kw):
                _write_lf(pathlib.Path(dst), sentinel_text)
                return real_link(src, dst, *a, **kw)

            out, err = io.StringIO(), io.StringIO()
            with mock.patch.object(st.os, "link", side_effect=racing_link):
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = st.main([
                        "init-info", "--target", str(proj),
                        "--project", "demo", "--task", "race",
                        "--write-dir", str(wd_race),
                    ])
            self.assertEqual(rc, 2)
            self.assertIn("refusing to overwrite", err.getvalue())
            self.assertEqual((wd_race / "baseline.json").read_text(encoding="utf-8"), sentinel_text)
            self.assertEqual([p.name for p in wd_race.iterdir()], ["baseline.json"])

            # 场景 B：硬链接不支持时退回 O_CREAT|O_EXCL ("x") 成功写入且无临时文件残留
            wd_fallback = td_p / "fallback-out"
            out_fb, err_fb = io.StringIO(), io.StringIO()
            with mock.patch.object(st.os, "link", side_effect=OSError(errno.ENOTSUP, "no hardlink")):
                with contextlib.redirect_stdout(out_fb), contextlib.redirect_stderr(err_fb):
                    rc_fb = st.main([
                        "init-info", "--target", str(proj),
                        "--project", "demo", "--task", "fb",
                        "--write-dir", str(wd_fallback),
                    ])
            self.assertEqual(rc_fb, 0, err_fb.getvalue())
            self.assertEqual([p.name for p in wd_fallback.iterdir()], ["baseline.json"])
            self.assertIn("a.txt", json.loads((wd_fallback / "baseline.json").read_text(encoding="utf-8"))["files"])

            # 场景 C：发布阶段彻底失败 -> 返回 2 且清理临时文件不留垃圾
            wd_err = td_p / "err-out"
            real_open = pathlib.Path.open

            def failing_x_open(self_p, mode="r", *a, **kw):
                if self_p.name == "baseline.json" and "x" in mode:
                    raise OSError(errno.EIO, "disk write error")
                return real_open(self_p, mode, *a, **kw)

            out_err, err_err = io.StringIO(), io.StringIO()
            with mock.patch.object(st.os, "link", side_effect=OSError(errno.ENOTSUP, "no hardlink")):
                with mock.patch.object(pathlib.Path, "open", failing_x_open):
                    with contextlib.redirect_stdout(out_err), contextlib.redirect_stderr(err_err):
                        rc_err = st.main([
                            "init-info", "--target", str(proj),
                            "--project", "demo", "--task", "fail",
                            "--write-dir", str(wd_err),
                        ])
            self.assertEqual(rc_err, 2)
            self.assertIn("Unable to write baseline.json", err_err.getvalue())
            self.assertEqual(list(wd_err.iterdir()), [])

    # ---- F-09：[REVIEW-INCOMPLETE] 禁止快速结案 ----
    def test_f09_review_incomplete_blocks_fast_close(self) -> None:
        # A 含 [REVIEW-INCOMPLETE] -> R1_INCOMPLETE_REVIEW（即使 0 编号）
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            _write_lf(ex / "00-task.md", "# task\n")
            _write_lf(ex / "r1-agent-a.md", "[REVIEW-INCOMPLETE] 本轮未覆盖全部模块\n")
            _write_lf(ex / "r1-agent-b.md", "盲审自证：零发现。\n")
            s = st.inspect_exchange_status(ex)
            self.assertEqual(s["decision"], "R1_INCOMPLETE_REVIEW", s)
            self.assertEqual(s["recommendation"], "R1_INCOMPLETE_REVIEW", s)
        # B 缺失盲审自证 -> R1_INCOMPLETE_REVIEW
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            _write_lf(ex / "00-task.md", "# task\n")
            _write_lf(ex / "r1-agent-a.md", "本轮独立审查 0 项问题。\n")
            _write_lf(ex / "r1-agent-b.md", "零发现。\n")
            s = st.inspect_exchange_status(ex)
            self.assertEqual(s["decision"], "R1_INCOMPLETE_REVIEW", s)
        # 真实双端完整 0 发现 -> 兼容返回 R1_FAST_CLOSE_ELIGIBLE
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            _write_lf(ex / "00-task.md", "# task\n")
            _write_lf(ex / "r1-agent-a.md", "本轮独立审查 0 项问题。\n")
            _write_lf(ex / "r1-agent-b.md", "盲审自证：零发现。\n")
            s = st.inspect_exchange_status(ex)
            self.assertEqual(s["decision"], "R1_FAST_CLOSE_ELIGIBLE", s)

    # ---- F-10：单窗口模式状态机 ----
    def test_f10_single_window_mode_skips_b_requirement(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            _write_lf(ex / "00-task.md", "# task\n- **审查端数**：1\n- **任务标识（Slug）**：`sw`\n")
            _write_lf(ex / "r1-agent-a.md", "A-01\n")
            _write_lf(ex / "final-plan.md", "A-01 已落地\n")
            led = st.check_ledger(ex)
            self.assertTrue(led["single_agent"], led)
            self.assertNotIn("r1-agent-b.md", led["missing_r1"], led)
            self.assertTrue(led["ok"], led)
            # 仍严禁缺 A
            ex2 = pathlib.Path(td) / "ex2"
            ex2.mkdir()
            _write_lf(ex2 / "00-task.md", "# task\n- **审查端数**：1\n")
            _write_lf(ex2 / "final-plan.md", "A-01 已落地\n")
            led2 = st.check_ledger(ex2)
            self.assertFalse(led2["ok"], led2)
            self.assertIn("r1-agent-a.md", led2["missing_r1"], led2)
            # inspect 返回 single_agent 且无 B 缺口异常
            s = st.inspect_exchange_status(ex)
            self.assertTrue(s["single_agent"], s)
            self.assertFalse(any("missing agent reports" in a for a in s["anomalies"]), s["anomalies"])

    def test_f10_dual_mode_still_requires_b(self) -> None:
        # 无单窗口标记 -> 仍要求 r1-agent-b.md（防冒充双端盲审）
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            _write_lf(ex / "00-task.md", "# task\n")
            _write_lf(ex / "r1-agent-a.md", "A-01\n")
            _write_lf(ex / "final-plan.md", "A-01 已落地\n")
            led = st.check_ledger(ex)
            self.assertFalse(led["single_agent"], led)
            self.assertFalse(led["ok"], led)
            self.assertIn("r1-agent-b.md", led["missing_r1"], led)

    # ---- F-11：is_verify_dir 仅认目录名/顶部元数据 + pending_impl 恢复 ----
    def test_f11_verify_hint_in_goal_body_not_verify_dir(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "design-task"
            ex.mkdir()
            _write_lf(
                ex / "00-task.md",
                "# task\n- **任务标识（Slug）**：`vh`\n## 本次审查目标\n\n> 修复正文中提及 verify-v1 与改后复验轮次的误判问题\n",
            )
            _write_lf(ex / "r1-agent-a.md", "A-01\n")
            _write_lf(ex / "r1-agent-b.md", "盲审自证\nB-01\n")
            s = st.inspect_exchange_status(ex)
            self.assertFalse(s["is_verify_dir"], s)

    def test_f11_find_active_includes_pending_impl_stage(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = pathlib.Path(td)
            root = td_p / "exchange_root"
            root.mkdir()
            target = td_p / "my_target"
            target.mkdir()
            # 旧任务：有 final-plan.md 且无 stage 标记 -> 跳过（兼容）
            done = root / "2026-12-12-done"
            done.mkdir()
            _write_lf(done / "00-task.md", f"- **目标项目绝对路径**：`{target}`\n")
            _write_lf(done / "final-plan.md", "# done\n")
            # 待续任务：stage: pending_impl + final-plan.md（设计期已定稿，实施待恢复）
            pending = root / "2026-12-13-pending"
            pending.mkdir()
            _write_lf(
                pending / "00-task.md",
                f"- **目标项目绝对路径**：`{target}`\n- **stage**：pending_impl\n",
            )
            _write_lf(pending / "final-plan.md", "# design done\n")
            found = st.find_active_exchange_dirs(root, target)
            self.assertIn(pending, found, found)
            self.assertNotIn(done, found, found)
            # 已结案：pending_impl 但 verify-v1/final-plan.md 存在 -> 不再纳入
            closed = root / "2026-12-14-closed"
            closed.mkdir()
            _write_lf(
                closed / "00-task.md",
                f"- **目标项目绝对路径**：`{target}`\n- **stage**：pending_impl\n",
            )
            _write_lf(closed / "final-plan.md", "# design done\n")
            v1 = closed / "verify-v1"
            v1.mkdir()
            _write_lf(v1 / "final-plan.md", "# verify done\n")
            found2 = st.find_active_exchange_dirs(root, target)
            self.assertNotIn(closed, found2, found2)

    # ---- F-12：DEFAULT_EXCHANGE_ROOT 跨机防误建 ----
    def test_f12_default_root_skipped_when_missing(self) -> None:
        real_gate = st._is_windows
        real_default = st.DEFAULT_EXCHANGE_ROOT
        old_env = os.environ.get(st.ENV_EXCHANGE_ROOT)
        try:
            st._is_windows = lambda: True
            os.environ.pop(st.ENV_EXCHANGE_ROOT, None)
            with tempfile.TemporaryDirectory() as td:
                missing = pathlib.Path(td) / "no-such-dir" / "deep"
                with mock.patch.object(st, "DEFAULT_EXCHANGE_ROOT", missing):
                    with mock.patch.object(st, "USER_PREFS_PATH", pathlib.Path(td) / "absent.json"):
                        root, src, _ = st.resolve_exchange_root()
                        self.assertNotEqual(src, "default", src)
                        self.assertNotEqual(root, missing, root)
                        self.assertFalse(missing.exists(), "must never auto-create the default root")
        finally:
            st._is_windows = real_gate
            st.DEFAULT_EXCHANGE_ROOT = real_default
            if old_env is not None:
                os.environ[st.ENV_EXCHANGE_ROOT] = old_env


class TestV1FixRegressionGates(unittest.TestCase):
    """V1-FIX-01..04 regression gates (B-01..B-04 audit findings)."""

    # ---- V1-FIX-01（B-01）：普通异议表不得替代/污染处置表 ----
    def test_v1_fix_01_dissent_table_cannot_replace_or_pollute_disposition(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            _write_lf(
                ex / "00-task.md",
                "# task\n- **任务标识（Slug）**：`v1f01`\n## 本次审查目标\n\n> 审查\n",
            )
            _write_lf(ex / "r1-agent-a.md", "A-01\n")
            _write_lf(ex / "r1-agent-b.md", "盲审自证\nB-01\n")
            # 仅异议表：无处置列 -> 不得被当作处置表扫描
            _write_lf(
                ex / "final-plan.md",
                "# 终稿\n"
                "| 编号 | A 建议 | B 建议 |\n"
                "| --- | --- | --- |\n"
                "| A-01 | 采纳 | 驳回 |\n",
            )
            led = st.check_ledger(ex)
            self.assertFalse(led["ok"], led)
            self.assertEqual(led["status"], "MISSING_DISPOSITION_TABLE", led)
            self.assertTrue(led["missing_disposition_table"], led)
            # 正式处置表（暂缓）+ 同一异议表并存：异议表仍不得污染
            _write_lf(
                ex / "final-plan.md",
                "# 终稿\n"
                "| 历史 ID | 实际处置 | 依据 |\n"
                "| --- | --- | --- |\n"
                "| A-01 | 暂缓 | 用户拍板暂缓 |\n"
                "| B-01 | 暂缓 | 用户拍板暂缓 |\n"
                "\n"
                "| 编号 | A 建议 | B 建议 |\n"
                "| --- | --- | --- |\n"
                "| A-01 | 采纳 | 驳回 |\n",
            )
            led2 = st.check_ledger(ex)
            self.assertTrue(led2["ok"], led2)
            self.assertEqual(led2["status"], "OK", led2)
            fp = st.parse_final_plan_dispositions(
                (ex / "final-plan.md").read_text(encoding="utf-8"), strict_header=True
            )
            self.assertEqual(fp["dispositions"], {"A-1": "DEFER", "B-1": "DEFER"}, fp)
            self.assertEqual(fp["conflicting_ids"], [], fp)

    # ---- V1-FIX-02（B-02）：R1 不完整即使有发现也阻断，且下游联动 ----
    def test_v1_fix_02_incomplete_r1_blocked_with_findings_and_downstream(self) -> None:
        # A) 旧协议：A 有发现 + B 含 [REVIEW-INCOMPLETE] -> R1_INCOMPLETE_REVIEW
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            _write_lf(ex / "00-task.md", "# task\n- **任务标识（Slug）**：`v1f02`\n")
            _write_lf(ex / "r1-agent-a.md", "A-01 高危边界缺陷\n")
            _write_lf(ex / "r1-agent-b.md", "[REVIEW-INCOMPLETE] 本轮未覆盖全部模块\n盲审自证\n")
            s = st.inspect_exchange_status(ex)
            self.assertEqual(s["decision"], "R1_INCOMPLETE_REVIEW", s)
            self.assertEqual(s["recommendation"], "R1_INCOMPLETE_REVIEW", s)
            self.assertTrue(s["b_analysis"]["r1_review_incomplete"], s)
            # 补写收敛 R2 后：状态机出 anomaly 阻断；再补终稿后账本 INCOMPLETE_R1 / ok=False
            anc2 = f"[ID-ANCHOR] task=v1f02 | stage=design | round=R2 | digest={st.compute_anchor_digest('v1f02', 'design', 2)}"
            _write_lf(ex / "r2-agent-a.md", f"{anc2}\nA-01 高危 FROZEN\n")
            _write_lf(ex / "r2-agent-b.md", f"{anc2}\n全面达成一致（零剩余纷争）\n- A-01: 同意\n")
            s2 = st.inspect_exchange_status(ex)
            self.assertTrue(
                any("R1 review incomplete" in a for a in s2["anomalies"]), s2["anomalies"]
            )
            self.assertEqual(s2["decision"], "RESOLVE_ANOMALIES_FIRST", s2)
            self.assertNotEqual(s2["decision"], "READY_FOR_FINAL", s2)
            _write_lf(ex / "final-plan.md", "# 终稿\nA-01 已落地并核销\n")
            led = st.check_ledger(ex)
            self.assertFalse(led["ok"], led)
            self.assertEqual(led["status"], "INCOMPLETE_R1", led)
            self.assertEqual(led["incomplete_r1"], ["r1-agent-b.md"], led)
        # B) 新协议：B 的 R1 缺盲审自证（A 有发现）同样阻断
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            _write_lf(
                ex / "00-task.md",
                "# task\n- **任务标识（Slug）**：`v1f02b`\n## 本次审查目标\n\n> 审查\n",
            )
            _write_lf(ex / "r1-agent-a.md", "A-01 高危边界缺陷\n")
            _write_lf(ex / "r1-agent-b.md", "零发现，无异议。\n")
            s = st.inspect_exchange_status(ex)
            self.assertEqual(s["decision"], "R1_INCOMPLETE_REVIEW", s)
            self.assertEqual(s["recommendation"], "R1_INCOMPLETE_REVIEW", s)
            _write_lf(
                ex / "final-plan.md",
                "# 终稿\n"
                "| 历史 ID | 实际处置 | 依据 |\n"
                "| --- | --- | --- |\n"
                "| A-01 | 暂缓 | 用户拍板暂缓 |\n",
            )
            led = st.check_ledger(ex)
            self.assertFalse(led["ok"], led)
            self.assertEqual(led["status"], "INCOMPLETE_R1", led)
            self.assertEqual(led["incomplete_r1"], ["r1-agent-b.md"], led)

    # ---- V1-FIX-03（B-03）：单窗口终稿前不得 WAIT_B ----
    def test_v1_fix_03_single_agent_ready_before_final_plan(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            _write_lf(ex / "00-task.md", "# task\n- **审查端数**：1\n- **任务标识（Slug）**：`sw3`\n")
            # A 有发现 -> READY_FOR_FINAL（绝不 WAIT_B）
            _write_lf(ex / "r1-agent-a.md", "A-01 高危边界缺陷\n")
            s = st.inspect_exchange_status(ex)
            self.assertTrue(s["single_agent"], s)
            self.assertEqual(s["decision"], "READY_FOR_FINAL", s)
            self.assertEqual(s["recommendation"], "BRANCH_B_READY_FOR_FINAL_PLAN", s)
            self.assertNotEqual(s["decision"], "WAIT_B", s)
            # A 零发现 -> 同样 READY_FOR_FINAL
            _write_lf(ex / "r1-agent-a.md", "零发现，无异议。\n")
            s = st.inspect_exchange_status(ex)
            self.assertEqual(s["decision"], "READY_FOR_FINAL", s)
            self.assertNotEqual(s["decision"], "WAIT_B", s)
            # A 含 [REVIEW-INCOMPLETE] -> R1_INCOMPLETE_REVIEW
            _write_lf(ex / "r1-agent-a.md", "[REVIEW-INCOMPLETE] 本轮未覆盖全部模块\nA-01\n")
            s = st.inspect_exchange_status(ex)
            self.assertEqual(s["decision"], "R1_INCOMPLETE_REVIEW", s)
            self.assertEqual(s["recommendation"], "R1_INCOMPLETE_REVIEW", s)
            self.assertNotEqual(s["decision"], "WAIT_B", s)

    # ---- V1-FIX-04（B-04）：显式审查端数 2 免疫“单窗口”字样 ----
    def test_v1_fix_04_explicit_dual_reviewer_immune_to_single_window_text(self) -> None:
        dual_task = (
            "# task\n"
            "- protocol: v2\n"
            "- **审查端数**：2\n"
            "- **任务标识（Slug）**：`单窗口体验优化`\n"
            "## 本次审查目标\n"
            "\n"
            "> 审查范围：单窗口模式交互\n"
        )
        self.assertFalse(st._is_single_agent_task(dual_task))
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            _write_lf(ex / "00-task.md", dual_task)
            _write_lf(ex / "r1-agent-a.md", "A-01\n")
            led = st.check_ledger(ex)
            self.assertFalse(led["single_agent"], led)
            self.assertFalse(led["ok"], led)
            self.assertEqual(led["status"], "MISSING_R1", led)
            self.assertIn("r1-agent-b.md", led["missing_r1"], led)
        # 无端数字段：审查范围含“单窗口”字样仍 False
        self.assertFalse(
            st._is_single_agent_task("# task\n- **审查范围**：单窗口模式交互\n")
        )
        # 显式运行模式行才 True
        self.assertTrue(st._is_single_agent_task("# task\n- 运行模式：单窗口\n"))
        self.assertTrue(st._is_single_agent_task("# task\n单窗口（single-agent）\n"))


if __name__ == "__main__":
    unittest.main()

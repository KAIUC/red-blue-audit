"""Offline regression suite for Stage 3 bridge signal alignment and transactional global sync.

Pure stdlib unittest, isolated temp dirs, zero real host paths, Python 3.9+ compatible.
All test helpers explicitly clear RED_BLUE_AUDIT_PREFS_PATH to guard host prefs.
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
import unittest
from typing import Optional
from unittest import mock

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
TOOLS_DIR = REPO_ROOT / "tools"
SYNC_TOOL_PATH = TOOLS_DIR / "sync_global_copy.py"
REAL_SANITIZE_GATE = SCRIPTS_DIR / "sanitize_gate.py"

if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import wait_signals as ws  # noqa: E402
import audit_state as st  # noqa: E402
from _audit_state import (  # noqa: E402
    baseline,
    diff_helpers,
    dir_snapshot,
    round_status,
    status_helpers,
)


def _write_lf(path: pathlib.Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(content.replace("\r\n", "\n").replace("\r", "\n"))


def _write_bytes(path: pathlib.Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def _clean_env() -> dict[str, str]:
    env = dict(os.environ)
    env.pop("RED_BLUE_AUDIT_PREFS_PATH", None)
    return env


def _signal_json(
    job_id: str,
    state: str,
    exit_code: Optional[int] = 0,
    finished_at: str = "2026-01-01T00:00:00Z",
) -> str:
    return json.dumps({
        "job_id": job_id,
        "state": state,
        "finished_at": finished_at,
        "exit_code": exit_code,
    })


def _run_wait_signals(argv: list[str]) -> tuple[int, str, str]:
    out_buf, err_buf = io.StringIO(), io.StringIO()
    with mock.patch.dict(os.environ, _clean_env(), clear=True):
        try:
            with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
                rc = ws.main(argv)
        except SystemExit as exc:
            code = exc.code
            rc = code if isinstance(code, int) else (0 if code is None else 2)
    return rc, out_buf.getvalue(), err_buf.getvalue()


class TestWaitSignalsStage3(unittest.TestCase):
    """Stage 3 regressions for scripts/wait_signals.py (och prefix, mixed-case/hyphen job_id, BOM, strict binding)."""

    def test_och_prefix_and_mixed_case_hyphen_job_ids(self) -> None:
        cases = (
            ("och-AbC-123.signal.json", "och-AbC-123"),
            ("och-AbC-123.signal.json", "AbC-123"),
            ("och-550e8400-e29b-41d4-a716-446655440000.signal.json", "och-550e8400-e29b-41d4-a716-446655440000"),
            ("och-Job-Alpha-9F.json", "Job-Alpha-9F"),
            ("cdx-Run-2026-Ab.signal.json", "cdx-Run-2026-Ab"),
            ("dsh-Task-01-Zz.signal.json", "Task-01-Zz"),
        )
        with tempfile.TemporaryDirectory() as td:
            for idx, (fname, job_id) in enumerate(cases):
                with self.subTest(fname=fname, job_id=job_id):
                    sub = pathlib.Path(td) / f"case_{idx}"
                    sig_path = sub / fname
                    _write_lf(sig_path, _signal_json(job_id, "completed", 0))
                    rc, out, _err = _run_wait_signals(
                        ["--interval", "0.1", "--timeout", "1", str(sig_path)]
                    )
                    self.assertEqual(rc, 0, out)
                    payload = json.loads(out)
                    self.assertEqual(payload["status"], "done")
                    self.assertEqual(payload["pending"], [])
                    self.assertEqual(payload["completed"][0]["file"], fname)
                    self.assertEqual(payload["completed"][0]["job_id"], job_id)
                    self.assertNotIn(td, out)

    def test_utf8_bom_signal_file_supported_for_success_and_failure(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ok_path = pathlib.Path(td) / "och-BomOk-01.signal.json"
            fail_path = pathlib.Path(td) / "cdx-BomFail-02.signal.json"
            _write_bytes(ok_path, b"\xef\xbb\xbf" + _signal_json("och-BomOk-01", "complete", 0).encode("utf-8"))
            _write_bytes(fail_path, b"\xef\xbb\xbf" + _signal_json("cdx-BomFail-02", "failed", 7).encode("utf-8"))

            rc_ok, out_ok, _ = _run_wait_signals(["--interval", "0.1", "--timeout", "1", str(ok_path)])
            self.assertEqual(rc_ok, 0, out_ok)
            self.assertEqual(json.loads(out_ok)["completed"][0]["job_id"], "och-BomOk-01")

            rc_fail, out_fail, _ = _run_wait_signals(["--interval", "0.1", "--timeout", "1", str(fail_path)])
            self.assertEqual(rc_fail, 1, out_fail)
            self.assertEqual(json.loads(out_fail)["completed"][0]["state"], "failed")

    def test_strict_job_id_binding_rejects_case_or_prefix_mismatch_and_invalid_stems(self) -> None:
        self.assertIsNone(ws._expected_from_filename("och-.signal.json"))
        self.assertIsNone(ws._expected_from_filename("och-abc-.signal.json"))
        self.assertIsNone(ws._expected_from_filename("och--abc.signal.json"))
        self.assertEqual(
            ws._expected_from_filename("och-AbC-123.signal.json"),
            {"och-AbC-123", "AbC-123"},
        )

        with tempfile.TemporaryDirectory() as td:
            sig = pathlib.Path(td) / "och-AbC-123.signal.json"
            # Case mismatch in JSON job_id must not pass
            _write_lf(sig, _signal_json("och-abc-123", "complete", 0))
            rc1, out1, _ = _run_wait_signals(["--interval", "0.1", "--timeout", "0.01", str(sig)])
            self.assertEqual(rc1, 124, out1)
            self.assertEqual(json.loads(out1)["pending"], ["och-AbC-123.signal.json"])

            # Wrong bridge prefix in JSON job_id must not pass
            _write_lf(sig, _signal_json("dsh-AbC-123", "complete", 0))
            rc2, out2, _ = _run_wait_signals(["--interval", "0.1", "--timeout", "0.01", str(sig)])
            self.assertEqual(rc2, 124, out2)

            # Conflicting --job hint vs filename must not pass even if JSON matches --job
            _write_lf(sig, _signal_json("och-Other-999", "complete", 0))
            rc3, out3, _ = _run_wait_signals([
                "--interval", "0.1", "--timeout", "0.01",
                "--job", "och-Other-999", str(sig),
            ])
            self.assertEqual(rc3, 124, out3)

            # Matching --job hint + filename + JSON passes with exit 0
            _write_lf(sig, _signal_json("och-AbC-123", "complete", 0))
            rc4, out4, _ = _run_wait_signals([
                "--interval", "0.1", "--timeout", "1",
                "--job", "och-AbC-123", str(sig),
            ])
            self.assertEqual(rc4, 0, out4)

    def test_exit_codes_0_1_124_2_semantics_preserved(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p_ok = pathlib.Path(td) / "och-Exit-0.signal.json"
            p_fail = pathlib.Path(td) / "och-Exit-1.signal.json"
            p_miss = pathlib.Path(td) / "och-Exit-124.signal.json"
            _write_lf(p_ok, _signal_json("och-Exit-0", "complete", 0))
            _write_lf(p_fail, _signal_json("och-Exit-1", "timed_out", 124))

            rc0, _, _ = _run_wait_signals(["--interval", "0.1", "--timeout", "1", str(p_ok)])
            rc1, _, _ = _run_wait_signals(["--interval", "0.1", "--timeout", "1", str(p_fail)])
            rc124, _, _ = _run_wait_signals(["--interval", "0.1", "--timeout", "0.01", str(p_miss)])
            rc2_dir, _, _ = _run_wait_signals([td])
            rc2_empty_job, _, _ = _run_wait_signals(["--job", "   ", str(p_ok)])

            self.assertEqual(rc0, 0)
            self.assertEqual(rc1, 1)
            self.assertEqual(rc124, 124)
            self.assertEqual(rc2_dir, 2)
            self.assertEqual(rc2_empty_job, 2)


class TestBridgeDocsStage3Contract(unittest.TestCase):
    """Doc contracts for references/channel-fallback-and-cli.md Stage 3 alignment."""

    def test_channel_fallback_explicit_effort_and_four_bridge_matrix(self) -> None:
        fb_path = REPO_ROOT / "references" / "channel-fallback-and-cli.md"
        raw = fb_path.read_bytes()
        self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), "UTF-8 BOM forbidden")
        self.assertNotIn(b"\r", raw, "CR/CRLF forbidden")
        text = raw.decode("utf-8")

        for token in (
            'och_dispatch(directory, agent="plan", variant=',
            'oc_dispatch(directory, agent="plan", variant=',
            'dsh_dispatch(directory, permission_mode="read-only", reasoning_effort=',
            "### 3.1 四桥能力对照表",
            "`codexBridge`",
            "`dshHeadlessBridge`",
            "`opencodeHeadlessBridge`",
            "`opencodeBridge`",
            'sandbox="read-only"',
            'permission_mode="read-only"',
            'agent="plan"',
            "cdx-<job_id>.signal.json",
            "dsh-<job_id>.signal.json",
            "och-<job_id>.signal.json",
            "wait_signals.py",
            "UTF-8 BOM",
            "pendingPermissions",
            "backend_probe",
            "reply_file",
            "signal_file",
        ):
            with self.subTest(token=token):
                self.assertIn(token, text)

    def test_ux_menu_untouched_sha16(self) -> None:
        ux_sha16 = hashlib.sha256(
            (REPO_ROOT / "references" / "ux-menu-and-config.md").read_bytes()
        ).hexdigest()[:16]
        self.assertEqual(ux_sha16, "78a7e17c8b4f841d")


def _clean_git_env() -> dict[str, str]:
    env = _clean_env()
    env.update({
        "LC_ALL": "C",
        "LANG": "C",
        "GIT_AUTHOR_NAME": "Tester",
        "GIT_AUTHOR_EMAIL": "tester@example.com",
        "GIT_COMMITTER_NAME": "Tester",
        "GIT_COMMITTER_EMAIL": "tester@example.com",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
    })
    return env


def _run_audit_main(argv: list[str]) -> tuple[int, str, str]:
    out_buf, err_buf = io.StringIO(), io.StringIO()
    iso_env = _clean_env()
    iso_env.pop("RED_BLUE_AUDIT_READONLY_CHECK", None)
    with mock.patch.dict(os.environ, iso_env, clear=True):
        try:
            with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
                rc = st.main(argv)
        except SystemExit as exc:
            code = exc.code
            rc = code if isinstance(code, int) else (0 if code is None else 2)
    return rc, out_buf.getvalue(), err_buf.getvalue()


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


class TestRound1ReviewHardeningRegressions(unittest.TestCase):
    """Offline regressions for Round 1 cross-family review fixes (items 1, 3, 4, 5)."""

    def test_find_active_retains_sessions_with_unclean_final_plan_and_excludes_clean_ones(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td) / "exchange"
            target = pathlib.Path(td) / "proj"
            target.mkdir()
            task_hdr = f"protocol=v2\n审查端数：2\n- **目标项目绝对路径**：`{target}`\n"

            # 1) Missing Agent B reply for R2 despite final-plan.md -> MUST stay active
            ex_miss_b = root / "2026-12-25-miss-b"
            _write_lf(ex_miss_b / "00-task.md", task_hdr)
            _write_lf(ex_miss_b / "r1-agent-a.md", "A-01 high\n")
            _write_lf(ex_miss_b / "r1-agent-b.md", "盲审自证：独立读取。\nB-01 high\n")
            _write_lf(ex_miss_b / "r2-agent-a.md", "| A-01 | 高 | PENDING_B |\n")
            _write_lf(ex_miss_b / "final-plan.md", (
                "# Final\n| 历史 ID | 实际处置 | 依据 |\n| --- | --- | --- |\n"
                "| A-01 | 采纳 | ok |\n| B-01 | 采纳 | ok |\n"
            ))

            # 2) Corrupt json:rba-card in R1 despite final-plan.md -> MUST stay active
            ex_bad_card = root / "2026-12-25-bad-card"
            _write_lf(ex_bad_card / "00-task.md", task_hdr)
            _write_lf(ex_bad_card / "r1-agent-a.md", "无发现\n")
            _write_lf(
                ex_bad_card / "r1-agent-b.md",
                "盲审自证：独立读取。\n```json:rba-card\n{\"schema_version\":1,\"round\":1,\"agent\":\"b\",\"verdict\":\"blocked\",\"findings\":[{\"id\":\"B-01a\",\"severity\":\"high\",\"file_line\":\"a.py:1\",\"claim\":\"bad\"}]}\n```\n",
            )
            _write_lf(ex_bad_card / "final-plan.md", "# Final\n")

            # 3) Ledger drops historical ID despite final-plan.md -> MUST stay active
            ex_bad_ledger = root / "2026-12-25-bad-ledger"
            _write_lf(ex_bad_ledger / "00-task.md", task_hdr)
            _write_lf(ex_bad_ledger / "r1-agent-a.md", "A-01 high\nA-02 high\n")
            _write_lf(ex_bad_ledger / "r1-agent-b.md", "盲审自证：独立读取。\n无新增\n")
            _write_lf(ex_bad_ledger / "final-plan.md", (
                "# Final\n| 历史 ID | 实际处置 | 依据 |\n| --- | --- | --- |\n"
                "| A-01 | 采纳 | ok |\n"
            ))

            # 4) Empty final-plan.md -> MUST stay active
            ex_empty_fp = root / "2026-12-25-empty-fp"
            _write_lf(ex_empty_fp / "00-task.md", task_hdr)
            _write_lf(ex_empty_fp / "r1-agent-a.md", "无发现\n")
            _write_lf(ex_empty_fp / "r1-agent-b.md", "盲审自证：独立读取。\n无发现\n")
            _write_lf(ex_empty_fp / "final-plan.md", "   \n")

            # 5) Completely clean finalized session -> MUST be excluded
            ex_clean = root / "2026-12-25-clean-done"
            _write_lf(ex_clean / "00-task.md", task_hdr)
            _write_lf(ex_clean / "r1-agent-a.md", "无发现\n")
            _write_lf(ex_clean / "r1-agent-b.md", "盲审自证：独立读取。\n无发现\n")
            _write_lf(ex_clean / "final-plan.md", "# Final clean plan\n")

            found = {p.resolve() for p in status_helpers.find_active_exchange_dirs(root, target)}
            self.assertIn(ex_miss_b.resolve(), found)
            self.assertIn(ex_bad_card.resolve(), found)
            self.assertIn(ex_bad_ledger.resolve(), found)
            self.assertIn(ex_empty_fp.resolve(), found)
            self.assertNotIn(ex_clean.resolve(), found)

    def test_dirty_submodule_second_edit_to_same_tracked_and_untracked_file_triggers_drift(self) -> None:
        env = _clean_git_env()
        td = pathlib.Path(tempfile.mkdtemp(prefix="rba_submod_r1_"))
        try:
            tpl = td / "empty_tpl"
            tpl.mkdir()
            sub_src = td / "sub_origin"
            sub_src.mkdir()
            subprocess.run(["git", "init", "-q", f"--template={tpl}"], cwd=sub_src, env=env, check=True)
            _write_lf(sub_src / "lib.py", "V = 1\n")
            subprocess.run(["git", "add", "."], cwd=sub_src, env=env, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "sub init"], cwd=sub_src, env=env, check=True)

            super_repo = td / "super_repo"
            super_repo.mkdir()
            subprocess.run(["git", "init", "-q", f"--template={tpl}"], cwd=super_repo, env=env, check=True)
            _write_lf(super_repo / "main.py", "print(1)\n")
            subprocess.run(["git", "add", "."], cwd=super_repo, env=env, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "super init"], cwd=super_repo, env=env, check=True)

            subprocess.run(
                ["git", "-c", "protocol.file.allow=always", "submodule", "add", "-q", str(sub_src), "deps/sub"],
                cwd=super_repo, env=env, check=True, capture_output=True, text=True,
            )
            subprocess.run(["git", "commit", "-q", "-m", "add submodule"], cwd=super_repo, env=env, check=True)

            # 1) Edit already-dirty tracked file a second time (porcelain status line identical!)
            _write_lf(super_repo / "deps" / "sub" / "lib.py", "V = 2\n")
            b1 = baseline.compute_baseline(super_repo)
            _write_lf(super_repo / "deps" / "sub" / "lib.py", "V = 999\n")
            b2 = baseline.compute_baseline(super_repo)

            self.assertEqual(
                b1["submodules"]["deps/sub"]["status_sha256"],
                b2["submodules"]["deps/sub"]["status_sha256"],
            )
            self.assertNotEqual(
                b1["submodules"]["deps/sub"]["content_sha256"],
                b2["submodules"]["deps/sub"]["content_sha256"],
            )
            self.assertNotEqual(b1["dirty_sha256"]["deps/sub"], b2["dirty_sha256"]["deps/sub"])
            self.assertTrue(baseline.diff_baselines(b1, b2))

            # 2) Edit same untracked binary file a second time (porcelain status line identical!)
            _write_bytes(super_repo / "deps" / "sub" / "blob.bin", b"\x00\x01\x02A")
            b3 = baseline.compute_baseline(super_repo)
            _write_bytes(super_repo / "deps" / "sub" / "blob.bin", b"\x00\x01\x02B")
            b4 = baseline.compute_baseline(super_repo)

            self.assertEqual(
                b3["submodules"]["deps/sub"]["status_sha256"],
                b4["submodules"]["deps/sub"]["status_sha256"],
            )
            self.assertNotEqual(
                b3["submodules"]["deps/sub"]["content_sha256"],
                b4["submodules"]["deps/sub"]["content_sha256"],
            )
            self.assertTrue(baseline.diff_baselines(b3, b4))
        finally:
            _rmtree_force(td)

    def test_git_subdir_rename_out_of_target_records_old_path_for_risk_assessment(self) -> None:
        # Part A: pure unit check on partition_subdir_changed_files
        base = pathlib.Path("/mock/repo").resolve()
        sub = (base / "packages" / "app").resolve()
        raw = [{
            "status": "renamed",
            "old_path": "packages/app/auth.py",
            "path": "packages/other/auth.py",
            "source": "commit",
        }]
        in_repo, target_rel, out_of_target = diff_helpers.partition_subdir_changed_files(raw, base, sub)
        self.assertEqual(len(in_repo), 1)
        self.assertEqual(len(target_rel), 1)
        self.assertEqual(target_rel[0]["path"], "auth.py")
        self.assertEqual(target_rel[0]["status"], "removed")
        self.assertEqual(target_rel[0]["moved_out_to"], "packages/other/auth.py")
        self.assertEqual(len(out_of_target), 1)
        self.assertEqual(out_of_target[0]["path"], "packages/other/auth.py")

        # Part B: real Git subdir rename-out end-to-end diff-baseline --preflight
        env = _clean_git_env()
        td = pathlib.Path(tempfile.mkdtemp(prefix="rba_mvout_"))
        try:
            tpl = td / "empty_tpl"
            tpl.mkdir()
            repo = td / "monorepo"
            repo.mkdir()
            subprocess.run(["git", "init", "-q", f"--template={tpl}"], cwd=repo, env=env, check=True)
            _write_lf(repo / "packages" / "app" / "auth.py", "def verify_password(a, b):\n    return a == b\n")
            _write_lf(repo / "packages" / "other" / "keep.py", "X = 1\n")
            subprocess.run(["git", "add", "."], cwd=repo, env=env, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, env=env, check=True)

            sub_target = repo / "packages" / "app"
            sess = td / "exchange" / "sess-mv"
            rc_i, out_i, err_i = _run_audit_main([
                "init-info", "--target", str(sub_target), "--project", "app", "--task", "mv", "--write-dir", str(sess),
            ])
            self.assertEqual(rc_i, 0, err_i + out_i)

            subprocess.run(
                ["git", "mv", "packages/app/auth.py", "packages/other/auth.py"],
                cwd=repo, env=env, check=True,
            )
            subprocess.run(["git", "commit", "-q", "-m", "move auth out"], cwd=repo, env=env, check=True)

            rc_d, out_d, err_d = _run_audit_main([
                "diff-baseline", str(sub_target), str(sess / "baseline.json"), "--preflight",
            ])
            self.assertEqual(rc_d, 1, err_d + out_d)
            data = json.loads(out_d)
            self.assertEqual([c["path"] for c in data["changed_files"]], ["auth.py"])
            self.assertEqual(data["changed_files"][0]["status"], "removed")
            self.assertEqual([c["path"] for c in data["out_of_target_changed_files"]], ["packages/other/auth.py"])
            self.assertIn("auth_secret", data["verify_routing_advice"]["signals"]["matched_hard"])
        finally:
            _rmtree_force(td)

    def test_inspect_exchange_status_consumes_dir_snapshot_consistently_under_concurrent_changes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            _write_lf(ex / "00-task.md", "protocol=v2\n审查端数：2\n")
            _write_lf(ex / "r1-agent-a.md", "无发现\n")
            _write_lf(ex / "r1-agent-b.md", "盲审自证：独立读取。\n无发现\n")

            snap = dir_snapshot.build_dir_snapshot(ex)
            preloaded_cache = {
                ex / "00-task.md": (ex / "00-task.md").read_text(encoding="utf-8"),
                ex / "r1-agent-a.md": (ex / "r1-agent-a.md").read_text(encoding="utf-8"),
                ex / "r1-agent-b.md": (ex / "r1-agent-b.md").read_text(encoding="utf-8"),
            }
            # Simulate concurrent mutations on disk AFTER snapshot was captured
            (ex / "r1-agent-b.md").unlink()
            _write_lf(ex / "r2-agent-a.md", "A-01 high\n")
            _write_lf(ex / "final-plan.md", "# late file\n")

            info = round_status.inspect_exchange_status(
                ex,
                expected_round=1,
                file_cache=preloaded_cache,
                dir_snapshot=snap,
            )
            self.assertEqual(info["decision"], "R1_FAST_CLOSE_ELIGIBLE")
            self.assertTrue(info["overwrite_guards"]["current_b_exists"])
            self.assertFalse(info["overwrite_guards"]["next_a_exists"])
            self.assertFalse(info["overwrite_guards"]["final_plan_exists"])


# Sync tool tests only register in the source repo (target global copy intentionally excludes tools/).
# Using conditional class registration keeps target unittest runs at strictly 0 skipped.
if SYNC_TOOL_PATH.is_file():
    if str(TOOLS_DIR) not in sys.path:
        sys.path.insert(0, str(TOOLS_DIR))
    import sync_global_copy as sync_tool  # noqa: E402

    DIFF_1_LINE = (
        "10. **内容安全标记拒答兜底**：任一端派发遭拒答时按第 6 节换词重问（至多 2 次），严禁原样重发。"
    )
    DIFF_2_SUFFIX = "，或任一端派发遭内容安全标记拒答需换词重问（见第六节）。"
    DIFF_3_ITEM = (
        "4. **内容安全标记拒答处置**：派发返回拒答签名时按第六节换词重问（至多 2 次），严禁原样重发。"
    )
    DIFF_4_SECTION = (
        "## 六、内容安全标记拒答 → 换词重问（反拒答兜底）\n\n"
        "> 触发时机：任一端派发遭服务端内容安全标记拒答或打断时按本节处置。\n\n"
        "### 6.1 拒答签名判定\n\n"
        "- 整篇拒答或生成被打断才算。\n"
    )

    SMOKE_TEST_PY = (
        "from __future__ import annotations\n"
        "import unittest\n\n"
        "class TestMockSmoke(unittest.TestCase):\n"
        "    def test_ok(self) -> None:\n"
        "        self.assertEqual(1 + 1, 2)\n"
    )

    def _make_source_skill(extra: str = "") -> str:
        return (
            "---\n"
            "name: red-blue-audit\n"
            "description: mock skill\n"
            "---\n\n"
            "# Mock Skill\n\n"
            f"{extra}"
            "## 二、操作红线（不可豁免）\n\n"
            "1. **仓外基线建单**：基线建单。\n"
            "9. **脱敏门禁**：外发前跑脱敏门禁。\n\n"
            "---\n\n"
            "## 三、四阶段精简执行流程\n\n"
            "正文内容。\n"
        )

    def _make_target_skill(extra: str = "", diff1: str = DIFF_1_LINE) -> str:
        src = _make_source_skill(extra)
        anchor = "9. **脱敏门禁**：外发前跑脱敏门禁。\n"
        return src.replace(anchor, anchor + diff1 + "\n", 1)

    def _make_source_channel(extra: str = "") -> str:
        return (
            "# MCP 自动化通道协议（按需加载）\n\n"
            "> 触发时机：选定模式 1/2，或需标注正交视角，或用户显式要求本机异构 CLI 隔离只读中继（见第五节）。\n"
            "> **默认降级**：按红线执行。\n\n"
            "---\n\n"
            "## 一、4 类正交审查视角清单\n\n"
            f"{extra}"
            "> 视角说明。\n\n"
            "---\n\n"
            "## 二、通道 0：三端全自动 MCP 铁三角\n\n"
            "### 2.3 全程无人值守 MCP 派单速查\n\n"
            "1. **R1/R2 盲审**：说明。\n"
            "2. **写码端派单**：说明。\n"
            "3. **阶段 4 改后独立盲验**：说明。\n\n"
            "---\n\n"
            "## 三、通道 A\n\n"
            "> 说明。\n\n"
            "---\n\n"
            "## 五、通道 B：本机异构 CLI 隔离只读中继\n\n"
            "> 仅用户显式要求时按需加载。\n"
        )

    def _make_target_channel(
        extra: str = "",
        diff2: str = DIFF_2_SUFFIX,
        diff3: str = DIFF_3_ITEM,
        diff4: str = DIFF_4_SECTION,
    ) -> str:
        src = _make_source_channel(extra)
        t1 = src.replace("（见第五节）。\n", "（见第五节）" + diff2 + "\n", 1)
        t2 = t1.replace(
            "3. **阶段 4 改后独立盲验**：说明。\n",
            "3. **阶段 4 改后独立盲验**：说明。\n" + diff3 + "\n",
            1,
        )
        return t2 + diff4

    def _create_mock_pair(root: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path]:
        src = root / "mock_source"
        dst = root / "mock_target"

        _write_lf(src / "SKILL.md", _make_source_skill())
        _write_lf(src / "README.md", "# Mock README\n")
        _write_lf(src / "references" / "channel-mcp.md", _make_source_channel())
        _write_lf(src / "references" / "ux-menu-and-config.md", "# UX\n")
        _write_lf(src / "scripts" / "audit_state.py", "from __future__ import annotations\nVAL = 1\n")
        _write_lf(src / "scripts" / "_audit_state" / "core.py", "from __future__ import annotations\nCORE = 1\n")
        shutil.copyfile(REAL_SANITIZE_GATE, src / "scripts" / "sanitize_gate.py")
        _write_lf(src / "tools" / "sync_global_copy.py", "# excluded\n")
        _write_lf(src / "tests" / "test_smoke.py", SMOKE_TEST_PY)
        _write_lf(src / "tests" / "test_sync_global_copy.py", "# excluded\n")

        _write_lf(dst / "SKILL.md", _make_target_skill())
        _write_lf(dst / "references" / "channel-mcp.md", _make_target_channel())
        _write_lf(dst / "references" / "ux-menu-and-config.md", "# UX\n")
        _write_lf(dst / "scripts" / "audit_state.py", "from __future__ import annotations\nVAL = 1\n")
        _write_lf(dst / "scripts" / "_audit_state" / "core.py", "from __future__ import annotations\nCORE = 1\n")
        shutil.copyfile(REAL_SANITIZE_GATE, dst / "scripts" / "sanitize_gate.py")
        _write_lf(dst / "tests" / "test_smoke.py", SMOKE_TEST_PY)
        return src, dst

    def _run_sync_main(argv: list[str], cwd: pathlib.Path) -> tuple[int, dict[str, object]]:
        out_buf, err_buf = io.StringIO(), io.StringIO()
        old_cwd = os.getcwd()
        with mock.patch.dict(os.environ, _clean_env(), clear=True):
            try:
                os.chdir(cwd)
                with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
                    rc = sync_tool.main(argv)
            finally:
                os.chdir(old_cwd)
        raw = out_buf.getvalue().strip()
        return rc, json.loads(raw) if raw else {}

    def _create_dir_link_or_junction(link_path: pathlib.Path, target_dir: pathlib.Path) -> bool:
        """Create a real NTFS junction on Windows (no admin needed) or POSIX symlink."""
        link_path.parent.mkdir(parents=True, exist_ok=True)
        if os.name == "nt":
            proc = subprocess.run(
                ["cmd", "/c", "mklink", "/J", str(link_path), str(target_dir)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            return proc.returncode == 0
        try:
            os.symlink(target_dir, link_path, target_is_directory=True)
            return True
        except (OSError, NotImplementedError):
            return False

    def _cleanup_link_dir(path: pathlib.Path) -> None:
        if not path.exists() and not os.path.islink(str(path)):
            return
        try:
            if os.name == "nt":
                os.rmdir(str(path))
            else:
                os.unlink(str(path))
        except OSError:
            pass

    def _find_tmp_files(root: pathlib.Path) -> list[str]:
        hits: list[str] = []
        for dirpath, _dirnames, filenames in os.walk(str(root)):
            cur = pathlib.Path(dirpath)
            for fname in filenames:
                if ".tmp." in fname:
                    hits.append((cur / fname).relative_to(root).as_posix())
        return hits

    class TestSyncGlobalCopyStage3Hardening(unittest.TestCase):
        """Stage 3 hardening tests for tools/sync_global_copy.py."""

        def test_top_level_dont_write_bytecode_and_stage123_inventory_compatibility(self) -> None:
            src_text = SYNC_TOOL_PATH.read_text(encoding="utf-8")
            self.assertIn("sys.dont_write_bytecode = True", src_text.splitlines()[:25])

            shared_rels = {
                p.relative_to(REPO_ROOT).as_posix()
                for p in sync_tool._collect_shared_files(REPO_ROOT)
            }
            for expected in (
                "scripts/_audit_state/diff_helpers.py",
                "scripts/_audit_state/risk_helpers.py",
                "scripts/_audit_state/status_helpers.py",
                "scripts/_audit_state/baseline_helpers.py",
                "scripts/_audit_state/dir_snapshot.py",
                "tests/test_stage1_hardening.py",
                "tests/test_stage2_compat_and_arch.py",
                "tests/test_stage3_signals_and_sync.py",
            ):
                with self.subTest(expected=expected):
                    self.assertIn(expected, shared_rels)
            self.assertNotIn("tests/test_sync_global_copy.py", shared_rels)
            self.assertFalse(any(r.startswith("tools/") for r in shared_rels))

        def test_rejects_traversal_and_junction_or_symlink_dir_write_and_orphan_delete(self) -> None:
            with tempfile.TemporaryDirectory() as td:
                root = pathlib.Path(td)
                src, dst = _create_mock_pair(root)
                outside = root / "outside_secret_dir"
                outside.mkdir()
                victim = outside / "victim.py"
                _write_lf(victim, "KEEP_OUTSIDE = True\n")

                # 1. Path traversal rejected directly
                with self.assertRaises(sync_tool.SyncError):
                    sync_tool._ensure_safe_target_path(dst.resolve(), "../outside_secret_dir/x.py")
                with self.assertRaises(sync_tool.SyncError):
                    sync_tool._ensure_safe_target_path(dst.resolve(), "/abs/path.py")

                # 2. Replace target/scripts/_audit_state with real junction/symlink to outside dir
                audit_sub = dst / "scripts" / "_audit_state"
                shutil.rmtree(audit_sub)
                created_link = _create_dir_link_or_junction(audit_sub, outside)
                self.assertTrue(created_link, "failed to create test junction/symlink directory")
                try:
                    _write_lf(src / "scripts" / "_audit_state" / "core.py", "CORE = 2\n")
                    rc_dry, data_dry = _run_sync_main(
                        ["--source", str(src), "--target", str(dst), "--dry-run"], cwd=root
                    )
                    self.assertEqual(rc_dry, 1, data_dry)
                    self.assertIn("symlink or reparse point", str(data_dry.get("error", "")).lower())

                    rc_app, data_app = _run_sync_main(
                        ["--source", str(src), "--target", str(dst), "--apply"], cwd=root
                    )
                    self.assertEqual(rc_app, 1, data_app)
                    # Outside directory was neither written nor deleted
                    self.assertTrue(victim.is_file())
                    self.assertEqual(victim.read_text(encoding="utf-8"), "KEEP_OUTSIDE = True\n")
                    self.assertFalse((outside / "core.py").exists())
                finally:
                    _cleanup_link_dir(audit_sub)

                # 3. Nested junction inside scripts/_audit_state must also be rejected during orphan scan
                audit_sub.mkdir(parents=True, exist_ok=True)
                _write_lf(audit_sub / "core.py", "CORE = 2\n")
                nested_link = audit_sub / "linked_sub"
                self.assertTrue(_create_dir_link_or_junction(nested_link, outside))
                try:
                    rc_nested, data_nested = _run_sync_main(
                        ["--source", str(src), "--target", str(dst), "--apply"], cwd=root
                    )
                    self.assertEqual(rc_nested, 1, data_nested)
                    self.assertTrue(victim.is_file())
                    self.assertEqual(victim.read_text(encoding="utf-8"), "KEEP_OUTSIDE = True\n")
                finally:
                    _cleanup_link_dir(nested_link)

        def test_rejects_reparse_point_file_write_and_orphan_delete(self) -> None:
            with tempfile.TemporaryDirectory() as td:
                root = pathlib.Path(td)
                src, dst = _create_mock_pair(root)
                _write_lf(src / "scripts" / "audit_state.py", "VAL = 99\n")
                orphan = dst / "scripts" / "_audit_state" / "evil_orphan.py"
                _write_lf(orphan, "ORPHAN = 1\n")

                # Simulate Windows FILE_ATTRIBUTE_REPARSE_POINT on target shared file
                real_lstat = os.lstat
                reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
                target_file = (dst / "scripts" / "audit_state.py").resolve()

                class _FakeStat:
                    def __init__(self, orig: os.stat_result) -> None:
                        self.st_mode = orig.st_mode
                        self.st_file_attributes = getattr(orig, "st_file_attributes", 0) | reparse_flag

                def _fake_lstat_shared(p: str, *a, **kw):
                    orig = real_lstat(p, *a, **kw)
                    if pathlib.Path(p).resolve() == target_file:
                        return _FakeStat(orig)
                    return orig

                with mock.patch("os.lstat", side_effect=_fake_lstat_shared):
                    rc, data = _run_sync_main(
                        ["--source", str(src), "--target", str(dst), "--apply"], cwd=root
                    )
                self.assertEqual(rc, 1, data)
                self.assertEqual((dst / "scripts" / "audit_state.py").read_text(encoding="utf-8"), "from __future__ import annotations\nVAL = 1\n")
                self.assertTrue(orphan.is_file())

                # Simulate Windows FILE_ATTRIBUTE_REPARSE_POINT on orphan file
                orphan_res = orphan.resolve()

                def _fake_lstat_orphan(p: str, *a, **kw):
                    orig = real_lstat(p, *a, **kw)
                    if pathlib.Path(p).resolve() == orphan_res:
                        return _FakeStat(orig)
                    return orig

                with mock.patch("os.lstat", side_effect=_fake_lstat_orphan):
                    rc2, data2 = _run_sync_main(
                        ["--source", str(src), "--target", str(dst), "--apply"], cwd=root
                    )
                self.assertEqual(rc2, 1, data2)
                self.assertTrue(orphan.is_file())

        def test_transaction_rollback_on_mid_write_failure(self) -> None:
            with tempfile.TemporaryDirectory() as td:
                root = pathlib.Path(td)
                src, dst = _create_mock_pair(root)
                _write_lf(src / "references" / "ux-menu-and-config.md", "# UX UPDATED\n")
                _write_lf(src / "references" / "new_subdir" / "brand_new.md", "# BRAND NEW\n")
                _write_lf(src / "scripts" / "audit_state.py", "VAL = 42\n")
                orphan = dst / "scripts" / "_audit_state" / "stale.py"
                _write_lf(orphan, "STALE = 1\n")

                before_ux = (dst / "references" / "ux-menu-and-config.md").read_bytes()
                before_audit = (dst / "scripts" / "audit_state.py").read_bytes()
                before_orphan = orphan.read_bytes()

                real_atomic = sync_tool._atomic_write_utf8_lf
                call_count = {"n": 0}

                def _fail_on_third(path, content, label, **kwargs):
                    call_count["n"] += 1
                    if call_count["n"] == 3:
                        raise sync_tool.SyncError("simulated mid-batch write failure")
                    return real_atomic(path, content, label, **kwargs)

                with mock.patch.object(sync_tool, "_atomic_write_utf8_lf", side_effect=_fail_on_third):
                    rc, data = _run_sync_main(
                        ["--source", str(src), "--target", str(dst), "--apply"], cwd=root
                    )

                self.assertEqual(rc, 1, data)
                self.assertTrue(data.get("rolled_back"), data)
                self.assertEqual((dst / "references" / "ux-menu-and-config.md").read_bytes(), before_ux)
                self.assertEqual((dst / "scripts" / "audit_state.py").read_bytes(), before_audit)
                self.assertFalse((dst / "references" / "new_subdir" / "brand_new.md").exists())
                self.assertFalse((dst / "references" / "new_subdir").exists())
                self.assertEqual(orphan.read_bytes(), before_orphan)
                self.assertEqual(_find_tmp_files(dst), [])

        def test_transaction_rollback_on_mid_orphan_delete_failure(self) -> None:
            with tempfile.TemporaryDirectory() as td:
                root = pathlib.Path(td)
                src, dst = _create_mock_pair(root)
                _write_lf(src / "scripts" / "audit_state.py", "VAL = 77\n")
                _write_lf(src / "scripts" / "_audit_state" / "added_mod.py", "ADDED = 1\n")
                orphan1 = dst / "scripts" / "_audit_state" / "orphan_a.py"
                orphan2 = dst / "scripts" / "_audit_state" / "orphan_b.py"
                _write_lf(orphan1, "ORPHAN_A = 1\n")
                _write_lf(orphan2, "ORPHAN_B = 2\n")

                before_audit = (dst / "scripts" / "audit_state.py").read_bytes()
                before_o1 = orphan1.read_bytes()
                before_o2 = orphan2.read_bytes()

                real_delete = sync_tool._SyncTransaction.delete_orphan

                def _fail_second_orphan(self_txn, rel_posix: str) -> None:
                    if rel_posix.endswith("orphan_b.py"):
                        raise sync_tool.SyncError("simulated unlink failure on orphan_b")
                    return real_delete(self_txn, rel_posix)

                with mock.patch.object(sync_tool._SyncTransaction, "delete_orphan", autospec=True, side_effect=_fail_second_orphan):
                    rc, data = _run_sync_main(
                        ["--source", str(src), "--target", str(dst), "--apply"], cwd=root
                    )

                self.assertEqual(rc, 1, data)
                self.assertTrue(data.get("rolled_back"), data)
                self.assertEqual((dst / "scripts" / "audit_state.py").read_bytes(), before_audit)
                self.assertFalse((dst / "scripts" / "_audit_state" / "added_mod.py").exists())
                self.assertEqual(orphan1.read_bytes(), before_o1)
                self.assertEqual(orphan2.read_bytes(), before_o2)
                self.assertEqual(_find_tmp_files(dst), [])

        def test_transaction_rollback_on_verify_failure_restores_overwrites_orphans_and_removes_new(self) -> None:
            with tempfile.TemporaryDirectory() as td:
                root = pathlib.Path(td)
                src, dst = _create_mock_pair(root)
                # Source introduces a failing test + updated docs + updated script + new file + orphan cleanup
                _write_lf(src / "SKILL.md", _make_source_skill(extra="新增说明段落。\n\n"))
                _write_lf(src / "scripts" / "audit_state.py", "VAL = 123\n")
                _write_lf(src / "references" / "extra_dir" / "new_doc.md", "# New Doc\n")
                _write_lf(
                    src / "tests" / "test_smoke.py",
                    "from __future__ import annotations\n"
                    "import unittest\n\n"
                    "class TestFail(unittest.TestCase):\n"
                    "    def test_boom(self) -> None:\n"
                    "        self.fail('intentional verify failure')\n",
                )
                orphan = dst / "scripts" / "_audit_state" / "old_orphan.py"
                _write_lf(orphan, "OLD_ORPHAN = True\n")

                before_skill = (dst / "SKILL.md").read_bytes()
                before_audit = (dst / "scripts" / "audit_state.py").read_bytes()
                before_test = (dst / "tests" / "test_smoke.py").read_bytes()
                before_orphan = orphan.read_bytes()

                rc, data = _run_sync_main(
                    ["--source", str(src), "--target", str(dst), "--apply", "--verify"], cwd=root
                )
                self.assertEqual(rc, 1, data)
                self.assertEqual(data.get("status"), "fail")
                self.assertTrue(data.get("rolled_back"), data)

                # Entire target repo cleanly rolled back to pre-apply state
                self.assertEqual((dst / "SKILL.md").read_bytes(), before_skill)
                self.assertEqual((dst / "scripts" / "audit_state.py").read_bytes(), before_audit)
                self.assertEqual((dst / "tests" / "test_smoke.py").read_bytes(), before_test)
                self.assertEqual(orphan.read_bytes(), before_orphan)
                self.assertFalse((dst / "references" / "extra_dir" / "new_doc.md").exists())
                self.assertFalse((dst / "references" / "extra_dir").exists())
                self.assertEqual(_find_tmp_files(dst), [])

        def test_four_diff_sha256_fingerprints_detect_silent_tampering_post_write_and_verify(self) -> None:
            with tempfile.TemporaryDirectory() as td:
                root = pathlib.Path(td)
                src, dst = _create_mock_pair(root)
                _write_lf(src / "SKILL.md", _make_source_skill(extra="改动一行触发重写。\n\n"))
                _write_lf(src / "scripts" / "audit_state.py", "VAL = 55\n")

                before_skill = (dst / "SKILL.md").read_bytes()
                before_audit = (dst / "scripts" / "audit_state.py").read_bytes()
                _, _, pre_diffs = sync_tool._extract_target_diffs(dst)
                pre_hashes = {d.key: d.sha256 for d in pre_diffs}
                self.assertEqual(set(pre_hashes.keys()), set(sync_tool.EXPECTED_DIFF_KEYS))

                # 1. Silent mutation during apply (keeps valid anchor syntax, alters 1 word in diff #1)
                tampered_diff1 = DIFF_1_LINE.replace("至多 2 次", "至多 3 次")
                real_apply_skill = sync_tool.apply_skill_md_diff

                def _tamper_skill(source_text: str, diff1: sync_tool.DiffRecord) -> str:
                    rendered = real_apply_skill(source_text, diff1)
                    return rendered.replace(DIFF_1_LINE, tampered_diff1, 1)

                with mock.patch.object(sync_tool, "apply_skill_md_diff", side_effect=_tamper_skill):
                    rc, data = _run_sync_main(
                        ["--source", str(src), "--target", str(dst), "--apply"], cwd=root
                    )
                self.assertEqual(rc, 1, data)
                self.assertTrue(data.get("rolled_back"), data)
                self.assertIn("SHA-256", str(data.get("error", "")))
                # Rolled back completely
                self.assertEqual((dst / "SKILL.md").read_bytes(), before_skill)
                self.assertEqual((dst / "scripts" / "audit_state.py").read_bytes(), before_audit)

                # 2. Verify-stage fingerprint check detects silent change to diff #4 even with valid anchor
                tampered_ch = _make_target_channel(
                    diff4=DIFF_4_SECTION.replace("才算。", "才算（被静默改动）。")
                )
                _write_lf(dst / "references" / "channel-mcp.md", tampered_ch)
                parity = sync_tool._check_parity_and_diffs(
                    src, dst, expected_diff_hashes=pre_hashes
                )
                self.assertFalse(parity["ok"])
                self.assertTrue(
                    any("channel_sec6_tail" in err and "SHA-256" in err for err in parity["errors"]),
                    parity["errors"],
                )

        def test_sanitize_gate_symlink_skip_policy_is_consistent_between_source_and_target(self) -> None:
            symlink_skip_test = (
                "from __future__ import annotations\n"
                "import unittest\n\n"
                "class TestSymlinkEscape(unittest.TestCase):\n"
                "    def test_external_symlink_skipped_and_unread(self) -> None:\n"
                "        self.skipTest('symlink not permitted on this platform: simulated WinError 1314')\n"
            )
            illegal_skip_test = (
                "from __future__ import annotations\n"
                "import unittest\n\n"
                "class TestIllegalSkip(unittest.TestCase):\n"
                "    @unittest.skip('unrelated arbitrary skip')\n"
                "    def test_other(self) -> None:\n"
                "        self.fail('should not run')\n"
            )

            # Case A: Both source and target hit the exact test_sanitize_gate symlink permission skip -> both pass consistently
            with tempfile.TemporaryDirectory() as td:
                root = pathlib.Path(td)
                src, dst = _create_mock_pair(root)
                _write_lf(src / "tests" / "test_sanitize_gate.py", symlink_skip_test)
                _write_lf(dst / "tests" / "test_sanitize_gate.py", symlink_skip_test)

                rep = sync_tool._run_verify(src, dst)
                self.assertTrue(rep["source_unittest"]["ok"], rep["source_unittest"])
                self.assertTrue(rep["target_unittest"]["ok"], rep["target_unittest"])
                self.assertEqual(rep["source_unittest"]["allowed_symlink_skips"], 1)
                self.assertEqual(rep["target_unittest"]["allowed_symlink_skips"], 1)
                self.assertEqual(rep["source_unittest"]["disallowed_skip_count"], 0)
                self.assertEqual(rep["target_unittest"]["disallowed_skip_count"], 0)
                self.assertTrue(rep["skip_policy_consistent"])
                self.assertTrue(rep["ok"], rep)

            # Case B: Arbitrary non-symlink skip is uniformly rejected in BOTH source and target
            with tempfile.TemporaryDirectory() as td:
                root = pathlib.Path(td)
                src, dst = _create_mock_pair(root)
                _write_lf(src / "tests" / "test_extra.py", illegal_skip_test)
                _write_lf(dst / "tests" / "test_extra.py", illegal_skip_test)

                rep = sync_tool._run_verify(src, dst)
                self.assertFalse(rep["source_unittest"]["ok"])
                self.assertFalse(rep["target_unittest"]["ok"])
                self.assertGreaterEqual(rep["source_unittest"]["disallowed_skip_count"], 1)
                self.assertGreaterEqual(rep["target_unittest"]["disallowed_skip_count"], 1)
                self.assertFalse(rep["ok"])

            # Case C: Asymmetric symlink skip (source skips while target does not) flagged as inconsistent
            with tempfile.TemporaryDirectory() as td:
                root = pathlib.Path(td)
                src, dst = _create_mock_pair(root)
                _write_lf(src / "tests" / "test_sanitize_gate.py", symlink_skip_test)
                _write_lf(dst / "tests" / "test_sanitize_gate.py", SMOKE_TEST_PY)

                rep = sync_tool._run_verify(src, dst)
                self.assertFalse(rep["skip_policy_consistent"])
                self.assertFalse(rep["ok"])

        def test_transaction_rollback_on_keyboard_interrupt_base_exception(self) -> None:
            with tempfile.TemporaryDirectory() as td:
                root = pathlib.Path(td)
                src, dst = _create_mock_pair(root)
                _write_lf(src / "SKILL.md", _make_source_skill(extra="中断前更新。\n\n"))
                _write_lf(src / "scripts" / "audit_state.py", "VAL = 888\n")
                _write_lf(src / "references" / "interrupt_dir" / "new_file.md", "# new\n")
                orphan = dst / "scripts" / "_audit_state" / "orphan_ki.py"
                _write_lf(orphan, "ORPHAN_KI = 1\n")

                before_skill = (dst / "SKILL.md").read_bytes()
                before_audit = (dst / "scripts" / "audit_state.py").read_bytes()
                before_orphan = orphan.read_bytes()

                # Inject KeyboardInterrupt during --verify (after writes & orphan delete already succeeded)
                with mock.patch.object(sync_tool, "_run_verify", side_effect=KeyboardInterrupt("ctrl-c")):
                    with self.assertRaises(KeyboardInterrupt):
                        _run_sync_main(
                            ["--source", str(src), "--target", str(dst), "--apply", "--verify"], cwd=root
                        )

                # Entire batch must be cleanly rolled back before re-raising KeyboardInterrupt
                self.assertEqual((dst / "SKILL.md").read_bytes(), before_skill)
                self.assertEqual((dst / "scripts" / "audit_state.py").read_bytes(), before_audit)
                self.assertEqual(orphan.read_bytes(), before_orphan)
                self.assertFalse((dst / "references" / "interrupt_dir" / "new_file.md").exists())
                self.assertFalse((dst / "references" / "interrupt_dir").exists())
                self.assertEqual(_find_tmp_files(dst), [])


if __name__ == "__main__":
    unittest.main()

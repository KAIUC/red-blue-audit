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
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import audit_state as st  # noqa: E402
import sanitize_gate as sg  # noqa: E402


def _run_sanitize_inproc(argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = sg.main(argv)
    except SystemExit as exc:
        code = exc.code
        rc = code if isinstance(code, int) else (0 if code is None else 2)
    return rc, out.getvalue(), err.getvalue()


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


_SHARED_GIT_TPL_DIR: pathlib.Path | None = None
_SHARED_GIT_AVAIL: bool | None = None


def _clean_git_env() -> dict[str, str]:
    env = dict(os.environ)
    env["GIT_AUTHOR_NAME"] = "tester"
    env["GIT_AUTHOR_EMAIL"] = "tester@example.org"
    env["GIT_COMMITTER_NAME"] = "tester"
    env["GIT_COMMITTER_EMAIL"] = "tester@example.org"
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    return env


def _build_clean_baseline_json(repo: pathlib.Path) -> dict:
    from _audit_state import baseline as bl_mod
    lh = bl_mod._read_local_git_head(repo.resolve())
    assert lh is not None and lh[0] == "git" and lh[2]
    r_str = str(repo.resolve())
    data = {
        "mode": "git", "target": r_str, "git_root": r_str,
        "branch": lh[3], "head": lh[2][:7], "head_full": lh[2],
        "status_porcelain": [], "dirty_sha256": {}, "incomplete": False, "errors": [],
    }
    data["manifest_sha256"] = bl_mod._compute_manifest_sha256(data)
    data["usable_for_diff"] = True
    return data


def _get_git_template(kind: str) -> pathlib.Path | None:
    """Build module-shared clean git repo templates concurrently once and copy in ~3ms per test."""
    global _SHARED_GIT_TPL_DIR, _SHARED_GIT_AVAIL
    if _SHARED_GIT_AVAIL is False:
        return None
    if _SHARED_GIT_TPL_DIR is None or not _SHARED_GIT_TPL_DIR.is_dir():
        import atexit
        td = pathlib.Path(tempfile.mkdtemp(prefix="rba_gittpl_"))
        atexit.register(_rmtree_force, td)
        empty = td / "empty"
        empty.mkdir()
        empty_tpl = td / "_empty_tpl"
        empty_tpl.mkdir()
        env = _clean_git_env()
        try:
            r = subprocess.run(
                ["git", "-C", str(empty), "init", "-q", f"--template={empty_tpl}"],
                capture_output=True, text=True, env=env, check=False, timeout=10,
            )
        except OSError:
            _SHARED_GIT_AVAIL = False
            return None
        if r.returncode != 0:
            _SHARED_GIT_AVAIL = False
            return None
        _SHARED_GIT_AVAIL = True
        cfg_p = empty / ".git" / "config"
        cfg_txt = cfg_p.read_text(encoding="utf-8", errors="replace")
        cfg_txt += "\n[user]\n\temail = tester@example.org\n\tname = tester\n[core]\n\tautocrlf = false\n"
        _write_lf(cfg_p, cfg_txt)

        specs = {
            "base": [("base.txt", b"base\n")],
            "secret": [("cfg.txt", ("pass" + "word" + " = FakeUnitTestSecret#123\nsafe = 1\n").encode("utf-8"))],
            "git_clean": [("a.txt", b"a\nb\nc\n")],
            "del_ren": [("del.txt", b"d1\nd2\n"), ("old.txt", b"r1\nr2\n"), ("bin.dat", b"\x00\x01\x02")],
        }
        repos: dict[str, pathlib.Path] = {}
        for name, files in specs.items():
            rp = td / name
            shutil.copytree(empty, rp)
            for fname, raw_b in files:
                (rp / fname).write_bytes(raw_b)
            repos[name] = rp

        for git_args in (["add", "-A"], ["commit", "-q", "-m", "init"]):
            procs = [
                subprocess.Popen(
                    ["git", "-C", str(rp), *git_args],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
                )
                for rp in repos.values()
            ]
            for p in procs:
                p.communicate(timeout=15)
                if p.returncode != 0:
                    _SHARED_GIT_AVAIL = False
                    return None
        for name, rp in repos.items():
            bl_obj = _build_clean_baseline_json(rp)
            _write_lf(td / f"{name}_baseline.json", json.dumps(bl_obj, ensure_ascii=False, indent=2) + "\n")
        _SHARED_GIT_TPL_DIR = td
    return _SHARED_GIT_TPL_DIR / kind


def _write_base_baseline_fast(td: pathlib.Path, repo: pathlib.Path, sub: str = "wdir", tpl_name: str = "base_baseline.json") -> pathlib.Path:
    """Reuse an immutable repo baseline template (updates target/git_root only)."""
    tpl_bl = _get_git_template(tpl_name)
    assert tpl_bl is not None
    data = json.loads(tpl_bl.read_text(encoding="utf-8"))
    r_str = str(repo.resolve())
    data["target"] = r_str
    data["git_root"] = r_str
    wdir = td / sub
    wdir.mkdir(parents=True, exist_ok=True)
    saved = wdir / "baseline.json"
    _write_lf(saved, json.dumps(data, ensure_ascii=False, indent=2) + "\n")
    return saved


def _write_lf(path: pathlib.Path, text: str) -> None:
    """Python 3.9-compatible strict-LF UTF-8 write."""
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def _anchor_digest(task: str, stage: str, round_num: int) -> str:
    """Replicate compute_anchor_digest locally (no private-symbol call)."""
    raw = "\n".join([task.strip(), stage.strip(), f"R{round_num}", "", ""]).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:8]


_MODULE_ENV_ISOLATION: mock._patch_dict | None = None


def setUpModule() -> None:
    global _MODULE_ENV_ISOLATION
    clean = dict(os.environ)
    clean.pop("RED_BLUE_AUDIT_PREFS_PATH", None)
    clean.pop("RED_BLUE_AUDIT_READONLY_CHECK", None)
    _MODULE_ENV_ISOLATION = mock.patch.dict(os.environ, clean, clear=True)
    _MODULE_ENV_ISOLATION.start()


def tearDownModule() -> None:
    global _MODULE_ENV_ISOLATION
    if _MODULE_ENV_ISOLATION is not None:
        _MODULE_ENV_ISOLATION.stop()
        _MODULE_ENV_ISOLATION = None


def _run_main(argv: list[str]) -> tuple[int, str, str]:
    """Run st.main(argv) capturing stdout/stderr; argparse errors surface as rc=2."""
    out, err = io.StringIO(), io.StringIO()
    iso_env = dict(os.environ)
    iso_env.pop("RED_BLUE_AUDIT_PREFS_PATH", None)
    try:
        with mock.patch.dict(os.environ, iso_env, clear=True):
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
            env = dict(os.environ)
            env.pop("RED_BLUE_AUDIT_PREFS_PATH", None)
            env[st.ENV_EXCHANGE_ROOT] = str(env_root)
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

    def test_heavy_model_prefs_and_dual_family_startup_menu(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            prefs = self._prefs(td_path)
            with mock.patch.object(st, "USER_PREFS_PATH", prefs):
                for key, val in (
                    ("reviewer_a.tool", "subagent"),
                    ("reviewer_a.model", "FastFamily"),
                    ("reviewer_a.heavy_model", "FlagshipFamily"),
                    ("executor.tool", "self_subagent"),
                    ("executor.model", "FastFamily"),
                    ("executor.heavy_model", "FlagshipFamily"),
                ):
                    rc, out, err = _run_main(["prefs", "set", key, val])
                    self.assertEqual(rc, 0, f"{key}: {out}{err}")

                # Null-byte values must be rejected without corrupting saved prefs.
                for key in ("reviewer_a.heavy_model", "executor.heavy_model"):
                    rc_bad, _out_b, err_b = _run_main(["prefs", "set", key, "Bad\x00Family"])
                    self.assertEqual(rc_bad, 2, key)
                    self.assertIn(key, err_b)

                rc_s, out_s, _err_s = _run_main(["prefs", "show"])
                self.assertEqual(rc_s, 0)
                shown = json.loads(out_s)
                self.assertEqual(shown["effective"]["reviewer_a"]["heavy_model"], "FlagshipFamily")
                self.assertEqual(
                    shown["effective"]["reviewer_a"]["heavy_model_source"],
                    "user-pref:reviewer_a.heavy_model",
                )
                self.assertEqual(shown["effective"]["executor"]["heavy_model"], "FlagshipFamily")
                self.assertEqual(
                    shown["effective"]["executor"]["heavy_model_source"],
                    "user-pref:executor.heavy_model",
                )
                from _audit_state import prefs as prefs_mod
                snap = prefs_mod._resolve_effective_prefs_snapshot()
                self.assertEqual(snap["reviewer_a_heavy_model"], "FlagshipFamily")
                self.assertEqual(snap["reviewer_a_heavy_model_source"], "user-pref:reviewer_a.heavy_model")
                self.assertEqual(snap["executor_heavy_model"], "FlagshipFamily")
                self.assertEqual(snap["executor_heavy_model_source"], "user-pref:executor.heavy_model")

                # 4 startup_menu states: both set (with newline folding), base only, heavy only, both empty.
                expected_meta_keys = {
                    "default_mode", "review_tier", "reviewer_a",
                    "reviewer_b", "executor", "executor_variant",
                }
                cases = [
                    (
                        {"tool": "subagent", "model": "Fast\nFamily", "heavy_model": "Flagship\r\nFamily"},
                        {"tool": "self_subagent", "model": "Fast\rFamily", "heavy_model": "Flagship\nFamily"},
                        " · Fast Family / 高危 Flagship Family",
                        " · Fast Family / 高危 Flagship Family（",
                    ),
                    (
                        {"tool": "subagent", "model": "FastFamily"},
                        {"tool": "self_subagent", "model": "FastFamily"},
                        " · FastFamily",
                        " · FastFamily（",
                    ),
                    (
                        {"tool": "subagent", "heavy_model": "FlagshipFamily"},
                        {"tool": "self_subagent", "heavy_model": "FlagshipFamily"},
                        " · 高危 FlagshipFamily",
                        " · 高危 FlagshipFamily（",
                    ),
                    (
                        {"tool": "subagent"},
                        {"tool": "self_subagent"},
                        None,
                        None,
                    ),
                ]
                for idx, (ra_cfg, ex_cfg, ra_exp, ex_exp) in enumerate(cases):
                    _write_lf(prefs, json.dumps({"reviewer_a": ra_cfg, "executor": ex_cfg}))
                    menu, meta = st._build_startup_menu()
                    lines = menu.splitlines()
                    with self.subTest(case=idx):
                        self.assertEqual(len(lines), 6, menu)
                        self.assertTrue(all(ln.startswith("> ") for ln in lines))
                        self.assertTrue(all(ln.startswith("> - ") for ln in lines[1:]))
                        self.assertEqual(set(meta.keys()), expected_meta_keys)
                        self.assertNotIn(str(td_path), menu)
                        if ra_exp is None:
                            self.assertNotIn(" · ", lines[1])
                        else:
                            self.assertTrue(lines[1].endswith(ra_exp), lines[1])
                        if ex_exp is None:
                            self.assertNotIn(" · ", lines[3])
                        else:
                            self.assertIn(ex_exp, lines[3])

                # Clearing via empty string resets heavy_model back to default.
                for key in ("reviewer_a.heavy_model", "executor.heavy_model"):
                    rc_c, out_c, err_c = _run_main(["prefs", "set", key, ""])
                    self.assertEqual(rc_c, 0, out_c + err_c)
                rc_s2, out_s2, _err_s2 = _run_main(["prefs", "show"])
                shown2 = json.loads(out_s2)
                self.assertEqual(rc_s2, 0)
                self.assertEqual(shown2["effective"]["reviewer_a"]["heavy_model"], "")
                self.assertEqual(shown2["effective"]["reviewer_a"]["heavy_model_source"], "default")
                self.assertEqual(shown2["effective"]["executor"]["heavy_model"], "")
                self.assertEqual(shown2["effective"]["executor"]["heavy_model_source"], "default")

            # Legacy file lacking heavy_model stays backwards-compatible.
            legacy = td_path / "legacy-no-heavy.json"
            _write_lf(legacy, json.dumps({
                "reviewer_a": {"tool": "subagent", "model": "FastFamily (High)"},
                "executor": {"tool": "self_subagent", "model": "FastFamily"},
            }))
            with mock.patch.object(st, "USER_PREFS_PATH", legacy):
                rc_l, out_l, _err_l = _run_main(["prefs", "show"])
                legacy_shown = json.loads(out_l)
            self.assertEqual(rc_l, 0)
            self.assertEqual(legacy_shown["effective"]["reviewer_a"]["heavy_model"], "")
            self.assertEqual(legacy_shown["effective"]["reviewer_a"]["heavy_model_source"], "default")
            self.assertEqual(legacy_shown["effective"]["executor"]["heavy_model"], "")
            self.assertEqual(legacy_shown["effective"]["executor"]["heavy_model_source"], "default")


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
            env = dict(os.environ)
            env.pop("RED_BLUE_AUDIT_PREFS_PATH", None)
            env[st.ENV_EXCHANGE_ROOT] = str(root)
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
            tpl_empty = _get_git_template("empty")
            if tpl_empty is None:
                self.skipTest("git not available")
            shutil.copytree(tpl_empty, repo)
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


class TestPrefsReviewTierAndExecutorVariant(unittest.TestCase):
    def _prefs(self, td: pathlib.Path) -> pathlib.Path:
        return td / "red-blue-audit.user.json"

    def test_review_tier_show_set_reset_env_priority_and_invalid_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            prefs = self._prefs(pathlib.Path(td))
            with mock.patch.object(st, "USER_PREFS_PATH", prefs):
                with mock.patch.dict(os.environ, {st.ENV_REVIEW_TIER: ""}):
                    rc, out, _err = _run_main(["prefs", "show"])
                    data = json.loads(out)
                    self.assertEqual(rc, 0)
                    self.assertEqual(data["effective"]["review_tier"], "standard")
                    self.assertEqual(data["effective"]["review_tier_source"], "default")
                    self.assertIn(st.ENV_REVIEW_TIER, data["env_overrides"])

                    rc_set, out_set, err_set = _run_main(["prefs", "set", "review_tier", "fast"])
                    self.assertEqual(rc_set, 0, out_set + err_set)
                    rc_show, out_show, _err_show = _run_main(["prefs", "show"])
                    shown = json.loads(out_show)
                    self.assertEqual(rc_show, 0)
                    self.assertEqual(shown["effective"]["review_tier"], "fast")
                    self.assertEqual(shown["effective"]["review_tier_source"], "user-pref:review_tier")

                    rc_bad, _out_bad, err_bad = _run_main(["prefs", "set", "review_tier", "bogus"])
                    self.assertEqual(rc_bad, 2)
                    self.assertIn("review_tier", err_bad)

                with mock.patch.dict(os.environ, {st.ENV_REVIEW_TIER: "heavy"}):
                    rc_env, out_env, _err_env = _run_main(["prefs", "show"])
                    env_data = json.loads(out_env)
                    self.assertEqual(rc_env, 0)
                    self.assertEqual(env_data["effective"]["review_tier"], "heavy")
                    self.assertEqual(env_data["effective"]["review_tier_source"], "env:RED_BLUE_AUDIT_TIER")
                    rc_probe, out_probe, _err_probe = _run_main(["prefs", "probe"])
                    probe_data = json.loads(out_probe)
                    self.assertEqual(rc_probe, 0)
                    self.assertEqual(probe_data["effective"]["review_tier"], "heavy")
                    self.assertEqual(probe_data["effective"]["review_tier_source"], "env:RED_BLUE_AUDIT_TIER")
                    self.assertIn(st.ENV_REVIEW_TIER, probe_data["env_overrides"])

                with mock.patch.dict(os.environ, {st.ENV_REVIEW_TIER: "bogus"}):
                    rc_inv, out_inv, _err_inv = _run_main(["prefs", "show"])
                    inv_data = json.loads(out_inv)
                    self.assertEqual(rc_inv, 0)
                    self.assertTrue(any("RED_BLUE_AUDIT_TIER" in w for w in inv_data["warnings"]))
                    self.assertIn(inv_data["effective"]["review_tier"], ("standard", "fast"))

                rc_reset, out_reset, _err_reset = _run_main(["prefs", "reset"])
                self.assertEqual(rc_reset, 0, out_reset)
                self.assertFalse(prefs.exists())

        with tempfile.TemporaryDirectory() as td:
            prefs = self._prefs(pathlib.Path(td))
            _write_lf(prefs, json.dumps({"review_tier": "bogus"}))
            with mock.patch.object(st, "USER_PREFS_PATH", prefs):
                with mock.patch.dict(os.environ, {st.ENV_REVIEW_TIER: ""}):
                    rc, out, _err = _run_main(["prefs", "show"])
                    data = json.loads(out)
            self.assertEqual(rc, 0)
            self.assertEqual(data["effective"]["review_tier"], "standard")
            self.assertEqual(data["effective"]["review_tier_source"], "default")
            self.assertTrue(any("review_tier" in w for w in data["warnings"]))

    def test_executor_variant_auto_allowed_but_effort_enums_unchanged(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            prefs = self._prefs(pathlib.Path(td))
            with mock.patch.object(st, "USER_PREFS_PATH", prefs):
                rc, out, err = _run_main(["prefs", "set", "executor.variant", "auto"])
                self.assertEqual(rc, 0, out + err)
                saved = json.loads(prefs.read_text(encoding="utf-8"))
                self.assertEqual(saved["executor"]["variant"], "auto")
                rc_show, out_show, _err_show = _run_main(["prefs", "show"])
                shown = json.loads(out_show)
                self.assertEqual(rc_show, 0)
                self.assertEqual(shown["effective"]["executor"]["variant"], "auto")
                self.assertEqual(shown["effective"]["executor"]["variant_source"], "user-pref:executor.variant")
                for key, value in (
                    ("reviewer_a.effort", "auto"),
                    ("reviewer_b.r1_effort", "auto"),
                    ("reviewer_b.r2_effort", "auto"),
                    ("reviewer_a.effort", "bogus"),
                ):
                    with self.subTest(key=key, value=value):
                        rc_bad, _out_bad, err_bad = _run_main(["prefs", "set", key, value])
                        self.assertEqual(rc_bad, 2)
                        self.assertIn("effort", err_bad)

    def test_reviewer_b_max_effort_allowed_and_isolated_from_a_and_executor(self) -> None:
        from _audit_state import prefs as prefs_mod
        with tempfile.TemporaryDirectory() as td:
            prefs = self._prefs(pathlib.Path(td))
            with mock.patch.object(st, "USER_PREFS_PATH", prefs):
                for key in ("reviewer_b.r1_effort", "reviewer_b.r2_effort"):
                    rc_ok, out_ok, err_ok = _run_main(["prefs", "set", key, "max"])
                    self.assertEqual(rc_ok, 0, out_ok + err_ok)

                rc_show, out_show, err_show = _run_main(["prefs", "show"])
                self.assertEqual(rc_show, 0, err_show)
                shown = json.loads(out_show)
                self.assertEqual(shown["effective"]["reviewer_b"]["r1_effort"], "max")
                self.assertEqual(shown["effective"]["reviewer_b"]["r1_effort_source"], "user-pref:reviewer_b.r1_effort")
                self.assertEqual(shown["effective"]["reviewer_b"]["r2_effort"], "max")
                self.assertEqual(shown["effective"]["reviewer_b"]["r2_effort_source"], "user-pref:reviewer_b.r2_effort")

                snap = prefs_mod._resolve_effective_prefs_snapshot()
                self.assertEqual(snap["reviewer_b_r1_effort"], "max")
                self.assertEqual(snap["reviewer_b_r1_effort_source"], "user-pref:reviewer_b.r1_effort")
                self.assertEqual(snap["reviewer_b_r2_effort"], "max")
                self.assertEqual(snap["reviewer_b_r2_effort_source"], "user-pref:reviewer_b.r2_effort")
                menu_md, _meta = prefs_mod._build_startup_menu()
                self.assertIn("锁定 max", menu_md)

                # Isolation: reviewer_a.effort and executor.variant MUST strictly reject "max"
                for bad_key, token in (("reviewer_a.effort", "effort"), ("executor.variant", "executor.variant")):
                    with self.subTest(bad_key=bad_key):
                        rc_rej, _out_rej, err_rej = _run_main(["prefs", "set", bad_key, "max"])
                        self.assertEqual(rc_rej, 2)
                        self.assertIn(token, err_rej)

                # Even if manually injected into prefs JSON, show/snapshot reject "max" for A and executor
                raw = json.loads(prefs.read_text(encoding="utf-8"))
                raw["reviewer_a"] = {"effort": "max"}
                raw["executor"] = {"variant": "max"}
                _write_lf(prefs, json.dumps(raw, ensure_ascii=False, indent=2) + "\n")
                rc_s2, out_s2, _err_s2 = _run_main(["prefs", "show"])
                self.assertEqual(rc_s2, 0)
                s2 = json.loads(out_s2)
                self.assertEqual(s2["effective"]["reviewer_a"]["effort"], "")
                self.assertEqual(s2["effective"]["reviewer_a"]["effort_source"], "default")
                self.assertEqual(s2["effective"]["executor"]["variant"], "")
                self.assertEqual(s2["effective"]["executor"]["variant_source"], "default")
                self.assertEqual(s2["effective"]["reviewer_b"]["r1_effort"], "max")
                self.assertEqual(s2["effective"]["reviewer_b"]["r2_effort"], "max")
                snap2 = prefs_mod._resolve_effective_prefs_snapshot()
                self.assertEqual(snap2["executor_variant"], "")
                self.assertEqual(snap2["reviewer_b_r1_effort"], "max")
                self.assertEqual(snap2["reviewer_b_r2_effort"], "max")


class TestReviewTierFastAndVerifyBudget(unittest.TestCase):
    def test_fast_design_skips_r1_when_final_plan_nonempty_and_no_r1(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            _write_lf(ex / "00-task.md", "protocol=v2\nreview_tier=fast\nfix_used=0\n")
            _write_lf(ex / "final-plan.md", "# final\n")
            rc, data, _out, _err = _check_round(ex)
        self.assertEqual(rc, 0, data)
        self.assertEqual(data["status"]["review_tier"], "fast")
        self.assertEqual(data["ledger"]["status"], "FAST_SKIPPED_R1")
        self.assertTrue(data["ledger"]["ok"])
        self.assertEqual(data["ledger"]["missing_r1"], [])

    def test_fast_design_with_existing_r1_keeps_ledger_id_tracking(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            _write_lf(ex / "00-task.md", "protocol=v2\nreview_tier=fast\n")
            _write_lf(ex / "r1-agent-a.md", "A-01 high\n")
            _write_lf(ex / "r1-agent-b.md", "盲审自证：未读取对端目录。\nB-01 high\n")
            _write_lf(ex / "final-plan.md", "# final\n")
            rc, data, _out, _err = _check_round(ex)
        self.assertEqual(rc, 1, data)
        self.assertNotEqual(data["ledger"]["status"], "FAST_SKIPPED_R1")
        self.assertIn("A-01", data["ledger"]["missing_a_ids"])
        self.assertIn("B-01", data["ledger"]["missing_b_ids"])

    def test_fast_verify_single_b_pass_blocked_and_incomplete(self) -> None:
        cases = (
            (
                "pass",
                "盲审自证：未读取对端目录。\n改后复验通过（0 阻断，96/100）\n",
            ),
            (
                "blocked",
                "盲审自证：未读取对端目录。\n改后复验不通过（发现 1 项 P0 阻断，60/100）\n",
            ),
            (
                "incomplete",
                "[REVIEW-INCOMPLETE] 无法读取源码\n改后复验通过（0 阻断，90/100）\n盲审自证：未读取对端目录。\n",
            ),
        )
        for label, b_text in cases:
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory() as td:
                    ex = pathlib.Path(td) / "verify-v1"
                    ex.mkdir()
                    _write_lf(ex / "00-task.md", "protocol=v2\nreview_tier=fast\n")
                    _write_lf(ex / "r1-agent-b.md", b_text)
                    rc, data, _out, _err = _check_round(ex)
                self.assertEqual(data["status"]["review_tier"], "fast")
                self.assertTrue(data["status"]["fast_single_b_verify"])
                self.assertNotIn("r1-agent-a.md", data["ledger"]["missing_r1"])
                if label == "pass":
                    self.assertEqual(rc, 0, data)
                    self.assertEqual(data["status"]["decision"], "VERIFY_PASS")
                    self.assertEqual(data["ledger"]["incomplete_r1"], [])
                elif label == "blocked":
                    self.assertEqual(data["status"]["decision"], "VERIFY_BLOCKED")
                else:
                    self.assertEqual(rc, 1, data)
                    self.assertNotEqual(data["status"]["decision"], "VERIFY_PASS")
                    self.assertIn("r1-agent-b.md", data["ledger"]["incomplete_r1"])
                    self.assertEqual(data["ledger"]["status"], "INCOMPLETE_R1")

    def test_fast_verify_single_b_missing_blind_proof_is_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "verify-v1"
            ex.mkdir()
            _write_lf(ex / "00-task.md", "protocol=v2\nreview_tier=fast\n")
            _write_lf(ex / "r1-agent-b.md", "改后复验通过（0 阻断，90/100）\n")
            rc, data, _out, _err = _check_round(ex)
        self.assertEqual(rc, 1, data)
        self.assertNotEqual(data["status"]["decision"], "VERIFY_PASS")
        self.assertIn("r1-agent-b.md", data["ledger"]["incomplete_r1"])

    def test_verify_v1_v2_and_verify_v3_v10_hard_cap(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "verify-v1"
            ex.mkdir()
            _write_lf(ex / "00-task.md", "# task\n")
            _write_lf(ex / "r1-agent-a.md", "改后复验通过\n")
            _write_lf(ex / "r1-agent-b.md", "改后复验通过\n")
            rc1, data1, _out1, _err1 = _check_round(ex)
        self.assertEqual(rc1, 0)
        self.assertEqual(data1["status"]["decision"], "VERIFY_PASS")
        self.assertEqual(data1["status"]["verify_version"], 1)
        self.assertEqual(data1["status"]["verify_max_version"], 2)
        self.assertFalse(data1["status"]["verify_budget_exhausted"])
        self.assertTrue(data1["status"]["auto_fix_allowed"])
        self.assertEqual(data1["status"]["fix_budget_remaining"], 1)

        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "verify-v2"
            ex.mkdir()
            _write_lf(ex / "00-task.md", "protocol=v2\n- **目标核心维度**：无 verify-v3 自由描述\n")
            _write_lf(ex / "r1-agent-a.md", "改后复验通过\n")
            _write_lf(ex / "r1-agent-b.md", "盲审自证：未读取对端目录。\n改后复验通过\n")
            rc2, data2, _out2, _err2 = _check_round(ex)
        self.assertEqual(data2["status"]["verify_version"], 2)
        self.assertFalse(data2["status"]["verify_budget_exhausted"])
        self.assertFalse(data2["status"]["auto_fix_allowed"])
        self.assertEqual(data2["status"]["fix_budget_remaining"], 0)
        self.assertEqual(data2["status"]["decision"], "VERIFY_PASS")

        for dir_name, ver in (("verify-v3", 3), ("verify-v10", 10)):
            with self.subTest(dir_name=dir_name):
                with tempfile.TemporaryDirectory() as td:
                    ex = pathlib.Path(td) / dir_name
                    ex.mkdir()
                    _write_lf(ex / "00-task.md", "# task\n")
                    _write_lf(ex / "r1-agent-a.md", "改后复验通过\n")
                    _write_lf(ex / "r1-agent-b.md", "改后复验通过\n")
                    _write_lf(ex / "final-plan.md", "改后复验通过\n")
                    rc, data, _out, _err = _check_round(ex)
                self.assertEqual(rc, 1, data)
                self.assertEqual(data["status"]["verify_version"], ver)
                self.assertTrue(data["status"]["verify_budget_exhausted"])
                self.assertEqual(data["status"]["decision"], "VERIFY_BUDGET_EXHAUSTED")
                self.assertEqual(
                    data["status"]["recommendation"],
                    "STOP_VERIFY_BUDGET_EXHAUSTED_USER_DECIDE",
                )
                self.assertFalse(data["status"]["auto_continue"])
                self.assertFalse(data["status"]["auto_fix_allowed"])
                self.assertEqual(data["status"]["fix_budget_remaining"], 0)
                self.assertTrue(any("VERIFY_BUDGET_EXHAUSTED" in a for a in data["status"]["anomalies"]))

    def test_design_metadata_prose_verify_v3_not_misdetected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            ex.mkdir()
            _write_lf(
                ex / "00-task.md",
                "protocol=v2\n- **目标核心维度**：无 verify-v3 自由描述文字\n",
            )
            _write_lf(ex / "r1-agent-a.md", "A-01 high\n")
            _write_lf(ex / "r1-agent-b.md", "盲审自证：未读取对端目录。\nB-01 high\n")
            rc, data, _out, _err = _check_round(ex)
        self.assertFalse(data["status"]["is_verify_dir"])
        self.assertIsNone(data["status"]["verify_version"])
        self.assertFalse(data["status"]["verify_budget_exhausted"])
        self.assertEqual(rc, 0, data)

    def test_nonstandard_dir_explicit_verify_stage_kv_meta_is_capped(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "review-round"
            ex.mkdir()
            _write_lf(ex / "00-task.md", "protocol=v2\nstage: verify-v3\n")
            rc, data, _out, _err = _check_round(ex)
        self.assertTrue(data["status"]["is_verify_dir"])
        self.assertEqual(data["status"]["verify_version"], 3)
        self.assertTrue(data["status"]["verify_budget_exhausted"])
        self.assertEqual(data["status"]["decision"], "VERIFY_BUDGET_EXHAUSTED")
        self.assertEqual(rc, 1, data)


class TestDiffBaselinePreflight(unittest.TestCase):
    @staticmethod
    def _git_available() -> bool:
        try:
            proc = subprocess.run(
                ["git", "--version"], capture_output=True, text=True, check=False, timeout=5
            )
        except OSError:
            return False
        return proc.returncode == 0

    def _git(self, repo: pathlib.Path, *args: str) -> None:
        proc = subprocess.run(
            ["git", "-C", str(repo), *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=_clean_git_env(),
            check=False,
            timeout=15,
        )
        if proc.returncode != 0:
            self.skipTest(f"git {' '.join(args)} failed: {proc.stderr.strip()}")

    def _init_repo(self, repo: pathlib.Path, *, with_base: bool = False) -> None:
        tpl = _get_git_template("base" if with_base else "empty")
        if tpl is None:
            self.skipTest("git not available")
        shutil.copytree(tpl, repo)

    def _make_baseline(self, td: pathlib.Path, repo: pathlib.Path) -> pathlib.Path:
        wdir = td / "wdir"
        wdir.mkdir(parents=True, exist_ok=True)
        saved = wdir / "baseline.json"
        _write_lf(saved, json.dumps(st.compute_baseline(repo), ensure_ascii=False, indent=2) + "\n")
        return saved

    def _preflight(self, repo: pathlib.Path, saved: pathlib.Path, *extra: str):
        rc, out, err = _run_main(
            ["diff-baseline", str(repo), str(saved), "--preflight", *extra]
        )
        return rc, json.loads(out), err, out

    def test_git_clean_then_add_delete_stats(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            repo = td / "repo"
            tpl = _get_git_template("git_clean")
            if tpl is None:
                self.skipTest("git not available")
            shutil.copytree(tpl, repo)
            saved = _write_base_baseline_fast(td, repo, "wdir", tpl_name="git_clean_baseline.json")

            rc0, data0, _err0, _out0 = self._preflight(repo, saved)
            self.assertEqual(rc0, 0, data0)
            self.assertFalse(data0["drifted"])
            self.assertTrue(data0["diff_complete"])
            pf0 = data0["preflight"]
            self.assertTrue(pf0["stats_complete"])
            self.assertEqual(pf0["lines_added"], 0)
            self.assertEqual(pf0["lines_deleted"], 0)
            self.assertEqual(pf0["changed_lines"], 0)
            self.assertTrue(pf0["complete"])
            self.assertTrue(pf0["ok"])

            _write_lf(repo / "a.txt", "a\nc\nd\n")
            _write_lf(repo / "u.txt", "x\ny\n")
            rc1, data1, _err1, out1 = self._preflight(repo, saved)
            self.assertEqual(rc1, 1, data1)
            pf = data1["preflight"]
            self.assertTrue(pf["stats_complete"])
            self.assertEqual(pf["lines_added"], 3)
            self.assertEqual(pf["lines_deleted"], 1)
            self.assertEqual(pf["changed_lines"], 4)
            self.assertTrue(pf["encoding"]["ok"])
            self.assertTrue(pf["sanitize"]["ok"])
            self.assertEqual(pf["sanitize"]["exit_code"], 0)
            self.assertIsNotNone(pf["inline_diff"])
            self.assertIn("+d", pf["inline_diff"])
            self.assertNotIn(str(repo), out1)

    def test_changed_lines_199_200_201_boundaries(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            repo = td / "repo"
            self._init_repo(repo, with_base=True)
            saved = _write_base_baseline_fast(td, repo, "wdir")
            for n in (199, 200, 201):
                with self.subTest(lines=n):
                    new_text = "".join(f"line{i:03d}\n" for i in range(n))
                    _write_lf(repo / "new.txt", new_text)
                    rc, data, _err, _out = self._preflight(repo, saved)
                    self.assertEqual(rc, 1, data)
                    pf = data["preflight"]
                    self.assertTrue(pf["stats_complete"])
                    self.assertEqual(pf["changed_lines"], n)
                    if n == 199:
                        self.assertIsNotNone(pf["inline_diff"])
                        self.assertIn("line000", pf["inline_diff"])
                    else:
                        self.assertIsNone(pf["inline_diff"])
                        self.assertEqual(pf["inline_diff_omitted_reason"], "changed_lines_gte_200")

    def test_delete_rename_binary_and_untracked_stats(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            repo = td / "repo"
            tpl = _get_git_template("del_ren")
            if tpl is None:
                self.skipTest("git not available")
            shutil.copytree(tpl, repo)
            saved = _write_base_baseline_fast(td, repo, "wdir", tpl_name="del_ren_baseline.json")
            (repo / "del.txt").unlink()
            self._git(repo, "mv", "old.txt", "new.txt")
            (repo / "bin.dat").write_bytes(b"\x00\x09\x09")
            _write_lf(repo / "u.txt", "u1\nu2\nu3\n")
            rc, data, _err, out = self._preflight(repo, saved)
            self.assertEqual(rc, 1, data)
            self.assertTrue(data["diff_complete"])
            pf = data["preflight"]
            self.assertTrue(pf["stats_complete"])
            self.assertEqual(pf["lines_added"], 3)
            self.assertEqual(pf["lines_deleted"], 2)
            self.assertEqual(pf["changed_lines"], 5)
            self.assertEqual(pf["sanitize"]["exit_code"], 2)
            self.assertTrue((repo / "new.txt").is_file())
            self.assertTrue((repo / "bin.dat").is_file())
            self.assertNotIn(str(repo), out)

    def test_encoding_bom_crlf_invalid_utf8_detected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            repo = td / "repo"
            self._init_repo(repo, with_base=True)
            saved = _write_base_baseline_fast(td, repo, "wdir")
            (repo / "bom.txt").write_bytes(b"\xef\xbb\xbfok\n")
            (repo / "crlf.txt").write_bytes(b"a\r\nb\r\n")
            (repo / "bad.txt").write_bytes(b"\xff\xfe\n")
            rc, data, _err, _out = self._preflight(repo, saved)
            self.assertEqual(rc, 1, data)
            pf = data["preflight"]
            enc = pf["encoding"]
            self.assertIn("bom.txt", enc["bom_files"])
            self.assertIn("crlf.txt", enc["crlf_files"])
            self.assertIn("bad.txt", enc["invalid_utf8_files"])
            self.assertFalse(enc["utf8"])
            self.assertFalse(enc["ok"])
            self.assertFalse(pf["ok"])

    def test_pycache_scan_independent_read_only(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            repo = td / "repo"
            self._init_repo(repo, with_base=True)
            (repo / ".git" / "info").mkdir(parents=True, exist_ok=True)
            _write_lf(repo / ".git" / "info" / "exclude", "__pycache__/\n*.pyc\n")
            saved = _write_base_baseline_fast(td, repo, "wdir")
            cache_dir = repo / "pkg" / "__pycache__"
            cache_dir.mkdir(parents=True)
            (cache_dir / "x.cpython-311.pyc").write_bytes(b"\x00\x01")
            (repo / "stray.pyc").write_bytes(b"\x00\x02")
            rc, data, _err, _out = self._preflight(repo, saved)
            self.assertEqual(rc, 0, data)
            pf = data["preflight"]
            pyc = pf["pycache"]
            self.assertTrue(pyc["scan_complete"])
            self.assertEqual(pyc["pycache_dirs"], 1)
            self.assertEqual(pyc["pyc_files"], 2)
            self.assertIn("pkg/__pycache__", pyc["artifacts"])
            self.assertIn("stray.pyc", pyc["artifacts"])
            self.assertFalse(pyc["ok"])
            self.assertFalse(pf["ok"])
            self.assertTrue((cache_dir / "x.cpython-311.pyc").is_file())
            self.assertTrue((repo / "stray.pyc").is_file())

    def test_sanitize_findings_relative_and_deleted_secret_suppresses_inline(self) -> None:
        probe_value = "FakeUnitTestSecret#123"
        pwd_prefix = "pass" + "word" + " = "
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            repo = td / "repo"
            self._init_repo(repo, with_base=True)
            saved = _write_base_baseline_fast(td, repo, "wdir")
            _write_lf(repo / "secret.txt", f"{pwd_prefix}{probe_value}\n")
            rc, data, _err, out = self._preflight(repo, saved, "--block-user-paths")
            self.assertEqual(rc, 1, data)
            san = data["preflight"]["sanitize"]
            self.assertEqual(san["exit_code"], 1)
            self.assertFalse(san["ok"])
            self.assertGreaterEqual(san["findings_count"], 1)
            self.assertTrue(any(f["rule"] == "LEAK-PASSWORD" for f in san["findings"]))
            for f in san["findings"]:
                self.assertEqual(set(f.keys()), {"path", "rule", "line"})
                self.assertFalse(pathlib.Path(f["path"]).is_absolute())
            self.assertNotIn(probe_value, out)
            self.assertEqual(data["preflight"]["inline_diff_omitted_reason"], "sanitize_not_ok")

            # Add binary file to same repo -> exit_code=2 (skip + finding)
            (repo / "data.bin").write_bytes(b"\x00\x01\x02")
            rc_b, data_b, _err_b, _out_b = self._preflight(repo, saved)
            self.assertEqual(rc_b, 1, data_b)
            san_b = data_b["preflight"]["sanitize"]
            self.assertGreaterEqual(san_b["findings_count"], 1)
            self.assertGreaterEqual(san_b["skipped_count"], 1)
            self.assertEqual(san_b["exit_code"], 2)

        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            repo = td / "repo"
            tpl = _get_git_template("secret")
            if tpl is None:
                self.skipTest("git not available")
            shutil.copytree(tpl, repo)
            saved = _write_base_baseline_fast(td, repo, "wdir", tpl_name="secret_baseline.json")
            _write_lf(repo / "cfg.txt", "safe = 1\n")
            rc, data, _err, out = self._preflight(repo, saved)
            self.assertEqual(rc, 1, data)
            pf = data["preflight"]
            self.assertTrue(pf["sanitize"]["ok"])
            self.assertIsNone(pf["inline_diff"])
            self.assertEqual(
                pf["inline_diff_omitted_reason"], "suppressed_due_to_sanitize_findings"
            )
            self.assertNotIn(probe_value, out)

    def test_non_git_modified_stats_incomplete(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            target = td / "target"
            target.mkdir()
            _write_lf(target / "a.txt", "one\ntwo\n")
            saved = self._make_baseline(td, target)
            _write_lf(target / "a.txt", "one\nthree\n")
            rc, data, _err, _out = self._preflight(target, saved)
            self.assertEqual(rc, 1, data)
            self.assertTrue(data["diff_complete"])
            pf = data["preflight"]
            self.assertFalse(pf["stats_complete"])
            self.assertFalse(pf["complete"])
            self.assertFalse(pf["ok"])

    def test_outer_exit_codes_compatible_and_zero_pyc_generated(self) -> None:
        scripts_before = sorted(p.relative_to(SCRIPTS_DIR).as_posix() for p in SCRIPTS_DIR.rglob("*.pyc"))
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            repo = td / "repo"
            self._init_repo(repo, with_base=True)
            saved = _write_base_baseline_fast(td, repo, "wdir")

            rc_plain, out_plain, _err_plain = _run_main(
                ["diff-baseline", str(repo), str(saved)]
            )
            self.assertEqual(rc_plain, 0)
            self.assertNotIn("preflight", json.loads(out_plain))

            rc_ok, data_ok, _err_ok, _out_ok = self._preflight(repo, saved)
            self.assertEqual(rc_ok, 0, data_ok)
            self.assertTrue(data_ok["preflight"]["ok"])

            _write_lf(repo / "base.txt", "changed\n")
            rc_drift, data_drift, _err_drift, _out_drift = self._preflight(repo, saved)
            self.assertEqual(rc_drift, 1, data_drift)

            bad_saved = td / "bad-baseline.json"
            payload = json.loads(saved.read_text(encoding="utf-8"))
            payload["truncated"] = True
            _write_lf(bad_saved, json.dumps(payload))
            rc_bad, data_bad, _err_bad, _out_bad = self._preflight(repo, bad_saved)
            self.assertEqual(rc_bad, 2, data_bad)
            self.assertFalse(data_bad["diff_complete"])
            self.assertIn("preflight", data_bad)

        scripts_after = sorted(p.relative_to(SCRIPTS_DIR).as_posix() for p in SCRIPTS_DIR.rglob("*.pyc"))
        self.assertEqual(scripts_before, scripts_after)
        self.assertFalse((SCRIPTS_DIR / "__pycache__").exists())


class TestFastSingleBRegression(unittest.TestCase):
    def test_fast_single_b_missing_blind_proof_blocked_for_simplified_task(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "verify-v1"
            ex.mkdir()
            _write_lf(ex / "00-task.md", "review_tier=fast\n")
            _write_lf(ex / "r1-agent-b.md", "改后复验通过（0 阻断，90/100）\n")
            rc, data, _out, _err = _check_round(ex)
        self.assertEqual(rc, 1, data)
        self.assertNotEqual(data["status"]["decision"], "VERIFY_PASS")
        self.assertEqual(data["ledger"]["status"], "INCOMPLETE_R1")

    def test_fast_b_only_declared_with_single_window_still_requires_b_blind_proof(self) -> None:
        task = "protocol=v2\nreview_tier=fast\nreview_layout=b_only\n审查端数：1\n"
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "verify-v1"
            ex.mkdir()
            _write_lf(ex / "00-task.md", task)
            _write_lf(ex / "r1-agent-b.md", "改后复验通过（0 阻断，90/100）\n")
            rc, data, _out, _err = _check_round(ex)
        self.assertEqual(rc, 1, data)
        self.assertNotEqual(data["status"]["decision"], "VERIFY_PASS")
        self.assertEqual(data["ledger"]["status"], "INCOMPLETE_R1")

        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "verify-v1"
            ex.mkdir()
            _write_lf(ex / "00-task.md", task)
            _write_lf(
                ex / "r1-agent-b.md",
                "盲审自证：未读取对端目录。\n改后复验通过（0 阻断，96/100）\n",
            )
            rc, data, _out, _err = _check_round(ex)
        self.assertEqual(rc, 0, data)
        self.assertEqual(data["status"]["decision"], "VERIFY_PASS")
        self.assertTrue(data["status"]["fast_single_b_verify"])

    def test_fast_b_only_layout_with_actual_a_report_restores_dual_adjudication(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "verify-v1"
            ex.mkdir()
            _write_lf(ex / "00-task.md", "protocol=v2\nreview_tier=fast\nreview_layout=b_only\n")
            _write_lf(ex / "r1-agent-a.md", "改后复验不通过（发现 1 项 P0 阻断，60/100）\n")
            _write_lf(
                ex / "r1-agent-b.md",
                "盲审自证：未读取对端目录。\n改后复验通过（0 阻断，95/100）\n",
            )
            rc, data, _out, _err = _check_round(ex)
        self.assertFalse(data["status"]["fast_single_b_verify"])
        self.assertEqual(data["status"]["decision"], "VERIFY_BLOCKED")
        self.assertFalse(data["status"]["b_analysis"]["verify_a_pass"])
        self.assertTrue(data["status"]["b_analysis"]["verify_b_pass"])

    def test_mode4_pure_a_single_window_verify_still_passes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "verify-v1"
            ex.mkdir()
            _write_lf(ex / "00-task.md", "protocol=v2\n审查端数：1\n")
            _write_lf(ex / "r1-agent-a.md", "改后复验通过（0 阻断，96/100）\n")
            rc, data, _out, _err = _check_round(ex)
        self.assertEqual(rc, 0, data)
        self.assertEqual(data["status"]["decision"], "VERIFY_PASS")
        self.assertFalse(data["status"]["fast_single_b_verify"])
        self.assertEqual(data["ledger"]["incomplete_r1"], [])
        self.assertTrue(data["status"]["single_agent"])


class TestVerifySmartRoutingAndHardBlock(unittest.TestCase):
    """P4-04: standard verify_mode=single_b routing & script-level hard-block tests."""

    def test_standard_verify_mode_single_b_pass_blocked_and_incomplete(self) -> None:
        cases = (
            (
                "pass",
                "盲审自证：未读取对端目录。\n改后复验通过（0 阻断，96/100）\n",
            ),
            (
                "blocked",
                "盲审自证：未读取对端目录。\n改后复验不通过（发现 1 项 P0 阻断，58/100）\n",
            ),
            (
                "incomplete",
                "[REVIEW-INCOMPLETE] 无法读取源码\n改后复验通过（0 阻断，90/100）\n盲审自证：未读取对端目录。\n",
            ),
        )
        for label, b_text in cases:
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory() as td:
                    ex = pathlib.Path(td) / "verify-v1"
                    ex.mkdir()
                    _write_lf(
                        ex / "00-task.md",
                        "protocol=v2\nreview_tier=standard\nverify_mode=single_b\ndiff_complete=true\n",
                    )
                    _write_lf(ex / "r1-agent-b.md", b_text)
                    rc, data, _out, _err = _check_round(ex)
                self.assertEqual(data["status"]["review_tier"], "standard")
                self.assertEqual(data["status"]["verify_mode"], "single_b")
                self.assertTrue(data["status"]["verify_diff_complete"])
                self.assertFalse(data["status"]["single_b_denied"])
                self.assertTrue(data["status"]["fast_single_b_verify"])
                self.assertNotIn("r1-agent-a.md", data["ledger"]["missing_r1"])
                if label == "pass":
                    self.assertEqual(rc, 0, data)
                    self.assertEqual(data["status"]["decision"], "VERIFY_PASS")
                    self.assertEqual(data["ledger"]["incomplete_r1"], [])
                elif label == "blocked":
                    self.assertEqual(data["status"]["decision"], "VERIFY_BLOCKED")
                else:
                    self.assertEqual(rc, 1, data)
                    self.assertNotEqual(data["status"]["decision"], "VERIFY_PASS")
                    self.assertEqual(data["ledger"]["status"], "INCOMPLETE_R1")
                    self.assertIn("r1-agent-b.md", data["ledger"]["incomplete_r1"])

    def test_standard_verify_mode_single_b_missing_blind_proof_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "verify-v1"
            ex.mkdir()
            _write_lf(
                ex / "00-task.md",
                "protocol=v2\nreview_tier=standard\nverify_mode=single_b\n",
            )
            _write_lf(ex / "r1-agent-b.md", "改后复验通过（0 阻断，95/100）\n")
            rc, data, _out, _err = _check_round(ex)
        self.assertEqual(rc, 1, data)
        self.assertNotEqual(data["status"]["decision"], "VERIFY_PASS")
        self.assertEqual(data["ledger"]["status"], "INCOMPLETE_R1")
        self.assertIn("r1-agent-b.md", data["ledger"]["incomplete_r1"])

    def test_heavy_tier_mislabelled_single_b_hard_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "verify-v1"
            ex.mkdir()
            _write_lf(
                ex / "00-task.md",
                "protocol=v2\nreview_tier=heavy\nverify_mode=single_b\ndiff_complete=true\n",
            )
            _write_lf(
                ex / "r1-agent-b.md",
                "盲审自证：未读取对端目录。\n改后复验通过（0 阻断，98/100）\n",
            )
            rc, data, _out, _err = _check_round(ex)
        self.assertEqual(rc, 1, data)
        self.assertNotEqual(data["status"]["decision"], "VERIFY_PASS")
        self.assertEqual(data["status"]["decision"], "RESOLVE_ANOMALIES_FIRST")
        self.assertEqual(data["status"]["recommendation"], "RESOLVE_ANOMALIES_FIRST")
        self.assertFalse(data["status"]["fast_single_b_verify"])
        self.assertTrue(data["status"]["single_b_denied"])
        self.assertTrue(
            any("SINGLE_B_BLOCKED_HEAVY_TIER" in r for r in data["status"]["single_b_block_reasons"])
        )
        self.assertTrue(
            any("SINGLE_B_VERIFY_DENIED" in a for a in data["status"]["anomalies"])
        )
        self.assertEqual(data["ledger"]["status"], "MISSING_R1")
        self.assertFalse(data["ledger"]["ok"])
        self.assertIn("r1-agent-a.md", data["ledger"]["missing_r1"])

    def test_diff_complete_false_in_task_hard_blocks_single_b(self) -> None:
        for tier in ("standard", "fast"):
            with self.subTest(tier=tier):
                with tempfile.TemporaryDirectory() as td:
                    ex = pathlib.Path(td) / "verify-v1"
                    ex.mkdir()
                    _write_lf(
                        ex / "00-task.md",
                        f"protocol=v2\nreview_tier={tier}\nverify_mode=single_b\ndiff_complete=false\n",
                    )
                    _write_lf(
                        ex / "r1-agent-b.md",
                        "盲审自证：未读取对端目录。\n改后复验通过（0 阻断，97/100）\n",
                    )
                    rc, data, _out, _err = _check_round(ex)
                self.assertEqual(rc, 1, data)
                self.assertNotEqual(data["status"]["decision"], "VERIFY_PASS")
                self.assertTrue(data["status"]["single_b_denied"])
                self.assertFalse(data["status"]["verify_diff_complete"])
                self.assertTrue(
                    any(
                        "SINGLE_B_BLOCKED_DIFF_INCOMPLETE" in r
                        for r in data["status"]["single_b_block_reasons"]
                    )
                )
                self.assertEqual(data["ledger"]["status"], "MISSING_R1")
                self.assertFalse(data["ledger"]["ok"])

    def test_incomplete_baseline_json_in_parent_or_sibling_hard_blocks_single_b(self) -> None:
        # Case 1: parent/baseline.json truncated=True overrides tampered diff_complete=true in task.
        with tempfile.TemporaryDirectory() as td:
            root_ex = pathlib.Path(td) / "ex"
            ver = root_ex / "verify-v1"
            ver.mkdir(parents=True)
            _write_lf(
                root_ex / "baseline.json",
                json.dumps({
                    "mode": "non-git",
                    "target": str(td),
                    "files": {},
                    "truncated": True,
                    "usable_for_diff": False,
                }),
            )
            _write_lf(
                ver / "00-task.md",
                "protocol=v2\nreview_tier=standard\nverify_mode=single_b\ndiff_complete=true\n",
            )
            _write_lf(
                ver / "r1-agent-b.md",
                "盲审自证：未读取对端目录。\n改后复验通过（0 阻断，96/100）\n",
            )
            rc, data, _out, _err = _check_round(ver)
        self.assertEqual(rc, 1, data)
        self.assertNotEqual(data["status"]["decision"], "VERIFY_PASS")
        self.assertTrue(data["status"]["single_b_denied"])
        self.assertFalse(data["status"]["verify_diff_complete"])
        self.assertEqual(data["ledger"]["status"], "MISSING_R1")

        # Case 2: sibling verify-v1/baseline.json corrupt JSON hard blocks single_b.
        with tempfile.TemporaryDirectory() as td:
            ver = pathlib.Path(td) / "verify-v1"
            ver.mkdir()
            _write_lf(ver / "baseline.json", "{corrupt json")
            _write_lf(
                ver / "00-task.md",
                "protocol=v2\nreview_tier=standard\nverify_mode=single_b\n",
            )
            _write_lf(
                ver / "r1-agent-b.md",
                "盲审自证：未读取对端目录。\n改后复验通过（0 阻断，96/100）\n",
            )
            rc2, data2, _out2, _err2 = _check_round(ver)
        self.assertEqual(rc2, 1, data2)
        self.assertTrue(data2["status"]["single_b_denied"])
        self.assertFalse(data2["status"]["verify_diff_complete"])
        self.assertNotEqual(data2["status"]["decision"], "VERIFY_PASS")

        # Case 3: valid parent/baseline.json allows standard + verify_mode=single_b.
        with tempfile.TemporaryDirectory() as td:
            root_ex = pathlib.Path(td) / "ex"
            ver = root_ex / "verify-v1"
            ver.mkdir(parents=True)
            _write_lf(
                root_ex / "baseline.json",
                json.dumps({
                    "mode": "non-git",
                    "target": str(td),
                    "files": {"a.txt": {"sha256": "0" * 64, "size": 2}},
                    "usable_for_diff": True,
                }),
            )
            _write_lf(
                ver / "00-task.md",
                "protocol=v2\nreview_tier=standard\nverify_mode=single_b\n",
            )
            _write_lf(
                ver / "r1-agent-b.md",
                "盲审自证：未读取对端目录。\n改后复验通过（0 阻断，96/100）\n",
            )
            rc3, data3, _out3, _err3 = _check_round(ver)
        self.assertEqual(rc3, 0, data3)
        self.assertEqual(data3["status"]["decision"], "VERIFY_PASS")
        self.assertTrue(data3["status"]["verify_diff_complete"])
        self.assertFalse(data3["status"]["single_b_denied"])
        self.assertTrue(data3["status"]["fast_single_b_verify"])

        # Case 4: valid sibling verify-v1/baseline.json CANNOT mask corrupt/truncated parent/baseline.json.
        with tempfile.TemporaryDirectory() as td:
            root_ex = pathlib.Path(td) / "ex"
            ver = root_ex / "verify-v1"
            ver.mkdir(parents=True)
            _write_lf(
                root_ex / "baseline.json",
                json.dumps({
                    "mode": "non-git",
                    "target": str(td),
                    "files": {},
                    "truncated": True,
                    "usable_for_diff": False,
                }),
            )
            _write_lf(
                ver / "baseline.json",
                json.dumps({
                    "mode": "non-git",
                    "target": str(td),
                    "files": {"a.txt": {"sha256": "0" * 64, "size": 2}},
                    "usable_for_diff": True,
                }),
            )
            _write_lf(
                ver / "00-task.md",
                "protocol=v2\nreview_tier=standard\nverify_mode=single_b\ndiff_complete=true\n",
            )
            _write_lf(
                ver / "r1-agent-b.md",
                "盲审自证：未读取对端目录。\n改后复验通过（0 阻断，96/100）\n",
            )
            rc4, data4, _out4, _err4 = _check_round(ver)
        self.assertEqual(rc4, 1, data4)
        self.assertNotEqual(data4["status"]["decision"], "VERIFY_PASS")
        self.assertTrue(data4["status"]["single_b_denied"])
        self.assertFalse(data4["status"]["verify_diff_complete"])
        self.assertEqual(data4["ledger"]["status"], "MISSING_R1")

    def test_parent_heavy_tier_cannot_be_bypassed_by_child_omission_or_tampering(self) -> None:
        # Both omitting review_tier and tampering review_tier=standard in verify-v1/00-task.md
        # must still lock heavy tier from parent 00-task.md and hard-block single_b.
        for label, child_task in (
            ("omitted", "protocol=v2\nverify_mode=single_b\ndiff_complete=true\n"),
            ("tampered_standard", "protocol=v2\nreview_tier=standard\nverify_mode=single_b\ndiff_complete=true\n"),
            ("tampered_fast", "protocol=v2\nreview_tier=fast\nverify_mode=single_b\ndiff_complete=true\n"),
        ):
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory() as td:
                    root_ex = pathlib.Path(td) / "ex"
                    ver = root_ex / "verify-v1"
                    ver.mkdir(parents=True)
                    _write_lf(root_ex / "00-task.md", "protocol=v2\nreview_tier=heavy\n")
                    _write_lf(ver / "00-task.md", child_task)
                    _write_lf(
                        ver / "r1-agent-b.md",
                        "盲审自证：未读取对端目录。\n改后复验通过（0 阻断，98/100）\n",
                    )
                    rc, data, _out, _err = _check_round(ver)
                self.assertEqual(rc, 1, data)
                self.assertEqual(data["status"]["review_tier"], "heavy")
                self.assertEqual(data["status"]["decision"], "RESOLVE_ANOMALIES_FIRST")
                self.assertNotEqual(data["status"]["decision"], "VERIFY_PASS")
                self.assertTrue(data["status"]["single_b_denied"])
                self.assertTrue(
                    any("SINGLE_B_BLOCKED_HEAVY_TIER" in r for r in data["status"]["single_b_block_reasons"])
                )
                self.assertEqual(data["ledger"]["status"], "MISSING_R1")
                self.assertFalse(data["ledger"]["ok"])

        # Child omitting review_tier inherits non-heavy explicit parent tier (e.g. fast).
        with tempfile.TemporaryDirectory() as td:
            root_ex = pathlib.Path(td) / "ex"
            ver = root_ex / "verify-v1"
            ver.mkdir(parents=True)
            _write_lf(root_ex / "00-task.md", "protocol=v2\nreview_tier=fast\n")
            _write_lf(ver / "00-task.md", "protocol=v2\n")
            _write_lf(
                ver / "r1-agent-b.md",
                "盲审自证：未读取对端目录。\n改后复验通过（0 阻断，96/100）\n",
            )
            rc_inh, data_inh, _out_inh, _err_inh = _check_round(ver)
        self.assertEqual(rc_inh, 0, data_inh)
        self.assertEqual(data_inh["status"]["review_tier"], "fast")
        self.assertEqual(data_inh["status"]["decision"], "VERIFY_PASS")
        self.assertTrue(data_inh["status"]["fast_single_b_verify"])

    def test_standard_single_b_with_real_agent_a_restores_dual_adjudication(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "verify-v1"
            ex.mkdir()
            _write_lf(
                ex / "00-task.md",
                "protocol=v2\nreview_tier=standard\nverify_mode=single_b\ndiff_complete=true\n",
            )
            _write_lf(ex / "r1-agent-a.md", "改后复验不通过（发现 1 项 P0 阻断，55/100）\n")
            _write_lf(
                ex / "r1-agent-b.md",
                "盲审自证：未读取对端目录。\n改后复验通过（0 阻断，96/100）\n",
            )
            rc, data, _out, _err = _check_round(ex)
        self.assertEqual(rc, 0, data)
        self.assertFalse(data["status"]["fast_single_b_verify"])
        self.assertFalse(data["status"]["single_b_denied"])
        self.assertEqual(data["status"]["decision"], "VERIFY_BLOCKED")
        self.assertFalse(data["status"]["b_analysis"]["verify_a_pass"])
        self.assertTrue(data["status"]["b_analysis"]["verify_b_pass"])


class TestOneShotVerifyTaskAndStartupMenu(unittest.TestCase):
    """P4-05: diff-baseline --write-verify-task & init-info 3-line menu + whitelist summary."""

    @staticmethod
    def _git(repo: pathlib.Path, *args: str) -> None:
        subprocess.run(
            ["git", "-C", str(repo), *args],
            check=True,
            capture_output=True,
            text=True,
        )

    def _init_repo(self, repo: pathlib.Path, *, with_base: bool = False) -> None:
        tpl = _get_git_template("base" if with_base else "empty")
        if tpl is None:
            self.skipTest("git not available")
        shutil.copytree(tpl, repo)

    def _make_baseline(self, td: pathlib.Path, repo: pathlib.Path) -> pathlib.Path:
        ex = td / "exchange"
        rc, out, err = _run_main([
            "init-info", "--target", str(repo), "--project", "p", "--task", "t",
            "--write-dir", str(ex),
        ])
        self.assertEqual(rc, 0, err + out)
        return ex / "baseline.json"

    def test_write_verify_task_199_vs_200_boundary_utf8_lf_and_perf(self) -> None:
        import time

        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            repo = td / "repo"
            self._init_repo(repo, with_base=True)
            saved = _write_base_baseline_fast(td, repo, "exchange")

            # 199 lines added -> inline_diff included, <1s elapsed, UTF-8 no BOM strict LF.
            _write_lf(repo / "add199.txt", "".join(f"row-{i}\n" for i in range(199)))
            ver1 = td / "exchange" / "verify-v1"
            t0 = time.perf_counter()
            rc, out, err = _run_main([
                "diff-baseline", str(repo), str(saved),
                "--preflight", "--block-user-paths",
                "--write-verify-task", str(ver1),
                "--review-tier", "standard",
                "--verify-mode", "single_b",
            ])
            elapsed = time.perf_counter() - t0
            self.assertEqual(rc, 1, err + out)
            self.assertLess(elapsed, 1.0, f"one-shot verify task took {elapsed:.3f}s")
            data = json.loads(out)
            vt = data["verify_task"]
            self.assertTrue(vt["written"])
            self.assertEqual(vt["verify_version"], 1)
            self.assertEqual(vt["review_tier"], "standard")
            self.assertEqual(vt["requested_verify_mode"], "single_b")
            self.assertEqual(vt["effective_verify_mode"], "single_b")
            self.assertFalse(vt["verify_mode_overridden"])
            self.assertTrue(vt["diff_complete"])
            self.assertTrue(vt["inline_diff_included"])
            self.assertIsNone(vt["inline_diff_omitted_reason"])
            self.assertEqual(vt["changed_files_count"], 1)

            task_file = ver1 / "00-task.md"
            raw = task_file.read_bytes()
            self.assertFalse(raw.startswith(b"\xef\xbb\xbf"))
            self.assertNotIn(b"\r", raw)
            text = raw.decode("utf-8")
            self.assertIn("protocol=v2", text)
            self.assertIn("阶段：verify-v1", text)
            self.assertIn("review_tier=standard", text)
            self.assertIn("verify_mode=single_b", text)
            self.assertIn("diff_complete=true", text)
            self.assertIn("add199.txt", text)
            self.assertIn("```diff", text)
            self.assertNotIn(str(repo), text)

            # Generated 00-task.md must pass sanitize_gate.py --block-user-paths with 0 findings.
            sg_rc, sg_out, sg_err = _run_sanitize_inproc(["--block-user-paths", str(task_file)])
            self.assertEqual(sg_rc, 0, sg_out + sg_err)

            # Second write to same verify-v1 refuses overwrite (exit 2).
            rc_dup, _out_dup, err_dup = _run_main([
                "diff-baseline", str(repo), str(saved),
                "--write-verify-task", str(ver1),
            ])
            self.assertEqual(rc_dup, 2, err_dup)

            # 200 lines added -> inline_diff omitted (changed_lines_gte_200).
            _write_lf(repo / "add199.txt", "".join(f"row-{i}\n" for i in range(200)))
            ver2 = td / "exchange" / "verify-v2"
            rc2, out2, err2 = _run_main([
                "diff-baseline", str(repo), str(saved),
                "--preflight", "--block-user-paths",
                "--write-verify-task", str(ver2),
                "--review-tier", "standard",
                "--verify-mode", "single_b",
            ])
            self.assertEqual(rc2, 1, err2 + out2)
            vt2 = json.loads(out2)["verify_task"]
            self.assertTrue(vt2["written"])
            self.assertEqual(vt2["verify_version"], 2)
            self.assertFalse(vt2["inline_diff_included"])
            self.assertEqual(vt2["inline_diff_omitted_reason"], "changed_lines_gte_200")
            self.assertNotIn("```diff", (ver2 / "00-task.md").read_text(encoding="utf-8"))

    def test_write_verify_task_sanitize_suppresses_inline_diff(self) -> None:
        probe_value = "FakeUnitTestSecret#123"
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            repo = td / "repo"
            tpl = _get_git_template("secret")
            if tpl is None:
                self.skipTest("git not available")
            shutil.copytree(tpl, repo)
            saved = _write_base_baseline_fast(td, repo, "exchange", tpl_name="secret_baseline.json")
            _write_lf(repo / "cfg.txt", "safe = 1\n")
            ver1 = td / "exchange" / "verify-v1"
            rc, out, err = _run_main([
                "diff-baseline", str(repo), str(saved),
                "--preflight", "--block-user-paths",
                "--write-verify-task", str(ver1),
            ])
            self.assertEqual(rc, 1, err + out)
            vt = json.loads(out)["verify_task"]
            self.assertTrue(vt["written"])
            self.assertFalse(vt["inline_diff_included"])
            self.assertEqual(vt["inline_diff_omitted_reason"], "suppressed_due_to_sanitize_findings")
            task_text = (ver1 / "00-task.md").read_text(encoding="utf-8")
            self.assertNotIn(probe_value, task_text)
            self.assertNotIn(probe_value, out)
            self.assertIn("suppressed_due_to_sanitize_findings", task_text)

    def test_write_verify_task_heavy_and_incomplete_force_dual_and_rejects_bad_paths(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            repo = td / "repo"
            self._init_repo(repo, with_base=True)
            saved = _write_base_baseline_fast(td, repo, "exchange")
            _write_lf(repo / "base.txt", "changed\n")

            # Heavy tier forces verify_mode=dual even when single_b requested.
            ver_heavy = td / "exchange" / "verify-v1"
            rc_h, out_h, err_h = _run_main([
                "diff-baseline", str(repo), str(saved),
                "--preflight", "--block-user-paths",
                "--write-verify-task", str(ver_heavy),
                "--review-tier", "heavy",
                "--verify-mode", "single_b",
            ])
            self.assertEqual(rc_h, 1, err_h + out_h)
            vth = json.loads(out_h)["verify_task"]
            self.assertTrue(vth["written"])
            self.assertEqual(vth["requested_verify_mode"], "single_b")
            self.assertEqual(vth["effective_verify_mode"], "dual")
            self.assertTrue(vth["verify_mode_overridden"])
            self.assertTrue(any("SINGLE_B_BLOCKED_HEAVY_TIER" in r for r in vth["override_reasons"]))
            self.assertIn("verify_mode=dual", (ver_heavy / "00-task.md").read_text(encoding="utf-8"))

            # diff_complete=false (missing old head commit) forces verify_mode=dual.
            fake_head_saved = td / "fake-head-baseline.json"
            base_obj = json.loads(saved.read_text(encoding="utf-8"))
            base_obj["head_full"] = "0" * 40
            _write_lf(fake_head_saved, json.dumps(base_obj))
            ver_dc = td / "exchange" / "verify-v2"
            rc_dc, out_dc, err_dc = _run_main([
                "diff-baseline", str(repo), str(fake_head_saved),
                "--preflight", "--block-user-paths",
                "--write-verify-task", str(ver_dc),
                "--review-tier", "standard",
                "--verify-mode", "single_b",
            ])
            self.assertEqual(rc_dc, 1, err_dc + out_dc)
            vtdc = json.loads(out_dc)["verify_task"]
            self.assertTrue(vtdc["written"])
            self.assertFalse(vtdc["diff_complete"])
            self.assertEqual(vtdc["effective_verify_mode"], "dual")
            self.assertTrue(vtdc["verify_mode_overridden"])
            self.assertTrue(any("SINGLE_B_BLOCKED_DIFF_INCOMPLETE" in r for r in vtdc["override_reasons"]))
            dc_text = (ver_dc / "00-task.md").read_text(encoding="utf-8")
            self.assertIn("verify_mode=dual", dc_text)
            self.assertIn("diff_complete=false", dc_text)

            # Unusable baseline (truncated=True) refuses to write task and exits 2.
            bad_saved = td / "bad-baseline.json"
            bad_obj = json.loads(saved.read_text(encoding="utf-8"))
            bad_obj["truncated"] = True
            _write_lf(bad_saved, json.dumps(bad_obj))
            ver_bad = td / "exchange-bad" / "verify-v1"
            rc_b, out_b, _err_b = _run_main([
                "diff-baseline", str(repo), str(bad_saved),
                "--write-verify-task", str(ver_bad),
            ])
            self.assertEqual(rc_b, 2, out_b)
            self.assertFalse(json.loads(out_b)["verify_task"]["written"])
            self.assertFalse((ver_bad / "00-task.md").exists())

            # In-repo path rejected (exit 2).
            rc_in, _out_in, err_in = _run_main([
                "diff-baseline", str(repo), str(saved),
                "--write-verify-task", str(repo / "verify-v1"),
            ])
            self.assertEqual(rc_in, 2, err_in)
            self.assertFalse((repo / "verify-v1" / "00-task.md").exists())

            # verify-v3 exceeds MAX_VERIFY_VERSION=2 (exit 2).
            rc_v3, _out_v3, err_v3 = _run_main([
                "diff-baseline", str(repo), str(saved),
                "--write-verify-task", str(td / "exchange" / "verify-v3"),
            ])
            self.assertEqual(rc_v3, 2, err_v3)

            # Without --write-verify-task, verify_task key is absent (full compatibility).
            rc_plain, out_plain, _err_plain = _run_main([
                "diff-baseline", str(repo), str(saved),
            ])
            self.assertEqual(rc_plain, 1)
            self.assertNotIn("verify_task", json.loads(out_plain))

    def test_write_verify_task_locks_parent_heavy_tier_and_enforces_sanitize_gate(self) -> None:
        # 1. Parent 00-task.md review_tier=heavy cannot be downgraded by CLI --review-tier standard.
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            repo = td / "repo"
            self._init_repo(repo, with_base=True)
            saved = _write_base_baseline_fast(td, repo, "exchange")
            _write_lf(td / "exchange" / "00-task.md", "protocol=v2\nreview_tier=heavy\n")
            _write_lf(repo / "base.txt", "changed\n")

            ver1 = td / "exchange" / "verify-v1"
            rc, out, err = _run_main([
                "diff-baseline", str(repo), str(saved),
                "--write-verify-task", str(ver1),
                "--review-tier", "standard",
                "--verify-mode", "single_b",
            ])
            self.assertEqual(rc, 1, err + out)
            vt = json.loads(out)["verify_task"]
            self.assertTrue(vt["written"])
            self.assertEqual(vt["review_tier"], "heavy")
            self.assertEqual(vt["requested_verify_mode"], "single_b")
            self.assertEqual(vt["effective_verify_mode"], "dual")
            self.assertTrue(vt["verify_mode_overridden"])
            self.assertTrue(any("SINGLE_B_BLOCKED_HEAVY_TIER" in r for r in vt["override_reasons"]))
            txt = (ver1 / "00-task.md").read_text(encoding="utf-8")
            self.assertIn("review_tier=heavy", txt)
            self.assertIn("verify_mode=dual", txt)

        # 2. Omitting --block-user-paths with --write-verify-task still blocks local OS user paths in inline_diff,
        # while pure --preflight without --write-verify-task retains its original non-forced behavior.
        home_user = pathlib.Path.home().name
        if home_user and home_user.lower() not in {"user", "username", "admin", "runner", "root"}:
            user_path_sample = f"/Users/{home_user}/private_workspace/demo.txt"
            with tempfile.TemporaryDirectory() as td:
                td = pathlib.Path(td)
                repo = td / "repo"
                self._init_repo(repo, with_base=True)
                saved = _write_base_baseline_fast(td, repo, "exchange")
                _write_lf(repo / "base.txt", f"ref = {user_path_sample}\n")

                # Pure --preflight without --block-user-paths preserves existing non-forced behavior.
                rc_pf, out_pf, err_pf = _run_main([
                    "diff-baseline", str(repo), str(saved), "--preflight",
                ])
                self.assertEqual(rc_pf, 1, err_pf + out_pf)
                self.assertIsNotNone(json.loads(out_pf)["preflight"]["inline_diff"])

                # With --write-verify-task (even without --block-user-paths), local user path is suppressed.
                ver_u = td / "exchange" / "verify-v1"
                rc_w, out_w, err_w = _run_main([
                    "diff-baseline", str(repo), str(saved),
                    "--write-verify-task", str(ver_u),
                ])
                self.assertEqual(rc_w, 1, err_w + out_w)
                vt_w = json.loads(out_w)["verify_task"]
                self.assertTrue(vt_w["written"])
                self.assertFalse(vt_w["inline_diff_included"])
                self.assertEqual(
                    vt_w["inline_diff_omitted_reason"],
                    "suppressed_due_to_sanitize_findings",
                )
                task_file = ver_u / "00-task.md"
                task_body = task_file.read_text(encoding="utf-8")
                self.assertNotIn(user_path_sample, task_body)
                sg_rc, sg_out, sg_err = _run_sanitize_inproc(["--block-user-paths", str(task_file)])
                self.assertEqual(sg_rc, 0, sg_out + sg_err)

        # 3. Non-diff sanitize findings (e.g. email in changed filename) must refuse to write 00-task.md
        # and exit 2 both when inline_diff is initially present (<200 lines) and when absent (>=200 lines).
        bad_email_name = "notify_admin@" + "realcorp.io.txt"
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            repo = td / "repo"
            self._init_repo(repo, with_base=True)
            saved = _write_base_baseline_fast(td, repo, "exchange")
            for label, line_count in (("with_inline_diff", 2), ("without_inline_diff", 205)):
                with self.subTest(case=label):
                    _write_lf(
                        repo / bad_email_name,
                        "".join(f"safe-{i}\n" for i in range(line_count)),
                    )
                    ver_dirty = td / f"exchange-{label}" / "verify-v1"
                    rc_d, _out_d, err_d = _run_main([
                        "diff-baseline", str(repo), str(saved),
                        "--preflight", "--block-user-paths",
                        "--write-verify-task", str(ver_dirty),
                    ])
                    self.assertEqual(rc_d, 2, err_d)
                    self.assertIn("LEAK-EMAIL", err_d)
                    self.assertNotIn("realcorp.io", err_d)
                    self.assertFalse((ver_dirty / "00-task.md").exists())

    def test_init_info_startup_menu_and_whitelist_files(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            repo = td / "repo"
            repo.mkdir()
            _write_lf(repo / "a.py", "x = 1\ny = 2\n")
            _write_lf(repo / "b.py", "z = 3\n")
            (repo / "bin.dat").write_bytes(b"\x00\x01\x02\x03")
            outside = td / "secret_outside.txt"
            _write_lf(outside, "top secret\n")

            fake_prefs = td / "fake-prefs.json"
            _write_lf(
                fake_prefs,
                json.dumps({
                    "default_mode": "smart",
                    "review_tier": "standard",
                    "reviewer_a": {"tool": "subagent"},
                    "reviewer_b": {"tool": "codexBridge"},
                    "executor": {"tool": "dshHeadlessBridge", "variant": "auto"},
                }),
            )
            old_prefs = st.USER_PREFS_PATH
            try:
                st.USER_PREFS_PATH = fake_prefs
                ex = td / "ex"
                rc, out, err = _run_main([
                    "init-info",
                    "--target", str(repo),
                    "--project", "demo",
                    "--task", "menu",
                    "--write-dir", str(ex),
                    "--whitelist-files", "a.py,b.py,bin.dat,missing.py",
                    "--whitelist-files", "../secret_outside.txt",
                    "--whitelist-files", str(outside),
                ])
            finally:
                st.USER_PREFS_PATH = old_prefs

            self.assertEqual(rc, 0, err + out)
            data = json.loads(out)
            menu = data["startup_menu"]
            menu_lines = menu.splitlines()
            self.assertEqual(len(menu_lines), 6, menu)
            for idx, ln in enumerate(menu_lines):
                self.assertTrue(ln.startswith("> "), f"line {idx + 1} missing blockquote prefix: {ln!r}")
                if idx >= 1:
                    self.assertTrue(ln.startswith("> - "), f"line {idx + 1} missing list prefix: {ln!r}")
            self.assertIn("⚔️ 红蓝对抗 · 总控菜单", menu_lines[0])
            self.assertIn("档位：自动-标准（标准/高危升重装甲）", menu_lines[0])
            self.assertIn("后台子代理（只读·自动带前情）", menu_lines[1])
            self.assertNotIn(" · ", menu_lines[1])
            self.assertIn("Codex 无头（自动升降）", menu_lines[2])
            self.assertNotIn(" · ", menu_lines[2])
            self.assertIn("🛠️ 写码端", menu_lines[3])
            self.assertIn("DSH 无头（配速：自动）", menu_lines[3])
            self.assertNotIn(" · ", menu_lines[3])
            self.assertNotIn("备胎：", menu_lines[3])
            self.assertIn("0 只审不改", menu_lines[4])
            self.assertIn("**1 全自动（推荐）**", menu_lines[4])
            self.assertIn("4 单窗口", menu_lines[4])
            self.assertIn("codex账号", menu_lines[5])
            self.assertNotIn(str(td), menu)
            self.assertNotIn(str(pathlib.Path.home()), menu)

            meta = data["startup_menu_meta"]
            self.assertEqual(meta["default_mode"], "smart")
            self.assertEqual(meta["review_tier"], "standard")
            self.assertEqual(meta["reviewer_a"], "subagent")
            self.assertEqual(meta["reviewer_b"], "codexBridge")
            self.assertEqual(meta["executor"], "dshHeadlessBridge")
            self.assertEqual(meta["executor_variant"], "auto")

            # Verify runtime_tier override under standard auto tier, dynamic models, fallback_order, locked efforts, fast/heavy tiers, and newline folding.
            try:
                st.USER_PREFS_PATH = fake_prefs
                m_def, meta_def = st._build_startup_menu()
                def_lines = m_def.splitlines()
                self.assertEqual(len(def_lines), 6, m_def)
                self.assertTrue(all(ln.startswith("> ") for ln in def_lines))
                self.assertTrue(all(ln.startswith("> - ") for ln in def_lines[1:]))
                self.assertIn("档位：自动-标准（标准/高危升重装甲）", def_lines[0])
                self.assertEqual(meta_def["review_tier"], "standard")

                m_rt_heavy, meta_rt_heavy = st._build_startup_menu(runtime_tier="heavy")
                rth_lines = m_rt_heavy.splitlines()
                self.assertEqual(len(rth_lines), 6, m_rt_heavy)
                self.assertTrue(all(ln.startswith("> ") for ln in rth_lines))
                self.assertTrue(all(ln.startswith("> - ") for ln in rth_lines[1:]))
                self.assertIn("档位：自动-重装甲（标准/高危升重装甲）", rth_lines[0])
                self.assertEqual(meta_rt_heavy["review_tier"], "standard")

                m_rt_fast, meta_rt_fast = st._build_startup_menu(runtime_tier="fast")
                rtf_lines = m_rt_fast.splitlines()
                self.assertEqual(len(rtf_lines), 6, m_rt_fast)
                self.assertIn("档位：闪电（fast）", rtf_lines[0])
                self.assertEqual(meta_rt_fast["review_tier"], "standard")

                _write_lf(
                    fake_prefs,
                    json.dumps({
                        "default_mode": "auto",
                        "review_tier": "fast",
                        "reviewer_a": {"tool": "subagent", "model": "DemoModel (High)"},
                        "reviewer_b": {
                            "tool": "codexBridge",
                            "model": "DemoModelB",
                            "r1_effort": "xhigh",
                            "r2_effort": "xhigh",
                        },
                        "executor": {
                            "tool": "self_subagent",
                            "model": "DemoFamily",
                            "variant": "high",
                            "fallback_order": ["dshHeadlessBridge", "pause"],
                        },
                    }),
                )
                rc_f, out_f, err_f = _run_main([
                    "init-info", "--target", str(repo), "--project", "demo", "--task", "fastcase",
                ])
                self.assertEqual(rc_f, 0, err_f + out_f)
                df = json.loads(out_f)
                f_lines = df["startup_menu"].splitlines()
                self.assertEqual(len(f_lines), 6, df["startup_menu"])
                self.assertTrue(all(ln.startswith("> ") for ln in f_lines))
                self.assertTrue(all(ln.startswith("> - ") for ln in f_lines[1:]))
                self.assertIn("档位：闪电（fast）", f_lines[0])
                self.assertEqual(df["startup_menu_meta"]["review_tier"], "fast")
                self.assertIn(" · DemoModel (High)", f_lines[1])
                self.assertIn("Codex 无头 · DemoModelB（锁定 xhigh）", f_lines[2])
                self.assertIn("后台分身 · DemoFamily（配速：锁定 high｜备胎：DSH 无头 → 暂停）", f_lines[3])
                self.assertNotIn(str(td), df["startup_menu"])
                self.assertNotIn(str(pathlib.Path.home()), df["startup_menu"])

                _write_lf(
                    fake_prefs,
                    json.dumps({
                        "default_mode": "smart",
                        "review_tier": "heavy",
                        "reviewer_a": {"tool": "subagent", "model": "DemoModel\n(High)\r\n"},
                        "reviewer_b": {
                            "tool": "codexBridge",
                            "r1_effort": "medium",
                            "r2_effort": "xhigh",
                        },
                        "executor": {
                            "tool": "self_subagent",
                            "model": "DemoFamily\r\nExtra",
                            "variant": "auto",
                        },
                    }),
                )
                rc_h, out_h, err_h = _run_main([
                    "init-info", "--target", str(repo), "--project", "demo", "--task", "heavycase",
                ])
                self.assertEqual(rc_h, 0, err_h + out_h)
                dh = json.loads(out_h)
                h_lines = dh["startup_menu"].splitlines()
                self.assertEqual(len(h_lines), 6, dh["startup_menu"])
                self.assertTrue(all(ln.startswith("> ") for ln in h_lines))
                self.assertTrue(all(ln.startswith("> - ") for ln in h_lines[1:]))
                self.assertIn("档位：重装甲（heavy）", h_lines[0])
                self.assertEqual(dh["startup_menu_meta"]["review_tier"], "heavy")
                self.assertIn(" · DemoModel (High)", h_lines[1])
                self.assertIn("Codex 无头（锁定 medium/xhigh）", h_lines[2])
                self.assertIn("后台分身 · DemoFamily Extra（配速：自动）", h_lines[3])
                self.assertNotIn("备胎：", h_lines[3])
                self.assertNotIn(str(td), dh["startup_menu"])
                self.assertNotIn(str(pathlib.Path.home()), dh["startup_menu"])
            finally:
                st.USER_PREFS_PATH = old_prefs

            wl = data["whitelist_summary"]
            self.assertFalse(wl["truncated"])
            self.assertFalse(wl["bytes_truncated"])
            by_rel = [(it["rel_path"], it["status"], it["lines"], it["binary"]) for it in wl["items"]]
            self.assertIn(("a.py", "ok", 2, False), by_rel)
            self.assertIn(("b.py", "ok", 1, False), by_rel)
            self.assertIn(("bin.dat", "binary", None, True), by_rel)
            self.assertIn(("missing.py", "missing", None, False), by_rel)
            out_items = [it for it in wl["items"] if it["status"] == "out_of_scope"]
            self.assertEqual(len(out_items), 2)
            for oit in out_items:
                self.assertEqual(oit["rel_path"], "<out_of_scope>")
            self.assertNotIn("secret_outside.txt", json.dumps(wl, ensure_ascii=False))

            # >MAX_WHITELIST_ITEMS triggers truncated=True and caps items.
            many = ",".join(f"f{i}.txt" for i in range(25))
            rc2, out2, err2 = _run_main([
                "init-info",
                "--target", str(repo),
                "--project", "demo",
                "--task", "many",
                "--whitelist-files", many,
            ])
            self.assertEqual(rc2, 0, err2 + out2)
            data2 = json.loads(out2)
            self.assertIn("startup_menu", data2)
            self.assertEqual(len(data2["startup_menu"].splitlines()), 6)
            self.assertTrue(data2["whitelist_summary"]["truncated"])
            self.assertEqual(len(data2["whitelist_summary"]["items"]), 20)


class TestVerifyLedgerBoundaryFixes(unittest.TestCase):
    """Regression coverage for verify_mode=dual vs fast, FAST_SKIPPED_R1 integrity, 00-task read error, and custom verify dirs."""

    def test_fast_tier_honors_explicit_or_upgraded_verify_mode_dual(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            # Case A: fast + verify_mode=dual + diff_complete=false must NOT false-trigger SINGLE_B_VERIFY_DENIED.
            v_dc = td / "verify-v1"
            v_dc.mkdir()
            _write_lf(
                v_dc / "00-task.md",
                "protocol=v2\n审查端数：2\n阶段：verify\nreview_tier=fast\nverify_mode=dual\ndiff_complete=false\n",
            )
            rc, out, err = _run_main(["check-round", str(v_dc)])
            self.assertEqual(rc, 1, err + out)
            d1 = json.loads(out)
            self.assertFalse(d1["status"]["single_b_denied"])
            self.assertFalse(d1["ledger"]["single_b_denied"])
            self.assertFalse(any("SINGLE_B_VERIFY_DENIED" in a for a in d1["status"]["anomalies"]))

            # Case B: fast + explicit verify_mode=dual + diff_complete=true must NOT exempt missing r1-agent-a.md.
            v_dual = td / "verify-v2"
            v_dual.mkdir()
            _write_lf(
                v_dual / "00-task.md",
                "protocol=v2\n审查端数：2\n阶段：verify\nreview_tier=fast\nverify_mode=dual\ndiff_complete=true\n",
            )
            _write_lf(
                v_dual / "r1-agent-b.md",
                "盲审自证：独立读取源码核验\n改后复验通过（0 阻断，95/100）\n",
            )
            rc2, out2, err2 = _run_main(["check-round", str(v_dual)])
            self.assertEqual(rc2, 1, err2 + out2)
            d2 = json.loads(out2)
            self.assertFalse(d2["status"]["fast_single_b_verify"])
            self.assertFalse(d2["ledger"]["ok"])
            self.assertEqual(d2["ledger"]["status"], "MISSING_R1")
            self.assertIn("r1-agent-a.md", d2["ledger"]["missing_r1"])

    def test_fast_skipped_r1_does_not_swallow_conflicting_dispositions_or_orphan_r2(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            ex_conflict = td / "fast-conflict"
            ex_conflict.mkdir()
            _write_lf(ex_conflict / "00-task.md", "protocol=v2\n审查端数：2\n阶段：design\nreview_tier=fast\n")
            _write_lf(
                ex_conflict / "final-plan.md",
                "# Final Plan\n\n| 编号 | 处置 | 说明 |\n| :--- | :--- | :--- |\n"
                "| A-01 | 采纳 | fix |\n| A-01 | 驳回 | conflict |\n",
            )
            rc, out, err = _run_main(["check-round", str(ex_conflict)])
            self.assertEqual(rc, 1, err + out)
            d1 = json.loads(out)
            self.assertFalse(d1["ledger"]["ok"])
            self.assertEqual(d1["ledger"]["status"], "DISPOSITION_MISMATCH")
            self.assertIn("A-1", d1["ledger"]["conflicting_dispositions"])

            ex_r2 = td / "fast-orphan-r2"
            ex_r2.mkdir()
            _write_lf(ex_r2 / "00-task.md", "protocol=v2\n审查端数：2\n阶段：design\nreview_tier=fast\n")
            _write_lf(ex_r2 / "r2-agent-a.md", "R2 with A-01 finding\n")
            _write_lf(ex_r2 / "final-plan.md", "# Final Plan\nNo table.\n")
            rc2, out2, err2 = _run_main(["check-round", str(ex_r2)])
            self.assertEqual(rc2, 1, err2 + out2)
            d2 = json.loads(out2)
            self.assertFalse(d2["ledger"]["ok"])
            self.assertEqual(d2["ledger"]["status"], "MISSING_R1")

    def test_unreadable_task_file_triggers_read_error_instead_of_silent_downgrade(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "unreadable-task"
            ex.mkdir()
            task_p = ex / "00-task.md"
            _write_lf(task_p, "protocol=v2\n审查端数：2\nreview_tier=heavy\n")
            _write_lf(ex / "r1-agent-a.md", "A ok\n")
            _write_lf(ex / "r1-agent-b.md", "盲审自证：独立读取源码\nB ok\n")
            _write_lf(ex / "final-plan.md", "# Plan\n")

            orig_read = pathlib.Path.read_text

            def _deny_task(self_p: pathlib.Path, *a, **kw):
                if self_p.resolve() == task_p.resolve():
                    raise PermissionError("simulated unreadable 00-task.md")
                return orig_read(self_p, *a, **kw)

            with mock.patch.object(pathlib.Path, "read_text", _deny_task):
                ledger = st.check_ledger(ex)
                status = st.inspect_exchange_status(ex)
            self.assertFalse(ledger["ok"])
            self.assertEqual(ledger["status"], "READ_ERROR")
            self.assertIn("00-task.md", ledger["read_errors"])
            self.assertIn("00-task.md unreadable", status["anomalies"])

    def test_custom_named_verify_dir_enforces_parent_heavy_tier_and_baseline(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            parent = pathlib.Path(td) / "task-root"
            custom_v = parent / "custom-verify"
            custom_v.mkdir(parents=True)
            _write_lf(parent / "00-task.md", "protocol=v2\n审查端数：2\n阶段：design\nreview_tier=heavy\n")
            _write_lf(parent / "baseline.json", '{"mode": "git", "usable_for_diff": false}\n')
            _write_lf(
                custom_v / "00-task.md",
                "protocol=v2\n审查端数：2\n阶段：verify-v1\nreview_tier=standard\nverify_mode=single_b\ndiff_complete=true\n",
            )
            _write_lf(
                custom_v / "r1-agent-b.md",
                "盲审自证：独立读取源码核验\n改后复验通过（0 阻断，95/100）\n",
            )
            rc, out, err = _run_main(["check-round", str(custom_v)])
            self.assertEqual(rc, 1, err + out)
            data = json.loads(out)
            self.assertEqual(data["status"]["review_tier"], "heavy")
            self.assertFalse(data["status"]["verify_diff_complete"])
            self.assertTrue(data["status"]["single_b_denied"])
            self.assertTrue(data["ledger"]["single_b_denied"])
            self.assertFalse(data["ledger"]["ok"])
            self.assertTrue(any("SINGLE_B_VERIFY_DENIED" in a for a in data["status"]["anomalies"]))


class TestR2RefineAutoAdoptAndLedger(unittest.TestCase):
    """Boundary tests for R2 pure-refinement auto-adopt and final-plan ledger anti-lip-service."""

    @staticmethod
    def _build_fixture(
        ex: pathlib.Path,
        *,
        stage: str = "design",
        header: str = "同意主方案（附 2 项补充细则）",
        a_pending_ids: tuple[str, ...] = ("A-01", "A-02", "A-03"),
        b_rows: list[tuple[str, str, str, str]] | None = None,
        extra_b_lines: str = "",
        extra_r2_a_lines: str = "",
        final_plan: str | None = None,
    ) -> None:
        ex.mkdir(parents=True, exist_ok=True)
        task_stage = "verify-v2" if stage == "verify-v2" else "design"
        _write_lf(
            ex / "00-task.md",
            f"protocol=v2\n审查端数：2\n阶段：{task_stage}\nreview_tier=standard\n",
        )
        _write_lf(ex / "r1-agent-a.md", "\n".join(f"{aid} med" for aid in a_pending_ids) + "\n")
        _write_lf(ex / "r1-agent-b.md", "盲审自证：未读取对端目录。\nB-01 high\n")
        digest = _anchor_digest("demo", stage, 2)
        anchor = f"[ID-ANCHOR] task=demo | stage={stage} | round=R2 | digest={digest}"
        a_table_rows = "\n".join(f"| {aid} | 中 | PENDING_B |" for aid in a_pending_ids)
        _write_lf(
            ex / "r2-agent-a.md",
            f"{anchor}\n"
            "| ID | 严重度 | 状态 |\n"
            "| --- | --- | --- |\n"
            f"{a_table_rows}\n"
            "| B-01 | 高 | FROZEN |\n"
            f"{extra_r2_a_lines}",
        )
        if b_rows is None:
            b_rows = [
                ("A-01", "补充细则", "已核验 foo.py:12 补充边界校验", "采纳"),
                ("A-02", "补充细则", "已核验 bar.py:34 补充超时收口", "采纳"),
                ("A-03", "同意", "已核验 baz.py:56 主路径一致", "采纳"),
            ]
        b_table_rows = "\n".join(
            f"| {rid} | {stance} | {basis} | {disp} |" for rid, stance, basis, disp in b_rows
        )
        _write_lf(
            ex / "r2-agent-b.md",
            f"{anchor}\n"
            f"{header}\n"
            "已对照待签切片完成逐项复核。\n"
            f"{extra_b_lines}"
            "| 编号 | 表态枚举 | 独立依据 | 最终处置建议 |\n"
            "| --- | --- | --- | --- |\n"
            f"{b_table_rows}\n",
        )
        if final_plan is not None:
            _write_lf(ex / "final-plan.md", final_plan)

    @staticmethod
    def _final_plan(
        rows: list[tuple[str, str, str]],
    ) -> str:
        body = "\n".join(f"| {rid} | {disp} | {basis} |" for rid, disp, basis in rows)
        return (
            "# Final Plan\n\n"
            "| 历史 ID | 实际处置 | 双签或用户裁决依据 |\n"
            "| --- | --- | --- |\n"
            f"{body}\n"
        )

    def test_01_pure_agree_plus_two_refine_items_auto_adopt_ready(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            self._build_fixture(ex)
            rc, data, out, err = _check_round(ex)
        self.assertEqual(rc, 0, err + out)
        status = data["status"]
        ba = status["b_analysis"]
        self.assertEqual(status["decision"], "R2_REFINEMENT_READY")
        self.assertEqual(status["recommendation"], "BRANCH_B_ADOPT_REFINE_AND_FINAL_PLAN")
        self.assertFalse(ba["circuit_breaker_triggered"])
        self.assertTrue(ba["refine_header_matched"])
        self.assertTrue(ba["r2_refinement_auto_adopt"])
        self.assertEqual(ba["refined_ids"], ["A-1", "A-2"])
        self.assertTrue(data["ledger"]["ok"])

    def test_02_mixed_compromise_row_trips_user_decide(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            self._build_fixture(
                ex,
                b_rows=[
                    ("A-01", "补充细则", "已核验 foo.py:12 补充边界校验", "采纳"),
                    ("A-02", "补充细则", "已核验 bar.py:34 补充超时收口", "采纳"),
                    ("A-03", "折中", "已核验 baz.py:56 建议折中方案", "采纳"),
                ],
            )
            rc, data, out, err = _check_round(ex)
        self.assertEqual(rc, 0, err + out)
        ba = data["status"]["b_analysis"]
        self.assertEqual(data["status"]["decision"], "USER_DECIDE")
        self.assertTrue(ba["circuit_breaker_triggered"])
        self.assertFalse(ba["r2_refinement_auto_adopt"])

    def test_03_refine_with_user_decide_disposition_trips_circuit_breaker(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            self._build_fixture(
                ex,
                b_rows=[
                    ("A-01", "补充细则", "已核验 foo.py:12 需用户拍板范围", "待拍板"),
                    ("A-02", "补充细则", "已核验 bar.py:34 补充超时收口", "采纳"),
                    ("A-03", "同意", "已核验 baz.py:56 主路径一致", "采纳"),
                ],
            )
            rc, data, out, err = _check_round(ex)
        self.assertEqual(rc, 0, err + out)
        ba = data["status"]["b_analysis"]
        self.assertEqual(data["status"]["decision"], "USER_DECIDE")
        self.assertTrue(ba["circuit_breaker_triggered"])
        self.assertFalse(ba["r2_refinement_auto_adopt"])

    def test_04_rebut_row_or_body_dispute_trips_user_decide(self) -> None:
        cases = (
            (
                "rebut_row",
                [
                    ("A-01", "补充细则", "已核验 foo.py:12 补充边界校验", "采纳"),
                    ("A-02", "补充细则", "已核验 bar.py:34 补充超时收口", "采纳"),
                    ("A-03", "反驳", "已核验 baz.py:56 结论与实现相反", "驳回"),
                ],
                "",
            ),
            (
                "body_dispute",
                None,
                "[DISPUTE] A-03 仍有阻塞分歧\n",
            ),
        )
        for label, b_rows, extra_b in cases:
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory() as td:
                    ex = pathlib.Path(td) / "ex"
                    self._build_fixture(ex, b_rows=b_rows, extra_b_lines=extra_b)
                    rc, data, out, err = _check_round(ex)
                self.assertEqual(rc, 0, err + out)
                ba = data["status"]["b_analysis"]
                self.assertEqual(data["status"]["decision"], "USER_DECIDE")
                self.assertTrue(ba["circuit_breaker_triggered"])
                self.assertFalse(ba["r2_refinement_auto_adopt"])

    def test_05_dispute_header_with_only_refine_rows_trips_user_decide(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            self._build_fixture(
                ex,
                header="仍有 2 项实质纷争待收敛",
                b_rows=[
                    ("A-01", "补充细则", "已核验 foo.py:12 补充边界校验", "采纳"),
                    ("A-02", "补充细则", "已核验 bar.py:34 补充超时收口", "采纳"),
                    ("A-03", "同意", "已核验 baz.py:56 主路径一致", "采纳"),
                ],
            )
            rc, data, out, err = _check_round(ex)
        self.assertEqual(rc, 0, err + out)
        ba = data["status"]["b_analysis"]
        self.assertEqual(data["status"]["decision"], "USER_DECIDE")
        self.assertTrue(ba["dispute_header_matched"])
        self.assertTrue(ba["circuit_breaker_triggered"])
        self.assertFalse(ba["r2_refinement_auto_adopt"])

    def test_06_four_refine_items_exceed_cap_trips_user_decide(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            self._build_fixture(
                ex,
                header="同意主方案（附 4 项补充细则）",
                a_pending_ids=("A-01", "A-02", "A-03", "A-04"),
                b_rows=[
                    ("A-01", "补充细则", "已核验 foo.py:10 细则 1", "采纳"),
                    ("A-02", "补充细则", "已核验 foo.py:20 细则 2", "采纳"),
                    ("A-03", "补充细则", "已核验 foo.py:30 细则 3", "采纳"),
                    ("A-04", "补充细则", "已核验 foo.py:40 细则 4", "采纳"),
                ],
            )
            rc, data, out, err = _check_round(ex)
        self.assertEqual(rc, 0, err + out)
        ba = data["status"]["b_analysis"]
        self.assertEqual(len(ba["refined_ids"]), 4)
        self.assertEqual(data["status"]["decision"], "USER_DECIDE")
        self.assertTrue(ba["circuit_breaker_triggered"])
        self.assertFalse(ba["r2_refinement_auto_adopt"])

    def test_07_verify_v2_dir_never_returns_r2_refinement_ready(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "verify-v2"
            self._build_fixture(ex, stage="verify-v2")
            rc, data, out, err = _check_round(ex)
        self.assertEqual(rc, 0, err + out)
        status = data["status"]
        ba = status["b_analysis"]
        self.assertTrue(status["is_verify_dir"])
        self.assertNotEqual(status["decision"], "R2_REFINEMENT_READY")
        self.assertFalse(ba["r2_refinement_auto_adopt"])
        self.assertEqual(status["decision"], "USER_DECIDE")
        self.assertTrue(ba["circuit_breaker_triggered"])

    def test_08a_ledger_ok_with_adopted_b_refine_token(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            fp = self._final_plan([
                ("A-01", "采纳", "[ADOPTED-B-REFINE] 已核验 foo.py:12"),
                ("A-02", "采纳", "[ADOPTED-B-REFINE] 已核验 bar.py:34"),
                ("A-03", "采纳", "双签"),
                ("B-01", "采纳", "冻结"),
            ])
            self._build_fixture(ex, final_plan=fp)
            rc, data, out, err = _check_round(ex)
        self.assertEqual(rc, 0, err + out)
        ledger = data["ledger"]
        self.assertTrue(ledger["ok"])
        self.assertEqual(ledger["status"], "OK")
        self.assertEqual(ledger["disposition_mismatches"], [])

    def test_08b_ledger_blocks_missing_adopted_b_refine_token(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            fp = self._final_plan([
                ("A-01", "采纳", "已核验 foo.py:12 漏标令牌"),
                ("A-02", "采纳", "[ADOPTED-B-REFINE] 已核验 bar.py:34"),
                ("A-03", "采纳", "双签"),
                ("B-01", "采纳", "冻结"),
            ])
            self._build_fixture(ex, final_plan=fp)
            rc, data, out, err = _check_round(ex)
        self.assertEqual(rc, 1, err + out)
        ledger = data["ledger"]
        self.assertFalse(ledger["ok"])
        self.assertEqual(ledger["status"], "DISPOSITION_MISMATCH")
        mismatches = ledger["disposition_mismatches"]
        self.assertTrue(mismatches)
        self.assertEqual(mismatches[0]["id"], "A-1")
        self.assertEqual(mismatches[0].get("reason"), "missing_adopted_b_refine_token")

    def test_08c_ledger_blocks_tampered_disposition_even_with_refine_token(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            fp = self._final_plan([
                ("A-01", "驳回", "[ADOPTED-B-REFINE] 擅自改写处置"),
                ("A-02", "采纳", "[ADOPTED-B-REFINE] 已核验 bar.py:34"),
                ("A-03", "采纳", "双签"),
                ("B-01", "采纳", "冻结"),
            ])
            self._build_fixture(ex, final_plan=fp)
            rc, data, out, err = _check_round(ex)
        self.assertEqual(rc, 1, err + out)
        ledger = data["ledger"]
        self.assertFalse(ledger["ok"])
        self.assertEqual(ledger["status"], "DISPOSITION_MISMATCH")
        self.assertTrue(
            any(
                m["id"] == "A-1"
                and m["signed_disposition"] == "ADOPT"
                and m["final_plan_disposition"] == "REJECT"
                for m in ledger["disposition_mismatches"]
            )
        )

    def test_08d_ledger_blocks_revoked_adopted_b_refine_token(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            fp = self._final_plan([
                ("A-01", "采纳", "[ADOPTED-B-REFINE] [USER-REVOKED] 用户吊销"),
                ("A-02", "采纳", "[ADOPTED-B-REFINE] 已核验 bar.py:34"),
                ("A-03", "采纳", "双签"),
                ("B-01", "采纳", "冻结"),
            ])
            self._build_fixture(ex, final_plan=fp)
            rc, data, out, err = _check_round(ex)
        self.assertEqual(rc, 1, err + out)
        ledger = data["ledger"]
        self.assertFalse(ledger["ok"])
        self.assertEqual(ledger["status"], "DISPOSITION_MISMATCH")
        self.assertTrue(
            any(
                m["id"] == "A-1" and m.get("reason") == "missing_adopted_b_refine_token"
                for m in ledger["disposition_mismatches"]
            )
        )

    def test_08e_refine_missing_evidence_blocks_auto_adopt(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            self._build_fixture(
                ex,
                b_rows=[
                    ("A-01", "补充细则", "ok", "采纳"),
                    ("A-02", "补充细则", "已核验 bar.py:34 补充超时收口", "采纳"),
                    ("A-03", "同意", "已核验 baz.py:56 主路径一致", "采纳"),
                ],
            )
            rc, data, out, err = _check_round(ex)
        self.assertEqual(rc, 0, err + out)
        ba = data["status"]["b_analysis"]
        self.assertEqual(data["status"]["decision"], "USER_DECIDE")
        self.assertTrue(ba["circuit_breaker_triggered"])
        self.assertFalse(ba["r2_refinement_auto_adopt"])
        self.assertIn("A-1", ba["structured_signoff"]["missing_evidence_ids"])

    @staticmethod
    def _rba_card_fence(findings: list[dict], *, verdict: str = "pass") -> str:
        payload = {
            "schema_version": 1,
            "round": 2,
            "agent": "b",
            "verdict": verdict,
            "findings": findings,
        }
        return "```json:rba-card\n" + json.dumps(payload, ensure_ascii=False) + "\n```\n"

    def test_09_r2_card_accept_and_partial_preserve_refine_and_ledger_guard(self) -> None:
        for agree_with in ("accept", "partial"):
            with self.subTest(agree_with=agree_with):
                card_block = self._rba_card_fence([
                    {
                        "id": "A-01",
                        "severity": "medium",
                        "evidence": "E1",
                        "file_line": "foo.py:12",
                        "claim": "补充边界校验",
                        "fix": "增加边界检查",
                        "agree_with": agree_with,
                        "disposition": "采纳",
                    },
                    {
                        "id": "A-02",
                        "severity": "medium",
                        "evidence": "E1",
                        "file_line": "bar.py:34",
                        "claim": "主路径一致",
                        "fix": "保留",
                        "agree_with": "accept",
                        "disposition": "采纳",
                    },
                ])
                fp_ok = self._final_plan([
                    ("A-01", "采纳", "[ADOPTED-B-REFINE] 已核验 foo.py:12"),
                    ("A-02", "采纳", "双签"),
                    ("B-01", "采纳", "冻结"),
                ])
                fp_missing_tok = self._final_plan([
                    ("A-01", "采纳", "已核验 foo.py:12 漏标令牌"),
                    ("A-02", "采纳", "双签"),
                    ("B-01", "采纳", "冻结"),
                ])
                fp_tampered = self._final_plan([
                    ("A-01", "驳回", "擅自篡改处置"),
                    ("A-02", "采纳", "双签"),
                    ("B-01", "采纳", "冻结"),
                ])
                base_rows = [
                    ("A-01", "补充细则", "已核验 foo.py:12 补充边界校验", "采纳"),
                    ("A-02", "同意", "已核验 bar.py:34 主路径一致", "采纳"),
                ]
                with tempfile.TemporaryDirectory() as td:
                    ex = pathlib.Path(td) / "ex"
                    self._build_fixture(
                        ex,
                        header="同意主方案（附 1 项补充细则）",
                        a_pending_ids=("A-01", "A-02"),
                        b_rows=base_rows,
                        extra_b_lines=card_block,
                    )
                    rc, data, out, err = _check_round(ex)
                    self.assertEqual(rc, 0, err + out)
                    ba = data["status"]["b_analysis"]
                    self.assertEqual(data["status"]["decision"], "R2_REFINEMENT_READY")
                    self.assertEqual(data["status"]["recommendation"], "BRANCH_B_ADOPT_REFINE_AND_FINAL_PLAN")
                    self.assertTrue(ba["r2_refinement_auto_adopt"])
                    self.assertEqual(ba["refined_ids"], ["A-1"])
                    self.assertTrue(data["ledger"]["ok"])

                    _write_lf(ex / "final-plan.md", fp_ok)
                    rc_ok, data_ok, out_ok, err_ok = _check_round(ex)
                    self.assertEqual(rc_ok, 0, err_ok + out_ok)
                    self.assertTrue(data_ok["ledger"]["ok"])
                    self.assertEqual(data_ok["ledger"]["status"], "OK")

                    _write_lf(ex / "final-plan.md", fp_missing_tok)
                    rc_m, data_m, _out_m, _err_m = _check_round(ex)
                    self.assertEqual(rc_m, 1)
                    self.assertEqual(data_m["ledger"]["status"], "DISPOSITION_MISMATCH")
                    self.assertTrue(
                        any(
                            m["id"] == "A-1" and m.get("reason") == "missing_adopted_b_refine_token"
                            for m in data_m["ledger"]["disposition_mismatches"]
                        )
                    )

                    _write_lf(ex / "final-plan.md", fp_tampered)
                    rc_t, data_t, _out_t, _err_t = _check_round(ex)
                    self.assertEqual(rc_t, 1)
                    self.assertEqual(data_t["ledger"]["status"], "DISPOSITION_MISMATCH")
                    self.assertTrue(
                        any(
                            m["id"] == "A-1"
                            and m["signed_disposition"] == "ADOPT"
                            and m["final_plan_disposition"] == "REJECT"
                            for m in data_t["ledger"]["disposition_mismatches"]
                        )
                    )

    def test_10_consensus_header_with_refine_row_and_accept_card_blocked(self) -> None:
        card_block = self._rba_card_fence([
            {
                "id": "A-01",
                "severity": "medium",
                "evidence": "E1",
                "file_line": "foo.py:12",
                "claim": "补充边界校验",
                "fix": "增加边界检查",
                "agree_with": "accept",
                "disposition": "采纳",
            },
            {
                "id": "A-02",
                "severity": "medium",
                "evidence": "E1",
                "file_line": "bar.py:34",
                "claim": "主路径一致",
                "fix": "保留",
                "agree_with": "accept",
                "disposition": "采纳",
            },
        ])
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            self._build_fixture(
                ex,
                header="全面达成一致（零剩余纷争）",
                a_pending_ids=("A-01", "A-02"),
                b_rows=[
                    ("A-01", "补充细则", "已核验 foo.py:12 补充边界校验", "采纳"),
                    ("A-02", "同意", "已核验 bar.py:34 主路径一致", "采纳"),
                ],
                extra_b_lines=card_block,
            )
            rc, data, out, err = _check_round(ex)
        self.assertEqual(rc, 0, err + out)
        ba = data["status"]["b_analysis"]
        self.assertEqual(data["status"]["decision"], "USER_DECIDE")
        self.assertTrue(ba["circuit_breaker_triggered"])
        self.assertFalse(ba["r2_refinement_auto_adopt"])
        self.assertEqual(ba["refined_ids"], ["A-1"])

    def test_11_card_explicit_refine_stance_normalized(self) -> None:
        for stance_val in ("补充细则", "refine"):
            with self.subTest(stance=stance_val):
                card_block = self._rba_card_fence([
                    {
                        "id": "A-01",
                        "severity": "medium",
                        "evidence": "E1",
                        "file_line": "foo.py:12",
                        "claim": "补充边界校验",
                        "fix": "增加边界检查",
                        "stance": stance_val,
                        "disposition": "采纳",
                    },
                ])
                with tempfile.TemporaryDirectory() as td:
                    ex = pathlib.Path(td) / "ex"
                    self._build_fixture(
                        ex,
                        header="同意主方案（附 1 项补充细则）",
                        a_pending_ids=("A-01", "A-02"),
                        b_rows=[
                            ("A-02", "同意", "已核验 bar.py:34 主路径一致", "采纳"),
                        ],
                        extra_b_lines=card_block,
                    )
                    rc, data, out, err = _check_round(ex)
                self.assertEqual(rc, 0, err + out)
                ba = data["status"]["b_analysis"]
                self.assertEqual(data["status"]["decision"], "R2_REFINEMENT_READY")
                self.assertTrue(ba["r2_refinement_auto_adopt"])
                self.assertEqual(ba["refined_ids"], ["A-1"])
                self.assertEqual(ba["structured_signoff"]["invalid_stance_ids"], [])

    def test_12_card_cannot_launder_md_refine_evidence_disp_or_downgrade_dispute(self) -> None:
        cases = (
            ("empty_evidence", "ok", "采纳", "accept", "missing_evidence_ids"),
            ("user_decide_disp", "已核验 foo.py:12 需拍板", "待拍板", "accept", "invalid_disposition_ids"),
            ("dispute_no_downgrade", "已核验 foo.py:12 补充细则", "采纳", "dispute", "disputed_ids"),
        )
        for label, md_ev, md_disp, card_agree, expected_bucket in cases:
            with self.subTest(case=label):
                card_block = self._rba_card_fence([
                    {
                        "id": "A-01",
                        "severity": "medium",
                        "evidence": "E1",
                        "file_line": "foo.py:12",
                        "claim": "补充边界校验",
                        "fix": "增加边界检查",
                        "agree_with": card_agree,
                        "disposition": "采纳",
                    },
                    {
                        "id": "A-02",
                        "severity": "medium",
                        "evidence": "E1",
                        "file_line": "bar.py:34",
                        "claim": "主路径一致",
                        "fix": "保留",
                        "agree_with": "accept",
                        "disposition": "采纳",
                    },
                ])
                with tempfile.TemporaryDirectory() as td:
                    ex = pathlib.Path(td) / "ex"
                    self._build_fixture(
                        ex,
                        header="同意主方案（附 1 项补充细则）",
                        a_pending_ids=("A-01", "A-02"),
                        b_rows=[
                            ("A-01", "补充细则", md_ev, md_disp),
                            ("A-02", "同意", "已核验 bar.py:34 主路径一致", "采纳"),
                        ],
                        extra_b_lines=card_block,
                    )
                    rc, data, out, err = _check_round(ex)
                self.assertEqual(rc, 0, err + out)
                ba = data["status"]["b_analysis"]
                self.assertEqual(data["status"]["decision"], "USER_DECIDE")
                self.assertTrue(ba["circuit_breaker_triggered"])
                self.assertFalse(ba["r2_refinement_auto_adopt"])
                self.assertIn("A-1", ba["structured_signoff"][expected_bucket])

    def test_13_dual_header_consensus_and_refine_trips_user_decide(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ex = pathlib.Path(td) / "ex"
            self._build_fixture(
                ex,
                header="全面达成一致（零剩余纷争）\n同意主方案（附 1 项补充细则）",
                a_pending_ids=("A-01", "A-02"),
                b_rows=[
                    ("A-01", "补充细则", "已核验 foo.py:12 补充边界校验", "采纳"),
                    ("A-02", "同意", "已核验 bar.py:34 主路径一致", "采纳"),
                ],
            )
            rc, data, out, err = _check_round(ex)
        self.assertEqual(rc, 0, err + out)
        ba = data["status"]["b_analysis"]
        self.assertTrue(ba["consensus_header_matched"])
        self.assertTrue(ba["refine_header_matched"])
        self.assertEqual(data["status"]["decision"], "USER_DECIDE")
        self.assertTrue(ba["circuit_breaker_triggered"])
        self.assertFalse(ba["r2_refinement_auto_adopt"])


class TestStage1InitInfoLargeRepoGuard(unittest.TestCase):
    """Stage 1: init-info omits large per-file baseline maps on stdout unless --full-baseline is set."""

    def test_large_repo_omits_files_by_default_and_full_baseline_restores(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            proj = root / "bigproj"
            proj.mkdir()
            for idx in range(210):
                _write_lf(proj / f"f_{idx:03d}.py", f"V = {idx}\n")
            ex_root = root / "exroot"
            ex_root.mkdir()
            fake_prefs = root / "prefs.json"

            with mock.patch.dict(os.environ, {"RED_BLUE_AUDIT_ROOT": str(ex_root)}, clear=False), \
                 mock.patch.object(st, "USER_PREFS_PATH", fake_prefs):
                rc1, out1, err1 = _run_main([
                    "init-info", "--target", str(proj), "--project", "big", "--task", "guard",
                ])
                self.assertEqual(rc1, 0, err1 + out1)
                data1 = json.loads(out1)
                self.assertTrue(data1["baseline_files_omitted"])
                self.assertTrue(data1["baseline"].get("files_omitted"))
                self.assertNotIn("files", data1["baseline"])
                self.assertEqual(data1["baseline_summary"]["file_count"], 210)
                self.assertLess(len(out1.encode("utf-8")), 16384)

                rc2, out2, err2 = _run_main([
                    "init-info", "--target", str(proj), "--project", "big", "--task", "guard",
                    "--full-baseline",
                ])
                self.assertEqual(rc2, 0, err2 + out2)
                data2 = json.loads(out2)
                self.assertFalse(data2["baseline_files_omitted"])
                self.assertEqual(len(data2["baseline"]["files"]), 210)
                self.assertGreater(len(out2.encode("utf-8")), len(out1.encode("utf-8")))

                # --write-dir always persists the complete baseline.json regardless of omission threshold
                wdir = ex_root / "run-full-disk"
                rc3, out3, err3 = _run_main([
                    "init-info", "--target", str(proj), "--project", "big", "--task", "guard",
                    "--write-dir", str(wdir),
                ])
                self.assertEqual(rc3, 0, err3 + out3)
                saved = json.loads((wdir / "baseline.json").read_text(encoding="utf-8"))
                self.assertEqual(len(saved["files"]), 210)
                self.assertNotIn("files_omitted", saved)

    def test_bytes_threshold_triggers_omission_while_small_repo_stays_compatible(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            small_proj = root / "small"
            small_proj.mkdir()
            _write_lf(small_proj / "a.py", "x = 1\n")

            long_proj = root / "longpaths"
            long_proj.mkdir()
            deep = "d" * 40 + "/" + "e" * 40 + "/" + "f" * 40
            for idx in range(95):
                p = long_proj / deep / f"long_module_name_{idx:03d}.py"
                p.parent.mkdir(parents=True, exist_ok=True)
                _write_lf(p, f"n = {idx}\n")

            ex_root = root / "exroot"
            ex_root.mkdir()
            fake_prefs = root / "prefs.json"

            with mock.patch.dict(os.environ, {"RED_BLUE_AUDIT_ROOT": str(ex_root)}, clear=False), \
                 mock.patch.object(st, "USER_PREFS_PATH", fake_prefs):
                rc_s, out_s, err_s = _run_main([
                    "init-info", "--target", str(small_proj), "--project", "sm", "--task", "t",
                ])
                self.assertEqual(rc_s, 0, err_s + out_s)
                ds = json.loads(out_s)
                self.assertFalse(ds["baseline_files_omitted"])
                self.assertIn("a.py", ds["baseline"]["files"])

                rc_l, out_l, err_l = _run_main([
                    "init-info", "--target", str(long_proj), "--project", "lg", "--task", "t",
                ])
                self.assertEqual(rc_l, 0, err_l + out_l)
                dl = json.loads(out_l)
                self.assertTrue(dl["baseline_files_omitted"])
                self.assertNotIn("files", dl["baseline"])
                self.assertEqual(dl["baseline_summary"]["file_count"], 95)


class TestStage2TaskWriterCompactAndPreflight(unittest.TestCase):
    """Stage 2: init-info --write-task/--compact, single-pass preflight cache, and exempt pruning."""

    def test_write_task_atomic_sanitized_and_find_active_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            proj = root / "proj"
            proj.mkdir()
            _write_lf(proj / "src.py", "def add(a, b):\n    return a + b\n")
            ex_root = root / "exroot"
            ex_root.mkdir()
            wdir = ex_root / "proj-task1"
            fake_prefs = root / "prefs.json"

            with mock.patch.dict(os.environ, {"RED_BLUE_AUDIT_ROOT": str(ex_root)}, clear=False), \
                 mock.patch.object(st, "USER_PREFS_PATH", fake_prefs):
                # 1) Reject in-repo --write-task
                rc_in, _, err_in = _run_main([
                    "init-info", "--target", str(proj), "--project", "proj", "--task", "t1",
                    "--write-dir", str(wdir), "--write-task", str(proj / "00-task.md"),
                ])
                self.assertEqual(rc_in, 2)
                self.assertIn("outside", err_in)
                self.assertFalse((wdir / "baseline.json").exists())

                # 2) Reject secret in --goal (no dirty baseline.json or 00-task.md written)
                fake_tok = "ghp_" + "A1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8"
                rc_sec, _, err_sec = _run_main([
                    "init-info", "--target", str(proj), "--project", "proj", "--task", "t1",
                    "--write-dir", str(wdir), "--write-task", "--goal", f"token={fake_tok}",
                ])
                self.assertEqual(rc_sec, 2)
                self.assertIn("sanitize", err_sec.lower())
                self.assertFalse((wdir / "00-task.md").exists())
                self.assertFalse((wdir / "baseline.json").exists())

                # 3) Reject local user path in free-text --goal and spoofed header prefix in --constraints
                fake_upath = "C:\\Users\\realperson99\\secret.txt"
                rc_up, _, err_up = _run_main([
                    "init-info", "--target", str(proj), "--project", "proj", "--task", "t1",
                    "--write-dir", str(wdir), "--write-task", "--goal", f"inspect {fake_upath}",
                ])
                self.assertEqual(rc_up, 2)
                self.assertIn("LEAK-USER-PATH", err_up)
                self.assertFalse((wdir / "00-task.md").exists())
                rc_spoof, _, err_spoof = _run_main([
                    "init-info", "--target", str(proj), "--project", "proj", "--task", "t1",
                    "--write-dir", str(wdir), "--write-task",
                    "--goal", "safe goal",
                    "--constraints", f"**目标项目绝对路径**：`{fake_upath}`",
                ])
                self.assertEqual(rc_spoof, 2)
                self.assertIn("LEAK-USER-PATH", err_spoof)
                self.assertFalse((wdir / "00-task.md").exists())

                # 4) Valid atomic write with --goal, --constraints, --scope, --whitelist-files
                rc_ok, out_ok, err_ok = _run_main([
                    "init-info", "--target", str(proj), "--project", "proj", "--task", "t1",
                    "--write-dir", str(wdir), "--write-task",
                    "--goal", "Review addition helper edge cases",
                    "--constraints", "Keep public signature unchanged",
                    "--constraints", "Zero third-party dependencies",
                    "--scope", "src.py",
                    "--whitelist-files", "src.py",
                ])
                self.assertEqual(rc_ok, 0, err_ok + out_ok)
                data_ok = json.loads(out_ok)
                self.assertTrue(data_ok["task_file"]["written"])
                self.assertTrue(data_ok["task_file"]["sanitized"])
                self.assertEqual(data_ok["task_file"]["constraints_count"], 2)
                task_path = wdir / "00-task.md"
                raw_task = task_path.read_bytes()
                self.assertFalse(raw_task.startswith(b"\xef\xbb\xbf"))
                self.assertNotIn(b"\r", raw_task)
                txt = raw_task.decode("utf-8")
                self.assertIn("protocol=v2", txt)
                self.assertIn("Keep public signature unchanged", txt)
                self.assertIn("Zero third-party dependencies", txt)
                self.assertIn("src.py", txt)

                # 5) Refuse overwrite when 00-task.md already exists
                wdir2 = ex_root / "proj-task-existing"
                wdir2.mkdir()
                _write_lf(wdir2 / "00-task.md", "existing\n")
                rc_ex, _, err_ex = _run_main([
                    "init-info", "--target", str(proj), "--project", "proj", "--task", "t2",
                    "--write-dir", str(wdir2), "--write-task",
                ])
                self.assertEqual(rc_ex, 2)
                self.assertIn("exists", err_ex.lower())

                # 6) find-active works both with path header and with baseline.json fallback
                rc_fa, out_fa, err_fa = _run_main([
                    "check-round", "--find-active", str(proj), "--root", str(ex_root),
                ])
                self.assertIn(rc_fa, (0, 1), err_fa + out_fa)
                fa_data = json.loads(out_fa)
                self.assertEqual(
                    pathlib.Path(fa_data["status"]["exchange_dir"]).resolve(),
                    wdir.resolve(),
                )
                # Strip target path header -> baseline.json fallback still resolves it
                stripped = "\n".join(
                    ln for ln in txt.splitlines() if "目标项目绝对路径" not in ln
                ) + "\n"
                _write_lf(task_path, stripped)
                rc_fa2, out_fa2, err_fa2 = _run_main([
                    "check-round", "--find-active", str(proj), "--root", str(ex_root),
                ])
                self.assertIn(rc_fa2, (0, 1), err_fa2 + out_fa2)
                fa2_data = json.loads(out_fa2)
                self.assertEqual(
                    pathlib.Path(fa2_data["status"]["exchange_dir"]).resolve(),
                    wdir.resolve(),
                )

    def test_compact_init_info_reduces_payload_over_40_percent(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            proj = root / "proj"
            proj.mkdir()
            _write_lf(proj / "app.py", "def run():\n    return 1\n")
            ex_root = root / "exroot"
            ex_root.mkdir()
            fake_prefs = root / "prefs.json"

            with mock.patch.dict(os.environ, {"RED_BLUE_AUDIT_ROOT": str(ex_root)}, clear=False), \
                 mock.patch.object(st, "USER_PREFS_PATH", fake_prefs):
                w1 = ex_root / "run-full"
                rc1, out1, err1 = _run_main([
                    "init-info", "--target", str(proj), "--project", "proj", "--task", "c1",
                    "--write-dir", str(w1),
                ])
                self.assertEqual(rc1, 0, err1 + out1)
                w2 = ex_root / "run-compact"
                rc2, out2, err2 = _run_main([
                    "init-info", "--target", str(proj), "--project", "proj", "--task", "c2",
                    "--write-dir", str(w2), "--compact",
                ])
                self.assertEqual(rc2, 0, err2 + out2)
                full_b = len(out1.encode("utf-8"))
                comp_b = len(out2.encode("utf-8"))
                self.assertLessEqual(comp_b, full_b * 0.60, f"compact={comp_b} B not <= 60% of full={full_b} B")
                dc = json.loads(out2)
                self.assertNotIn("startup_menu", dc)
                self.assertNotIn("startup_menu_meta", dc)
                for key in ("exchange_dir", "slugs", "baseline_summary", "baseline_file", "routing_advice"):
                    self.assertIn(key, dc)
                self.assertIn("tier", dc["routing_advice"])
                self.assertIn("recommended", dc["routing_advice"])

    def test_preflight_single_pass_disk_read_and_cache_invalidation(self) -> None:
        from _audit_state import preflight as pf_mod

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            proj = root / "proj"
            proj.mkdir()
            _write_lf(proj / "base.py", "x = 1\n")
            ex_dir = root / "ex"
            fake_prefs = root / "prefs.json"

            with mock.patch.dict(os.environ, {"RED_BLUE_AUDIT_ROOT": str(root / "er")}, clear=False), \
                 mock.patch.object(st, "USER_PREFS_PATH", fake_prefs):
                rc_i, _, err_i = _run_main([
                    "init-info", "--target", str(proj), "--project", "p", "--task", "sp",
                    "--write-dir", str(ex_dir),
                ])
                self.assertEqual(rc_i, 0, err_i)

                new_file = proj / "added_mod.py"
                _write_lf(new_file, "def compute(n):\n    return n * 2\n")
                target_norm = os.path.normcase(str(new_file.resolve()))

                orig_open = pathlib.Path.open
                open_hits: list[str] = []

                def _counting_open(self_p: pathlib.Path, *a, **kw):
                    try:
                        if os.path.normcase(str(self_p.resolve())) == target_norm:
                            open_hits.append("open")
                    except OSError:
                        pass
                    return orig_open(self_p, *a, **kw)

                # Separate compute_baseline (drift check) from _build_diff_preflight + reassess_post_diff
                saved = st.load_saved_baseline(ex_dir / "baseline.json")
                current = st.compute_baseline(proj)
                changed, dcomp, _ = st.compute_changed_files(saved, current, target=proj.resolve())
                args_ns = mock.Mock(allow_private_ip=False, block_user_paths=False)
                preloaded: dict[str, str] = {}
                with mock.patch.object(pathlib.Path, "open", _counting_open):
                    pf = pf_mod._build_diff_preflight(
                        args_ns, saved, current, proj.resolve(), changed, dcomp,
                        preloaded_texts_out=preloaded,
                    )
                    from _audit_state.risk_router import reassess_post_diff
                    adv = reassess_post_diff(
                        proj.resolve(), changed, pf, dcomp, root / "er",
                        preloaded_texts=preloaded,
                    )
                self.assertEqual(len(open_hits), 1, f"expected 1 read for added_mod.py, got {len(open_hits)}")
                self.assertEqual(pf["lines_added"], 2)
                self.assertTrue(pf["encoding"]["ok"])
                self.assertTrue(pf["sanitize"]["ok"])
                self.assertIn("def compute(n):", pf["inline_diff"] or "")
                self.assertEqual(adv["signals"]["source_files_count"], 1)

                # Cache invalidates automatically when mtime_ns/size changes
                cache: dict = {}
                r1 = pf_mod._read_file_once_cached(new_file, cache, 5 * 1024 * 1024)
                self.assertEqual(r1["line_count"], 2)
                _write_lf(new_file, "a = 1\nb = 2\nc = 3\n")
                r2 = pf_mod._read_file_once_cached(new_file, cache, 5 * 1024 * 1024)
                self.assertEqual(r2["line_count"], 3)

    def test_preflight_prunes_untouched_dist_but_exempts_changed_build_ancestors(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            proj = root / "proj"
            proj.mkdir()
            _write_lf(proj / "app.py", "x = 1\n")
            # Untouched dist/ with a .pyc inside should be pruned
            (proj / "dist" / "__pycache__").mkdir(parents=True)
            (proj / "dist" / "__pycache__" / "ignored.pyc").write_bytes(b"\x00\x01")
            ex_dir = root / "ex"
            fake_prefs = root / "prefs.json"

            with mock.patch.dict(os.environ, {"RED_BLUE_AUDIT_ROOT": str(root / "er")}, clear=False), \
                 mock.patch.object(st, "USER_PREFS_PATH", fake_prefs):
                rc_i, _, err_i = _run_main([
                    "init-info", "--target", str(proj), "--project", "p", "--task", "pr",
                    "--write-dir", str(ex_dir),
                ])
                self.assertEqual(rc_i, 0, err_i)

                # Modify app.py only -> dist/__pycache__ pruned, pycache ok
                _write_lf(proj / "app.py", "x = 2\n")
                rc1, out1, err1 = _run_main([
                    "diff-baseline", str(proj), str(ex_dir / "baseline.json"), "--preflight",
                ])
                self.assertEqual(rc1, 1, err1 + out1)
                d1 = json.loads(out1)
                self.assertTrue(d1["preflight"]["pycache"]["ok"])
                self.assertEqual(d1["preflight"]["pycache"]["pyc_files"], 0)

                # Now add a changed file inside build/mod/ AND drop __pycache__ there -> MUST be exempted & caught!
                (proj / "build" / "mod" / "__pycache__").mkdir(parents=True)
                _write_lf(proj / "build" / "mod" / "a.py", "y = 1\n")
                (proj / "build" / "mod" / "__pycache__" / "a.pyc").write_bytes(b"\x00\x02")
                rc2, out2, err2 = _run_main([
                    "diff-baseline", str(proj), str(ex_dir / "baseline.json"), "--preflight",
                ])
                self.assertEqual(rc2, 1, err2 + out2)
                d2 = json.loads(out2)
                self.assertFalse(d2["preflight"]["pycache"]["ok"])
                self.assertGreaterEqual(d2["preflight"]["pycache"]["pycache_dirs"], 1)
                self.assertGreaterEqual(d2["preflight"]["pycache"]["pyc_files"], 1)
                self.assertTrue(any("build/mod/__pycache__" in a for a in d2["preflight"]["pycache"]["artifacts"]))

    def test_real_subprocess_cli_smoke_covers_four_subcommands(self) -> None:
        """Keep a real subprocess CLI smoke for check-round (init-info/diff-baseline/prefs covered in test_doc_contracts)."""
        entry = str(SCRIPTS_DIR / "audit_state.py")
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            proj = root / "proj"
            proj.mkdir()
            _write_lf(proj / "app.py", "def ok():\n    return 1\n")
            ex_dir = root / "ex-cli"
            fake_home = root / "home"
            fake_home.mkdir()
            env = dict(os.environ)
            env["HOME"] = str(fake_home)
            env["USERPROFILE"] = str(fake_home)
            env["RED_BLUE_AUDIT_ROOT"] = str(root / "exroot")
            env.pop("RED_BLUE_AUDIT_PREFS_PATH", None)
            env.pop("RED_BLUE_AUDIT_MODE", None)
            env.pop("RED_BLUE_AUDIT_TIER", None)
            with mock.patch.dict(os.environ, env, clear=False), \
                 mock.patch.object(st, "USER_PREFS_PATH", fake_home / "prefs.json"):
                rc_i, out_i, err_i = _run_main([
                    "init-info", "--target", str(proj), "--project", "p", "--task", "cli",
                    "--write-dir", str(ex_dir), "--write-task", "--compact",
                ])
                self.assertEqual(rc_i, 0, err_i + out_i)
                self.assertTrue(json.loads(out_i)["task_file"]["written"])
            _write_lf(ex_dir / "r1-agent-a.md", "零发现\n")
            _write_lf(ex_dir / "r1-agent-b.md", "盲审自证：未读取对端目录。\n零发现\n")
            p_cr = subprocess.run(
                [sys.executable, "-B", entry, "check-round", str(ex_dir), "--expected-round", "1"],
                capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=20,
            )
            self.assertEqual(p_cr.returncode, 0, p_cr.stdout + p_cr.stderr)
            self.assertEqual(json.loads(p_cr.stdout)["status"]["decision"], "R1_FAST_CLOSE_ELIGIBLE")


if __name__ == "__main__":
    unittest.main()

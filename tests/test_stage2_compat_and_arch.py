"""Offline regression suite for Stage 2 cross-platform hardening and architecture reduction.

Pure stdlib unittest, isolated temp dirs, zero real host paths, Python 3.9+ compatible.
Covers:
  1. Cross-locale Git LC_ALL=C / LANG=C injection (preserving other env vars).
  2. os.path.expanduser for RED_BLUE_AUDIT_ROOT & RED_BLUE_AUDIT_PREFS_PATH,
     common.get_user_prefs_path() env support, and test-suite isolation against host prefs deletion.
  3. Unicode Chinese file paths in round_parse, card_parse, and risk_router.
  4. OS case-sensitivity path comparison in card_parse and preflight.
  5. Non-git symlink target digest (without following/escaping) and git dirty submodule baselines.
  6. UTF-16 prefs graceful degradation, prefs set --clear / prefs unset / legacy "",
     and atomic replace reuse.
  7. sys.dont_write_bytecode = True in sanitize_gate / wait_signals / onboarding_hook.
  8. Single-pass DirSnapshot reducing check-round directory enumeration to 1 call.
  9. RED_BLUE_AUDIT_READONLY_CHECK=1 zero-write hotspot toggle & default idempotent anti-double-count.
"""

from __future__ import annotations

import ast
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

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPTS_DIR = ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import audit_state as st  # noqa: E402
import onboarding_hook as oh  # noqa: E402
from _audit_state import (  # noqa: E402
    baseline,
    card_parse,
    common,
    dir_snapshot,
    preflight,
    risk_router as rr,
    round_parse,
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


def _run_main(argv: list[str], *, extra_env: dict[str, str] | None = None) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    iso_env = dict(os.environ)
    iso_env.pop("RED_BLUE_AUDIT_PREFS_PATH", None)
    iso_env.pop("RED_BLUE_AUDIT_READONLY_CHECK", None)
    if extra_env:
        iso_env.update(extra_env)
    try:
        with mock.patch.dict(os.environ, iso_env, clear=True):
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = st.main(argv)
    except SystemExit as exc:
        code = exc.code
        rc = code if isinstance(code, int) else (0 if code is None else 2)
    return rc, out.getvalue(), err.getvalue()


def _clean_git_env() -> dict[str, str]:
    env = dict(os.environ)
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


def _anchor(task: str, stage: str, rnd: int) -> str:
    raw = "\n".join([task.strip(), stage.strip(), f"R{rnd}", "", ""]).encode("utf-8")
    return f"[ID-ANCHOR] task={task} | stage={stage} | round=R{rnd} | digest={hashlib.sha256(raw).hexdigest()[:8]}"


class TestCrossLocaleGitAndEnvExpansion(unittest.TestCase):
    """Items 1a & 1b: LC_ALL/LANG=C git env injection, expanduser, and prefs path env isolation."""

    def test_git_c_locale_env_preserves_other_vars_and_overrides_locale(self) -> None:
        with mock.patch.dict(
            os.environ,
            {"LC_ALL": "zh_CN.UTF-8", "LANG": "zh_CN.UTF-8", "RBA_SENTINEL_VAR": "keep-me"},
            clear=False,
        ):
            c_env = common._git_c_locale_env()
        self.assertEqual(c_env["LC_ALL"], "C")
        self.assertEqual(c_env["LANG"], "C")
        self.assertEqual(c_env["RBA_SENTINEL_VAR"], "keep-me")

    def test_probe_git_toplevel_passes_c_locale_env(self) -> None:
        captured: dict[str, object] = {}

        def _fake_run(cmd, **kwargs):
            captured["cmd"] = cmd
            captured["env"] = kwargs.get("env")
            return subprocess.CompletedProcess(
                cmd, 128, "", "fatal: not a git repository (or any of the parent directories): .git\n"
            )

        with mock.patch.dict(os.environ, {"LC_ALL": "zh_CN.UTF-8", "LANG": "zh_CN.UTF-8"}, clear=False):
            with mock.patch.object(common.subprocess, "run", side_effect=_fake_run):
                state, top, reason = common._probe_git_toplevel(pathlib.Path("."))
        self.assertEqual((state, top, reason), ("non-git", None, None))
        env = captured["env"]
        self.assertIsInstance(env, dict)
        self.assertEqual(env["LC_ALL"], "C")
        self.assertEqual(env["LANG"], "C")

    def test_all_git_subprocesses_inject_c_locale(self) -> None:
        """Static guard: every git subprocess call in scripts/_audit_state passes env=."""
        for py in sorted((SCRIPTS_DIR / "_audit_state").glob("*.py")):
            tree = ast.parse(py.read_text(encoding="utf-8"), filename=str(py))
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                func = node.func
                if not (isinstance(func, ast.Attribute) and func.attr in ("run", "Popen")):
                    continue
                src_seg = ast.get_source_segment(py.read_text(encoding="utf-8"), node) or ""
                if "git" not in src_seg:
                    continue
                kw_names = {kw.arg for kw in node.keywords if kw.arg}
                with self.subTest(file=py.name, line=node.lineno):
                    self.assertIn("env", kw_names, f"{py.name}:{node.lineno} git call missing env=")

    def test_expanduser_on_root_and_prefs_path_env_vars(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fake_home = pathlib.Path(td) / "fake_home"
            ex_dir = fake_home / "my-exchange"
            ex_dir.mkdir(parents=True)
            prefs_file = fake_home / "custom-prefs.json"
            _write_lf(prefs_file, json.dumps({"default_mode": "semi"}) + "\n")
            target = pathlib.Path(td) / "proj"
            target.mkdir()

            env = {
                "HOME": str(fake_home),
                "USERPROFILE": str(fake_home),
                "RED_BLUE_AUDIT_ROOT": "~/my-exchange",
                "RED_BLUE_AUDIT_PREFS_PATH": "~/custom-prefs.json",
            }
            with mock.patch.dict(os.environ, env, clear=False):
                resolved_prefs = common.get_user_prefs_path()
                self.assertEqual(resolved_prefs.resolve(), prefs_file.resolve())
                self.assertEqual(oh.default_prefs_path().resolve(), prefs_file.resolve())
                self.assertEqual(oh.check_onboarding_message(), "")

                root_p, src, _warns = common.resolve_exchange_root(target)
                self.assertEqual(src, "env:RED_BLUE_AUDIT_ROOT")
                self.assertEqual(root_p.resolve(), ex_dir.resolve())

                rc, out, err = _run_main(["prefs", "show"], extra_env=env)
                self.assertEqual(rc, 0, err + out)
                data = json.loads(out)
                self.assertEqual(pathlib.Path(data["prefs_path"]).resolve(), prefs_file.resolve())
                self.assertEqual(data["effective"]["default_mode"], "semi")

    def test_host_prefs_path_env_never_deleted_by_isolated_prefs_reset(self) -> None:
        """Even when host env sets RED_BLUE_AUDIT_PREFS_PATH, isolated _run_main prefs reset leaves it intact."""
        with tempfile.TemporaryDirectory() as td:
            host_prefs = pathlib.Path(td) / "host-real.user.json"
            test_prefs = pathlib.Path(td) / "test-temp.user.json"
            _write_lf(host_prefs, '{"default_mode": "auto"}\n')
            _write_lf(test_prefs, '{"default_mode": "ask"}\n')
            before_bytes = host_prefs.read_bytes()

            with mock.patch.dict(os.environ, {"RED_BLUE_AUDIT_PREFS_PATH": str(host_prefs)}, clear=False), \
                 mock.patch.object(st, "USER_PREFS_PATH", test_prefs):
                rc, _out, err = _run_main(["prefs", "reset"])
            self.assertEqual(rc, 0, err)
            self.assertFalse(test_prefs.exists(), "isolated test prefs should be reset")
            self.assertTrue(host_prefs.is_file(), "host RED_BLUE_AUDIT_PREFS_PATH must NEVER be deleted")
            self.assertEqual(host_prefs.read_bytes(), before_bytes)


class TestUnicodePathsAndCaseSensitivity(unittest.TestCase):
    """Items 1c & 1d: Unicode Chinese paths and OS case-sensitivity normalization."""

    def test_unicode_chinese_paths_in_round_parse_card_parse_and_risk_router(self) -> None:
        self.assertTrue(round_parse._is_valid_evidence_cell("核心模块/订单处理.py:42"))
        self.assertTrue(round_parse._is_valid_evidence_cell("业务_层/支付-校验.ts：108"))
        self.assertTrue(card_parse._is_valid_evidence("核心模块/订单处理.py:42"))
        self.assertTrue(card_parse._is_valid_evidence("源码/鉴权服务.go:19"))

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            proj = root / "中文项目"
            cn_file = proj / "核心模块" / "支付鉴权_auth.py"
            _write_lf(cn_file, "import hmac\ndef verify_password(a, b):\n    return hmac.compare_digest(a, b)\n")
            ex_dir = root / "exchange" / "sess-cn"
            _write_lf(
                ex_dir / "00-task.md",
                f"protocol=v2\n- **目标项目绝对路径**：`{proj}`\n涉及文件：`核心模块/支付鉴权_auth.py`\n",
            )
            t_res, rels, has_task = rr._extract_exchange_context(ex_dir)
            self.assertTrue(has_task)
            self.assertEqual(t_res, proj.resolve())
            self.assertIn("核心模块/支付鉴权_auth.py", rels)

            adv = rr.assess_init_risk(proj, rels, root / "exchange", prefs_snapshot={})
            self.assertEqual(adv["recommended"]["family"], "heavy")
            self.assertIn("auth_secret", adv["signals"]["matched_hard"])

    def test_case_sensitivity_follows_os_normcase_in_card_parse_and_preflight(self) -> None:
        a = card_parse._parse_file_line("Src/App.py:10")
        b = card_parse._parse_file_line("src/app.py:15")
        with mock.patch.object(card_parse.os.path, "normcase", side_effect=lambda s: s.lower()):
            self.assertEqual(card_parse._line_distance(a, b), 5)
        with mock.patch.object(card_parse.os.path, "normcase", side_effect=lambda s: s):
            self.assertIsNone(card_parse._line_distance(a, b))

        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td).resolve()
            changed = [{"path": "Build/app.py", "status": "modified"}]
            with mock.patch.object(common.os.path, "normcase", side_effect=lambda s: s.lower()):
                exempt_ci = preflight._compute_exempt_prunable_ancestors(changed, base, base)
                self.assertIn("build", exempt_ci)
                self.assertIn("build/app.py", exempt_ci)
            with mock.patch.object(common.os.path, "normcase", side_effect=lambda s: s):
                exempt_cs = preflight._compute_exempt_prunable_ancestors(changed, base, base)
                self.assertIn("Build", exempt_cs)
                self.assertNotIn("build", exempt_cs)


class TestBaselineSymlinksAndSubmodules(unittest.TestCase):
    """Item 1e: non-git symlink target digest & git dirty submodule tolerance."""

    def test_nongit_symlink_target_digest_without_following_outside(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            outside = root / "outside_secret.txt"
            _write_lf(outside, "TOP_SECRET_CONTENT_MUST_NOT_BE_READ\n")
            proj = root / "proj"
            proj.mkdir()
            _write_lf(proj / "real.txt", "ok\n")

            link_path = proj / "ext_link.txt"
            created_real_symlink = False
            try:
                os.symlink(str(outside), str(link_path))
                created_real_symlink = True
            except OSError:
                created_real_symlink = False

            if created_real_symlink:
                b1 = baseline.compute_baseline(proj)
                self.assertTrue(b1["usable_for_diff"])
                self.assertIn("ext_link.txt", b1["files"])
                ent = b1["files"]["ext_link.txt"]
                self.assertEqual(ent["type"], "symlink")
                self.assertTrue(ent["sha256"].startswith("symlink:"))
                self.assertNotIn("outside_secret.txt", json.dumps(b1))

                # Retargeting the symlink must trigger drift even without modifying target content.
                outside2 = root / "outside_secret_2.txt"
                _write_lf(outside2, "TOP_SECRET_CONTENT_MUST_NOT_BE_READ\n")
                link_path.unlink()
                os.symlink(str(outside2), str(link_path))
                b2 = baseline.compute_baseline(proj)
                drifts = baseline.diff_baselines(b1, b2)
                self.assertIn("MODIFIED: ext_link.txt", drifts)
            else:
                # Deterministic fallback when OS disallows creating symlinks without privilege.
                _write_lf(link_path, "placeholder\n")
                orig_lstat = os.lstat

                class _FakeStat:
                    st_mode = stat.S_IFLNK | 0o777
                    st_size = 0

                def _fake_lstat(p):
                    if pathlib.Path(p).name == "ext_link.txt":
                        return _FakeStat()
                    return orig_lstat(p)

                with mock.patch.object(baseline.os, "lstat", side_effect=_fake_lstat), \
                     mock.patch.object(os, "readlink", return_value=str(outside)):
                    b1 = baseline.compute_baseline(proj)
                self.assertTrue(b1["usable_for_diff"])
                self.assertEqual(b1["files"]["ext_link.txt"]["type"], "symlink")
                self.assertNotIn("outside_secret.txt", json.dumps(b1))

                with mock.patch.object(baseline.os, "lstat", side_effect=_fake_lstat), \
                     mock.patch.object(os, "readlink", return_value=str(root / "other.txt")):
                    b2 = baseline.compute_baseline(proj)
                self.assertIn("MODIFIED: ext_link.txt", baseline.diff_baselines(b1, b2))

    def test_git_dirty_submodule_stays_usable_and_detects_submodule_drift(self) -> None:
        env = _clean_git_env()
        try:
            ver = subprocess.run(["git", "--version"], capture_output=True, text=True, env=env, timeout=5)
            if ver.returncode != 0:
                self.skipTest("git not available")
        except OSError:
            self.skipTest("git not available")

        td = pathlib.Path(tempfile.mkdtemp(prefix="rba_submod_"))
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

            add_p = subprocess.run(
                ["git", "-c", "protocol.file.allow=always", "submodule", "add", "-q", str(sub_src), "deps/sub"],
                cwd=super_repo, env=env, capture_output=True, text=True,
            )
            if add_p.returncode != 0:
                self.skipTest(f"git submodule add unavailable: {add_p.stderr}")
            subprocess.run(["git", "commit", "-q", "-m", "add submodule"], cwd=super_repo, env=env, check=True)

            # Dirty the submodule worktree
            _write_lf(super_repo / "deps" / "sub" / "lib.py", "V = 2\n")
            b_dirty1 = baseline.compute_baseline(super_repo)
            self.assertEqual(b_dirty1["mode"], "git")
            self.assertTrue(b_dirty1["usable_for_diff"], b_dirty1.get("errors"))
            self.assertFalse(b_dirty1["incomplete"])
            self.assertIn("deps/sub", b_dirty1.get("submodules", {}))
            self.assertTrue(b_dirty1["submodules"]["deps/sub"]["dirty"])
            self.assertTrue(b_dirty1["dirty_sha256"]["deps/sub"].startswith("<submodule:"))

            # Further modifying the dirty submodule changes its digest and triggers drift
            _write_lf(super_repo / "deps" / "sub" / "extra.py", "X = 3\n")
            b_dirty2 = baseline.compute_baseline(super_repo)
            self.assertTrue(b_dirty2["usable_for_diff"])
            drifts = baseline.diff_baselines(b_dirty1, b_dirty2)
            self.assertTrue(drifts, "expected drift when submodule dirty state changes")
            changed, complete, _w = baseline.compute_changed_files(b_dirty1, b_dirty2, target=super_repo)
            self.assertTrue(complete)
            self.assertTrue(any(c["path"] == "deps/sub" for c in changed))
        finally:
            _rmtree_force(td)


class TestPrefsUtf16ClearAndZeroBytecode(unittest.TestCase):
    """Items 2a, 2b, 2c: UTF-16 prefs degradation, --clear/unset/legacy '', and zero bytecode."""

    def test_utf16_prefs_file_degrades_gracefully_without_crash(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            prefs_path = pathlib.Path(td) / "utf16_corrupt.user.json"
            # Truncated / unpaired-surrogate UTF-16 BOM bytes must degrade gracefully with UnicodeDecodeError
            prefs_path.write_bytes(b"\xff\xfe\x7b\x00\xd8")
            with mock.patch.object(st, "USER_PREFS_PATH", prefs_path):
                rc_show, out_show, err_show = _run_main(["prefs", "show"])
                self.assertEqual(rc_show, 2, out_show + err_show)
                data = json.loads(out_show)
                self.assertTrue(data["corrupt"])
                self.assertIn("UnicodeDecodeError", data["error"])

                # prefs set must refuse to overwrite corrupt UTF-16 file
                rc_set, _out_set, err_set = _run_main(["prefs", "set", "default_mode", "smart"])
                self.assertEqual(rc_set, 2)
                self.assertIn("corrupt", err_set.lower())

                # prefs probe stays read-only and reports corrupt=True without crashing
                rc_probe, out_probe, err_probe = _run_main(["prefs", "probe"])
                self.assertEqual(rc_probe, 0, err_probe)
                self.assertTrue(json.loads(out_probe)["corrupt"])

    def test_valid_utf16_bom_prefs_files_load_cleanly(self) -> None:
        payload_text = '{"default_mode": "ask", "review_tier": "heavy"}\n'
        for label, raw in (
            ("utf-16-le-bom", b"\xff\xfe" + payload_text.encode("utf-16-le")),
            ("utf-16-be-bom", b"\xfe\xff" + payload_text.encode("utf-16-be")),
        ):
            with self.subTest(encoding=label):
                with tempfile.TemporaryDirectory() as td:
                    prefs_path = pathlib.Path(td) / f"{label}.user.json"
                    prefs_path.write_bytes(raw)
                    with mock.patch.object(st, "USER_PREFS_PATH", prefs_path):
                        rc_show, out_show, err_show = _run_main(["prefs", "show"])
                        self.assertEqual(rc_show, 0, out_show + err_show)
                        data = json.loads(out_show)
                        self.assertFalse(data["corrupt"])
                        self.assertIsNone(data["error"])
                        self.assertEqual(data["effective"]["default_mode"], "ask")
                        self.assertEqual(data["effective"]["review_tier"], "heavy")

                        rc_probe, out_probe, err_probe = _run_main(["prefs", "probe"])
                        self.assertEqual(rc_probe, 0, err_probe)
                        self.assertFalse(json.loads(out_probe)["corrupt"])

    def test_prefs_set_clear_unset_and_legacy_empty_string(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            prefs_path = pathlib.Path(td) / "prefs.user.json"
            with mock.patch.object(st, "USER_PREFS_PATH", prefs_path):
                # 1) Set keys then clear with `prefs set <key> --clear`
                self.assertEqual(_run_main(["prefs", "set", "reviewer_b.model", "TestModel"])[0], 0)
                self.assertEqual(_run_main(["prefs", "set", "executor.fallback_order", "codexBridge -> pause"])[0], 0)
                self.assertEqual(_run_main(["prefs", "set", "review_tier", "heavy"])[0], 0)

                rc_c1, out_c1, err_c1 = _run_main(["prefs", "set", "reviewer_b.model", "--clear"])
                self.assertEqual(rc_c1, 0, err_c1 + out_c1)
                self.assertTrue(json.loads(out_c1)["cleared"])

                rc_c2, out_c2, err_c2 = _run_main(["prefs", "unset", "executor.fallback_order"])
                self.assertEqual(rc_c2, 0, err_c2 + out_c2)
                self.assertTrue(json.loads(out_c2)["cleared"])
                self.assertTrue(json.loads(out_c2)["removed"])

                rc_c3, out_c3, err_c3 = _run_main(["prefs", "unset", "review_tier"])
                self.assertEqual(rc_c3, 0, err_c3 + out_c3)

                rc_show, out_show, _ = _run_main(["prefs", "show"])
                self.assertEqual(rc_show, 0)
                eff = json.loads(out_show)["effective"]
                self.assertEqual(eff["reviewer_b"]["model"], "")
                self.assertEqual(eff["reviewer_b"]["model_source"], "default")
                self.assertEqual(eff["executor"]["fallback_order"], [])
                self.assertEqual(eff["review_tier_mode"], "auto")

                # 2) Backward compatibility: legacy empty string `prefs set <key> ""` still works
                self.assertEqual(_run_main(["prefs", "set", "reviewer_a.model", "FastModel"])[0], 0)
                rc_leg, out_leg, err_leg = _run_main(["prefs", "set", "reviewer_a.model", ""])
                self.assertEqual(rc_leg, 0, err_leg + out_leg)
                self.assertEqual(json.loads(out_leg)["value"], "")

                # 3) Conflicting value + --clear, missing value, and unknown key all exit 2
                self.assertEqual(_run_main(["prefs", "set", "reviewer_a.model", "X", "--clear"])[0], 2)
                self.assertEqual(_run_main(["prefs", "set", "reviewer_a.model"])[0], 2)
                self.assertEqual(_run_main(["prefs", "unset", "unknown.key"])[0], 2)
                self.assertEqual(_run_main(["prefs", "set", "unknown.key", "--clear"])[0], 2)

    def test_standalone_scripts_set_dont_write_bytecode_without_minus_b(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            sample = tmp / "clean.txt"
            _write_lf(sample, "hello world\n")
            sig = tmp / "cdx-1234.signal.json"
            _write_lf(
                sig,
                json.dumps({
                    "job_id": "cdx-1234",
                    "state": "completed",
                    "finished_at": "2026-12-25T00:00:00Z",
                    "exit_code": 0,
                }) + "\n",
            )
            prefs_file = tmp / "prefs.json"
            _write_lf(prefs_file, "{}\n")

            env = dict(os.environ)
            env.pop("PYTHONDONTWRITEBYTECODE", None)
            env["RED_BLUE_AUDIT_PREFS_PATH"] = str(prefs_file)

            cmds = [
                [sys.executable, str(SCRIPTS_DIR / "sanitize_gate.py"), str(sample)],
                [sys.executable, str(SCRIPTS_DIR / "wait_signals.py"), "--timeout", "2", str(sig)],
                [sys.executable, str(SCRIPTS_DIR / "onboarding_hook.py")],
            ]
            for cmd in cmds:
                p = subprocess.run(cmd, cwd=tmp, env=env, capture_output=True, text=True, timeout=15)
                self.assertEqual(p.returncode, 0, f"{cmd}: {p.stdout}{p.stderr}")

            # Ensure zero __pycache__ or .pyc artifacts were created under scripts/
            pycaches = list(SCRIPTS_DIR.rglob("__pycache__")) + list(SCRIPTS_DIR.rglob("*.pyc"))
            self.assertEqual(pycaches, [], f"unexpected bytecode artifacts: {pycaches}")


class TestDirSnapshotAndReadonlyCheckToggle(unittest.TestCase):
    """Items 3a & 3b: single-pass DirSnapshot enumeration and RED_BLUE_AUDIT_READONLY_CHECK toggle."""

    def test_check_round_enumerates_exchange_dir_exactly_once(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            proj = root / "proj"
            _write_lf(proj / "app.py", "def f():\n    return 1\n")
            ex_dir = root / "exchange" / "sess-snap"
            _write_lf(ex_dir / "00-task.md", f"protocol=v2\n审查端数：2\n- **目标项目绝对路径**：`{proj}`\n`app.py`\n")
            _write_lf(ex_dir / "r1-agent-a.md", "零发现\n")
            _write_lf(ex_dir / "r1-agent-b.md", "盲审自证：独立读取源码。\n零发现\n")

            ex_resolved = ex_dir.resolve()
            scandir_hits = 0
            iterdir_hits = 0
            orig_scandir = os.scandir
            orig_iterdir = pathlib.Path.iterdir

            def _counting_scandir(path="."):
                nonlocal scandir_hits
                try:
                    if pathlib.Path(path).resolve() == ex_resolved:
                        scandir_hits += 1
                except OSError:
                    pass
                return orig_scandir(path)

            def _counting_iterdir(self_p):
                nonlocal iterdir_hits
                try:
                    if self_p.resolve() == ex_resolved:
                        iterdir_hits += 1
                except OSError:
                    pass
                return orig_iterdir(self_p)

            env = {
                "HOME": str(root / "home"),
                "USERPROFILE": str(root / "home"),
                "RED_BLUE_AUDIT_ROOT": str(root / "exchange"),
            }
            with mock.patch.object(dir_snapshot.os, "scandir", side_effect=_counting_scandir), \
                 mock.patch.object(pathlib.Path, "iterdir", _counting_iterdir):
                rc, out, err = _run_main(["check-round", str(ex_dir)], extra_env=env)
            self.assertEqual(rc, 0, err + out)
            payload = json.loads(out)
            self.assertEqual(payload["status"]["decision"], "R1_FAST_CLOSE_ELIGIBLE")
            self.assertEqual(scandir_hits, 1, f"expected 1 scandir of exchange_dir, got {scandir_hits}")
            self.assertEqual(iterdir_hits, 0, f"expected 0 Path.iterdir of exchange_dir, got {iterdir_hits}")

    def test_readonly_check_toggle_blocks_hotspot_writes_and_default_is_idempotent(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            proj = root / "proj"
            _write_lf(proj / "core.py", "def run():\n    return 42\n")
            ex_root = root / "exchange"
            ex_dir = ex_root / "sess-ro"
            anc = _anchor("ro-task", "design", 2)
            _write_lf(
                ex_dir / "00-task.md",
                f"protocol=v2\n审查端数：2\n- **目标项目绝对路径**：`{proj}`\n- **任务标识（Slug）**：`ro-task`\n文件：`core.py` `./core.py`\n",
            )
            _write_lf(ex_dir / "r1-agent-a.md", "A-01 high\n")
            _write_lf(ex_dir / "r1-agent-b.md", "盲审自证：独立读取源码。\nB-01 high\n")
            _write_lf(ex_dir / "r2-agent-a.md", f"{anc}\n| A-01 | 高 | PENDING_B |\n| B-01 | 高 | FROZEN |\n")
            _write_lf(
                ex_dir / "r2-agent-b.md",
                f"{anc}\n仍有 1 项未决\n"
                "| 编号 | 表态枚举 | 独立依据 | 最终处置建议 |\n"
                "| --- | --- | --- | --- |\n"
                "| A-01 | 反驳 | core.py:1 边界不同 | 待拍板 |\n",
            )

            base_env = {
                "HOME": str(root / "home"),
                "USERPROFILE": str(root / "home"),
                "RED_BLUE_AUDIT_ROOT": str(ex_root),
            }
            mem_dir = ex_root / "_project-memory"

            # 1) With RED_BLUE_AUDIT_READONLY_CHECK=1 (or true/yes): zero hotspot writes
            for truthy in ("1", "true", "yes"):
                rc_ro, out_ro, err_ro = _run_main(
                    ["check-round", str(ex_dir)],
                    extra_env={**base_env, "RED_BLUE_AUDIT_READONLY_CHECK": truthy},
                )
                self.assertEqual(rc_ro, 0, err_ro + out_ro)
                upd_ro = json.loads(out_ro)["stage_routing_advice"]["hotspot_update"]
                self.assertFalse(upd_ro["updated"])
                self.assertTrue(upd_ro.get("skipped_readonly"))
                self.assertFalse(mem_dir.exists(), f"readonly={truthy} must not create _project-memory")

            # 2) Default mode writes once (deduplicating `core.py` + `./core.py` to heat=1)
            rc1, out1, err1 = _run_main(["check-round", str(ex_dir)], extra_env=base_env)
            self.assertEqual(rc1, 0, err1 + out1)
            upd1 = json.loads(out1)["stage_routing_advice"]["hotspot_update"]
            self.assertTrue(upd1["updated"])
            hs_files = sorted(mem_dir.glob("*.hotspots.json"))
            self.assertEqual(len(hs_files), 1)
            hs_data = json.loads(hs_files[0].read_text(encoding="utf-8"))
            self.assertEqual(hs_data["files"]["core.py"]["heat"], 1)

            # 3) Repeating check-round on same session/round is strictly idempotent (heat remains 1)
            rc2, out2, err2 = _run_main(["check-round", str(ex_dir)], extra_env=base_env)
            self.assertEqual(rc2, 0, err2 + out2)
            upd2 = json.loads(out2)["stage_routing_advice"]["hotspot_update"]
            self.assertFalse(upd2["updated"])
            hs_data2 = json.loads(hs_files[0].read_text(encoding="utf-8"))
            self.assertEqual(hs_data2["files"]["core.py"]["heat"], 1)


if __name__ == "__main__":
    unittest.main()

"""Zero-dependency offline unit tests for scripts/onboarding_hook.py."""

from __future__ import annotations

import contextlib
import io
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import onboarding_hook as oh  # noqa: E402


def _write_lf(path: pathlib.Path, text: str) -> None:
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


class TestOnboardingHook(unittest.TestCase):
    def test_missing_prefs_prints_single_chinese_hint_readonly(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            absent = pathlib.Path(td) / "red-blue-audit.user.json"
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = oh.main(["--prefs-path", str(absent)])
            self.assertEqual(rc, 0)
            lines = out.getvalue().splitlines()
            self.assertEqual(len(lines), 1, lines)
            self.assertIn("一键直跑", lines[0])
            self.assertIn("红蓝对抗 <你的任务>", lines[0])
            self.assertIn("菜单", lines[0])
            self.assertFalse(absent.exists(), "onboarding hook must stay strictly read-only")

    def test_existing_prefs_stays_silent_zero_output(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            present = pathlib.Path(td) / "red-blue-audit.user.json"
            _write_lf(present, '{"default_mode": "ask"}\n')
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = oh.main(["--prefs-path", str(present)])
            self.assertEqual(rc, 0)
            self.assertEqual(out.getvalue(), "")

    def test_subprocess_cli_and_env_override(self) -> None:
        script = SCRIPTS_DIR / "onboarding_hook.py"
        with tempfile.TemporaryDirectory() as td:
            target_missing = pathlib.Path(td) / "user_missing.json"
            target_present = pathlib.Path(td) / "user_present.json"
            _write_lf(target_present, '{"default_mode": "ask"}\n')
            base_env = dict(os.environ)
            base_env.pop(oh.ENV_PREFS_PATH, None)
            env_missing = {**base_env, oh.ENV_PREFS_PATH: str(target_missing)}
            env_present = {**base_env, oh.ENV_PREFS_PATH: str(target_present)}

            p_missing = subprocess.Popen(
                [sys.executable, "-B", str(script)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, encoding="utf-8", env=env_missing,
            )
            p_present = subprocess.Popen(
                [sys.executable, "-B", str(script)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, encoding="utf-8", env=env_present,
            )
            out_m, err_m = p_missing.communicate(timeout=15)
            out_p, err_p = p_present.communicate(timeout=15)
            self.assertEqual(p_missing.returncode, 0, err_m)
            self.assertEqual(len(out_m.splitlines()), 1)
            self.assertIn("一键直跑", out_m)
            self.assertIn("红蓝对抗 <你的任务>", out_m)
            self.assertFalse(target_missing.exists())
            self.assertEqual(p_present.returncode, 0, err_p)
            self.assertEqual(out_p, "")


if __name__ == "__main__":
    unittest.main()

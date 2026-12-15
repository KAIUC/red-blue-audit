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
            present.write_text('{"default_mode": "ask"}\n', encoding="utf-8", newline="\n")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = oh.main(["--prefs-path", str(present)])
            self.assertEqual(rc, 0)
            self.assertEqual(out.getvalue(), "")

    def test_subprocess_cli_and_env_override(self) -> None:
        script = SCRIPTS_DIR / "onboarding_hook.py"
        with tempfile.TemporaryDirectory() as td:
            target = pathlib.Path(td) / "user.json"
            env = os.environ.copy()
            env[oh.ENV_PREFS_PATH] = str(target)

            res_missing = subprocess.run(
                [sys.executable, "-B", str(script)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                env=env,
                check=False,
            )
            self.assertEqual(res_missing.returncode, 0, res_missing.stderr)
            self.assertEqual(len(res_missing.stdout.splitlines()), 1)
            self.assertIn("一键直跑", res_missing.stdout)
            self.assertIn("红蓝对抗 <你的任务>", res_missing.stdout)
            self.assertFalse(target.exists())

            target.write_text('{"default_mode": "ask"}\n', encoding="utf-8", newline="\n")
            res_present = subprocess.run(
                [sys.executable, "-B", str(script)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                env=env,
                check=False,
            )
            self.assertEqual(res_present.returncode, 0, res_present.stderr)
            self.assertEqual(res_present.stdout, "")


if __name__ == "__main__":
    unittest.main()

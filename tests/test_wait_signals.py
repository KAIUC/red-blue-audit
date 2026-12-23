"""Behavior tests for scripts/wait_signals.py (read-only signal waiter)."""

from __future__ import annotations

import contextlib
import io
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "wait_signals.py"
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import wait_signals as ws  # noqa: E402


def _write_lf(path: pathlib.Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def _signal_text(job_id: str, state: str, exit_code=None, finished_at="2026-01-01T00:00:00Z") -> str:
    return json.dumps({
        "job_id": job_id,
        "state": state,
        "finished_at": finished_at,
        "exit_code": exit_code,
    })


def _run(args: list[str], timeout: float = 10.0) -> tuple[int, str, str]:
    out_buf, err_buf = io.StringIO(), io.StringIO()
    try:
        with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
            rc = ws.main(args)
    except SystemExit as exc:
        code = exc.code
        rc = code if isinstance(code, int) else (0 if code is None else 2)
    return rc, out_buf.getvalue(), err_buf.getvalue()


class TestWaitSignals(unittest.TestCase):
    def test_immediate_complete_exits_zero_compact_json_no_abs_path(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = pathlib.Path(td) / "job1.signal.json"
            _write_lf(path, _signal_text("job1", "complete", 0))
            rc, out, _err = _run(["--interval", "0.1", "--timeout", "2", str(path)])
            data = json.loads(out)
            self.assertEqual(rc, 0)
            self.assertEqual(data["status"], "done")
            self.assertEqual(data["mode"], "all")
            self.assertEqual(data["pending"], [])
            self.assertEqual(len(data["completed"]), 1)
            rec = data["completed"][0]
            self.assertEqual(rec["file"], "job1.signal.json")
            self.assertEqual(rec["job_id"], "job1")
            self.assertEqual(rec["state"], "complete")
            self.assertEqual(rec["exit_code"], 0)
            self.assertNotIn(td, out)
            self.assertIn('"file":"job1.signal.json"', out)

    def test_async_delayed_completion_under_one_second(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = pathlib.Path(td) / "dsh-1a2b3c.signal.json"
            proc = subprocess.Popen(
                [sys.executable, "-B", str(SCRIPT), "--interval", "0.1", "--timeout", "5", str(path)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
            )
            time.sleep(0.02)
            _write_lf(path, _signal_text("dsh-1a2b3c", "completed", 0))
            out, _err = proc.communicate(timeout=5)
            rc = proc.returncode
            self.assertEqual(rc, 0, out)
            data = json.loads(out)
            self.assertEqual(data["status"], "done")
            self.assertEqual(data["completed"][0]["state"], "completed")
            self.assertLess(data["elapsed_seconds"], 1.0)

    def test_multi_file_with_one_failure_waits_for_others_then_exits_one(self) -> None:
        import threading
        with tempfile.TemporaryDirectory() as td:
            failed = pathlib.Path(td) / "dsh-aaaa.signal.json"
            slow = pathlib.Path(td) / "dsh-bbbb.signal.json"
            _write_lf(failed, _signal_text("dsh-aaaa", "failed", 3))
            result: dict[str, object] = {}

            def _worker() -> None:
                result["ret"] = _run(["--interval", "0.1", "--timeout", "5", str(failed), str(slow)])

            t = threading.Thread(target=_worker, daemon=True)
            t.start()
            time.sleep(0.03)
            self.assertTrue(t.is_alive(), "must not abort early on single batch failure")
            _write_lf(slow, _signal_text("dsh-bbbb", "complete", 0))
            t.join(timeout=5)
            self.assertFalse(t.is_alive())
            rc, out, _err = result["ret"]  # type: ignore[misc]
            self.assertEqual(rc, 1, out)
            data = json.loads(out)
            self.assertEqual(data["status"], "done")
            self.assertEqual(data["pending"], [])
            self.assertEqual(len(data["completed"]), 2)
            self.assertTrue(any(c["state"] == "failed" for c in data["completed"]))

    def test_mode_any_returns_on_first_terminal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            done = pathlib.Path(td) / "dsh-1111.signal.json"
            missing = pathlib.Path(td) / "dsh-2222.signal.json"
            _write_lf(done, _signal_text("dsh-1111", "complete", 0))
            rc, out, _err = _run(["--mode", "any", "--interval", "0.1", "--timeout", "5",
                                  str(done), str(missing)])
            data = json.loads(out)
            self.assertEqual(rc, 0)
            self.assertEqual(data["mode"], "any")
            self.assertEqual(data["completed"][0]["file"], "dsh-1111.signal.json")
            self.assertEqual(data["pending"], ["dsh-2222.signal.json"])

    def test_timeout_returns_124(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            missing = pathlib.Path(td) / "dsh-9999.signal.json"
            rc, out, _err = _run(["--timeout", "0.01", "--interval", "0.1", str(missing)])
            data = json.loads(out)
            self.assertEqual(rc, 124)
            self.assertEqual(data["status"], "timeout")
            self.assertEqual(data["pending"], ["dsh-9999.signal.json"])
            self.assertEqual(data["completed"], [])

    def test_invalid_arguments_directory_and_symlink_exit_two(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rc_none, _out, _err = _run([])
            self.assertEqual(rc_none, 2)
            rc_interval, _out, _err = _run(["--interval", "0.05", "a.json"])
            self.assertEqual(rc_interval, 2)
            rc_interval_hi, _out, _err = _run(["--interval", "11", "a.json"])
            self.assertEqual(rc_interval_hi, 2)
            rc_timeout, _out, _err = _run(["--timeout", "-1", "a.json"])
            self.assertEqual(rc_timeout, 2)
            rc_mode, _out, _err = _run(["--mode", "bogus", "a.json"])
            self.assertEqual(rc_mode, 2)
            rc_dir, _out, _err = _run([str(pathlib.Path(td))])
            self.assertEqual(rc_dir, 2)
            link = pathlib.Path(td) / "link.signal.json"
            target = pathlib.Path(td) / "real.signal.json"
            _write_lf(target, _signal_text("job", "complete", 0))
            try:
                os.symlink(target, link)
            except (OSError, NotImplementedError):
                return
            rc_link, _out, _err = _run([str(link)])
            self.assertEqual(rc_link, 2)

    def test_invalid_oversized_and_job_mismatch_are_ignored_until_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            invalid_json = pathlib.Path(td) / "p1.json"
            oversized = pathlib.Path(td) / "p2.json"
            mismatch = pathlib.Path(td) / "dsh-abc123.signal.json"
            _write_lf(invalid_json, '{"job_id": "p1", "state": "comp')
            _write_lf(oversized, _signal_text("p2", "complete", 0) + (" " * 5000))
            _write_lf(mismatch, _signal_text("dsh-ffffff", "complete", 0))
            rc, out, _err = _run([
                "--interval", "0.1", "--timeout", "0.01",
                str(invalid_json), str(oversized), str(mismatch),
            ])
            data = json.loads(out)
            self.assertEqual(rc, 124)
            self.assertEqual(sorted(data["pending"]),
                             sorted(["p1.json", "p2.json", "dsh-abc123.signal.json"]))

            hinted = pathlib.Path(td) / "hinted.json"
            _write_lf(hinted, _signal_text("other-job", "complete", 0))
            rc2, out2, _err2 = _run([
                "--timeout", "0.01", "--interval", "0.1",
                "--job", "expected-job", str(hinted),
            ])
            data2 = json.loads(out2)
            self.assertEqual(rc2, 124)
            self.assertEqual(data2["pending"], ["hinted.json"])

            _write_lf(hinted, _signal_text("expected-job", "complete", 0))
            rc3, out3, _err3 = _run([
                "--timeout", "1", "--interval", "0.1",
                "--job", "expected-job", str(hinted),
            ])
            data3 = json.loads(out3)
            self.assertEqual(rc3, 0)
            self.assertEqual(data3["completed"][0]["job_id"], "expected-job")


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Read-only signal-file waiter for red-blue-audit long-running jobs.

Zero third-party dependencies, Python 3.9+ compatible, strictly read-only and
never writes to disk. Polls terminal signal JSON files and exits as soon as the
requested completion condition is met:

  - exit 0:   all observed terminal signals are complete/completed
  - exit 1:   terminal set reached but at least one failed/interrupted/cancelled/timeout
  - exit 2:   invalid CLI arguments or invalid target path (directory / symlink)
  - exit 124: timeout reached before the completion condition

stdout prints one compact JSON object with basenames only (never absolute paths
or raw signal file contents).
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import json
import math
import os
import re
import stat
import time
from typing import Any, Optional

MAX_SIGNAL_BYTES = 4096
TERMINAL_STATES = frozenset({
    "complete",
    "completed",
    "failed",
    "interrupted",
    "cancelled",
    "timeout",
    "timed_out",
})
SUCCESS_STATES = frozenset({"complete", "completed"})
SIGNAL_NAME_RE = re.compile(
    r"^(?:dsh|cdx|och)-([A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)(?:\.signal)?\.json$"
)


def _expected_from_filename(name: str) -> Optional[set[str]]:
    m = SIGNAL_NAME_RE.fullmatch(name)
    if not m:
        return None
    prefix = name[: m.start(1)]
    stem_id = prefix + m.group(1)
    # Accept either the full prefixed job id (<bridge>-<id>) or the bare token.
    return {stem_id, m.group(1)}


def _read_signal_file(path: os.PathLike[str], job_hint: Optional[str]) -> Optional[dict[str, Any]]:
    try:
        lst = os.lstat(path)
    except OSError:
        return None
    if stat.S_ISLNK(lst.st_mode) or stat.S_ISDIR(lst.st_mode):
        return None
    if not stat.S_ISREG(lst.st_mode):
        return None
    try:
        with open(path, "rb") as fh:
            raw = fh.read(MAX_SIGNAL_BYTES + 1)
    except OSError:
        return None
    if len(raw) > MAX_SIGNAL_BYTES:
        return None
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return None
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        return None
    if not isinstance(data, dict):
        return None
    if not all(k in data for k in ("job_id", "state", "finished_at", "exit_code")):
        return None
    job_id = data.get("job_id")
    state = data.get("state")
    finished_at = data.get("finished_at")
    exit_code = data.get("exit_code")
    if not isinstance(job_id, str) or not job_id.strip():
        return None
    if not isinstance(state, str) or state not in TERMINAL_STATES:
        return None
    if not isinstance(finished_at, str):
        return None
    if exit_code is not None and (
        isinstance(exit_code, bool) or not isinstance(exit_code, int)
    ):
        return None

    allowed_ids: Optional[set[str]] = None
    if job_hint is not None:
        allowed_ids = {job_hint}
    name_allowed = _expected_from_filename(os.path.basename(str(path)))
    if name_allowed is not None:
        allowed_ids = name_allowed if allowed_ids is None else (allowed_ids & name_allowed)
    if allowed_ids is not None and job_id not in allowed_ids:
        return None

    return {
        "job_id": job_id,
        "state": state,
        "finished_at": finished_at,
        "exit_code": exit_code,
    }


def _emit(
    status: str,
    mode: str,
    elapsed: float,
    completed: list[dict[str, Any]],
    pending: list[str],
) -> None:
    payload = {
        "status": status,
        "mode": mode,
        "elapsed_seconds": round(elapsed, 3),
        "completed": completed,
        "pending": pending,
    }
    print(json.dumps(payload, ensure_ascii=False, separators=(",", ":")))


def main(argv: Optional[list[str]] = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass

    parser = argparse.ArgumentParser(
        description="Read-only terminal signal-file waiter (compact JSON stdout)."
    )
    parser.add_argument("--interval", type=float, default=0.5, help="Poll interval in seconds [0.1, 10.0].")
    parser.add_argument("--timeout", type=float, default=900.0, help="Timeout in seconds (>= 0).")
    parser.add_argument("--mode", choices=("all", "any"), default="all", help="Completion mode.")
    parser.add_argument(
        "--job",
        action="append",
        nargs=2,
        metavar=("JOB_ID", "PATH"),
        default=[],
        help="Bind an expected job_id to a signal file path (repeatable).",
    )
    parser.add_argument("paths", nargs="*", help="Signal file path(s) to wait for.")
    args = parser.parse_args(argv)

    if not math.isfinite(args.interval) or not (0.1 <= args.interval <= 10.0):
        print("[ERROR] --interval must be a finite float in [0.1, 10.0]", file=sys.stderr)
        return 2
    if not math.isfinite(args.timeout) or args.timeout < 0:
        print("[ERROR] --timeout must be a finite float >= 0", file=sys.stderr)
        return 2

    items: list[tuple[os.PathLike[str], Optional[str]]] = []
    for pair in args.job:
        job_id, path = pair[0], pair[1]
        if not job_id.strip():
            print("[ERROR] --job requires a non-empty JOB_ID", file=sys.stderr)
            return 2
        items.append((path, job_id))
    for path in args.paths:
        items.append((path, None))
    if not items:
        print("[ERROR] at least one target signal file is required", file=sys.stderr)
        return 2

    for path, _hint in items:
        try:
            lst = os.lstat(path)
        except FileNotFoundError:
            continue
        except OSError:
            continue
        if stat.S_ISLNK(lst.st_mode):
            print("[ERROR] target signal path must not be a symlink", file=sys.stderr)
            return 2
        if stat.S_ISDIR(lst.st_mode):
            print("[ERROR] target signal path must not be a directory", file=sys.stderr)
            return 2

    settled: dict[int, dict[str, Any]] = {}

    def _poll() -> tuple[list[dict[str, Any]], list[str]]:
        completed: list[dict[str, Any]] = []
        pending: list[str] = []
        for idx, (path, hint) in enumerate(items):
            name = os.path.basename(str(path))
            if idx in settled:
                completed.append(settled[idx])
                continue
            sig = _read_signal_file(path, hint)
            if sig is None:
                pending.append(name)
            else:
                rec = {
                    "file": name,
                    "job_id": sig["job_id"],
                    "state": sig["state"],
                    "finished_at": sig["finished_at"],
                    "exit_code": sig["exit_code"],
                }
                settled[idx] = rec
                completed.append(rec)
        return completed, pending

    start = time.monotonic()
    while True:
        completed, pending = _poll()
        if args.mode == "all":
            done = len(pending) == 0
        else:
            done = len(completed) >= 1
        if done:
            elapsed = time.monotonic() - start
            _emit("done", args.mode, elapsed, completed, pending)
            all_success = all(item["state"] in SUCCESS_STATES for item in completed)
            return 0 if all_success else 1

        elapsed = time.monotonic() - start
        if elapsed >= args.timeout:
            _emit("timeout", args.mode, elapsed, completed, pending)
            return 124
        remaining = args.timeout - elapsed
        sleep_for = min(args.interval, remaining)
        if sleep_for > 0:
            time.sleep(sleep_for)


if __name__ == "__main__":
    raise SystemExit(main())

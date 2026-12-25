#!/usr/bin/env python3
"""Lightweight read-only SessionStart onboarding hook for red-blue-audit.

Zero external dependencies, <100ms runtime:
- When ~/.gemini/red-blue-audit.user.json exists: silent zero output, exit 0.
- When missing: print a single concise Chinese onboarding prompt, exit 0.
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import os
import pathlib
from typing import Optional

ENV_PREFS_PATH = "RED_BLUE_AUDIT_PREFS_PATH"
ONBOARDING_HINT = (
    "[red-blue-audit] 零配置一键直跑：直接发送「红蓝对抗 <你的任务>」即可开审；随时发送「菜单」或「设置」进行微调。"
)


def default_prefs_path() -> pathlib.Path:
    env_override = os.environ.get(ENV_PREFS_PATH, "").strip()
    if env_override:
        return pathlib.Path(os.path.expanduser(env_override))
    return pathlib.Path.home() / ".gemini" / "red-blue-audit.user.json"


def check_onboarding_message(prefs_path: Optional[pathlib.Path] = None) -> str:
    target = (
        pathlib.Path(os.path.expanduser(os.fspath(prefs_path)))
        if prefs_path is not None
        else default_prefs_path()
    )
    try:
        if target.is_file():
            return ""
    except OSError:
        return ""
    return ONBOARDING_HINT


def main(argv: Optional[list[str]] = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    parser = argparse.ArgumentParser(
        description="Read-only SessionStart onboarding hook for red-blue-audit."
    )
    parser.add_argument(
        "--prefs-path",
        type=pathlib.Path,
        default=None,
        help="Optional override path for user preference file (for testing).",
    )
    args = parser.parse_args(argv)
    msg = check_onboarding_message(args.prefs_path)
    if msg:
        print(msg)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

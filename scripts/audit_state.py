#!/usr/bin/env python3
"""Read-only deterministic state, baseline, slug & ledger checker for red-blue-audit.

Zero third-party dependencies, Python 3.9+ compatible.
Never modifies <TARGET_PROJECT> or <EXCHANGE_DIR>; outputs deterministic diagnostics only.

Subcommands (F-03: four orthogonal entries only):
  init-info     One-shot read-only bootstrap returning exchange root, slugs, baseline & summary
  diff-baseline Compare current target project against saved baseline.json (exit 0/1/2)
  check-round   Combined single-process status + ledger-check; supports --find-active/--root
  prefs         Inspect/manage the external skill preference file (show/set/reset/probe)
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import importlib
import pathlib
from typing import Any, Optional

_SCRIPTS_DIR = str(pathlib.Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

_IS_AUDIT_STATE_ENTRY = True
ENV_EXCHANGE_ROOT = "RED_BLUE_AUDIT_ROOT"
USER_PREFS_PATH = pathlib.Path.home() / ".gemini" / "red-blue-audit.user.json"
ENV_REVIEW_TIER = "RED_BLUE_AUDIT_TIER"

_MODULE_EXPORTS: dict[str, tuple[str, ...]] = {
    "common": (
        "WINDOWS_RESERVED_NAMES", "TASK_SLUG_FIELD_RE", "VERIFY_SUBDIR_RE",
        "MAX_VERIFY_VERSION", "MAX_WHITELIST_ITEMS", "MAX_WHITELIST_SUMMARY_BYTES",
        "MAX_WHITELIST_FILE_BYTES", "sanitize_slug", "resolve_exchange_root",
    ),
    "memory": (
        "MAX_GUARDRAILS_ITEMS", "MAX_GUARDRAIL_ITEM_LEN", "PROJECT_MEMORY_DIR_NAME",
        "PROJECT_MEMORY_SCHEMA_VERSION",
    ),
    "prefs": (
        "ENV_EXCHANGE_MODE", "_build_startup_menu",
    ),
    "baseline": (
        "PRUNE_DIRS", "MAX_BASELINE_FILES", "MAX_WALK_DEPTH", "baseline_incomplete_reasons",
        "summarize_baseline", "compute_baseline", "load_saved_baseline", "diff_baselines",
        "compute_changed_files",
    ),
    "round_parse": (
        "ROUND_FILE_RE", "SIGN_OFF_RE", "BLIND_PROOF_RE", "EXPLICIT_DISPUTE_TOKEN",
        "HEADING_LINE_RE", "ID_A_RE", "ID_B_RE", "ID_A_REF_RE", "ID_B_REF_RE", "ID_ANCHOR_RE",
        "VERIFY_PASS_LINE_RE", "VERIFY_PENDING_LINE_RE", "VERIFY_BLOCK_LINE_RE",
        "VERIFY_PASS_RE", "VERIFY_BLOCK_RE", "VERIFY_TASK_HINT_RE", "REVIEW_INCOMPLETE_TOKEN",
        "SIGN_OFF_AGREE_STANCES", "SIGN_OFF_DISPUTE_STANCES", "E1_OBS_PREFIX_RE",
        "parse_id_anchor", "parse_signoff_table",
    ),
    "round_ledger": (
        "USER_APPROVE_TOKENS", "USER_REVOKE_TOKEN", "parse_final_plan_dispositions",
        "check_ledger",
    ),
    "round_status": (
        "DISPUTE_HEADER_RE", "DIVIDER_LINE_RE", "TASK_TARGET_RE", "TASK_PATH_DECOR_STRIP",
        "find_active_exchange_dirs", "inspect_exchange_status",
    ),
}
_EXPORT_MAP: dict[str, str] = {
    sym: mod for mod, syms in _MODULE_EXPORTS.items() for sym in syms
}


def __getattr__(name: str) -> Any:
    mod_name = _EXPORT_MAP.get(name)
    if mod_name is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    mod = importlib.import_module(f"_audit_state.{mod_name}")
    return getattr(mod, name)


def build_parser() -> argparse.ArgumentParser:
    """Build the four-subcommand CLI parser for red-blue-audit."""
    parser = argparse.ArgumentParser(description="Deterministic read-only state helper for red-blue-audit.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init-info", help="One-shot root, slug, baseline & summary bootstrap (F-06).")
    p_init.add_argument("--target", required=True, type=pathlib.Path, help="Target project directory.")
    p_init.add_argument("--project", required=True, help="Project name or slug.")
    p_init.add_argument("--task", required=True, help="Task name or slug.")
    p_init.add_argument(
        "--write-dir",
        type=pathlib.Path,
        default=None,
        help="F-08: exclusive baseline.json write target (must be outside the target repo; "
        "refuses to overwrite an existing baseline.json). Compact output only.",
    )
    p_init.add_argument(
        "--memory-root",
        type=pathlib.Path,
        default=None,
        help="F-07: optional explicit exchange root override for reading project guardrails memory (testing isolation).",
    )
    p_init.add_argument(
        "--whitelist-files",
        action="append",
        default=None,
        help="P4-05: optional relative target file paths (repeatable or comma-separated) for read-only line/byte summary.",
    )
    p_init.add_argument(
        "--full-baseline",
        action="store_true",
        help="Return the full per-file baseline map in init-info stdout even when >200 files or >16KB.",
    )
    p_init.add_argument(
        "--compact",
        action="store_true",
        help="Emit compact init-info JSON (omits verbose display menus and redundant metadata).",
    )
    p_init.add_argument(
        "--write-task",
        nargs="?",
        const="__AUTO__",
        default=None,
        help="Atomically write 00-task.md alongside --write-dir (or to an explicit repo-external dir/.md path).",
    )
    p_init.add_argument("--goal", type=str, default="", help="Sanitized review goal for --write-task.")
    p_init.add_argument("--constraints", action="append", default=None, help="Confirmed constraints for --write-task (repeatable).")
    p_init.add_argument("--scope", type=str, default="", help="Review scope for --write-task.")
    p_init.add_argument("--review-tier", choices=("fast", "standard", "heavy"), default=None, help="Review tier for --write-task.")
    p_init.add_argument("--allow-private-ip", action="store_true", help="Allow private IPv4/ULA in --write-task sanitize preflight.")

    p_diff = sub.add_parser("diff-baseline", help="Check target project for drift against a saved baseline.json.")
    p_diff.add_argument("target", type=pathlib.Path, help="Target project directory.")
    p_diff.add_argument("saved", type=pathlib.Path, help="Path to the saved baseline.json.")
    p_diff.add_argument(
        "--preflight",
        action="store_true",
        help="P3-07: attach structured read-only preflight (stats/encoding/pycache/sanitize/inline_diff).",
    )
    p_diff.add_argument(
        "--block-user-paths",
        action="store_true",
        help="P3-07: preflight sanitize scan blocks local OS username paths.",
    )
    p_diff.add_argument(
        "--allow-private-ip",
        action="store_true",
        help="P3-07: preflight sanitize scan allows private/CGNAT IPv4 and ULA IPv6.",
    )
    p_diff.add_argument(
        "--write-verify-task",
        type=pathlib.Path,
        default=None,
        help="P4-05: repo-external verify-v{V} directory (or .md path) to atomically write 00-task.md with preflight summary.",
    )
    p_diff.add_argument(
        "--verify-version",
        type=int,
        default=None,
        help="P4-05: verify round number (1..MAX_VERIFY_VERSION; inferred from verify-vN dir name if omitted).",
    )
    p_diff.add_argument(
        "--verify-mode",
        choices=("single_b", "dual"),
        default=None,
        help="P4-05: requested verify_mode (heavy tier or diff_complete=false forces dual; violation raises SINGLE_B_VERIFY_DENIED).",
    )
    p_diff.add_argument(
        "--review-tier",
        choices=("fast", "standard", "heavy"),
        default=None,
        help="P4-05: review_tier override for generated verify task (defaults to parent 00-task.md or local prefs).",
    )
    p_diff.add_argument(
        "--task-slug",
        type=str,
        default=None,
        help="P4-05: optional task slug for generated verify task.",
    )
    p_diff.add_argument(
        "--fix-used",
        type=int,
        default=None,
        help="P4-05: optional fix_used counter for generated verify task (defaults to parent 00-task.md or 0).",
    )

    p_cr = sub.add_parser("check-round", help="Combined single-process status + ledger-check (F-03/F-14).")
    p_cr.add_argument("exchange_dir", nargs="?", type=pathlib.Path, default=None, help="Exchange directory path.")
    p_cr.add_argument("--find-active", type=pathlib.Path, default=None, help="Find the active exchange dir matching the target project instead of a direct path.")
    p_cr.add_argument("--root", type=pathlib.Path, default=None, help="Override root when using --find-active.")
    p_cr.add_argument("--expected-round", type=int, default=None, help="Optional expected current round k.")
    p_cr.add_argument("--expected-anchor", type=str, default=None, help="Optional expected [ID-ANCHOR] line.")
    p_cr.add_argument(
        "--max-rounds",
        type=int,
        default=2,
        help="F-03/F-05: design-phase convergence cap (USER_DECIDE circuit breaker at round >= max-rounds; default 2).",
    )

    p_prefs = sub.add_parser("prefs", help="Inspect and manage the external skill preference file (F-06).")
    prefs_sub = p_prefs.add_subparsers(dest="prefs_action", required=True)
    prefs_sub.add_parser("show", help="Read-only: saved values, effective values & env override sources.")
    p_prefs_set = prefs_sub.add_parser("set", help="Validate and atomically set a single preference key.")
    p_prefs_set.add_argument("key", help="Preference key (e.g. default_mode, reviewer_b.tool, executor.model).")
    p_prefs_set.add_argument("value", nargs="?", default=None, help="New value for the key (omit when using --clear).")
    p_prefs_set.add_argument("--clear", action="store_true", help="Explicitly clear/unset the key (PowerShell 5.1 safe).")
    p_prefs_unset = prefs_sub.add_parser("unset", help="Explicitly clear/unset a single preference key (PowerShell 5.1 safe).")
    p_prefs_unset.add_argument("key", help="Preference key to clear (e.g. reviewer_b.model, executor.fallback_order).")
    prefs_sub.add_parser("reset", help="Reset ONLY the skill preference file (MCP/account pool untouched).")
    p_prefs_probe = prefs_sub.add_parser("probe", help="Read-only: probe prefs effective state, local CLI, exchange root & MCP fallback.")
    p_prefs_probe.add_argument("--target", type=pathlib.Path, default=None, help="Optional target project path for exchange-root resolution.")
    p_prefs_mem = prefs_sub.add_parser("memory", help="F-07: show/set/clear external per-project guardrails memory.")
    mem_sub = p_prefs_mem.add_subparsers(dest="memory_action", required=True)
    for mem_action in ("show", "set", "clear"):
        p_mem = mem_sub.add_parser(mem_action, help=f"{mem_action.capitalize()} per-project guardrails memory.")
        p_mem.add_argument("--target", required=True, type=pathlib.Path, help="Target project directory.")
        p_mem.add_argument("--root", type=pathlib.Path, default=None, help="Optional explicit exchange root override.")
        if mem_action == "set":
            p_mem.add_argument(
                "--point",
                action="append",
                default=None,
                help="Guardrail point (repeatable; max 8 items, <=160 chars each).",
            )
            p_mem.add_argument(
                "--from-stdin",
                action="store_true",
                help="Read guardrail points from stdin (JSON array or one per line).",
            )
    return parser


_CACHED_PARSER: Optional[argparse.ArgumentParser] = None


def main(argv: Optional[list[str]] = None) -> int:
    global _CACHED_PARSER
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass

    if _CACHED_PARSER is None:
        _CACHED_PARSER = build_parser()
    args = _CACHED_PARSER.parse_args(argv)

    if args.cmd == "init-info":
        from _audit_state.baseline import cmd_init_info

        return cmd_init_info(args)
    if args.cmd == "diff-baseline":
        from _audit_state.preflight import cmd_diff_baseline

        return cmd_diff_baseline(args)
    if args.cmd == "check-round":
        from _audit_state.round_status import cmd_check_round

        return cmd_check_round(args)
    if args.cmd == "prefs":
        from _audit_state.prefs import cmd_prefs

        return cmd_prefs(args)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())

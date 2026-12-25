"""External user preference resolution, startup menu builder, and prefs CLI."""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import re
import shutil
import sys
from typing import Any, Optional

from _audit_state.common import (
    ENV_EXCHANGE_ROOT, _PREFS_TIER_ENUM, _write_json_atomic_replace,
    get_user_prefs_path, resolve_exchange_root,
)

# F-06: external preference (prefs) deterministic subcommand helpers.
ENV_EXCHANGE_MODE = "RED_BLUE_AUDIT_MODE"
ENV_REVIEW_TIER = "RED_BLUE_AUDIT_TIER"
_PREFS_MODE_ENUM = frozenset({"smart", "ask", "auto", "semi", "manual", "single"})
_PREFS_REVIEWER_A_TOOLS = frozenset({
    "current_window",
    "subagent",
    "codexBridge",
    "dshHeadlessBridge",
    "opencodeHeadlessBridge",
    "opencodeBridge",
    "cli",
})
_PREFS_REVIEWER_B_TOOLS = frozenset({"codexBridge", "dshHeadlessBridge", "opencodeHeadlessBridge", "opencodeBridge", "cli", "manual"})
_PREFS_EXECUTOR_TOOLS = frozenset({
    "opencodeHeadlessBridge",
    "dshHeadlessBridge",
    "opencodeBridge",
    "codexBridge",
    "cli",
    "main_window",
    "self_subagent",
    "current_window",
    "manual",
})
_PREFS_EFFORT_ENUM = frozenset({"xhigh", "high", "medium", "low", ""})
_PREFS_REVIEWER_B_EFFORT_ENUM = _PREFS_EFFORT_ENUM | frozenset({"max"})
_PREFS_EXECUTOR_VARIANT_ENUM = _PREFS_EFFORT_ENUM | frozenset({"auto"})
# F-03: ordered executor fallback list (empty [] = default legacy downgrade chain).
_PREFS_EXECUTOR_FALLBACK_TOKENS = _PREFS_EXECUTOR_TOOLS | frozenset({"pause"})
_FALLBACK_ORDER_SPLIT_RE = re.compile(r"\s*(?:->|=>|→|,|>)\s*")


def _validate_fallback_order_list(
    items: list[Any],
) -> tuple[bool, list[str], str]:
    if not items:
        return True, [], ""
    seen: set[str] = set()
    out: list[str] = []
    for idx, item in enumerate(items):
        if not isinstance(item, str) or not item:
            return False, [], "executor.fallback_order members must be non-empty tool names"
        if item not in _PREFS_EXECUTOR_FALLBACK_TOKENS:
            allowed = ", ".join(sorted(_PREFS_EXECUTOR_FALLBACK_TOKENS))
            return False, [], f"executor.fallback_order member {item!r} is invalid; allowed: {allowed}"
        if item in seen:
            return False, [], f"executor.fallback_order contains duplicate member: {item}"
        if item == "pause" and idx != len(items) - 1:
            return False, [], "executor.fallback_order only allows 'pause' as the final sentinel"
        seen.add(item)
        out.append(item)
    return True, out, ""


def _parse_fallback_order_value(raw: str) -> tuple[bool, list[str], str]:
    text = raw.strip()
    if not text:
        return True, [], ""
    if text.startswith("["):
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            return False, [], "executor.fallback_order must be a valid JSON array or separator-delimited string"
        if not isinstance(parsed, list):
            return False, [], "executor.fallback_order must be a JSON array of tool names"
        return _validate_fallback_order_list(parsed)
    parts = _FALLBACK_ORDER_SPLIT_RE.split(text)
    tokens: list[str] = []
    for part in parts:
        tok = part.strip()
        if not tok:
            return False, [], "executor.fallback_order contains an empty member"
        tokens.append(tok)
    return _validate_fallback_order_list(tokens)


def _resolve_executor_fallback_order(
    data: Optional[dict[str, Any]],
) -> tuple[list[str], str, list[str]]:
    warnings: list[str] = []
    if isinstance(data, dict):
        sec = data.get("executor")
        if isinstance(sec, dict) and "fallback_order" in sec:
            raw = sec.get("fallback_order")
            if isinstance(raw, list):
                ok, points, err = _validate_fallback_order_list(raw)
            elif isinstance(raw, str):
                ok, points, err = _parse_fallback_order_value(raw)
            else:
                ok, points, err = False, [], "executor.fallback_order must be a list of tool names"
            if not ok:
                warnings.append(f"Saved executor.fallback_order is invalid ({err}); fell back to default.")
                return [], "default", warnings
            if not points:
                return [], "default", warnings
            return points, "user-pref:executor.fallback_order", warnings
    return [], "default", warnings


def _load_prefs_file() -> tuple[Optional[dict[str, Any]], Optional[str]]:
    """F-06: load the skill preference file. Returns (data, error).

    data is None when the file is missing OR corrupt; error is None when the file
    is simply missing, and a clear message when it is corrupt/unreadable (never
    silently rebuilt).
    """
    prefs_path = get_user_prefs_path()
    if not prefs_path.is_file():
        return None, None
    try:
        raw_bytes = prefs_path.read_bytes()
        if raw_bytes.startswith((b"\xff\xfe", b"\xfe\xff")):
            raw = raw_bytes.decode("utf-16")
        else:
            raw = raw_bytes.decode("utf-8-sig")
        data = json.loads(raw)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return None, f"prefs file corrupt or unreadable ({prefs_path}): {exc.__class__.__name__}"
    if not isinstance(data, dict):
        return None, f"prefs file corrupt: expected a JSON object at {prefs_path}"
    return data, None


def _prefs_set_validator(key: str) -> Optional[tuple[Any, str]]:
    """F-06: return (validator, error_message) for a prefs key, or None if unknown."""
    if key == "default_mode":
        return (lambda v: v in _PREFS_MODE_ENUM, "default_mode must be one of: smart, ask, auto, semi, manual, single")
    if key == "exchange_root":
        return (lambda v: bool(v.strip()) and "\x00" not in v, "exchange_root must be a non-empty path string")
    if key == "review_tier":
        return (lambda v: v in _PREFS_TIER_ENUM, "review_tier must be one of: fast, standard, heavy")
    if key == "reviewer_a.tool":
        return (
            lambda v: v in _PREFS_REVIEWER_A_TOOLS,
            "reviewer_a.tool must be one of: current_window, subagent, codexBridge, dshHeadlessBridge, opencodeHeadlessBridge, opencodeBridge, cli",
        )
    if key == "reviewer_a.model":
        return (lambda v: "\x00" not in v, "reviewer_a.model must be a string (empty to clear)")
    if key == "reviewer_a.heavy_model":
        return (lambda v: "\x00" not in v, "reviewer_a.heavy_model must be a string (empty to clear)")
    if key == "reviewer_b.tool":
        return (lambda v: v in _PREFS_REVIEWER_B_TOOLS, "reviewer_b.tool must be one of: codexBridge, dshHeadlessBridge, opencodeHeadlessBridge, opencodeBridge, cli, manual")
    if key == "reviewer_b.model":
        return (lambda v: "\x00" not in v, "reviewer_b.model must be a string (empty to clear)")
    if key == "reviewer_a.effort":
        return (
            lambda v: v in _PREFS_EFFORT_ENUM,
            "reviewer_a.effort must be one of: xhigh, high, medium, low, or empty (clear)",
        )
    if key in ("reviewer_b.r1_effort", "reviewer_b.r2_effort"):
        return (
            lambda v: v in _PREFS_REVIEWER_B_EFFORT_ENUM,
            "reviewer_b effort must be one of: max, xhigh, high, medium, low, or empty (clear)",
        )
    if key == "executor.variant":
        return (
            lambda v: v in _PREFS_EXECUTOR_VARIANT_ENUM,
            "executor.variant must be one of: auto, xhigh, high, medium, low, or empty (clear)",
        )
    if key == "executor.tool":
        return (
            lambda v: v in _PREFS_EXECUTOR_TOOLS,
            "executor.tool must be one of: opencodeHeadlessBridge, dshHeadlessBridge, opencodeBridge, codexBridge, cli, main_window, self_subagent, current_window, manual",
        )
    if key == "executor.model":
        return (lambda v: "\x00" not in v, "executor.model must be a string (empty to clear)")
    if key == "executor.heavy_model":
        return (lambda v: "\x00" not in v, "executor.heavy_model must be a string (empty to clear)")
    return None


def _resolve_role_pref(
    data: Optional[dict[str, Any]],
    section: str,
    field: str,
    default: str,
    *,
    allowed: Optional[frozenset[str]] = None,
) -> tuple[str, str]:
    """Read a nested role preference with safe fallback to default on missing/empty."""
    if isinstance(data, dict):
        sec = data.get(section)
        if isinstance(sec, dict):
            val = sec.get(field)
            if isinstance(val, str) and val != "":
                if allowed is None or val in allowed:
                    return val, f"user-pref:{section}.{field}"
    return default, "default"


def _resolve_effective_mode(data: Optional[dict[str, Any]]) -> tuple[str, str, list[str]]:
    """F-06: shared default_mode resolution with strict enum validation.

    Returns (effective_mode, source, warnings): an invalid RED_BLUE_AUDIT_MODE is
    ignored with a warning and falls through to saved_mode; an invalid saved_mode
    falls back to 'smart' with a warning.
    """
    env_mode = os.environ.get(ENV_EXCHANGE_MODE, "").strip()
    saved_mode = data.get("default_mode") if data else None
    warnings: list[str] = []
    if env_mode:
        if env_mode in _PREFS_MODE_ENUM:
            return env_mode, f"env:{ENV_EXCHANGE_MODE}", warnings
        warnings.append(f"Env {ENV_EXCHANGE_MODE}={env_mode!r} is invalid; ignored.")
    if isinstance(saved_mode, str) and saved_mode:
        if saved_mode in _PREFS_MODE_ENUM:
            return saved_mode, "user-pref:default_mode", warnings
        warnings.append(f"Saved default_mode {saved_mode!r} is invalid; fell back to 'smart'.")
    return "smart", "default", warnings


def _resolve_effective_tier(data: Optional[dict[str, Any]]) -> tuple[str, str, list[str]]:
    """P3-04: shared review_tier resolution with strict enum validation."""
    env_tier = os.environ.get(ENV_REVIEW_TIER, "").strip()
    saved_tier = data.get("review_tier") if data else None
    warnings: list[str] = []
    if env_tier:
        if env_tier in _PREFS_TIER_ENUM:
            return env_tier, f"env:{ENV_REVIEW_TIER}", warnings
        warnings.append(f"Env {ENV_REVIEW_TIER}={env_tier!r} is invalid; ignored.")
    if isinstance(saved_tier, str) and saved_tier:
        if saved_tier in _PREFS_TIER_ENUM:
            return saved_tier, "user-pref:review_tier", warnings
        warnings.append(f"Saved review_tier {saved_tier!r} is invalid; fell back to 'standard'.")
    return "standard", "default", warnings


def _clean_inline_label(raw: Any) -> str:
    """Fold line breaks into single spaces so dynamic labels never break menu line count."""
    if not isinstance(raw, str):
        return ""
    return re.sub(r"[\r\n]+", " ", raw).strip()


def _format_dual_model_suffix(model: Any, heavy_model: Any) -> str:
    """Render optional single/dual-family model suffix with zero trailing separator when empty."""
    base = _clean_inline_label(model)
    heavy = _clean_inline_label(heavy_model)
    if base and heavy:
        return f" · {base} / 高危 {heavy}"
    if base:
        return f" · {base}"
    if heavy:
        return f" · 高危 {heavy}"
    return ""


def _resolve_effective_prefs_snapshot() -> dict[str, Any]:
    """P4-05: pure-local effective prefs snapshot (zero subprocesses / zero which / zero network)."""
    data, _err = _load_prefs_file()
    eff_mode, mode_src, _mw = _resolve_effective_mode(data)
    eff_tier, tier_src, _tw = _resolve_effective_tier(data)
    ra_tool, _ = _resolve_role_pref(
        data, "reviewer_a", "tool", "current_window", allowed=_PREFS_REVIEWER_A_TOOLS
    )
    ra_model, _ = _resolve_role_pref(data, "reviewer_a", "model", "")
    ra_heavy_model, ra_heavy_model_src = _resolve_role_pref(data, "reviewer_a", "heavy_model", "")
    rb_tool, _ = _resolve_role_pref(
        data, "reviewer_b", "tool", "", allowed=_PREFS_REVIEWER_B_TOOLS
    )
    rb_model, _ = _resolve_role_pref(data, "reviewer_b", "model", "")
    rb_r1, rb_r1_src = _resolve_role_pref(
        data, "reviewer_b", "r1_effort", "", allowed=_PREFS_REVIEWER_B_EFFORT_ENUM
    )
    rb_r2, rb_r2_src = _resolve_role_pref(
        data, "reviewer_b", "r2_effort", "", allowed=_PREFS_REVIEWER_B_EFFORT_ENUM
    )
    ex_tool, _ = _resolve_role_pref(
        data, "executor", "tool", "", allowed=_PREFS_EXECUTOR_TOOLS
    )
    ex_model, _ = _resolve_role_pref(data, "executor", "model", "")
    ex_heavy_model, ex_heavy_model_src = _resolve_role_pref(data, "executor", "heavy_model", "")
    ex_variant, _ = _resolve_role_pref(
        data, "executor", "variant", "", allowed=_PREFS_EXECUTOR_VARIANT_ENUM
    )
    ex_fallback, _fb_src, _fbw = _resolve_executor_fallback_order(data)
    return {
        "default_mode": eff_mode,
        "default_mode_source": mode_src,
        "review_tier": eff_tier,
        "review_tier_source": tier_src,
        "reviewer_a": ra_tool,
        "reviewer_a_model": ra_model,
        "reviewer_a_heavy_model": ra_heavy_model,
        "reviewer_a_heavy_model_source": ra_heavy_model_src,
        "reviewer_b": rb_tool,
        "reviewer_b_model": rb_model,
        "reviewer_b_r1_effort": rb_r1,
        "reviewer_b_r1_effort_source": rb_r1_src,
        "reviewer_b_r2_effort": rb_r2,
        "reviewer_b_r2_effort_source": rb_r2_src,
        "executor": ex_tool,
        "executor_model": ex_model,
        "executor_heavy_model": ex_heavy_model,
        "executor_heavy_model_source": ex_heavy_model_src,
        "executor_variant": ex_variant,
        "executor_fallback_order": ex_fallback,
    }


def _build_startup_menu(runtime_tier: Optional[str] = None) -> tuple[str, dict[str, str]]:
    """P4-05: render 6-line Markdown blockquote startup control menu from pure-local prefs (zero paths/secrets)."""
    snap = _resolve_effective_prefs_snapshot()
    ra_labels = {
        "current_window": "当前窗口（只读）",
        "subagent": "后台子代理（只读·自动带前情）",
        "codexBridge": "Codex 只读",
        "dshHeadlessBridge": "DSH 无头只读",
        "opencodeHeadlessBridge": "无头 OpenCode 只读",
        "opencodeBridge": "桌面 OpenCode 只读",
        "cli": "CLI 只读",
    }
    rb_labels = {
        "": "自动探测",
        "codexBridge": "Codex 无头",
        "dshHeadlessBridge": "DSH 无头",
        "opencodeHeadlessBridge": "无头 OpenCode",
        "opencodeBridge": "桌面 OpenCode",
        "cli": "CLI",
        "manual": "纯手动",
    }
    ex_labels = {
        "": "自动探测",
        "dshHeadlessBridge": "DSH 无头",
        "opencodeHeadlessBridge": "无头 OpenCode",
        "opencodeBridge": "桌面 OpenCode",
        "codexBridge": "Codex 写码",
        "main_window": "主窗口",
        "self_subagent": "后台分身",
        "current_window": "本窗直改",
        "cli": "CLI",
        "manual": "纯手动",
    }
    mode_labels = {
        "smart": "智能直跑（明说改码→1，其余→0）",
        "ask": "每次询问",
        "auto": "全自动（1）",
        "semi": "半自动（2）",
        "manual": "纯手动（3）",
        "single": "单窗口（4）",
    }
    tier_labels = {
        "fast": "闪电（fast）",
        "standard": "自动-标准（标准/高危升重装甲）",
        "heavy": "重装甲（heavy）",
    }
    ra_raw = snap["reviewer_a"]
    rb_raw = snap["reviewer_b"]
    ex_raw = snap["executor"]
    var_raw = snap["executor_variant"]
    mode_raw = snap["default_mode"]
    tier_raw = snap["review_tier"]

    ra_lbl = ra_labels.get(ra_raw, ra_raw or "当前窗口（只读）")
    rb_lbl = rb_labels.get(rb_raw, rb_raw or "自动探测")
    ex_lbl = ex_labels.get(ex_raw, ex_raw or "自动探测")
    var_lbl = "自动" if var_raw in ("", "auto") else f"锁定 {var_raw}"
    mode_lbl = mode_labels.get(mode_raw, mode_raw)
    if tier_raw == "standard":
        if runtime_tier == "heavy":
            tier_lbl = "自动-重装甲（标准/高危升重装甲）"
        elif runtime_tier == "fast":
            tier_lbl = "闪电（fast）"
        else:
            tier_lbl = "自动-标准（标准/高危升重装甲）"
    elif runtime_tier and runtime_tier != tier_raw:
        tier_lbl = tier_labels.get(runtime_tier, runtime_tier)
    else:
        tier_lbl = tier_labels.get(tier_raw, tier_raw)

    rb_model = _clean_inline_label(snap["reviewer_b_model"])

    ra_suffix = _format_dual_model_suffix(snap["reviewer_a_model"], snap["reviewer_a_heavy_model"])
    rb_suffix = f" · {rb_model}" if rb_model else ""
    ex_suffix = _format_dual_model_suffix(snap["executor_model"], snap["executor_heavy_model"])

    rb_r1 = snap["reviewer_b_r1_effort"]
    rb_r1_src = snap["reviewer_b_r1_effort_source"]
    rb_r2 = snap["reviewer_b_r2_effort"]
    rb_r2_src = snap["reviewer_b_r2_effort_source"]
    if rb_r1_src == "default" and rb_r2_src == "default":
        rb_effort_lbl = "自动升降"
    elif rb_r1_src != "default" and rb_r2_src != "default":
        rb_effort_lbl = f"锁定 {rb_r1}" if rb_r1 == rb_r2 else f"锁定 {rb_r1}/{rb_r2}"
    elif rb_r1_src != "default":
        rb_effort_lbl = f"锁定 {rb_r1}/自动"
    else:
        rb_effort_lbl = f"锁定 自动/{rb_r2}"

    fb_labels = dict(ex_labels)
    fb_labels["pause"] = "暂停"
    fb_items = snap["executor_fallback_order"]
    fb_chain = " → ".join(fb_labels.get(tok, tok) for tok in fb_items)
    ex_detail = f"配速：{var_lbl}｜备胎：{fb_chain}" if fb_chain else f"配速：{var_lbl}"

    lines = [
        f"> **⚔️ 红蓝对抗 · 总控菜单**｜默认：{mode_lbl}｜档位：{tier_lbl}",
        f"> - **Agent A**：{ra_lbl}{ra_suffix}",
        f"> - **Agent B**：{rb_lbl}{rb_suffix}（{rb_effort_lbl}）",
        f"> - **🛠️ 写码端**：{ex_lbl}{ex_suffix}（{ex_detail}）",
        "> - **模式**：0 只审不改｜**1 全自动（推荐）**｜2 半自动｜3 纯手动｜4 单窗口（须亲口批「在本窗口直接修改」解锁）",
        "> - **入口**：菜单｜设置（看详情，回「修改」改配置）｜帮助｜退出｜codex账号",
    ]
    meta = {
        "default_mode": mode_raw,
        "review_tier": tier_raw,
        "reviewer_a": ra_raw,
        "reviewer_b": rb_raw or "auto",
        "executor": ex_raw or "auto",
        "executor_variant": var_raw or "auto",
    }
    return "\n".join(lines), meta


def _cmd_prefs_show() -> int:
    """F-06: strictly read-only; never writes the prefs file."""
    data, err = _load_prefs_file()
    env_mode = os.environ.get(ENV_EXCHANGE_MODE, "").strip()
    env_root = os.environ.get(ENV_EXCHANGE_ROOT, "").strip()
    env_tier = os.environ.get(ENV_REVIEW_TIER, "").strip()
    eff_mode, mode_src, pref_warnings = _resolve_effective_mode(data)
    eff_tier, tier_src, tier_warnings = _resolve_effective_tier(data)
    pref_warnings.extend(tier_warnings)
    eff_root_path, eff_root_src, _root_warns = resolve_exchange_root()
    ra_tool, ra_tool_src = _resolve_role_pref(
        data, "reviewer_a", "tool", "current_window", allowed=_PREFS_REVIEWER_A_TOOLS
    )
    ra_model, ra_model_src = _resolve_role_pref(data, "reviewer_a", "model", "")
    ra_heavy_model, ra_heavy_model_src = _resolve_role_pref(data, "reviewer_a", "heavy_model", "")
    ra_effort, ra_effort_src = _resolve_role_pref(
        data, "reviewer_a", "effort", "", allowed=_PREFS_EFFORT_ENUM
    )
    rb_tool, rb_tool_src = _resolve_role_pref(
        data, "reviewer_b", "tool", "", allowed=_PREFS_REVIEWER_B_TOOLS
    )
    rb_model, rb_model_src = _resolve_role_pref(data, "reviewer_b", "model", "")
    rb_r1, rb_r1_src = _resolve_role_pref(
        data, "reviewer_b", "r1_effort", "", allowed=_PREFS_REVIEWER_B_EFFORT_ENUM
    )
    rb_r2, rb_r2_src = _resolve_role_pref(
        data, "reviewer_b", "r2_effort", "", allowed=_PREFS_REVIEWER_B_EFFORT_ENUM
    )
    ex_tool, ex_tool_src = _resolve_role_pref(
        data, "executor", "tool", "", allowed=_PREFS_EXECUTOR_TOOLS
    )
    ex_model, ex_model_src = _resolve_role_pref(data, "executor", "model", "")
    ex_heavy_model, ex_heavy_model_src = _resolve_role_pref(data, "executor", "heavy_model", "")
    ex_variant, ex_variant_src = _resolve_role_pref(
        data, "executor", "variant", "", allowed=_PREFS_EXECUTOR_VARIANT_ENUM
    )
    ex_fallback_order, ex_fallback_src, fallback_warnings = _resolve_executor_fallback_order(data)
    pref_warnings.extend(fallback_warnings)
    prefs_path = get_user_prefs_path()
    out = {
        "prefs_path": str(prefs_path),
        "file_exists": prefs_path.is_file(),
        "corrupt": err is not None,
        "error": err,
        "warnings": pref_warnings,
        "saved": data,
        "env_overrides": {
            ENV_EXCHANGE_MODE: env_mode or None,
            ENV_EXCHANGE_ROOT: env_root or None,
            ENV_REVIEW_TIER: env_tier or None,
        },
        "effective": {
            "default_mode": eff_mode,
            "default_mode_source": mode_src,
            "review_tier": eff_tier,
            "review_tier_source": tier_src,
            "review_tier_mode": "auto" if tier_src == "default" else "locked",
            "exchange_root": str(eff_root_path),
            "exchange_root_source": eff_root_src,
            "reviewer_a": {
                "tool": ra_tool,
                "tool_source": ra_tool_src,
                "model": ra_model,
                "model_source": ra_model_src,
                "heavy_model": ra_heavy_model,
                "heavy_model_source": ra_heavy_model_src,
                "effort": ra_effort,
                "effort_source": ra_effort_src,
                "effort_mode": "auto" if ra_effort_src == "default" else "locked",
            },
            "reviewer_b": {
                "tool": rb_tool,
                "tool_source": rb_tool_src,
                "model": rb_model,
                "model_source": rb_model_src,
                "r1_effort": rb_r1,
                "r1_effort_source": rb_r1_src,
                "r1_effort_mode": "auto" if rb_r1_src == "default" else "locked",
                "r2_effort": rb_r2,
                "r2_effort_source": rb_r2_src,
                "r2_effort_mode": "auto" if rb_r2_src == "default" else "locked",
            },
            "executor": {
                "tool": ex_tool,
                "tool_source": ex_tool_src,
                "model": ex_model,
                "model_source": ex_model_src,
                "heavy_model": ex_heavy_model,
                "heavy_model_source": ex_heavy_model_src,
                "variant": ex_variant,
                "variant_source": ex_variant_src,
                "variant_mode": "auto" if (ex_variant_src == "default" or ex_variant in ("", "auto")) else "locked",
                "fallback_order": ex_fallback_order,
                "fallback_order_source": ex_fallback_src,
            },
        },
    }
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0 if err is None else 2


def _cmd_prefs_set(key: str, value: str) -> int:
    """F-06: validate then atomically update a single key, preserving all others.

    Refuses to silently overwrite a corrupt prefs file.
    """
    stored_value: Any = value
    if key == "executor.fallback_order":
        ok_fo, parsed_fo, err_fo = _parse_fallback_order_value(value)
        if not ok_fo:
            print(f"[ERROR] {err_fo}", file=sys.stderr)
            return 2
        stored_value = parsed_fo
    else:
        validator = _prefs_set_validator(key)
        if validator is None:
            print(f"[ERROR] Unknown prefs key: {key}", file=sys.stderr)
            return 2
        check, err_msg = validator
        if not check(value):
            print(f"[ERROR] {err_msg}", file=sys.stderr)
            return 2
    data, err = _load_prefs_file()
    if err is not None:
        print(f"[ERROR] Refusing to overwrite corrupt prefs file: {err}", file=sys.stderr)
        return 2
    if data is None:
        data = {}
    if "." in key:
        section, sub = key.split(".", 1)
        sec = data.get(section)
        if not isinstance(sec, dict):
            sec = {}
        sec[sub] = stored_value
        data[section] = sec
    else:
        data[key] = stored_value
    prefs_path = get_user_prefs_path()
    try:
        _write_json_atomic_replace(prefs_path, data)
    except OSError as exc:
        print(f"[ERROR] Unable to write prefs file ({exc.__class__.__name__})", file=sys.stderr)
        return 2
    print(json.dumps({"set": key, "value": stored_value, "prefs_path": str(prefs_path)}, ensure_ascii=False))
    return 0


def _cmd_prefs_unset(key: str, *, via_set_clear: bool = False) -> int:
    """Explicitly clear/unset a known preference key (PowerShell 5.1 safe)."""
    if key != "executor.fallback_order" and _prefs_set_validator(key) is None:
        print(f"[ERROR] Unknown prefs key: {key}", file=sys.stderr)
        return 2
    data, err = _load_prefs_file()
    if err is not None:
        print(f"[ERROR] Refusing to overwrite corrupt prefs file: {err}", file=sys.stderr)
        return 2
    prefs_path = get_user_prefs_path()
    changed = False
    if isinstance(data, dict):
        if "." in key:
            section, sub = key.split(".", 1)
            sec = data.get(section)
            if isinstance(sec, dict) and sub in sec:
                del sec[sub]
                if not sec:
                    del data[section]
                changed = True
        elif key in data:
            del data[key]
            changed = True
        if changed:
            try:
                _write_json_atomic_replace(prefs_path, data)
            except OSError as exc:
                print(f"[ERROR] Unable to write prefs file ({exc.__class__.__name__})", file=sys.stderr)
                return 2
    if via_set_clear:
        cleared_val: Any = [] if key == "executor.fallback_order" else ""
        payload: dict[str, Any] = {"set": key, "value": cleared_val, "cleared": True, "prefs_path": str(prefs_path)}
    else:
        payload = {"unset": key, "cleared": True, "removed": changed, "prefs_path": str(prefs_path)}
    print(json.dumps(payload, ensure_ascii=False))
    return 0


def _cmd_prefs_reset() -> int:
    """F-06: reset ONLY the skill preference file (MCP/account-pool config untouched)."""
    prefs_path = get_user_prefs_path()
    existed = prefs_path.is_file()
    if existed:
        try:
            prefs_path.unlink()
        except OSError as exc:
            print(f"[ERROR] Unable to remove prefs file ({exc.__class__.__name__})", file=sys.stderr)
            return 2
    print(json.dumps(
        {"reset": True, "removed": existed, "prefs_path": str(prefs_path),
         "note": "only the skill preference file is reset; MCP/account-pool config untouched"},
        ensure_ascii=False,
    ))
    return 0


def _cmd_prefs_probe(target: Optional[pathlib.Path] = None) -> int:
    """F-06: strictly read-only environment probe; never writes the prefs file.

    Returns one JSON document with the effective prefs state (incl. default_mode),
    local PATH CLI availability, exchange-root resolution, and a safe recommended
    fallback for the host-side MCP probe (which this script cannot reach itself).
    """
    data, err = _load_prefs_file()
    eff_mode, mode_src, pref_warnings = _resolve_effective_mode(data)
    eff_tier, tier_src, tier_warnings = _resolve_effective_tier(data)
    pref_warnings.extend(tier_warnings)
    env_mode = os.environ.get(ENV_EXCHANGE_MODE, "").strip()
    env_root = os.environ.get(ENV_EXCHANGE_ROOT, "").strip()
    env_tier = os.environ.get(ENV_REVIEW_TIER, "").strip()

    eff_root_path, eff_root_src, root_warns = resolve_exchange_root(target)
    pref_warnings.extend(root_warns)

    cli_probe = {name: shutil.which(name) for name in ("codex", "claude", "opencode")}
    # The host (not this script) owns the online MCP probe; we only flag the need.
    mcp_probe_required_by_host = True
    # Safe fallback when no online MCP is available: prefer a local CLI if present.
    recommended_fallback = "cli" if any(cli_probe.values()) else "manual"

    prefs_path = get_user_prefs_path()
    out = {
        "prefs_path": str(prefs_path),
        "file_exists": prefs_path.is_file(),
        "corrupt": err is not None,
        "error": err,
        "warnings": pref_warnings,
        "env_overrides": {
            ENV_EXCHANGE_MODE: env_mode or None,
            ENV_EXCHANGE_ROOT: env_root or None,
            ENV_REVIEW_TIER: env_tier or None,
        },
        "effective": {
            "default_mode": eff_mode,
            "default_mode_source": mode_src,
            "review_tier": eff_tier,
            "review_tier_source": tier_src,
        },
        "exchange_root": {
            "path": str(eff_root_path),
            "source": eff_root_src,
        },
        "cli_probe": cli_probe,
        "mcp_probe_required_by_host": mcp_probe_required_by_host,
        "recommended_fallback": recommended_fallback,
    }
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


def cmd_prefs(args: argparse.Namespace) -> int:
    """Execute the `prefs` subcommand."""
    if args.prefs_action == "show":
        return _cmd_prefs_show()
    if args.prefs_action == "set":
        clear_flag = bool(getattr(args, "clear", False))
        if clear_flag and args.value is not None:
            print("[ERROR] Cannot specify both a value and --clear.", file=sys.stderr)
            return 2
        if clear_flag:
            return _cmd_prefs_unset(args.key, via_set_clear=True)
        if args.value is None:
            print("[ERROR] Missing value for prefs set (pass a value or --clear).", file=sys.stderr)
            return 2
        return _cmd_prefs_set(args.key, args.value)
    if args.prefs_action == "unset":
        return _cmd_prefs_unset(args.key, via_set_clear=False)
    if args.prefs_action == "reset":
        return _cmd_prefs_reset()
    if args.prefs_action == "probe":
        return _cmd_prefs_probe(args.target)
    if args.prefs_action == "memory":
        from _audit_state.memory import _cmd_prefs_memory
        return _cmd_prefs_memory(
            args.memory_action,
            args.target,
            args.root,
            getattr(args, "point", None),
            bool(getattr(args, "from_stdin", False)),
        )
    return 2

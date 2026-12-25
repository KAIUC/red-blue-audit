"""External per-project guardrails memory storage, validation, and CLI handler."""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import re
import sys
from datetime import datetime, timezone
from typing import Any, Optional

from _audit_state.common import (
    _is_within_root, _load_sanitize_gate_module, _normalize_path_key, _probe_git_toplevel,
    _write_json_atomic_replace, resolve_exchange_root, sanitize_slug,
)

_SANITIZE_GATE_CACHE: Any = None


def _get_sanitize_gate() -> Any:
    global _SANITIZE_GATE_CACHE
    if _SANITIZE_GATE_CACHE is None:
        _SANITIZE_GATE_CACHE = _load_sanitize_gate_module()
    return _SANITIZE_GATE_CACHE

# F-07: external per-project guardrails memory limits and deterministic validation.
MAX_GUARDRAILS_ITEMS = 8
MAX_GUARDRAIL_ITEM_LEN = 160
PROJECT_MEMORY_DIR_NAME = "_project-memory"
PROJECT_MEMORY_SCHEMA_VERSION = 1
_GUARDRAIL_FORBIDDEN_TOKENS = (
    "[user-approved]",
    "[re-signed]",
    "[user-revoked]",
    "[dispute]",
    "[id-anchor]",
    "protocol=",
)
_GUARDRAIL_USER_PATH_RE = re.compile(
    r"(?:^|[^A-Za-z0-9])(?:[A-Za-z]:[\\/]|\\\\[A-Za-z0-9]|/(?:Users|home|root)/|~/|%USERPROFILE%)",
    re.IGNORECASE,
)
_GUARDRAIL_EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+\-*])"
    r"([A-Za-z0-9][A-Za-z0-9._%+\-*]{0,63})@"
    r"((?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}|localhost)"
    r"(?![A-Za-z0-9\-])"
)
_SAFE_EMAIL_DOMAINS = frozenset({"example.com", "example.org", "example.net"})


# F-07: deterministic external per-project guardrails memory helpers.
def _contains_real_email(text: str) -> bool:
    for m in _GUARDRAIL_EMAIL_RE.finditer(text):
        local = m.group(1)
        domain = m.group(2).lower()
        if "*" in local or "*" in domain:
            continue
        if domain == "localhost" or domain.endswith(".localhost"):
            continue
        if any(domain == d or domain.endswith("." + d) for d in _SAFE_EMAIL_DOMAINS):
            continue
        return True
    return False


def _contains_local_user_path(text: str) -> bool:
    if _GUARDRAIL_USER_PATH_RE.search(text):
        return True
    try:
        home_norm = os.path.normcase(str(pathlib.Path.home()))
    except Exception:
        return False
    if not home_norm:
        return False
    return home_norm in os.path.normcase(text)


def _validate_guardrail_point(raw: Any, *, normalize: bool) -> tuple[bool, str, str]:
    if not isinstance(raw, str):
        return False, "", "guardrail point must be a string"
    if "\x00" in raw:
        return False, "", "guardrail point contains a NUL character"
    text = raw
    if normalize:
        text = text.replace("\r", " ").replace("\n", " ")
        text = re.sub(r"[ \t]+", " ", text).strip()
    else:
        if "\r" in text or "\n" in text:
            return False, "", "guardrail point must be a single line"
        text = text.strip()
    if not text:
        return False, "", "guardrail point must not be empty"
    if len(text) > MAX_GUARDRAIL_ITEM_LEN:
        return False, "", f"guardrail point exceeds {MAX_GUARDRAIL_ITEM_LEN} characters"
    low = text.lower()
    for token in _GUARDRAIL_FORBIDDEN_TOKENS:
        if token in low:
            return False, "", f"guardrail point contains forbidden protocol token {token}"
    if _contains_local_user_path(text):
        return False, "", "guardrail point contains a local user path"
    if _contains_real_email(text):
        return False, "", "guardrail point contains a real email address"
    findings = _get_sanitize_gate()._scan_text_lines(
        text, "guardrail", allow_private_ip=False, block_user_paths=True,
    )
    if findings:
        rule_m = re.search(r"\[([A-Za-z0-9_-]+)\]", findings[0])
        rule = rule_m.group(1) if rule_m else "SANITIZE_FINDING"
        return False, "", f"guardrail point contains sensitive material ({rule})"
    return True, text, ""


def _validate_guardrail_points(
    points: list[Any], *, normalize: bool
) -> tuple[bool, list[str], str]:
    if len(points) > MAX_GUARDRAILS_ITEMS:
        return False, [], f"at most {MAX_GUARDRAILS_ITEMS} guardrail points are allowed"
    normalized: list[str] = []
    seen: set[str] = set()
    for raw in points:
        ok, text, err = _validate_guardrail_point(raw, normalize=normalize)
        if not ok:
            return False, [], err
        if text in seen:
            continue
        seen.add(text)
        normalized.append(text)
    return True, normalized, ""


def _resolve_project_memory_location(
    target_resolved: pathlib.Path,
    memory_root: pathlib.Path,
    git_probe: tuple[str, Optional[pathlib.Path], Optional[str]],
) -> tuple[bool, str, Optional[pathlib.Path], Optional[pathlib.Path], str, str]:
    """Return (ok, error, memory_dir, memory_file, project_id, slug) with fail-closed guards."""
    norm_target = _normalize_path_key(str(target_resolved))
    project_id = hashlib.sha256(norm_target.encode("utf-8")).hexdigest()[:12]
    slug = sanitize_slug(target_resolved.name, fallback="project")
    state, git_top, _reason = git_probe
    if state == "error":
        return False, "cannot prove project memory is outside the git root (git probe failed)", None, None, project_id, slug
    if state not in ("git", "non-git"):
        return False, "cannot prove project memory is outside the git root (unknown git state)", None, None, project_id, slug
    try:
        root_resolved = memory_root.resolve()
    except OSError as exc:
        return False, f"unable to resolve memory root ({exc.__class__.__name__})", None, None, project_id, slug
    if _is_within_root(root_resolved, target_resolved):
        return False, "project memory root must be outside the target project", None, None, project_id, slug
    git_top_resolved: Optional[pathlib.Path] = None
    if state == "git":
        if git_top is None:
            return False, "cannot prove project memory is outside the git root (missing git root)", None, None, project_id, slug
        try:
            git_top_resolved = git_top.resolve()
        except OSError as exc:
            return False, f"unable to resolve git root ({exc.__class__.__name__})", None, None, project_id, slug
        if _is_within_root(root_resolved, git_top_resolved):
            return False, "project memory root must be outside the git root", None, None, project_id, slug
    mem_dir = root_resolved / PROJECT_MEMORY_DIR_NAME
    try:
        mem_dir_resolved = mem_dir.resolve()
    except OSError as exc:
        return False, f"unable to resolve memory directory ({exc.__class__.__name__})", None, None, project_id, slug
    if _is_within_root(mem_dir_resolved, target_resolved):
        return False, "project memory directory must be outside the target project", None, None, project_id, slug
    if git_top_resolved is not None and _is_within_root(mem_dir_resolved, git_top_resolved):
        return False, "project memory directory must be outside the git root", None, None, project_id, slug
    mem_path = mem_dir_resolved / f"{slug}-{project_id}.json"
    if mem_path.is_symlink():
        return False, "project memory file must not be a symbolic link", None, None, project_id, slug
    return True, "", mem_dir_resolved, mem_path, project_id, slug


def _read_project_memory_file(
    mem_path: pathlib.Path, project_id: str, slug: str
) -> tuple[list[str], dict[str, Any], list[str], Optional[str]]:
    """Read + deterministically validate a project memory file; bad data yields empty + warning."""
    warnings: list[str] = []
    if not mem_path.is_file():
        return [], {}, warnings, None
    try:
        raw = mem_path.read_text(encoding="utf-8")
        data = json.loads(raw)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        warnings.append(
            f"Project guardrails memory unreadable or corrupt ({exc.__class__.__name__}); returned empty."
        )
        return [], {}, warnings, None
    if not isinstance(data, dict):
        warnings.append("Project guardrails memory corrupt: expected a JSON object; returned empty.")
        return [], {}, warnings, None
    required = {"schema_version", "project_id", "slug", "updated_at", "points"}
    if set(data.keys()) != required:
        warnings.append("Project guardrails memory corrupt: unexpected schema keys; returned empty.")
        return [], {}, warnings, None
    schema_version = data.get("schema_version")
    if isinstance(schema_version, bool) or schema_version != PROJECT_MEMORY_SCHEMA_VERSION:
        warnings.append("Project guardrails memory corrupt: unsupported schema_version; returned empty.")
        return [], {}, warnings, None
    if data.get("project_id") != project_id:
        warnings.append("Project guardrails memory mismatch: project_id does not match target; returned empty.")
        return [], {}, warnings, None
    if data.get("slug") != slug:
        warnings.append("Project guardrails memory mismatch: slug does not match target; returned empty.")
        return [], {}, warnings, None
    updated_at = data.get("updated_at")
    if not isinstance(updated_at, str) or not updated_at.strip():
        warnings.append("Project guardrails memory corrupt: invalid updated_at; returned empty.")
        return [], {}, warnings, None
    raw_points = data.get("points")
    if not isinstance(raw_points, list):
        warnings.append("Project guardrails memory corrupt: points must be a list; returned empty.")
        return [], {}, warnings, None
    ok, points, err = _validate_guardrail_points(raw_points, normalize=False)
    if not ok:
        warnings.append(f"Project guardrails memory rejected ({err}); returned empty.")
        return [], {}, warnings, None
    return points, data, warnings, str(mem_path)


def _load_project_guardrails(
    target_resolved: pathlib.Path,
    memory_root: pathlib.Path,
    git_probe: tuple[str, Optional[pathlib.Path], Optional[str]],
) -> tuple[list[str], Optional[str], list[str]]:
    ok, err, _mem_dir, mem_path, project_id, slug = _resolve_project_memory_location(
        target_resolved, memory_root, git_probe
    )
    if not ok or mem_path is None:
        return [], None, [f"Project guardrails memory skipped: {err}"]
    points, _meta, warns, file_str = _read_project_memory_file(mem_path, project_id, slug)
    return points, file_str, warns


def _cmd_prefs_memory(
    action: str,
    target: Optional[pathlib.Path],
    root_arg: Optional[pathlib.Path],
    point_args: Optional[list[str]],
    from_stdin: bool,
) -> int:
    """F-07: show/set/clear external per-project guardrails memory (outside target/git root)."""
    if target is None:
        print("[ERROR] --target is required for prefs memory.", file=sys.stderr)
        return 2
    if not target.is_dir():
        print(f"[ERROR] Target directory not found: {target}", file=sys.stderr)
        return 2
    try:
        resolved = target.resolve()
    except OSError as exc:
        print(f"[ERROR] Unable to resolve target ({exc.__class__.__name__})", file=sys.stderr)
        return 2
    git_probe = _probe_git_toplevel(resolved)
    if root_arg is not None:
        try:
            memory_root = root_arg.resolve()
        except OSError as exc:
            print(f"[ERROR] Unable to resolve --root ({exc.__class__.__name__})", file=sys.stderr)
            return 2
    else:
        memory_root, root_source, _root_warns = resolve_exchange_root(resolved, _git_probe=git_probe)
        if root_source == "unwritable-fallback" and action in ("set", "clear"):
            print("[ERROR] No writable exchange root could be resolved; refusing memory write.", file=sys.stderr)
            return 2
    ok, err, _mem_dir, mem_path, project_id, slug = _resolve_project_memory_location(
        resolved, memory_root, git_probe
    )
    if not ok or mem_path is None:
        if action in ("set", "clear"):
            print(f"[ERROR] {err}", file=sys.stderr)
            return 2
        print(json.dumps({
            "project_id": project_id,
            "slug": slug,
            "project_guardrails": [],
            "project_guardrails_file": None,
            "memory_root": str(memory_root),
            "warnings": [f"Project guardrails memory skipped: {err}"],
            "corrupt": True,
        }, ensure_ascii=False, indent=2))
        return 0
    if action == "show":
        points, meta, warns, file_str = _read_project_memory_file(mem_path, project_id, slug)
        print(json.dumps({
            "project_id": project_id,
            "slug": slug,
            "schema_version": PROJECT_MEMORY_SCHEMA_VERSION,
            "updated_at": meta.get("updated_at"),
            "project_guardrails": points,
            "project_guardrails_file": file_str,
            "memory_root": str(memory_root),
            "warnings": warns,
            "corrupt": bool(warns),
        }, ensure_ascii=False, indent=2))
        return 0
    if action == "set":
        if from_stdin and point_args:
            print("[ERROR] Use either --point or --from-stdin, not both.", file=sys.stderr)
            return 2
        raw_points: list[Any] = []
        if from_stdin:
            stdin_text = sys.stdin.read()
            stripped = stdin_text.strip()
            if stripped.startswith("["):
                try:
                    parsed = json.loads(stripped)
                except json.JSONDecodeError:
                    print("[ERROR] --from-stdin JSON input must be a valid JSON array of strings.", file=sys.stderr)
                    return 2
                if not isinstance(parsed, list):
                    print("[ERROR] --from-stdin JSON input must be a JSON array of strings.", file=sys.stderr)
                    return 2
                raw_points = parsed
            else:
                raw_points = [ln for ln in stdin_text.splitlines() if ln.strip()]
        elif point_args:
            raw_points = list(point_args)
        else:
            print("[ERROR] prefs memory set requires at least one --point or --from-stdin.", file=sys.stderr)
            return 2
        ok_pts, points, err_msg = _validate_guardrail_points(raw_points, normalize=True)
        if not ok_pts:
            print(f"[ERROR] {err_msg}", file=sys.stderr)
            return 2
        if not points:
            print("[ERROR] prefs memory set requires at least one non-empty guardrail point.", file=sys.stderr)
            return 2
        updated_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        payload = {
            "schema_version": PROJECT_MEMORY_SCHEMA_VERSION,
            "project_id": project_id,
            "slug": slug,
            "updated_at": updated_at,
            "points": points,
        }
        try:
            _write_json_atomic_replace(mem_path, payload)
        except OSError as exc:
            print(f"[ERROR] Unable to write project memory ({exc.__class__.__name__})", file=sys.stderr)
            return 2
        print(json.dumps({
            "set": True,
            "project_id": project_id,
            "slug": slug,
            "updated_at": updated_at,
            "project_guardrails": points,
            "project_guardrails_file": str(mem_path),
            "memory_root": str(memory_root),
        }, ensure_ascii=False))
        return 0
    if action == "clear":
        removed = False
        if mem_path.exists() or mem_path.is_symlink():
            try:
                mem_path.unlink()
                removed = True
            except OSError as exc:
                print(f"[ERROR] Unable to clear project memory ({exc.__class__.__name__})", file=sys.stderr)
                return 2
        print(json.dumps({
            "cleared": True,
            "removed": removed,
            "project_id": project_id,
            "slug": slug,
            "project_guardrails": [],
            "project_guardrails_file": None,
            "memory_root": str(memory_root),
        }, ensure_ascii=False))
        return 0
    print(f"[ERROR] Unknown memory action: {action}", file=sys.stderr)
    return 2

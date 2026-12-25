"""Shared stdlib helpers, atomic IO, path guards, and dynamic prefs path lookup."""

from __future__ import annotations

import importlib.util
import json
import os
import pathlib
import re
import stat
import subprocess
import sys
import tempfile
from typing import Any, Optional

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent
ENV_PREFS_PATH = "RED_BLUE_AUDIT_PREFS_PATH"
DEFAULT_USER_PREFS_PATH = pathlib.Path.home() / ".gemini" / "red-blue-audit.user.json"


def get_user_prefs_path() -> pathlib.Path:
    """Resolve user prefs path: RED_BLUE_AUDIT_PREFS_PATH > audit_state.USER_PREFS_PATH > default."""
    env_val = os.environ.get(ENV_PREFS_PATH, "").strip()
    if env_val:
        return pathlib.Path(os.path.expanduser(env_val))
    for mod_name in ("audit_state", "__main__"):
        mod = sys.modules.get(mod_name)
        if mod is None:
            continue
        if mod_name == "__main__" and not getattr(mod, "_IS_AUDIT_STATE_ENTRY", False):
            continue
        val = getattr(mod, "USER_PREFS_PATH", None)
        if isinstance(val, (pathlib.Path, str, os.PathLike)):
            return pathlib.Path(os.path.expanduser(os.fspath(val)))
    return DEFAULT_USER_PREFS_PATH


def _git_c_locale_env(base_env: Optional[dict[str, str]] = None) -> dict[str, str]:
    """Return environment copy with LC_ALL=C and LANG=C for locale-independent Git output."""
    env = dict(os.environ if base_env is None else base_env)
    env["LC_ALL"] = "C"
    env["LANG"] = "C"
    return env


ENV_EXCHANGE_ROOT = "RED_BLUE_AUDIT_ROOT"
WINDOWS_RESERVED_NAMES = frozenset({
    "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
    # V1-12②: superscript-digit device names (COM¹..³ / LPT¹..³)
    "COM¹", "COM²", "COM³", "LPT¹", "LPT²", "LPT³",
})
TASK_SLUG_FIELD_RE = re.compile(
    r"任务标识(?:（Slug）|\(Slug\))?[\*_`\s]*[：:][\*_\s]*`?([^`\r\n]+?)`?[\*_\s]*$"
)
VERIFY_SUBDIR_RE = re.compile(r"^verify-v[1-9]\d*$")
MAX_VERIFY_VERSION = 2
_PREFS_TIER_ENUM = frozenset({"fast", "standard", "heavy"})
_VERIFY_MODE_ENUM = frozenset({"single_b", "dual"})
MAX_WHITELIST_ITEMS = 20
MAX_WHITELIST_SUMMARY_BYTES = 4096
MAX_WHITELIST_FILE_BYTES = 5 * 1024 * 1024


def sanitize_slug(raw: str, *, max_len: int = 24, fallback: str = "item") -> str:
    cleaned = re.sub(r'[<>:"/\\|?*()\x00-\x1f]+', " ", raw.strip())
    cleaned = re.sub(r"\s+", "-", cleaned).strip(".- ")
    if not cleaned:
        cleaned = fallback
    if len(cleaned) > max_len:
        cleaned = cleaned[:max_len].rstrip(".- ") or fallback
    for _ in range(4):
        stem = cleaned.split(".", 1)[0].upper()
        if stem not in WINDOWS_RESERVED_NAMES:
            break
        before, sep, after = cleaned.partition(".")
        cleaned = f"{before}-x{sep}{after}"
        if len(cleaned) > max_len:
            cleaned = cleaned[:max_len].rstrip(".- ") or fallback
    return cleaned


def _is_writable_dir(path: pathlib.Path) -> bool:
    try:
        if path.exists():
            return path.is_dir() and os.access(path, os.W_OK)
        parent = path.parent
        while not parent.exists() and parent != parent.parent:
            parent = parent.parent
        return parent.exists() and parent.is_dir() and os.access(parent, os.W_OK)
    except OSError:
        return False


def _is_within_root(path_resolved: pathlib.Path, root_resolved: pathlib.Path) -> bool:
    """True when path_resolved is root_resolved itself or lives inside it."""
    try:
        path_resolved.relative_to(root_resolved)
        return True
    except ValueError:
        return False


def _probe_git_toplevel(target: pathlib.Path) -> tuple[str, Optional[pathlib.Path], Optional[str]]:
    """V1-08①: three-state git probe.

    Returns ("git", top_path, None) when the target lives inside a repo,
    ("non-git", None, None) when git explicitly says it is not a repository,
    or ("error", None, reason) on timeout / execution failure / unknown exit code.
    """
    try:
        proc = subprocess.run(
            ["git", "--no-optional-locks", "-C", str(target), "rev-parse", "--show-toplevel"],
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
            check=False,
            env=_git_c_locale_env(),
        )
    except Exception as exc:
        return "error", None, exc.__class__.__name__
    out = (proc.stdout or "").strip()
    if proc.returncode == 0 and out:
        return "git", pathlib.Path(out), None
    if proc.returncode == 128:
        stderr_l = (proc.stderr or "").lower()
        if "not a git repository" in stderr_l:
            return "non-git", None, None
        return "error", None, "exit-128-nonrepo-mismatch"
    if proc.returncode == 0:
        return "error", None, "empty-toplevel-output"
    return "error", None, f"exit-{proc.returncode}"


def resolve_exchange_root(
    target: Optional[pathlib.Path] = None,
    *,
    _git_probe: Optional[tuple[str, Optional[pathlib.Path], Optional[str]]] = None,
) -> tuple[pathlib.Path, str, list[str]]:
    warnings: list[str] = []
    resolved_target: Optional[pathlib.Path] = None
    git_top: Optional[pathlib.Path] = None
    probe_state: Optional[str] = None
    if target is not None:
        try:
            resolved_target = target.resolve()
        except OSError:
            resolved_target = None
        if resolved_target is not None:
            if _git_probe is not None:
                probe_state, probe_top, _probe_reason = _git_probe
            else:
                probe_state, probe_top, _probe_reason = _probe_git_toplevel(resolved_target)
            if probe_state == "git":
                git_top = probe_top
            elif probe_state == "error":
                warnings.append("Git probe failed for target; in-repo candidate guard weakened.")

    def _candidate_ok(cand: pathlib.Path) -> bool:
        try:
            cand_resolved = cand.resolve()
        except OSError:
            return False
        for guard in (resolved_target, git_top):
            if guard is not None and _is_within_root(cand_resolved, guard):
                warnings.append(f"Candidate {cand} is inside target/git root; skipped.")
                return False
        return True

    env_val = os.environ.get(ENV_EXCHANGE_ROOT, "").strip()
    if env_val:
        env_path = pathlib.Path(os.path.expanduser(env_val))
        if _is_writable_dir(env_path) and _candidate_ok(env_path):
            return env_path, f"env:{ENV_EXCHANGE_ROOT}", warnings
        warnings.append(f"{ENV_EXCHANGE_ROOT} is not usable ({env_path}); falling back.")

    prefs_path = get_user_prefs_path()
    if prefs_path.is_file():
        pref_data: Any = None
        try:
            pref_data = json.loads(prefs_path.read_text(encoding="utf-8", errors="replace"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            warnings.append(f"User preferences unreadable ({prefs_path}): {exc.__class__.__name__}; falling back.")
        if isinstance(pref_data, dict):
            pref_val = pref_data.get("exchange_root")
            if isinstance(pref_val, str) and pref_val.strip():
                pref_path = pathlib.Path(os.path.expanduser(pref_val.strip()))
                if _is_writable_dir(pref_path) and _candidate_ok(pref_path):
                    return pref_path, "user-pref:exchange_root", warnings
                warnings.append(f"user-pref exchange_root is not usable ({pref_path}); falling back.")

    if resolved_target is not None:
        if git_top is not None:
            cand = git_top.parent / "audit-exchange"
            if _is_writable_dir(cand) and _candidate_ok(cand):
                return cand, "fallback:git-parent", warnings
        if probe_state != "error":
            cand2 = resolved_target.parent / "audit-exchange"
            if _is_writable_dir(cand2) and _candidate_ok(cand2):
                return cand2, "fallback:target-parent", warnings

    home_cand = pathlib.Path.home() / ".gemini" / "audit-exchange"
    if _is_writable_dir(home_cand) and _candidate_ok(home_cand):
        return home_cand, "fallback:home", warnings

    return home_cand, "unwritable-fallback", warnings + ["No writable exchange root found automatically."]


def _normalize_path_key(p: str) -> str:
    return os.path.normcase(os.path.normpath(p.strip()))


def _norm_rel_path_key(p: str) -> str:
    return os.path.normcase(p.strip()).replace("\\", "/")


def _read_cached(path: pathlib.Path, cache: dict[pathlib.Path, Optional[str]]) -> Optional[str]:
    if path in cache:
        return cache[path]
    try:
        txt = path.read_text(encoding="utf-8-sig", errors="replace")
    except OSError:
        cache[path] = None
        return None
    cache[path] = txt
    return txt


def _write_json_atomic_replace(target_path: pathlib.Path, data: Any) -> None:
    """Atomically write UTF-8 (no BOM, strict LF) JSON, replacing an existing file."""
    tmp_path: Optional[pathlib.Path] = None
    try:
        target_path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="\n",
            dir=str(target_path.parent),
            prefix=f".{target_path.name}.",
            suffix=".tmp",
            delete=False,
        ) as fh:
            tmp_path = pathlib.Path(fh.name)
            json.dump(data, fh, ensure_ascii=False, indent=2)
            fh.write("\n")
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
        os.replace(tmp_path, target_path)
    finally:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass


def _write_json_exclusive_atomic(target_path: pathlib.Path, data: Any) -> str:
    """Atomically write UTF-8 (no BOM, strict LF) JSON without overwriting an existing file.

    Returns "ok" on success or "exists" if target_path already exists (including races).
    """
    if target_path.exists() or target_path.is_symlink():
        return "exists"
    tmp_path: Optional[pathlib.Path] = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="\n",
            dir=str(target_path.parent),
            prefix=f".{target_path.name}.",
            suffix=".tmp",
            delete=False,
        ) as fh:
            tmp_path = pathlib.Path(fh.name)
            json.dump(data, fh, ensure_ascii=False, indent=2)
            fh.write("\n")
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
        try:
            os.link(tmp_path, target_path)
            return "ok"
        except FileExistsError:
            return "exists"
        except (OSError, NotImplementedError) as link_exc:
            # 若底层文件系统不支持硬链接，退回 O_CREAT|O_EXCL ("x") 独占写入，
            # 依然保证并发竞态下绝不覆盖既有文件。
            if target_path.exists() or target_path.is_symlink():
                return "exists"
            created_x = False
            try:
                with target_path.open("x", encoding="utf-8", newline="\n") as xfh:
                    created_x = True
                    json.dump(data, xfh, ensure_ascii=False, indent=2)
                    xfh.write("\n")
                    xfh.flush()
                    try:
                        os.fsync(xfh.fileno())
                    except OSError:
                        pass
                return "ok"
            except FileExistsError:
                return "exists"
            except OSError as x_exc:
                if created_x:
                    try:
                        target_path.unlink(missing_ok=True)
                    except OSError:
                        pass
                raise x_exc from link_exc
    finally:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass


def _write_text_exclusive_atomic(target_path: pathlib.Path, content: str) -> str:
    """P4-05: atomically write UTF-8 (no BOM, strict LF) text without overwriting an existing file.

    Returns "ok" on success or "exists" if target_path already exists (including races).
    """
    if target_path.exists() or target_path.is_symlink():
        return "exists"
    normalized = content.replace("\r\n", "\n").replace("\r", "\n")
    tmp_path: Optional[pathlib.Path] = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="\n",
            dir=str(target_path.parent),
            prefix=f".{target_path.name}.",
            suffix=".tmp",
            delete=False,
        ) as fh:
            tmp_path = pathlib.Path(fh.name)
            fh.write(normalized)
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
        try:
            os.link(tmp_path, target_path)
            return "ok"
        except FileExistsError:
            return "exists"
        except (OSError, NotImplementedError) as link_exc:
            if target_path.exists() or target_path.is_symlink():
                return "exists"
            created_x = False
            try:
                with target_path.open("x", encoding="utf-8", newline="\n") as xfh:
                    created_x = True
                    xfh.write(normalized)
                    xfh.flush()
                    try:
                        os.fsync(xfh.fileno())
                    except OSError:
                        pass
                return "ok"
            except FileExistsError:
                return "exists"
            except OSError as x_exc:
                if created_x:
                    try:
                        target_path.unlink(missing_ok=True)
                    except OSError:
                        pass
                raise x_exc from link_exc
    finally:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass


def _load_sanitize_gate_module() -> Any:
    """P3-07: load sibling sanitize_gate.py without generating .pyc bytecode."""
    gate_path = SCRIPTS_DIR / "sanitize_gate.py"
    old_flag = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec = importlib.util.spec_from_file_location("_rba_sanitize_gate", str(gate_path))
        if spec is None or spec.loader is None:
            raise ImportError("unable to build sanitize_gate module spec")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    finally:
        sys.dont_write_bytecode = old_flag


def _parse_whitelist_raw_entries(raw_args: list[str]) -> list[str]:
    entries: list[str] = []
    seen_raw: set[str] = set()
    for arg in raw_args:
        for part in str(arg).split(","):
            s = part.strip()
            if s and s not in seen_raw:
                seen_raw.add(s)
                entries.append(s)
    return entries


def _resolve_whitelist_scan_paths(resolved_target: pathlib.Path, raw_args: list[str]) -> list[str]:
    """Resolve full untruncated in-target relative paths for risk scanning."""
    out: list[str] = []
    seen: set[str] = set()
    for entry in _parse_whitelist_raw_entries(raw_args):
        if ("\x00" in entry or entry.startswith(("/", "\\"))
                or bool(re.match(r"^[A-Za-z]:", entry)) or pathlib.Path(entry).is_absolute()):
            continue
        try:
            cand_resolved = (resolved_target / entry).resolve(strict=False)
        except OSError:
            continue
        if not _is_within_root(cand_resolved, resolved_target):
            continue
        rel_posix = cand_resolved.relative_to(resolved_target).as_posix()
        if rel_posix not in seen:
            seen.add(rel_posix)
            out.append(rel_posix)
    return out


def _summarize_whitelist_files(
    resolved_target: pathlib.Path, raw_args: list[str]
) -> dict[str, Any]:
    """P4-05: pure-local read-only line/byte summary for whitelisted relative target files."""
    entries = _parse_whitelist_raw_entries(raw_args)

    truncated = False
    if len(entries) > MAX_WHITELIST_ITEMS:
        truncated = True
        entries = entries[:MAX_WHITELIST_ITEMS]

    items: list[dict[str, Any]] = []
    bytes_truncated = False
    total_bytes = 0

    for entry in entries:
        is_abs_or_bad = (
            "\x00" in entry
            or entry.startswith(("/", "\\"))
            or bool(re.match(r"^[A-Za-z]:", entry))
            or pathlib.Path(entry).is_absolute()
        )
        if is_abs_or_bad:
            item: dict[str, Any] = {
                "rel_path": "<out_of_scope>",
                "exists": False,
                "lines": None,
                "bytes": None,
                "binary": False,
                "status": "out_of_scope",
            }
            delta_bytes = 0
        else:
            cand = resolved_target / entry
            try:
                cand_resolved = cand.resolve(strict=False)
            except OSError:
                cand_resolved = None
            if cand_resolved is None or not _is_within_root(cand_resolved, resolved_target):
                item = {
                    "rel_path": "<out_of_scope>",
                    "exists": False,
                    "lines": None,
                    "bytes": None,
                    "binary": False,
                    "status": "out_of_scope",
                }
                delta_bytes = 0
            else:
                rel_posix = cand_resolved.relative_to(resolved_target).as_posix()
                try:
                    lst = os.lstat(cand)
                except FileNotFoundError:
                    item = {
                        "rel_path": rel_posix,
                        "exists": False,
                        "lines": None,
                        "bytes": None,
                        "binary": False,
                        "status": "missing",
                    }
                    delta_bytes = 0
                except OSError:
                    item = {
                        "rel_path": rel_posix,
                        "exists": False,
                        "lines": None,
                        "bytes": None,
                        "binary": False,
                        "status": "unreadable",
                    }
                    delta_bytes = 0
                else:
                    if stat.S_ISLNK(lst.st_mode):
                        item = {
                            "rel_path": rel_posix,
                            "exists": True,
                            "lines": None,
                            "bytes": None,
                            "binary": False,
                            "status": "symlink",
                        }
                        delta_bytes = 0
                    elif stat.S_ISDIR(lst.st_mode):
                        item = {
                            "rel_path": rel_posix,
                            "exists": True,
                            "lines": None,
                            "bytes": None,
                            "binary": False,
                            "status": "directory",
                        }
                        delta_bytes = 0
                    elif not stat.S_ISREG(lst.st_mode):
                        item = {
                            "rel_path": rel_posix,
                            "exists": True,
                            "lines": None,
                            "bytes": None,
                            "binary": False,
                            "status": "non_regular",
                        }
                        delta_bytes = 0
                    else:
                        sz = lst.st_size
                        if sz > MAX_WHITELIST_FILE_BYTES:
                            item = {
                                "rel_path": rel_posix,
                                "exists": True,
                                "lines": None,
                                "bytes": sz,
                                "binary": False,
                                "status": "oversized",
                            }
                            delta_bytes = sz
                        else:
                            try:
                                raw = cand.read_bytes()
                            except OSError:
                                item = {
                                    "rel_path": rel_posix,
                                    "exists": True,
                                    "lines": None,
                                    "bytes": sz,
                                    "binary": False,
                                    "status": "unreadable",
                                }
                                delta_bytes = 0
                            else:
                                if b"\x00" in raw:
                                    item = {
                                        "rel_path": rel_posix,
                                        "exists": True,
                                        "lines": None,
                                        "bytes": sz,
                                        "binary": True,
                                        "status": "binary",
                                    }
                                else:
                                    if not raw:
                                        line_cnt = 0
                                    else:
                                        try:
                                            txt = raw.decode("utf-8")
                                        except UnicodeDecodeError:
                                            txt = raw.decode("utf-8", errors="replace")
                                        line_cnt = len(txt.splitlines())
                                    item = {
                                        "rel_path": rel_posix,
                                        "exists": True,
                                        "lines": line_cnt,
                                        "bytes": sz,
                                        "binary": False,
                                        "status": "ok",
                                    }
                                delta_bytes = sz

        probe_payload = {
            "items": items + [item],
            "truncated": truncated,
            "bytes_truncated": bytes_truncated,
            "total_bytes": total_bytes + delta_bytes,
        }
        if len(json.dumps(probe_payload, ensure_ascii=False).encode("utf-8")) > MAX_WHITELIST_SUMMARY_BYTES:
            bytes_truncated = True
            break
        items.append(item)
        total_bytes += delta_bytes

    return {
        "items": items,
        "truncated": truncated,
        "bytes_truncated": bytes_truncated,
        "total_bytes": total_bytes,
    }


def _safe_rel_display(path_str: Any) -> str:
    """Return a clean POSIX relative path, never leaking an absolute host path."""
    if not isinstance(path_str, str) or not path_str.strip():
        return ""
    s = path_str.strip().replace("\\", "/")
    if s.startswith("/") or re.match(r"^[A-Za-z]:", s) or pathlib.Path(s).is_absolute():
        return "<out_of_scope>"
    return s

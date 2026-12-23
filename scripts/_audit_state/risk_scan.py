"""Pure-leaf risk taxonomy loader, path normalizer, and deterministic source scanner."""

from __future__ import annotations

import json
import os
import pathlib
import re
from typing import Any, Optional

from _audit_state.common import _is_within_root

ENV_RISK_RULES = "RED_BLUE_AUDIT_RISK_RULES"
MAX_SCAN_FILES = 40
MAX_SCAN_BYTES = 512 * 1024

DEFAULT_SOURCE_EXTS = frozenset({
    ".py", ".js", ".ts", ".tsx", ".jsx", ".mjs", ".cjs", ".go", ".rs", ".java", ".kt", ".sh",
    ".bash", ".ps1", ".psm1", ".sql", ".c", ".h", ".cc", ".cpp", ".hpp", ".cs", ".rb", ".php", ".lua", ".swift", ".yaml", ".yml", ".toml",
})
DEFAULT_LOW_WEIGHT_EXTS = frozenset({
    ".md", ".txt", ".rst", ".adoc", ".csv", ".svg", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".lock", ".log",
})
DEFAULT_LOW_WEIGHT_SEGMENTS = frozenset({
    "tests", "test", "__tests__", "fixtures", "fixture", "docs", "doc", "examples", "example", "mocks", "mock", "testdata",
})
_LOW_WEIGHT_NAME_RE = re.compile(r"^(?:test_.+|.+_test\.[^.]+|.+\.(?:test|spec)\.[^.]+)$", re.IGNORECASE)
_USER_OR_ABS_PATH_RE = re.compile(r"^(?:[A-Za-z]:[\\/]|\\\\|/|~/|%USERPROFILE%|/(?:Users|home|root)/)", re.IGNORECASE)

_BUILTIN_SPECS = (
    ("concurrency_lock", "并发锁/竞态", "hard",
     [r"(?:^|[/._-])(lock|mutex|concurrency|semaphore|deadlock)(?:[/._-]|$)"],
     [r"\b(?:RLock|Semaphore|Mutex|RwLock|Condition|Event|Barrier)\b",
      r"\bthreading\.Lock\b|\basyncio\.Lock\b|\bpthread_mutex\b|\bsynchronized\b",
      r"\b(?:flock|fcntl\.flock|msvcrt\.locking|compare_exchange|atomic_compare)\b"]),
    ("auth_secret", "鉴权/凭据", "hard",
     [r"(?:^|[/._-])(auth|oauth|jwt|crypto|secret|credential|rbac|acl|permission)(?:[/._-]|$)"],
     [r"\b(?:jwt|oauth|bearer|api_key|apikey|secret_key|private_key|access_token|refresh_token)\b",
      r"\b(?:hmac|bcrypt|argon2|pbkdf2|scrypt|verify_password|check_password|sign_token)\b",
      r"\b(?:session_token|cookie_secret|csrf_token|setuid|rbac|auth_middleware)\b"]),
    ("finance_migration_fsm", "资金/迁移/状态机", "hard",
     [r"(?:^|[/._-])(payment|billing|ledger|wallet|migration|migrations|fsm|state_machine)(?:[/._-]|$)"],
     [r"\b(?:payment|billing|invoice|refund|withdraw|settlement|idempotency_key)\b",
      r"\b(?:ALTER\s+TABLE|DROP\s+TABLE|BEGIN\s+TRANSACTION|alembic|state_machine|circuit_breaker)\b"]),
    ("atomic_io_injection", "原子写/注入/越界", "hard",
     [r"(?:^|[/._-])(sandbox|sanitizer|escape|atomic_io)(?:[/._-]|$)"],
     [r"\b(?:os\.replace|NamedTemporaryFile|os\.fsync|shutil\.rmtree)\b",
      r"\b(?:subprocess\.(?:run|Popen|call)|os\.system|pickle\.loads|yaml\.load)\s*\(",
      r"\bshell\s*=\s*True\b|\b(?:eval|exec)\s*\(|\bdangerouslySetInnerHTML\b|\binnerHTML\b"]),
    ("core_runtime_redos", "核心运行时/ReDoS", "soft", [],
     [r"\b(?:re\.compile|RegExp|sys\.modules|importlib\.|ctypes\.|cffi\.|ast\.parse)\b",
      r"\b(?:signal\.signal|atexit\.register|exec_module)\b|\bunsafe\s*\{"]),
)
BUILTIN_TAXONOMY = {
    c: {"label": lb, "severity": sv, "path_patterns": pp, "content_patterns": cp}
    for c, lb, sv, pp, cp in _BUILTIN_SPECS
}


def _env_or_home_path(env_key: str, parts: tuple[str, ...]) -> pathlib.Path:
    env_val = os.environ.get(env_key, "").strip()
    return pathlib.Path(os.path.expanduser(env_val)) if env_val else pathlib.Path.home().joinpath(*parts)


def _safe_resolve(raw: Optional[pathlib.Path | str]) -> Optional[pathlib.Path]:
    if raw is None:
        return None
    try:
        return pathlib.Path(raw).resolve()
    except OSError:
        return None


def _read_json_dict(path: pathlib.Path) -> tuple[Optional[dict[str, Any]], bool]:
    """Return (dict_or_none, existed_but_invalid)."""
    if not path.is_file():
        return None, False
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return (data, False) if isinstance(data, dict) else (None, True)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None, True


_TAXONOMY_CACHE: dict[tuple[str, Optional[int], Optional[int]], tuple[dict[str, dict[str, Any]], frozenset[str], frozenset[str], frozenset[str], tuple[str, ...]]] = {}


def _load_taxonomy() -> tuple[dict[str, dict[str, Any]], frozenset[str], frozenset[str], frozenset[str], list[str]]:
    rules_path = _env_or_home_path(ENV_RISK_RULES, (".gemini", "risk-taxonomy.json"))
    try:
        st_r = rules_path.stat() if rules_path.is_file() else None
        cache_key = (str(rules_path), int(st_r.st_mtime_ns), int(st_r.st_size)) if st_r is not None else (str(rules_path), None, None)
    except OSError:
        cache_key = (str(rules_path), None, None)
    if (cached := _TAXONOMY_CACHE.get(cache_key)) is not None:
        return cached[0], cached[1], cached[2], cached[3], list(cached[4])
    warnings: list[str] = []
    ext_sets = [set(DEFAULT_SOURCE_EXTS), set(DEFAULT_LOW_WEIGHT_EXTS), set(DEFAULT_LOW_WEIGHT_SEGMENTS)]
    raw_cats: dict[str, Any] = {k: dict(v) for k, v in BUILTIN_TAXONOMY.items()}
    loaded, invalid = _read_json_dict(rules_path)
    if loaded is None and not invalid:
        warnings.append("外置风险词典缺失，已静默回退内置 5 类高危词典。")
    elif loaded is None or not isinstance(loaded.get("categories"), dict):
        warnings.append("外置风险词典损坏或格式无效，已静默回退内置 5 类高危词典。")
    else:
        for cid, spec in loaded["categories"].items():
            if isinstance(cid, str) and cid.strip() and isinstance(spec, dict):
                raw_cats[cid.strip()] = spec
        for i, (k, dot) in enumerate((
            ("source_extensions", True),
            ("low_weight_extensions", True),
            ("low_weight_path_segments", False),
        )):
            if isinstance(loaded.get(k), list):
                ext_sets[i] = {
                    str(x).lower() for x in loaded[k]
                    if isinstance(x, str) and (x.startswith(".") if dot else x.strip())
                }

    def _comp(items: Any, cid: str) -> list[re.Pattern[str]]:
        out: list[re.Pattern[str]] = []
        for raw_p in items or []:
            if isinstance(raw_p, str) and raw_p:
                try:
                    out.append(re.compile(raw_p, re.IGNORECASE))
                except re.error:
                    warnings.append(f"风险词典正则无效已忽略：{cid}")
        return out

    compiled = {
        cid: {
            "label": str(sp.get("label") or cid),
            "severity": "soft" if str(sp.get("severity", "hard")).lower() == "soft" else "hard",
            "path_patterns": _comp(sp.get("path_patterns"), cid),
            "content_patterns": _comp(sp.get("content_patterns"), cid),
        }
        for cid, sp in raw_cats.items()
    }
    res = (compiled, frozenset(ext_sets[0]), frozenset(ext_sets[1]), frozenset(ext_sets[2]), tuple(warnings))
    if len(_TAXONOMY_CACHE) > 8:
        _TAXONOMY_CACHE.clear()
    _TAXONOMY_CACHE[cache_key] = res
    return res[0], res[1], res[2], res[3], list(res[4])


def _normalize_rel_path(raw: Any, target_resolved: Optional[pathlib.Path] = None) -> Optional[str]:
    if not isinstance(raw, str):
        return None
    text = raw.strip()
    if not text or any(ch in text for ch in ("\x00", "\r", "\n")):
        return None
    if target_resolved is not None and _USER_OR_ABS_PATH_RE.match(text):
        cand = _safe_resolve(text)
        if cand is None or not _is_within_root(cand, target_resolved):
            return None
        try:
            text = cand.relative_to(target_resolved).as_posix()
        except ValueError:
            return None
    if _USER_OR_ABS_PATH_RE.match(text):
        return None
    text = re.sub(r"/{2,}", "/", text.replace("\\", "/"))
    while text.startswith("./"):
        text = text[2:]
    parts = text.strip("/").split("/") if text.strip("/") and len(text) <= 240 else []
    return "/".join(parts) if parts and not any(p in ("", ".", "..") for p in parts) else None


def _strip_comment_lines(text: str) -> str:
    kept, in_block = [], False
    for line in text.splitlines():
        s = line.lstrip()
        if not s:
            continue
        if in_block:
            in_block = "*/" not in s
        elif s.startswith("/*"):
            in_block = "*/" not in s[2:]
        elif not s.startswith(("#", "//", "*", "*/", "--")):
            kept.append(line)
    return "\n".join(kept)


def _path_risk_priority(rel: str, taxonomy: dict[str, dict[str, Any]]) -> int:
    prio = 2
    for sp in taxonomy.values():
        if any(p.search(rel) for p in sp["path_patterns"]):
            if sp["severity"] != "soft":
                return 0
            prio = 1
    return prio


def _order_source_candidates(candidates: list[str], taxonomy: dict[str, dict[str, Any]]) -> list[str]:
    """Deterministic ordering: hard path hits -> soft path hits -> normal, round-robin by top dir."""
    buckets: dict[int, dict[str, list[str]]] = {0: {}, 1: {}, 2: {}}
    for rel in sorted(candidates):
        prio = _path_risk_priority(rel, taxonomy)
        parts = rel.split("/")
        top_dir = parts[0] if len(parts) > 1 else "."
        buckets[prio].setdefault(top_dir, []).append(rel)

    ordered: list[str] = []
    for prio in (0, 1, 2):
        by_dir = buckets[prio]
        if not by_dir:
            continue
        dirs = sorted(by_dir)
        idx = 0
        while True:
            progressed = False
            for d in dirs:
                items = by_dir[d]
                if idx < len(items):
                    ordered.append(items[idx])
                    progressed = True
            if not progressed:
                break
            idx += 1
    return ordered


def _scan_files(
    t_res: Optional[pathlib.Path],
    raw_items: Optional[list[Any]],
    taxonomy: dict[str, dict[str, Any]],
    src_exts: frozenset[str],
    low_exts: frozenset[str],
    low_segs: frozenset[str],
    *,
    max_scan_files: Optional[int] = None,
    preloaded_texts: Optional[dict[str, str]] = None,
) -> dict[str, Any]:
    rel_files = list(dict.fromkeys(
        rel for it in (raw_items or [])
        if (rel := _normalize_rel_path(
            (it.get("rel_path") or it.get("path")) if isinstance(it, dict) else it, t_res
        ))
    ))
    low_weight_files: list[str] = []
    source_candidates: list[str] = []
    for rel in rel_files:
        parts_l = [p.lower() for p in rel.split("/")]
        ext = pathlib.PurePosixPath(parts_l[-1]).suffix
        if ext in low_exts or any(seg in low_segs for seg in parts_l[:-1]) or _LOW_WEIGHT_NAME_RE.match(parts_l[-1]) or ext not in src_exts:
            low_weight_files.append(rel)
        else:
            source_candidates.append(rel)

    ordered_sources = _order_source_candidates(source_candidates, taxonomy)
    total_source_candidates = len(ordered_sources)
    cap = max(1, int(MAX_SCAN_FILES if max_scan_files is None else max_scan_files))
    scan_truncated = total_source_candidates > cap
    scanned_sources = ordered_sources[:cap]

    source_files, top_dirs, source_lines, matched_hard, matched_soft = [], set(), 0, set(), set()

    def _match(key: str, text: str) -> None:
        for cid, sp in taxonomy.items():
            if any(p.search(text) for p in sp[key]):
                (matched_soft if sp["severity"] == "soft" else matched_hard).add(cid)

    for rel in scanned_sources:
        parts = rel.split("/")
        source_files.append(rel)
        top_dirs.add(parts[0] if len(parts) > 1 else ".")
        _match("path_patterns", rel)
        if preloaded_texts is not None and rel in preloaded_texts:
            text = preloaded_texts[rel][:MAX_SCAN_BYTES]
            source_lines += len(text.splitlines())
            _match("content_patterns", _strip_comment_lines(text))
            continue
        full = t_res.joinpath(*parts) if t_res is not None else None
        f_res = None if (full is None or not full.is_file() or full.is_symlink()) else _safe_resolve(full)
        if f_res is None or t_res is None or not _is_within_root(f_res, t_res):
            continue
        try:
            with f_res.open("rb") as fh:
                raw_bytes = fh.read(MAX_SCAN_BYTES)
        except OSError:
            continue
        if b"\x00" not in raw_bytes[:4096]:
            text = raw_bytes.decode("utf-8", errors="replace")
            source_lines += len(text.splitlines())
            _match("content_patterns", _strip_comment_lines(text))

    return {
        "rel_files": rel_files, "source_files": source_files, "low_weight_files": low_weight_files,
        "source_lines": source_lines, "top_dirs": sorted(top_dirs),
        "matched_hard": sorted(matched_hard), "matched_soft": sorted(matched_soft),
        "matched_categories": sorted(matched_hard | matched_soft),
        "scan_truncated": scan_truncated, "total_source_candidates": total_source_candidates,
    }

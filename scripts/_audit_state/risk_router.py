"""Deterministic three-gate risk router, hotspot heatmap, and quota waterline guard."""

from __future__ import annotations

import fnmatch, hashlib, json, os, pathlib, re, time
from datetime import datetime, timezone
from typing import Any, Optional

from _audit_state.common import (
    VERIFY_SUBDIR_RE, _is_within_root, _normalize_path_key, _probe_git_toplevel,
    _write_json_atomic_replace, get_user_prefs_path, resolve_exchange_root, sanitize_slug,
)

ENV_RISK_RULES, ENV_QUOTA_SNAPSHOT, ENV_REVIEW_TIER = "RED_BLUE_AUDIT_RISK_RULES", "RED_BLUE_AUDIT_QUOTA_SNAPSHOT", "RED_BLUE_AUDIT_TIER"
ENV_EXTERNAL_MINEFIELDS, MAX_EXTERNAL_MINEFIELDS = "RED_BLUE_AUDIT_EXTERNAL_MINEFIELDS", 20
_EXTERNAL_MINEFIELDS_PARTS = (".gemini", "config", "skills-custom", "swarm-delivery", "data", "minefields.json")
_ABS_PATH_REDACT_RE = re.compile(r"(?:[A-Za-z]:[\\/]|/(?:Users|home|root)/)[^\s,;\"'`）)]+", re.IGNORECASE)
MAX_HOTSPOT_FILES, MAX_SETTLED_SESSIONS, HOTSPOT_COOLDOWN_STREAK = 32, 64, 3
MAX_SCAN_FILES, MAX_SCAN_BYTES, QUOTA_MAX_AGE_MS, QUOTA_LOW_THRESHOLD_PCT = 40, 512 * 1024, 30 * 60 * 1000, 10.0

_TIER_SPECS = (
    ("base_light", "常规轻", "base", "Medium", "low", "medium", "medium", "medium", "fast", "single_b"),
    ("base_medium", "常规中", "base", "High", "medium", "high", "high", "medium", "standard", "single_b"),
    ("base_heavy", "常规重", "base", "XHigh", "medium", "high", "high", "high", "standard", "single_b"),
    ("heavy_light", "高危轻", "heavy", "Medium", "high", "high", "high", "high", "heavy", "dual"),
    ("heavy_medium", "高危中", "heavy", "High", "high", "high", "high", "xhigh", "heavy", "dual"),
    ("heavy_heavy", "高危重", "heavy", "XHigh", "xhigh", "xhigh", "xhigh", "xhigh", "heavy", "dual"),
)
TIER_ORDER = tuple(s[0] for s in _TIER_SPECS)
TIER_RANK = {name: i for i, name in enumerate(TIER_ORDER)}
TIER_META = {
    s[0]: {"label": s[1], "family": s[2], "a_effort": s[3], "executor_effort": s[3], "executor_variant": s[4],
           "b_effort": s[5], "b_r1_effort": s[6], "b_r2_effort": s[7], "review_tier": s[8], "verify_mode": s[9]}
    for s in _TIER_SPECS
}

DEFAULT_SOURCE_EXTS = frozenset({
    ".py", ".js", ".ts", ".tsx", ".jsx", ".mjs", ".cjs", ".go", ".rs", ".java", ".kt", ".sh",
    ".bash", ".ps1", ".psm1", ".sql", ".c", ".h", ".cc", ".cpp", ".hpp", ".cs", ".rb", ".php", ".lua", ".swift", ".yaml", ".yml", ".toml",
})
DEFAULT_LOW_WEIGHT_EXTS = frozenset({".md", ".txt", ".rst", ".adoc", ".csv", ".svg", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".lock", ".log"})
DEFAULT_LOW_WEIGHT_SEGMENTS = frozenset({"tests", "test", "__tests__", "fixtures", "fixture", "docs", "doc", "examples", "example", "mocks", "mock", "testdata"})
_LOW_WEIGHT_NAME_RE = re.compile(r"^(?:test_.+|.+_test\.[^.]+|.+\.(?:test|spec)\.[^.]+)$", re.IGNORECASE)
_USER_OR_ABS_PATH_RE = re.compile(r"^(?:[A-Za-z]:[\\/]|\\\\|/|~/|%USERPROFILE%|/(?:Users|home|root)/)", re.IGNORECASE)
_TASK_TARGET_RE = re.compile(r"目标项目绝对路径(?:（只读）|\(只读\))?[^\r\n]*?`([^`\r\n]+)`|目标项目绝对路径(?:（只读）|\(只读\))?([^\r\n]+)")
_BACKTICK_PATH_RE = re.compile(r"`([A-Za-z0-9_.\-/\\]+?\.[A-Za-z0-9]{1,8})`")
_EXCHANGE_ARTIFACTS = frozenset({"00-task.md", "baseline.json", "final-plan.md", "exec-reply.md", "r1-agent-a.md", "r1-agent-b.md", "r2-agent-a.md", "r2-agent-b.md"})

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
BUILTIN_TAXONOMY = {c: {"label": lb, "severity": sv, "path_patterns": pp, "content_patterns": cp} for c, lb, sv, pp, cp in _BUILTIN_SPECS}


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


def _load_taxonomy() -> tuple[dict[str, dict[str, Any]], frozenset[str], frozenset[str], frozenset[str], list[str]]:
    warnings, ext_sets = [], [set(DEFAULT_SOURCE_EXTS), set(DEFAULT_LOW_WEIGHT_EXTS), set(DEFAULT_LOW_WEIGHT_SEGMENTS)]
    raw_cats: dict[str, Any] = {k: dict(v) for k, v in BUILTIN_TAXONOMY.items()}
    loaded, invalid = _read_json_dict(_env_or_home_path(ENV_RISK_RULES, (".gemini", "risk-taxonomy.json")))
    if loaded is None and not invalid:
        warnings.append("外置风险词典缺失，已静默回退内置 5 类高危词典。")
    elif loaded is None or not isinstance(loaded.get("categories"), dict):
        warnings.append("外置风险词典损坏或格式无效，已静默回退内置 5 类高危词典。")
    else:
        for cid, spec in loaded["categories"].items():
            if isinstance(cid, str) and cid.strip() and isinstance(spec, dict):
                raw_cats[cid.strip()] = spec
        for i, (k, dot) in enumerate((("source_extensions", True), ("low_weight_extensions", True), ("low_weight_path_segments", False))):
            if isinstance(loaded.get(k), list):
                ext_sets[i] = {str(x).lower() for x in loaded[k] if isinstance(x, str) and (x.startswith(".") if dot else x.strip())}

    def _comp(items: Any, cid: str) -> list[re.Pattern[str]]:
        out = []
        for raw_p in items or []:
            if isinstance(raw_p, str) and raw_p:
                try:
                    out.append(re.compile(raw_p, re.IGNORECASE))
                except re.error:
                    warnings.append(f"风险词典正则无效已忽略：{cid}")
        return out

    compiled = {cid: {"label": str(sp.get("label") or cid), "severity": "soft" if str(sp.get("severity", "hard")).lower() == "soft" else "hard",
                      "path_patterns": _comp(sp.get("path_patterns"), cid), "content_patterns": _comp(sp.get("content_patterns"), cid)}
                for cid, sp in raw_cats.items()}
    return compiled, frozenset(ext_sets[0]), frozenset(ext_sets[1]), frozenset(ext_sets[2]), warnings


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


def _scan_files(
    t_res: Optional[pathlib.Path], raw_items: Optional[list[Any]],
    taxonomy: dict[str, dict[str, Any]], src_exts: frozenset[str], low_exts: frozenset[str], low_segs: frozenset[str],
) -> dict[str, Any]:
    rel_files = list(dict.fromkeys(rel for it in (raw_items or []) if (rel := _normalize_rel_path(it.get("rel_path") if isinstance(it, dict) else it, t_res))))
    source_files, low_weight_files, top_dirs, source_lines, matched_hard, matched_soft = [], [], set(), 0, set(), set()

    def _match(key: str, text: str) -> None:
        for cid, sp in taxonomy.items():
            if any(p.search(text) for p in sp[key]):
                (matched_soft if sp["severity"] == "soft" else matched_hard).add(cid)

    for rel in rel_files[:MAX_SCAN_FILES]:
        parts = rel.split("/")
        parts_l = [p.lower() for p in parts]
        ext = pathlib.PurePosixPath(parts_l[-1]).suffix
        if ext in low_exts or any(seg in low_segs for seg in parts_l[:-1]) or _LOW_WEIGHT_NAME_RE.match(parts_l[-1]) or ext not in src_exts:
            low_weight_files.append(rel)
            continue
        source_files.append(rel)
        top_dirs.add(parts[0] if len(parts) > 1 else ".")
        _match("path_patterns", rel)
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
    return {"rel_files": rel_files, "source_files": source_files, "low_weight_files": low_weight_files, "source_lines": source_lines,
            "top_dirs": sorted(top_dirs), "matched_hard": sorted(matched_hard), "matched_soft": sorted(matched_soft), "matched_categories": sorted(matched_hard | matched_soft)}


def _resolve_hotspot_file(t_res: Optional[pathlib.Path], ex_root: Optional[pathlib.Path]) -> tuple[Optional[pathlib.Path], str, str, list[str]]:
    if t_res is None or ex_root is None:
        return None, "", "", []
    pid, slug = hashlib.sha256(_normalize_path_key(str(t_res)).encode("utf-8")).hexdigest()[:12], sanitize_slug(t_res.name, fallback="project")
    r_res = _safe_resolve(ex_root)
    mem_res = _safe_resolve(r_res / "_project-memory") if r_res is not None else None
    if r_res is None or mem_res is None or _is_within_root(r_res, t_res) or not _is_within_root(mem_res, r_res) or _is_within_root(mem_res, t_res):
        return None, pid, slug, ["热点目录不可解析、越界或位于目标项目内，已拒绝读写。"]
    state, git_top, _ = _probe_git_toplevel(t_res)
    git_res = _safe_resolve(git_top) if (state == "git" and git_top is not None) else None
    if state == "error" or (state == "git" and (git_res is None or _is_within_root(r_res, git_res) or _is_within_root(mem_res, git_res))):
        return None, pid, slug, ["Git 边界不可验证或热点位于仓库内，已拒绝读写。"]
    hs_path = mem_res / f"{slug}-{pid}.hotspots.json"
    return (None, pid, slug, ["热点文件为符号链接，已拒绝读写。"]) if hs_path.is_symlink() else (hs_path, pid, slug, [])


def _read_hotspots(t_res: Optional[pathlib.Path], ex_root: Optional[pathlib.Path]) -> tuple[dict[str, Any], Optional[pathlib.Path], list[str]]:
    path, pid, slug, warns = _resolve_hotspot_file(t_res, ex_root)
    empty = {"schema_version": 1, "project_id": pid, "slug": slug, "updated_at": "", "settled_sessions": [], "files": {}}
    if path is None:
        return empty, None, warns
    data, invalid = _read_json_dict(path)
    if data is None:
        return empty, path, warns + (["历史热点文件损坏，已忽略。"] if invalid else [])
    if data.get("project_id") != pid:
        return empty, path, warns + ["历史热点文件校验不匹配，已忽略。"]
    settled = [s for s in (data.get("settled_sessions") or []) if isinstance(s, str) and s.strip()][-MAX_SETTLED_SESSIONS:]
    files_out = {}
    for rk, ent in (data.get("files") if isinstance(data.get("files"), dict) else {}).items():
        rel = _normalize_rel_path(rk)
        if not rel or not isinstance(ent, dict) or isinstance(ent.get("heat"), bool) or not isinstance(ent.get("heat"), int) or ent["heat"] <= 0:
            continue
        sk = ent.get("clean_streak", 0)
        files_out[rel] = {"heat": ent["heat"], "clean_streak": 0 if (isinstance(sk, bool) or not isinstance(sk, int) or sk < 0) else sk, "last_seen": str(ent.get("last_seen") or "")}
    return {"schema_version": 1, "project_id": pid, "slug": slug, "updated_at": str(data.get("updated_at") or ""), "settled_sessions": settled, "files": files_out}, path, warns


def _update_hotspots_idempotent(t_res: Optional[pathlib.Path], ex_root: Optional[pathlib.Path], session_key: str, event: str, rel_files: list[str]) -> dict[str, Any]:
    res: dict[str, Any] = {"updated": False, "event": event, "settled_key": session_key, "files_touched": []}
    if not session_key or not rel_files:
        return res
    state, path, _ = _read_hotspots(t_res, ex_root)
    if path is None or session_key in state["settled_sessions"]:
        return res
    now, fmap, touched = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), state["files"], []
    for raw in rel_files:
        if not (rel := _normalize_rel_path(raw, t_res)):
            continue
        if event in ("r2_dispute", "verify_v2_rework"):
            fmap[rel] = {"heat": int((fmap.get(rel) or {}).get("heat", 0)) + 1, "clean_streak": 0, "last_seen": now}
            touched.append(rel)
        elif event == "verify_v1_clean_pass" and rel in fmap:
            fmap[rel]["clean_streak"], fmap[rel]["last_seen"] = int(fmap[rel].get("clean_streak", 0)) + 1, now
            if fmap[rel]["clean_streak"] >= HOTSPOT_COOLDOWN_STREAK:
                del fmap[rel]
            touched.append(rel)
    if len(fmap) > MAX_HOTSPOT_FILES:
        for dk, _ in sorted(fmap.items(), key=lambda kv: (int(kv[1]["heat"]), str(kv[1]["last_seen"])))[: len(fmap) - MAX_HOTSPOT_FILES]:
            del fmap[dk]
    if not touched and event == "verify_v1_clean_pass":
        return res
    state["settled_sessions"], state["updated_at"] = (state["settled_sessions"] + [session_key])[-MAX_SETTLED_SESSIONS:], now
    try:
        _write_json_atomic_replace(path, state)
        res["updated"], res["files_touched"] = True, touched
    except OSError:
        pass
    return res


def _load_external_minefields(explicit_path: Optional[pathlib.Path | str] = None) -> tuple[list[dict[str, Any]], list[str]]:
    path = pathlib.Path(os.path.expanduser(str(explicit_path))) if explicit_path is not None else _env_or_home_path(ENV_EXTERNAL_MINEFIELDS, _EXTERNAL_MINEFIELDS_PARTS)
    if path.is_symlink():
        return [], ["外部历史雷区文件为符号链接，已拒绝只读加载。"]
    if not path.is_file():
        return [], []
    try:
        with path.open("rb") as fh:
            data = json.loads(fh.read(256 * 1024).decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return [], ["外部历史雷区文件损坏或不可读，已静默降级忽略。"]
    raw_entries = data if isinstance(data, list) else (data.get("entries") if isinstance(data, dict) and isinstance(data.get("entries"), list) else None)
    if raw_entries is None:
        return [], ["外部历史雷区文件格式无效，已静默降级忽略。"]
    entries = [e for e in raw_entries if isinstance(e, dict)]
    if any(isinstance(e.get("updated_at"), str) and e["updated_at"].strip() for e in entries):
        entries = [e for _, e in sorted(enumerate(entries), key=lambda kv: (str(kv[1].get("updated_at") or ""), kv[0]), reverse=True)[:MAX_EXTERNAL_MINEFIELDS]]
    else:
        entries = entries[-MAX_EXTERNAL_MINEFIELDS:]
    return entries, []


def _sanitize_mf(raw: Any, max_len: int) -> str:
    return _ABS_PATH_REDACT_RE.sub("<path>", re.sub(r"[\r\n\t]+", " ", str(raw or "")).strip())[:max_len]


def _match_external_minefields(rel_files: list[str], entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    if not rel_files or not entries:
        return []
    hits, seen = [], set()
    for idx, ent in enumerate(entries):
        if not isinstance(raw_pat := ent.get("pattern"), str) or not raw_pat.strip():
            continue
        toks = [t.strip().replace("\\", "/").lower() for t in re.split(r"[,|;，；]", raw_pat) if t.strip()]
        matched = [
            rel for rel in rel_files
            if any(
                (fnmatch.fnmatchcase(rel.lower(), tok) or fnmatch.fnmatchcase(rel.rsplit("/", 1)[-1].lower(), tok))
                if any(ch in tok for ch in "*?[") else (len(tok) >= 2 and tok in rel.lower())
                for tok in toks
            )
        ]
        key = _sanitize_mf(ent.get("key") or f"minefield-{idx + 1}", 64) or f"minefield-{idx + 1}"
        if not matched or key in seen:
            continue
        seen.add(key)
        hits.append({"key": key, "severity": _sanitize_mf(ent.get("severity") or "high", 16).lower() or "high", "note": _sanitize_mf(ent.get("note") or "", 120), "matched_files": matched[:5]})
    return hits


def _load_prefs_readonly(prefs_snapshot: Optional[dict[str, Any]]) -> dict[str, Any]:
    if isinstance(prefs_snapshot, dict):
        return prefs_snapshot
    data, _ = _read_json_dict(get_user_prefs_path())
    return data or {}


def _detect_user_locks(prefs: dict[str, Any]) -> tuple[bool, Optional[str], list[str]]:
    sources = [f"env:{ENV_REVIEW_TIER}"] if os.environ.get(ENV_REVIEW_TIER, "").strip() in ("fast", "standard", "heavy") else []
    if isinstance(prefs.get("review_tier"), str) and prefs["review_tier"].strip() not in ("", "default"):
        sources.append("user-pref:review_tier")
    for sk, fld, ign in (("reviewer_a", "effort", ("", "default")), ("executor", "variant", ("", "auto", "default")),
                         ("reviewer_b", "r1_effort", ("", "default")), ("reviewer_b", "r2_effort", ("", "default"))):
        sec = prefs.get(sk)
        if isinstance(sec, dict) and isinstance(sec.get(fld), str) and sec[fld].strip() not in ign:
            sources.append(f"user-pref:{sk}.{fld}")
    return bool(sources), (sources[0] if sources else None), sources


def _check_quota_waterline(prefs: dict[str, Any], tier: str) -> tuple[str, Optional[str], dict[str, Any], list[str]]:
    status: dict[str, Any] = {"checked": False, "fresh": False, "low_quota": False, "remaining_5h_pct": None, "remaining_weekly_pct": None}
    data, _ = _read_json_dict(_env_or_home_path(ENV_QUOTA_SNAPSHOT, (".gemini", "antigravity", "sidecar_data", "usage-monitor", "panel", "data", "cli-status-snapshot.json")))
    q = data.get("quotas") if isinstance(data, dict) else None
    meta, pools = (q.get("meta"), q.get("pools")) if isinstance(q, dict) else (None, None)
    f_ms = meta.get("fetchedAtMs") if isinstance(meta, dict) else None
    if (not isinstance(meta, dict) or meta.get("isStale") is not False or meta.get("refreshFailed") is not False
            or isinstance(f_ms, bool) or not isinstance(f_ms, (int, float))
            or not (-60_000 <= int(time.time() * 1000) - int(f_ms) <= QUOTA_MAX_AGE_MS) or not isinstance(pools, list) or not pools):
        return tier, None, status, []
    status["checked"] = status["fresh"] = True
    cands = [prefs[s][k].strip() for s in ("reviewer_a", "executor") if isinstance(prefs.get(s), dict)
             for k in ("heavy_model", "model") if isinstance(prefs[s].get(k), str) and prefs[s][k].strip()]
    if not cands:
        return tier, None, status, []
    base, fw = re.sub(r"\s*\([^)]*\)\s*$", "", cands[0]).strip().lower(), re.split(r"[\s/._:()-]+", cands[0])[0].lower()
    matched = next((p for p in pools if isinstance(p, dict) and base and any(base in str(m).lower() for m in (p.get("models") or []))), None)
    if matched is None and fw:
        matched = next((p for p in pools if isinstance(p, dict) and any(
            fw in h for h in [str(p.get("family") or "").lower(), str(p.get("poolKey") or "").lower()] + [str(m).lower() for m in (p.get("models") or [])]
        )), None)
    if matched is None:
        return tier, None, status, []
    def _pct(pk: str, fk: str, fl: str) -> Optional[float]:
        v, f = (None, None) if matched.get(fl) is False else (matched.get(pk), matched.get(fk))
        return float(v) if (not isinstance(v, bool) and isinstance(v, (int, float))) else (float(f) * 100.0 if (not isinstance(f, bool) and isinstance(f, (int, float))) else None)
    r5, rw = _pct("remainingPct", "remainingFraction", "has5h"), _pct("weeklyRemainingPct", "weeklyRemainingFraction", "hasWeekly")
    status["remaining_5h_pct"], status["remaining_weekly_pct"] = r5, rw
    status["low_quota"] = bool((r5 is not None and r5 < QUOTA_LOW_THRESHOLD_PCT) or (rw is not None and rw < QUOTA_LOW_THRESHOLD_PCT))
    if status["low_quota"] and tier == "heavy_light":
        return "base_heavy", "downgraded_heavy_light_to_base_xhigh", status, []
    if status["low_quota"] and tier in ("heavy_medium", "heavy_heavy"):
        return tier, "low_quota_warning_preserved_heavy", status, ["匹配高危池余量低于 10%，按底线死保当前高危档位不降级。"]
    return tier, None, status, []


def _pick_base_tier(scan: dict[str, Any], hs_hits: list[dict[str, Any]], has_in: bool, tax: dict[str, dict[str, Any]], ext_hits: Optional[list[dict[str, Any]]] = None) -> tuple[str, list[str]]:
    if not has_in:
        return "base_medium", ["未传白名单扫描，默认常规中"]
    ext_hits, src_n, src_l, top_d = list(ext_hits or []), len(scan["source_files"]), int(scan["source_lines"]), len(scan["top_dirs"])
    hard, soft, cats, max_h = scan["matched_hard"], scan["matched_soft"], scan["matched_categories"], max((int(h["heat"]) for h in hs_hits), default=0)
    ext_note = [f"命中 {len(ext_hits)} 处跨工具历史雷区"] if ext_hits else []
    reasons = (["命中" + "、".join(tax[c]["label"] for c in cats if c in tax)] if cats else []) + ([f"{len(hs_hits)} 处热点文件(最高热度 {max_h})"] if hs_hits else []) + ext_note
    if src_n == 0:
        tier, rs = ("heavy_medium", reasons) if max_h >= 2 else (("heavy_light", reasons) if max_h == 1 else ("base_light", ["仅文档/单测等低权重文件"] + ext_note))
    elif len(cats) >= 2:
        tier, rs = "heavy_heavy", reasons
    elif (hard or soft or max_h >= 1) and (src_n >= 3 or src_l >= 300):
        tier, rs = "heavy_heavy", reasons + [f"高危跨多模块({src_n} 文件/{src_l} 行)"]
    elif hard or max_h >= 2 or (soft and (src_n > 1 or src_l > 80)) or (max_h == 1 and len(hs_hits) >= 2):
        tier, rs = "heavy_medium", reasons
    elif soft or max_h == 1:
        tier, rs = "heavy_light", reasons
    elif top_d >= 2 or src_n >= 5:
        tier, rs = "base_heavy", [f"跨模块常规改动({top_d} 目录/{src_n} 源码文件)"] + ext_note
    else:
        tier, rs = ("base_light", [f"单源码小改({src_l} 行无高危)"] + ext_note) if (src_n == 1 and src_l <= 30) else ("base_medium", [f"单模块常规改动({src_n} 文件/{src_l} 行无高危)"] + ext_note)
    if ext_hits:
        ext_hi = any(str(h.get("severity", "")).lower() in ("p0", "critical", "blocker", "high", "escalate", "高") for h in ext_hits)
        tier = _max_tier(tier, "heavy_medium" if (ext_hi or len(ext_hits) >= 2) else "heavy_light")
        if src_n >= 3 or src_l >= 300:
            tier = _max_tier(tier, "heavy_heavy")
    return tier, rs


def _max_tier(a: str, b: str) -> str:
    return a if TIER_RANK.get(a, 1) >= TIER_RANK.get(b, 1) else b


def _resolve_target_and_root(target: Optional[pathlib.Path | str], ex_root: Optional[pathlib.Path | str]) -> tuple[Optional[pathlib.Path], Optional[pathlib.Path]]:
    t_res, r_res = _safe_resolve(target), _safe_resolve(ex_root)
    if r_res is None and t_res is not None:
        cand, src, _ = resolve_exchange_root(t_res)
        r_res = cand if src != "unwritable-fallback" else None
    return t_res, r_res


def _run_scan_and_hotspots(
    target: Optional[pathlib.Path | str], items: Optional[list[Any]], ex_root: Optional[pathlib.Path | str],
    *, external_minefields_path: Optional[pathlib.Path | str] = None,
) -> tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, Any]], dict[str, dict[str, Any]], list[str]]:
    t_res, r_res = _resolve_target_and_root(target, ex_root)
    tax, src_exts, low_exts, low_segs, t_warns = _load_taxonomy()
    scan = _scan_files(t_res, items, tax, src_exts, low_exts, low_segs)
    hs_state, _, h_warns = _read_hotspots(t_res, r_res)
    fmap = hs_state.get("files") if isinstance(hs_state, dict) else {}
    hs_hits = [{"rel_path": r, "heat": int(fmap[r]["heat"]), "clean_streak": int(fmap[r].get("clean_streak", 0))}
               for r in scan["rel_files"] if isinstance(fmap.get(r), dict) and int(fmap[r].get("heat", 0)) > 0]
    ext_entries, ext_warns = _load_external_minefields(external_minefields_path)
    ext_hits = _match_external_minefields(scan["rel_files"], ext_entries)
    return scan, hs_hits, ext_hits, tax, t_warns + h_warns + ext_warns


def _build_advice_payload(
    *, stage: str, raw_tier: str, reasons: list[str], warnings: list[str], scan: dict[str, Any],
    hs_hits: list[dict[str, Any]], prefs: dict[str, Any], ext_hits: Optional[list[dict[str, Any]]] = None,
    extra_signals: Optional[dict[str, Any]] = None, verify_downgrade_eligible: Optional[bool] = None,
    force_dual_verify: bool = False,
) -> dict[str, Any]:
    locked, ov_src, ov_srcs = _detect_user_locks(prefs)
    eff_tier, q_adj, q_stat, q_warns = _check_quota_waterline(prefs, raw_tier)
    meta = dict(TIER_META[eff_tier])
    rec: dict[str, Any] = {k: meta[k] for k in ("family", "a_effort", "executor_effort", "executor_variant", "b_effort", "b_r1_effort", "b_r2_effort", "review_tier")}
    rec["verify_mode"] = "dual" if (force_dual_verify or meta["family"] == "heavy") else meta["verify_mode"]
    if verify_downgrade_eligible is not None:
        rec["b_verify_v2_effort"] = "medium" if verify_downgrade_eligible else ("xhigh" if eff_tier == "heavy_heavy" else "high")
    downgraded = q_adj == "downgraded_heavy_light_to_base_xhigh"
    r_str = ("、".join(reasons) if reasons else "常规基线") + ("；高危池余量<10%平滑让渡" if downgraded else "") + ("；用户已锁档优先" if locked else "")
    tier_show = f"{TIER_META[raw_tier]['label']}→{meta['label']}" if downgraded else meta["label"]
    ext_list = list(ext_hits or [])
    signals = {"source_files_count": len(scan["source_files"]), "low_weight_files_count": len(scan["low_weight_files"]),
               "source_lines": int(scan["source_lines"]), "top_dirs_count": len(scan["top_dirs"]),
               "matched_categories": list(scan["matched_categories"]), "matched_hard": list(scan["matched_hard"]),
               "hotspot_hits": hs_hits, "external_minefield_hits": ext_list, **(extra_signals or {})}
    return {
        "schema_version": 1, "stage": stage, "tier": eff_tier, "raw_tier": raw_tier, "tier_label": meta["label"],
        "recommended": rec, "locked_by_user": locked, "override_source": ov_src, "override_sources": ov_srcs,
        "quota_adjustment": q_adj, "quota_status": q_stat, "signals": signals, "external_minefield_hits": ext_list,
        "reasons": reasons, "warnings": warnings + q_warns,
        "summary_line": f"自动选档：{tier_show}（{r_str}）→ A/写码 {'高危族' if rec['family'] == 'heavy' else '常规族'} {rec['a_effort']}，B {rec['b_effort']}",
    }


def assess_init_risk(
    target: pathlib.Path | str, whitelist_items: Optional[list[Any]],
    exchange_root: Optional[pathlib.Path | str], prefs_snapshot: Optional[dict[str, Any]] = None,
    *, external_minefields_path: Optional[pathlib.Path | str] = None,
) -> dict[str, Any]:
    """Gate 1 (init-info): pure read-only initial risk assessment (never writes hotspots)."""
    scan, hs_hits, ext_hits, tax, warns = _run_scan_and_hotspots(target, whitelist_items, exchange_root, external_minefields_path=external_minefields_path)
    raw_tier, reasons = _pick_base_tier(scan, hs_hits, bool(whitelist_items), tax, ext_hits)
    return _build_advice_payload(
        stage="init", raw_tier=raw_tier, reasons=reasons, warnings=warns, scan=scan, hs_hits=hs_hits,
        ext_hits=ext_hits, prefs=_load_prefs_readonly(prefs_snapshot), extra_signals={"whitelist_provided": bool(whitelist_items)},
    )


def _extract_exchange_context(exchange_dir: pathlib.Path) -> tuple[Optional[pathlib.Path], list[str], bool]:
    dirs = [exchange_dir, exchange_dir.parent] if VERIFY_SUBDIR_RE.match(exchange_dir.name) else [exchange_dir]
    t_path, texts = None, []
    for d in dirs:
        if (tf := d / "00-task.md").is_file():
            try:
                txt = tf.read_text(encoding="utf-8-sig", errors="replace")
            except OSError:
                continue
            texts.append(txt)
            if t_path is None and (m := _TASK_TARGET_RE.search(txt)) and (raw := (m.group(1) or m.group(2) or "").strip("*：: \t`")):
                t_path = raw
    if t_path is None:
        t_path = next((bd["target"] for d in dirs if (bd := _read_json_dict(d / "baseline.json")[0]) and isinstance(bd.get("target"), str)), None)
    t_res = _safe_resolve(t_path)
    rel_files = list(dict.fromkeys(
        rel for txt in texts for m in _BACKTICK_PATH_RE.finditer(txt)
        if (rel := _normalize_rel_path(m.group(1), t_res)) and pathlib.PurePosixPath(rel).name.lower() not in _EXCHANGE_ARTIFACTS
        and (t_res is None or not t_res.is_dir() or t_res.joinpath(*rel.split("/")).is_file())
    ))
    return t_res, rel_files, bool(texts)


def _classify_round_signals(rr: dict[str, Any]) -> dict[str, Any]:
    dec, k, is_v, vv = str(rr.get("decision") or ""), int(rr.get("k") or 0), bool(rr.get("is_verify_dir", False)), int(rr.get("verify_version") or 0)
    anoms = rr.get("anomalies") or []
    ban = rr.get("b_analysis") if isinstance(rr.get("b_analysis"), dict) else {}
    st = ban.get("structured_signoff") if isinstance(ban.get("structured_signoff"), dict) else {}
    disp, unfr, body_d = st.get("disputed_ids") or [], st.get("unfreeze_ids") or [], ban.get("body_dispute_signal_lines") or []
    vdisps = ban.get("verify_dispositions") if isinstance(ban.get("verify_dispositions"), dict) else {}
    settled = dec not in ("", "WAIT_B", "VERIFY_PENDING", "RESOLVE_ANOMALIES_FIRST", "R1_INCOMPLETE_REVIEW")
    return {
        "decision": dec,
        "r2_hard_dispute": bool(not is_v and k >= 2 and (ban.get("circuit_breaker_triggered") or dec in ("USER_DECIDE", "CONTINUE_DISPUTE") or disp or unfr or body_d)),
        "multi_blockers": bool((len(disp) + len(unfr)) >= 2 or sum(1 for v in vdisps.values() if v == "ADOPT") >= 2 or len(anoms) >= 2),
        "verify_v2_rework": bool(is_v and vv >= 2 and k >= 1 and settled),
        "verify_blocked": bool(is_v and dec in ("VERIFY_FIX_PLAN_READY", "VERIFY_BLOCKED", "USER_DECIDE", "VERIFY_BUDGET_EXHAUSTED")),
        "verify_v1_clean": bool(is_v and vv == 1 and not anoms and dec in ("VERIFY_PASS_NO_FIX_NEEDED", "VERIFY_PASS")),
    }


def reassess_post_round(
    exchange_dir: pathlib.Path | str, round_result: dict[str, Any], target: Optional[pathlib.Path | str],
    exchange_root: Optional[pathlib.Path | str], prefs_snapshot: Optional[dict[str, Any]] = None,
    *, external_minefields_path: Optional[pathlib.Path | str] = None,
) -> dict[str, Any]:
    """Gate 2 (check-round): monotonic upgrade reassessment from round outcome + hotspots."""
    ctx_t, ctx_files, _ = _extract_exchange_context(pathlib.Path(exchange_dir))
    rel_cands = list(round_result.get("related_files") or []) or ctx_files
    scan, hs_hits, ext_hits, tax, warns = _run_scan_and_hotspots(target if target is not None else ctx_t, rel_cands, exchange_root, external_minefields_path=external_minefields_path)
    raw_tier, reasons = _pick_base_tier(scan, hs_hits, bool(rel_cands), tax, ext_hits)
    prev = round_result.get("previous_tier") or round_result.get("init_tier")
    if isinstance(prev, str) and prev in TIER_RANK:
        raw_tier = _max_tier(raw_tier, prev)
    if round_result.get("review_tier") == "heavy":
        raw_tier = _max_tier(raw_tier, "heavy_medium")
    rs = _classify_round_signals(round_result)
    for cond, floor, note in ((rs["r2_hard_dispute"], "heavy_heavy", "R2 硬红线分歧升级"),
                              (rs["multi_blockers"], "heavy_heavy", "多阻塞项升级"),
                              (rs["verify_v2_rework"] and rs["verify_blocked"], "heavy_heavy", "verify-v2 返工仍阻塞升级"),
                              (rs["verify_blocked"] or rs["decision"] == "CONTINUE_DISPUTE", "heavy_medium", "复验阻塞/争议延续抬升")):
        if cond:
            raw_tier, reasons = _max_tier(raw_tier, floor), reasons + [note]
            break
    return _build_advice_payload(
        stage="post_round", raw_tier=raw_tier, reasons=reasons, warnings=warns, scan=scan, hs_hits=hs_hits,
        ext_hits=ext_hits, prefs=_load_prefs_readonly(prefs_snapshot),
        extra_signals={"decision": rs["decision"], "r2_hard_dispute": rs["r2_hard_dispute"], "verify_v2_rework": rs["verify_v2_rework"]},
    )


def handle_check_round_routing(exchange_dir: pathlib.Path | str, st_info: dict[str, Any], led_info: dict[str, Any]) -> dict[str, Any]:
    """Minimal entry for round_status.py: infer target/files, idempotently update hotspots, return advice."""
    ex_dir = pathlib.Path(exchange_dir)
    t_res, rel_files, has_task = _extract_exchange_context(ex_dir)
    is_v = bool(st_info.get("is_verify_dir") or VERIFY_SUBDIR_RE.match(ex_dir.name))
    s_dir = ex_dir.parent if is_v else ex_dir
    t_res, r_res = _resolve_target_and_root(t_res, s_dir.parent if s_dir.parent != s_dir else None)
    rs = _classify_round_signals(st_info)
    led_ok = (bool(led_info.get("ok", True)) or led_info.get("status") == "NOT_READY") if isinstance(led_info, dict) else True
    hs_upd: dict[str, Any] = {"updated": False, "event": None, "settled_key": None, "files_touched": []}
    if has_task and t_res is not None and r_res is not None and rel_files:
        ev = "r2_dispute" if rs["r2_hard_dispute"] else ("verify_v2_rework" if rs["verify_v2_rework"] else ("verify_v1_clean_pass" if rs["verify_v1_clean"] and led_ok else None))
        if ev is not None:
            hs_upd = _update_hotspots_idempotent(t_res, r_res, f"{s_dir.name}:{ex_dir.name if is_v else 'design'}:{ev}", ev, rel_files)
    advice = reassess_post_round(ex_dir, st_info, t_res, r_res)
    advice["hotspot_update"] = hs_upd
    return advice


def reassess_post_diff(
    target: pathlib.Path | str, changed_files: list[str], diff_stats: Optional[dict[str, Any]],
    diff_complete: bool, exchange_root: Optional[pathlib.Path | str], prefs_snapshot: Optional[dict[str, Any]] = None,
    *, external_minefields_path: Optional[pathlib.Path | str] = None,
) -> dict[str, Any]:
    """Gate 3 (diff-baseline --preflight): pure read-only post-diff routing advice."""
    scan, hs_hits, ext_hits, tax, warns = _run_scan_and_hotspots(target, changed_files, exchange_root, external_minefields_path=external_minefields_path)
    raw_tier, reasons = _pick_base_tier(scan, hs_hits, bool(changed_files), tax, ext_hits)
    cl = diff_stats.get("changed_lines") if (isinstance(diff_stats, dict) and diff_stats.get("stats_complete", True) is not False) else None
    cl = cl if (not isinstance(cl, bool) and isinstance(cl, int) and cl >= 0) else None
    small_u200 = cl is not None and cl < 200
    if cl is not None and cl >= 200:
        raw_tier = "base_medium" if raw_tier == "base_light" else raw_tier
        if cl >= 300:
            raw_tier = "heavy_heavy" if TIER_META[raw_tier]["family"] == "heavy" else _max_tier(raw_tier, "base_heavy")
        reasons.append(f"变更行数 {cl} 行(>=200不降档)")
    if not diff_complete:
        raw_tier = TIER_ORDER[min(len(TIER_ORDER) - 1, max(TIER_RANK[raw_tier] + 1, TIER_RANK["heavy_medium"]))]
        reasons.append("diff_complete=false 强制抬升双盲")
    v_down = bool(diff_complete and small_u200 and TIER_META[raw_tier]["family"] != "heavy")
    return _build_advice_payload(
        stage="post_diff", raw_tier=raw_tier, reasons=reasons, warnings=warns, scan=scan, hs_hits=hs_hits,
        ext_hits=ext_hits, prefs=_load_prefs_readonly(prefs_snapshot),
        extra_signals={"changed_lines": cl, "diff_complete": bool(diff_complete), "small_diff_under_200": small_u200, "verify_downgrade_eligible": v_down},
        verify_downgrade_eligible=v_down, force_dual_verify=(not diff_complete),
    )

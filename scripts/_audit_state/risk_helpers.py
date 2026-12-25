"""Pure-leaf helpers for comment stripping, repo-bound minefields, and role quota pools."""

from __future__ import annotations

import fnmatch
import pathlib
import re
from typing import Any, Optional

from _audit_state.common import _normalize_path_key, sanitize_slug

_ABS_PATH_REDACT_RE = re.compile(
    r"(?:[A-Za-z]:[\\/]|/(?:Users|home|root)/)[^\s,;\"'`）)]+", re.IGNORECASE
)
_EXTERNAL_B_TOOLS = frozenset({
    "codexBridge", "dshHeadlessBridge", "opencodeHeadlessBridge", "opencodeBridge", "cli",
})


def strip_comment_lines(text: str) -> str:
    """Strip pure comment lines while keeping *args, **kwargs, *ptr, --counter, and code after */."""
    kept: list[str] = []
    in_block = False
    for line in text.splitlines():
        s = line.lstrip()
        if not s:
            continue
        if in_block:
            end_idx = s.find("*/")
            if end_idx == -1:
                continue
            in_block = False
            s = s[end_idx + 2:].lstrip()
            if not s:
                continue
        if s.startswith("/*"):
            cur = s
            while cur.startswith("/*"):
                end_idx = cur.find("*/", 2)
                if end_idx == -1:
                    in_block = True
                    cur = ""
                    break
                cur = cur[end_idx + 2:].lstrip()
            if in_block or not cur:
                continue
            s = cur
        if s.startswith(("#", "//")):
            continue
        if s.startswith("--") and (len(s) == 2 or s[2] in (" ", "\t", "-")):
            continue
        kept.append(s)
    return "\n".join(kept)


def build_repo_identities(
    target_resolved: Optional[pathlib.Path],
    git_top: Optional[pathlib.Path] = None,
) -> set[str]:
    """Collect normalized lowercase repo names, slugs, parent/name, and path keys."""
    identities: set[str] = set()
    for path in (target_resolved, git_top):
        if path is None:
            continue
        name = path.name.strip()
        if name:
            identities.add(name.lower())
            identities.add(sanitize_slug(name, fallback="project").lower())
            parent_name = path.parent.name.strip()
            if parent_name:
                identities.add(f"{parent_name}/{name}".lower())
        identities.add(_normalize_path_key(str(path)))
    return identities


def _sanitize_mf(raw: Any, max_len: int) -> str:
    return _ABS_PATH_REDACT_RE.sub("<path>", re.sub(r"[\r\n\t]+", " ", str(raw or "")).strip())[:max_len]


def _entry_matches_repo(ent: dict[str, Any], repo_identities: Optional[set[str]]) -> bool:
    raw_repo = ent.get("repo")
    if not isinstance(raw_repo, str) or not raw_repo.strip() or raw_repo.strip() == "*":
        return True
    if repo_identities is None:
        return True
    if not repo_identities:
        return False
    val = raw_repo.strip()
    norm_slash = val.replace("\\", "/").strip("/")
    low = norm_slash.lower()
    if low in repo_identities or _normalize_path_key(val) in repo_identities:
        return True
    # Match explicit owner/repo only if exact parent/name matched above; never match unrelated org/repo
    return False


def match_external_minefields(
    rel_files: list[str],
    entries: list[dict[str, Any]],
    *,
    repo_identities: Optional[set[str]] = None,
) -> list[dict[str, Any]]:
    """Match external minefield entries with optional repo-binding isolation."""
    if not rel_files or not entries:
        return []
    hits: list[dict[str, Any]] = []
    seen: set[str] = set()
    for idx, ent in enumerate(entries):
        if not _entry_matches_repo(ent, repo_identities):
            continue
        raw_pat = ent.get("pattern")
        if not isinstance(raw_pat, str) or not raw_pat.strip():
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
        hits.append({
            "key": key,
            "severity": _sanitize_mf(ent.get("severity") or "high", 16).lower() or "high",
            "note": _sanitize_mf(ent.get("note") or "", 120),
            "matched_files": matched[:5],
        })
    return hits


def _norm_model_name(raw: str) -> str:
    return " ".join(raw.split()).lower()


def _base_model_name(raw: str) -> str:
    return re.sub(r"\s*\([^)]*\)\s*$", "", _norm_model_name(raw)).strip()


def match_quota_pool(
    cands: list[str],
    dict_pools: list[dict[str, Any]],
    *,
    allow_default_pool: bool = True,
) -> Optional[dict[str, Any]]:
    """Match a quota pool across all candidate model/tool identifiers, with zero-config default pool support."""
    for cand in cands:
        cand_full = _norm_model_name(cand)
        cand_base = _base_model_name(cand)
        if not cand_full:
            continue
        matched = next(
            (
                p for p in dict_pools
                if cand_full in {_norm_model_name(m) for m in (p.get("models") or []) if isinstance(m, str) and m.strip()}
            ),
            None,
        )
        if matched is not None:
            return matched
        if cand_base:
            matched = next(
                (
                    p for p in dict_pools
                    if cand_base in {_base_model_name(m) for m in (p.get("models") or []) if isinstance(m, str) and m.strip()}
                    or cand_base in {_norm_model_name(p[k]) for k in ("family", "poolKey") if isinstance(p.get(k), str) and p[k].strip()}
                ),
                None,
            )
            if matched is not None:
                return matched
    if not cands and allow_default_pool:
        return next(
            (
                p for p in dict_pools
                if p.get("isDefault") is True
                or p.get("default") is True
                or (isinstance(p.get("poolKey"), str) and p["poolKey"].strip().lower() == "default")
            ),
            None,
        )
    return None


def _pool_pct(pool: dict[str, Any], pk: str, fk: str, fl: str) -> Optional[float]:
    if pool.get(fl) is False:
        return None
    v, f = pool.get(pk), pool.get(fk)
    if not isinstance(v, bool) and isinstance(v, (int, float)):
        return float(v)
    if not isinstance(f, bool) and isinstance(f, (int, float)):
        return float(f) * 100.0
    return None


def resolve_role_quota_pools(
    prefs: dict[str, Any],
    dict_pools: list[dict[str, Any]],
    threshold: float,
) -> dict[str, Any]:
    """Match A/executor and reviewer_b quota pools independently so A's pool never clamps heterogeneous B."""
    a_cands = [
        prefs[s][k].strip()
        for s in ("reviewer_a", "executor")
        if isinstance(prefs.get(s), dict)
        for k in ("heavy_model", "model")
        if isinstance(prefs[s].get(k), str) and prefs[s][k].strip()
    ]
    a_pool = match_quota_pool(a_cands, dict_pools, allow_default_pool=True)

    rb = prefs.get("reviewer_b") if isinstance(prefs.get("reviewer_b"), dict) else {}
    rb_model = rb.get("model").strip() if isinstance(rb.get("model"), str) else ""
    rb_tool = rb.get("tool").strip() if isinstance(rb.get("tool"), str) else ""
    if rb_model:
        b_pool = match_quota_pool([rb_model], dict_pools, allow_default_pool=False)
    elif rb_tool in _EXTERNAL_B_TOOLS:
        b_pool = match_quota_pool([rb_tool], dict_pools, allow_default_pool=False)
    else:
        b_pool = a_pool

    def _stats(pool: Optional[dict[str, Any]]) -> tuple[Optional[float], Optional[float], bool]:
        if pool is None:
            return None, None, False
        r5 = _pool_pct(pool, "remainingPct", "remainingFraction", "has5h")
        rw = _pool_pct(pool, "weeklyRemainingPct", "weeklyRemainingFraction", "hasWeekly")
        low = bool((r5 is not None and r5 < threshold) or (rw is not None and rw < threshold))
        return r5, rw, low

    a_r5, a_rw, a_low = _stats(a_pool)
    b_r5, b_rw, b_low = _stats(b_pool)
    return {
        "a_pool": a_pool, "a_r5": a_r5, "a_rw": a_rw, "a_low": a_low,
        "b_pool": b_pool, "b_r5": b_r5, "b_rw": b_rw, "b_low": b_low,
    }

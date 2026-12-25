"""Pure-leaf baseline helpers for porcelain parsing, non-git symlink digests, and git submodules."""

from __future__ import annotations

import hashlib
import os
import pathlib
import stat
import subprocess
from typing import Any, Optional

from _audit_state.common import _git_c_locale_env


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def symlink_entry_digest(path: pathlib.Path) -> dict[str, Any]:
    """Read symlink target via os.readlink without following or reading target content."""
    raw_target = os.readlink(path)
    target_bytes = raw_target.encode("utf-8", errors="surrogateescape")
    target_sha = hashlib.sha256(target_bytes).hexdigest()
    return {
        "type": "symlink",
        "target_sha256": target_sha,
        "sha256": f"symlink:{target_sha}",
    }


def parse_porcelain_z(raw: str) -> tuple[list[str], list[tuple[str, str]]]:
    """Parse ``git status --porcelain -uall -z`` output (F-04, porcelain v1 kept per F-13)."""
    parts = raw.split("\0")
    if parts and parts[-1] == "":
        parts.pop()
    status_lines: list[str] = []
    dirty: list[tuple[str, str]] = []
    i = 0
    while i < len(parts):
        rec = parts[i]
        if len(rec) < 4:
            i += 1
            continue
        xy = rec[:2]
        path = rec[3:]
        if "R" in xy or "C" in xy:
            dest = path
            orig = parts[i + 1] if i + 1 < len(parts) else ""
            status_lines.append(f"{xy} {orig} -> {dest}")
            if dest:
                dirty.append((xy, dest))
            i += 2
        else:
            status_lines.append(f"{xy} {path}")
            dirty.append((xy, path))
            i += 1
    return status_lines, dirty


def parse_porcelain_display_lines(lines: list[str]) -> dict[str, tuple[str, Optional[str]]]:
    """Parse stored human-readable porcelain lines into {path: (xy, old_path)}."""
    out: dict[str, tuple[str, Optional[str]]] = {}
    for ln in lines:
        if not isinstance(ln, str) or len(ln) < 4:
            continue
        xy = ln[:2]
        rest = ln[3:]
        if ("R" in xy or "C" in xy) and " -> " in rest:
            old_p, new_p = rest.split(" -> ", 1)
            out[new_p] = (xy, old_p)
        else:
            out[rest] = (xy, None)
    return out


def parse_git_name_status_z(raw: str) -> list[dict[str, str]]:
    """Parse ``git diff --name-status -z <old> <new>`` output (F-04)."""
    parts = raw.split("\0")
    if parts and parts[-1] == "":
        parts.pop()
    entries: list[dict[str, str]] = []
    i = 0
    while i < len(parts):
        status = parts[i]
        if not status:
            i += 1
            continue
        code = status[0]
        if code in ("R", "C") and i + 2 < len(parts):
            entries.append({
                "status": "renamed" if code == "R" else "copied",
                "old_path": parts[i + 1],
                "path": parts[i + 2],
                "source": "commit",
            })
            i += 3
        elif i + 1 < len(parts):
            st_name = {
                "A": "added",
                "M": "modified",
                "D": "removed",
                "T": "typechange",
            }.get(code, "modified")
            entries.append({"status": st_name, "path": parts[i + 1], "source": "commit"})
            i += 2
        else:
            break
    return entries


def _has_dirty_dir(git_top: pathlib.Path, dirty_records: list[tuple[str, str]]) -> bool:
    for _xy, rel in dirty_records:
        try:
            if stat.S_ISDIR(os.lstat(git_top / rel).st_mode):
                return True
        except OSError:
            continue
    return False


def inspect_git_submodules(
    git_top: pathlib.Path,
    dirty_records: list[tuple[str, str]],
) -> dict[str, dict[str, Any]]:
    """Record gitlink/submodule commit & dirty state with zero network access."""
    has_gitmodules = (git_top / ".gitmodules").is_file()
    if not has_gitmodules and not _has_dirty_dir(git_top, dirty_records):
        return {}
    c_env = _git_c_locale_env()
    try:
        proc = subprocess.run(
            ["git", "--no-optional-locks", "-C", str(git_top), "-c", "core.quotepath=false", "ls-files", "--stage", "-z"],
            capture_output=True, encoding="utf-8", errors="replace", timeout=8, check=False, env=c_env,
        )
    except Exception:
        return {}
    if proc.returncode != 0:
        return {}

    gitlinks: dict[str, str] = {}
    for entry in (proc.stdout or "").split("\0"):
        if not entry or "\t" not in entry:
            continue
        meta, rel = entry.split("\t", 1)
        fields = meta.split()
        if len(fields) >= 2 and fields[0] == "160000" and rel:
            gitlinks[rel] = fields[1]
    if not gitlinks:
        return {}

    submodules: dict[str, dict[str, Any]] = {}
    for rel in sorted(gitlinks):
        idx_sha = gitlinks[rel]
        sub_dir = git_top / rel
        initialized = False
        head_sha = ""
        dirty = False
        status_sha = ""
        if sub_dir.is_dir() and (sub_dir / ".git").exists():
            initialized = True
            try:
                p_hd = subprocess.run(
                    ["git", "--no-optional-locks", "-C", str(sub_dir), "rev-parse", "HEAD"],
                    capture_output=True, encoding="utf-8", errors="replace", timeout=5, check=False, env=c_env,
                )
                if p_hd.returncode == 0:
                    head_sha = (p_hd.stdout or "").strip()
            except Exception:
                pass
            try:
                p_st = subprocess.run(
                    ["git", "--no-optional-locks", "-C", str(sub_dir), "-c", "core.quotepath=false",
                     "status", "--porcelain", "-uall", "-z"],
                    capture_output=True, encoding="utf-8", errors="replace", timeout=5, check=False, env=c_env,
                )
                if p_st.returncode == 0:
                    raw_st = p_st.stdout or ""
                    dirty = bool(raw_st)
                    status_sha = hashlib.sha256(raw_st.encode("utf-8", errors="replace")).hexdigest() if raw_st else ""
            except Exception:
                pass
        submodules[rel] = {
            "index_commit": idx_sha,
            "head": head_sha,
            "initialized": initialized,
            "dirty": dirty,
            "status_sha256": status_sha,
        }
    return submodules


def submodule_dirty_token(info: dict[str, Any]) -> str:
    """Deterministic digest token for dirty_sha256 representing a submodule's state."""
    commit = info.get("head") or info.get("index_commit") or "unknown"
    state = "dirty" if info.get("dirty") else ("clean" if info.get("initialized") else "uninit")
    st_hash = str(info.get("status_sha256") or "")[:16]
    return f"<submodule:{commit[:12]}:{state}:{st_hash}>"

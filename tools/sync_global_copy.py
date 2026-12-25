#!/usr/bin/env python3
"""Development-time diff-preserving sync & dual-repo verification tool.

Synchronizes the source red-blue-audit repository to a target global skill
copy while preserving the 4 global-only differences via structural anchors
(never hardcoding line numbers), performing restricted orphan cleanup only
under ``scripts/_audit_state/``, and verifying both repositories cleanly.
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import hashlib
import json
import os
import pathlib
import re
import stat
import subprocess
import tempfile
from dataclasses import dataclass
from typing import Any, Optional

EXCLUDED_TOP_DIRS = frozenset({".git", "__pycache__", "tools"})
EXCLUDED_ROOT_FILES = frozenset({".gitignore", "LICENSE", "README.md"})
EXCLUDED_TEST_REL = "tests/test_sync_global_copy.py"
DIFF_PROTECTED_RELS = ("SKILL.md", "references/channel-mcp.md")
EXPECTED_DIFF_KEYS = (
    "skill_redline_10",
    "channel_trigger_suffix",
    "channel_sec23_item4",
    "channel_sec6_tail",
)

REDLINE_SECTION_RE = re.compile(r"^## 二、操作红线[^\n]*$", re.MULTILINE)
HR_LINE_RE = re.compile(r"^---\s*$", re.MULTILINE)
REDLINE_9_RE = re.compile(r"^9\. \*\*脱敏门禁\*\*：[^\n]*$", re.MULTILINE)
REDLINE_10_RE = re.compile(r"^10\. \*\*内容安全标记拒答兜底\*\*：[^\n]*$", re.MULTILINE)
ANY_ITEM_10_RE = re.compile(r"^10\. ", re.MULTILINE)

TRIGGER_LINE_RE = re.compile(r"^> 触发时机：[^\n]*$", re.MULTILINE)
TRIGGER_SUFFIX_RE = re.compile(r"(，或(?:(?!，或)[^\n。])*（见第六节）。)$")

SEC23_HEADING_RE = re.compile(r"^### 2\.3[^\n]*$", re.MULTILINE)
SEC3_HEADING_RE = re.compile(r"^## 三、[^\n]*$", re.MULTILINE)
SEC23_ITEM3_RE = re.compile(r"^3\. \*\*", re.MULTILINE)
SEC23_ITEM4_RE = re.compile(
    r"^4\. \*\*内容安全标记拒答处置\*\*：[\s\S]*?(?=\n+\s*\Z)",
    re.MULTILINE,
)
SEC23_ANY_ITEM4_RE = re.compile(r"^4\. ", re.MULTILINE)
SEC23_ANY_ITEM5_RE = re.compile(r"^5\. ", re.MULTILINE)

SEC5_HEADING_RE = re.compile(r"^## 五、[^\n]*$", re.MULTILINE)
SEC6_HEADING_RE = re.compile(r"^## 六、内容安全标记拒答[^\n]*$", re.MULTILINE)
ANY_H2_AFTER_RE = re.compile(r"^## ", re.MULTILINE)

UNITTEST_RAN_RE = re.compile(r"Ran\s+(\d+)\s+tests?\s+in\s+")
UNITTEST_SKIPPED_RE = re.compile(r"\bskipped=(\d+)\b")
UNITTEST_VERBOSE_SKIP_RE = re.compile(
    r"^(\S+)\s+\(([^)]+)\)(?:\n[^\n]*)?\s+\.\.\.\s+skipped\s+(?P<q>['\"])(?P<reason>.*)(?P=q)\s*$",
    re.MULTILINE,
)
ALLOWED_SYMLINK_SKIP_CASE_RE = re.compile(
    r"^(?:tests\.)?test_sanitize_gate\.TestSymlinkEscape(?:\.test_external_symlink_skipped_and_unread)?$"
)
SANITIZE_SUMMARY_RE = re.compile(
    r"Files=(\d+),\s*Skipped=(\d+),\s*Findings=(\d+),\s*IO-Errors=(\d+)"
)


class SyncError(RuntimeError):
    """Deterministic validation, anchor, or IO failure."""


@dataclass(frozen=True)
class DiffRecord:
    key: str
    file: str
    content: str
    sha256: str


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _read_strict_utf8_lf(path: pathlib.Path, label: str) -> str:
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise SyncError(f"Failed to read {label}: {exc}") from exc
    if raw.startswith(b"\xef\xbb\xbf"):
        raise SyncError(f"UTF-8 BOM forbidden in {label}")
    if b"\r" in raw:
        raise SyncError(f"CR/CRLF line ending forbidden in {label}")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SyncError(f"Invalid UTF-8 in {label}: {exc}") from exc


def _is_symlink_or_reparse_point(path: pathlib.Path) -> bool:
    """Detect POSIX symlinks and Windows symlinks / NTFS junctions (reparse points)."""
    try:
        if os.path.islink(str(path)):
            return True
    except OSError:
        pass
    try:
        st = os.lstat(str(path))
    except FileNotFoundError:
        return False
    except OSError as exc:
        raise SyncError(f"Failed to lstat target path {path}: {exc}") from exc
    if stat.S_ISLNK(st.st_mode):
        return True
    file_attrs = getattr(st, "st_file_attributes", 0)
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
    if file_attrs and (file_attrs & reparse_flag):
        return True
    return False


def _ensure_safe_target_path(
    target_root: pathlib.Path,
    rel_posix: str,
    *,
    expect_dir: bool = False,
) -> pathlib.Path:
    """Validate every ancestor inside target_root and the leaf against symlinks, junctions, and escapes."""
    if not rel_posix or rel_posix.startswith("/") or "\\" in rel_posix or ":" in rel_posix:
        raise SyncError(f"Refusing sync: invalid target relative path: {rel_posix!r}")
    parts = pathlib.PurePosixPath(rel_posix).parts
    if not parts or any(p in ("", ".", "..") for p in parts):
        raise SyncError(f"Refusing sync: path traversal in target relative path: {rel_posix!r}")

    cur = target_root
    last_idx = len(parts) - 1
    for idx, part in enumerate(parts):
        cur = cur / part
        if _is_symlink_or_reparse_point(cur):
            raise SyncError(
                f"Refusing sync: symlink or reparse point detected inside target: {rel_posix}"
            )
        try:
            st = os.lstat(str(cur))
        except FileNotFoundError:
            st = None
        except OSError as exc:
            raise SyncError(f"Failed to stat target path {rel_posix}: {exc}") from exc

        if st is not None:
            is_dir = stat.S_ISDIR(st.st_mode)
            if idx < last_idx:
                if not is_dir:
                    raise SyncError(f"Refusing sync: non-directory ancestor in target: {rel_posix}")
            else:
                if expect_dir and not is_dir:
                    raise SyncError(
                        f"Refusing sync: expected directory but found non-directory in target: {rel_posix}"
                    )
                if not expect_dir and is_dir:
                    raise SyncError(
                        f"Refusing sync: expected file but found directory in target: {rel_posix}"
                    )

    try:
        resolved = cur.resolve(strict=False)
    except OSError as exc:
        raise SyncError(f"Failed to resolve target path {rel_posix}: {exc}") from exc
    if resolved == target_root or not resolved.is_relative_to(target_root):
        raise SyncError(f"Refusing sync: resolved path escapes target root: {rel_posix}")
    return cur


def _atomic_write_bytes(
    path: pathlib.Path,
    data: bytes,
    label: str,
    *,
    target_root: Optional[pathlib.Path] = None,
    rel_posix: Optional[str] = None,
) -> None:
    if target_root is not None and rel_posix is not None:
        _ensure_safe_target_path(target_root, rel_posix, expect_dir=False)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Optional[str] = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=str(path.parent),
            prefix=f".{path.name}.tmp.",
            delete=False,
        ) as handle:
            tmp_path = handle.name
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, str(path))
        tmp_path = None
    except OSError as exc:
        raise SyncError(f"Atomic write failed for {label}: {exc}") from exc
    finally:
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def _atomic_write_utf8_lf(
    path: pathlib.Path,
    content: str,
    label: str,
    *,
    target_root: Optional[pathlib.Path] = None,
    rel_posix: Optional[str] = None,
) -> None:
    if "\r" in content:
        raise SyncError(f"Refusing to write CR/CRLF into {label}")
    data = content.encode("utf-8")
    if data.startswith(b"\xef\xbb\xbf") or b"\r" in data:
        raise SyncError(f"Encoding verification failed before write for {label}")
    _atomic_write_bytes(
        path,
        data,
        label,
        target_root=target_root,
        rel_posix=rel_posix,
    )


class _SyncTransaction:
    """All-or-nothing batch transaction over target writes, orphan deletes, and --verify."""

    def __init__(self, target_root: pathlib.Path) -> None:
        self.target_root = target_root
        self._created_dirs: list[pathlib.Path] = []
        self._write_backups: dict[str, tuple[pathlib.Path, Optional[bytes]]] = {}
        self._deleted_orphans: list[tuple[pathlib.Path, str, bytes]] = []
        self.rolled_back = False
        self.rollback_errors: list[str] = []

    def _ensure_parent_dirs(self, dst_path: pathlib.Path) -> None:
        rel_parent = dst_path.parent.relative_to(self.target_root)
        cur = self.target_root
        for part in rel_parent.parts:
            cur = cur / part
            if _is_symlink_or_reparse_point(cur):
                rel_dir = cur.relative_to(self.target_root).as_posix()
                raise SyncError(
                    f"Refusing sync: symlink or reparse point detected inside target: {rel_dir}"
                )
            if not cur.exists():
                cur.mkdir()
                self._created_dirs.append(cur)
            elif not cur.is_dir():
                rel_dir = cur.relative_to(self.target_root).as_posix()
                raise SyncError(f"Refusing sync: non-directory ancestor in target: {rel_dir}")

    def write_utf8_lf(self, rel_posix: str, content: str) -> None:
        dst_path = _ensure_safe_target_path(self.target_root, rel_posix, expect_dir=False)
        if rel_posix not in self._write_backups:
            orig: Optional[bytes] = None
            if dst_path.exists():
                if not dst_path.is_file():
                    raise SyncError(f"Refusing sync: non-file target: {rel_posix}")
                try:
                    orig = dst_path.read_bytes()
                except OSError as exc:
                    raise SyncError(f"Failed to backup target file {rel_posix}: {exc}") from exc
            self._write_backups[rel_posix] = (dst_path, orig)
        self._ensure_parent_dirs(dst_path)
        _atomic_write_utf8_lf(
            dst_path,
            content,
            f"target {rel_posix}",
            target_root=self.target_root,
            rel_posix=rel_posix,
        )

    def delete_orphan(self, rel_posix: str) -> None:
        orphan_path = _ensure_safe_target_path(self.target_root, rel_posix, expect_dir=False)
        try:
            orig = orphan_path.read_bytes()
        except OSError as exc:
            raise SyncError(f"Failed to backup orphan before delete {rel_posix}: {exc}") from exc
        # WAL: register backup BEFORE unlinking so interruption (e.g. KeyboardInterrupt)
        # during/after unlink() always triggers idempotent recovery in rollback().
        self._deleted_orphans.append((orphan_path, rel_posix, orig))
        try:
            orphan_path.unlink()
        except OSError as exc:
            raise SyncError(f"Failed to delete orphan {rel_posix}: {exc}") from exc

    def rollback(self) -> list[str]:
        if self.rolled_back:
            return list(self.rollback_errors)
        self.rolled_back = True
        errors: list[str] = []

        for orphan_path, rel_posix, orig_bytes in reversed(self._deleted_orphans):
            try:
                _ensure_safe_target_path(self.target_root, rel_posix, expect_dir=False)
                if orphan_path.is_file() and orphan_path.read_bytes() == orig_bytes:
                    continue
                orphan_path.parent.mkdir(parents=True, exist_ok=True)
                _atomic_write_bytes(
                    orphan_path,
                    orig_bytes,
                    f"rollback orphan {rel_posix}",
                    target_root=self.target_root,
                    rel_posix=rel_posix,
                )
            except Exception as exc:  # noqa: BLE001
                errors.append(f"restore orphan {rel_posix}: {exc}")

        for rel_posix, (dst_path, orig_bytes) in reversed(list(self._write_backups.items())):
            try:
                _ensure_safe_target_path(self.target_root, rel_posix, expect_dir=False)
                if orig_bytes is None:
                    if dst_path.exists():
                        dst_path.unlink()
                else:
                    if not dst_path.is_file() or dst_path.read_bytes() != orig_bytes:
                        dst_path.parent.mkdir(parents=True, exist_ok=True)
                        _atomic_write_bytes(dst_path, orig_bytes, f"rollback file {rel_posix}")
            except Exception as exc:  # noqa: BLE001
                errors.append(f"rollback write {rel_posix}: {exc}")

        for d in reversed(self._created_dirs):
            try:
                if d.is_dir() and not _is_symlink_or_reparse_point(d):
                    d.rmdir()
            except OSError:
                pass

        self.rollback_errors = errors
        return list(errors)


def _verify_diff_fingerprints(
    expected: dict[str, str],
    actual: dict[str, str],
    stage: str,
) -> list[str]:
    errors: list[str] = []
    for key in EXPECTED_DIFF_KEYS:
        exp = expected.get(key)
        act = actual.get(key)
        if exp is None:
            errors.append(f"[{stage}] Missing pre-write SHA-256 fingerprint for diff '{key}'")
        elif act is None:
            errors.append(f"[{stage}] Missing post-write SHA-256 fingerprint for diff '{key}'")
        elif act != exp:
            errors.append(
                f"[{stage}] Local diff '{key}' SHA-256 changed: expected {exp[:12]}, got {act[:12]}"
            )
    return errors


def _find_unique(pattern: re.Pattern[str], text: str, desc: str) -> re.Match[str]:
    matches = list(pattern.finditer(text))
    if len(matches) != 1:
        raise SyncError(f"Anchor mismatch for {desc}: expected 1 match, found {len(matches)}")
    return matches[0]


def _skill_redline_region(text: str, label: str) -> tuple[int, int]:
    sec_m = _find_unique(REDLINE_SECTION_RE, text, f"{label}: '## 二、操作红线'")
    hr_m = HR_LINE_RE.search(text, sec_m.end())
    if hr_m is None:
        raise SyncError(f"Anchor missing in {label}: closing '---' after redlines section")
    return sec_m.end(), hr_m.start()


def extract_and_strip_skill_md(text: str, label: str = "target SKILL.md") -> tuple[str, DiffRecord]:
    sec_start, sec_end = _skill_redline_region(text, label)
    region = text[sec_start:sec_end]
    m9 = _find_unique(REDLINE_9_RE, region, f"{label}: redline item 9")
    m10 = _find_unique(REDLINE_10_RE, region, f"{label}: redline item 10")
    if m10.start() <= m9.end():
        raise SyncError(f"Anchor order invalid in {label}: redline 10 must follow redline 9")
    between = region[m9.end():m10.start()]
    if between != "\n":
        raise SyncError(
            f"Anchor ambiguity in {label}: unexpected content between redline 9 and 10"
        )
    trailing = region[m10.end():]
    if trailing.strip():
        raise SyncError(
            f"Anchor ambiguity in {label}: unexpected content after redline 10 before '---'"
        )
    diff_content = m10.group(0)
    abs_m9_end = sec_start + m9.end()
    abs_m10_end = sec_start + m10.end()
    stripped = text[:abs_m9_end] + text[abs_m10_end:]
    record = DiffRecord(
        key="skill_redline_10",
        file="SKILL.md",
        content=diff_content,
        sha256=_sha256_text(diff_content),
    )
    return stripped, record


def apply_skill_md_diff(source_text: str, diff1: DiffRecord) -> str:
    sec_start, sec_end = _skill_redline_region(source_text, "source SKILL.md")
    region = source_text[sec_start:sec_end]
    if ANY_ITEM_10_RE.search(region):
        raise SyncError("Source SKILL.md already contains item '10. ' in redlines section")
    m9 = _find_unique(REDLINE_9_RE, region, "source SKILL.md: redline item 9")
    trailing = region[m9.end():]
    if trailing.strip():
        raise SyncError(
            "Anchor ambiguity in source SKILL.md: unexpected content after redline 9 before '---'"
        )
    insert_at = sec_start + m9.end()
    rendered = source_text[:insert_at] + "\n" + diff1.content + source_text[insert_at:]
    stripped_after, diff1_after = extract_and_strip_skill_md(rendered, "rendered SKILL.md")
    if diff1_after.sha256 != diff1.sha256:
        raise SyncError("Post-apply SHA-256 mismatch for SKILL.md diff #1")
    if stripped_after != source_text:
        raise SyncError("Post-apply stripped SKILL.md body does not match source")
    return rendered


def _channel_header_region(text: str, label: str) -> tuple[int, int]:
    hr_m = HR_LINE_RE.search(text)
    if hr_m is None:
        raise SyncError(f"Anchor missing in {label}: initial '---' separator")
    return 0, hr_m.start()


def _channel_sec23_region(text: str, label: str) -> tuple[int, int]:
    h23 = _find_unique(SEC23_HEADING_RE, text, f"{label}: '### 2.3'")
    h3 = _find_unique(SEC3_HEADING_RE, text, f"{label}: '## 三、'")
    if h3.start() <= h23.end():
        raise SyncError(f"Anchor order invalid in {label}: '## 三、' precedes '### 2.3'")
    hr_m = HR_LINE_RE.search(text, h23.end(), h3.start())
    if hr_m is None:
        raise SyncError(f"Anchor missing in {label}: '---' closing '### 2.3'")
    return h23.end(), hr_m.start()


def extract_and_strip_channel_mcp(
    text: str, label: str = "target references/channel-mcp.md"
) -> tuple[str, list[DiffRecord]]:
    # Diff 4: Section 6 tail (located after Section 5 to EOF)
    h5 = _find_unique(SEC5_HEADING_RE, text, f"{label}: '## 五、'")
    h6 = _find_unique(SEC6_HEADING_RE, text, f"{label}: '## 六、内容安全标记拒答'")
    if h6.start() <= h5.end():
        raise SyncError(f"Anchor order invalid in {label}: '## 六' precedes '## 五'")
    between_5_6 = text[h5.end():h6.start()]
    if not between_5_6.strip():
        raise SyncError(f"Anchor missing in {label}: empty '## 五、' section before '## 六'")
    extra_h2 = [
        m for m in ANY_H2_AFTER_RE.finditer(text, h6.end())
    ]
    if extra_h2:
        raise SyncError(f"Anchor ambiguity in {label}: unexpected '## ' section after '## 六'")
    # Split right after the last non-empty line before '## 六' + single LF.
    non_ws_end = h6.start()
    while non_ws_end > h5.end() and text[non_ws_end - 1] in (" ", "\t", "\n"):
        non_ws_end -= 1
    if non_ws_end <= h5.end() or non_ws_end >= len(text) or text[non_ws_end] != "\n":
        raise SyncError(f"Anchor formatting error at end of '## 五、' in {label}")
    split_pos = non_ws_end + 1
    diff4_content = text[split_pos:]
    if not diff4_content.startswith("## 六、内容安全标记拒答") and not diff4_content.lstrip("\n").startswith("## 六、内容安全标记拒答"):
        raise SyncError(f"Anchor ambiguity at Section 6 boundary in {label}")
    text_no4 = text[:split_pos]

    # Diff 3: ### 2.3 item 4
    s23_start, s23_end = _channel_sec23_region(text_no4, label)
    sec23 = text_no4[s23_start:s23_end]
    m3 = _find_unique(SEC23_ITEM3_RE, sec23, f"{label}: '### 2.3' item 3")
    m4 = _find_unique(SEC23_ITEM4_RE, sec23, f"{label}: '### 2.3' item 4")
    if m4.start() <= m3.end():
        raise SyncError(f"Anchor order invalid in {label}: item 4 must follow item 3 in ### 2.3")
    if SEC23_ANY_ITEM5_RE.search(sec23[m4.start():]):
        raise SyncError(f"Anchor ambiguity in {label}: unexpected item '5. ' after item 4")
    pre_item4 = sec23[:m4.start()]
    if not pre_item4.endswith("\n"):
        raise SyncError(f"Anchor newline mismatch before item 4 in {label}")
    diff3_content = m4.group(0)
    abs_m4_start = s23_start + m4.start() - 1  # include preceding '\n'
    abs_m4_end = s23_start + m4.end()
    text_no34 = text_no4[:abs_m4_start] + text_no4[abs_m4_end:]

    # Diff 2: Header trigger-timing inline suffix
    hdr_start, hdr_end = _channel_header_region(text_no34, label)
    header = text_no34[hdr_start:hdr_end]
    trig_m = _find_unique(TRIGGER_LINE_RE, header, f"{label}: header '> 触发时机：'")
    trig_line = trig_m.group(0)
    suf_m = TRIGGER_SUFFIX_RE.search(trig_line)
    if suf_m is None:
        raise SyncError(
            f"Anchor mismatch in {label}: trigger line does not end with expected Section 6 suffix"
        )
    diff2_content = suf_m.group(1)
    abs_suf_start = hdr_start + trig_m.start() + suf_m.start(1)
    abs_suf_end = hdr_start + trig_m.start() + suf_m.end(1)
    stripped = text_no34[:abs_suf_start] + "。" + text_no34[abs_suf_end:]

    records = [
        DiffRecord(
            key="channel_trigger_suffix",
            file="references/channel-mcp.md",
            content=diff2_content,
            sha256=_sha256_text(diff2_content),
        ),
        DiffRecord(
            key="channel_sec23_item4",
            file="references/channel-mcp.md",
            content=diff3_content,
            sha256=_sha256_text(diff3_content),
        ),
        DiffRecord(
            key="channel_sec6_tail",
            file="references/channel-mcp.md",
            content=diff4_content,
            sha256=_sha256_text(diff4_content),
        ),
    ]
    return stripped, records


def apply_channel_mcp_diffs(source_text: str, diffs: list[DiffRecord]) -> str:
    by_key = {d.key: d for d in diffs}
    diff2 = by_key["channel_trigger_suffix"]
    diff3 = by_key["channel_sec23_item4"]
    diff4 = by_key["channel_sec6_tail"]

    # Step 1: apply Diff 2 in header trigger line
    hdr_start, hdr_end = _channel_header_region(source_text, "source references/channel-mcp.md")
    header = source_text[hdr_start:hdr_end]
    trig_m = _find_unique(TRIGGER_LINE_RE, header, "source references/channel-mcp.md: '> 触发时机：'")
    trig_line = trig_m.group(0)
    if "（见第六节）" in trig_line or not trig_line.endswith("。"):
        raise SyncError(
            "Anchor mismatch in source references/channel-mcp.md: trigger line must end with '。' and not reference Section 6"
        )
    abs_period = hdr_start + trig_m.end() - 1
    step1 = source_text[:abs_period] + diff2.content + source_text[abs_period + 1:]

    # Step 2: apply Diff 3 at end of ### 2.3
    s23_start, s23_end = _channel_sec23_region(step1, "source references/channel-mcp.md")
    sec23 = step1[s23_start:s23_end]
    if SEC23_ANY_ITEM4_RE.search(sec23):
        raise SyncError("Source references/channel-mcp.md already contains item '4. ' in ### 2.3")
    _find_unique(SEC23_ITEM3_RE, sec23, "source references/channel-mcp.md: '### 2.3' item 3")
    trimmed = sec23.rstrip(" \t\n")
    if not trimmed:
        raise SyncError("Source references/channel-mcp.md '### 2.3' section is empty")
    insert_23 = s23_start + len(trimmed)
    step2 = step1[:insert_23] + "\n" + diff3.content + step1[insert_23:]

    # Step 3: apply Diff 4 after Section 5
    h5 = _find_unique(SEC5_HEADING_RE, step2, "source references/channel-mcp.md: '## 五、'")
    if SEC6_HEADING_RE.search(step2):
        raise SyncError("Source references/channel-mcp.md already contains '## 六、'")
    if not step2[h5.end():].strip():
        raise SyncError("Source references/channel-mcp.md '## 五、' section is empty")
    if not step2.endswith("\n") or step2.endswith("\n\n"):
        raise SyncError(
            "Source references/channel-mcp.md must end with a single LF newline for lossless Section 6 append"
        )
    rendered = step2 + diff4.content

    stripped_after, diffs_after = extract_and_strip_channel_mcp(
        rendered, "rendered references/channel-mcp.md"
    )
    after_by_key = {d.key: d for d in diffs_after}
    for key in ("channel_trigger_suffix", "channel_sec23_item4", "channel_sec6_tail"):
        if after_by_key[key].sha256 != by_key[key].sha256:
            raise SyncError(f"Post-apply SHA-256 mismatch for {key}")
    if stripped_after != source_text:
        raise SyncError("Post-apply stripped references/channel-mcp.md body does not match source")
    return rendered


def _validate_roots(source: pathlib.Path, target: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path]:
    if not source.is_dir():
        raise SyncError(f"Source directory does not exist: {source}")
    src_res = source.resolve()
    for req_file in ("SKILL.md", "references/channel-mcp.md", "scripts/sanitize_gate.py"):
        if not (src_res / req_file).is_file():
            raise SyncError(f"Source missing required file: {req_file}")

    if not target.exists() or not target.is_dir():
        raise SyncError(f"Target directory does not exist: {target}")
    dst_res = target.resolve()

    if dst_res == src_res or dst_res.is_relative_to(src_res) or src_res.is_relative_to(dst_res):
        raise SyncError(
            "Refusing sync: --target must not equal, lie inside, or contain --source"
        )

    for req_file in DIFF_PROTECTED_RELS:
        safe_path = _ensure_safe_target_path(dst_res, req_file, expect_dir=False)
        if not safe_path.is_file():
            raise SyncError(
                f"Target missing protected baseline file required for diff preservation: {req_file}"
            )
    return src_res, dst_res


def _is_excluded_rel(rel_posix: str) -> bool:
    parts = rel_posix.split("/")
    if any(p in EXCLUDED_TOP_DIRS for p in parts):
        return True
    if len(parts) == 1 and parts[0] in EXCLUDED_ROOT_FILES:
        return True
    if rel_posix == EXCLUDED_TEST_REL:
        return True
    if rel_posix.endswith((".pyc", ".pyo")):
        return True
    return False


def _collect_shared_files(source: pathlib.Path) -> list[pathlib.Path]:
    selected: list[pathlib.Path] = []

    refs_dir = source / "references"
    if refs_dir.is_dir():
        for p in sorted(refs_dir.rglob("*.md")):
            if p.is_symlink() or not p.is_file():
                continue
            rel = p.relative_to(source).as_posix()
            if rel == "references/channel-mcp.md" or _is_excluded_rel(rel):
                continue
            selected.append(p)

    scripts_dir = source / "scripts"
    if scripts_dir.is_dir():
        for p in sorted(scripts_dir.rglob("*.py")):
            if p.is_symlink() or not p.is_file():
                continue
            rel = p.relative_to(source).as_posix()
            if _is_excluded_rel(rel):
                continue
            selected.append(p)

    tests_dir = source / "tests"
    if tests_dir.is_dir():
        for p in sorted(tests_dir.rglob("*")):
            if p.is_symlink() or not p.is_file():
                continue
            rel = p.relative_to(source).as_posix()
            if _is_excluded_rel(rel):
                continue
            selected.append(p)

    return selected


def _collect_restricted_orphans(source: pathlib.Path, target: pathlib.Path) -> list[pathlib.Path]:
    scripts_dir = target / "scripts"
    try:
        os.lstat(str(scripts_dir))
    except FileNotFoundError:
        return []
    _ensure_safe_target_path(target, "scripts", expect_dir=True)

    target_sub = target / "scripts" / "_audit_state"
    try:
        os.lstat(str(target_sub))
    except FileNotFoundError:
        return []
    _ensure_safe_target_path(target, "scripts/_audit_state", expect_dir=True)

    orphans: list[pathlib.Path] = []
    for dirpath, dirnames, filenames in os.walk(str(target_sub), topdown=True, followlinks=False):
        cur = pathlib.Path(dirpath)
        kept_dirs: list[str] = []
        for dname in sorted(dirnames):
            child_dir = cur / dname
            rel_dir = child_dir.relative_to(target).as_posix()
            if _is_excluded_rel(rel_dir):
                continue
            _ensure_safe_target_path(target, rel_dir, expect_dir=True)
            kept_dirs.append(dname)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            if not fname.endswith(".py"):
                continue
            fpath = cur / fname
            rel_file = fpath.relative_to(target).as_posix()
            if _is_excluded_rel(rel_file):
                continue
            _ensure_safe_target_path(target, rel_file, expect_dir=False)
            if not (source / rel_file).is_file():
                orphans.append(fpath)
    return sorted(orphans)


def _extract_target_diffs(target: pathlib.Path) -> tuple[str, str, list[DiffRecord]]:
    dst_skill_path = _ensure_safe_target_path(target, "SKILL.md", expect_dir=False)
    dst_ch_path = _ensure_safe_target_path(target, "references/channel-mcp.md", expect_dir=False)
    dst_skill = _read_strict_utf8_lf(dst_skill_path, "target SKILL.md")
    dst_ch = _read_strict_utf8_lf(dst_ch_path, "target references/channel-mcp.md")
    stripped_skill, diff1 = extract_and_strip_skill_md(dst_skill, "target SKILL.md")
    stripped_ch, ch_diffs = extract_and_strip_channel_mcp(dst_ch, "target references/channel-mcp.md")
    return stripped_skill, stripped_ch, [diff1, *ch_diffs]


def _run_sync(
    source: pathlib.Path,
    target: pathlib.Path,
    *,
    apply_changes: bool,
    transaction: Optional[_SyncTransaction] = None,
) -> dict[str, Any]:
    created: list[str] = []
    updated: list[str] = []
    skipped_unchanged: list[str] = []
    deleted_orphans: list[str] = []
    write_plan: list[tuple[pathlib.Path, str, str]] = []

    # 1. Diff-protected docs (safe-path check, extract pre-write SHA-256 fingerprints, render if changed)
    src_skill = _read_strict_utf8_lf(source / "SKILL.md", "source SKILL.md")
    src_ch = _read_strict_utf8_lf(
        source / "references" / "channel-mcp.md", "source references/channel-mcp.md"
    )
    stripped_skill, stripped_ch, all_diffs = _extract_target_diffs(target)
    diff1 = all_diffs[0]
    ch_diffs = all_diffs[1:]
    pre_diff_hashes = {d.key: d.sha256 for d in all_diffs}
    if tuple(d.key for d in all_diffs) != EXPECTED_DIFF_KEYS:
        raise SyncError(f"Unexpected local diff key set: {[d.key for d in all_diffs]}")

    if stripped_skill == src_skill:
        skipped_unchanged.append("SKILL.md")
    else:
        rendered_skill = apply_skill_md_diff(src_skill, diff1)
        write_plan.append((target / "SKILL.md", rendered_skill, "SKILL.md"))
        updated.append("SKILL.md")

    if stripped_ch == src_ch:
        skipped_unchanged.append("references/channel-mcp.md")
    else:
        rendered_ch = apply_channel_mcp_diffs(src_ch, ch_diffs)
        write_plan.append(
            (target / "references" / "channel-mcp.md", rendered_ch, "references/channel-mcp.md")
        )
        updated.append("references/channel-mcp.md")

    # 2. Whitelisted shared files (validate every target path & ancestor against symlinks/junctions)
    for src_path in _collect_shared_files(source):
        rel = src_path.relative_to(source).as_posix()
        src_text = _read_strict_utf8_lf(src_path, f"source {rel}")
        dst_path = _ensure_safe_target_path(target, rel, expect_dir=False)
        if dst_path.is_file():
            dst_raw = dst_path.read_bytes()
            if dst_raw == src_text.encode("utf-8"):
                skipped_unchanged.append(rel)
            else:
                write_plan.append((dst_path, src_text, rel))
                updated.append(rel)
        else:
            write_plan.append((dst_path, src_text, rel))
            created.append(rel)

    # 3. Restricted orphan cleanup (only scripts/_audit_state/**/*.py, with symlink/junction rejection)
    orphan_paths = _collect_restricted_orphans(source, target)
    for op in orphan_paths:
        deleted_orphans.append(op.relative_to(target).as_posix())

    if apply_changes:
        owned_txn = transaction is None
        txn = transaction if transaction is not None else _SyncTransaction(target)
        try:
            for _dst_path, content, rel in write_plan:
                txn.write_utf8_lf(rel, content)
            for rel_orphan in deleted_orphans:
                txn.delete_orphan(rel_orphan)

            # Post-write hard verification of the 4 local-only diff SHA-256 fingerprints
            post_skill_stripped, post_ch_stripped, post_diffs = _extract_target_diffs(target)
            post_diff_hashes = {d.key: d.sha256 for d in post_diffs}
            fp_errors = _verify_diff_fingerprints(pre_diff_hashes, post_diff_hashes, "post-apply")
            if post_skill_stripped != src_skill:
                fp_errors.append("[post-apply] SKILL.md stripped body drifted from source")
            if post_ch_stripped != src_ch:
                fp_errors.append(
                    "[post-apply] references/channel-mcp.md stripped body drifted from source"
                )
            if fp_errors:
                raise SyncError("; ".join(fp_errors))
        except BaseException:
            if owned_txn:
                txn.rollback()
            raise

    return {
        "mode": "apply" if apply_changes else "dry-run",
        "applied": apply_changes,
        "created": created,
        "updated": updated,
        "skipped_unchanged": skipped_unchanged,
        "deleted_orphans": deleted_orphans,
        "diffs": [
            {"key": d.key, "file": d.file, "sha256": d.sha256} for d in all_diffs
        ],
    }


def _is_allowed_symlink_permission_skip(method_name: str, qualname: str, reason: str) -> bool:
    return (
        method_name == "test_external_symlink_skipped_and_unread"
        and bool(ALLOWED_SYMLINK_SKIP_CASE_RE.match(qualname.strip()))
        and "symlink not permitted on this platform" in reason.lower()
    )


def _run_unittest(
    repo: pathlib.Path,
    *,
    require_zero_skipped: bool,
    allow_symlink_permission_skip: bool = False,
) -> dict[str, Any]:
    tests_dir = repo / "tests"
    if not tests_dir.is_dir():
        return {"ok": False, "error": "missing tests/ directory"}
    cmd = [
        sys.executable,
        "-B",
        "-m",
        "unittest",
        "discover",
        "-v",
        "-s",
        "tests",
        "-p",
        "test_*.py",
    ]
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(repo),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=120,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"ok": False, "error": f"unittest execution error: {exc}"}

    combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
    ran_m = UNITTEST_RAN_RE.search(combined)
    ran_count = int(ran_m.group(1)) if ran_m else 0
    skip_m = UNITTEST_SKIPPED_RE.search(combined)
    skipped_count = int(skip_m.group(1)) if skip_m else 0
    has_skipped = skipped_count > 0

    allowed_symlink_skips = 0
    disallowed_skips: list[str] = []
    for m in UNITTEST_VERBOSE_SKIP_RE.finditer(combined):
        method_name, qualname, reason = m.group(1), m.group(2), m.group("reason")
        if _is_allowed_symlink_permission_skip(method_name, qualname, reason):
            allowed_symlink_skips += 1
        else:
            disallowed_skips.append(f"{qualname}: {reason}")
    unaccounted_skips = max(0, skipped_count - (allowed_symlink_skips + len(disallowed_skips)))
    disallowed_skip_count = len(disallowed_skips) + unaccounted_skips

    if not require_zero_skipped:
        skip_ok = True
    elif allow_symlink_permission_skip:
        skip_ok = (disallowed_skip_count == 0) and (
            (not has_skipped) or (allowed_symlink_skips == skipped_count)
        )
    else:
        skip_ok = not has_skipped

    ok = (
        proc.returncode == 0
        and ran_count > 0
        and "FAILED" not in combined
        and skip_ok
    )
    res: dict[str, Any] = {
        "ok": ok,
        "returncode": proc.returncode,
        "ran": ran_count,
        "has_skipped": has_skipped,
        "skipped_count": skipped_count,
        "allowed_symlink_skips": allowed_symlink_skips,
        "disallowed_skip_count": disallowed_skip_count,
    }
    if not ok:
        tail = "\n".join(combined.strip().splitlines()[-12:])
        res["tail"] = tail
    return res


def _run_sanitize_gate(repo: pathlib.Path, *, is_source: bool) -> dict[str, Any]:
    gate = repo / "scripts" / "sanitize_gate.py"
    if not gate.is_file():
        return {"ok": False, "error": "missing scripts/sanitize_gate.py"}
    targets = ["SKILL.md"]
    if is_source and (repo / "README.md").is_file():
        targets.append("README.md")
    targets.extend(["references", "scripts"])
    if is_source and (repo / "tools").is_dir():
        targets.append("tools")

    cmd = [sys.executable, "-B", str(gate), "--block-user-paths", *targets]
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(repo),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"ok": False, "error": f"sanitize_gate error: {exc}"}

    combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
    m = SANITIZE_SUMMARY_RE.search(combined)
    findings = int(m.group(3)) if m else -1
    io_errors = int(m.group(4)) if m else -1
    files = int(m.group(1)) if m else 0
    ok = proc.returncode == 0 and findings == 0 and io_errors == 0 and files > 0
    res: dict[str, Any] = {
        "ok": ok,
        "returncode": proc.returncode,
        "files": files,
        "findings": findings,
        "io_errors": io_errors,
    }
    if not ok:
        res["output"] = combined.strip()[-800:]
    return res


def _check_encoding_and_zero_cache(repo: pathlib.Path, label: str) -> dict[str, Any]:
    encoding_issues: list[str] = []
    cache_hits: list[str] = []
    checked_files = 0

    for dirpath, dirnames, filenames in os.walk(str(repo), topdown=True, followlinks=False):
        cur = pathlib.Path(dirpath)
        kept: list[str] = []
        for dname in sorted(dirnames):
            if dname == ".git":
                continue
            if dname == "__pycache__":
                rel = (cur / dname).relative_to(repo).as_posix()
                cache_hits.append(f"{label}:{rel}/")
                continue
            kept.append(dname)
        dirnames[:] = kept

        for fname in sorted(filenames):
            fpath = cur / fname
            if fpath.is_symlink():
                continue
            rel = fpath.relative_to(repo).as_posix()
            if fname.endswith((".pyc", ".pyo")):
                cache_hits.append(f"{label}:{rel}")
                continue
            checked_files += 1
            try:
                _read_strict_utf8_lf(fpath, f"{label}:{rel}")
            except SyncError as exc:
                encoding_issues.append(str(exc))

    return {
        "ok": not encoding_issues and not cache_hits,
        "checked_files": checked_files,
        "encoding_issues": encoding_issues,
        "cache_hits": cache_hits,
    }


def _check_parity_and_diffs(
    source: pathlib.Path,
    target: pathlib.Path,
    *,
    expected_diff_hashes: Optional[dict[str, str]] = None,
) -> dict[str, Any]:
    errors: list[str] = []
    diff_records: list[dict[str, str]] = []
    actual_diff_hashes: dict[str, str] = {}

    try:
        src_skill = _read_strict_utf8_lf(source / "SKILL.md", "source SKILL.md")
        dst_skill_path = _ensure_safe_target_path(target, "SKILL.md", expect_dir=False)
        dst_skill = _read_strict_utf8_lf(dst_skill_path, "target SKILL.md")
        stripped_skill, diff1 = extract_and_strip_skill_md(dst_skill, "target SKILL.md")
        diff_records.append({"key": diff1.key, "file": diff1.file, "sha256": diff1.sha256})
        actual_diff_hashes[diff1.key] = diff1.sha256
        if stripped_skill != src_skill:
            errors.append("SKILL.md stripped body does not match source")
    except SyncError as exc:
        errors.append(str(exc))

    try:
        src_ch = _read_strict_utf8_lf(
            source / "references" / "channel-mcp.md", "source references/channel-mcp.md"
        )
        dst_ch_path = _ensure_safe_target_path(target, "references/channel-mcp.md", expect_dir=False)
        dst_ch = _read_strict_utf8_lf(dst_ch_path, "target references/channel-mcp.md")
        stripped_ch, ch_diffs = extract_and_strip_channel_mcp(
            dst_ch, "target references/channel-mcp.md"
        )
        for d in ch_diffs:
            diff_records.append({"key": d.key, "file": d.file, "sha256": d.sha256})
            actual_diff_hashes[d.key] = d.sha256
        if stripped_ch != src_ch:
            errors.append("references/channel-mcp.md stripped body does not match source")
    except SyncError as exc:
        errors.append(str(exc))

    if expected_diff_hashes is not None:
        errors.extend(
            _verify_diff_fingerprints(expected_diff_hashes, actual_diff_hashes, "verify")
        )

    checked_shared = 0
    for src_path in _collect_shared_files(source):
        rel = src_path.relative_to(source).as_posix()
        try:
            dst_path = _ensure_safe_target_path(target, rel, expect_dir=False)
        except SyncError as exc:
            errors.append(str(exc))
            continue
        if not dst_path.is_file():
            errors.append(f"Target missing shared file: {rel}")
            continue
        if dst_path.read_bytes() != src_path.read_bytes():
            errors.append(f"Byte mismatch on shared file: {rel}")
            continue
        checked_shared += 1

    try:
        orphans = [
            op.relative_to(target).as_posix()
            for op in _collect_restricted_orphans(source, target)
        ]
        if orphans:
            errors.append(f"Target has leftover scripts/_audit_state orphans: {orphans}")
    except SyncError as exc:
        errors.append(str(exc))

    if (target / "tools").exists():
        errors.append("Target must not contain tools/")
    if (target / EXCLUDED_TEST_REL).exists():
        errors.append(f"Target must not contain {EXCLUDED_TEST_REL}")

    return {
        "ok": not errors,
        "checked_shared_files": checked_shared,
        "diffs": diff_records,
        "errors": errors,
    }


def _run_verify(
    source: pathlib.Path,
    target: pathlib.Path,
    *,
    expected_diff_hashes: Optional[dict[str, str]] = None,
) -> dict[str, Any]:
    src_ut = _run_unittest(
        source, require_zero_skipped=True, allow_symlink_permission_skip=True
    )
    dst_ut = _run_unittest(
        target, require_zero_skipped=True, allow_symlink_permission_skip=True
    )
    both_have_sg_test = (
        (source / "tests" / "test_sanitize_gate.py").is_file()
        and (target / "tests" / "test_sanitize_gate.py").is_file()
    )
    skip_policy_consistent = (
        (not both_have_sg_test)
        or (src_ut.get("allowed_symlink_skips", 0) == dst_ut.get("allowed_symlink_skips", 0))
    )
    src_sg = _run_sanitize_gate(source, is_source=True)
    dst_sg = _run_sanitize_gate(target, is_source=False)
    src_enc = _check_encoding_and_zero_cache(source, "source")
    dst_enc = _check_encoding_and_zero_cache(target, "target")
    parity = _check_parity_and_diffs(
        source, target, expected_diff_hashes=expected_diff_hashes
    )

    all_ok = skip_policy_consistent and all(
        item["ok"]
        for item in (src_ut, dst_ut, src_sg, dst_sg, src_enc, dst_enc, parity)
    )
    return {
        "ok": all_ok,
        "skip_policy_consistent": skip_policy_consistent,
        "source_unittest": src_ut,
        "target_unittest": dst_ut,
        "source_sanitize": src_sg,
        "target_sanitize": dst_sg,
        "encoding_and_cache": {
            "ok": src_enc["ok"] and dst_enc["ok"],
            "source": src_enc,
            "target": dst_enc,
        },
        "parity_and_diffs": parity,
    }


def _build_parser() -> argparse.ArgumentParser:
    default_source = pathlib.Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(
        description="Diff-preserving sync and dual-repo verification for red-blue-audit."
    )
    parser.add_argument(
        "--source",
        default=str(default_source),
        help="Source repository root (default: parent of tools/).",
    )
    parser.add_argument(
        "--target",
        required=True,
        help="Target global skill copy root (must not be inside or equal to --source).",
    )
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview sync actions without modifying target files (default when --verify is not sole flag).",
    )
    mode_group.add_argument(
        "--apply",
        action="store_true",
        help="Apply sync changes atomically to --target.",
    )
    parser.add_argument(
        "--verify",
        action="store_true",
        help="Run dual-repo verification suite (standalone or chained after --apply/--dry-run).",
    )
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass

    parser = _build_parser()
    args = parser.parse_args(argv)

    source = pathlib.Path(args.source)
    target = pathlib.Path(args.target)

    try:
        src_res, dst_res = _validate_roots(source, target)
    except SyncError as exc:
        print(json.dumps({"status": "error", "error": str(exc)}, ensure_ascii=False, indent=2))
        return 1

    verify_only = args.verify and not args.apply and not args.dry_run
    result: dict[str, Any] = {"status": "ok"}
    txn: Optional[_SyncTransaction] = _SyncTransaction(dst_res) if args.apply else None
    pre_diff_hashes: Optional[dict[str, str]] = None

    try:
        if not verify_only:
            sync_report = _run_sync(
                src_res,
                dst_res,
                apply_changes=bool(args.apply),
                transaction=txn,
            )
            result["sync"] = sync_report
            pre_diff_hashes = {d["key"]: d["sha256"] for d in sync_report["diffs"]}
        if args.verify:
            verify_report = _run_verify(
                src_res,
                dst_res,
                expected_diff_hashes=pre_diff_hashes,
            )
            result["verify"] = verify_report
            if not verify_report["ok"]:
                result["status"] = "fail"
                if txn is not None:
                    rb_errors = txn.rollback()
                    result["rolled_back"] = True
                    if rb_errors:
                        result["rollback_errors"] = rb_errors
                print(json.dumps(result, ensure_ascii=False, indent=2))
                return 1
    except Exception as exc:  # noqa: BLE001
        result["status"] = "error"
        result["error"] = str(exc)
        if txn is not None:
            rb_errors = txn.rollback()
            result["rolled_back"] = True
            if rb_errors:
                result["rollback_errors"] = rb_errors
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 1
    except BaseException:
        if txn is not None:
            txn.rollback()
        raise

    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

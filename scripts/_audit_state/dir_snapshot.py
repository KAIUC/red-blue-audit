"""Pure-leaf single-pass directory snapshot for exchange directories."""

from __future__ import annotations

from dataclasses import dataclass
import os
import pathlib
from typing import Optional


@dataclass(frozen=True)
class DirEntryMeta:
    """Cached metadata for one directory entry captured in a single scandir pass."""

    name: str
    path: pathlib.Path
    is_file: bool
    is_dir: bool
    is_symlink: bool
    size: Optional[int]


@dataclass(frozen=True)
class DirSnapshot:
    """Immutable single-pass snapshot of a directory's immediate entries."""

    root: pathlib.Path
    is_dir: bool
    entries: tuple[DirEntryMeta, ...]
    by_name: dict[str, DirEntryMeta]
    by_norm_name: dict[str, DirEntryMeta]
    error: Optional[str] = None

    def entries_by_lower_name(self) -> tuple[DirEntryMeta, ...]:
        return tuple(sorted(self.entries, key=lambda e: e.name.lower()))

    def get(self, name: str) -> Optional[DirEntryMeta]:
        hit = self.by_name.get(name)
        if hit is not None:
            return hit
        return self.by_norm_name.get(os.path.normcase(name))

    def has_file(self, name: str) -> bool:
        ent = self.get(name)
        return bool(ent is not None and ent.is_file)

    def exists_or_symlink(self, name: str) -> bool:
        return self.get(name) is not None


def build_dir_snapshot(directory: pathlib.Path) -> DirSnapshot:
    """Enumerate ``directory`` once via os.scandir and cache entry metadata."""
    if not directory.is_dir():
        return DirSnapshot(
            root=directory,
            is_dir=False,
            entries=(),
            by_name={},
            by_norm_name={},
            error=None,
        )

    collected: list[DirEntryMeta] = []
    try:
        with os.scandir(directory) as it:
            for de in it:
                name = de.name
                entry_path = directory / name
                try:
                    is_sym = de.is_symlink()
                except OSError:
                    is_sym = False
                try:
                    is_f = de.is_file(follow_symlinks=True)
                except OSError:
                    is_f = False
                try:
                    is_d = de.is_dir(follow_symlinks=True)
                except OSError:
                    is_d = False
                size: Optional[int] = None
                if is_f and not is_sym:
                    try:
                        size = int(de.stat(follow_symlinks=False).st_size)
                    except OSError:
                        size = None
                collected.append(
                    DirEntryMeta(
                        name=name,
                        path=entry_path,
                        is_file=is_f,
                        is_dir=is_d,
                        is_symlink=is_sym,
                        size=size,
                    )
                )
    except OSError as exc:
        return DirSnapshot(
            root=directory,
            is_dir=True,
            entries=(),
            by_name={},
            by_norm_name={},
            error=exc.__class__.__name__,
        )

    collected.sort(key=lambda e: e.name)
    entries = tuple(collected)
    by_name = {e.name: e for e in entries}
    by_norm_name = {os.path.normcase(e.name): e for e in entries}
    return DirSnapshot(
        root=directory,
        is_dir=True,
        entries=entries,
        by_name=by_name,
        by_norm_name=by_norm_name,
        error=None,
    )

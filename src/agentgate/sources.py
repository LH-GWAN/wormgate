from __future__ import annotations

import os
from pathlib import Path
from typing import Protocol

from .git import _SHALLOW_HINT, GitError, check_ref, git, is_repo


class FileSource(Protocol):
    name: str

    def paths(self) -> list[str]: ...
    def read(self, path: str) -> bytes: ...
    def is_symlink(self, path: str) -> bool: ...


_PRUNE = {"node_modules", ".git"}


def _pruned(path: str) -> bool:
    return any(c.lower() in _PRUNE for c in path.split("/"))


def _text(b: bytes) -> str:
    return b.decode("utf-8", errors="surrogateescape")


class WorktreeSource:
    def __init__(self, root: Path):
        self.root = Path(root)
        self.name = "worktree"

    def _abs(self, path: str) -> str:
        return os.path.join(str(self.root), *path.split("/"))

    def paths(self) -> list[str]:
        if is_repo(self.root):
            out = git(self.root, "ls-files", "-co", "--exclude-standard", "-z")
            cand = [_text(p) for p in out.split(b"\0") if p and not _pruned(_text(p))]
            return sorted({p for p in cand if os.path.lexists(self._abs(p))})
        res: list[str] = []
        for dirpath, dirnames, filenames in os.walk(self.root, followlinks=False):
            dirnames[:] = [d for d in dirnames if d.lower() not in _PRUNE]
            rel_dir = os.path.relpath(dirpath, self.root)
            prefix = "" if rel_dir == "." else rel_dir.replace(os.sep, "/") + "/"
            for d in list(dirnames):
                if os.path.islink(os.path.join(dirpath, d)):
                    res.append(prefix + d)
                    dirnames.remove(d)
            for f in filenames:
                res.append(prefix + f)
        return sorted(res)

    def is_symlink(self, path: str) -> bool:
        return os.path.islink(self._abs(path))

    def is_gitlink(self, path: str) -> bool:
        # git ls-files lists a submodule (or embedded repository) as a directory entry
        p = self._abs(path)
        return os.path.isdir(p) and not os.path.islink(p)

    def read(self, path: str) -> bytes:
        if self.is_symlink(path):
            return b""
        with open(self._abs(path), "rb") as fh:
            return fh.read()


class _GitTreeSource:
    name: str

    def __init__(self, repo: Path):
        self.repo = Path(repo)
        self._modes: dict[str, str] | None = None

    def _list(self) -> dict[str, str]:
        raise NotImplementedError

    def _show_spec(self, path: str) -> str:
        raise NotImplementedError

    def _mode_map(self) -> dict[str, str]:
        if self._modes is None:
            self._modes = self._list()
        return self._modes

    def paths(self) -> list[str]:
        return list(self._mode_map())

    def is_symlink(self, path: str) -> bool:
        return self._mode_map().get(path) == "120000"

    def is_gitlink(self, path: str) -> bool:
        return self._mode_map().get(path) == "160000"

    def read(self, path: str) -> bytes:
        if self.is_symlink(path):
            return b""
        return git(self.repo, "show", "--no-textconv", "--end-of-options", self._show_spec(path))


class GitRefSource(_GitTreeSource):
    def __init__(self, repo: Path, ref: str):
        super().__init__(repo)
        self.ref = ref
        self.name = ref

    def _list(self) -> dict[str, str]:
        check_ref(self.ref)
        try:
            out = git(self.repo, "ls-tree", "-r", "-z", "--end-of-options", self.ref)
        except GitError:
            raise GitError(f"unknown revision {self.ref!r} {_SHALLOW_HINT}") from None
        modes: dict[str, str] = {}
        for rec in out.split(b"\0"):
            if not rec:
                continue
            meta, _, path = rec.partition(b"\t")
            modes[_text(path)] = meta.split(b" ", 1)[0].decode("ascii", "replace")
        return modes

    def _show_spec(self, path: str) -> str:
        return f"{self.ref}:./{path}"


class IndexSource(_GitTreeSource):
    def __init__(self, repo: Path):
        super().__init__(repo)
        self.name = "index"

    def _list(self) -> dict[str, str]:
        out = git(self.repo, "ls-files", "-s", "-z")
        modes: dict[str, str] = {}
        for rec in out.split(b"\0"):
            if not rec:
                continue
            meta, _, path = rec.partition(b"\t")
            fields = meta.split(b" ")
            if len(fields) >= 3 and fields[2] != b"0":
                # unmerged entry: keep first seen
                modes.setdefault(_text(path), fields[0].decode("ascii", "replace"))
                continue
            modes[_text(path)] = fields[0].decode("ascii", "replace")
        return modes

    def _show_spec(self, path: str) -> str:
        return f":./{path}"

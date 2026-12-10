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
    # optional (looked up with getattr): link text of a symlink, None if not a symlink
    # def readlink(self, path: str) -> str | None: ...


_PRUNE = {"node_modules", ".git"}
# a link text longer than any real path is never read (git lets a mode-120000 blob hold anything)
LINK_TEXT_MAX = 4096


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

    def readlink(self, path: str) -> str | None:
        p = self._abs(path)
        if not os.path.islink(p):
            return None
        try:
            text = os.readlink(p)
        except OSError:
            return None
        # Windows stores the separators of a link it created as backslashes; git stores "/"
        if os.sep != "/":
            text = text.replace(os.sep, "/")
        return text

    def read(self, path: str) -> bytes:
        if self.is_symlink(path):
            return b""
        # never read through a symlinked parent directory (it may point outside the repository)
        parts = path.split("/")
        for i in range(1, len(parts)):
            if os.path.islink(os.path.join(str(self.root), *parts[:i])):
                raise OSError(f"{'/'.join(parts[:i])} is a symlink; not following it")
        with open(self._abs(path), "rb") as fh:
            return fh.read()


class _GitTreeSource:
    name: str

    def __init__(self, repo: Path):
        self.repo = Path(repo)
        self._modes: dict[str, str] | None = None
        self._oids: dict[str, str] = {}
        self._links: dict[str, str] | None = None
        self._blobs: dict[str, bytes] = {}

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

    def _show(self, path: str) -> bytes:
        return git(self.repo, "show", "--no-textconv", "--end-of-options", self._show_spec(path))

    def _cat_blobs(self, oids: list[str], max_size: int) -> dict[str, bytes]:
        """Blobs of at most max_size bytes, read with two git calls in total. Others are left out."""
        if not oids:
            return {}
        try:
            check = git(self.repo, "cat-file", "--batch-check", input="".join(o + "\n" for o in oids).encode())
            small = []
            for line in check.decode("ascii", "replace").splitlines():
                f = line.split()
                if len(f) == 3 and f[1] == "blob" and f[2].isdigit() and int(f[2]) <= max_size:
                    small.append(f[0])
            if not small:
                return {}
            out = git(self.repo, "cat-file", "--batch", input="".join(o + "\n" for o in small).encode())
            blobs: dict[str, bytes] = {}
            i = 0
            while i < len(out):
                nl = out.index(b"\n", i)
                f = out[i:nl].split()
                size = int(f[2])
                blobs[f[0].decode("ascii")] = out[nl + 1:nl + 1 + size]
                i = nl + 1 + size + 1
            return blobs
        except (GitError, ValueError, IndexError):
            return {}  # fall back to one read per file

    def _link_texts(self) -> dict[str, str]:
        """Every link text of the tree, read in one batch (not one git call per link)."""
        if self._links is None:
            modes = self._mode_map()
            want = {p: o for p, o in self._oids.items() if modes.get(p) == "120000"}
            blobs = self._cat_blobs(sorted(set(want.values())), LINK_TEXT_MAX)
            self._links = {p: _text(blobs[o]) for p, o in want.items() if o in blobs}
        return self._links

    def readlink(self, path: str) -> str | None:
        """Link text of a mode-120000 entry (the blob content); None if absent or oversized."""
        if not self.is_symlink(path):
            return None
        return self._link_texts().get(path)

    def prefetch(self, paths: list[str], max_size: int) -> None:
        """Read the regular files among paths in one batch; read() then serves them from memory."""
        modes = self._mode_map()
        want = {p: self._oids[p] for p in paths
                if p in self._oids and modes.get(p) in ("100644", "100755") and p not in self._blobs}
        blobs = self._cat_blobs(sorted(set(want.values())), max_size)
        self._blobs.update((p, blobs[o]) for p, o in want.items() if o in blobs)

    def read(self, path: str) -> bytes:
        if self.is_symlink(path):
            return b""
        if path in self._blobs:
            return self._blobs[path]
        return self._show(path)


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
            fields = meta.split(b" ")  # mode type oid
            modes[_text(path)] = fields[0].decode("ascii", "replace")
            if len(fields) >= 3:
                self._oids[_text(path)] = fields[2].decode("ascii", "replace")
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
                if _text(path) not in modes:
                    modes[_text(path)] = fields[0].decode("ascii", "replace")
                    self._oids[_text(path)] = fields[1].decode("ascii", "replace")
                continue
            modes[_text(path)] = fields[0].decode("ascii", "replace")
            if len(fields) >= 2:
                self._oids[_text(path)] = fields[1].decode("ascii", "replace")
        return modes

    def _show_spec(self, path: str) -> str:
        return f":./{path}"

from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass
from pathlib import Path


class GitError(Exception):
    pass


def _run(repo: Path, *args: str) -> bytes:
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    cmd = ["git", "-c", "core.fsmonitor=false", "--no-optional-locks", "-C", str(repo), *args]
    try:
        r = subprocess.run(cmd, capture_output=True, env=env, shell=False)
    except OSError as e:
        raise GitError(f"git {args[0] if args else ''} failed: {e}") from e
    if r.returncode != 0:
        msg = ""
        for line in r.stderr.decode("utf-8", errors="replace").splitlines():
            if line.strip():
                msg = line.strip()
                break
        raise GitError(msg or f"git {args[0] if args else ''} failed")
    return r.stdout


def git(repo: Path, *args: str) -> bytes:
    return _run(repo, *args)


def _text(b: bytes) -> str:
    return b.decode("utf-8", errors="surrogateescape")


def is_repo(path: Path) -> bool:
    try:
        return git(path, "rev-parse", "--is-inside-work-tree").strip() == b"true"
    except (GitError, OSError):
        return False


def resolve(repo: Path, ref: str) -> str:
    return _text(git(repo, "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}")).strip()


def merge_base(repo: Path, a: str, b: str) -> str:
    return _text(git(repo, "merge-base", a, b)).strip()


def list_refs(repo: Path) -> list[str]:
    out = git(repo, "for-each-ref", "--format=%(refname)", "refs/heads", "refs/remotes", "refs/tags")
    refs = [ln for ln in _text(out).splitlines() if ln]
    return [r for r in refs if r.rsplit("/", 1)[-1] != "HEAD"]


def default_ref(repo: Path) -> str:
    try:
        name = _text(git(repo, "symbolic-ref", "-q", "refs/remotes/origin/HEAD")).strip()
    except GitError:
        return "HEAD"
    return name or "HEAD"


@dataclass
class CommitInfo:
    sha: str
    author_email: str
    subject: str
    paths: list[str]


def commit_log(repo: Path) -> list[CommitInfo]:
    out = _text(git(repo, "log", "--all", "--name-only", "--format=%x1e%H%x00%ae%x00%s"))
    commits: list[CommitInfo] = []
    for rec in out.split("\x1e"):
        if not rec.strip():
            continue
        head, _, rest = rec.partition("\n")
        parts = head.split("\x00", 2)
        if len(parts) < 3:
            continue
        paths = [ln for ln in rest.split("\n") if ln]
        commits.append(CommitInfo(parts[0], parts[1], parts[2], paths))
    return commits

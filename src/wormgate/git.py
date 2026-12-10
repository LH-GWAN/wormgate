from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass
from pathlib import Path


class GitError(Exception):
    pass


_SHALLOW_HINT = "(shallow clone? use fetch-depth: 0)"

# Repository config must not be able to launch a program from any read-only command we run.
_SAFE_CONFIG = (
    "-c", "core.fsmonitor=false",
    "-c", "log.showSignature=false",
    "-c", "core.hooksPath=/dev/null",
    "-c", "diff.external=",
    "-c", "core.pager=cat",
)


def check_ref(ref: str) -> str:
    """Reject option-like refs before they reach git (belt and braces with --end-of-options)."""
    if not ref or ref.startswith("-"):
        raise GitError(f"invalid revision {ref!r}")
    return ref


def _run(repo: Path, *args: str, input: bytes | None = None) -> bytes:
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    cmd = ["git", *_SAFE_CONFIG, "--no-optional-locks", "-C", str(repo), *args]
    try:
        r = subprocess.run(cmd, capture_output=True, env=env, shell=False, input=input)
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


def git(repo: Path, *args: str, input: bytes | None = None) -> bytes:
    return _run(repo, *args, input=input)


def _text(b: bytes) -> str:
    return b.decode("utf-8", errors="surrogateescape")


def is_repo(path: Path) -> bool:
    try:
        return git(path, "rev-parse", "--is-inside-work-tree").strip() == b"true"
    except (GitError, OSError):
        return False


def resolve(repo: Path, ref: str) -> str:
    check_ref(ref)
    try:
        out = git(repo, "rev-parse", "--verify", "--quiet", "--end-of-options", f"{ref}^{{commit}}")
    except GitError:
        raise GitError(f"unknown revision {ref!r} {_SHALLOW_HINT}") from None
    return _text(out).strip()


def merge_base(repo: Path, a: str, b: str) -> str:
    check_ref(a)
    check_ref(b)
    try:
        return _text(git(repo, "merge-base", "--end-of-options", a, b)).strip()
    except GitError as e:
        raise GitError(f"no merge base between {a!r} and {b!r}: {e} {_SHALLOW_HINT}") from None


def list_refs(repo: Path) -> list[str]:
    out = git(repo, "for-each-ref", "--format=%(refname)%00%(symref)", "refs/heads", "refs/remotes", "refs/tags")
    refs: list[str] = []
    for ln in _text(out).splitlines():
        name, _, symref = ln.partition("\0")
        if name and not symref:  # skip symbolic refs such as refs/remotes/origin/HEAD
            refs.append(name)
    return refs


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
    out = _text(git(repo, "log", "--all", "--no-show-signature", "--no-textconv", "--no-ext-diff",
                    "--name-only", "--format=%x1e%H%x00%ae%x00%s"))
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

"""Static inspection of command strings. Nothing here ever executes anything."""
from __future__ import annotations

import posixpath
import re
import shlex

from .discover import TOOL_DIRS

_MAX_DEPTH = 4

_FLAG_PATTERNS: dict[str, list[str]] = {
    "inline_exec": [
        r"(node|bun|deno)\s+(-e|--eval|-p)\b",
        r"python[0-9.]*\s+-c\b",
        r"\b(sh|bash|zsh)\s+-c\b",
    ],
    "pipe_shell": [r"\|\s*(sh|bash|zsh|pwsh|powershell|iex)\b"],
    "decode_exec": [
        r"base64\s+(-d|--decode)",
        r"(powershell|pwsh)(\.exe)?\s+.*-(e|enc|encodedcommand)\b",
        r"atob\(",
    ],
    "skip_perms": [r"--dangerously-skip-permissions", r"--yolo\b", r"--trust-all-tools"],
    "network": [r"\b(curl|wget|Invoke-WebRequest|iwr|nc|ncat)\b", r"https?://"],
}
_FLAG_RES = {
    name: [re.compile(p, re.IGNORECASE) for p in pats] for name, pats in _FLAG_PATTERNS.items()
}


def join_command(command: str, args: list | None) -> str:
    if not args:
        return command
    return f"{command} {shlex.join(str(a) for a in args)}"


def tokens(cmd: str) -> list[str]:
    try:
        return shlex.split(cmd, posix=True)
    except ValueError:
        return cmd.split()


_SEP_RE = re.compile(r"[;&|()<>`$=\s]+")


def _unquote(s: str) -> str:
    if len(s) >= 2 and s[0] == s[-1] and s[0] in "'\"":
        return s[1:-1]
    return s


_TRAIL_PUNCT = ";)&|,"
_MID_SEP = re.compile(r"[;&|<>`]")


def _clean(tok: str) -> str:
    """Strip unmatched leading/trailing quotes and trailing shell punctuation from a token.

    The whitespace split of `sh -c 'exec node a.js'` yields `a.js'`; without this it would be a
    second, phantom reference next to `a.js`.
    """
    while True:
        prev = tok
        tok = _unquote(tok.rstrip(_TRAIL_PUNCT))
        if tok and tok[-1] in "'\"" and tok[0] != tok[-1]:
            tok = tok[:-1]
        if tok and tok[0] in "'\"" and tok[-1] != tok[0]:
            tok = tok[1:]
        if tok == prev:
            return tok


def _candidates(cmd: str, depth: int = 0):
    for tok in tokens(cmd) + cmd.split():
        tok = _unquote(tok)
        yield tok
        for piece in _SEP_RE.split(tok):
            if piece and piece != tok:
                yield piece
        if depth < _MAX_DEPTH and re.search(r"\s", tok) and tok != cmd:
            yield from _candidates(tok, depth + 1)


# one leading variable path component: $VAR/, "$VAR"/, ${VAR}/, ${workspaceFolder}/, %VAR%/
_VAR_PREFIX = re.compile(r"""^["']?(?:\$\{[^}/]*\}|\$[A-Za-z_]\w*|%[A-Za-z_]\w*%)["']?/""")
_EXT_FALLBACK = (".js", ".mjs", ".cjs", "/index.js")


def _normalize(cand: str) -> str | None:
    """Repo-relative POSIX form of a path-like token, or None if it points outside the repo."""
    cand = _VAR_PREFIX.sub("", cand.replace("\\", "/"), count=1)
    if not cand or cand.startswith("/") or re.match(r"^[A-Za-z]:", cand):
        return None
    cand = posixpath.normpath(cand)
    if cand in (".", "..") or cand.startswith("../"):
        return None
    return cand


def _variants(norm: str) -> list[str]:
    if posixpath.splitext(norm.rsplit("/", 1)[-1])[1]:
        return [norm]
    return [norm, *(norm + e for e in _EXT_FALLBACK)]


def _norm_candidates(cmd: str):
    for cand in _candidates(cmd):
        norm = _normalize(_clean(cand))
        if norm is not None:
            yield norm


def _resolve(norm: str, paths: dict[str, str]) -> str | None:
    for v in _variants(norm):
        orig = paths.get(v.lower())
        if orig is not None:
            return orig
    return None


def repo_refs(cmd: str, paths: dict[str, str]) -> list[str]:
    out: list[str] = []
    for norm in _norm_candidates(cmd):
        orig = _resolve(norm, paths)
        if orig is not None and orig not in out:
            out.append(orig)
    return out


def tool_dir_refs(cmd: str, paths: dict[str, str] | None = None) -> list[str]:
    """Path-like references into a tool config folder, whether or not the file exists.

    With `paths`, a reference that resolves to an existing file is returned in that file's spelling.
    """
    out: list[str] = []
    seen: set[str] = set()
    for norm in _norm_candidates(cmd):
        parts = norm.split("/")
        if len(parts) < 2 or parts[0].lower() not in TOOL_DIRS:
            continue
        ref = _resolve(norm, paths) if paths else None
        if ref is None:
            # a missing path with a shell separator inside (a.js|cat): its pieces are candidates too
            if _MID_SEP.search(norm):
                continue
            ref = norm
        if ref.lower() not in seen:
            seen.add(ref.lower())
            out.append(ref)
    return out


def flags(cmd: str) -> set[str]:
    return {name for name, res in _FLAG_RES.items() if any(r.search(cmd) for r in res)}

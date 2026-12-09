"""Static inspection of command strings. Nothing here ever executes anything."""
from __future__ import annotations

import re
import shlex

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


_SEP_RE = re.compile(r"[;&|()<>`$\s]+")


def _unquote(s: str) -> str:
    if len(s) >= 2 and s[0] == s[-1] and s[0] in "'\"":
        return s[1:-1]
    return s


def _candidates(cmd: str, depth: int = 0):
    for tok in tokens(cmd) + cmd.split():
        tok = _unquote(tok)
        yield tok
        for piece in _SEP_RE.split(tok):
            if piece and piece != tok:
                yield piece
        if depth < _MAX_DEPTH and re.search(r"\s", tok) and tok != cmd:
            yield from _candidates(tok, depth + 1)


def _normalize(cand: str) -> str:
    cand = re.sub(r"/{2,}", "/", cand.replace("\\", "/"))
    while cand.startswith("./"):
        cand = cand[2:]
    return cand


def repo_refs(cmd: str, paths: dict[str, str]) -> list[str]:
    out: list[str] = []
    for cand in _candidates(cmd):
        orig = paths.get(_normalize(cand).lower())
        if orig is not None and orig not in out:
            out.append(orig)
    return out


def flags(cmd: str) -> set[str]:
    return {name for name, res in _FLAG_RES.items() if any(r.search(cmd) for r in res)}

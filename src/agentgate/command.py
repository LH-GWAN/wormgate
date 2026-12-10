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
    # piped into a shell or interpreter (optionally by path: | /bin/sh), or bash <(curl ...)
    "pipe_shell": [
        r"\|\s*(\S*/)?(sh|bash|zsh|pwsh|powershell|iex|node|python3?|perl)\b",
        r"<\(\s*(curl|wget)\b",
    ],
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
    """(raw, cleaned) normalized forms of each candidate; either may be None (outside the repo).

    The raw form is tried first, so a file literally named `setup.mjs,` still resolves.
    """
    for cand in _candidates(cmd):
        raw, clean = _normalize(cand), _normalize(_clean(cand))
        if raw is not None or clean is not None:
            yield raw, clean


def _resolve_pair(raw: str | None, clean: str | None, paths: dict[str, str]) -> str | None:
    return (_resolve(raw, paths) if raw is not None else None) or (
        _resolve(clean, paths) if clean is not None else None)


def _resolve(norm: str, paths: dict[str, str]) -> str | None:
    for v in _variants(norm):
        orig = paths.get(v.lower())
        if orig is not None:
            return orig
    return None


def repo_refs(cmd: str, paths: dict[str, str]) -> list[str]:
    out: list[str] = []
    for raw, clean in _norm_candidates(cmd):
        orig = _resolve_pair(raw, clean, paths)
        if orig is not None and orig not in out:
            out.append(orig)
    return out


def tool_dir_refs(cmd: str, paths: dict[str, str] | None = None) -> list[str]:
    """Path-like references into a tool config folder, whether or not the file exists.

    With `paths`, a reference that resolves to an existing file is returned in that file's spelling.
    """
    out: list[str] = []
    seen: set[str] = set()
    for raw, clean in _norm_candidates(cmd):
        ref = _resolve_pair(raw, clean, paths) if paths else None
        if ref is None:
            # a missing path with a shell separator inside (a.js|cat): its pieces are candidates too
            if clean is None or _MID_SEP.search(clean):
                continue
            ref = clean
        parts = ref.split("/")
        if len(parts) < 2 or parts[0].lower() not in TOOL_DIRS:
            continue
        if ref.lower() not in seen:
            seen.add(ref.lower())
            out.append(ref)
    return out


def flags(cmd: str) -> set[str]:
    return {name for name, res in _FLAG_RES.items() if any(r.search(cmd) for r in res)}


def owner_dir(path: str) -> str:
    """Tool folder that owns a config file: the nearest tool-folder component of its path.

    A `.mcp.json` outside any tool folder is Claude Code's project MCP file (owner `.claude`).
    Returns "" when no owner applies, so every tool-folder reference counts as crossing.
    """
    parts = path.lower().split("/")
    for c in reversed(parts[:-1]):
        if c in TOOL_DIRS:
            return c
    return ".claude" if parts[-1] == ".mcp.json" else ""


def _top_tool(path: str) -> str:
    first = path.split("/", 1)[0].lower()
    return first if first in TOOL_DIRS else ""


def crossings(path: str, command: str, targets: tuple[str, ...] | list[str], paths: dict[str, str],
              real_paths: dict[str, str] | None = None) -> dict[str, str]:
    """Targets of a command (in config file `path`) that lie in another tool folder: lowercase -> spelling.

    Paths read through links are compared by their link (virtual) path and by their real path: the
    command crosses when the tool folders of target and owner, virtual or real, are not all one folder.
    """
    real = real_paths or {}
    rp = real.get(path.lower())
    owners = {x for x in (owner_dir(path), owner_dir(rp) if rp else "") if x}
    out: dict[str, str] = {}
    for t in [*targets, *tool_dir_refs(command, paths)]:
        rt = real.get(t.lower())
        folders = {x for x in (_top_tool(t), _top_tool(rt) if rt else "") if x}
        if folders and (not owners or len(owners | folders) > 1):
            out.setdefault(t.lower(), t)
    return out

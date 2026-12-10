"""Static inspection of command strings. Nothing here ever executes anything."""
from __future__ import annotations

import posixpath
import re
import shlex

from .discover import TOOL_DIRS

_MAX_DEPTH = 4

# `|` or `|&`, then optionally `sudo`/`env` with their options (`sudo -E`, `env -i`) and a path
# prefix (`/usr/bin/`), each bounded by the next whitespace, pipe or separator so a run of pipes
# cannot make the search quadratic
_PIPE = r"\|&?[ \t]*(?:(?:[^\s|;&]*/)?(?:sudo|env)(?:[ \t]+-[^\s|;&]*)*[ \t]+)?(?:[^\s|;&]*/)?"
# what may follow a shell / interpreter that reads the piped text: end, a separator, a redirection,
# or stdin named as a file (`| sh /dev/stdin`, `| bash >/dev/null 2>&1`)
_NO_PROGRAM = r"$|[\r\n;&|)<>]|\d+[<>]|/dev/(?:stdin|fd/0)\b"

_FLAG_PATTERNS: dict[str, list[str]] = {
    "inline_exec": [
        r"(node|bun|deno)\s+(-e|--eval|-p)\b",
        r"python[0-9.]*\s+-c\b",
        r"\b(sh|bash|zsh)\s+-c\b",
    ],
    # piped into a shell or interpreter, or bash <(curl ...). Linear: the optional `sudo`/`env` and
    # path prefixes stop at the next whitespace, pipe or separator.
    "pipe_shell": [
        # a shell reading stdin; not `| bash script.sh` (a script path follows); options may follow
        _PIPE + r"(?:sh|bash|zsh|dash|ksh|pwsh|powershell|iex)\b(?=[ \t]*(?:" + _NO_PROGRAM + r"|[-'\"]))",
        # an interpreter reading stdin: nothing, a lone `-`, a redirection or a separator follows
        # (`| python3 x.py`, `| python -m json.tool`, `| perl -pe ...` run a program, not the piped text)
        _PIPE + r"(?:node|python3?|perl|ruby)\b(?=[ \t]*(?:" + _NO_PROGRAM + r"|-(?:\s|$)))",
        r"<\(\s*(curl|wget)\b",
    ],
    "decode_exec": [
        r"base64\s+(-d|--decode)",
        r"atob\(",
    ],
    "skip_perms": [r"--dangerously-skip-permissions", r"--yolo\b", r"--trust-all-tools"],
    # a fetch tool or API; a bare URL (echo see https://...) is not network use
    "network": [
        r"\b(curl|wget|Invoke-WebRequest|Invoke-RestMethod|iwr|irm|nc|ncat)\b",
        r"\bfetch\(", r"\burlopen\b", r"\brequests\.", r"\bhttps?\.get\b", r"Net\.WebClient",
    ],
}
_FLAG_RES = {
    name: [re.compile(p, re.IGNORECASE) for p in pats] for name, pats in _FLAG_PATTERNS.items()
}
# powershell -EncodedCommand: checked from the first `powershell `/`pwsh ` on (one pass, not one
# `.*` scan per occurrence); a later occurrence cannot match if the first one does not
_PS_RE = re.compile(r"(?:powershell|pwsh)(?:\.exe)?\s", re.IGNORECASE)
_PS_ENC_RE = re.compile(r"-(?:e|enc|encodedcommand)\b", re.IGNORECASE)
# with a fetch tool in the command, piping into any shell or interpreter runs what was downloaded,
# whatever follows it (`| node --input-type=module`, `| python3 -u`), and so does eval
_LOOSE_PIPE_RE = re.compile(
    _PIPE + r"(?:sh|bash|zsh|dash|ksh|pwsh|powershell|iex|node|python3?|perl|ruby)\b", re.IGNORECASE)
_EVAL_RE = re.compile(r"\beval\b")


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
    i, j = 0, len(tok)  # works on indices: linear even for a long run of quotes
    q = "'\""
    while True:
        prev = (i, j)
        while j > i and tok[j - 1] in _TRAIL_PUNCT:
            j -= 1
        if j - i >= 2 and tok[i] == tok[j - 1] and tok[i] in q:
            i, j = i + 1, j - 1
        if j > i and tok[j - 1] in q and tok[i] != tok[j - 1]:
            j -= 1
        if j > i and tok[i] in q and tok[j - 1] != tok[i]:
            i += 1
        if (i, j) == prev:
            return tok[i:j]


def _groups(cmd: str, depth: int = 0):
    """(token, pieces split at shell separators) for every token, recursing into quoted strings."""
    for tok in tokens(cmd) + cmd.split():
        tok = _unquote(tok)
        yield tok, [p for p in _SEP_RE.split(tok) if p and p != tok]
        if depth < _MAX_DEPTH and re.search(r"\s", tok) and tok != cmd:
            yield from _groups(tok, depth + 1)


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


def _resolve(norm: str, paths: dict[str, str]) -> str | None:
    for v in _variants(norm):
        orig = paths.get(v.lower())
        if orig is not None:
            return orig
    return None


def _top_tool(path: str) -> str:
    first = path.split("/", 1)[0].lower()
    return first if first in TOOL_DIRS else ""


def _forms(cand: str, paths: dict[str, str] | None) -> tuple[list[tuple[str, bool]], bool]:
    """Path forms of one candidate as (path, resolved), and whether the raw form named an existing file.

    The raw form is tried first, so a file literally named `setup.mjs,` resolves (and its cleaned
    form, `setup.mjs`, is not a second reference). If the raw form resolves outside the tool folders
    (its first component is not one) but the cleaned form names a tool-folder path, both count: a decoy file named `'.claude/x.sh';`
    must not hide `.claude/x.sh`. Otherwise the cleaned form (stray quotes and trailing shell
    punctuation stripped) is used.
    """
    raw, clean = _normalize(cand), _normalize(_clean(cand))
    hit = _resolve(raw, paths) if raw is not None and paths else None
    if hit is not None:
        out = [(hit, True)]
        if clean is not None and clean != raw and not _top_tool(hit) and _top_tool(clean):
            c = _resolve(clean, paths)
            out.append((c or clean, c is not None))
        return out, True
    if clean is None:
        return [], False
    c = _resolve(clean, paths) if paths else None
    return [(c or clean, c is not None)], False


def _ref_forms(cmd: str, paths: dict[str, str] | None):
    for tok, pieces in _groups(cmd):
        forms, raw_hit = _forms(tok, paths)
        yield from forms
        if raw_hit:  # the token names an existing file: its pieces are parts of that name
            continue
        for piece in pieces:
            yield from _forms(piece, paths)[0]


def repo_refs(cmd: str, paths: dict[str, str]) -> list[str]:
    out: list[str] = []
    for ref, resolved in _ref_forms(cmd, paths):
        if resolved and ref not in out:
            out.append(ref)
    return out


def tool_dir_refs(cmd: str, paths: dict[str, str] | None = None) -> list[str]:
    """Path-like references into a tool config folder, whether or not the file exists.

    With `paths`, a reference that resolves to an existing file is returned in that file's spelling.
    """
    out: list[str] = []
    seen: set[str] = set()
    for ref, resolved in _ref_forms(cmd, paths):
        # a missing path with a shell separator inside (a.js|cat): its pieces are candidates too
        if not resolved and _MID_SEP.search(ref):
            continue
        if "/" not in ref or not _top_tool(ref):
            continue
        if ref.lower() not in seen:
            seen.add(ref.lower())
            out.append(ref)
    return out


def flags(cmd: str) -> set[str]:
    out = {name for name, res in _FLAG_RES.items() if any(r.search(cmd) for r in res)}
    m = _PS_RE.search(cmd)
    if m and _PS_ENC_RE.search(cmd, m.end()):
        out.add("decode_exec")
    if "network" in out:
        if _LOOSE_PIPE_RE.search(cmd):
            out.add("pipe_shell")
        if _EVAL_RE.search(cmd):
            out.add("eval_exec")
    return out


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

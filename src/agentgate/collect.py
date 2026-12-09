"""Load discovered documents and build the execution-surface graph."""
from __future__ import annotations

import hashlib
from dataclasses import replace
import posixpath
import shlex

from .command import join_command, repo_refs
from .discover import discover, in_tool_dir
from .git import GitError
from .model import Document, Finding, Graph, Node, Severity, fingerprint
from .parsers import (
    CONFIG_LIMIT,
    MAX_FILES,
    SCRIPT_LIMIT,
    ParseError,
    decode,
    parse_dotenv,
    parse_jsonc,
    parse_toml,
)
from .sources import FileSource

_JSON_KINDS = {"claude_settings", "vscode_tasks", "vscode_settings", "mcp_json", "vscode_mcp", "package_json"}
_CLAUDE_HELPERS = ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper")
_OS_BLOCKS = ("windows", "osx", "linux")


def _finding(rule: str, sev: Severity, path: str, message: str, detail: str) -> Finding:
    return Finding(rule, sev, path, message, fingerprint(rule, path, detail))


def _sha(raw: bytes) -> str:
    """Content hash used for change detection: CRLF-normalized so checkouts with autocrlf agree."""
    return hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest()


def _raw_sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _cmd(entry: dict) -> str | None:
    c = entry.get("command")
    if not isinstance(c, str) or not c:
        return None
    args = entry.get("args")
    if isinstance(args, list):
        return join_command(c, [a if isinstance(a, str) else str(a) for a in args])
    return c


def _claude_nodes(path: str, data: dict) -> list[tuple[Node, str]]:
    out = []
    hooks = data.get("hooks")
    if isinstance(hooks, dict):
        for event, groups in hooks.items():
            if not isinstance(groups, list):
                continue
            for i, group in enumerate(groups):
                inner = group.get("hooks") if isinstance(group, dict) else None
                if not isinstance(inner, list):
                    continue
                for j, h in enumerate(inner):
                    if not isinstance(h, dict) or h.get("type") != "command":
                        continue
                    c = h.get("command")
                    if isinstance(c, str) and c:
                        out.append((Node("trigger", "claude", path, f"hooks.{event}[{i}].hooks[{j}]", c, event,
                                         id_key=f"hooks.{event}"), ""))
    sl = data.get("statusLine")
    if isinstance(sl, dict) and isinstance(sl.get("command"), str) and sl["command"]:
        out.append((Node("trigger", "claude", path, "statusLine", sl["command"], "statusLine"), ""))
    for key in _CLAUDE_HELPERS:
        v = data.get(key)
        if isinstance(v, str) and v:
            out.append((Node("helper", "claude", path, key, v, key), ""))
    return out


_DEP_DEPTH = 10


def _str_val(v: object) -> str | None:
    """A VS Code task string: plain string or {value, quoting} (value may be a string list)."""
    if isinstance(v, str):
        return v
    if isinstance(v, dict):
        v = v.get("value")
        if isinstance(v, str):
            return v
        if isinstance(v, list):
            return " ".join(x for x in v if isinstance(x, str))
        return None
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        return str(v)
    return None


def _task_command(entry: dict) -> str:
    c = entry.get("command")
    if isinstance(c, list):
        base = " ".join(p for p in (_str_val(x) for x in c) if p)
    else:
        base = _str_val(c) or ""
    args = entry.get("args")
    if isinstance(args, list):
        al = [a for a in (_str_val(x) for x in args) if a is not None]
        if al:
            base = join_command(base, al) if base else shlex.join(al)
    return base


def _npm_command(script: str, scripts: object) -> str:
    """Command an npm task runs: scripts[script] (case-sensitive) with its pre/post hooks."""
    if not isinstance(scripts, dict) or not isinstance(scripts.get(script), str):
        return f"npm run {script}"
    parts = [scripts.get(f"pre{script}"), scripts[script], scripts.get(f"post{script}")]
    return " && ".join(p for p in parts if isinstance(p, str) and p)


def _task_deps(t: dict) -> list[str]:
    d = t.get("dependsOn")
    out: list[str] = []
    for x in d if isinstance(d, list) else [d]:
        if isinstance(x, str):
            out.append(x)
        elif isinstance(x, dict):
            if isinstance(x.get("label"), str):
                out.append(x["label"])
            elif x.get("type") == "npm" and isinstance(x.get("script"), str):
                out.append(f"npm: {x['script']}")
    return out


def _task_nodes(path: str, data: dict, pkg_scripts: dict[str, object]) -> list[tuple[Node, str]]:
    out: list[tuple[Node, str]] = []
    tasks = data.get("tasks")
    if not isinstance(tasks, list):
        return out
    # workspace folder of this tasks.json (".vscode/tasks.json" -> "", "pkg/.vscode/tasks.json" -> "pkg/")
    ws = path.rsplit("/", 2)[0] + "/" if path.count("/") >= 2 else ""

    def scripts_for(t: dict) -> object:
        sub = t.get("path")
        rel = ws + "package.json"
        if isinstance(sub, str) and sub.strip("/"):
            rel = posixpath.normpath(ws + sub.strip("/") + "/package.json")
        return pkg_scripts.get(rel.lower())

    def command_of(t: dict) -> str:
        if t.get("type") == "npm" and isinstance(t.get("script"), str):
            return _npm_command(t["script"], scripts_for(t))
        return _task_command(t)

    by_label: dict[str, list[int]] = {}
    for j, t in enumerate(tasks):
        if not isinstance(t, dict):
            continue
        label = t.get("label")
        if not isinstance(label, str) and t.get("type") == "npm" and isinstance(t.get("script"), str):
            label = f"npm: {t['script']}"
        if isinstance(label, str):
            by_label.setdefault(label, []).append(j)

    def emit(t: dict, key: str, idk: str, always: bool) -> None:
        c = command_of(t)
        if c or always:
            out.append((Node("trigger", "vscode", path, key, c, "folderOpen", id_key=idk), ""))
        for osn in _OS_BLOCKS:
            blk = t.get(osn)
            if isinstance(blk, dict):
                oc = command_of({**t, **blk})
                if oc and oc != c:
                    out.append((Node("trigger", "vscode", path, f"{key}.{osn}", oc, "folderOpen",
                                     id_key=f"{idk}.{osn}"), ""))

    for i, t in enumerate(tasks):
        if not isinstance(t, dict):
            continue
        ro = t.get("runOptions")
        if not isinstance(ro, dict) or ro.get("runOn") != "folderOpen":
            continue
        root_id = f"tasks:{t['label']}" if isinstance(t.get("label"), str) else f"tasks:{i}"
        emit(t, f"tasks[{i}]", root_id, always=True)
        seen: set[str] = set()
        stack = [(d, 1) for d in reversed(_task_deps(t))]
        while stack:
            label, depth = stack.pop()
            if depth > _DEP_DEPTH or label in seen:
                continue
            seen.add(label)
            key = f"tasks[{i}].dependsOn:{label}"
            idk = f"{root_id}.dependsOn:{label}"
            idx = by_label.get(label, [])
            if not idx and label.startswith("npm: "):
                c = _npm_command(label[5:], pkg_scripts.get((ws + "package.json").lower()))
                out.append((Node("trigger", "vscode", path, key, c, "folderOpen", id_key=idk), ""))
            for j in idx:
                emit(tasks[j], key, idk, always=False)
                stack.extend((d, depth + 1) for d in reversed(_task_deps(tasks[j])))
    return out


def _mcp_nodes(path: str, data: dict, root: str, tool: str) -> list[tuple[Node, str]]:
    out = []
    servers = data.get(root)
    if not isinstance(servers, dict):
        return out
    for name, srv in servers.items():
        if not isinstance(srv, dict):
            continue
        c = _cmd(srv)
        if c:
            out.append((Node("mcp", tool, path, f"{root}.{name}", c, "mcp"), ""))
        h = srv.get("headersHelper")
        if isinstance(h, str) and h:
            out.append((Node("helper", tool, path, f"{root}.{name}.headersHelper", h, "headersHelper"), ""))
    return out


def _nodes_for(path: str, kind: str, data: object, pkg_scripts: dict[str, object]) -> list[Node]:
    if not isinstance(data, dict):
        return []
    if kind == "claude_settings":
        found = _claude_nodes(path, data)
    elif kind == "vscode_tasks":
        found = _task_nodes(path, data, pkg_scripts)
    elif kind == "mcp_json":
        found = _mcp_nodes(path, data, "mcpServers", "mcp")
    elif kind == "vscode_mcp":
        found = _mcp_nodes(path, data, "servers", "mcp")
    elif kind == "codex_config":
        found = _mcp_nodes(path, data, "mcp_servers", "codex")
    else:
        found = []
    return [n for n, _ in found]


def build_graph(source: FileSource) -> Graph:
    all_paths = list(source.paths())
    paths = {p.lower(): p for p in all_paths}
    discovered = sorted(discover(source))
    findings: list[Finding] = []
    if len(discovered) > MAX_FILES:
        findings.append(_finding(
            "AG-LIMIT", Severity.HIGH, ".",
            f"too many candidate files ({len(discovered)} > {MAX_FILES}); only the first {MAX_FILES} were analysed",
            "limit"))
        discovered = discovered[:MAX_FILES]

    documents: list[Document] = []
    nodes: list[Node] = []
    hashes: dict[str, str] = {}
    raw_hashes: dict[str, str] = {}
    target_texts: dict[str, str] = {}
    symlinks: set[str] = set()
    gitlinks: set[str] = set()
    # any symlink or submodule at or under a tool config folder (any case) is reported, never followed
    is_gitlink = getattr(source, "is_gitlink", None)
    for p in all_paths:
        if not in_tool_dir(p):
            continue
        if source.is_symlink(p):
            symlinks.add(p)
        elif is_gitlink is not None and is_gitlink(p):
            gitlinks.add(p)

    for path, kind in discovered:
        if source.is_symlink(path):
            symlinks.add(path)
            continue
        try:
            raw = source.read(path)
        except (OSError, GitError) as e:
            findings.append(_finding("AG-PARSE", Severity.HIGH, path, f"cannot read file: {e}", "read"))
            continue
        limit = SCRIPT_LIMIT if kind == "config_script" else CONFIG_LIMIT
        if len(raw) > limit:
            findings.append(_finding("AG-LIMIT", Severity.HIGH, path,
                                     f"file exceeds size limit of {limit} bytes", "limit"))
            continue
        hashes[path] = _sha(raw)
        raw_hashes[path] = _raw_sha(raw)
        try:
            text = decode(raw)
            dups: list[str] = []
            if kind in _JSON_KINDS:
                data, dups = parse_jsonc(text)
            elif kind == "codex_config":
                data = parse_toml(text)
            elif kind == "dotenv":
                data = parse_dotenv(text)
            else:
                data = text
        except ParseError as e:
            findings.append(_finding("AG-PARSE", Severity.HIGH, path, f"cannot parse: {e}", "parse"))
            continue
        for d in dups:
            findings.append(_finding("AG-DUPKEY", Severity.MEDIUM, path, f"duplicate key: {d}", d))
        documents.append(Document(path, kind, data, raw))

    pkg_scripts = {d.path.lower(): d.data.get("scripts") for d in documents
                   if d.kind == "package_json" and isinstance(d.data, dict)}
    for d in documents:
        nodes.extend(_nodes_for(d.path, d.kind, d.data, pkg_scripts))

    final: list[Node] = []
    seen: set[str] = set()
    for n in nodes:
        targets = tuple(repo_refs(n.command, paths))
        final.append(replace(n, targets=targets))
        for t in targets:
            if t in hashes or t in symlinks or t in seen:
                continue
            seen.add(t)
            if source.is_symlink(t):
                symlinks.add(t)
                continue
            try:
                raw = source.read(t)
            except (OSError, GitError) as e:
                findings.append(_finding("AG-PARSE", Severity.HIGH, t, f"cannot read file: {e}", "read"))
                continue
            if len(raw) > SCRIPT_LIMIT:
                findings.append(_finding("AG-LIMIT", Severity.HIGH, t,
                                         f"file exceeds size limit of {SCRIPT_LIMIT} bytes", "limit"))
                continue
            hashes[t] = _sha(raw)
            raw_hashes[t] = _raw_sha(raw)
            target_texts[t] = raw.decode("utf-8", errors="replace")  # payload scan only

    return Graph(source.name, documents, final, findings, hashes, symlinks, paths, gitlinks, raw_hashes,
                 target_texts)

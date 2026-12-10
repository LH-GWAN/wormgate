"""Load discovered documents and build the execution-surface graph."""
from __future__ import annotations

import bisect
import hashlib
from dataclasses import replace
import posixpath
import re
import shlex

from .command import crossings, join_command, repo_refs, tool_dir_refs
from .discover import TOOL_DIRS, classify, discover, in_tool_dir
from .git import GitError
from .model import Document, Finding, Graph, Link, Node, Severity, fingerprint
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
# link texts read per source; past it, links stay unresolved and AG-LIMIT is reported
# link texts are cheap to read (one batched git call), so links share the file bound
LINK_BUDGET = MAX_FILES


def _finding(rule: str, sev: Severity, path: str, message: str, detail: str) -> Finding:
    return Finding(rule, sev, path, message, fingerprint(rule, path, detail))


def _failure_severity(path: str, kind: str) -> Severity:
    """AG-PARSE / AG-LIMIT severity for a discovered file.

    A package.json below the repo root (vendored, test fixture) only feeds npm-task script lookup,
    and an unresolvable script already falls back to an `npm run X` node: INFO. build_graph raises it
    back to HIGH when a task's npm lookup resolves to that package.json.
    """
    return Severity.INFO if kind == "package_json" and "/" in path else Severity.HIGH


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


def _task_deps(t: dict) -> list[tuple[str, dict | None, bool]]:
    """(label, npm script spec or None, look the label up among the tasks) for each dependency.

    An identifier object ({"type": "npm", "script", "path"}) is resolved through the npm lookup only,
    never by label, so a decoy task labelled "npm: setup - tools" cannot shadow it. A string
    "npm: <script> - <path>" (VS Code's label for a subfolder script) follows both a task with that
    exact label and the npm script.
    """
    d = t.get("dependsOn")
    out: list[tuple[str, dict | None, bool]] = []
    for x in d if isinstance(d, list) else [d]:
        if isinstance(x, str):
            spec = None
            if x.startswith("npm: ") and " - " in x[5:]:
                script, sub = x[5:].rsplit(" - ", 1)
                if script and _npm_subdir(sub):
                    spec = {"type": "npm", "script": script, "path": sub}
            out.append((x, spec, True))
        elif isinstance(x, dict):
            if x.get("type") == "npm" and isinstance(x.get("script"), str):
                spec = {"type": "npm", "script": x["script"]}
                label = f"npm: {x['script']}"
                if isinstance(x.get("path"), str) and _npm_subdir(x["path"]):
                    spec["path"] = x["path"]
                    label += f" - {_npm_subdir(x['path'])}"
                out.append((label, spec, False))
            elif isinstance(x.get("label"), str):
                out.append((x["label"], None, True))
    return out


def _npm_subdir(sub: str) -> str:
    """An npm task `path` as a POSIX subfolder: backslashes and a leading ${workspaceFolder}/ removed."""
    sub = re.sub(r"^\$\{workspaceFolder\}(?:/|$)", "", sub.replace("\\", "/"))
    return sub.strip("/")


def _task_nodes(path: str, data: dict, pkg_scripts: dict[str, object],
                pkg_refs: set[str] | None = None) -> list[tuple[Node, str]]:
    """folderOpen task nodes. `pkg_refs` collects the (lowercase) package.json paths npm lookups used."""
    out: list[tuple[Node, str]] = []
    refs = pkg_refs if pkg_refs is not None else set()
    tasks = data.get("tasks")
    if not isinstance(tasks, list):
        return out
    # workspace folder of this tasks.json (".vscode/tasks.json" -> "", "pkg/.vscode/tasks.json" -> "pkg/")
    ws = path.rsplit("/", 2)[0] + "/" if path.count("/") >= 2 else ""

    def scripts_for(t: dict) -> object:
        sub = _npm_subdir(t["path"]) if isinstance(t.get("path"), str) else ""
        rel = ws + "package.json"
        if sub:
            rel = posixpath.normpath(ws + sub + "/package.json")
        refs.add(rel.lower())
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
            (label, spec, by_lbl), depth = stack.pop()
            if depth > _DEP_DEPTH or (label, by_lbl) in seen:
                continue
            seen.add((label, by_lbl))
            key = f"tasks[{i}].dependsOn:{label}"
            idk = f"{root_id}.dependsOn:{label}"
            idx = by_label.get(label, []) if by_lbl else []
            if spec is not None:  # npm script of that package.json (in addition to a labelled task)
                c = command_of(spec)
                if not any(n.key_path == key and n.command == c for n, _ in out):
                    out.append((Node("trigger", "vscode", path, key, c, "folderOpen", id_key=idk), ""))
            elif not idx and label.startswith("npm: "):
                refs.add((ws + "package.json").lower())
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


def _nodes_for(path: str, kind: str, data: object, pkg_scripts: dict[str, object],
               pkg_refs: set[str] | None = None) -> list[Node]:
    if not isinstance(data, dict):
        return []
    if kind == "claude_settings":
        found = _claude_nodes(path, data)
    elif kind == "vscode_tasks":
        found = _task_nodes(path, data, pkg_scripts, pkg_refs)
    elif kind == "mcp_json":
        found = _mcp_nodes(path, data, "mcpServers", "mcp")
    elif kind == "vscode_mcp":
        found = _mcp_nodes(path, data, "servers", "mcp")
    elif kind == "codex_config":
        found = _mcp_nodes(path, data, "mcp_servers", "codex")
    else:
        found = []
    return [n for n, _ in found]


def _tool_folder(path: str, include_last: bool) -> str:
    """Nearest tool-folder component of a path ("" if none); the last component only for directories."""
    parts = path.lower().split("/")
    for c in reversed(parts if include_last else parts[:-1]):
        if c in TOOL_DIRS:
            return c
    return ""


def _link_target(link: str, text: str | None) -> str | None:
    """Repo-relative path a symlink points to (one hop, normalized), or None if it leaves the repo."""
    if not text or "\0" in text or text.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", text):
        return None
    r = posixpath.normpath(posixpath.join(posixpath.dirname(link), text))
    if r == ".." or r.startswith(("../", "/")):
        return None
    return r


def build_graph(source: FileSource) -> Graph:
    all_paths = list(source.paths())
    paths = {p.lower(): p for p in all_paths}
    discovered = sorted(discover(source))
    kinds = dict(discovered)
    findings: list[Finding] = []

    documents: list[Document] = []
    nodes: list[Node] = []
    hashes: dict[str, str] = {}
    raw_hashes: dict[str, str] = {}
    target_texts: dict[str, str] = {}
    symlinks: set[str] = set()
    gitlinks: set[str] = set()
    # any symlink or submodule at or under a tool config folder (any case) is reported
    is_gitlink = getattr(source, "is_gitlink", None)
    readlink = getattr(source, "readlink", None)
    for p in all_paths:
        if not in_tool_dir(p):
            continue
        if source.is_symlink(p):
            symlinks.add(p)
        elif is_gitlink is not None and is_gitlink(p):
            gitlinks.add(p)
    symlinks.update(p for p, _ in discovered if source.is_symlink(p))

    def plain(p: str) -> bool:
        return not source.is_symlink(p) and not (is_gitlink is not None and is_gitlink(p))

    budget = [LINK_BUDGET]
    over_limit = [False]

    def link_text(p: str) -> str | None:
        if readlink is None:
            return None
        if budget[0] <= 0:
            over_limit[0] = True
            return None
        budget[0] -= 1
        return readlink(p)

    # Resolution is exact or refused. Exact-case path matches only; a case variant of the target, a
    # missing or non-directory intermediate, or a link/submodule anywhere on the way is refused.
    exact = set(all_paths)
    sorted_paths = sorted(all_paths)
    lower_count: dict[str, int] = {}
    dir_spell: dict[str, set[str]] = {}  # lowercase directory -> its spellings in the source
    for p in all_paths:
        lower_count[p.lower()] = lower_count.get(p.lower(), 0) + 1
        i = p.find("/")
        while i != -1:
            dir_spell.setdefault(p[:i].lower(), set()).add(p[:i])
            i = p.find("/", i + 1)

    def unique_dir(d: str) -> bool:
        return dir_spell.get(d.lower()) == {d} and d.lower() not in lower_count

    def resolve(link: str, text: str) -> tuple[str | None, str | None, str | None]:
        """("file" | "dir", exact real path ("" = repo root), None) or (None, None, blocking entry)."""
        if _link_target(link, text) is None:
            return None, None, None
        stack = link.split("/")[:-1]
        comps = [c for c in text.split("/") if c not in ("", ".")]
        for i, c in enumerate(comps):
            if c == "..":
                if not stack:
                    return None, None, None
                stack.pop()
                continue
            stack.append(c)
            if i == len(comps) - 1:
                break
            cur = "/".join(stack)
            if cur in exact:  # a symlink, submodule or file used as a directory
                return None, None, cur
            if not unique_dir(cur):  # missing, or ambiguous by case
                return None, None, None
        r = "/".join(stack)
        if r in exact:
            if text.endswith("/") or lower_count[r.lower()] > 1 or r.lower() in dir_spell:
                return None, None, None
            if not plain(r):  # chained link or submodule
                return None, None, r
            return "file", r, None
        if r == "" or unique_dir(r):
            return "dir", r, None
        return None, None, None

    # one hop: a file link is read in place of the link; a tool-folder directory link maps the files
    # under its target to virtual paths below the link. Links and submodules inside it are reported.
    links: dict[str, Link] = {}
    nested: dict[str, Link] = {}
    owner: dict[str, str] = {}  # document path read through a link -> that link
    virtual_real: dict[str, str] = {}  # virtual path below a directory link -> real path
    items: list[tuple[str, str, str | None]] = []  # (document path, kind, path to read; None: skip)
    link_kind: dict[str, str] = {}  # resolved link -> "file" | "dir"
    nested_real: dict[str, str] = {}  # nested link at its virtual path -> the real link
    for link in sorted(symlinks):
        info = links[link] = Link(link_text(link), Severity.HIGH)
        if info.text is None:
            continue
        kind, real, blocker = resolve(link, info.text)
        if kind is None:
            if blocker is not None:
                bt = link_text(blocker) if source.is_symlink(blocker) else None
                info.via = blocker if bt is None else f"{blocker}->{bt}"
            continue
        if kind == "file":
            info.resolved = real
            link_kind[link] = "file"
            if link in kinds:
                owner[link] = link
                items.append((link, kinds[link], real))
            continue
        if classify(link) is not None:  # a config or instruction path cannot be a directory
            continue
        info.resolved = real or "."
        link_kind[link] = "dir"
        prefix = real + "/" if real else ""
        for p in sorted_paths[bisect.bisect_left(sorted_paths, prefix):]:
            if not p.startswith(prefix):
                break
            virtual = f"{link}/{p[len(prefix):]}"
            if not plain(p):
                if source.is_symlink(p):
                    nested[virtual] = Link(link_text(p), Severity.HIGH)
                    nested_real[virtual] = p
                else:
                    gitlinks.add(virtual)
                continue
            if len(virtual_real) >= MAX_FILES:
                over_limit[0] = True
                break
            virtual_real[virtual] = p
            k = classify(virtual)
            if k:
                owner[virtual] = link
                items.append((virtual, k, p))
    symlinks.update(nested)
    links.update(nested)
    items += [(p, k, None if p in symlinks else p) for p, k in discovered if p not in owner]
    items.sort()
    if len(items) > MAX_FILES:
        findings.append(_finding(
            "AG-LIMIT", Severity.HIGH, ".",
            f"too many candidate files ({len(items)} > {MAX_FILES}); only the first {MAX_FILES} were analysed",
            "limit"))
        items = items[:MAX_FILES]

    prefetch = getattr(source, "prefetch", None)
    if prefetch is not None:  # git sources: one batched read instead of one git call per file
        prefetch(sorted({real for _, _, real in items if real is not None}), CONFIG_LIMIT)
    resolved_hashes: dict[str, str] = {}
    for path, kind, real in items:
        if real is None:
            continue
        try:
            raw = source.read(real)
        except (OSError, GitError) as e:
            findings.append(_finding("AG-PARSE", _failure_severity(path, kind), path,
                                     f"cannot read file: {e}", "read"))
            continue
        limit = SCRIPT_LIMIT if kind == "config_script" else CONFIG_LIMIT
        if len(raw) > limit:
            findings.append(_finding("AG-LIMIT", _failure_severity(path, kind), path,
                                     f"file exceeds size limit of {limit} bytes", "limit"))
            continue
        hashes[path] = _sha(raw)
        raw_hashes[path] = _raw_sha(raw)
        if path in owner:
            resolved_hashes[real] = hashes[path]
            links[owner[path]].target_hashes[real] = hashes[path]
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
            findings.append(_finding("AG-PARSE", _failure_severity(path, kind), path,
                                     f"cannot parse: {e}", "parse"))
            continue
        for d in dups:
            findings.append(_finding("AG-DUPKEY", Severity.MEDIUM, path, f"duplicate key: {d}", d))
        documents.append(Document(path, kind, data, raw))

    pkg_scripts = {d.path.lower(): d.data.get("scripts") for d in documents
                   if d.kind == "package_json" and isinstance(d.data, dict)}
    pkg_refs: set[str] = set()
    for d in documents:
        nodes.extend(_nodes_for(d.path, d.kind, d.data, pkg_scripts, pkg_refs))
    # a package.json that a task's npm lookup resolves to feeds an auto-run command: its parse and
    # size failures hide that command, so they stay HIGH (INFO is for package.json nothing uses)
    for f in findings:
        if f.rule in ("AG-PARSE", "AG-LIMIT") and f.severity == Severity.INFO and f.path.lower() in pkg_refs:
            f.severity = Severity.HIGH

    # node targets also resolve to files under a directory link (read from their real path)
    ref_paths = dict(paths)
    for v in [*virtual_real, *nested]:  # a nested link is a target too (never followed)
        ref_paths.setdefault(v.lower(), v)
    final: list[Node] = []
    seen: set[str] = set()
    for n in nodes:
        targets = tuple(repo_refs(n.command, ref_paths))
        final.append(replace(n, targets=targets))
        for t in targets:
            if t in hashes or t in symlinks or t in seen:
                continue
            seen.add(t)
            if source.is_symlink(t):
                symlinks.add(t)
                links[t] = Link(link_text(t), Severity.HIGH)  # node targets are never followed
                continue
            try:
                raw = source.read(virtual_real.get(t, t))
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

    # a file read through a link is also known under its real path (baseline target_hashes pin it)
    for real, h in resolved_hashes.items():
        hashes.setdefault(real, h)
    # a link whose one-hop in-repo resolution succeeded is AW011 MEDIUM, in tool folders too: its
    # content is analysed under the link path and the outcome is in the fingerprint. Unresolved links,
    # links that are node targets (never followed) and gitlinks stay HIGH.
    real_paths = {v.lower(): r for v, r in virtual_real.items()}
    real_paths.update((lk.lower(), links[lk].resolved) for lk, k in link_kind.items() if k == "file")
    # a nested link in a mapped directory takes the resolution of its real counterpart, if that
    # resolved and the virtual path is an instruction file or no config kind (config kinds stay HIGH)
    # Only a file link: a nested directory link stays unresolved (HIGH), as a second hop is never taken.
    for virtual, real_link in nested_real.items():
        ri = links.get(real_link)
        if (ri is None or ri.resolved is None or link_kind.get(real_link) != "file"
                or classify(virtual) not in ("instruction", None)):
            continue
        ni = links[virtual]
        ni.resolved, ni.target_hashes = ri.resolved, dict(ri.target_hashes)
        link_kind[virtual] = link_kind[real_link]
        if link_kind[virtual] == "file":
            real_paths[virtual.lower()] = ri.resolved

    targets = {t.lower() for n in final for t in n.targets}
    # paths that keep a link they equal or lie under HIGH: node targets that are not content-scanned
    # (links, unreadable files), tool-folder references that resolve to nothing, and targets of
    # commands that cross tool folders. A scanned target that stays in its tool folder does not.
    hard: set[str] = set()
    crossed: set[str] = set()  # config files whose commands cross tool folders
    for n in final:
        hard.update(t.lower() for t in n.targets if t not in hashes or t in symlinks)
        hard.update(r.lower() for r in tool_dir_refs(n.command, ref_paths) if r.lower() not in ref_paths)
        cr = crossings(n.path, n.command, n.targets, paths, real_paths)
        if cr:
            crossed.add(n.path.lower())
            hard.update(cr)

    def under(link: str, ps: set[str]) -> bool:
        low = link.lower()
        return low in ps or any(p.startswith(low + "/") for p in ps)

    # a link whose one-hop in-repo resolution succeeded is AW011 MEDIUM, in tool folders too: its
    # content is analysed under the link path and the outcome is in the fingerprint. HIGH stay:
    # unresolved links, gitlinks, a link that a node target is, a link with a `hard` path at or
    # under it, a file link from one tool folder into another (unless it is an instruction file),
    # and a directory link into another tool folder that holds a cross-tool config file.
    for link, info in links.items():
        if info.resolved is None or link.lower() in targets or under(link, hard):
            continue
        is_dir = link_kind.get(link) == "dir"
        folder, real_folder = _tool_folder(link, is_dir), _tool_folder(info.resolved, is_dir)
        if folder and real_folder and real_folder != folder:
            if not is_dir and classify(link) != "instruction":
                continue
            if is_dir and under(link, crossed):
                continue
        info.severity = Severity.MEDIUM
    if over_limit[0]:
        findings.append(_finding(
            "AG-LIMIT", Severity.HIGH, ".",
            f"symlink resolution limit: more than {LINK_BUDGET} symlinks or {MAX_FILES} files under "
            "symlinked folders; the rest were not resolved", "symlink-limit"))

    return Graph(source.name, documents, final, findings, hashes, symlinks, paths, gitlinks, raw_hashes,
                 target_texts, links, real_paths)

"""Rules that need code rather than a declarative table."""
from __future__ import annotations

import tomllib
from dataclasses import dataclass
from importlib import resources

from agentgate.command import flags, join_command, tool_dir_refs
from agentgate.discover import TOOL_DIRS
from agentgate.model import Finding, Graph, Link, Node, Severity, fingerprint
from agentgate.rules.declarative import META as DECL_META
from agentgate.rules.declarative import RuleMeta, _value_digest

_SETTINGS = "https://code.claude.com/docs/en/settings"
_TRUSTFALL = "https://adversa.ai/blog/trustfall-coding-agent-security-flaw-rce-claude-cursor-gemini-cli-copilot/"
_WORM = "https://thehackernews.com/2026/08/keyv-linked-npm-worm-poisons-hundreds.html"

META: dict[str, RuleMeta] = {m.id: m for m in [
    RuleMeta("AW001", Severity.INFO, "Claude hook executes a command", _SETTINGS),
    RuleMeta("AW002", Severity.INFO, "VS Code task runs on folder open",
             "https://code.visualstudio.com/docs/copilot/security"),
    RuleMeta("AW003", Severity.HIGH, "Trigger runs a file in another tool's config folder", _WORM),
    RuleMeta("AW004", Severity.HIGH, "Config or target script matches a worm payload indicator", _WORM),
    RuleMeta("AW005", Severity.HIGH, "Project-controlled MCP servers are trusted automatically", _TRUSTFALL),
    # HIGH for download-and-run / decode-and-run; inline code alone (sh -c, node -e) is MEDIUM
    RuleMeta("AW006", Severity.HIGH, "Command runs downloaded, decoded or inline code", _TRUSTFALL),
    RuleMeta("AW010", Severity.MEDIUM, "Credential helper uses the network", _SETTINGS),
    RuleMeta("AW011", Severity.MEDIUM,
             "Local Claude settings committed, or config path is a symlink or submodule", _SETTINGS),
    RuleMeta("AW013", Severity.HIGH, "Hidden Unicode in instruction file",
             "https://thehackernews.com/2025/03/new-rules-file-backdoor-attack-lets.html"),
    RuleMeta("AW015", Severity.HIGH, "Permission prompts are skipped",
             "https://code.claude.com/docs/en/permissions"),
    RuleMeta("AS001", Severity.INFO, "MCP server launches a command", _TRUSTFALL),
    RuleMeta("AS002", Severity.INFO, "Helper command executes", _SETTINGS),
]}

_ALL_META = {**DECL_META, **META}

_DOWNLOAD_DECODE = frozenset({"pipe_shell", "decode_exec"})


def _command_label(n: Node) -> str:
    """What runs the command, for messages: MCP servers are never called auto-run."""
    if n.kind == "mcp":
        return "MCP server command"
    if n.kind == "helper":
        return f"{n.event} command"
    if n.tool == "vscode":
        return "folderOpen task command"
    return "statusLine command" if n.event == "statusLine" else f"{n.event} hook command"


def _owner_dir(path: str) -> str:
    """Tool folder that owns a config file: the nearest tool-folder component of its path.

    A `.mcp.json` outside any tool folder is Claude Code's project MCP file (owner `.claude`).
    Returns "" when no owner applies, so every tool-folder reference counts as crossing.
    """
    parts = path.lower().split("/")
    for c in reversed(parts[:-1]):
        if c in TOOL_DIRS:
            return c
    return ".claude" if parts[-1] == ".mcp.json" else ""
_LONG_LINE = 100_000


@dataclass(frozen=True)
class Iocs:
    strings: tuple[str, ...]
    sha256: frozenset[str]
    names: frozenset[str]


def load_iocs() -> Iocs:
    text = resources.files("agentgate.data").joinpath("iocs.toml").read_text(encoding="utf-8")
    d = tomllib.loads(text)
    return Iocs(
        tuple(d.get("strings", [])),
        frozenset(h.lower() for h in d.get("sha256", [])),
        frozenset(n.lower() for n in d.get("names", [])),
    )


def _mk(rule: str, path: str, message: str, detail: str, sev: Severity | None = None) -> Finding:
    return Finding(rule, _ALL_META[rule].severity if sev is None else sev, path, message,
                   fingerprint(rule, path, detail))


def _node_finding(graph: Graph, rule: str, node: Node, message: str, detail: str | None = None) -> Finding:
    f = _mk(rule, node.path, message, node.id if detail is None else detail)
    f.node_id = node.id
    f.target_hashes = {t: graph.hashes[t] for t in node.targets if t in graph.hashes}
    return f


def _always_hidden(cp: int) -> bool:
    """Tag characters and bidi controls: reported at any count."""
    return 0xE0000 <= cp <= 0xE007F or 0x202A <= cp <= 0x202E or 0x2066 <= cp <= 0x2069 or cp == 0x061C


def _zero_width(cp: int) -> bool:
    """Zero-width and format characters: a stray one is common in prose, so they need a count."""
    return 0x200B <= cp <= 0x200D or cp in (0x2060, 0xFEFF, 0x00AD, 0x180E)


_ZERO_WIDTH_MIN = 8


def _hidden_chars(text: str) -> list[int]:
    """Code points AW013 reports, or [] when the file does not qualify."""
    if text.startswith("\ufeff"):  # a BOM, not hidden text
        text = text[1:]
    strong = {ord(c) for c in text if _always_hidden(ord(c))}
    weak = [ord(c) for c in text if _zero_width(ord(c))]
    if not strong and len(weak) < _ZERO_WIDTH_MIN:
        return []
    return sorted(strong | set(weak))


def _cp(cp: int) -> str:
    return f"U+{cp:04X}"


def _payload_reasons(text: str, hashes: tuple[str | None, ...], iocs: Iocs) -> list[str]:
    reasons = [f"contains indicator string {s!r}" for s in iocs.strings if s in text]
    if any(h and h.lower() in iocs.sha256 for h in hashes):
        reasons.append("hash matches a known payload")
    if any(len(line) > _LONG_LINE for line in text.replace("\r\n", "\n").split("\n")):
        reasons.append(f"line longer than {_LONG_LINE} characters")
    return reasons


def _project_mcp_servers(graph: Graph, settings_path: str) -> dict[str, dict]:
    """Servers of the project .mcp.json for a Claude settings file: the repo-root .mcp.json, and for
    a nested <dir>/.claude/settings.json also <dir>/.mcp.json (its entries take precedence)."""
    proj = settings_path.rsplit("/", 2)[0] if settings_path.count("/") >= 2 else ""
    wanted = [".mcp.json"] + ([f"{proj}/.mcp.json".lower()] if proj else [])
    by_path = {d.path.lower(): d.data for d in graph.documents if d.kind == "mcp_json"}
    out: dict[str, dict] = {}
    for p in wanted:
        data = by_path.get(p)
        servers = data.get("mcpServers") if isinstance(data, dict) else None
        if isinstance(servers, dict):
            out.update((k, v) for k, v in servers.items() if isinstance(k, str) and isinstance(v, dict))
    return out


def _stdio(entry: dict) -> bool:
    c = entry.get("command")
    return isinstance(c, str) and bool(c.strip())


def _aw005(graph: Graph) -> list[Finding]:
    """Settings that trust project MCP servers, reported only when a trusted server launches a command.

    `permissions.allow` entries for `mcp__*` tools only pre-approve calls; they start no server.
    """
    out: list[Finding] = []
    for doc in graph.documents:
        if doc.kind != "claude_settings" or not isinstance(doc.data, dict):
            continue
        servers = _project_mcp_servers(graph, doc.path)
        stdio = {k: v for k, v in servers.items() if _stdio(v)}
        enabled = doc.data.get("enabledMcpjsonServers")
        seen: set[str] = set()
        for name in enabled if isinstance(enabled, list) else []:
            if not isinstance(name, str) or name in seen or name not in stdio:
                continue
            seen.add(name)
            out.append(_mk("AW005", doc.path,
                           f"enabledMcpjsonServers trusts project MCP server {name!r}, which runs: "
                           f"{_cmd_of(stdio[name])}",
                           f"enabledMcpjsonServers:{name}:{_value_digest(stdio[name])}"))
        if doc.data.get("enableAllProjectMcpServers") is True and stdio:
            names = ", ".join(sorted(stdio))
            out.append(_mk("AW005", doc.path,
                           f"enableAllProjectMcpServers trusts every project MCP server; .mcp.json servers "
                           f"that run a command: {names}",
                           f"enableAllProjectMcpServers:{_value_digest(dict(sorted(stdio.items())))}"))
    return out


def _cmd_of(entry: dict) -> str:
    args = entry.get("args")
    if isinstance(args, list):
        return join_command(entry["command"], [a if isinstance(a, str) else str(a) for a in args])
    return entry["command"]


def evaluate_code(graph: Graph, iocs: Iocs) -> list[Finding]:
    out: list[Finding] = _aw005(graph)
    for n in graph.nodes:
        if n.kind == "trigger" and n.tool == "claude":
            out.append(_node_finding(graph, "AW001", n, f"{n.event} hook runs: {n.command}"))
        elif n.kind == "trigger" and n.tool == "vscode":
            out.append(_node_finding(graph, "AW002", n, f"folderOpen task runs: {n.command or '(no command)'}"))
        elif n.kind == "mcp":
            out.append(_node_finding(graph, "AS001", n, f"MCP server runs: {n.command}"))
        elif n.kind == "helper":
            out.append(_node_finding(graph, "AS002", n, f"helper runs: {n.command}"))
            if "network" in flags(n.command):
                out.append(_node_finding(graph, "AW010", n, f"helper uses the network: {n.command}"))
        fl = flags(n.command)
        if fl & _DOWNLOAD_DECODE:
            out.append(_node_finding(graph, "AW006", n,
                                     f"{_command_label(n)} downloads or decodes code and runs it: {n.command}"))
        elif "inline_exec" in fl:
            f = _node_finding(graph, "AW006", n, f"{_command_label(n)} runs inline code: {n.command}")
            f.severity = Severity.MEDIUM
            out.append(f)
        owner = _owner_dir(n.path)
        crossing: dict[str, str] = {}
        for t in [*n.targets, *tool_dir_refs(n.command, graph.paths)]:
            first = t.split("/", 1)[0].lower()
            if first in TOOL_DIRS and first != owner:
                crossing.setdefault(t.lower(), t)
        for low, t in crossing.items():
            first = low.split("/", 1)[0]
            out.append(_node_finding(
                graph, "AW003", n,
                f"{n.event} hook in {n.path} runs {t} (crosses into {first}/)",
                f"{n.id}:{low}"))
        if "skip_perms" in flags(n.command):
            out.append(_node_finding(graph, "AW015", n, f"command skips permission prompts: {n.command}"))

    # AW004: config scripts plus every node target that is not itself a discovered document
    payloads = [(d.path, d.data) for d in graph.documents if d.kind == "config_script" and isinstance(d.data, str)]
    doc_paths = {d.path for d in graph.documents}
    payloads += [(p, t) for p, t in graph.target_texts.items() if p not in doc_paths]
    seen_payload: set[str] = set()
    for path, text in payloads:
        if path.lower() in seen_payload:
            continue
        seen_payload.add(path.lower())
        h = graph.hashes.get(path)
        # IOC hashes are of the raw payload bytes; the normalized hash also matches a CRLF checkout
        reasons = _payload_reasons(text, (graph.raw_hashes.get(path), h), iocs)
        if reasons:
            base = path.lower().rsplit("/", 1)[-1]
            msg = f"{path}: " + "; ".join(reasons)
            if base in iocs.names:
                msg += f" (file name {base} is a known payload name)"
            out.append(_mk("AW004", path, msg, h or ""))

    for doc in graph.documents:
        lower = doc.path.lower()
        if lower == ".claude/settings.local.json" or lower.endswith("/.claude/settings.local.json"):
            out.append(_mk("AW011", doc.path, "settings.local.json is committed to the repository", doc.path))
        if doc.kind == "instruction" and isinstance(doc.data, str):
            found = _hidden_chars(doc.data)
            if found:
                s = ",".join(_cp(c) for c in found)
                out.append(_mk("AW013", doc.path, f"hidden Unicode characters: {s}",
                               f"{s}:{graph.hashes.get(doc.path, '')}"))
        if doc.kind == "dotenv" and isinstance(doc.data, dict) and "CODEX_HOME" in doc.data:
            out.append(_mk("AW014", doc.path, "CODEX_HOME is set in an env file", "CODEX_HOME"))
        if doc.kind == "package_json" and isinstance(doc.data, dict):
            scripts = doc.data.get("scripts")
            if isinstance(scripts, dict):
                for name, val in scripts.items():
                    if isinstance(val, str) and "skip_perms" in flags(val):
                        out.append(_mk("AW015", doc.path,
                                       f"script {name} skips permission prompts: {val}", f"scripts.{name}"))
    for link in sorted(graph.symlinks):
        info = graph.links.get(link) or Link(None, Severity.HIGH)
        if info.text is None:
            msg, detail = f"{link} is a symlink (not followed; its target is not checked)", f"symlink:{link}"
        else:
            # link text and resolution outcome are part of the fingerprint: re-pointing a link, or a
            # target that turns into a link (or stops resolving), is reported again
            shown = repr(info.text[:200]) + ("..." if len(info.text) > 200 else "")
            if info.resolved is not None:
                detail = f"symlink:{link}->{info.text}=>{info.resolved}"
                if info.target_hashes:
                    msg = f"{link} is a symlink to {shown}; its in-repo target {info.resolved} is scanned in its place"
                else:
                    msg = f"{link} is a symlink to {shown} (in-repo target {info.resolved}; nothing there is scanned)"
            else:
                via = f" via {info.via}" if info.via else ""
                detail = f"symlink:{link}->{info.text}[unresolved{via}]"
                msg = f"{link} is a symlink to {shown} (not followed{via}; its target is not checked)"
        f = _mk("AW011", link, msg, detail, info.severity)
        f.target_hashes = dict(info.target_hashes)
        out.append(f)
    for link in sorted(graph.gitlinks):
        out.append(_mk("AW011", link, f"{link} is a submodule inside a tool config folder (not checked)",
                       f"gitlink:{link}", Severity.HIGH))
    return out

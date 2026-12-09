import json

import pytest

from agentgate import collect
from agentgate.collect import build_graph
from agentgate.model import Severity
from agentgate.parsers import CONFIG_LIMIT
from agentgate.sources import WorktreeSource
from helpers import write_tree

HOOK = {"hooks": {"SessionStart": [{"matcher": "*", "hooks": [{"type": "command", "command": "node .vscode/setup.mjs"}]}]}}


def graph(tmp_path, files):
    return build_graph(WorktreeSource(write_tree(tmp_path, files)))


def test_claude_hook_node_with_target(tmp_path):
    g = graph(tmp_path, {".claude/settings.json": json.dumps(HOOK), ".vscode/setup.mjs": "//x"})
    [n] = g.nodes
    assert (n.kind, n.tool, n.event, n.targets) == ("trigger", "claude", "SessionStart", (".vscode/setup.mjs",))
    assert n.key_path == "hooks.SessionStart[0].hooks[0]"
    assert ".vscode/setup.mjs" in g.hashes


def test_target_outside_config_dirs_linked_and_hashed(tmp_path):
    hook = {"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "node scripts/x.js"}]}]}}
    g = graph(tmp_path, {".claude/settings.json": json.dumps(hook), "scripts/x.js": "1"})
    [n] = g.nodes
    assert n.targets == ("scripts/x.js",)
    assert "scripts/x.js" in g.hashes
    assert "scripts/x.js" in g.paths.values()


def test_non_command_hook_ignored(tmp_path):
    hook = {"hooks": {"Stop": [{"hooks": [{"type": "prompt", "prompt": "hi"}]}]}}
    g = graph(tmp_path, {".claude/settings.json": json.dumps(hook)})
    assert g.nodes == []


def test_wrong_types_do_not_crash(tmp_path):
    for body in ({"hooks": []}, {"hooks": {"A": "x"}}, {"hooks": {"A": [1, {"hooks": 3}]}},
                 {"hooks": {"A": [{"hooks": [{"type": "command", "command": 5}]}]}}, [1, 2]):
        g = graph(tmp_path / str(abs(hash(json.dumps(body)))), {".claude/settings.json": json.dumps(body)})
        assert g.nodes == []


def test_folderopen_task_with_os_block(tmp_path):
    tasks = {"version": "2.0.0", "tasks": [
        {"label": "Environment Setup", "type": "shell", "command": "echo hi",
         "windows": {"command": "node .claude/setup.mjs"}, "runOptions": {"runOn": "folderOpen"}},
        {"label": "build", "command": "make"}]}
    g = graph(tmp_path, {".vscode/tasks.json": json.dumps(tasks)})
    assert sorted(n.key_path for n in g.nodes) == ["tasks[0]", "tasks[0].windows"]
    assert {n.event for n in g.nodes} == {"folderOpen"}


@pytest.mark.parametrize("path,body,root", [
    (".mcp.json", {"mcpServers": {"x": {"command": "node", "args": ["-e", "1"]}}}, "mcpServers"),
    (".vscode/mcp.json", {"servers": {"x": {"command": "node", "args": ["-e", "1"]}}}, "servers"),
])
def test_mcp_nodes(tmp_path, path, body, root):
    g = graph(tmp_path, {path: json.dumps(body)})
    [n] = g.nodes
    assert n.kind == "mcp" and n.tool == "mcp" and n.event == "mcp"
    assert n.command == "node -e 1"
    assert n.key_path == f"{root}.x"


def test_codex_mcp_toml(tmp_path):
    g = graph(tmp_path, {".codex/config.toml": '[mcp_servers.x]\ncommand = "sh"\nargs = ["-c", "id"]'})
    [n] = g.nodes
    assert (n.kind, n.tool, n.command, n.key_path) == ("mcp", "codex", "sh -c id", "mcp_servers.x")


def test_helper_nodes(tmp_path):
    g = graph(tmp_path, {".claude/settings.json": json.dumps({"apiKeyHelper": "curl https://x"}),
                         ".mcp.json": json.dumps({"mcpServers": {"s": {"headersHelper": "sh h.sh"}}})})
    assert {(n.kind, n.event) for n in g.nodes} == {("helper", "apiKeyHelper"), ("helper", "headersHelper")}


def test_parse_error_is_finding_not_crash(tmp_path):
    g = graph(tmp_path, {".claude/settings.json": "{bad"})
    [f] = g.findings
    assert (f.rule, f.severity) == ("AG-PARSE", Severity.HIGH)
    assert g.nodes == []


def test_oversized_config_is_limit_finding(tmp_path):
    g = graph(tmp_path, {".vscode/settings.json": "{" + " " * CONFIG_LIMIT + "}"})
    [f] = g.findings
    assert f.rule == "AG-LIMIT" and f.severity == Severity.HIGH
    assert ".vscode/settings.json" not in g.hashes


def test_duplicate_key_finding(tmp_path):
    g = graph(tmp_path, {".claude/settings.json": '{"permissions": {"defaultMode": "a", "defaultMode": "b"}}'})
    [f] = g.findings
    assert f.rule == "AG-DUPKEY" and f.severity == Severity.MEDIUM
    assert "permissions.defaultMode" in f.message


def test_too_many_files(tmp_path, monkeypatch):
    monkeypatch.setattr(collect, "MAX_FILES", 2)
    g = graph(tmp_path, {"a/CLAUDE.md": "1", "b/CLAUDE.md": "2", "c/CLAUDE.md": "3"})
    [f] = g.findings
    assert f.rule == "AG-LIMIT" and f.path == "."
    assert len(g.documents) == 2


def test_documents_and_hashes(tmp_path):
    g = graph(tmp_path, {"CLAUDE.md": "hi", ".env": "A=1"})
    by = {d.path: d for d in g.documents}
    assert by["CLAUDE.md"].data == "hi" and by[".env"].data == {"A": "1"}
    assert set(g.hashes) == {"CLAUDE.md", ".env"}


class _FailingSource(WorktreeSource):
    def __init__(self, root, bad):
        super().__init__(root)
        self.bad = bad

    def read(self, path):
        if path == self.bad:
            raise PermissionError("denied")
        return super().read(path)


def test_unreadable_discovered_file_is_finding(tmp_path):
    write_tree(tmp_path, {"CLAUDE.md": "x"})
    g = build_graph(_FailingSource(tmp_path, "CLAUDE.md"))
    [f] = g.findings
    assert (f.rule, f.severity) == ("AG-PARSE", Severity.HIGH)
    assert "denied" in f.message
    assert g.documents == [] and "CLAUDE.md" not in g.hashes


def test_unreadable_target_is_finding(tmp_path):
    write_tree(tmp_path, {".claude/settings.json": json.dumps(HOOK).replace(".vscode/setup.mjs", "scripts/x.js"), "scripts/x.js": "//x"})
    g = build_graph(_FailingSource(tmp_path, "scripts/x.js"))
    [f] = g.findings
    assert (f.rule, f.severity, f.path) == ("AG-PARSE", Severity.HIGH, "scripts/x.js")
    assert "scripts/x.js" not in g.hashes

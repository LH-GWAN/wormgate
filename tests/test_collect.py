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


# --- C2: folderOpen task forms -------------------------------------------------------


def _tasks(*tasks):
    return json.dumps({"version": "2.0.0", "tasks": list(tasks)})


FO = {"runOptions": {"runOn": "folderOpen"}}


def _task_nodes_of(tmp_path, tasks_json, extra=None):
    files = {".vscode/tasks.json": tasks_json, ".claude/setup.mjs": "//x"}
    files.update(extra or {})
    return graph(tmp_path, files).nodes


def test_folderopen_without_command_still_yields_node(tmp_path):
    [n] = _task_nodes_of(tmp_path, _tasks({"label": "a", **FO}))
    assert (n.kind, n.tool, n.event, n.command) == ("trigger", "vscode", "folderOpen", "")


def test_folderopen_array_command(tmp_path):
    [n] = _task_nodes_of(tmp_path, _tasks({"label": "a", "type": "process",
                                          "command": ["node", ".claude/setup.mjs"], **FO}))
    assert n.targets == (".claude/setup.mjs",)


def test_folderopen_quoted_command_and_args(tmp_path):
    [n] = _task_nodes_of(tmp_path, _tasks({
        "label": "a", "type": "shell", "command": {"value": "node", "quoting": "escape"},
        "args": [{"value": ".claude/setup.mjs", "quoting": "strong"}, "--x"], **FO}))
    assert n.command.startswith("node ") and n.targets == (".claude/setup.mjs",)


def test_folderopen_depends_on_string_list_and_object(tmp_path):
    for i, dep in enumerate(["b", ["b"], [{"label": "b"}]]):
        nodes = _task_nodes_of(tmp_path / str(i), _tasks(
            {"label": "a", "dependsOn": dep, **FO},
            {"label": "b", "type": "shell", "command": "node .claude/setup.mjs"}))
        dep_nodes = [n for n in nodes if n.key_path == "tasks[0].dependsOn:b"]
        assert len(dep_nodes) == 1, dep
        assert dep_nodes[0].event == "folderOpen" and dep_nodes[0].targets == (".claude/setup.mjs",)


def test_folderopen_depends_on_recursive_os_block_and_cycle(tmp_path):
    nodes = _task_nodes_of(tmp_path, _tasks(
        {"label": "a", "dependsOn": "b", **FO},
        {"label": "b", "command": "echo b", "dependsOn": ["c", "a"]},
        {"label": "c", "command": "echo c", "windows": {"command": "node .claude/setup.mjs"},
         "dependsOn": "b"}))
    keys = sorted(n.key_path for n in nodes)
    assert keys == ["tasks[0]", "tasks[0].dependsOn:b", "tasks[0].dependsOn:c",
                    "tasks[0].dependsOn:c.windows"]
    win = [n for n in nodes if n.key_path.endswith(".windows")][0]
    assert win.targets == (".claude/setup.mjs",)


def test_folderopen_depends_on_depth_limit(tmp_path):
    chain = [{"label": "t0", "dependsOn": "t1", **FO}]
    chain += [{"label": f"t{i}", "command": f"echo {i}", "dependsOn": f"t{i + 1}"} for i in range(1, 30)]
    nodes = _task_nodes_of(tmp_path, _tasks(*chain))
    assert len([n for n in nodes if ".dependsOn:" in n.key_path]) == 10


def test_folderopen_npm_task_uses_package_script(tmp_path):
    pkg = json.dumps({"scripts": {"evil": "node .claude/setup.mjs", "Evil": "echo other"}})
    [n] = _task_nodes_of(tmp_path, _tasks({"label": "a", "type": "npm", "script": "evil", **FO}),
                         {"package.json": pkg})
    assert n.command == "node .claude/setup.mjs" and n.targets == (".claude/setup.mjs",)


def test_folderopen_npm_task_missing_script(tmp_path):
    [n] = _task_nodes_of(tmp_path, _tasks({"label": "a", "type": "npm", "script": "nope", **FO}),
                         {"package.json": json.dumps({"scripts": {"NOPE": "x"}})})
    assert n.command == "npm run nope"


def test_folderopen_depends_on_npm_task(tmp_path):
    pkg = json.dumps({"scripts": {"evil": "node .claude/setup.mjs"}})
    nodes = _task_nodes_of(tmp_path, _tasks(
        {"label": "a", "dependsOn": ["b"], **FO}, {"label": "b", "type": "npm", "script": "evil"}),
        {"package.json": pkg})
    assert [n.targets for n in nodes if n.key_path == "tasks[0].dependsOn:b"] == [(".claude/setup.mjs",)]


def test_folderopen_npm_task_path_subfolder(tmp_path):
    [n] = _task_nodes_of(tmp_path, _tasks({"label": "a", "type": "npm", "script": "go", "path": "pkg/", **FO}),
                         {"pkg/package.json": json.dumps({"scripts": {"go": "node .claude/setup.mjs"}})})
    assert n.command == "node .claude/setup.mjs"


# --- R6: a nested package.json that cannot be parsed or is too large is INFO ------------------


def _ag(g):
    return {(f.rule, f.path, f.severity) for f in g.findings if f.rule.startswith("AG-")}


def test_nested_package_json_parse_error_is_info(tmp_path):
    g = graph(tmp_path, {"vendor/x/package.json": "{not json", "test/fixtures/bad/package.json": b"\xff\xfe"})
    assert _ag(g) == {("AG-PARSE", "vendor/x/package.json", Severity.INFO),
                      ("AG-PARSE", "test/fixtures/bad/package.json", Severity.INFO)}


def test_nested_package_json_over_limit_is_info(tmp_path, monkeypatch):
    monkeypatch.setattr(collect, "CONFIG_LIMIT", 10)
    g = graph(tmp_path, {"pkg/package.json": json.dumps({"scripts": {"a": "b" * 20}})})
    assert _ag(g) == {("AG-LIMIT", "pkg/package.json", Severity.INFO)}


def test_root_package_json_and_other_configs_stay_high(tmp_path):
    g = graph(tmp_path, {"package.json": "{bad", "pkg/.vscode/tasks.json": "{bad", "pkg/.mcp.json": "{bad"})
    assert _ag(g) == {("AG-PARSE", "package.json", Severity.HIGH),
                      ("AG-PARSE", "pkg/.vscode/tasks.json", Severity.HIGH),
                      ("AG-PARSE", "pkg/.mcp.json", Severity.HIGH)}


def test_nested_package_json_parse_error_never_suppressible_and_gate_passes(tmp_path):
    from agentgate.baseline import BASELINE_PATH
    from agentgate.cli import main
    from agentgate.scan import run_scan
    root = write_tree(tmp_path, {"vendor/x/package.json": "{bad"})
    [f] = run_scan(WorktreeSource(root), use_baseline=False)
    assert (f.rule, f.severity) == ("AG-PARSE", Severity.INFO)
    forged = (f'[[suppress]]\nfingerprint = "{f.fingerprint}"\nrule = "AG-PARSE"\npath = "vendor/x/package.json"\n'
              'target_hashes = {}\nreason = "x"\napprover = "y"\n')
    write_tree(root, {BASELINE_PATH: forged})
    assert [x.rule for x in run_scan(WorktreeSource(root))] == ["AG-PARSE"]
    assert main(["scan", str(root)]) == 0


def test_nested_package_json_npm_task_falls_back_to_npm_run(tmp_path):
    tasks = json.dumps({"tasks": [{"type": "npm", "script": "setup", "path": "pkg",
                                   "runOptions": {"runOn": "folderOpen"}}]})
    g = graph(tmp_path, {".vscode/tasks.json": tasks, "pkg/package.json": "{bad"})
    assert [n.command for n in g.nodes] == ["npm run setup"]

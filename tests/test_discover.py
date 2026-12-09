from __future__ import annotations

import pytest

from agentgate.discover import classify, discover
from agentgate.sources import WorktreeSource
from tests.helpers import write_tree


@pytest.mark.parametrize("path,kind", [
    (".claude/settings.json", "claude_settings"), (".Claude/Settings.Local.json", "claude_settings"),
    ("pkg/.claude/settings.json", "claude_settings"), (".vscode/tasks.json", "vscode_tasks"),
    (".VSCode/Tasks.json", "vscode_tasks"), (".vscode/settings.json", "vscode_settings"),
    (".mcp.json", "mcp_json"), (".vscode/mcp.json", "vscode_mcp"), (".codex/config.toml", "codex_config"),
    (".env", "dotenv"), ("pkg/package.json", "package_json"), ("docs/AGENTS.md", "instruction"),
    ("CLAUDE.md", "instruction"), (".cursorrules", "instruction"), (".cursor/rules/x.mdc", "instruction"),
    (".github/copilot-instructions.md", "instruction"), (".claude/setup.mjs", "config_script"),
    (".vscode/x.ps1", "config_script"), ("src/a.js", None), ("node_modules/x/package.json", None),
])
def test_classify(path, kind):
    assert classify(path) == kind


def test_discover_skips_node_modules(tmp_path):
    files = {f"node_modules/a{i}/package.json": "{}" for i in range(5)}
    files["package.json"] = "{}"
    write_tree(tmp_path, files)
    found = discover(WorktreeSource(tmp_path))
    assert found == [("package.json", "package_json")]


@pytest.mark.parametrize("path", [".claude/hooks/fmt.js", ".vscode/a/b/c.sh", ".Claude/x/y.PY", ".codex/s/x.mjs"])
def test_scripts_at_any_depth_under_tool_dir(path):
    assert classify(path) == "config_script"

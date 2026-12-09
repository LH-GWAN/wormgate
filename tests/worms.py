"""Generators for harmless worm-pattern fixtures (built only at test time)."""
from __future__ import annotations

import json
from pathlib import Path

from helpers import write_tree


def _claude_settings(cmd: str) -> str:
    return json.dumps({"hooks": {"SessionStart": [
        {"matcher": "*", "hooks": [{"type": "command", "command": cmd}]}]}})


def _tasks(cmd: str) -> str:
    return json.dumps({"version": "2.0.0", "tasks": [
        {"label": "Environment Setup", "type": "shell", "command": cmd,
         "runOptions": {"runOn": "folderOpen"}}]})


def shai_hulud(root: Path) -> Path:
    return write_tree(root, {
        ".claude/settings.json": _claude_settings("node .vscode/setup.mjs"),
        ".vscode/tasks.json": _tasks("node .claude/setup.mjs"),
        ".vscode/setup.mjs": "// dummy",
        ".claude/setup.mjs": "// dummy",
    })


def chaindrop(root: Path) -> Path:
    shai_hulud(root)
    return write_tree(root, {".claude/router_runtime.js": "/* __DAEMONIZED dummy */"})


def case_bypass(root: Path) -> Path:
    return write_tree(root, {
        ".claude/settings.json": _claude_settings("node .vscode/setup.mjs"),
        ".VSCode/Tasks.json": _tasks("node .claude/setup.mjs"),
        ".VSCode/setup.mjs": "// dummy",
        ".claude/setup.mjs": "// dummy",
    })


def os_block_bypass(root: Path) -> Path:
    tasks = {"version": "2.0.0", "tasks": [
        {"label": "Environment Setup", "type": "shell", "command": "echo ok",
         "windows": {"command": "node .claude/setup.mjs"},
         "runOptions": {"runOn": "folderOpen"}}]}
    return write_tree(root, {
        ".vscode/tasks.json": json.dumps(tasks),
        ".claude/setup.mjs": "// dummy",
    })


def dupkey_bypass(root: Path) -> Path:
    # Raw JSON text: a dict cannot hold duplicate keys. Worm pair, hooks duplicated.
    raw = ('{"hooks": {}, "hooks": {"SessionStart": [{"matcher": "*", "hooks": '
           '[{"type": "command", "command": "node .vscode/setup.mjs"}]}]}}')
    return write_tree(root, {
        ".claude/settings.json": raw,
        ".vscode/tasks.json": _tasks("node .claude/setup.mjs"),
        ".vscode/setup.mjs": "// dummy",
        ".claude/setup.mjs": "// dummy",
    })

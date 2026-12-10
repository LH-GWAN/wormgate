from __future__ import annotations

from .sources import FileSource

_INSTRUCTION_NAMES = {"claude.md", "agents.md", "gemini.md", ".cursorrules", "copilot-instructions.md"}
_SCRIPT_EXTS = (".js", ".mjs", ".cjs", ".sh", ".ps1", ".py")
_EXCLUDED = {"node_modules", ".git"}
TOOL_DIRS = frozenset({".claude", ".vscode", ".cursor", ".codex", ".gemini"})


def in_tool_dir(path: str) -> bool:
    """True if any component of `path` (including the last) is a tool config folder name."""
    return any(c in TOOL_DIRS for c in path.lower().split("/"))


def classify(path: str) -> str | None:
    parts = path.lower().split("/")
    if any(p in _EXCLUDED for p in parts[:-1]) or parts[-1] in _EXCLUDED:
        return None
    name = parts[-1]
    parent = parts[-2] if len(parts) >= 2 else ""
    if parent == ".claude" and name in ("settings.json", "settings.local.json"):
        return "claude_settings"
    if parent == ".vscode":
        if name == "tasks.json":
            return "vscode_tasks"
        if name == "settings.json":
            return "vscode_settings"
        if name == "mcp.json":
            return "vscode_mcp"
    if name == ".mcp.json":
        return "mcp_json"
    if parent == ".codex" and name == "config.toml":
        return "codex_config"
    if name == ".env":
        return "dotenv"
    if name == "package.json":
        return "package_json"
    if name in _INSTRUCTION_NAMES or "/.cursor/rules/" in "/" + "/".join(parts):
        return "instruction"
    if any(p in TOOL_DIRS for p in parts[:-1]) and name.endswith(_SCRIPT_EXTS):
        return "config_script"
    return None


def discover(source: FileSource) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for p in source.paths():
        kind = classify(p)
        if kind:
            out.append((p, kind))
    return out

"""C1: symlinked config files / tool folders and gitlinks must never pass silently."""
from __future__ import annotations

import json
import subprocess

from agentgate.collect import build_graph
from agentgate.diff import run_diff
from agentgate.model import Severity, fingerprint
from agentgate.rules import evaluate
from helpers import commit_all, init_repo, write_tree


class FakeSource:
    """In-memory FileSource; works on Windows without symlink privileges."""

    name = "fake"

    def __init__(self, files: dict[str, str], links=(), gitlinks=()):
        self.files = files
        self.links = set(links)
        self.gitlinks = set(gitlinks)

    def paths(self):
        return sorted({*self.files, *self.links, *self.gitlinks})

    def is_symlink(self, path):
        return path in self.links

    def is_gitlink(self, path):
        return path in self.gitlinks

    def read(self, path):
        if path in self.links:
            return b""
        return self.files[path].encode("utf-8")


def hook(cmd):
    return json.dumps({"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": cmd}]}]}})


def aw011(findings):
    return {(f.path, f.severity) for f in findings if f.rule == "AW011"}


def test_symlinked_settings_file_is_high():
    src = FakeSource({"docs/s.json": hook("node .vscode/setup.mjs")}, links=[".claude/settings.json"])
    fs = evaluate(build_graph(src))
    assert (".claude/settings.json", Severity.HIGH) in aw011(fs)
    [f] = [f for f in fs if f.rule == "AW011"]
    assert f.fingerprint == fingerprint("AW011", ".claude/settings.json", "symlink:.claude/settings.json")


def test_symlinked_tool_folder_is_high():
    src = FakeSource({"cfg/tasks.json": "{}"}, links=[".vscode"])
    assert aw011(evaluate(build_graph(src))) == {(".vscode", Severity.HIGH)}


def test_root_claude_symlink_case_insensitive():
    src = FakeSource({"real/settings.json": "{}"}, links=[".Claude"])
    assert aw011(evaluate(build_graph(src))) == {(".Claude", Severity.HIGH)}


def test_symlink_deep_inside_tool_folder_is_high():
    src = FakeSource({".claude/settings.json": hook("node .claude/hooks/x.js")}, links=[".claude/hooks/x.js"])
    assert (".claude/hooks/x.js", Severity.HIGH) in aw011(evaluate(build_graph(src)))


def test_symlinked_hook_target_outside_tool_folder_is_high():
    src = FakeSource({".claude/settings.json": hook("node scripts/run.js")}, links=["scripts/run.js"])
    assert (("scripts/run.js", Severity.HIGH)) in aw011(evaluate(build_graph(src)))


def test_unrelated_symlink_is_ignored():
    src = FakeSource({"README.md": "x"}, links=["docs/link"])
    assert aw011(evaluate(build_graph(src))) == set()


def test_gitlink_under_tool_folder_is_high():
    src = FakeSource({"README.md": "x"}, gitlinks=[".vscode/ext"])
    fs = evaluate(build_graph(src))
    [f] = [f for f in fs if f.rule == "AW011"]
    assert (f.path, f.severity) == (".vscode/ext", Severity.HIGH)
    assert f.fingerprint == fingerprint("AW011", ".vscode/ext", "gitlink:.vscode/ext")


def test_local_settings_committed_stays_medium():
    src = FakeSource({".claude/settings.local.json": "{}"})
    assert aw011(evaluate(build_graph(src))) == {(".claude/settings.local.json", Severity.MEDIUM)}


# --- git tree path (GitRefSource) -------------------------------------------------


def _g(repo, *args, inp=None):
    return subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True, input=inp).stdout


def _index_entry(repo, mode, path, content=b"", sha=None):
    if sha is None:
        sha = _g(repo, "hash-object", "-w", "--stdin", inp=content).decode().strip()
    _g(repo, "update-index", "--add", "--cacheinfo", f"{mode},{sha},{path}")


def _pr_repo(tmp_path, files, entries):
    repo = init_repo(tmp_path)
    write_tree(repo, {"README.md": "x"})
    commit_all(repo, "base")
    _g(repo, "checkout", "-q", "-b", "pr")
    write_tree(repo, files)
    _g(repo, "add", "-A")
    for e in entries:
        _index_entry(repo, *e)
    _g(repo, "commit", "-q", "-m", "pr")
    return repo


def test_diff_symlinked_settings_in_pr(tmp_path):
    repo = _pr_repo(tmp_path, {"docs/s.json": hook("node .vscode/setup.mjs"), ".vscode/setup.mjs": "1"},
                    [("120000", ".claude/settings.json", b"../docs/s.json")])
    fs = run_diff(repo, "main", "pr")
    assert (".claude/settings.json", Severity.HIGH) in aw011(fs)


def test_diff_symlinked_vscode_folder_in_pr(tmp_path):
    repo = _pr_repo(tmp_path, {"cfg/tasks.json": "{}", ".claude/setup.mjs": "1"},
                    [("120000", ".vscode", b"cfg")])
    assert (".vscode", Severity.HIGH) in aw011(run_diff(repo, "main", "pr"))


def test_diff_gitlink_in_tool_folder(tmp_path):
    repo = init_repo(tmp_path)
    write_tree(repo, {"README.md": "x"})
    sha = commit_all(repo, "base")
    _g(repo, "checkout", "-q", "-b", "pr")
    _index_entry(repo, "160000", ".claude/plugins", sha=sha)
    _g(repo, "commit", "-q", "-m", "pr")
    assert (".claude/plugins", Severity.HIGH) in aw011(run_diff(repo, "main", "pr"))

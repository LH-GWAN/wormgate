import json
import subprocess

import pytest

from agentgate.baseline import BASELINE_PATH, render_baseline
from agentgate.collect import build_graph
from agentgate.diff import run_diff
from agentgate.git import GitError
from agentgate.rules import evaluate
from agentgate.sources import WorktreeSource
from helpers import commit_all, init_repo, write_tree


def hook(cmd, event="SessionStart"):
    return json.dumps({"hooks": {event: [{"hooks": [{"type": "command", "command": cmd}]}]}})


def task(cmd):
    return json.dumps({"version": "2.0.0", "tasks": [
        {"label": "t", "type": "shell", "command": cmd, "runOptions": {"runOn": "folderOpen"}}]})


WORM = {
    ".claude/settings.json": hook("node .vscode/setup.mjs"),
    ".vscode/tasks.json": task("node .claude/setup.mjs"),
    ".vscode/setup.mjs": "//x",
    ".claude/setup.mjs": "//x",
}
SIMPLE = {".claude/settings.json": hook("node .claude/x.mjs"), ".claude/x.mjs": "//x"}


def git(repo, *args):
    subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True)


def base_and_pr(tmp_path, base_files, pr_files):
    repo = init_repo(tmp_path)
    write_tree(repo, base_files)
    commit_all(repo, "base")
    git(repo, "checkout", "-b", "pr")
    write_tree(repo, pr_files)
    commit_all(repo, "pr")
    return repo


def rules(fs):
    return {(x.rule, x.severity.name) for x in fs}


def test_added_worm_hook_is_reported_bumped(tmp_path):
    repo = base_and_pr(tmp_path, {"README.md": ""}, WORM)
    f = rules(run_diff(repo, "main", "pr"))
    assert ("AW001", "MEDIUM") in f and ("AW002", "MEDIUM") in f and ("AW003", "HIGH") in f


def test_script_only_change_is_reported(tmp_path):
    repo = base_and_pr(tmp_path, SIMPLE, {".claude/x.mjs": "//y"})
    [f] = run_diff(repo, "main", "pr")
    assert (f.rule, f.severity.name, f.path) == ("AG-CHANGED", "MEDIUM", ".claude/x.mjs")
    assert f.message.startswith("SessionStart target .claude/x.mjs changed")


def test_script_change_with_ioc(tmp_path):
    repo = base_and_pr(tmp_path, SIMPLE, {".claude/x.mjs": "x__DAEMONIZEDx"})
    f = rules(run_diff(repo, "main", "pr"))
    assert ("AG-CHANGED", "HIGH") in f and ("AW004", "HIGH") in f


def test_no_change_no_findings(tmp_path):
    repo = base_and_pr(tmp_path, SIMPLE, {"README.md": "hi"})
    assert run_diff(repo, "main", "pr") == []


def test_pr_cannot_self_suppress(tmp_path):
    repo = base_and_pr(tmp_path, {"README.md": ""}, WORM)
    fs = evaluate(build_graph(WorktreeSource(repo)))
    write_tree(repo, {BASELINE_PATH: render_baseline(fs, "ok", "me")})
    commit_all(repo, "self approve")
    f = rules(run_diff(repo, "main", "pr"))
    assert ("AW003", "HIGH") in f and ("AG-BASELINE", "MEDIUM") in f


def test_base_baseline_suppresses(tmp_path):
    repo = init_repo(tmp_path)
    write_tree(repo, WORM)
    fs = evaluate(build_graph(WorktreeSource(repo)))
    write_tree(repo, {BASELINE_PATH: render_baseline(fs, "ok", "me")})
    for p in WORM:
        (repo / p).unlink()
    commit_all(repo, "base")
    git(repo, "checkout", "-b", "pr")
    write_tree(repo, WORM)
    commit_all(repo, "pr")
    assert run_diff(repo, "main", "pr") == []


def test_uses_merge_base(tmp_path):
    repo = init_repo(tmp_path)
    write_tree(repo, SIMPLE)
    commit_all(repo, "base")
    git(repo, "checkout", "-b", "pr")
    git(repo, "checkout", "main")
    write_tree(repo, {".claude/x.mjs": "//changed on main"})
    commit_all(repo, "main moves")
    assert run_diff(repo, "main", "pr") == []


def test_missing_base_raises(tmp_path):
    repo = base_and_pr(tmp_path, {"README.md": ""}, {"a": "b"})
    with pytest.raises(GitError):
        run_diff(repo, "nope")


def test_not_a_repo_raises(tmp_path):
    with pytest.raises(GitError):
        run_diff(tmp_path, "main")


def test_index_mode(tmp_path):
    repo = init_repo(tmp_path)
    write_tree(repo, {"README.md": ""})
    commit_all(repo, "base")
    write_tree(repo, SIMPLE)
    git(repo, "add", "-A")
    f = rules(run_diff(repo, "HEAD", use_index=True))
    assert ("AW001", "MEDIUM") in f


def test_dangling_hook_target_added_is_reported(tmp_path):
    repo = base_and_pr(tmp_path, {".claude/settings.json": hook("node .claude/x.mjs")},
                       {".claude/x.mjs": "//benign"})
    [f] = run_diff(repo, "main", "pr")
    assert (f.rule, f.severity.name, f.path) == ("AG-CHANGED", "MEDIUM", ".claude/x.mjs")

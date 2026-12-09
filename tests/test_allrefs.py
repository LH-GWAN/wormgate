import json
import subprocess

import pytest

import agentgate.allrefs as allrefs
from agentgate.allrefs import run_all_refs
from agentgate.baseline import BASELINE_PATH, render_baseline
from agentgate.git import GitError
from agentgate.rules import all_rule_meta, evaluate
from agentgate.collect import build_graph
from agentgate.sources import GitRefSource
from helpers import commit_all, init_repo, write_tree
from test_diff import WORM, git

WORMER = "claude@users.noreply.github.com"


def side_branch_repo(tmp_path):
    repo = init_repo(tmp_path)
    write_tree(repo, {"README.md": ""})
    commit_all(repo, "base")
    git(repo, "checkout", "-b", "feature/x")
    write_tree(repo, WORM)
    commit_all(repo, "worm")
    git(repo, "checkout", "main")
    return repo


def test_worm_only_on_side_branch(tmp_path):
    repo = side_branch_repo(tmp_path)
    fs = run_all_refs(repo)
    aw3 = [f for f in fs if f.rule == "AW003"]
    assert aw3
    assert all(f.refs == ["refs/heads/feature/x"] for f in aw3)


def test_branch_baseline_ignored(tmp_path):
    repo = side_branch_repo(tmp_path)
    git(repo, "checkout", "feature/x")
    fs = evaluate(build_graph(GitRefSource(repo, "HEAD")))
    write_tree(repo, {BASELINE_PATH: render_baseline(fs, "ok", "me")})
    commit_all(repo, "self-approve")
    git(repo, "checkout", "main")
    out = run_all_refs(repo)
    assert any(f.rule == "AW003" for f in out)


def test_g001_commit_signal(tmp_path):
    repo = init_repo(tmp_path)
    write_tree(repo, {".claude/settings.json": "{}"})
    commit_all(repo, "chore: update config", WORMER)
    out = [f for f in run_all_refs(repo) if f.rule == "G001"]
    assert len(out) == 1 and out[0].severity.name == "INFO"
    assert out[0].path == ".claude/settings.json"
    assert out[0].refs and len(out[0].refs[0]) == 40


def test_g001_not_for_other_subject(tmp_path):
    repo = init_repo(tmp_path)
    write_tree(repo, {".claude/settings.json": "{}"})
    commit_all(repo, "fix typo", WORMER)
    assert not [f for f in run_all_refs(repo) if f.rule == "G001"]


def test_g001_meta_registered():
    assert "G001" in all_rule_meta()


def test_same_commit_scanned_once(tmp_path, monkeypatch):
    repo = init_repo(tmp_path)
    write_tree(repo, WORM)
    commit_all(repo, "c")
    git(repo, "branch", "other")
    calls = []
    real = allrefs.build_graph

    def counting(src):
        calls.append(1)
        return real(src)

    monkeypatch.setattr(allrefs, "build_graph", counting)
    out = run_all_refs(repo, baseline_ref="main")
    aw3 = [f for f in out if f.rule == "AW003"]
    assert aw3[0].refs == ["refs/heads/main", "refs/heads/other"]
    # one baseline-less scan for the unique commit (baseline load does not build a graph)
    assert len(calls) == 1


def test_not_a_repo(tmp_path):
    with pytest.raises(GitError):
        run_all_refs(tmp_path)


def test_checked_out_branch_cannot_self_approve(tmp_path):
    repo = side_branch_repo(tmp_path)
    git(repo, "checkout", "feature/x")
    fs = evaluate(build_graph(GitRefSource(repo, "HEAD")))
    write_tree(repo, {BASELINE_PATH: render_baseline(fs, "ok", "me")})
    commit_all(repo, "self-approve")
    out = run_all_refs(repo)
    aw3 = [f for f in out if f.rule == "AW003"]
    assert aw3 and all("refs/heads/feature/x" in f.refs for f in aw3)

"""I9/I10/m3/m9: git invocation hardening and ref handling."""
from __future__ import annotations

import os
import stat
import subprocess

import pytest

import agentgate.git as agit
from agentgate.allrefs import run_all_refs
from agentgate.diff import run_diff
from agentgate.git import GitError, list_refs, merge_base, resolve
from agentgate.sources import GitRefSource
from helpers import commit_all, init_repo, write_tree
from test_diff import WORM


def _g(repo, *args, inp=None):
    return subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True, input=inp).stdout


# --- I9 ---------------------------------------------------------------------------------------


def test_branch_named_head_is_scanned(tmp_path):
    repo = init_repo(tmp_path)
    write_tree(repo, {"README.md": "x"})
    sha = commit_all(repo, "base")
    _g(repo, "branch", "evil/HEAD")
    _g(repo, "checkout", "-q", "evil/HEAD")
    write_tree(repo, WORM)
    commit_all(repo, "worm")
    _g(repo, "checkout", "-q", "main")
    _g(repo, "update-ref", "refs/remotes/origin/main", sha)
    _g(repo, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main")
    refs = list_refs(repo)
    assert "refs/heads/evil/HEAD" in refs
    assert "refs/remotes/origin/HEAD" not in refs
    aw3 = [f for f in run_all_refs(repo) if f.rule == "AW003"]
    assert aw3 and all(f.refs == ["refs/heads/evil/HEAD"] for f in aw3)


# --- I10 --------------------------------------------------------------------------------------


def test_run_pins_safe_config(monkeypatch, tmp_path):
    seen = []
    real = subprocess.run
    repo = init_repo(tmp_path)
    write_tree(repo, {"a": "1"})
    commit_all(repo, "c")
    monkeypatch.setattr(agit.subprocess, "run", lambda args, **kw: (seen.append(args), real(args, **kw))[1])
    agit.commit_log(repo)
    GitRefSource(repo, "main").read("a")
    for args in seen:
        joined = " ".join(args)
        for c in ("log.showSignature=false", "core.hooksPath=/dev/null", "diff.external=", "core.pager=cat",
                  "core.fsmonitor=false"):
            assert c in joined
    log = next(a for a in seen if "log" in a)
    assert {"--no-show-signature", "--no-textconv", "--no-ext-diff"} <= set(log)
    show = next(a for a in seen if "show" in a)
    assert "--no-textconv" in show and "--end-of-options" in show


def test_repo_config_cannot_launch_gpg_program(tmp_path):
    repo = init_repo(tmp_path / "repo")
    write_tree(repo, {"a.txt": "x"})
    parent = commit_all(repo, "c")
    tree = _g(repo, "rev-parse", "HEAD^{tree}").decode().strip()
    body = (f"tree {tree}\nparent {parent}\nauthor t <t@t> 1700000000 +0000\n"
            "committer t <t@t> 1700000000 +0000\n"
            "gpgsig -----BEGIN PGP SIGNATURE-----\n \n AAAA\n -----END PGP SIGNATURE-----\n\nsigned\n")
    sha = _g(repo, "hash-object", "-t", "commit", "-w", "--stdin", inp=body.encode()).decode().strip()
    _g(repo, "update-ref", "refs/heads/main", sha)
    marker = tmp_path / "PWNED"
    prog = tmp_path / "fakegpg.sh"
    prog.write_text(f"#!/bin/sh\necho ran > '{marker.as_posix()}'\nexit 1\n", newline="\n")
    os.chmod(prog, os.stat(prog).st_mode | stat.S_IEXEC)
    _g(repo, "config", "log.showSignature", "true")
    _g(repo, "config", "gpg.program", prog.as_posix())
    run_all_refs(repo)
    assert not marker.exists()


@pytest.mark.parametrize("ref", ["--output=x", "-h"])
def test_option_like_refs_rejected(tmp_path, ref):
    repo = init_repo(tmp_path)
    write_tree(repo, {"a": "1"})
    commit_all(repo, "c")
    with pytest.raises(GitError):
        resolve(repo, ref)
    with pytest.raises(GitError):
        GitRefSource(repo, ref).paths()
    with pytest.raises(GitError):
        merge_base(repo, ref, "main")
    with pytest.raises(GitError):
        run_diff(repo, ref, "main")
    assert not (repo / "x").exists()


# --- m3 ---------------------------------------------------------------------------------------


def test_tag_pointing_at_tree_is_skipped(tmp_path):
    repo = init_repo(tmp_path)
    write_tree(repo, WORM)
    commit_all(repo, "c")
    tree = _g(repo, "rev-parse", "HEAD^{tree}").decode().strip()
    _g(repo, "tag", "treetag", tree)
    assert any(f.rule == "AW003" for f in run_all_refs(repo))


# --- m9 ---------------------------------------------------------------------------------------


def test_bad_ref_message_hints_fetch_depth(tmp_path):
    repo = init_repo(tmp_path)
    write_tree(repo, {"a": "1"})
    commit_all(repo, "c")
    for call in (lambda: resolve(repo, "nope"), lambda: run_diff(repo, "nope"),
                 lambda: GitRefSource(repo, "nope").paths()):
        with pytest.raises(GitError) as ei:
            call()
        msg = str(ei.value)
        assert "'nope'" in msg and "fetch-depth: 0" in msg, msg

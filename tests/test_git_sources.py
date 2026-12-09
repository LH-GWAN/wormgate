from __future__ import annotations

import os
import subprocess

import pytest

import agentgate.git as agit
from agentgate.git import GitError, default_ref, git, is_repo, list_refs, merge_base, resolve
from agentgate.sources import GitRefSource, IndexSource, WorktreeSource
from tests.helpers import commit_all, init_repo, write_tree


def _raw(root, *args, input=None):
    return subprocess.run(["git", *args], cwd=root, check=True, capture_output=True, input=input).stdout


def test_worktree_skips_gitignored_local_settings(tmp_path):
    init_repo(tmp_path)
    write_tree(tmp_path, {
        ".gitignore": ".claude/settings.local.json\n",
        ".claude/settings.local.json": "{}",
        ".claude/settings.json": "{}",
    })
    paths = WorktreeSource(tmp_path).paths()
    assert ".claude/settings.local.json" not in paths
    assert ".claude/settings.json" in paths


def test_worktree_omits_deleted_tracked_files(tmp_path):
    init_repo(tmp_path)
    write_tree(tmp_path, {"a.txt": "1", "b.txt": "2"})
    commit_all(tmp_path, "c")
    (tmp_path / "a.txt").unlink()
    assert WorktreeSource(tmp_path).paths() == ["b.txt"]


def test_worktree_subdir_relative(tmp_path):
    init_repo(tmp_path)
    write_tree(tmp_path, {"sub/x.txt": "1", "top.txt": "2"})
    assert WorktreeSource(tmp_path / "sub").paths() == ["x.txt"]


def test_worktree_non_git_lists_all(tmp_path):
    write_tree(tmp_path, {"a.txt": "1", "d/b.txt": "2", ".git/config": "x"})
    src = WorktreeSource(tmp_path)
    assert sorted(src.paths()) == ["a.txt", "d/b.txt"]
    assert src.read("d/b.txt") == b"2"


def test_gitref_reads_old_content(tmp_path):
    init_repo(tmp_path)
    write_tree(tmp_path, {"a.txt": "1"})
    sha1 = commit_all(tmp_path, "one")
    write_tree(tmp_path, {"a.txt": "2"})
    sha2 = commit_all(tmp_path, "two")
    assert GitRefSource(tmp_path, sha1).read("a.txt") == b"1"
    assert GitRefSource(tmp_path, sha2).read("a.txt") == b"2"
    assert GitRefSource(tmp_path, sha1).paths() == ["a.txt"]


def test_index_sees_staged_not_unstaged(tmp_path):
    init_repo(tmp_path)
    write_tree(tmp_path, {"a.txt": "1"})
    commit_all(tmp_path, "one")
    write_tree(tmp_path, {"a.txt": "2", "new.txt": "n"})
    _raw(tmp_path, "add", "new.txt")
    write_tree(tmp_path, {"a.txt": "3"})
    src = IndexSource(tmp_path)
    assert sorted(src.paths()) == ["a.txt", "new.txt"]
    assert src.read("a.txt") == b"1"
    assert src.read("new.txt") == b"n"


def test_gitref_and_index_symlink(tmp_path):
    init_repo(tmp_path)
    write_tree(tmp_path, {"real/settings.json": "{}"})
    blob = _raw(tmp_path, "hash-object", "-w", "--stdin", input=b"real").decode().strip()
    _raw(tmp_path, "update-index", "--add", "--cacheinfo", f"120000,{blob},.claude")
    _raw(tmp_path, "add", "real")  # stage real/ only; commit_all's `add -A` would drop the index-only link
    _raw(tmp_path, "commit", "-q", "-m", "link")
    sha = _raw(tmp_path, "rev-parse", "HEAD").decode().strip()
    ref = GitRefSource(tmp_path, sha)
    assert ".claude" in ref.paths()
    assert ref.is_symlink(".claude") is True
    assert ref.is_symlink("real/settings.json") is False
    assert ref.read(".claude") == b""
    idx = IndexSource(tmp_path)
    assert idx.is_symlink(".claude") is True
    assert idx.read(".claude") == b""


def test_worktree_symlink_not_followed(tmp_path):
    write_tree(tmp_path, {"real/settings.json": "{}"})
    try:
        os.symlink("real", tmp_path / ".claude", target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    src = WorktreeSource(tmp_path)
    paths = src.paths()
    assert ".claude" in paths
    assert ".claude/settings.json" not in paths
    assert src.is_symlink(".claude") is True
    assert src.read(".claude") == b""


def test_git_error_on_bad_ref(tmp_path):
    with pytest.raises(GitError):
        resolve(init_repo(tmp_path), "nope")


def test_git_error_message_first_stderr_line(tmp_path):
    with pytest.raises(GitError) as ei:
        git(init_repo(tmp_path), "cat-file", "-p", "deadbeef")
    assert str(ei.value) and "\n" not in str(ei.value)


def test_git_uses_safe_flags(monkeypatch, tmp_path):
    seen = {}
    real = subprocess.run

    def fake(args, **kw):
        seen["args"] = args
        seen["env"] = kw.get("env")
        seen["shell"] = kw.get("shell")
        return real(args, **kw)

    monkeypatch.setattr(agit.subprocess, "run", fake)
    repo = init_repo(tmp_path)
    git(repo, "status")
    assert isinstance(seen["args"], list)
    assert "core.fsmonitor=false" in seen["args"]
    assert "--no-optional-locks" in seen["args"]
    assert seen["env"]["GIT_TERMINAL_PROMPT"] == "0"
    assert not seen["shell"]


def test_is_repo(tmp_path):
    assert not is_repo(tmp_path)
    init_repo(tmp_path)
    assert is_repo(tmp_path)


def test_merge_base_and_resolve(tmp_path):
    init_repo(tmp_path)
    write_tree(tmp_path, {"a": "1"})
    base = commit_all(tmp_path, "base")
    _raw(tmp_path, "checkout", "-q", "-b", "feat")
    write_tree(tmp_path, {"a": "2"})
    commit_all(tmp_path, "feat")
    assert merge_base(tmp_path, "main", "feat") == base
    assert resolve(tmp_path, "main") == base


def test_list_refs_excludes_remote_head(tmp_path):
    init_repo(tmp_path)
    write_tree(tmp_path, {"a": "1"})
    sha = commit_all(tmp_path, "c")
    _raw(tmp_path, "update-ref", "refs/remotes/origin/main", sha)
    _raw(tmp_path, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main")
    _raw(tmp_path, "tag", "v1")
    refs = list_refs(tmp_path)
    assert "refs/heads/main" in refs
    assert "refs/remotes/origin/main" in refs
    assert "refs/tags/v1" in refs
    assert not any(r.endswith("/HEAD") for r in refs)
    assert default_ref(tmp_path) == "refs/remotes/origin/main"


def test_default_ref_falls_back_to_HEAD(tmp_path):
    repo = init_repo(tmp_path)
    assert default_ref(repo) == "HEAD"


def test_commit_log(tmp_path):
    init_repo(tmp_path)
    write_tree(tmp_path, {"a.txt": "1", "d/b.txt": "2"})
    sha = commit_all(tmp_path, "first subject", author_email="x@y.z")
    log = agit.commit_log(tmp_path)
    assert len(log) == 1
    c = log[0]
    assert (c.sha, c.author_email, c.subject) == (sha, "x@y.z", "first subject")
    assert sorted(c.paths) == ["a.txt", "d/b.txt"]


def test_worktree_non_git_never_enters_node_modules(monkeypatch, tmp_path):
    write_tree(tmp_path, {"node_modules/a/x.js": "1", "NODE_MODULES/b.js": "1", "ok.txt": "1"})
    visited = []
    real = os.walk

    def spy(top, *a, **kw):
        for dp, dn, fn in real(top, *a, **kw):
            visited.append(dp)
            yield dp, dn, fn

    monkeypatch.setattr("agentgate.sources.os.walk", spy)
    assert WorktreeSource(tmp_path).paths() == ["ok.txt"]
    assert not any("node_modules" in v.lower() for v in visited)


def test_worktree_git_drops_node_modules_before_lexists(monkeypatch, tmp_path):
    init_repo(tmp_path)
    write_tree(tmp_path, {"node_modules/a/x.js": "1", "ok.txt": "1"})
    checked = []
    real = os.path.lexists
    monkeypatch.setattr("agentgate.sources.os.path.lexists", lambda p: (checked.append(p), real(p))[1])
    assert WorktreeSource(tmp_path).paths() == ["ok.txt"]
    assert not any("node_modules" in c for c in checked)


def test_gitref_and_index_subdirectory_root(tmp_path):
    init_repo(tmp_path)
    write_tree(tmp_path, {"sub/x.txt": "sx", "top.txt": "t"})
    sha = commit_all(tmp_path, "c")
    write_tree(tmp_path, {"sub/y.txt": "sy"})
    _raw(tmp_path, "add", "sub/y.txt")
    sub = tmp_path / "sub"
    ref = GitRefSource(sub, sha)
    assert ref.paths() == ["x.txt"]
    assert ref.read("x.txt") == b"sx"
    idx = IndexSource(sub)
    assert sorted(idx.paths()) == ["x.txt", "y.txt"]
    assert idx.read("x.txt") == b"sx"
    assert idx.read("y.txt") == b"sy"

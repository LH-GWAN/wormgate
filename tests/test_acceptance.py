import subprocess

import pytest

from agentgate.baseline import BASELINE_PATH, render_baseline
from agentgate.cli import main
from agentgate.diff import run_diff
from agentgate.scan import run_scan
from agentgate.sources import WorktreeSource
from helpers import commit_all, init_repo, write_tree
from worms import (case_bypass, chaindrop, dupkey_bypass, os_block_bypass,
                   shai_hulud)


def git(repo, *args):
    subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True)


@pytest.mark.parametrize("make,must", [
    (shai_hulud, {"AW003"}), (chaindrop, {"AW003", "AW004"}),
    (case_bypass, {"AW003"}), (os_block_bypass, {"AW003"}),
    (dupkey_bypass, {"AW003", "AG-DUPKEY"}),
])
def test_worm_patterns_fail_scan(tmp_path, make, must):
    root = make(tmp_path)
    assert main(["scan", str(root)]) == 1
    assert must <= {f.rule for f in run_scan(WorktreeSource(root))}


def test_worm_added_in_pr_fails_diff(tmp_path):
    repo = init_repo(tmp_path)
    write_tree(repo, {"README.md": "clean"})
    commit_all(repo, "base")
    git(repo, "checkout", "-b", "pr")
    chaindrop(repo)
    commit_all(repo, "pr")
    assert main(["diff", "--base", "main", "--head", "pr", str(repo)]) == 1


def test_script_swap_variant_detected_in_diff(tmp_path):
    repo = init_repo(tmp_path)
    shai_hulud(repo)
    fs = run_scan(WorktreeSource(repo), use_baseline=False)
    write_tree(repo, {BASELINE_PATH: render_baseline(fs, "approved", "test")})
    commit_all(repo, "base")
    git(repo, "checkout", "-b", "pr")
    write_tree(repo, {".vscode/setup.mjs": "// swapped __DAEMONIZED payload"})
    commit_all(repo, "pr")
    assert main(["diff", "--base", "main", "--head", "pr", str(repo)]) == 1
    assert any(f.rule == "AG-CHANGED" and f.severity.name == "HIGH"
               for f in run_diff(repo, "main", "pr"))

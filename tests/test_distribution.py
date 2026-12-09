from __future__ import annotations

import csv
import re
import subprocess
import sys
from pathlib import Path

from helpers import write_tree
from worms import shai_hulud

ROOT = Path(__file__).resolve().parent.parent


def test_precommit_entry():
    t = (ROOT / ".pre-commit-hooks.yaml").read_text(encoding="utf-8")
    assert "entry: agentgate diff --base HEAD --index" in t and "pass_filenames: false" in t
    assert "always_run: true" in t and "language: python" in t


def test_action_passes_inputs_via_env():
    t = (ROOT / "action.yml").read_text(encoding="utf-8")
    assert "fetch-depth: 0" in t
    assert "using: composite" in t
    for line in t.splitlines():
        if "${{ inputs." in line:  # inputs only in env definitions, if conditions, with args
            assert re.match(r"\s*([A-Z_]+|if|sarif_file|default):", line), line


def test_release_workflow_trusted_publishing():
    t = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
    assert "id-token: write" in t
    assert "pypa/gh-action-pypi-publish@release/v1" in t
    assert "python -m build" in t


def test_eval_corpus(tmp_path):
    corpus = tmp_path / "corpus"
    shai_hulud(corpus / "worm")
    write_tree(corpus / "clean", {"README.md": "hello"})
    out = tmp_path / "results.csv"
    r = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "eval_corpus.py"), str(corpus), "--out", str(out)],
        capture_output=True, text=True, check=True)
    assert r.stdout.strip().splitlines()[-1] == "high_rate=0.50"
    rows = list(csv.DictReader(out.open(encoding="utf-8", newline="")))
    assert [x["repo"] for x in rows] == ["clean", "worm"]
    assert list(rows[0]) == ["repo", "high", "medium", "info", "rules"]
    assert int(rows[1]["high"]) >= 1 and "AW003" in rows[1]["rules"].split(";")
    assert rows[0]["high"] == "0"

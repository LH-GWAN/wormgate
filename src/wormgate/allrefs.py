"""--all-refs mode: scan every branch/tag and flag worm-authored commits (G001)."""
from __future__ import annotations

import fnmatch
import re
from dataclasses import replace
from pathlib import Path

from .baseline import _key, apply_baseline, load_baseline
from .collect import build_graph
from .git import GitError, commit_log, default_ref, is_repo, list_refs, resolve
from .model import Finding, fingerprint, Severity
from .rules import evaluate
from .rules.code import Iocs
from .sources import GitRefSource

_WORM_EMAIL = "claude@users.noreply.github.com"
_SUBJECT = re.compile(r"^chore: update (config|dependencies)$")


def _matches(path: str) -> bool:
    low = path.lower()
    return fnmatch.fnmatchcase(low, ".claude/settings*.json") or low == ".vscode/tasks.json"


def _g001(repo: Path) -> list[Finding]:
    out: list[Finding] = []
    for c in commit_log(repo):
        if c.author_email.lower() != _WORM_EMAIL or not _SUBJECT.match(c.subject):
            continue
        path = next((p for p in c.paths if _matches(p)), None)
        if path is None:
            continue
        out.append(Finding(
            "G001", Severity.INFO, path,
            f"commit {c.sha[:12]} by {c.author_email}: {c.subject!r} touches {path}",
            fingerprint("G001", path, c.sha), refs=[c.sha]))
    return out


def run_all_refs(repo: Path, baseline_ref: str | None = None,
                 iocs: Iocs | None = None) -> list[Finding]:
    repo = Path(repo)
    if not is_repo(repo):
        raise GitError("not a git repository")
    refs = list_refs(repo)
    if not refs:
        return []
    ref = baseline_ref or default_ref(repo)
    # fail closed: HEAD is not a trusted baseline (a checked-out branch could self-approve)
    baseline = {} if ref == "HEAD" and baseline_ref is None else load_baseline(GitRefSource(repo, ref))

    by_sha: dict[str, list[str]] = {}
    for r in refs:
        try:
            sha = resolve(repo, r)
        except GitError:
            continue  # tag pointing at a tree or blob: nothing to scan
        by_sha.setdefault(sha, []).append(r)

    merged: dict[str, Finding] = {}
    for sha in sorted(by_sha):
        names = sorted(by_sha[sha])
        g = build_graph(GitRefSource(repo, sha))
        found = apply_baseline(evaluate(g, iocs), baseline, g, check_content=True)
        for f in found:
            f = replace(f, refs=list(names))
            old = merged.get(f.fingerprint)
            if old is None:
                merged[f.fingerprint] = f
                continue
            old.refs = sorted(set(old.refs) | set(f.refs))
            if f.severity > old.severity:
                old.severity = f.severity

    out = list(merged.values())
    out.extend(f for f in _g001(repo) if f.fingerprint not in baseline)
    return sorted(out, key=_key)

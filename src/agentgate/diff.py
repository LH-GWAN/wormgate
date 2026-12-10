"""PR-gate mode: report only execution surface introduced relative to the merge-base."""
from __future__ import annotations

from dataclasses import replace
from pathlib import Path

from .baseline import BASELINE_PATH, _key, apply_baseline, load_baseline
from .collect import build_graph
from .git import GitError, is_repo, merge_base, resolve
from .model import Finding, Severity, fingerprint
from .rules import evaluate
from .rules.code import Iocs
from .sources import FileSource, GitRefSource, IndexSource, WorktreeSource


def _baseline_bytes(source: FileSource) -> bytes | None:
    lower = {p.lower(): p for p in source.paths()}
    p = lower.get(BASELINE_PATH.lower())
    if p is None:
        return None
    return source.read(p)


def _baseline_changed(head_src: FileSource, base_src: FileSource) -> bool:
    try:
        return _baseline_bytes(head_src) != _baseline_bytes(base_src)
    except (OSError, GitError):
        return True


def run_diff(repo: Path, base: str, head: str | None = None, use_index: bool = False,
             iocs: Iocs | None = None) -> list[Finding]:
    repo = Path(repo)
    if not is_repo(repo):
        raise GitError("not a git repository")
    resolve(repo, base)
    mb = merge_base(repo, base, head or "HEAD")
    if head is not None:
        head_src: FileSource = GitRefSource(repo, head)
    elif use_index:
        head_src = IndexSource(repo)
    else:
        head_src = WorktreeSource(repo)
    base_g = build_graph(GitRefSource(repo, mb))
    base_f = evaluate(base_g, iocs)
    head_g = build_graph(head_src)
    head_f = evaluate(head_g, iocs)

    base_fps = {f.fingerprint for f in base_f}
    # a resolved link (AW011 MEDIUM) is not execution surface: its content is scanned through the
    # link and reported on its own, so the link itself is not bumped
    plain_links = {p for p, info in head_g.links.items()
                   if info.resolved is not None and info.severity == Severity.MEDIUM}
    reported: list[Finding] = []
    for f in head_f:
        if f.rule in ("AG-PARSE", "AG-LIMIT"):
            reported.append(f)
        elif f.rule == "AW011" and f.severity == Severity.MEDIUM and f.path in plain_links:
            if f.fingerprint not in base_fps:
                reported.append(f)
        elif f.fingerprint not in base_fps:
            reported.append(replace(f, severity=f.severity.bump()))

    base_nodes = {n.id: n for n in base_g.nodes}
    changed: dict[str, Finding] = {}
    for n in head_g.nodes:
        if n.id not in base_nodes:
            continue
        for t in n.targets:
            old = base_g.hashes.get(t, "")
            new = head_g.hashes.get(t, "")
            if old == new:
                continue
            fp = fingerprint("AG-CHANGED", t, new)
            if fp in changed:
                continue
            high = any(f.severity == Severity.HIGH and f.path.lower() == t.lower() for f in head_f)
            changed[fp] = Finding(
                "AG-CHANGED", Severity.HIGH if high else Severity.MEDIUM, t,
                f"{n.event} target {t} changed", fp, n.id, {t: new} if new else {})

    base_tip = GitRefSource(repo, base)
    # spec 5.5: an approval pins the target content it was given for, also in diff mode
    applied = apply_baseline([*reported, *changed.values()], load_baseline(base_tip), head_g,
                             check_content=True)
    by_fp: dict[str, Finding] = {}
    for f in applied:  # AG-CHANGED from the baseline and from node comparison share fingerprints
        old = by_fp.get(f.fingerprint)
        if old is None or f.severity > old.severity:
            by_fp[f.fingerprint] = f
    out = list(by_fp.values())
    # did *this change* touch the baseline? compare with the merge-base, not the moving base tip
    if _baseline_changed(head_src, GitRefSource(repo, mb)):
        out.append(Finding(
            "AG-BASELINE", Severity.MEDIUM, BASELINE_PATH,
            "baseline file changed in this change; suppressions are read from the base ref",
            fingerprint("AG-BASELINE", BASELINE_PATH, "changed")))
    return sorted(out, key=_key)

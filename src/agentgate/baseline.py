"""Approval baselines: suppress approved findings, re-flag when approved targets change."""
from __future__ import annotations

import json
from dataclasses import dataclass

from .git import GitError
from .model import Finding, Graph, Severity, fingerprint
from .parsers import ParseError, decode, parse_toml
from .sources import FileSource

BASELINE_PATH = ".agentgate/baseline.toml"
# fail-closed findings (spec 5.4/5.7): always reported, never written to or honoured from a baseline
UNSUPPRESSIBLE = frozenset({"AG-PARSE", "AG-LIMIT"})


@dataclass
class Entry:
    fingerprint: str
    rule: str
    path: str
    target_hashes: dict[str, str]
    reason: str
    approver: str


def _is_str_map(v: object) -> bool:
    return isinstance(v, dict) and all(isinstance(k, str) and isinstance(x, str) for k, x in v.items())


def load_baseline(source: FileSource) -> dict[str, Entry]:
    if BASELINE_PATH.lower() not in {p.lower() for p in source.paths()}:
        return {}
    if source.is_symlink(BASELINE_PATH):
        raise ParseError(f"{BASELINE_PATH} is a symlink; refusing to follow it")
    try:
        text = decode(source.read(BASELINE_PATH))
    except (OSError, GitError) as e:
        raise ParseError(f"cannot read {BASELINE_PATH}: {e}") from e
    data = parse_toml(text)
    items = data.get("suppress", [])
    if not isinstance(items, list):
        raise ParseError(f"{BASELINE_PATH}: 'suppress' must be an array of tables")
    out: dict[str, Entry] = {}
    for i, it in enumerate(items):
        if not isinstance(it, dict):
            raise ParseError(f"{BASELINE_PATH}: suppress entry {i} is not a table")
        for k in ("fingerprint", "rule", "path", "reason", "approver"):
            if not isinstance(it.get(k), str):
                raise ParseError(f"{BASELINE_PATH}: suppress entry {i}: '{k}' must be a string")
        th = it.get("target_hashes", {})
        if not _is_str_map(th):
            raise ParseError(f"{BASELINE_PATH}: suppress entry {i}: 'target_hashes' must map strings to strings")
        out[it["fingerprint"]] = Entry(it["fingerprint"], it["rule"], it["path"], dict(th),
                                       it["reason"], it["approver"])
    return out


def _q(s: str) -> str:
    if any(0xD800 <= ord(c) <= 0xDFFF for c in s):
        raise ValueError("cannot write lone surrogate code points to a TOML baseline")
    # json leaves DEL raw, but TOML basic strings forbid it
    return json.dumps(s, ensure_ascii=False).replace(chr(0x7F), "\\u007f")


def render_baseline(findings: list[Finding], reason: str, approver: str,
                    existing: dict[str, Entry] | None = None) -> str:
    """Render suppressions; fingerprints already in `existing` keep their reason and approver."""
    existing = existing or {}
    lines = ["# agentgate baseline: approved findings.",
             "# An approved finding is re-flagged (AG-CHANGED) when its target file content changes.", ""]
    seen: set[str] = set()
    for f in findings:
        if f.fingerprint in seen or f.rule in UNSUPPRESSIBLE:
            continue
        seen.add(f.fingerprint)
        th = ", ".join(f"{_q(k)} = {_q(v)}" for k, v in f.target_hashes.items())
        old = existing.get(f.fingerprint)
        why, who = (old.reason, old.approver) if old else (reason, approver)
        lines += [
            "[[suppress]]",
            f"fingerprint = {_q(f.fingerprint)}",
            f"rule = {_q(f.rule)}",
            f"path = {_q(f.path)}",
            f"target_hashes = {{ {th} }}" if th else "target_hashes = {}",
            f"reason = {_q(why)}",
            f"approver = {_q(who)}",
            "",
        ]
    return "\n".join(lines)


def apply_baseline(findings: list[Finding], baseline: dict[str, Entry], graph: Graph,
                   check_content: bool) -> list[Finding]:
    remaining = [f for f in findings if f.rule in UNSUPPRESSIBLE or f.fingerprint not in baseline]
    if not check_content:
        return sorted(remaining, key=_key)
    changed: dict[str, Finding] = {}
    for f in findings:
        entry = baseline.get(f.fingerprint)
        if entry is None or f.rule in UNSUPPRESSIBLE:
            continue
        for t, old in entry.target_hashes.items():
            new = graph.hashes.get(t, "")
            if new == old:
                continue
            fp = fingerprint("AG-CHANGED", t, new)
            if fp in changed:
                continue
            high = any(r.severity == Severity.HIGH and r.path.lower() == t.lower() for r in remaining)
            changed[fp] = Finding(
                "AG-CHANGED", Severity.HIGH if high else Severity.MEDIUM, t,
                f"approved {entry.rule} target {t} changed since approval", fp,
                None, {t: new} if new else {})
    return sorted([*remaining, *changed.values()], key=_key)


def _key(f: Finding):
    return (-f.severity, f.path.lower(), f.rule, f.fingerprint)

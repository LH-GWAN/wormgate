from __future__ import annotations

from agentgate.model import Finding, Graph, Severity
from agentgate.rules import code, declarative
from agentgate.rules.code import Iocs, load_iocs
from agentgate.rules.declarative import RuleMeta, evaluate_declarative

# agentgate's own rules have no external reference page (help_uri ""; SARIF omits helpUri)
_AG_META = {m.id: m for m in [
    RuleMeta("AG-PARSE", Severity.HIGH, "File could not be read or parsed", ""),
    RuleMeta("AG-LIMIT", Severity.HIGH, "File or file-count limit exceeded", ""),
    RuleMeta("AG-DUPKEY", Severity.MEDIUM, "Duplicate key in JSON config", ""),
    RuleMeta("AG-CHANGED", Severity.MEDIUM, "Execution surface changed since baseline ref", ""),
    RuleMeta("AG-BASELINE", Severity.MEDIUM, "Baseline could not be applied", ""),
    RuleMeta("G001", Severity.INFO, "Commit matches worm-authored commit pattern",
             "https://thehackernews.com/2026/08/keyv-linked-npm-worm-poisons-hundreds.html"),
]}


def all_rule_meta() -> dict[str, RuleMeta]:
    return {**declarative.META, **code.META, **_AG_META}


def evaluate(graph: Graph, iocs: Iocs | None = None) -> list[Finding]:
    if iocs is None:
        iocs = load_iocs()
    out = [*graph.findings, *evaluate_declarative(graph), *code.evaluate_code(graph, iocs)]
    out.sort(key=lambda f: (-f.severity, f.path.lower(), f.rule, f.fingerprint))
    return out

from __future__ import annotations

from .baseline import apply_baseline, load_baseline
from .collect import build_graph
from .model import Finding
from .rules import evaluate
from .rules.code import Iocs
from .sources import FileSource


def run_scan(source: FileSource, baseline_source: FileSource | None = None,
             iocs: Iocs | None = None, use_baseline: bool = True) -> list[Finding]:
    graph = build_graph(source)
    findings = evaluate(graph, iocs)
    if not use_baseline:
        return findings
    baseline = load_baseline(baseline_source or source)
    return apply_baseline(findings, baseline, graph, check_content=True)

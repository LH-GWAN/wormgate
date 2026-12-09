"""Run agentgate over a corpus of repositories and report the high-severity rate.

Usage: python scripts/eval_corpus.py CORPUS_DIR --out results.csv
Each immediate subdirectory of CORPUS_DIR is scanned as a worktree. Nothing is executed.
"""
from __future__ import annotations

import argparse
import csv
import sys
from pathlib import Path

from agentgate.git import GitError
from agentgate.model import Severity
from agentgate.parsers import ParseError
from agentgate.scan import run_scan
from agentgate.sources import WorktreeSource


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("corpus_dir", metavar="CORPUS_DIR")
    ap.add_argument("--out", default="results.csv")
    args = ap.parse_args(argv)

    repos = sorted(p for p in Path(args.corpus_dir).iterdir() if p.is_dir())
    rows = []
    for d in repos:
        try:
            # a corpus repository's own baseline must not hide its findings
            findings = run_scan(WorktreeSource(d), use_baseline=False)
        except (ParseError, GitError, OSError):
            rows.append([d.name, 0, 0, 0, "error"])
            continue
        count = lambda sev: sum(1 for f in findings if f.severity == sev)  # noqa: E731
        rules = ";".join(sorted({f.rule for f in findings}))
        rows.append([d.name, count(Severity.HIGH), count(Severity.MEDIUM),
                     count(Severity.INFO), rules])

    with open(args.out, "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(["repo", "high", "medium", "info", "rules"])
        w.writerows(rows)

    rate = sum(1 for r in rows if r[1] >= 1) / len(rows) if rows else 0.0
    print(f"high_rate={rate:.2f}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

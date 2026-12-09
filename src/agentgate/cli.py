"""agentgate command line. `--format/--output/--sarif/--fail-on` apply to scan and diff only."""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from .allrefs import run_all_refs
from .baseline import BASELINE_PATH, UNSUPPRESSIBLE, load_baseline, render_baseline
from .diff import run_diff
from .git import GitError
from .model import Finding, Severity
from .output import render_json, render_sarif, render_text
from .parsers import ParseError
from .rules import all_rule_meta
from .scan import run_scan
from .sources import GitRefSource, WorktreeSource


def _write_file(path: str, text: str) -> None:
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text + "\n")


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="agentgate")
    sub = p.add_subparsers(dest="cmd", required=True)

    out = argparse.ArgumentParser(add_help=False)
    out.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    out.add_argument("--output", metavar="FILE")
    out.add_argument("--sarif", metavar="FILE")
    out.add_argument("--fail-on", choices=["info", "medium", "high"], default="high")

    s = sub.add_parser("scan", parents=[out])
    s.add_argument("path", nargs="?", default=".")
    s.add_argument("--all-refs", action="store_true")
    s.add_argument("--baseline-ref", metavar="REF")

    d = sub.add_parser("diff", parents=[out])
    d.add_argument("--base", required=True, metavar="REF")
    g = d.add_mutually_exclusive_group()
    g.add_argument("--head", metavar="REF")
    g.add_argument("--index", action="store_true")
    d.add_argument("path", nargs="?", default=".")

    b = sub.add_parser("baseline")
    bsub = b.add_subparsers(dest="bcmd", required=True)
    u = bsub.add_parser("update")
    u.add_argument("path", nargs="?", default=".")
    u.add_argument("--reason", default="approved via baseline update")
    u.add_argument("--approver", default="unknown")
    return p


def _emit(findings: list[Finding], args: argparse.Namespace) -> int:
    meta = all_rule_meta()
    renderers = {"text": render_text, "json": render_json,
                 "sarif": lambda fs: render_sarif(fs, meta)}
    text = renderers[args.format](findings)
    if args.output:
        _write_file(args.output, text)
    else:
        reconf = getattr(sys.stdout, "reconfigure", None)
        if reconf is not None:
            reconf(errors="backslashreplace")
        sys.stdout.write(text + "\n")
    if args.sarif:
        _write_file(args.sarif, render_sarif(findings, meta))
    threshold = Severity.parse(args.fail_on)
    return 1 if any(f.severity >= threshold for f in findings) else 0


def _baseline_update(args: argparse.Namespace) -> int:
    root = Path(args.path)
    adir = root / ".agentgate"
    target = root / BASELINE_PATH
    for p in (adir, target):
        if os.path.islink(p):
            raise GitError(f"{p} is a symlink; refusing to write through it")
    src = WorktreeSource(root)
    existing = load_baseline(src)  # a corrupt existing baseline is an error (exit 2), not silently dropped
    findings = run_scan(src, use_baseline=False)
    try:
        text = render_baseline(findings, args.reason, args.approver, existing)
    except ValueError as e:
        raise GitError(str(e)) from e
    adir.mkdir(exist_ok=True)
    with open(target, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text if text.endswith("\n") else text + "\n")
    n = len({f.fingerprint for f in findings if f.rule not in UNSUPPRESSIBLE})
    skipped = len({f.fingerprint for f in findings if f.rule in UNSUPPRESSIBLE})
    msg = f"agentgate: wrote {n} suppressions to {BASELINE_PATH}"
    if skipped:
        msg += f"; skipped {skipped} AG-PARSE/AG-LIMIT findings (never suppressible; fix the files instead)"
    print(msg)
    return 0


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        if not Path(args.path).is_dir():
            raise GitError(f"{args.path} is not an existing directory")
        if args.cmd == "baseline":
            return _baseline_update(args)
        if args.cmd == "scan":
            ref = args.baseline_ref or None
            if args.all_refs:
                findings = run_all_refs(Path(args.path), baseline_ref=ref)
            else:
                findings = run_scan(WorktreeSource(Path(args.path)),
                                    baseline_source=GitRefSource(Path(args.path), ref) if ref else None)
        else:
            findings = run_diff(Path(args.path), args.base, args.head, args.index)
        return _emit(findings, args)
    except (GitError, ParseError, OSError) as e:
        # OSError: e.g. --output/--sarif cannot be written
        print(f"agentgate: error: {e}", file=sys.stderr)
        return 2

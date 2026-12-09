"""Text / JSON / SARIF rendering of findings."""
from __future__ import annotations

import json
import unicodedata
from dataclasses import asdict

from .model import Finding, Severity
from .rules.declarative import RuleMeta

_SECURITY_SEVERITY = {Severity.HIGH: "8.0", Severity.MEDIUM: "5.0", Severity.INFO: "2.0"}
_LEVEL = {Severity.HIGH: "error", Severity.MEDIUM: "warning", Severity.INFO: "note"}


def escape(s: str) -> str:
    """Make control/format/tag (and lone surrogate) characters visible so output cannot spoof a terminal."""
    out: list[str] = []
    for c in s:
        o = ord(c)
        if unicodedata.category(c) in ("Cc", "Cf", "Cs") or 0xE0000 <= o <= 0xE007F:
            out.append(f"\\x{o:02x}" if o <= 0xFF else f"\\u{o:04x}" if o <= 0xFFFF else f"\\U{o:08x}")
        else:
            out.append(c)
    return "".join(out)


def render_text(findings: list[Finding]) -> str:
    if not findings:
        return "agentgate: no findings"
    lines: list[str] = []
    for f in findings:
        lines.append(escape(f"{f.severity.name:<6} {f.rule} {f.path}: {f.message}"))
        if f.refs:
            lines.append(escape("       in: " + ", ".join(f.refs)))
    n = {s: sum(1 for f in findings if f.severity == s) for s in Severity}
    lines.append(f"agentgate: {len(findings)} findings ({n[Severity.HIGH]} high, "
                 f"{n[Severity.MEDIUM]} medium, {n[Severity.INFO]} info)")
    return "\n".join(lines)


def render_json(findings: list[Finding]) -> str:
    items = []
    for f in findings:
        d = asdict(f)
        d["severity"] = f.severity.name.lower()
        items.append(d)
    return json.dumps(items, indent=2)


def render_sarif(findings: list[Finding], meta: dict[str, RuleMeta]) -> str:
    rules: dict[str, dict] = {}
    results = []
    for f in findings:
        if f.rule not in rules:
            m = meta.get(f.rule)
            r: dict = {
                "id": f.rule,
                "shortDescription": {"text": m.title if m else f.rule},
                "properties": {"security-severity": _SECURITY_SEVERITY[m.severity if m else f.severity]},
            }
            if m and m.help_uri:
                r["helpUri"] = m.help_uri
            rules[f.rule] = r
        results.append({
            "ruleId": f.rule,
            "level": _LEVEL[f.severity],
            "message": {"text": escape(f.message)},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.path}}}],
            "partialFingerprints": {"agentgate/v1": f.fingerprint},
            # the finding's own severity (diff bumps it), not only the rule default
            "properties": {"security-severity": _SECURITY_SEVERITY[f.severity]},
        })
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "agentgate", "rules": list(rules.values())}},
                  "results": results}],
    }
    return json.dumps(doc, indent=2)

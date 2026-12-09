"""TOML-declared rules evaluated over Graph.documents."""
from __future__ import annotations

import hashlib
import json
import re
import tomllib
from dataclasses import dataclass
from importlib import resources

from agentgate.model import Finding, Graph, Severity, fingerprint

_MISSING = object()
_MATCHES = {"true", "equals", "exists", "key_regex", "item_regex"}


@dataclass(frozen=True)
class RuleMeta:
    id: str
    severity: Severity
    title: str
    help_uri: str
    versions: str = ""


@dataclass(frozen=True)
class DeclRule:
    id: str
    severity: Severity
    title: str
    message: str
    help_uri: str
    kinds: tuple[str, ...]
    key: str
    match: str
    literal_key: bool = False
    value: str | None = None


def load_rules() -> list[DeclRule]:
    text = resources.files("agentgate.rules").joinpath("data.toml").read_text(encoding="utf-8")
    rules = []
    for r in tomllib.loads(text).get("rule", []):
        if r["match"] not in _MATCHES:
            raise ValueError(f"unknown match {r['match']!r} in rule {r['id']}")
        rules.append(DeclRule(
            id=r["id"], severity=Severity.parse(r["severity"]), title=r["title"],
            message=r["message"], help_uri=r["help_uri"], kinds=tuple(r["kinds"]),
            key=r["key"], match=r["match"], literal_key=bool(r.get("literal_key", False)),
            value=r.get("value"),
        ))
    return rules


def _build_meta() -> dict[str, RuleMeta]:
    meta: dict[str, RuleMeta] = {}
    for r in load_rules():
        meta.setdefault(r.id, RuleMeta(r.id, r.severity, r.title, r.help_uri))
    return meta


META: dict[str, RuleMeta] = _build_meta()


def _lookup(data: dict, rule: DeclRule) -> object:
    if rule.literal_key:
        return data.get(rule.key, _MISSING)
    cur: object = data
    for seg in rule.key.split("."):
        if not isinstance(cur, dict) or seg not in cur:
            return _MISSING
        cur = cur[seg]
    return cur


def _matches(rule: DeclRule, val: object) -> list[tuple[str, object]]:
    """Return (matched key/item or '' for whole-value matches, value at the match); [] = no match."""
    if val is _MISSING:
        return []
    m = rule.match
    if m == "exists":
        return [("", val)]
    if m == "true":
        return [("", val)] if val is True else []
    if m == "equals":
        return [("", val)] if isinstance(val, str) and val == rule.value else []
    rx = re.compile(rule.value or "", re.IGNORECASE)
    if m == "key_regex":
        return [(k, v) for k, v in val.items() if isinstance(k, str) and rx.search(k)] if isinstance(val, dict) else []
    if m == "item_regex":
        return [(i, i) for i in val if isinstance(i, str) and rx.search(i)] if isinstance(val, list) else []
    return []


def _value_digest(value: object) -> str:
    text = json.dumps(value, sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha256(text.encode("utf-8", errors="surrogatepass")).hexdigest()[:16]


def evaluate_declarative(graph: Graph) -> list[Finding]:
    rules = load_rules()
    out: list[Finding] = []
    for doc in graph.documents:
        if not isinstance(doc.data, dict):
            continue
        for rule in rules:
            if doc.kind not in rule.kinds:
                continue
            for matched, value in _matches(rule, _lookup(doc.data, rule)):
                msg = f"{rule.message} ({matched})" if matched else rule.message
                detail = f"{rule.key}:{matched}:{_value_digest(value)}"
                out.append(Finding(
                    rule=rule.id, severity=rule.severity, path=doc.path, message=msg,
                    fingerprint=fingerprint(rule.id, doc.path, detail),
                ))
    return out

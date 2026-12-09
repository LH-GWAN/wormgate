import json

from agentgate.model import Finding, Severity
from agentgate.output import escape, render_json, render_sarif, render_text
from agentgate.rules import all_rule_meta

HIGH = Finding("AW003", Severity.HIGH, ".claude/settings.json", "chain A -> B", "fp-high",
               "nid", {"x.mjs": "abc"}, ["main"])
MED = Finding("AG-CHANGED", Severity.MEDIUM, "a.json", "changed", "fp-med")
INFO = Finding("AW001", Severity.INFO, "b.json", "surface", "fp-info")


def test_escape():
    assert escape("a\x1b[2Kb\u202ec\U000E0041") == "a\\x1b[2Kb\\u202ec\\U000e0041"


def test_escape_plain_unchanged():
    assert escape("héllo wörld 日本") == "héllo wörld 日本"


def test_text_line_and_summary():
    out = render_text([HIGH, MED, INFO]).split("\n")
    assert out[0] == "HIGH   AW003 .claude/settings.json: chain A -> B"
    assert out[1] == "       in: main"
    assert out[2] == "MEDIUM AG-CHANGED a.json: changed"
    assert out[3] == "INFO   AW001 b.json: surface"
    assert out[-1] == "agentgate: 3 findings (1 high, 1 medium, 1 info)"


def test_text_escapes_message():
    f = Finding("AW001", Severity.INFO, "p\x1b.json", "m\x07", "fp")
    assert "\x1b" not in render_text([f]) and "\\x07" in render_text([f])


def test_text_no_findings():
    assert render_text([]) == "agentgate: no findings"


def test_json_fields():
    [d] = json.loads(render_json([HIGH]))
    assert d == {"rule": "AW003", "severity": "high", "path": ".claude/settings.json",
                 "message": "chain A -> B", "fingerprint": "fp-high", "node_id": "nid",
                 "target_hashes": {"x.mjs": "abc"}, "refs": ["main"]}


def test_sarif_shape():
    s = json.loads(render_sarif([HIGH], all_rule_meta()))
    assert s["version"] == "2.1.0"
    r = s["runs"][0]
    assert r["tool"]["driver"]["name"] == "agentgate"
    assert r["results"][0]["level"] == "error"
    assert r["results"][0]["partialFingerprints"]["agentgate/v1"] == HIGH.fingerprint
    assert r["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == ".claude/settings.json"
    assert {x["id"]: x["properties"]["security-severity"] for x in r["tool"]["driver"]["rules"]}["AW003"] == "8.0"


def test_sarif_levels_and_only_used_rules():
    s = json.loads(render_sarif([MED, INFO], all_rule_meta()))
    r = s["runs"][0]
    assert [x["level"] for x in r["results"]] == ["warning", "note"]
    assert sorted(x["id"] for x in r["tool"]["driver"]["rules"]) == ["AG-CHANGED", "AW001"]


def test_sarif_unknown_rule_fallback_and_escape():
    f = Finding("ZZ999", Severity.INFO, "a.json", "bad\x1b", "fp")
    s = json.loads(render_sarif([f], {}))
    [rule] = s["runs"][0]["tool"]["driver"]["rules"]
    assert rule["shortDescription"]["text"] == "ZZ999" and "helpUri" not in rule
    assert s["runs"][0]["results"][0]["message"]["text"] == "bad\\x1b"


def test_sarif_result_security_severity_follows_finding():
    bumped = Finding("AW001", Severity.MEDIUM, "b.json", "surface", "fp-bumped")
    s = json.loads(render_sarif([bumped, HIGH], all_rule_meta()))
    r = s["runs"][0]
    assert [x["properties"]["security-severity"] for x in r["results"]] == ["5.0", "8.0"]
    assert {x["id"]: x["properties"]["security-severity"] for x in r["tool"]["driver"]["rules"]}["AW001"] == "2.0"


def test_sarif_omits_help_uri_for_ag_rules():
    f = Finding("AG-PARSE", Severity.HIGH, "a.json", "m", "fp")
    [rule] = json.loads(render_sarif([f], all_rule_meta()))["runs"][0]["tool"]["driver"]["rules"]
    assert "helpUri" not in rule

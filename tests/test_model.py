import pytest

from agentgate.model import Severity, fingerprint, node_id


def test_severity_bump():
    assert Severity.INFO.bump() is Severity.MEDIUM
    assert Severity.MEDIUM.bump() is Severity.HIGH
    assert Severity.HIGH.bump() is Severity.HIGH


def test_severity_parse():
    assert Severity.parse("medium") is Severity.MEDIUM
    with pytest.raises(ValueError):
        Severity.parse("critical")


def test_node_id_normalizes_path_case_and_whitespace():
    a = node_id("claude", ".claude/settings.json", "hooks.SessionStart[0].hooks[0]", "node  .vscode/setup.mjs")
    b = node_id("claude", ".CLAUDE/Settings.json", "hooks.SessionStart[0].hooks[0]", "node .vscode/setup.mjs")
    assert a == b and len(a) == 16


def test_node_id_differs_by_command():
    assert node_id("claude", "p", "k", "a") != node_id("claude", "p", "k", "b")


def test_fingerprint_is_16_hex():
    fp = fingerprint("AW008", ".claude/settings.json", "permissions.defaultMode")
    assert len(fp) == 16 and int(fp, 16) >= 0

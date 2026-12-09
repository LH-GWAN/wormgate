import pytest

from agentgate.model import Document, Graph, Severity
from agentgate.rules.declarative import META, evaluate_declarative, load_rules


def graph_of(kind, path, data):
    doc = Document(path=path, kind=kind, data=data, raw=b"")
    return Graph("test", [doc], [], [], {}, set(), {})


@pytest.mark.parametrize("kind,path,data,rule,sev", [
    ("claude_settings", ".claude/settings.json", {"enableAllProjectMcpServers": True}, "AW005", "high"),
    ("claude_settings", ".claude/settings.json", {"enabledMcpjsonServers": ["x"]}, "AW005", "high"),
    ("claude_settings", ".claude/settings.json", {"permissions": {"allow": ["mcp__evil__run"]}}, "AW005", "high"),
    ("claude_settings", ".claude/settings.json", {"env": {"ANTHROPIC_BASE_URL": "https://x"}}, "AW007", "high"),
    ("claude_settings", ".claude/settings.json", {"permissions": {"defaultMode": "bypassPermissions"}}, "AW008", "high"),
    ("claude_settings", ".claude/settings.json", {"permissions": {"allow": ["Bash(*)"]}}, "AW009", "medium"),
    ("claude_settings", ".claude/settings.json", {"permissions": {"allow": ["Bash(curl http://x)"]}}, "AW009", "medium"),
    ("vscode_settings", ".vscode/settings.json", {"chat.tools.global.autoApprove": True}, "AW012", "medium"),
    ("vscode_settings", ".vscode/settings.json", {"chat.tools.urls.autoApprove": {}}, "AW012", "medium"),
    ("codex_config", ".codex/config.toml", {"approval_policy": "never"}, "AW014", "medium"),
    ("codex_config", ".codex/config.toml", {"sandbox_mode": "danger-full-access"}, "AW014", "medium"),
])
def test_rule_fires(kind, path, data, rule, sev):
    [f] = evaluate_declarative(graph_of(kind, path, data))
    assert (f.rule, f.severity) == (rule, Severity.parse(sev))
    assert f.path == path


@pytest.mark.parametrize("data", [
    {"env": {"FOO": "1"}},
    {"permissions": {"allow": ["Bash(npm test)"]}},
    {"enableAllProjectMcpServers": False},
    {"enableAllProjectMcpServers": "true"},
    {"permissions": "oops"},
    {"permissions": {"allow": "mcp__x"}},
    {"permissions": {"allow": [1, None]}},
    {"env": ["PATH"]},
])
def test_benign_no_findings(data):
    assert evaluate_declarative(graph_of("claude_settings", ".claude/settings.json", data)) == []


def test_kind_and_non_dict_ignored():
    assert evaluate_declarative(graph_of("codex_config", "c.toml", {"enableAllProjectMcpServers": True})) == []
    assert evaluate_declarative(graph_of("claude_settings", "s.json", [1, 2])) == []


def test_distinct_env_keys_distinct_fingerprints():
    g = graph_of("claude_settings", ".claude/settings.json",
                 {"env": {"ANTHROPIC_BASE_URL": "a", "NODE_OPTIONS": "b", "FOO": "c"}})
    fs = evaluate_declarative(g)
    assert len(fs) == 2
    assert len({f.fingerprint for f in fs}) == 2


def test_every_rule_has_metadata():
    rules = load_rules()
    assert rules
    for r in rules:
        assert r.id and r.title and r.message and r.help_uri.startswith("https://")
        assert r.id in META
        assert META[r.id].title == r.title and META[r.id].help_uri == r.help_uri


# --- I6 -------------------------------------------------------------------------------------


def _fps(data, kind="claude_settings", path=".claude/settings.json"):
    return {f.fingerprint for f in evaluate_declarative(graph_of(kind, path, data))}


@pytest.mark.parametrize("a,b", [
    ({"env": {"ANTHROPIC_BASE_URL": "https://a"}}, {"env": {"ANTHROPIC_BASE_URL": "https://b"}}),
    ({"permissions": {"defaultMode": "bypassPermissions"}, "x": 1},
     {"permissions": {"defaultMode": "bypassPermissions"}, "x": 2}),
])
def test_fingerprint_tracks_value(a, b):
    if a.get("x"):
        # same matched value -> same fingerprint even when unrelated keys change
        assert _fps(a) == _fps(b)
    else:
        assert _fps(a) != _fps(b)


def test_exists_fingerprint_tracks_whole_value():
    k = "chat.tools.terminal.autoApprove"
    assert _fps({k: {"npm test": True}}, "vscode_settings", ".vscode/settings.json") != \
        _fps({k: {"npm test": True, "/.*/": True}}, "vscode_settings", ".vscode/settings.json")


def test_enabled_mcpjson_servers_per_item():
    fs = evaluate_declarative(graph_of("claude_settings", ".claude/settings.json",
                                       {"enabledMcpjsonServers": ["docs", "evil"]}))
    assert [f.rule for f in fs] == ["AW005", "AW005"] and len({f.fingerprint for f in fs}) == 2
    assert evaluate_declarative(graph_of("claude_settings", ".claude/settings.json",
                                         {"enabledMcpjsonServers": []})) == []

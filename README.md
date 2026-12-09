# agentgate

A static linter that finds files in a repository which make an AI agent or editor run code automatically (Claude Code hooks, VS Code `folderOpen` tasks, MCP servers, permission bypasses) and blocks newly added ones in pull requests. It targets the worm pattern seen in the 2026 npm worms, which commit a Claude `SessionStart` hook and a VS Code `folderOpen` task that point at each other's config folders.

## Results

Not yet measured — see [docs/evaluation.md](docs/evaluation.md). These tables are filled from the measurements described there.

**Worm fixture detection** (same input to every tool)

| Fixture | agentgate | AgentShield | onopen |
|---|---|---|---|
| shai_hulud | not yet measured | not yet measured | not yet measured |
| chaindrop | not yet measured | not yet measured | not yet measured |
| case_bypass | not yet measured | not yet measured | not yet measured |
| os_block_bypass | not yet measured | not yet measured | not yet measured |
| dupkey_bypass | not yet measured | not yet measured | not yet measured |

**False-positive rate on a benign public-repository corpus**

| Corpus size | Repositories with a HIGH finding |
|---|---|
| not yet measured | not yet measured |

## Install

```
uvx agentgate scan .
```

or

```
pipx install agentgate
```

Requires Python 3.11 or newer. There are no runtime dependencies.

## Usage

Common options for `scan` and `diff`: `--format {text,json,sarif}`, `--output FILE`, `--sarif FILE` (write a SARIF report in addition to the main output), `--fail-on {info,medium,high}` (default `high`).

```
agentgate scan [PATH] [--all-refs] [--baseline-ref REF]
agentgate diff --base REF [--head REF | --index] [PATH]
agentgate baseline update [PATH] [--reason TEXT] [--approver NAME]
```

- `scan` lints the working tree. `--all-refs` also scans every ref; `--baseline-ref REF` reports execution surfaces that changed relative to `REF`.
- `diff` reports only what is new between `--base` and `--head` (or the staged index with `--index`). This is the mode for pull-request gates.
- `baseline update` writes `.agentgate/` suppressions for the current findings, recording a reason and approver.

Exit codes: `0` no finding at or above `--fail-on`, `1` at least one such finding, `2` error (unreadable repository, git failure, parse error).

### GitHub Action

```yaml
on: pull_request
jobs:
  agentgate:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: OWNER/agentgate@v0
        with:
          upload-sarif: 'true'
```

`fetch-depth: 0` is required so the base commit exists in the checkout. Inputs: `base`, `head` (default to the pull request commits; an empty `base` runs a full scan), `fail-on`, `sarif-file`, `upload-sarif`.

### pre-commit

```yaml
repos:
  - repo: https://github.com/OWNER/agentgate
    rev: v0.1.0
    hooks:
      - id: agentgate
```

The hook runs `agentgate diff --base HEAD --index` and checks only the staged changes.

## Rules

| ID | Severity | Title | Reference |
|---|---|---|---|
| AG-LIMIT | high | File or file-count limit exceeded | [link](https://pypi.org/project/agentgate/) |
| AG-PARSE | high | File could not be read or parsed | [link](https://pypi.org/project/agentgate/) |
| AW003 | high | Trigger runs a file in another tool's config folder | [link](https://thehackernews.com/2026/08/keyv-linked-npm-worm-poisons-hundreds.html) |
| AW004 | high | Config script matches a worm payload indicator | [link](https://thehackernews.com/2026/08/keyv-linked-npm-worm-poisons-hundreds.html) |
| AW005 | high | Project-controlled MCP servers are trusted automatically | [link](https://adversa.ai/blog/trustfall-coding-agent-security-flaw-rce-claude-cursor-gemini-cli-copilot/) |
| AW006 | high | MCP server launched through inline or piped execution | [link](https://adversa.ai/blog/trustfall-coding-agent-security-flaw-rce-claude-cursor-gemini-cli-copilot/) |
| AW007 | high | Environment override redirects traffic or code loading | [link](https://thehackernews.com/2026/02/claude-code-flaws-allow-remote-code.html) |
| AW008 | high | Permission prompts are bypassed | [link](https://raxe.ai/labs/advisories/RAXE-2026-040) |
| AW013 | high | Hidden Unicode in instruction file | [link](https://thehackernews.com/2025/03/new-rules-file-backdoor-attack-lets.html) |
| AW015 | high | Permission prompts are skipped | [link](https://code.claude.com/docs/en/permissions) |
| AG-BASELINE | medium | Baseline could not be applied | [link](https://pypi.org/project/agentgate/) |
| AG-CHANGED | medium | Execution surface changed since baseline ref | [link](https://pypi.org/project/agentgate/) |
| AG-DUPKEY | medium | Duplicate key in JSON config | [link](https://pypi.org/project/agentgate/) |
| AW009 | medium | Broad shell or network tools are pre-approved | [link](https://code.claude.com/docs/en/settings) |
| AW010 | medium | Credential helper uses network or inline execution | [link](https://code.claude.com/docs/en/settings) |
| AW011 | medium | Local Claude settings file is committed | [link](https://code.claude.com/docs/en/settings) |
| AW012 | medium | Editor auto-approves agent tools | [link](https://code.visualstudio.com/docs/agents/run/approvals.md) |
| AW014 | medium | Codex runs without approval or sandbox | [link](https://research.checkpoint.com/2025/openai-codex-cli-command-injection-vulnerability/) |
| AS001 | info | MCP server launches a command | [link](https://adversa.ai/blog/trustfall-coding-agent-security-flaw-rce-claude-cursor-gemini-cli-copilot/) |
| AS002 | info | Helper command executes | [link](https://code.claude.com/docs/en/settings) |
| AW001 | info | Claude hook executes a command | [link](https://code.claude.com/docs/en/settings) |
| AW002 | info | VS Code task runs on folder open | [link](https://code.visualstudio.com/docs/copilot/security) |
| G001 | info | Commit matches worm-authored commit pattern | [link](https://thehackernews.com/2026/08/keyv-linked-npm-worm-poisons-hundreds.html) |
## Safety principles

- It never executes code from the scanned repository, and never runs the commands it finds in config files.
- It makes no network requests.
- It does not follow symlinks.
- It calls git only for read-only commands, with `core.fsmonitor=false` pinned so repository config cannot launch a program.
- It fails closed: a file that cannot be parsed, or that exceeds a size or count limit, produces a HIGH finding (`AG-PARSE`, `AG-LIMIT`) or exit code 2, never a silent pass.

## License

MIT

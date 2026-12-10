# agentgate

A static linter that finds files in a repository which make an AI agent or editor run code automatically (Claude Code hooks, VS Code `folderOpen` tasks, MCP servers, permission bypasses) and reports newly added ones in pull requests. With the default `--fail-on high`, a pull request fails only on high-risk patterns (cross-tool chains, inline or download execution, payload indicators, permission bypasses and the like); a new execution surface on its own is reported as MEDIUM and does not fail the check. It targets the worm pattern seen in the 2026 npm worms, which commit a Claude `SessionStart` hook and a VS Code `folderOpen` task that point at each other's config folders.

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

- `scan` lints the working tree. `--all-refs` scans every branch and tag instead. `--baseline-ref REF` reads the suppressions (`.agentgate/baseline.toml`) from `REF` instead of from the working tree; with `--all-refs` the default is the remote default branch.
- `diff` reports only what is new between the merge-base of `--base` and `--head` (or the staged index with `--index`), reading suppressions from `--base`. This is the mode for pull-request gates.
- `baseline update` writes `.agentgate/baseline.toml` suppressions for the current findings. Entries that already exist keep their reason and approver; new ones get `--reason`/`--approver`. `AG-PARSE` and `AG-LIMIT` are never suppressed.

`PATH` must be an existing directory.

Exit codes: `0` no finding at or above `--fail-on`, `1` at least one such finding, `2` git or usage error (missing or invalid ref, shallow clone, `PATH` not a directory, unwritable `--output`/`--sarif`) or a corrupt baseline file. A config file that cannot be parsed is not an error: it is an `AG-PARSE` HIGH finding (exit `1`).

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

The hook runs `agentgate diff --base HEAD --index` and checks only the staged changes. It needs at least one commit (`HEAD` must exist), so make the initial commit before installing it.

## Rules

| ID | Severity | Title | Reference |
|---|---|---|---|
| AG-LIMIT | high | File or file-count limit exceeded | — |
| AG-PARSE | high | File could not be read or parsed | — |
| AW003 | high | Trigger runs a file in another tool's config folder | [link](https://thehackernews.com/2026/08/keyv-linked-npm-worm-poisons-hundreds.html) |
| AW004 | high | Config or target script matches a worm payload indicator | [link](https://thehackernews.com/2026/08/keyv-linked-npm-worm-poisons-hundreds.html) |
| AW005 | high | Project-controlled MCP servers are trusted automatically | [link](https://adversa.ai/blog/trustfall-coding-agent-security-flaw-rce-claude-cursor-gemini-cli-copilot/) |
| AW006 | high | Command runs downloaded, decoded or inline code | [link](https://adversa.ai/blog/trustfall-coding-agent-security-flaw-rce-claude-cursor-gemini-cli-copilot/) |
| AW007 | high | Environment override redirects traffic or code loading | [link](https://thehackernews.com/2026/02/claude-code-flaws-allow-remote-code.html) |
| AW008 | high | Permission prompts are bypassed | [link](https://raxe.ai/labs/advisories/RAXE-2026-040) |
| AW013 | high | Hidden Unicode in instruction file | [link](https://thehackernews.com/2025/03/new-rules-file-backdoor-attack-lets.html) |
| AW015 | high | Permission prompts are skipped | [link](https://code.claude.com/docs/en/permissions) |
| AG-BASELINE | medium | Baseline could not be applied | — |
| AG-CHANGED | medium | Execution surface changed since baseline ref | — |
| AG-DUPKEY | medium | Duplicate key in JSON config | — |
| AW009 | medium | Broad shell or network tools are pre-approved | [link](https://code.claude.com/docs/en/settings) |
| AW010 | medium | Credential helper uses the network | [link](https://code.claude.com/docs/en/settings) |
| AW011 | medium | Local Claude settings committed, or config path is a symlink or submodule | [link](https://code.claude.com/docs/en/settings) |
| AW012 | medium | Editor auto-approves agent tools | [link](https://code.visualstudio.com/docs/agents/run/approvals.md) |
| AW014 | medium | Codex runs without approval or sandbox | [link](https://research.checkpoint.com/2025/openai-codex-cli-command-injection-vulnerability/) |
| AS001 | info | MCP server launches a command | [link](https://adversa.ai/blog/trustfall-coding-agent-security-flaw-rce-claude-cursor-gemini-cli-copilot/) |
| AS002 | info | Helper command executes | [link](https://code.claude.com/docs/en/settings) |
| AW001 | info | Claude hook executes a command | [link](https://code.claude.com/docs/en/settings) |
| AW002 | info | VS Code task runs on folder open | [link](https://code.visualstudio.com/docs/copilot/security) |
| G001 | info | Commit matches worm-authored commit pattern | [link](https://thehackernews.com/2026/08/keyv-linked-npm-worm-poisons-hundreds.html) |

Some findings differ from their rule's default severity or need more than one file:

- `AW005` fires only for a server that the project `.mcp.json` defines with a `command` (a stdio server). `permissions.allow` entries for `mcp__*` tools are not reported.
- `AW006` is medium when the command only runs inline code (`sh -c`, `node -e`) and does not download or decode it.
- `AW011` is high for a symlink that cannot be resolved inside the repository, a symlink that a hook or task runs, and a submodule. A resolved symlink stays medium; its target is scanned under the link path.
- `AW013` fires on tag characters and bidi controls at any count, and on zero-width or format characters only when a file has 8 or more of them. A leading BOM is ignored.
- `AG-PARSE` and `AG-LIMIT` are info for a `package.json` below the repository root.

## Safety principles

- It never executes code from the scanned repository, and never runs the commands it finds in config files.
- It makes no network requests.
- It follows a symlink at most one hop, and only to a file or folder inside the repository: a symlinked config file is scanned with its target's content, as if the content lived at the link, and a symlinked tool folder is scanned through its target folder. A symlink or submodule in a tool config folder, a symlinked config file, or a symlinked hook target is reported as `AW011` HIGH. A symlinked instruction file or `package.json` outside tool folders is `AW011` MEDIUM if its in-repo target was scanned. The link text is part of the fingerprint, so re-pointing a link is reported again. A link that leaves the repository, is absolute, is missing, or points at another link is not read.
- Symlinked configs need `core.symlinks=true` for a consistent local scan. Without it (the Windows default), git checks a symlink out as a plain file holding the link text. A symlinked config then fails to parse and is reported as `AG-PARSE` HIGH.
- It calls git only for read-only commands, with `core.fsmonitor`, `log.showSignature`, `core.hooksPath`, `diff.external` and `core.pager` pinned (plus `--no-textconv`/`--no-ext-diff`) so repository config cannot launch a program, and passes user-supplied refs after `--end-of-options`.
- It fails closed: a file that cannot be parsed, or that exceeds a size or count limit, produces a HIGH finding (`AG-PARSE`, `AG-LIMIT`) that no baseline can suppress; a missing ref or a corrupt baseline is exit code 2. Never a silent pass.

## License

MIT

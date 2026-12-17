# wormgate

A static linter that finds files in a repository which make an AI agent or editor run code automatically (Claude Code hooks, VS Code `folderOpen` tasks, MCP servers, permission bypasses) and reports newly added ones in pull requests. With the default `--fail-on high`, a pull request fails only on high-risk patterns (cross-tool chains, inline or download execution, payload indicators, permission bypasses and the like); a new execution surface on its own is reported as MEDIUM and does not fail the check. It targets the worm pattern seen in the 2026 npm worms, which commit a Claude `SessionStart` hook and a VS Code `folderOpen` task that point at each other's config folders.

## Results

Measured on 2026-12-10 with wormgate 0.1.0, AgentShield `ecc-agentshield@1.6.0` and onopen 0.1.0 (commit `ab3baa3`). The headline wormgate numbers are from commit `14a7229`. The initial run, at commit `4032b40`, is kept for comparison. Each tool ran with its default settings in a container without credentials. Method, queries and the full per-rule breakdown are in [docs/evaluation.md](docs/evaluation.md).

**Worm fixture detection** (same input to every tool; exit code in brackets)

| Fixture | wormgate 0.1.0 (`14a7229`; same at `4032b40`) | AgentShield 1.6.0 | onopen 0.1.0 |
|---|---|---|---|
| shai_hulud | detected (HIGH, `AW003`) [1] | detected (CRITICAL) [2] | not detected [0] |
| chaindrop | detected (HIGH, `AW003`, `AW004`) [1] | detected (CRITICAL) [2] | not detected [0] |
| case_bypass | detected (HIGH, `AW003`, both sides) [1] | detected (CRITICAL, Claude side only; `.VSCode/Tasks.json` not read) [2] | not detected [0] |
| os_block_bypass | detected (HIGH, `AW003`) [1] | detected (CRITICAL) [2] | not detected [0] |
| dupkey_bypass | detected (HIGH, `AW003`; `WG-DUPKEY` MEDIUM) [1] | detected (CRITICAL) [2] | not detected [0] |

AgentShield's findings here come from its AI-tool persistence indicator, which matches the worm file paths such as `.claude/setup.mjs`. onopen listed the worm commands as triggers but reported 0 findings.

**False-positive rate on a benign public-repository corpus**

The corpus is 225 public GitHub repositories, cloned on 2026-12-10. They were found with Sourcegraph public code search: the 85 most-starred non-fork repositories committing each of `.claude/settings.json`, `.mcp.json` and `.vscode/tasks.json`. Both runs scanned the same clones, and every HIGH finding was reviewed by hand.

| Run | Corpus size | Repositories with a HIGH finding | With a MEDIUM or HIGH finding | Scan errors | HIGH findings reviewed |
|---|---|---|---|---|---|
| **Current (`14a7229`)** | 225 | **16 (7.1%)** | 93 (41%) | 0 | 37: 1 true positive, 36 false positives |
| Initial run (`4032b40`) | 225 | 76 (34%) | 101 (45%) | 0 | 581: 1 true positive, 580 false positives |

What changed between the runs:

- `AW011` is now MEDIUM for symlinks that resolve inside the repository.
- `AW005` now fires only for an auto-enabled project MCP server that runs a command; `mcp__*` permission entries no longer trigger it.
- `AW006` is HIGH only for download- or decode-and-run.
- The phantom `AW003` target is fixed.
- `AW013` needs 8 or more zero-width characters.
- Parse and size failures in a nested `package.json` are INFO, unless a folderOpen npm task uses that file.
- Gate-bypass fixes:
  - Links that let a trigger reach another tool folder stay HIGH.
  - `AW003` also compares real paths.
  - `AW006` is HIGH for inline code that calls a network tool, and catches more pipe-to-shell forms. A bare URL in the text, or a pipe into a script such as `python3 x.py`, does not count.
  - When a fetch tool is present, piping into any shell or interpreter, or into `eval`, is `AW006` HIGH. npm `dependsOn` object entries are resolved.
  - A directory link holding shared hooks that stay inside their own tool folder stays MEDIUM. Cross-tool file links that are not instruction files, and two-hop nested directory links, stay HIGH.

In the current run, `AW011` is still the main source of false positives: 32 findings in 12 repositories, all symlinks that are chained, nested in a linked folder, dangling, or submodules. The other false positives are 3 `AW005` findings and 1 `AW003` finding. See the false-positive analysis in [docs/evaluation.md](docs/evaluation.md).

## Install

wormgate is not on PyPI yet. Install it from GitHub:

```
uvx --from git+https://github.com/LH-GWAN/wormgate wormgate scan .
```

or

```
pipx install git+https://github.com/LH-GWAN/wormgate
```

Requires Python 3.11 or newer. There are no runtime dependencies. CI runs the tests on Linux and Windows; macOS (Apple Silicon, Python 3.12 and 3.13) was checked by hand.

## Usage

Common options for `scan` and `diff`: `--format {text,json,sarif}`, `--output FILE`, `--sarif FILE` (write a SARIF report in addition to the main output), `--fail-on {info,medium,high}` (default `high`).

```
wormgate scan [PATH] [--all-refs] [--baseline-ref REF]
wormgate diff --base REF [--head REF | --index] [PATH]
wormgate baseline update [PATH] [--reason TEXT] [--approver NAME]
```

- `scan` lints the working tree. `--all-refs` scans every branch and tag instead. `--baseline-ref REF` reads the suppressions (`.wormgate/baseline.toml`) from `REF` instead of from the working tree; with `--all-refs` the default is the remote default branch.
- `diff` reports only what is new between the merge-base of `--base` and `--head` (or the staged index with `--index`), reading suppressions from `--base`. This is the mode for pull-request gates.
- `baseline update` writes `.wormgate/baseline.toml` suppressions for the current findings. Entries that already exist keep their reason and approver; new ones get `--reason`/`--approver`. `WG-PARSE` and `WG-LIMIT` are never suppressed.

`PATH` must be an existing directory.

Exit codes: `0` no finding at or above `--fail-on`, `1` at least one such finding, `2` git or usage error (missing or invalid ref, shallow clone, `PATH` not a directory, unwritable `--output`/`--sarif`) or a corrupt baseline file. A config file that cannot be parsed is not an error: it is an `WG-PARSE` finding. That finding is HIGH (exit `1`) for every config except a `package.json` below the repository root that no folderOpen npm task uses, where it is INFO.

### GitHub Action

```yaml
on: pull_request
jobs:
  wormgate:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0
      - uses: LH-GWAN/wormgate@v0
        with:
          upload-sarif: 'true'
```

`fetch-depth: 0` is required so the base commit exists in the checkout. Inputs: `base`, `head` (default to the pull request commits; an empty `base` runs a full scan), `fail-on`, `sarif-file`, `upload-sarif`.

### pre-commit

```yaml
repos:
  - repo: https://github.com/LH-GWAN/wormgate
    rev: v0.1.0
    hooks:
      - id: wormgate
```

The hook runs `wormgate diff --base HEAD --index` and checks only the staged changes. It needs at least one commit (`HEAD` must exist), so make the initial commit before installing it.

## Rules

| ID | Severity | Title | Reference |
|---|---|---|---|
| WG-LIMIT | high | File or file-count limit exceeded | — |
| WG-PARSE | high | File could not be read or parsed | — |
| AW003 | high | Trigger runs a file in another tool's config folder | [link](https://thehackernews.com/2026/08/keyv-linked-npm-worm-poisons-hundreds.html) |
| AW004 | high | Config or target script matches a worm payload indicator | [link](https://thehackernews.com/2026/08/keyv-linked-npm-worm-poisons-hundreds.html) |
| AW005 | high | Project-controlled MCP servers are trusted automatically | [link](https://adversa.ai/blog/trustfall-coding-agent-security-flaw-rce-claude-cursor-gemini-cli-copilot/) |
| AW006 | high | Command runs downloaded, decoded or inline code | [link](https://adversa.ai/blog/trustfall-coding-agent-security-flaw-rce-claude-cursor-gemini-cli-copilot/) |
| AW007 | high | Environment override redirects traffic or code loading | [link](https://thehackernews.com/2026/02/claude-code-flaws-allow-remote-code.html) |
| AW008 | high | Permission prompts are bypassed | [link](https://raxe.ai/labs/advisories/RAXE-2026-040) |
| AW013 | high | Hidden Unicode in instruction file | [link](https://thehackernews.com/2025/03/new-rules-file-backdoor-attack-lets.html) |
| AW015 | high | Permission prompts are skipped | [link](https://code.claude.com/docs/en/permissions) |
| WG-BASELINE | medium | Baseline could not be applied | — |
| WG-CHANGED | medium | Execution surface changed since baseline ref | — |
| WG-DUPKEY | medium | Duplicate key in JSON config | — |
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
- `AW006` is medium when the command only runs inline code (`sh -c`, `node -e`) and does not download or decode it. It is high for a download or decode piped into a shell or interpreter, and for inline code that also calls a network tool (`curl`, `wget`, `fetch(` and similar); a bare URL in the text does not count.
- `AW011` is high for a symlink that cannot be resolved inside the repository, a symlink that a hook or task runs, and a submodule. A resolved symlink stays medium; its target is scanned under the link path.
- `AW013` fires on tag characters and bidi controls at any count, and on zero-width or format characters only when a file has 8 or more of them. A leading BOM is ignored.
- `WG-PARSE` and `WG-LIMIT` are info for a `package.json` below the repository root, unless a folderOpen npm task uses that file; then they stay high.

## Safety principles

- It never executes code from the scanned repository, and never runs the commands it finds in config files.
- It makes no network requests.
- It follows a symlink at most one hop, and only to a file or folder inside the repository: a symlinked config file is scanned with its target's content, as if the content lived at the link, and a symlinked tool folder is scanned through its target folder. A symlink or submodule in a tool config folder, a symlinked config file, or a symlinked hook target is reported as `AW011` HIGH. A symlinked instruction file or `package.json` outside tool folders is `AW011` MEDIUM if its in-repo target was scanned. The link text is part of the fingerprint, so re-pointing a link is reported again. A link that leaves the repository, is absolute, is missing, or points at another link is not read.
- Symlinked configs need `core.symlinks=true` for a consistent local scan. Without it (the Windows default), git checks a symlink out as a plain file holding the link text. A symlinked config then fails to parse and is reported as `WG-PARSE` HIGH.
- It calls git only for read-only commands, with `core.fsmonitor`, `log.showSignature`, `core.hooksPath`, `diff.external` and `core.pager` pinned (plus `--no-textconv`/`--no-ext-diff`) so repository config cannot launch a program, and passes user-supplied refs after `--end-of-options`.
- It fails closed: a file that cannot be parsed, or that exceeds a size or count limit, produces an `WG-PARSE` or `WG-LIMIT` finding that no baseline can suppress. The finding is HIGH except for a `package.json` nested below the repository root that no npm task uses, which is INFO: that file runs nothing on its own. A missing ref or a corrupt baseline is exit code 2. Never a silent pass.

## License

MIT

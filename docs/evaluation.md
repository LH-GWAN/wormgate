# Evaluation

This document defines how agentgate is measured and records the measured results. Fill the tables only with numbers you measured yourself.

Results below were measured on 2026-12-10 with these versions:

| Tool | Version |
|---|---|
| agentgate | 0.1.0, commit `14a7229` (current). The initial run used commit `4032b40`. |
| AgentShield | npm `ecc-agentshield@1.6.0` |
| onopen | 0.1.0, commit `ab3baa32725a6ec33edccc697b2a80453ad3ee2f` (not published on npm) |

Every tool and every clone ran in a Docker container (`node:22-bookworm`, Node v22.24.0, Python 3.11.2, git 2.39.5). No credentials or host secrets were mounted. The agentgate repository was mounted read-only and installed with `pip` from that mount. The fixture runs and the corpus scans had no network access; only the search and clone steps had network access.

## 1. Worm fixture detection comparison

Fixtures are generated at test time by `tests/worms.py` (harmless dummy payloads that reproduce the file layout of the Shai-Hulud and ChainDrop worms and several evasion variants: case bypass, per-OS task blocks, duplicate JSON keys).

Procedure for each fixture:

1. Materialize the fixture into an empty directory (for example by calling the generator from a Python shell with `tests/` on `sys.path`). The measured runs copied each fixture onto the container's case-sensitive file system before scanning.
2. Run `agentgate scan <dir>` and record the highest severity and rule IDs.
3. Run each competing tool on the same directory (section 3) and record whether it reports anything.

| Fixture | agentgate 0.1.0 (`14a7229`) | AgentShield 1.6.0 | onopen 0.1.0 |
|---|---|---|---|
| shai_hulud | detected (HIGH): `AW003` on both config files; exit 1 | detected (CRITICAL): AI-tool persistence indicator on both config files and both `setup.mjs`; exit 2 | not detected: 0 findings, both commands listed only as triggers; exit 0 |
| chaindrop | detected (HIGH): `AW003` ×2, `AW004` on `router_runtime.js`; exit 1 | detected (CRITICAL): persistence indicator on both configs, both `setup.mjs` and `router_runtime.js`; exit 2 | not detected: 0 findings; exit 0 |
| case_bypass | detected (HIGH): `AW003` on `.claude/settings.json` and `.VSCode/Tasks.json`; exit 1 | detected (CRITICAL), Claude side only: persistence indicator on `.claude/settings.json` and `.claude/setup.mjs`; `.VSCode/Tasks.json` was not read; exit 2 | not detected: 0 findings, `.VSCode/Tasks.json` not read; exit 0 |
| os_block_bypass | detected (HIGH): `AW003` on the `windows` command of the folderOpen task; exit 1 | detected (CRITICAL): persistence indicator on `.vscode/tasks.json` and `.claude/setup.mjs`; exit 2 | not detected: 0 findings, only `echo ok` listed as a trigger; exit 0 |
| dupkey_bypass | detected (HIGH): `AW003` ×2, plus `AG-DUPKEY` (MEDIUM); exit 1 | detected (CRITICAL): persistence indicator on both configs and both `setup.mjs`; exit 2 | not detected: 0 findings; exit 0 |

agentgate was re-run on the fixtures at `974817b`, `2672aae`, `43cbf2c` and `14a7229`. Every re-run reported the same findings and exit codes as the initial run at `4032b40`, so no fixture regressed. AgentShield and onopen were measured once, alongside the initial run.

Cell values: `detected (HIGH)`, `detected (lower severity)`, or `not detected`, plus the tool version. AgentShield reports severities up to CRITICAL, which is above HIGH. All three tools ran with default settings. AgentShield exits 2 when there is at least one CRITICAL finding. onopen's default is `--fail-on high`.

AgentShield's rule ID for these findings is `hooks-ai-tool-persistence-ioc-ai-tool-persistence-payload-{path,content}`, and its evidence strings are the worm file paths, such as `.claude/setup.mjs`. Variants that rename those files were not measured.

## 2. False-positive rate on a benign corpus

### Collecting the corpus

1. Find public repositories that commit `.claude/settings.json`, `.mcp.json` or `.vscode/tasks.json`. Authenticated GitHub code search is one option; the measured run used no authentication (see below).
2. Keep repositories that are plausibly benign: established projects with many contributors, not forks of known-compromised packages. Record the selection criteria and the date.
3. Clone each into one directory, one subdirectory per repository, inside a container without credentials:

   ```
   GIT_LFS_SKIP_SMUDGE=1 git -c core.hooksPath=/dev/null clone --depth 1 --no-recurse-submodules https://github.com/<owner>/<repo>.git corpus/<owner>__<repo>
   ```

   Do not open the clones in an editor or agent that executes workspace configuration. agentgate only reads them.

Measured run (2026-12-10):

- **Search.** The public grep.app API answered with HTTP 429 and a Vercel bot challenge, so it was not used. The search used Sourcegraph's public, unauthenticated stream search API (`https://sourcegraph.com/.api/search/stream`) instead. By default that API excludes forks and archived repositories. The seven queries, each prefixed with `repo:^github\.com/` and suffixed with `count:1000`, were:
  - `file:^\.claude/settings\.json$ hooks`
  - `file:^\.claude/settings\.json$ permissions`
  - `file:^\.claude/settings\.json$`
  - `file:^\.mcp\.json$ mcpServers`
  - `file:^\.mcp\.json$`
  - `file:^\.vscode/tasks\.json$ folderOpen`
  - `file:^\.vscode/tasks\.json$ tasks`

  Together they returned 567 unique repositories.
- **Selection.** The criteria were: a github.com repository; not a fork and not archived (the Sourcegraph defaults); and a name that does not match a package family named in the public worm reports (shai-hulud, chaindrop, tinycolor, cap-js, intercom-node, keyv; none matched). For each config type the 85 most-starred repositories were taken, and the corpus is the union of those three lists.
- **Result.** 226 repositories were selected and 225 cloned. One clone failed at checkout and was excluded. Every corpus repository has at least 245 stars. 108 repositories commit `.claude/settings.json`, 85 commit `.mcp.json` and 92 commit `.vscode/tasks.json`; one repository can commit more than one.

### Running

```
python scripts/eval_corpus.py corpus --out results.csv
```

The CSV has the columns `repo,high,medium,info,rules` (`rules` is a `;`-separated list of rule IDs, or `error` if the repository could not be scanned). The last line printed is `high_rate=<fraction of repositories with at least one HIGH finding>`.

To review the findings, also save `agentgate scan --format json <repo>` for each repository. In the measured run, the per-repository HIGH and MEDIUM counts from the JSON output matched `results.csv` exactly.

### Reporting

The corpus was first scanned at `4032b40`, the initial run. The initial run prompted false-positive fixes, and a security review then closed gate bypasses in those fixes. The corpus was re-scanned at `974817b`, at `2672aae`, at `43cbf2c`, and at `14a7229`, the current run. The `14a7229` scan gave the same findings as `43cbf2c`, at every severity.

Every scan read the same 225 clones from the same container setup, with no network. The current run is the headline. The intermediate runs differed from the current one by at most two repositories: 17 at `974817b` and 18 at `2672aae`, against 16 now. The `2672aae` run had 2 extra `AW006` false positives, from URLs in printed install hints, which `43cbf2c` removed. Those differences are folded into the list below rather than shown as separate columns.

| Metric | Current (`14a7229`) | Initial run (`4032b40`) |
|---|---|---|
| Corpus size (repositories) | 225 (226 selected, 1 clone failed) | 225 |
| Collection date and query | 2026-12-10; Sourcegraph public stream search, the 7 queries above, the 85 most-starred repositories per config type | same corpus |
| Repositories with at least one HIGH finding (`high_rate`) | **16 / 225 = 0.071** | 76 / 225 = 0.338 |
| Repositories with at least one MEDIUM or HIGH finding | 93 / 225 = 0.413 | 101 / 225 = 0.449 |
| Repositories that failed to scan (`error`) | 0 | 0 |
| HIGH findings classified by hand | 37: 1 true positive, 36 false positives | 581: 1 true positive, 580 false positives |
| Repositories whose HIGH findings are all false positives | 15 / 225 = 0.067 | 75 / 225 = 0.333 |

What changed between the initial and current runs (commits `38d9e6e`, `32ab3e4`, `e85e810`, `974817b`, `2672aae`, `43cbf2c` and `14a7229`):

- `AW011` is MEDIUM for symlinks that resolve inside the repository.
- `AW005` fires only for an enabled, or enable-all, project MCP server that runs a command; `mcp__*` permission entries no longer trigger it.
- `AW006` is HIGH only for download- or decode-and-run, or for inline code that also calls a network tool. Inline code alone is MEDIUM. More pipe-to-shell forms are recognized, but a bare URL, or a pipe into a script such as `python3 x.py`, does not count. When a fetch tool is present, piping into any shell or interpreter, or into `eval`, is HIGH.
- npm `dependsOn` object entries are resolved directly.
- The phantom trailing-quote `AW003` target is fixed.
- `AW013` needs 8 or more zero-width characters.
- `AG-PARSE` and `AG-LIMIT` on a nested `package.json` are INFO, unless a folderOpen npm task uses that file.
- Links that let a trigger reach a script or folder in another tool folder stay HIGH, and `AW003` compares real paths as well as link paths.
- A link nested inside a symlinked folder now follows the resolution of its real counterpart. Two-hop nested directory links stay HIGH.
- A directory link whose hooks do not leave its tool folder stays MEDIUM. A cross-tool file link that is not an instruction file is HIGH.

Review every HIGH finding by hand and classify it as a true positive or a false positive before publishing a rate. Report the per-rule breakdown from the `rules` column.

A **true positive** means the committed config text really makes the agent or editor auto-run something risky, or removes the approval prompt for every action. Every HIGH finding was classified from the config text only; nothing was executed.

Per-rule breakdown, given as findings / repositories with that finding. In the HIGH rows, TP and FP count true and false positives.

| Rule | Current (`14a7229`) | Initial run (`4032b40`) |
|---|---|---|
| AW011 HIGH | 32 / 12 (TP 0, FP 32) | 370 / 58 (TP 0, FP 370) |
| AW005 HIGH | 3 / 3 (TP 0, FP 3) | 162 / 19 (TP 0, FP 162) |
| AW003 HIGH | 1 / 1 (TP 0, FP 1) | 2 / 1 (TP 0, FP 2) |
| AW008 HIGH | 1 / 1 (TP 1, FP 0) | 1 / 1 (TP 1, FP 0) |
| AW006 HIGH | none | 34 / 9 (TP 0, FP 34) |
| AW013 HIGH | none | 2 / 2 (TP 0, FP 2) |
| AG-LIMIT HIGH | none | 9 / 1 (TP 0, FP 9) |
| AG-PARSE HIGH | none | 1 / 1 (TP 0, FP 1) |
| AW011 MEDIUM | 1382 / 77 | 1044 / 46 |
| AW006 MEDIUM | 34 / 9 | none |
| AW009 MEDIUM | 24 / 12 | 24 / 12 |
| AG-DUPKEY MEDIUM | 4 / 2 | 4 / 2 |
| AW012 MEDIUM | 4 / 4 | 4 / 4 |
| AW001 INFO | 249 / 67 | 249 / 67 |
| AS001 INFO | 103 / 71 | 103 / 71 |
| AW002 INFO | 15 / 6 | 15 / 6 |
| AG-LIMIT INFO | 9 / 1 | none |
| AG-PARSE INFO | 1 / 1 | none |

No HIGH finding came from `AW004`, `AW007` or `AW015` in either run.

### False-positive analysis (current run, `14a7229`)

- **AW011 (32 findings, 12 repositories), all false positives.** Every finding is a symlink or submodule that shares skills or instructions, and none of them can be resolved in one hop:
  - 20 are chained links. For example, a `.claude/skills/x` link points at `.agents/skills/x`, which is itself a link.
  - 3 sit inside a symlinked tool folder, for example `.claude/skills` → `../.agents/skills`. Two are directory links and one is a script link, and every target exists in the repository. They stay HIGH by design: two-hop nested directory links and nested links to non-instruction files are not followed. An instruction-file link in the same position is MEDIUM.
  - 6 are dangling: an uncommitted root `.env` or a missing skill file.
  - 1 has a link text that ends in newlines.
  - 2 are submodules in a tool folder.
- **AW005 (3 findings, 3 repositories), false positives under the rubric.** Each one is an `enabledMcpjsonServers` entry for a stdio server, so the server starts without approval.
  - Two run a repository-local program. agentgate rates the same exposure INFO when it comes from a hook.
  - One runs `npx <first-party package>@latest`. This one is borderline: unpinned, but not download-and-run of arbitrary code.
- **AW003 (1 finding), false positive.** A Codex MCP entry runs an MCP server whose source is kept under `.claude/` and shared by both tools. It is not a cross-tool loop. The real-path check added no new `AW003` finding.
- **AW008 (1 finding), true positive.** A committed project `.claude/settings.json` sets `permissions.defaultMode` to `bypassPermissions`. This turns off approval prompts for everyone who opens the repository with Claude Code.

### False-positive analysis (initial run, `4032b40`)

- **AW011 (370 findings, 58 repositories).** In-repo symlinks and submodules that share skills, rules, instructions or `.env` files across tools. None was absolute or left the repository.
- **AW005 (162 findings).**
  - 153 were `permissions.allow` entries starting with `mcp__`. These pre-approve tool calls; they do not start a server.
  - 9 were enable settings. In 5 repositories either no `.mcp.json` defined the enabled server, or the enabled servers were HTTP endpoints only.
- **AW006 (34 findings).** Readable `sh -c`, `bash -c` or `node -p` wrappers, with no download, decode or pipe to a shell. Some were MCP entries, labelled "auto-run".
- **AW003 (2 findings).** One shared MCP server source, plus a phantom target with a trailing `'`.
- **AW013 (2 findings).** Isolated U+200B or U+FEFF characters in prose.
- **AG-PARSE (1) and AG-LIMIT (9).** A `package.json` test fixture and `package.json` files in a vendored registry.
- **AW008 (1 finding).** The same true positive as in the current run.

## 3. Competing tools

AgentShield and onopen are measured by a person, in an isolated environment (disposable VM or container, no credentials, no network where the tool allows it). Do not run them on a machine that holds real secrets.

1. Install the tool at a pinned version and record the version.
2. Run it against each materialized fixture directory from section 1 with its default settings.
3. Record whether it produced any finding for the worm files, and its exit code.
4. Do not extrapolate from documentation or source reading; only recorded runs go into the table.

Measured setup:

- **AgentShield.** `npm install -g --ignore-scripts ecc-agentshield@1.6.0`, run as `agentshield scan --path <dir>`.
- **onopen.** Fetched at commit `ab3baa32725a6ec33edccc697b2a80453ad3ee2f`, which was the tip of `main` on 2026-12-10. It has no runtime dependencies, so no `npm install` was needed. Run as `node bin/onopen.js <dir>`.
- **JSON runs.** Each tool was also run once with JSON output to read rule IDs. The exit codes matched the default runs.

## 4. Known limits

- The fixtures are dummy files shaped like public worm reports. Detection of fixtures is not a claim about detecting real payloads.
- A benign corpus found by code search is biased toward projects that already use these configuration files.
- The measured corpus is biased toward popular projects, and the rules were tuned on the same corpus between the two runs. A fresh corpus would give a less biased current rate.
- Popularity also shaped the search results. Every repository has at least 245 stars, and every one of the 567 search results had at least 151 stars. The corpus's folderOpen coverage is thin: 6 repositories have an `AW002` finding.
- The true-positive and false-positive classification is one reviewer's judgment from config text. The borderline cases are described above.

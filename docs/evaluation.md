# Evaluation

This document defines how agentgate is measured. No results have been collected yet; every table below is a template. Fill the tables only with numbers you measured yourself.

## 1. Worm fixture detection comparison

Fixtures are generated at test time by `tests/worms.py` (harmless dummy payloads that reproduce the file layout of the Shai-Hulud and ChainDrop worms and several evasion variants: case bypass, per-OS task blocks, duplicate JSON keys).

Procedure for each fixture:

1. Materialize the fixture into an empty directory (for example by calling the generator from a Python shell with `tests/` on `sys.path`).
2. Run `agentgate scan <dir>` and record the highest severity and rule IDs.
3. Run each competing tool on the same directory (section 3) and record whether it reports anything.

| Fixture | agentgate | AgentShield | onopen |
|---|---|---|---|
| shai_hulud | not yet measured | not yet measured | not yet measured |
| chaindrop | not yet measured | not yet measured | not yet measured |
| case_bypass | not yet measured | not yet measured | not yet measured |
| os_block_bypass | not yet measured | not yet measured | not yet measured |
| dupkey_bypass | not yet measured | not yet measured | not yet measured |

Cell values: `detected (HIGH)`, `detected (lower severity)`, or `not detected`, plus the tool version.

## 2. False-positive rate on a benign corpus

### Collecting the corpus

1. Use authenticated GitHub code search to find public repositories that commit `.claude/settings.json` or `.mcp.json` (for example the queries `path:.claude filename:settings.json` and `filename:.mcp.json`). Authentication is required for code search.
2. Keep repositories that are plausibly benign: established projects with many contributors, not forks of known-compromised packages. Record the selection criteria and the date.
3. Clone each into one directory, one subdirectory per repository:

   ```
   git clone --depth 1 https://github.com/<owner>/<repo>.git corpus/<owner>__<repo>
   ```

   Do not open the clones in an editor or agent that executes workspace configuration. agentgate only reads them.

### Running

```
python scripts/eval_corpus.py corpus --out results.csv
```

The CSV has the columns `repo,high,medium,info,rules` (`rules` is a `;`-separated list of rule IDs, or `error` if the repository could not be scanned). The last line printed is `high_rate=<fraction of repositories with at least one HIGH finding>`.

### Reporting

| Metric | Value |
|---|---|
| Corpus size (repositories) | not yet measured |
| Collection date and query | not yet measured |
| Repositories with at least one HIGH finding (`high_rate`) | not yet measured |
| Repositories with at least one MEDIUM or HIGH finding | not yet measured |
| Repositories that failed to scan (`error`) | not yet measured |

Review every HIGH finding by hand and classify it as a true positive or a false positive before publishing a rate. Report the per-rule breakdown from the `rules` column.

## 3. Competing tools

AgentShield and onopen are measured by a person, in an isolated environment (disposable VM or container, no credentials, no network where the tool allows it). Do not run them on a machine that holds real secrets.

1. Install the tool at a pinned version and record the version.
2. Run it against each materialized fixture directory from section 1 with its default settings.
3. Record whether it produced any finding for the worm files, and its exit code.
4. Do not extrapolate from documentation or source reading; only recorded runs go into the table.

## 4. Known limits

- The fixtures are dummy files shaped like public worm reports. Detection of fixtures is not a claim about detecting real payloads.
- A benign corpus found by code search is biased toward projects that already use these configuration files.

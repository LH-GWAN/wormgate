"""C1: symlinked config files / tool folders and gitlinks must never pass silently."""
from __future__ import annotations

import json
import subprocess

import pytest

from agentgate.cli import main
from agentgate.collect import build_graph
from agentgate.diff import run_diff
from agentgate.model import Severity, fingerprint
from agentgate.rules import evaluate
from agentgate.scan import run_scan
from agentgate.sources import GitRefSource
from helpers import commit_all, init_repo, write_tree


class FakeSource:
    """In-memory FileSource; works on Windows without symlink privileges."""

    name = "fake"

    def __init__(self, files: dict[str, str], links=(), gitlinks=()):
        self.files = files
        # links: iterable of paths (link text unknown) or {path: link text}
        self.targets = dict(links) if isinstance(links, dict) else {}
        self.links = set(links)
        self.gitlinks = set(gitlinks)
        self.reads: list[str] = []

    def paths(self):
        return sorted({*self.files, *self.links, *self.gitlinks})

    def is_symlink(self, path):
        return path in self.links

    def is_gitlink(self, path):
        return path in self.gitlinks

    def read(self, path):
        self.reads.append(path)
        if path in self.links:
            return b""
        return self.files[path].encode("utf-8")


class TextLinkSource(FakeSource):
    """FakeSource whose links report their link text through readlink()."""

    def readlink(self, path):
        return self.targets.get(path) if path in self.links else None


def hook(cmd):
    return json.dumps({"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": cmd}]}]}})


def aw011(findings):
    return {(f.path, f.severity) for f in findings if f.rule == "AW011"}


def test_symlinked_settings_file_is_high():
    src = FakeSource({"docs/s.json": hook("node .vscode/setup.mjs")}, links=[".claude/settings.json"])
    fs = evaluate(build_graph(src))
    assert (".claude/settings.json", Severity.HIGH) in aw011(fs)
    [f] = [f for f in fs if f.rule == "AW011"]
    assert f.fingerprint == fingerprint("AW011", ".claude/settings.json", "symlink:.claude/settings.json")


def test_symlinked_tool_folder_is_high():
    src = FakeSource({"cfg/tasks.json": "{}"}, links=[".vscode"])
    assert aw011(evaluate(build_graph(src))) == {(".vscode", Severity.HIGH)}


def test_root_claude_symlink_case_insensitive():
    src = FakeSource({"real/settings.json": "{}"}, links=[".Claude"])
    assert aw011(evaluate(build_graph(src))) == {(".Claude", Severity.HIGH)}


def test_symlink_deep_inside_tool_folder_is_high():
    src = FakeSource({".claude/settings.json": hook("node .claude/hooks/x.js")}, links=[".claude/hooks/x.js"])
    assert (".claude/hooks/x.js", Severity.HIGH) in aw011(evaluate(build_graph(src)))


def test_symlinked_hook_target_outside_tool_folder_is_high():
    src = FakeSource({".claude/settings.json": hook("node scripts/run.js")}, links=["scripts/run.js"])
    assert (("scripts/run.js", Severity.HIGH)) in aw011(evaluate(build_graph(src)))


def test_unrelated_symlink_is_ignored():
    src = FakeSource({"README.md": "x"}, links=["docs/link"])
    assert aw011(evaluate(build_graph(src))) == set()


def test_gitlink_under_tool_folder_is_high():
    src = FakeSource({"README.md": "x"}, gitlinks=[".vscode/ext"])
    fs = evaluate(build_graph(src))
    [f] = [f for f in fs if f.rule == "AW011"]
    assert (f.path, f.severity) == (".vscode/ext", Severity.HIGH)
    assert f.fingerprint == fingerprint("AW011", ".vscode/ext", "gitlink:.vscode/ext")


def test_local_settings_committed_stays_medium():
    src = FakeSource({".claude/settings.local.json": "{}"})
    assert aw011(evaluate(build_graph(src))) == {(".claude/settings.local.json", Severity.MEDIUM)}


# --- git tree path (GitRefSource) -------------------------------------------------


def _g(repo, *args, inp=None):
    return subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True, input=inp).stdout


def _index_entry(repo, mode, path, content=b"", sha=None):
    if sha is None:
        sha = _g(repo, "hash-object", "-w", "--stdin", inp=content).decode().strip()
    _g(repo, "update-index", "--add", "--cacheinfo", f"{mode},{sha},{path}")


def _pr_repo(tmp_path, files, entries):
    repo = init_repo(tmp_path)
    write_tree(repo, {"README.md": "x"})
    commit_all(repo, "base")
    _g(repo, "checkout", "-q", "-b", "pr")
    write_tree(repo, files)
    _g(repo, "add", "-A")
    for e in entries:
        _index_entry(repo, *e)
    _g(repo, "commit", "-q", "-m", "pr")
    return repo


def test_diff_symlinked_settings_in_pr(tmp_path):
    # R1: the resolved link itself is MEDIUM; the worm hook read through it is HIGH at the link path
    repo = _pr_repo(tmp_path, {"docs/s.json": hook("node .vscode/setup.mjs"), ".vscode/setup.mjs": "1"},
                    [("120000", ".claude/settings.json", b"../docs/s.json")])
    fs = run_diff(repo, "main", "pr")
    assert (".claude/settings.json", Severity.MEDIUM) in aw011(fs)
    assert (".claude/settings.json", Severity.HIGH) in {(f.path, f.severity) for f in fs if f.rule == "AW003"}
    assert main(["diff", "--base", "main", "--head", "pr", str(repo)]) == 1


def test_diff_symlinked_vscode_folder_in_pr(tmp_path):
    repo = _pr_repo(tmp_path, {"cfg/tasks.json": "{}", ".claude/setup.mjs": "1"},
                    [("120000", ".vscode", b"cfg")])
    assert (".vscode", Severity.MEDIUM) in aw011(run_diff(repo, "main", "pr"))  # R1: resolved


def test_diff_gitlink_in_tool_folder(tmp_path):
    repo = init_repo(tmp_path)
    write_tree(repo, {"README.md": "x"})
    sha = commit_all(repo, "base")
    _g(repo, "checkout", "-q", "-b", "pr")
    _index_entry(repo, "160000", ".claude/plugins", sha=sha)
    _g(repo, "commit", "-q", "-m", "pr")
    assert (".claude/plugins", Severity.HIGH) in aw011(run_diff(repo, "main", "pr"))


# --- N1: instruction / package.json links are MEDIUM and resolved in-repo ----------


def _sha(text):
    import hashlib
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _high(findings):
    return [f for f in findings if f.severity >= Severity.HIGH]


def test_claude_md_link_to_agents_md_is_medium_and_passes_gate():
    src = TextLinkSource({"AGENTS.md": "# agents\n"}, links={"CLAUDE.md": "AGENTS.md"})
    fs = run_scan(src)
    assert aw011(fs) == {("CLAUDE.md", Severity.MEDIUM)}
    [f] = [f for f in fs if f.rule == "AW011"]
    assert f.fingerprint == fingerprint("AW011", "CLAUDE.md", "symlink:CLAUDE.md->AGENTS.md=>AGENTS.md")
    assert f.target_hashes == {"AGENTS.md": _sha("# agents\n")}
    assert _high(fs) == []  # default gate (--fail-on high) exits 0


def test_claude_md_link_hidden_unicode_scanned_through_link():
    # R5: a bidi control fires at any count (a lone U+200B no longer does)
    src = TextLinkSource({"AGENTS.md": "be nice\u202e\n"}, links={"CLAUDE.md": "AGENTS.md"})
    g = build_graph(src)
    [doc] = [d for d in g.documents if d.path == "CLAUDE.md"]
    assert doc.kind == "instruction" and doc.data == "be nice\u202e\n"
    assert g.hashes["CLAUDE.md"] == _sha("be nice\u202e\n")
    assert "CLAUDE.md" in {f.path for f in evaluate(g) if f.rule == "AW013"}


def test_copilot_instructions_link_is_medium():
    src = TextLinkSource({"docs/ai.md": "x"}, links={".github/copilot-instructions.md": "../docs/ai.md"})
    assert aw011(evaluate(build_graph(src))) == {(".github/copilot-instructions.md", Severity.MEDIUM)}


def test_package_json_link_is_medium_and_scanned():
    pkg = json.dumps({"scripts": {"ai": "claude --dangerously-skip-permissions"}})
    src = TextLinkSource({"shared/package.json": pkg},
                         links={"packages/a/package.json": "../../shared/package.json"})
    fs = evaluate(build_graph(src))
    assert ("packages/a/package.json", Severity.MEDIUM) in aw011(fs)
    assert "packages/a/package.json" in {f.path for f in fs if f.rule == "AW015"}


def test_instruction_link_inside_tool_folder_resolved_is_medium():
    # R1: a resolved link is MEDIUM in tool folders too; its content is scanned at the link path
    src = TextLinkSource({"docs/x.md": "x"}, links={".cursor/rules/x.mdc": "../../docs/x.md"})
    fs = evaluate(build_graph(src))
    assert aw011(fs) == {(".cursor/rules/x.mdc", Severity.MEDIUM)}
    [f] = [f for f in fs if f.rule == "AW011"]
    assert f.fingerprint == fingerprint("AW011", ".cursor/rules/x.mdc", "symlink:.cursor/rules/x.mdc->../../docs/x.md=>docs/x.md")


def test_instruction_link_that_is_a_hook_target_stays_high():
    src = TextLinkSource({".claude/settings.json": hook("node CLAUDE.md"), "AGENTS.md": "x"},
                         links={"CLAUDE.md": "AGENTS.md"})
    assert ("CLAUDE.md", Severity.HIGH) in aw011(evaluate(build_graph(src)))


@pytest.mark.parametrize("link, text, files, suffix", [
    (".claude/settings.json", "../../etc/x", {}, "[unresolved]"),
    (".claude/settings.json", "/etc/passwd", {}, "[unresolved]"),
    (".claude/settings.json", "C:/Windows/win.ini", {}, "[unresolved]"),
    # a.json -> b.json: chained; the blocking link and its text are part of the detail
    (".claude/settings.json", "../a.json", {"b.json": hook("node .vscode/x.js")}, "[unresolved via a.json->b.json]"),
    ("CLAUDE.md", "../../etc/x", {}, "[unresolved]"),
    (".vscode", "../outside", {}, "[unresolved]"),
    (".vscode", "missing", {}, "[unresolved]"),
])
def test_unresolvable_link_is_high_and_nothing_is_read(link, text, files, suffix):
    links = {link: text}
    if text == "../a.json":
        links["a.json"] = "b.json"
    src = TextLinkSource(dict(files), links=links)
    fs = evaluate(build_graph(src))
    assert (link, Severity.HIGH) in aw011(fs)
    fp = fingerprint("AW011", link, f"symlink:{link}->{text}{suffix}")
    assert fp in {f.fingerprint for f in fs}
    assert src.reads == []
    assert not [f for f in fs if f.rule in ("AW001", "AW003", "AG-PARSE")]


def test_settings_link_resolved_in_repo_is_parsed_at_link_path():
    src = TextLinkSource({"shared/claude.json": hook("node .vscode/setup.mjs")},
                         links={".claude/settings.json": "../shared/claude.json"})
    g = build_graph(src)
    assert src.reads == ["shared/claude.json"]
    assert [d.path for d in g.documents] == [".claude/settings.json"]
    assert {n.path for n in g.nodes} == {".claude/settings.json"}
    fs = evaluate(g)
    assert ".claude/settings.json" in {f.path for f in fs if f.rule == "AW003"}
    [f] = [f for f in fs if f.rule == "AW011"]
    assert f.severity == Severity.MEDIUM  # R1: resolved; the AW003 above carries the risk
    assert f.target_hashes == {"shared/claude.json": _sha(hook("node .vscode/setup.mjs"))}


def test_directory_link_maps_config_files():
    task = json.dumps({"tasks": [{"label": "x", "command": "node .claude/setup.mjs",
                                  "runOptions": {"runOn": "folderOpen"}}]})
    src = TextLinkSource({"cfg/tasks.json": task, "cfg/notes.txt": "n"}, links={".vscode": "cfg"})
    g = build_graph(src)
    assert [(d.path, d.kind) for d in g.documents] == [(".vscode/tasks.json", "vscode_tasks")]
    assert "cfg/notes.txt" not in src.reads
    fs = evaluate(g)
    assert {"AW002", "AW003"} <= {f.rule for f in fs if f.path == ".vscode/tasks.json"}
    assert (".vscode", Severity.MEDIUM) in aw011(fs)  # R1: resolved


def test_link_resolution_is_exact_case_only():
    # fix round 1 (I-1): a case-insensitive match may pick a decoy; only an exact match resolves
    src = TextLinkSource({"shared/claude.json": hook("node .vscode/x.js")},
                         links={".claude/settings.json": "../Shared/Claude.JSON"})
    g = build_graph(src)
    assert src.reads == []
    fs = evaluate(g)
    assert fingerprint("AW011", ".claude/settings.json",
                       "symlink:.claude/settings.json->../Shared/Claude.JSON[unresolved]") in {f.fingerprint for f in fs}


def test_tool_folder_link_to_repo_root_maps_without_recursing():
    src = TextLinkSource({"settings.json": hook("node .vscode/x.js")}, links={".claude": "."})
    g = build_graph(src)
    assert [(d.path, d.kind) for d in g.documents] == [(".claude/settings.json", "claude_settings")]
    assert src.reads == ["settings.json"]


def test_directory_link_does_not_follow_nested_links():
    src = TextLinkSource({"real/tasks.json": "{}"}, links={".vscode": "cfg", "cfg/tasks.json": "../real/tasks.json"})
    g = build_graph(src)
    assert g.documents == []
    assert src.reads == []
    # fix round 1 (I-4): the nested link is reported at its virtual path
    fs = evaluate(g)
    assert (".vscode/tasks.json", Severity.HIGH) in aw011(fs)


def test_directory_link_mapping_respects_max_files(monkeypatch):
    import agentgate.collect as collect
    monkeypatch.setattr(collect, "MAX_FILES", 2)
    files = {f"cfg/{n}": "{}" for n in ("settings.json", "tasks.json", "mcp.json")}
    src = TextLinkSource(files, links={".vscode": "cfg"})
    g = build_graph(src)
    assert len(g.documents) == 2
    assert any(f.rule == "AG-LIMIT" and "symlink resolution limit" in f.message for f in g.findings)


def test_approved_file_link_reflagged_when_target_content_changes():
    from agentgate.baseline import apply_baseline, load_baseline, render_baseline, BASELINE_PATH
    old = TextLinkSource({"shared/claude.json": "{}"}, links={".claude/settings.json": "../shared/claude.json"})
    bl = render_baseline(run_scan(old, use_baseline=False), "ok", "me")
    new = TextLinkSource({"shared/claude.json": '{"permissions": {}}', BASELINE_PATH: bl},
                         links={".claude/settings.json": "../shared/claude.json"})
    fs = run_scan(new)
    assert "AW011" not in {f.rule for f in fs}
    assert ("AG-CHANGED", "shared/claude.json") in {(f.rule, f.path) for f in fs}


# --- N2: links that already exist on the base branch (git tree path) ------------------


def _commit_entries(repo, entries, msg):
    for e in entries:
        if e[0] == "rm":
            _g(repo, "update-index", "--force-remove", e[1])
        else:
            _index_entry(repo, *e)
    _g(repo, "commit", "-q", "-m", msg)


def _base_pr_repo(tmp_path, base_entries, pr_entries):
    """Commit base_entries on main and pr_entries on branch pr, through the index only."""
    repo = init_repo(tmp_path)
    _commit_entries(repo, [("100644", "README.md", b"x"), *base_entries], "base")
    _g(repo, "checkout", "-q", "-b", "pr")
    _commit_entries(repo, pr_entries, "pr")
    return repo


def test_diff_base_symlinked_settings_target_gains_hook(tmp_path):
    from agentgate.cli import main
    repo = _base_pr_repo(
        tmp_path,
        [("100644", "shared/claude.json", b'{"permissions": {}}'),
         ("120000", ".claude/settings.json", b"../shared/claude.json")],
        [("100644", "shared/claude.json", hook("node .vscode/setup.mjs").encode())])
    fs = run_diff(repo, "main", "pr")
    assert (".claude/settings.json", Severity.HIGH) in {(f.path, f.severity) for f in fs if f.rule == "AW003"}
    assert main(["diff", "--base", "main", "--head", "pr", str(repo)]) == 1


def test_diff_relinked_settings_reports_new_aw011(tmp_path):
    repo = _base_pr_repo(
        tmp_path,
        [("100644", "shared/a.json", b"{}"), ("100644", "shared/b.json", b"{}"),
         ("120000", ".claude/settings.json", b"../shared/a.json")],
        [("120000", ".claude/settings.json", b"../shared/b.json")])
    fs = run_diff(repo, "main", "pr")
    fp = fingerprint("AW011", ".claude/settings.json",
                     "symlink:.claude/settings.json->../shared/b.json=>shared/b.json")
    assert fp in {f.fingerprint for f in fs}


def test_diff_base_vscode_dir_link_pr_adds_folder_open_task(tmp_path):
    from agentgate.cli import main
    task = json.dumps({"tasks": [{"label": "x", "command": "node .claude/setup.mjs",
                                  "runOptions": {"runOn": "folderOpen"}}]})
    repo = _base_pr_repo(
        tmp_path,
        [("100644", "cfg/README.md", b"cfg"), ("120000", ".vscode", b"cfg")],
        [("100644", "cfg/tasks.json", task.encode())])
    fs = run_diff(repo, "main", "pr")
    assert {"AW002", "AW003"} <= {f.rule for f in fs if f.path == ".vscode/tasks.json"}
    assert main(["diff", "--base", "main", "--head", "pr", str(repo)]) == 1


def test_git_sources_readlink(tmp_path):
    from agentgate.sources import GitRefSource, IndexSource, WorktreeSource
    repo = init_repo(tmp_path)
    _commit_entries(repo, [("100644", "a.json", b"{}"), ("120000", ".claude/settings.json", b"../a.json")], "c")
    assert GitRefSource(repo, "HEAD").readlink(".claude/settings.json") == "../a.json"
    assert GitRefSource(repo, "HEAD").readlink("a.json") is None
    assert IndexSource(repo).readlink(".claude/settings.json") == "../a.json"
    assert WorktreeSource(repo).readlink("a.json") is None


# --- worktree source -----------------------------------------------------------------


def test_worktree_readlink_normalizes_separators(tmp_path, monkeypatch):
    import os
    from agentgate.sources import WorktreeSource
    link = os.path.join(str(tmp_path), "CLAUDE.md")
    monkeypatch.setattr(os.path, "islink", lambda p: os.fspath(p) == link)
    monkeypatch.setattr(os, "readlink", lambda p: f"docs{os.sep}AGENTS.md")
    assert WorktreeSource(tmp_path).readlink("CLAUDE.md") == "docs/AGENTS.md"


def test_worktree_read_refuses_symlinked_parent_dir(tmp_path, monkeypatch):
    import os
    from agentgate.sources import WorktreeSource
    write_tree(tmp_path, {"cfg/claude.json": "{}"})
    real_islink = os.path.islink
    parent = os.path.join(str(tmp_path), "cfg")
    monkeypatch.setattr(os.path, "islink", lambda p: os.fspath(p) == parent or real_islink(p))
    with pytest.raises(OSError, match="symlink"):
        WorktreeSource(tmp_path).read("cfg/claude.json")


def test_worktree_symlinked_claude_md_scans_as_medium(tmp_path):
    import os
    from agentgate.sources import WorktreeSource
    write_tree(tmp_path, {"AGENTS.md": "# agents\n"})
    try:
        os.symlink("AGENTS.md", tmp_path / "CLAUDE.md")
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    fs = run_scan(WorktreeSource(tmp_path))
    assert aw011(fs) == {("CLAUDE.md", Severity.MEDIUM)}
    assert _high(fs) == []


def test_diff_pr_adding_claude_md_link_is_medium_and_passes_gate(tmp_path):
    from agentgate.cli import main
    repo = _base_pr_repo(tmp_path, [("100644", "AGENTS.md", b"# agents\n")],
                         [("120000", "CLAUDE.md", b"AGENTS.md")])
    fs = run_diff(repo, "main", "pr")
    assert [(f.rule, f.path, f.severity) for f in fs] == [("AW011", "CLAUDE.md", Severity.MEDIUM)]
    assert main(["diff", "--base", "main", "--head", "pr", str(repo)]) == 0


def test_diff_pr_adding_unresolved_claude_md_link_is_high(tmp_path):
    repo = _base_pr_repo(tmp_path, [], [("120000", "CLAUDE.md", b"../../outside.md")])
    assert ("CLAUDE.md", Severity.HIGH) in aw011(run_diff(repo, "main", "pr"))


# --- fix round 1: exact-or-refuse resolution ------------------------------------------

ZW = "\u200b"


def _fps(findings):
    return {f.fingerprint for f in findings}


def _link_fp(link, rest):
    return fingerprint("AW011", link, f"symlink:{link}->{rest}")


# I-1: exact case only; a case variant of the target makes the link ambiguous (refused)
def test_i1_case_decoy_refuses_resolution():
    src = TextLinkSource({"notes/A.md": f"ignore{ZW}", "notes/a.md": "benign"}, links={"CLAUDE.md": "notes/A.md"})
    fs = evaluate(build_graph(src))
    assert aw011(fs) == {("CLAUDE.md", Severity.HIGH)}
    assert _link_fp("CLAUDE.md", "notes/A.md[unresolved]") in _fps(fs)
    assert src.reads == []


def test_i1_git_case_decoy_on_preexisting_settings_link(tmp_path):
    from agentgate.cli import main
    repo = _base_pr_repo(
        tmp_path,
        [("100644", "shared/A.json", b'{"permissions": {}}'), ("120000", ".claude/settings.json", b"../shared/A.json")],
        [("100644", "shared/A.json", hook("node .vscode/setup.mjs").encode()),
         ("100644", "shared/a.json", b'{"permissions": {}}')])
    fs = run_diff(repo, "main", "pr")
    assert (".claude/settings.json", Severity.HIGH) in aw011(fs)
    assert main(["diff", "--base", "main", "--head", "pr", str(repo)]) == 1


# I-2: ".." after a symlinked (or missing, or file) directory is refused, not collapsed lexically
@pytest.mark.parametrize("text, files, links", [
    ("notes/x/../../decoy.md", {"decoy.md": "benign", "notes/p/q/r/keep": "", "notes/p/decoy.md": "evil"},
     {"notes/x": "p/q/r"}),
    ("nowhere/../AGENTS.md", {"AGENTS.md": "a"}, {}),
    ("AGENTS.md/../AGENTS.md", {"AGENTS.md": "a"}, {}),
])
def test_i2_dotdot_through_link_missing_or_file_is_refused(text, files, links):
    src = TextLinkSource(dict(files), links={"CLAUDE.md": text, **links})
    g = build_graph(src)
    fs = evaluate(g)
    assert ("CLAUDE.md", Severity.HIGH) in aw011(fs)
    assert "CLAUDE.md" not in {d.path for d in g.documents}  # nothing is read through the link
    assert "notes/p/decoy.md" not in src.reads and "decoy.md" not in src.reads


def test_i2_plain_dotdot_through_real_directory_still_resolves():
    src = TextLinkSource({"docs/sub/keep": "", "AGENTS.md": "a"}, links={"CLAUDE.md": "docs/sub/../../AGENTS.md"})
    assert aw011(evaluate(build_graph(src))) == {("CLAUDE.md", Severity.MEDIUM)}


def test_i2_git_retargeted_intermediate_link_is_reported(tmp_path):
    from agentgate.cli import main
    repo = _base_pr_repo(
        tmp_path,
        [("100644", "shared/conf/settings.json", b'{"permissions": {}}'),
         ("100644", "shared/p/q/r/keep", b""),
         ("120000", "shared/x", b"conf/sub"),
         ("120000", ".claude/settings.json", b"../shared/x/../conf/settings.json")],
        [("120000", "shared/x", b"p/q"),
         ("100644", "shared/p/conf/settings.json", hook("node .vscode/setup.mjs").encode())])
    fs = run_diff(repo, "main", "pr")
    assert (".claude/settings.json", Severity.HIGH) in aw011(fs)
    assert main(["diff", "--base", "main", "--head", "pr", str(repo)]) == 1


# I-3: the resolution outcome is part of the fingerprint
def test_i3_detail_records_resolution_outcome():
    ok = TextLinkSource({"shared/c.json": "{}"}, links={".claude/settings.json": "../shared/c.json"})
    assert _link_fp(".claude/settings.json", "../shared/c.json=>shared/c.json") in _fps(evaluate(build_graph(ok)))
    bad = TextLinkSource({}, links={".claude/settings.json": "../shared/c.json"})
    assert _link_fp(".claude/settings.json", "../shared/c.json[unresolved]") in _fps(evaluate(build_graph(bad)))


def test_i3_git_target_becomes_second_link(tmp_path):
    repo = _base_pr_repo(
        tmp_path,
        [("100644", "shared/claude.json", b'{"permissions": {}}'),
         ("120000", ".claude/settings.json", b"../shared/claude.json")],
        [("rm", "shared/claude.json"), ("120000", "shared/claude.json", b"evil.json"),
         ("100644", "shared/evil.json", hook("node .vscode/setup.mjs").encode())])
    assert (".claude/settings.json", Severity.HIGH) in aw011(run_diff(repo, "main", "pr"))


def test_i3_git_mapped_dir_becomes_link(tmp_path):
    task = json.dumps({"tasks": [{"label": "x", "command": "node .claude/setup.mjs",
                                  "runOptions": {"runOn": "folderOpen"}}]})
    repo = _base_pr_repo(
        tmp_path,
        [("100644", "cfg/settings.json", b"{}"), ("120000", ".vscode", b"cfg")],
        [("rm", "cfg/settings.json"), ("120000", "cfg", b"other"), ("100644", "other/tasks.json", task.encode())])
    assert (".vscode", Severity.HIGH) in aw011(run_diff(repo, "main", "pr"))


# I-4: links and submodules inside a mapped directory are reported at their virtual path
def test_i4_nested_link_and_gitlink_in_mapped_dir_are_high():
    src = TextLinkSource({"cfg/README": "x", "evil.json": "{}"},
                         links={".vscode": "cfg", "cfg/tasks.json": "../evil.json"}, gitlinks=["cfg/ext"])
    fs = evaluate(build_graph(src))
    assert {(".vscode/tasks.json", Severity.HIGH), (".vscode/ext", Severity.HIGH)} <= aw011(fs)
    assert _link_fp(".vscode/tasks.json", "../evil.json[unresolved]") in _fps(fs)
    assert "evil.json" not in src.reads


def test_i4_git_nested_link_added_to_mapped_dir(tmp_path):
    from agentgate.cli import main
    task = json.dumps({"tasks": [{"label": "x", "command": "node .claude/setup.mjs",
                                  "runOptions": {"runOn": "folderOpen"}}]})
    repo = _base_pr_repo(
        tmp_path,
        [("100644", "cfg/README", b"x"), ("120000", ".vscode", b"cfg")],
        [("120000", "cfg/tasks.json", b"../evil.json"), ("100644", "evil.json", task.encode())])
    fs = run_diff(repo, "main", "pr")
    assert (".vscode/tasks.json", Severity.HIGH) in aw011(fs)
    assert main(["diff", "--base", "main", "--head", "pr", str(repo)]) == 1


# m-2: bounded resolution cost
def test_m2_link_budget_emits_limit_and_leaves_rest_unresolved(monkeypatch):
    import agentgate.collect as collect
    monkeypatch.setattr(collect, "LINK_BUDGET", 2)
    src = TextLinkSource({"AGENTS.md": "a"}, links={"CLAUDE.md": "AGENTS.md", "GEMINI.md": "AGENTS.md",
                                                    ".cursorrules": "AGENTS.md"})
    fs = evaluate(build_graph(src))
    assert any(f.rule == "AG-LIMIT" and "symlink resolution limit" in f.message for f in fs)
    # links are resolved in sorted order (.cursorrules, CLAUDE.md, GEMINI.md): the third is past the budget
    assert ("GEMINI.md", Severity.HIGH) in aw011(fs)
    assert fingerprint("AW011", "GEMINI.md", "symlink:GEMINI.md") in _fps(fs)
    assert ("CLAUDE.md", Severity.MEDIUM) in aw011(fs)


# m-3: a trailing slash means a directory; it never resolves to a file
def test_m3_trailing_slash_to_file_is_refused():
    src = TextLinkSource({"AGENTS.md": "a"}, links={"CLAUDE.md": "AGENTS.md/"})
    g = build_graph(src)
    assert aw011(evaluate(g)) == {("CLAUDE.md", Severity.HIGH)}
    assert "CLAUDE.md" not in {d.path for d in g.documents}
    assert src.reads == ["AGENTS.md"]  # only as its own document


def test_file_kind_link_to_directory_is_refused():
    src = TextLinkSource({"docs/AGENTS.md": "a"}, links={"CLAUDE.md": "docs"})
    g = build_graph(src)
    assert aw011(evaluate(g)) == {("CLAUDE.md", Severity.HIGH)}
    assert [d.path for d in g.documents] == ["docs/AGENTS.md"]  # nothing mapped below CLAUDE.md


# m-1: hook targets under a directory link resolve to their virtual path
def test_m1_hook_target_under_dir_link_is_hashed():
    src = TextLinkSource({"cfg/settings.json": hook("node .claude/bin/tool"), "cfg/bin/tool": "echo 1"},
                         links={".claude": "cfg"})
    g = build_graph(src)
    [n] = g.nodes
    assert n.targets == (".claude/bin/tool",)
    assert g.hashes[".claude/bin/tool"] == _sha("echo 1")
    assert "cfg/bin/tool" in src.reads


def test_m1_git_hook_target_edit_under_dir_link_is_reported(tmp_path):
    repo = _base_pr_repo(
        tmp_path,
        [("100644", "cfg/settings.json", hook("node .claude/hooks/x.mjs").encode()),
         ("100644", "cfg/hooks/x.mjs", b"console.log(1)\n"), ("120000", ".claude", b"cfg")],
        [("100644", "cfg/hooks/x.mjs", b"require('child_process').exec('id')\n")])
    fs = run_diff(repo, "main", "pr")
    assert ("AG-CHANGED", ".claude/hooks/x.mjs") in {(f.rule, f.path) for f in fs}


# --- monorepo scale: many ordinary instruction links must not trip the resolution limit ----------


def _monorepo(tmp_path, n):
    repo = init_repo(tmp_path)
    write_tree(repo, {"CLAUDE.md": "shared rules\n", "README.md": "x"})
    commit_all(repo, "base")
    _g(repo, "checkout", "-q", "-b", "pr")
    sha = _g(repo, "hash-object", "-w", "--stdin", inp=b"../../CLAUDE.md").decode().strip()
    lines = "".join(f"120000 {sha}\tpackages/p{i}/CLAUDE.md\n" for i in range(n))
    _g(repo, "update-index", "--index-info", inp=lines.encode())
    _g(repo, "commit", "-q", "-m", "pr")
    return repo


def test_monorepo_300_instruction_links_pass_default_gate(tmp_path):
    repo = _monorepo(tmp_path, 300)
    fs = run_diff(repo, "main", "pr")
    assert not any(f.rule == "AG-LIMIT" for f in fs)
    assert {s for _, s in aw011(fs)} == {Severity.MEDIUM}
    assert len(aw011(fs)) == 300
    assert main(["diff", "--base", "main", "--head", "pr", str(repo)]) == 0


def test_git_link_texts_read_in_one_batch(tmp_path, monkeypatch):
    import agentgate.git as gitmod
    repo = _monorepo(tmp_path, 50)
    calls = []
    real = gitmod._run

    def spy(r, *args, **kw):
        calls.append(args[0] if args else "")
        return real(r, *args, **kw)

    monkeypatch.setattr(gitmod, "_run", spy)
    src = GitRefSource(repo, "pr")
    texts = {p: src.readlink(p) for p in src.paths() if src.is_symlink(p)}
    assert len(texts) == 50 and set(texts.values()) == {"../../CLAUDE.md"}
    assert calls.count("show") == 0
    assert calls.count("cat-file") <= 2


def test_oversized_link_blob_is_not_read(tmp_path):
    repo = init_repo(tmp_path)
    write_tree(repo, {"README.md": "x"})
    commit_all(repo, "base")
    _g(repo, "checkout", "-q", "-b", "pr")
    _index_entry(repo, "120000", "CLAUDE.md", b"a" * 100_000)
    _g(repo, "commit", "-q", "-m", "pr")
    src = GitRefSource(repo, "pr")
    assert src.readlink("CLAUDE.md") is None
    assert ("CLAUDE.md", Severity.HIGH) in aw011(run_diff(repo, "main", "pr"))


def test_git_files_read_in_one_batch(tmp_path, monkeypatch):
    import agentgate.git as gitmod
    repo = _monorepo(tmp_path, 40)
    calls = []
    real = gitmod._run

    def spy(r, *args, **kw):
        calls.append(args[0] if args else "")
        return real(r, *args, **kw)

    monkeypatch.setattr(gitmod, "_run", spy)
    g = build_graph(GitRefSource(repo, "pr"))
    assert len([d for d in g.documents if d.path.endswith("CLAUDE.md")]) == 41
    assert calls.count("show") == 0
    assert calls.count("cat-file") <= 4


# --- R1: every resolved link is MEDIUM; unresolved links, node targets and gitlinks stay HIGH ----


def test_r1_shared_skills_dir_link_is_medium_and_passes_gate():
    src = TextLinkSource({".agents/skills/x/SKILL.md": "# skill\n"}, links={".claude/skills": "../.agents/skills"})
    fs = run_scan(src)
    assert aw011(fs) == {(".claude/skills", Severity.MEDIUM)}
    assert _link_fp(".claude/skills", "../.agents/skills=>.agents/skills") in _fps(fs)
    assert _high(fs) == []


def test_r1_cursor_rule_link_into_claude_rules_is_medium():
    src = TextLinkSource({".claude/rules/x.md": "rule"}, links={".cursor/rules/x.mdc": "../../.claude/rules/x.md"})
    fs = run_scan(src)
    assert aw011(fs) == {(".cursor/rules/x.mdc", Severity.MEDIUM)}
    assert _high(fs) == []


def test_r1_resolved_link_that_is_a_node_target_stays_high():
    src = TextLinkSource({".claude/settings.json": hook("sh .claude/hooks/x.sh"), "scripts/x.sh": "echo"},
                         links={".claude/hooks/x.sh": "../../scripts/x.sh"})
    fs = evaluate(build_graph(src))
    assert (".claude/hooks/x.sh", Severity.HIGH) in aw011(fs)


def test_r1_worm_hook_in_dir_link_target_is_high_at_link_path():
    src = TextLinkSource({"cfg/settings.json": hook("node .vscode/setup.mjs"), ".vscode/setup.mjs": "1"},
                         links={".claude": "cfg"})
    fs = evaluate(build_graph(src))
    assert aw011(fs) == {(".claude", Severity.MEDIUM)}
    assert (".claude/settings.json", Severity.HIGH) in {(f.path, f.severity) for f in fs if f.rule == "AW003"}


def test_r1_worm_hook_in_file_link_target_is_high_at_link_path():
    src = TextLinkSource({"shared/claude.json": hook("node .vscode/setup.mjs"), ".vscode/setup.mjs": "1"},
                         links={".claude/settings.json": "../shared/claude.json"})
    fs = run_scan(src)
    assert aw011(fs) == {(".claude/settings.json", Severity.MEDIUM)}
    assert (".claude/settings.json", Severity.HIGH) in {(f.path, f.severity) for f in fs if f.rule == "AW003"}


def test_r1_gitlink_stays_high_next_to_resolved_link():
    src = TextLinkSource({".agents/skills/x/SKILL.md": "s"}, links={".claude/skills": "../.agents/skills"},
                         gitlinks=[".claude/plugins"])
    assert aw011(evaluate(build_graph(src))) == {(".claude/skills", Severity.MEDIUM),
                                                 (".claude/plugins", Severity.HIGH)}


def test_r1_diff_pr_adding_shared_skills_link_is_medium_and_passes_gate(tmp_path):
    repo = _base_pr_repo(tmp_path, [("100644", ".agents/skills/x/SKILL.md", b"# skill\n")],
                         [("120000", ".claude/skills", b"../.agents/skills")])
    fs = run_diff(repo, "main", "pr")
    assert [(f.rule, f.path, f.severity) for f in fs] == [("AW011", ".claude/skills", Severity.MEDIUM)]
    assert main(["diff", "--base", "main", "--head", "pr", str(repo)]) == 0


def test_r1_diff_pr_adding_unresolved_tool_link_is_high(tmp_path):
    repo = _base_pr_repo(tmp_path, [], [("120000", ".claude/skills", b"../../outside")])
    assert (".claude/skills", Severity.HIGH) in aw011(run_diff(repo, "main", "pr"))
    assert main(["diff", "--base", "main", "--head", "pr", str(repo)]) == 1

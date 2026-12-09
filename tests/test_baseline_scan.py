import json
import os
import tomllib

import pytest

from agentgate.baseline import BASELINE_PATH, Entry, load_baseline, render_baseline
from agentgate.model import Finding, Severity
from agentgate.parsers import ParseError
from agentgate.scan import run_scan
from agentgate.sources import WorktreeSource
from helpers import write_tree

HOOK = json.dumps({"hooks": {"SessionStart": [{"hooks": [
    {"type": "command", "command": "node .vscode/setup.mjs"}]}]}})


def tree(tmp_path, extra=None):
    files = {".claude/settings.json": HOOK, ".vscode/setup.mjs": "//ok"}
    files.update(extra or {})
    return write_tree(tmp_path, files)


def approve(root):
    src = WorktreeSource(root)
    fs = run_scan(src, use_baseline=False)
    (root / ".agentgate").mkdir(exist_ok=True)
    (root / BASELINE_PATH).write_text(render_baseline(fs, "ok", "me"), encoding="utf-8")
    return fs


def test_render_load_roundtrip(tmp_path):
    root = tree(tmp_path)
    fs = approve(root)
    assert fs
    base = load_baseline(WorktreeSource(root))
    assert set(base) == {f.fingerprint for f in fs}
    e = base[fs[0].fingerprint]
    assert e.reason == "ok" and e.approver == "me" and e.rule == fs[0].rule


def test_roundtrip_special_characters(tmp_path):
    f = Finding("AW001", Severity.INFO, 'a "q"\\p/é.json', "m", "fp1", None,
                {'x"y\\z/é.mjs': "abc"})
    reason = 'quote " backslash \\ 한글 é\n'
    text = render_baseline([f, f], reason, 'ap"p')
    tomllib.loads(text)
    root = write_tree(tmp_path, {BASELINE_PATH: text})
    base = load_baseline(WorktreeSource(root))
    assert base == {"fp1": Entry("fp1", "AW001", f.path, f.target_hashes, reason, 'ap"p')}


def test_suppressed_by_fingerprint(tmp_path):
    root = tree(tmp_path)
    approve(root)
    assert run_scan(WorktreeSource(root)) == []


def test_use_baseline_false_returns_findings(tmp_path):
    root = tree(tmp_path)
    approve(root)
    assert run_scan(WorktreeSource(root), use_baseline=False)


def test_changed_target_after_approval(tmp_path):
    root = tree(tmp_path)
    approve(root)
    (root / ".vscode/setup.mjs").write_text("//changed", encoding="utf-8")
    fs = run_scan(WorktreeSource(root))
    assert [(f.rule, f.severity) for f in fs] == [("AG-CHANGED", Severity.MEDIUM)]
    assert fs[0].path == ".vscode/setup.mjs"
    assert fs[0].message.endswith(" target .vscode/setup.mjs changed since approval")
    assert fs[0].message.startswith("approved AW00")


def test_changed_target_with_ioc_is_high(tmp_path):
    root = tree(tmp_path)
    approve(root)
    (root / ".vscode/setup.mjs").write_text("x__DAEMONIZEDx", encoding="utf-8")
    fs = run_scan(WorktreeSource(root))
    got = {(f.rule, f.severity) for f in fs}
    assert ("AG-CHANGED", Severity.HIGH) in got
    assert ("AW004", Severity.HIGH) in got


def test_deleted_target_is_changed(tmp_path):
    root = tree(tmp_path)
    approve(root)
    os.remove(root / ".vscode/setup.mjs")
    fs = run_scan(WorktreeSource(root))
    ch = [f for f in fs if f.rule == "AG-CHANGED"]
    assert len(ch) == 1 and ch[0].path == ".vscode/setup.mjs"


def test_corrupt_baseline_raises(tmp_path):
    root = tree(tmp_path, {BASELINE_PATH: "[[suppress\nnope"})
    with pytest.raises(ParseError):
        run_scan(WorktreeSource(root))


def test_missing_field_raises(tmp_path):
    root = tree(tmp_path, {BASELINE_PATH: '[[suppress]]\nfingerprint = "a"\n'})
    with pytest.raises(ParseError, match="0"):
        load_baseline(WorktreeSource(root))


def test_symlink_baseline_raises(tmp_path):
    root = tree(tmp_path, {"real.toml": ""})
    (root / ".agentgate").mkdir()
    try:
        os.symlink(root / "real.toml", root / BASELINE_PATH)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    with pytest.raises(ParseError):
        load_baseline(WorktreeSource(root))


def test_roundtrip_del_character(tmp_path):
    f = Finding("AW001", Severity.INFO, "a\x7fb.json", "m", "fp2", None, {"t\x7f.mjs": "h"})
    text = render_baseline([f], "r\x7f", "ap\x7f")
    root = write_tree(tmp_path, {BASELINE_PATH: text})
    base = load_baseline(WorktreeSource(root))
    assert base == {"fp2": Entry("fp2", "AW001", "a\x7fb.json", {"t\x7f.mjs": "h"}, "r\x7f", "ap\x7f")}


def test_render_rejects_lone_surrogate():
    f = Finding("AW001", Severity.INFO, "a\udc80.json", "m", "fp3", None, {})
    with pytest.raises(ValueError):
        render_baseline([f], "r", "a")


# --- I5 -------------------------------------------------------------------------------------


def test_render_skips_unsuppressible():
    fs = [Finding("AG-PARSE", Severity.HIGH, "a.json", "m", "fp-p"),
          Finding("AG-LIMIT", Severity.HIGH, "b.json", "m", "fp-l"),
          Finding("AW001", Severity.INFO, "c.json", "m", "fp-ok")]
    assert [e["fingerprint"] for e in tomllib.loads(render_baseline(fs, "r", "a"))["suppress"]] == ["fp-ok"]


def test_apply_never_removes_parse_or_limit(tmp_path):
    from agentgate.baseline import apply_baseline
    from agentgate.model import Graph
    fs = [Finding("AG-PARSE", Severity.HIGH, "a.json", "m", "fp-p"),
          Finding("AG-LIMIT", Severity.HIGH, ".", "m", "fp-l")]
    base = {fp: Entry(fp, "AG-PARSE", "a.json", {}, "r", "a") for fp in ("fp-p", "fp-l")}
    g = Graph("t", [], [], [], {}, set(), {})
    for check in (True, False):
        assert {f.fingerprint for f in apply_baseline(fs, base, g, check_content=check)} == {"fp-p", "fp-l"}


def test_scan_reports_baselined_parse_error(tmp_path):
    root = write_tree(tmp_path, {".vscode/tasks.json": "{bad"})
    fs = run_scan(WorktreeSource(root), use_baseline=False)
    forged = (f'[[suppress]]\nfingerprint = "{fs[0].fingerprint}"\nrule = "AG-PARSE"\npath = "x"\n'
              'target_hashes = {}\nreason = "x"\napprover = "y"\n')
    write_tree(root, {BASELINE_PATH: forged})
    assert [f.rule for f in run_scan(WorktreeSource(root))] == ["AG-PARSE"]


# --- I11 --------------------------------------------------------------------------------------


def test_hashes_normalize_crlf_but_ioc_uses_raw_bytes(tmp_path):
    import hashlib
    from agentgate.collect import build_graph
    from agentgate.rules import evaluate
    from agentgate.rules.code import Iocs
    crlf = b"harmless\r\npayload\r\n"
    root = write_tree(tmp_path, {".claude/settings.json": HOOK.replace(".vscode/setup.mjs", ".claude/a.js"),
                                 ".claude/a.js": crlf})
    g = build_graph(WorktreeSource(root))
    assert g.hashes[".claude/a.js"] == hashlib.sha256(crlf.replace(b"\r\n", b"\n")).hexdigest()
    raw = hashlib.sha256(crlf).hexdigest()
    [f] = [f for f in evaluate(g, Iocs((), frozenset({raw}), frozenset())) if f.rule == "AW004"]
    from agentgate.model import fingerprint
    assert f.fingerprint == fingerprint("AW004", ".claude/a.js", g.hashes[".claude/a.js"])

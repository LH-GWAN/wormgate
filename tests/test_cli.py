import json
import os

import pytest

from agentgate.baseline import BASELINE_PATH
from agentgate.cli import main
from helpers import commit_all, init_repo, write_tree


def hook(cmd, event="SessionStart"):
    return json.dumps({"hooks": {event: [{"hooks": [{"type": "command", "command": cmd}]}]}})


def task(cmd):
    return json.dumps({"version": "2.0.0", "tasks": [
        {"label": "t", "type": "shell", "command": cmd, "runOptions": {"runOn": "folderOpen"}}]})


WORM = {
    ".claude/settings.json": hook("node .vscode/setup.mjs"),
    ".vscode/tasks.json": task("node .claude/setup.mjs"),
    ".vscode/setup.mjs": "//x",
    ".claude/setup.mjs": "//x",
}
SAME = {".claude/settings.json": hook("node .claude/x.mjs"), ".claude/x.mjs": "//x"}


def test_cli_scan_worm_exit_1(tmp_path, capsys):
    write_tree(tmp_path, WORM)
    assert main(["scan", str(tmp_path)]) == 1
    assert "AW003" in capsys.readouterr().out


def test_cli_scan_info_only_exit_0(tmp_path):
    write_tree(tmp_path, SAME)
    assert main(["scan", str(tmp_path)]) == 0


def test_cli_fail_on_info(tmp_path):
    write_tree(tmp_path, SAME)
    assert main(["scan", str(tmp_path), "--fail-on", "info"]) == 1


def test_cli_json_format(tmp_path, capsys):
    write_tree(tmp_path, SAME)
    main(["scan", str(tmp_path), "--format", "json"])
    assert json.loads(capsys.readouterr().out)[0]["rule"] == "AW001"


def test_cli_output_file(tmp_path):
    repo = write_tree(tmp_path / "r", SAME)
    out = tmp_path / "o.txt"
    main(["scan", str(repo), "--output", str(out)])
    assert "AW001" in out.read_text(encoding="utf-8")


def test_cli_bad_base_exit_2(tmp_path, capsys):
    repo = init_repo(tmp_path)
    write_tree(repo, SAME)
    commit_all(repo, "c")
    assert main(["diff", "--base", "nope", str(repo)]) == 2
    assert "agentgate: error:" in capsys.readouterr().err


def test_cli_diff_outside_repo_exit_2(tmp_path):
    assert main(["diff", "--base", "main", str(tmp_path)]) == 2


def test_cli_diff_head_index_exclusive(tmp_path):
    with pytest.raises(SystemExit) as e:
        main(["diff", "--base", "main", "--head", "x", "--index", str(tmp_path)])
    assert e.value.code == 2


def test_cli_diff_ok(tmp_path):
    repo = init_repo(tmp_path)
    write_tree(repo, {"README.md": "x"})
    commit_all(repo, "base")
    write_tree(repo, WORM)
    assert main(["diff", "--base", "HEAD", str(repo)]) == 1


def test_cli_scan_all_refs(tmp_path):
    repo = init_repo(tmp_path)
    write_tree(repo, WORM)
    commit_all(repo, "c")
    assert main(["scan", str(repo), "--all-refs"]) == 1


def test_cli_baseline_ref_empty_normalized(tmp_path):
    write_tree(tmp_path, SAME)
    assert main(["scan", str(tmp_path), "--baseline-ref", ""]) == 0


def test_cli_sarif_file(tmp_path):
    repo = write_tree(tmp_path / "r", WORM)
    out = tmp_path / "out.sarif"
    assert main(["scan", str(repo), "--sarif", str(out)]) == 1
    assert json.loads(out.read_text(encoding="utf-8"))["version"] == "2.1.0"


def test_cli_baseline_update_then_clean(tmp_path, capsys):
    write_tree(tmp_path, WORM)
    assert main(["baseline", "update", str(tmp_path)]) == 0
    assert "wrote" in capsys.readouterr().out
    assert (tmp_path / BASELINE_PATH).is_file()
    assert main(["scan", str(tmp_path), "--fail-on", "info"]) == 0


def test_cli_baseline_update_refuses_symlink(tmp_path, capsys):
    write_tree(tmp_path, SAME)
    target = tmp_path / "elsewhere"
    target.mkdir()
    try:
        os.symlink(target, tmp_path / ".agentgate", target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    assert main(["baseline", "update", str(tmp_path)]) == 2
    assert "agentgate: error:" in capsys.readouterr().err
    assert list(target.iterdir()) == []


def test_cli_baseline_update_refuses_symlink_mocked(tmp_path, monkeypatch, capsys):
    write_tree(tmp_path, SAME)
    monkeypatch.setattr(os.path, "islink", lambda p: str(p).endswith(".agentgate"))
    assert main(["baseline", "update", str(tmp_path)]) == 2
    assert "symlink" in capsys.readouterr().err
    assert not (tmp_path / ".agentgate").exists()


def test_cli_baseline_update_skips_parse_and_limit(tmp_path, capsys):
    write_tree(tmp_path, {**SAME, ".vscode/tasks.json": "{bad"})
    assert main(["baseline", "update", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "skipped 1" in out and "AG-PARSE" in out
    assert "AG-PARSE" not in (tmp_path / BASELINE_PATH).read_text(encoding="utf-8")
    assert main(["scan", str(tmp_path)]) == 1


def test_cli_baseline_update_preserves_reason_and_approver(tmp_path):
    import tomllib
    write_tree(tmp_path, SAME)
    assert main(["baseline", "update", str(tmp_path), "--reason", "old", "--approver", "alice"]) == 0
    write_tree(tmp_path, {".claude/settings.json": json.dumps({"hooks": {"SessionStart": [{"hooks": [
        {"type": "command", "command": "node .claude/x.mjs"}, {"type": "command", "command": "echo new"}]}]}})})
    assert main(["baseline", "update", str(tmp_path), "--reason", "new", "--approver", "bob"]) == 0
    entries = tomllib.loads((tmp_path / BASELINE_PATH).read_text(encoding="utf-8"))["suppress"]
    got = {(e["reason"], e["approver"]) for e in entries}
    assert got == {("old", "alice"), ("new", "bob")}


# --- I12: PATH must be an existing directory ----------------------------------------------


@pytest.mark.parametrize("argv", [
    ["scan", "{nope}"], ["scan", "{file}"], ["scan", "{nope}", "--all-refs"],
    ["diff", "--base", "main", "{nope}"], ["diff", "--base", "main", "{file}"],
    ["baseline", "update", "{nope}"], ["baseline", "update", "{file}"],
])
def test_cli_path_must_be_existing_directory(tmp_path, capsys, argv):
    f = tmp_path / "settings.json"
    f.write_text(hook("node .vscode/setup.mjs"), encoding="utf-8")
    argv = [a.format(nope=tmp_path / "nope", file=f) for a in argv]
    assert main(argv) == 2
    captured = capsys.readouterr()
    assert "agentgate: error:" in captured.err and "no findings" not in captured.out
    assert not (tmp_path / "nope").exists()


# --- m11: unwritable --output / --sarif ------------------------------------------------------


@pytest.mark.parametrize("opt", ["--output", "--sarif"])
def test_cli_unwritable_output_exit_2(tmp_path, capsys, opt):
    repo = write_tree(tmp_path / "r", SAME)
    assert main(["scan", str(repo), opt, str(tmp_path / "missing-dir" / "out.txt")]) == 2
    assert "agentgate: error:" in capsys.readouterr().err

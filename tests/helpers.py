from __future__ import annotations

import subprocess
from pathlib import Path


def write_tree(root: Path, files: dict[str, str | bytes]) -> Path:
    root = Path(root)
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            p.write_bytes(content)
        else:
            p.write_bytes(content.encode("utf-8"))
    return root


def _git(root: Path, *args: str) -> str:
    r = subprocess.run(
        ["git", *args], cwd=root, check=True, capture_output=True, text=True
    )
    return r.stdout


def init_repo(root: Path) -> Path:
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    _git(root, "init", "-b", "main")
    _git(root, "config", "user.name", "test")
    _git(root, "config", "user.email", "test@example.invalid")
    _git(root, "config", "core.autocrlf", "false")
    return root


def commit_all(root: Path, msg: str, author_email: str = "dev@example.com") -> str:
    root = Path(root)
    _git(root, "add", "-A")
    _git(
        root,
        "-c", f"user.email={author_email}",
        "commit", "--allow-empty", "-m", msg,
        "--author", f"dev <{author_email}>",
    )
    return _git(root, "rev-parse", "HEAD").strip()

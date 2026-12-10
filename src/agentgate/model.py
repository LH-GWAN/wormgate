"""Core data model shared by all agentgate components."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from enum import IntEnum


class Severity(IntEnum):
    INFO = 1
    MEDIUM = 2
    HIGH = 3

    def bump(self) -> "Severity":
        return Severity(min(self + 1, Severity.HIGH))

    @classmethod
    def parse(cls, s: str) -> "Severity":
        try:
            return cls[s.strip().upper()]
        except KeyError:
            raise ValueError(f"unknown severity: {s!r}") from None


def _digest(text: str) -> str:
    # surrogateescape: paths and git link texts may carry undecodable bytes
    return hashlib.sha256(text.encode("utf-8", errors="surrogateescape")).hexdigest()[:16]


def node_id(tool: str, path: str, key_path: str, command: str) -> str:
    return _digest("\x00".join([tool, path.lower(), key_path, " ".join(command.split())]))


def fingerprint(rule: str, path: str, detail: str) -> str:
    return _digest(f"{rule}\x00{path.lower()}\x00{detail}")


@dataclass(frozen=True)
class Node:
    kind: str  # "trigger" | "mcp" | "helper"
    tool: str  # "claude" | "vscode" | "mcp" | "codex"
    path: str
    key_path: str
    command: str
    event: str
    targets: tuple[str, ...] = ()
    # key path used for the node id, without positional indices (hooks.<Event>, tasks:<label>);
    # empty means key_path. Inserting a hook or task must not change the ids of the others.
    id_key: str = ""

    @property
    def id(self) -> str:
        return node_id(self.tool, self.path, self.id_key or self.key_path, self.command)


@dataclass
class Finding:
    rule: str
    severity: Severity
    path: str
    message: str
    fingerprint: str
    node_id: str | None = None
    target_hashes: dict[str, str] = field(default_factory=dict)
    refs: list[str] = field(default_factory=list)


@dataclass
class Document:
    path: str
    kind: str
    data: object
    raw: bytes


@dataclass
class Link:
    """A reported symlink: its link text and what in-repo resolution (one hop) found."""
    text: str | None  # None: the source cannot report link text
    severity: Severity
    resolved: str | None = None  # in-repo file or directory ("." = root) the link points to, if resolved
    via: str | None = None  # unresolved: the link ("path->text") or entry that blocked resolution
    # resolved file content scanned through the link: real path -> sha256 (content hash)
    target_hashes: dict[str, str] = field(default_factory=dict)


@dataclass
class Graph:
    source_name: str
    documents: list[Document]
    nodes: list[Node]
    findings: list[Finding]
    # discovered files (a file read through a symlink under its link or virtual path and under its
    # real path) plus node target files: original path -> sha256 hex of content
    hashes: dict[str, str]
    symlinks: set[str]
    # ALL source paths: lowercase path -> original path
    paths: dict[str, str]
    # submodule entries (mode 160000) inside a tool config folder
    gitlinks: set[str] = field(default_factory=set)
    # sha256 of the raw bytes (hashes above are of CRLF-normalized content); IOC matching only
    raw_hashes: dict[str, str] = field(default_factory=dict)
    # node target files that are not discovered documents: path -> text (UTF-8, errors replaced)
    target_texts: dict[str, str] = field(default_factory=dict)
    # details for entries of `symlinks` (missing entry: HIGH, link text unknown)
    links: dict[str, Link] = field(default_factory=dict)
    # lowercase path read through a resolved link (a file link, or a file below a directory link)
    # -> its real path; AW003 uses it so a link cannot hide which tool folder a script is in
    real_paths: dict[str, str] = field(default_factory=dict)

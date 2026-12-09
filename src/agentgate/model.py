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
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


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
class Graph:
    source_name: str
    documents: list[Document]
    nodes: list[Node]
    findings: list[Finding]
    # discovered files plus node target files: original path -> sha256 hex of content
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

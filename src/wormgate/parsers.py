"""Parsers for config files (JSONC, TOML, dotenv). Standard library only."""

from __future__ import annotations

import json
import tomllib

CONFIG_LIMIT = 1_048_576
SCRIPT_LIMIT = 33_554_432
MAX_FILES = 20_000


class ParseError(Exception):
    pass


def decode(data: bytes) -> str:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as e:
        raise ParseError(f"invalid UTF-8: {e}") from e
    if text.startswith("\ufeff"):
        text = text[1:]
    return text


def _strip_jsonc(text: str) -> str:
    """Remove comments and trailing commas in one scan, tracking string state."""
    out: list[str] = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c == '"':
            j = i + 1
            while j < n:
                if text[j] == "\\":
                    j += 2
                    continue
                if text[j] == '"':
                    break
                j += 1
            out.append(text[i : j + 1])
            i = j + 1
        elif c == "/" and text[i + 1 : i + 2] == "/":
            while i < n and text[i] not in "\r\n":
                i += 1
        elif c == "/" and text[i + 1 : i + 2] == "*":
            end = text.find("*/", i + 2)
            i = n if end == -1 else end + 2
            out.append(" ")
        elif c in "}]":
            k = len(out) - 1
            while k >= 0 and (out[k].strip() == ""):
                k -= 1
            if k >= 0 and out[k] == ",":
                out[k] = ""
            out.append(c)
            i += 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


class _Obj(dict):
    dup_keys: list[str]


def _pairs_hook(pairs: list[tuple[str, object]]) -> dict:
    obj = _Obj()
    obj.dup_keys = []
    for k, v in pairs:
        if k in obj and k not in obj.dup_keys:
            obj.dup_keys.append(k)
        obj[k] = v
    return obj


def _walk(node: object, path: str, dups: list[str]) -> object:
    if isinstance(node, _Obj):
        result = {}
        for k, v in node.items():
            child = f"{path}.{k}" if path else k
            if k in node.dup_keys:
                dups.append(child)
            result[k] = _walk(v, child, dups)
        return result
    if isinstance(node, list):
        return [_walk(v, f"{path}[{i}]", dups) for i, v in enumerate(node)]
    return node


def parse_jsonc(text: str) -> tuple[object, list[str]]:
    stripped = _strip_jsonc(text)
    if not stripped.strip():
        return {}, []
    try:
        raw = json.loads(stripped, object_pairs_hook=_pairs_hook)
    except (json.JSONDecodeError, RecursionError, ValueError) as e:
        raise ParseError(f"invalid JSON: {e}") from e
    dups: list[str] = []
    try:
        return _walk(raw, "", dups), dups
    except RecursionError as e:
        raise ParseError("JSON nested too deeply") from e


def parse_toml(text: str) -> dict:
    try:
        return tomllib.loads(text)
    except (tomllib.TOMLDecodeError, RecursionError, ValueError) as e:
        raise ParseError(f"invalid TOML: {e}") from e


def parse_dotenv(text: str) -> dict[str, str]:
    env: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        if line.startswith("export "):
            line = line[len("export ") :].lstrip()
        key, _, value = line.partition("=")
        key, value = key.strip(), value.strip()
        if not key:
            continue
        if len(value) >= 2 and value[0] in "\"'" and value[0] in value[1:]:
            value = value[1 : value.index(value[0], 1)]
        else:
            for marker in (" #", "\t#"):
                idx = value.find(marker)
                if idx != -1:
                    value = value[:idx].rstrip()
        env[key] = value
    return env

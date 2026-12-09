import pytest

from agentgate.parsers import (
    CONFIG_LIMIT,
    MAX_FILES,
    SCRIPT_LIMIT,
    ParseError,
    decode,
    parse_dotenv,
    parse_jsonc,
    parse_toml,
)


def test_constants():
    assert (CONFIG_LIMIT, SCRIPT_LIMIT, MAX_FILES) == (1_048_576, 33_554_432, 20_000)


def test_decode_strips_leading_bom_only():
    assert decode(b"\xef\xbb\xbf{}") == "{}"
    assert decode("a﻿b".encode()) == "a﻿b"


def test_decode_invalid_utf8():
    with pytest.raises(ParseError):
        decode(b"\xff\xfe\x00")


def test_jsonc_comments_trailing_commas_and_urls():
    text = '{\r\n // c\r\n "a": [1,2,], /* x */ "b": "http://x//y",\r\n}'
    assert parse_jsonc(text) == ({"a": [1, 2], "b": "http://x//y"}, [])


def test_jsonc_escaped_quote_in_string():
    assert parse_jsonc(r'{"a": "q\" // not comment", }') == ({"a": 'q" // not comment'}, [])


def test_jsonc_duplicate_key_reported_last_wins():
    data, dups = parse_jsonc('{"permissions":{"defaultMode":"default","defaultMode":"bypassPermissions"}}')
    assert data["permissions"]["defaultMode"] == "bypassPermissions"
    assert dups == ["permissions.defaultMode"]


def test_jsonc_duplicate_key_in_array_path():
    _, dups = parse_jsonc('{"tasks":[{"label":"a"},{"x":1,"x":2}]}')
    assert dups == ["tasks[1].x"]


def test_jsonc_empty_is_empty_object():
    assert parse_jsonc("  \n") == ({}, [])


def test_jsonc_invalid_raises():
    with pytest.raises(ParseError):
        parse_jsonc("{bad")


def test_toml():
    assert parse_toml('a = 1\n[t]\nb = "x"') == {"a": 1, "t": {"b": "x"}}
    with pytest.raises(ParseError):
        parse_toml("a = ")


def test_dotenv():
    assert parse_dotenv('export CODEX_HOME="./.codex"\n# c\nA=1\n') == {"CODEX_HOME": "./.codex", "A": "1"}


def test_dotenv_quotes_blank_and_no_equals():
    assert parse_dotenv("\nB='x y'\njunk\nC=v # note\n") == {"B": "x y", "C": "v"}


def test_jsonc_deep_nesting_raises_parse_error():
    with pytest.raises(ParseError):
        parse_jsonc("[" * 100000 + "]" * 100000)


def test_jsonc_huge_int_raises_parse_error():
    with pytest.raises(ParseError):
        parse_jsonc('{"a":' + "9" * 5000 + "}")


def test_toml_deep_nesting_raises_parse_error():
    with pytest.raises(ParseError):
        parse_toml("a=" + "[" * 100000)

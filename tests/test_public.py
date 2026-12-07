"""Public acceptance tests for the open redirect exercise."""

from __future__ import annotations

import pytest

from redirguard import (
    STAGES,
    compare_target,
    decode_target,
    emit,
    normalize_target,
    parse_target,
    profile,
    run_redirect,
)

ALLOW = ["app.example.com/app", "docs.example.com"]
BASE = "app.example.com"


def test_profile_and_parse():
    front = profile()
    assert front["stages"] == ["parse", "decode", "normalize", "compare", "emit"]
    assert front["schemes"] == ["https"] and front["decode"] == "once"
    assert front["max_target"] == 1024 and front["dots"] == "resolved"

    parsed = parse_target("https://app.example.com/app/x?a=1#top")
    assert parsed["stage"] == "parse" and parsed["stages"] == ["parse"]
    assert parsed["scheme"] == "https" and parsed["authority"] == "app.example.com"
    assert parsed["reference"] == "/app/x"
    assert parsed["query"] == "a=1" and parsed["fragment"] == "top"

    relative = parse_target("/app/x")
    assert relative["authority"] is None and relative["reference"] == "/app/x"

    with pytest.raises(ValueError):
        parse_target("/app/\r\nx")

    encoded = decode_target(parse_target("https://%61pp.example.com/app/x"))
    assert encoded["stage"] == "decode" and encoded["reason"] == "encoded_host"


def test_decode_runs_once():
    doubled = decode_target(parse_target("/app/%252e%252e/secret"))
    assert doubled["state"] == "rejected" and doubled["reason"] == "double_encoded"
    assert doubled["stages"] == ["parse", "decode"]

    literal = decode_target(parse_target("/app/a%25b"))
    assert literal["state"] == "decoded" and literal["reference"] == "/app/a%b"


def test_normalize_dots_and_backslashes():
    resolved = normalize_target(decode_target(parse_target("/app/../admin")), BASE)
    assert resolved["path"] == "/admin"

    backslash = normalize_target(decode_target(parse_target("/\\evil.example.net/x")), BASE)
    assert backslash["host"] == "evil.example.net"

    escape = normalize_target(decode_target(parse_target("/app/../../../etc")), BASE)
    assert escape["state"] == "rejected" and escape["reason"] == "path_escape"


def test_compare_host_and_prefix_rules():
    normalized = normalize_target(decode_target(parse_target("https://APP.EXAMPLE.COM./app/x")), BASE)
    assert normalized["host"] == "app.example.com"

    matched = compare_target(normalized, ALLOW)
    assert matched["state"] == "matched" and matched["rule"] == "app.example.com/app"

    boundary = normalize_target(decode_target(parse_target("/application")), BASE)
    assert compare_target(boundary, ALLOW)["state"] == "denied"

    docs = normalize_target(decode_target(parse_target("https://docs.example.com/any/path")), BASE)
    assert compare_target(docs, ALLOW)["rule"] == "docs.example.com"


def test_pipeline_and_userinfo():
    userinfo = run_redirect(
        {"target": "https://app.example.com@evil.example.net/app/x", "base": BASE, "allow": ALLOW}
    )
    assert userinfo["state"] == "rejected" and userinfo["stage"] == "normalize"
    assert userinfo["reason"] == "invalid_host"

    good = run_redirect({"target": "/app/dashboard?tab=1", "base": BASE, "allow": ALLOW})
    assert good["state"] == "valid" and good["stages"] == list(STAGES)
    assert good["location"] == "https://app.example.com/app/dashboard?tab=1"

    denied = run_redirect({"target": "//evil.example.net/x", "base": BASE, "allow": ALLOW})
    assert denied["state"] == "denied" and denied["reason"] == "host_not_allowed"
    assert denied["stages"] == ["parse", "decode", "normalize", "compare"]
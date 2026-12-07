"""Redirect target guard: parse, decode, normalize, compare, emit."""

from __future__ import annotations

import re

ERROR = "invalid redirect target"
STAGES = ("parse", "decode", "normalize", "compare", "emit")
MAX_TARGET = 1024
DEFAULT_PORT = 443
BUNDLE_KEYS = ("target", "base", "allow")
HOST = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")
LEFTOVER = re.compile(r"%[0-9A-Fa-f]{2}")
HEX = "0123456789abcdefABCDEF"

__all__ = (
    "STAGES",
    "profile",
    "parse_target",
    "decode_target",
    "normalize_target",
    "compare_target",
    "emit",
    "run_redirect",
)


def _fail():
    raise ValueError(ERROR)


def _result(state, stage, reason):
    return {
        "state": state,
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "reason": reason,
        "location": None,
        "audit": [],
    }


def _rejected(stage, reason):
    return _result("rejected", stage, reason)


def _denied(stage, reason):
    return _result("denied", stage, reason)


def profile():
    """Report the stage vocabulary and the normalisation rules."""
    return {
        "stages": list(STAGES),
        "max_target": MAX_TARGET,
        "schemes": ["https"],
        "decode": "once",
        "dots": "resolved",
        "default_port": DEFAULT_PORT,
    }


def _unquote(text):
    """Percent-decode exactly once; malformed percent signs stay literal."""
    out = []
    index = 0
    size = len(text)
    while index < size:
        char = text[index]
        if char == "%" and index + 2 < size and text[index + 1] in HEX and text[index + 2] in HEX:
            out.append(chr(int(text[index + 1 : index + 3], 16)))
            index += 3
            continue
        out.append(char)
        index += 1
    return "".join(out)


def _split_authority(text):
    """Validate the authority and return the canonical bare host."""
    # Userinfo is never legal: reject the whole target instead of
    # taking the part before "@" and treating it as the host.
    if "@" in text:
        _fail()
    host, _, port = text.partition(":")
    if port:
        if not port.isascii() or not port.isdigit():
            _fail()
        port_number = int(port)
        if not 1 <= port_number <= 65535 or port_number != DEFAULT_PORT:
            _fail()
    host = host.lower()
    # Remove exactly one trailing dot (the DNS root label).
    if host.endswith("."):
        host = host[:-1]
    if not host or not host.isascii() or not HOST.match(host):
        _fail()
    return host


def parse_target(target):
    """Split the target into scheme, authority, reference, query and fragment."""
    if not isinstance(target, str) or not 1 <= len(target) <= MAX_TARGET:
        _fail()
    if "\x00" in target or "\r" in target or "\n" in target:
        _fail()
    head, sep, fragment = target.partition("#")
    head, qsep, query = head.partition("?")
    scheme = None
    authority = None
    reference = head
    if "://" in head:
        scheme, _, rest = head.partition("://")
        if not scheme or not rest:
            _fail()
        slash = rest.find("/")
        if slash < 0:
            authority = rest
            reference = ""
        else:
            authority = rest[:slash]
            reference = rest[slash:]
    return {
        "state": "parsed",
        "stage": "parse",
        "stages": list(STAGES[:1]),
        "scheme": scheme,
        "authority": authority,
        "reference": reference,
        "query": query if qsep else None,
        "fragment": fragment if sep else None,
        "audit": [],
    }


def decode_target(parsed):
    """Percent decode the path and query exactly once."""
    if parsed.get("stage") != "parse":
        return parsed
    # The host may never be percent-encoded.
    authority = parsed["authority"]
    if authority is not None and "%" in authority:
        return _rejected("decode", "encoded_host")
    reference = parsed["reference"]
    # A protocol-relative reference carries its host inside the reference.
    # Neutralise backslashes the same way normalisation will and inspect the
    # raw (still undecoded) authority segment before any decoding happens.
    if authority is None:
        probe = reference.replace("\\", "/")
        if probe.startswith("//"):
            rest = probe[2:]
            slash = rest.find("/")
            host_part = rest if slash < 0 else rest[:slash]
            if "%" in host_part:
                return _rejected("decode", "encoded_host")
    reference = _unquote(reference)
    if LEFTOVER.search(reference):
        return _rejected("decode", "double_encoded")
    query = parsed["query"]
    if query is not None:
        query = _unquote(query)
        if LEFTOVER.search(query):
            return _rejected("decode", "double_encoded")
    return {
        "state": "decoded",
        "stage": "decode",
        "stages": list(STAGES[:2]),
        "scheme": parsed["scheme"],
        "authority": authority,
        "reference": reference,
        "query": query,
        "fragment": parsed["fragment"],
        "audit": [],
    }


def _resolve(path):
    """Fully resolve dot segments; return None when escaping past root."""
    if not path.startswith("/"):
        path = "/" + path
    out = []
    for index, segment in enumerate(path.split("/")):
        if index == 0:
            out.append(segment)  # leading root marker
        elif segment == "..":
            if len(out) == 1:
                return None
            out.pop()
        elif segment == ".":
            continue
        else:
            out.append(segment)
    return "/".join(out)


def normalize_target(decoded, base):
    """Turn the reference into one canonical host and path."""
    if decoded.get("stage") != "decode":
        return decoded
    if not isinstance(base, str) or not base:
        _fail()
    authority = decoded["authority"]
    reference = decoded["reference"]
    if authority is None:
        # Backslashes are treated as slashes before deciding whether the
        # reference forms a protocol-relative target.
        neutral = reference.replace("\\", "/")
        if neutral.startswith("//"):
            rest = neutral[2:]
            slash = rest.find("/")
            if slash < 0:
                authority, reference = rest, ""
            else:
                authority, reference = rest[:slash], rest[slash:]
        else:
            authority = base
            reference = neutral
            if not reference.startswith("/"):
                reference = "/" + reference
    else:
        neutral = (authority + reference).replace("\\", "/")
        slash = neutral.find("/")
        if slash < 0:
            authority, reference = neutral, ""
        else:
            authority, reference = neutral[:slash], neutral[slash:]
    try:
        host = _split_authority(authority)
    except ValueError:
        return _rejected("normalize", "invalid_host")
    if not reference.startswith("/"):
        reference = "/" + reference
    path = _resolve(reference)
    if path is None:
        return _rejected("normalize", "path_escape")
    return {
        "state": "normalized",
        "stage": "normalize",
        "stages": list(STAGES[:3]),
        "host": host,
        "path": path,
        "query": decoded["query"],
        "fragment": decoded["fragment"],
        "audit": [],
    }


def compare_target(normalized, allow):
    """Match the host and path prefix against the allowlist rules."""
    if normalized.get("stage") != "normalize":
        return normalized
    if not isinstance(allow, (list, tuple)) or not allow:
        _fail()
    rules = []
    for rule in allow:
        if not isinstance(rule, str) or not rule or not rule.isascii():
            _fail()
        rules.append(rule)
    host = normalized["host"]
    path = normalized["path"]
    for rule in rules:
        rule_host, _, rule_path = rule.partition("/")
        if rule_host != host:
            continue
        if not rule_path:
            return _matched(normalized, rule)
        prefix = "/" + rule_path
        # Prefix matching only on path segment boundaries.
        if path == prefix or path.startswith(prefix + "/"):
            return _matched(normalized, rule)
    return _denied("compare", "host_not_allowed")


def _matched(normalized, rule):
    return {
        "state": "matched",
        "stage": "compare",
        "stages": list(STAGES[:4]),
        "host": normalized["host"],
        "path": normalized["path"],
        "query": normalized["query"],
        "fragment": normalized["fragment"],
        "rule": rule,
        "audit": [],
    }


def emit(compared):
    """Build the Location value for the accepted target."""
    if compared.get("state") != "matched":
        return compared
    location = "https://" + compared["host"] + compared["path"]
    if compared["query"] is not None:
        location += "?" + compared["query"]
    if compared["fragment"] is not None:
        location += "#" + compared["fragment"]
    state = dict(compared)
    state["state"] = "valid"
    state["stage"] = "emit"
    state["stages"] = list(STAGES)
    state["location"] = location
    state["audit"] = [
        {
            "location": location,
            "host": compared["host"],
            "path": compared["path"],
            "rule": compared["rule"],
        }
    ]
    return state


def run_redirect(bundle):
    """Drive parse, decode, normalize, compare and emit with stage rollback."""
    if not isinstance(bundle, dict) or set(bundle) != set(BUNDLE_KEYS):
        return _rejected("parse", "malformed_bundle")
    try:
        parsed = parse_target(bundle["target"])
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("parse", "malformed_target")
    try:
        decoded = decode_target(parsed)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("decode", "malformed_encoding")
    if decoded.get("state") in ("rejected", "denied"):
        return decoded
    try:
        normalized = normalize_target(decoded, bundle["base"])
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("normalize", "malformed_reference")
    if normalized.get("state") in ("rejected", "denied"):
        return normalized
    try:
        compared = compare_target(normalized, bundle["allow"])
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("compare", "malformed_allowlist")
    if compared.get("state") in ("rejected", "denied"):
        return compared
    return emit(compared)

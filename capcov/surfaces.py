"""Polymorphic surface identities, normalization, parsing, and safe interpolation."""

import json
import re
from urllib.parse import quote, urlsplit

METHOD = re.compile(r"[A-Z][A-Z0-9-]*")
UNRESERVED = re.compile(r"[A-Za-z0-9._~-]")
PCHAR_RESERVED = ":@+,=!$&'()*;"
WIRE_PATH_SAFE = "/%-._~" + PCHAR_RESERVED
ESCAPES = re.compile(r"(?:%[0-9A-Fa-f]{2})+")
PARAMETER = re.compile(r"\{[A-Za-z_][A-Za-z_0-9]*\}")
CLI_PARAMETER = re.compile(r"<[A-Za-z_][A-Za-z_0-9]*>")
INLINE_CAPTURE = re.compile(r"\{([A-Za-z_][A-Za-z_0-9]*)\}")

SURFACE_TAGS = frozenset({"http", "cli", "rpc", "fn", "branch"})
NON_BRANCH_TAGS = frozenset({"http", "cli", "rpc", "fn"})


def _has_control(text):
    return any(char in text for char in "\r\n\0")


def _literal_character(char):
    if UNRESERVED.fullmatch(char) or (not char.isascii() and char.isalnum()):
        return char
    return "".join(f"%{byte:02X}" for byte in char.encode("utf-8"))


def _normalize_segment(segment, *, glob_pattern):
    parts = []
    offset = 0
    while offset < len(segment):
        char = segment[offset]
        if char == "%":
            escapes = ESCAPES.match(segment, offset)
            if escapes is None:
                raise ValueError("invalid percent-encoding")
            encoded = bytes.fromhex(escapes[0].replace("%", ""))
            if b"/" in encoded or b"\0" in encoded:
                raise ValueError("unsupported encoded path separator or NUL")
            try:
                parts.extend(_literal_character(c) for c in encoded.decode("utf-8"))
            except UnicodeDecodeError as exc:
                raise ValueError("invalid UTF-8 percent-encoding") from exc
            offset = escapes.end()
            continue
        if UNRESERVED.fullmatch(char) or char in PCHAR_RESERVED or (glob_pattern and char in "?[]"):
            parts.append(char)
        elif not char.isascii():
            parts.append(_literal_character(char))
        else:
            raise ValueError("unsupported HTTP path segment")
        offset += 1
    return "".join(parts)


def _normalize_path(path, *, template=False, glob_pattern=False):
    if not isinstance(path, str) or not path.startswith("/") or path.startswith("//"):
        raise ValueError("invalid HTTP path")
    parts = []
    for part in path[1:].split("/"):
        if not (template and PARAMETER.fullmatch(part)):
            part = _normalize_segment(part, glob_pattern=glob_pattern)
        if part in {".", ".."}:
            raise ValueError("unsupported HTTP path segment")
        parts.append(part)
    return "/" + "/".join(parts)


def normalize_ignore_pattern(pattern):
    """Apply HTTP path identity rules to a policy glob, preserving glob syntax."""
    return _normalize_path(pattern, glob_pattern=True)


def origin(url):
    parts = urlsplit(url)
    if parts.scheme not in {"http", "https"} or not parts.hostname or parts.username is not None:
        raise ValueError("invalid HTTP origin")
    return parts.scheme, parts.hostname.lower(), parts.port or (443 if parts.scheme == "https" else 80)


def _validate_token(value, label):
    if not isinstance(value, str) or not value or _has_control(value) or any(c.isspace() for c in value):
        raise ValueError(f"invalid {label}")
    return value


def _validate_http(method, path, *, template=False):
    if not isinstance(method, str) or not METHOD.fullmatch(method):
        raise ValueError("invalid HTTP method")
    return ["http", method, _normalize_path(path, template=template)]


def _validate_cli(subcommands, arg_shape, *, template=False):
    if not isinstance(subcommands, (list, tuple)) or not subcommands:
        raise ValueError("CLI subcommands must be a nonempty list")
    subs = [_validate_token(item, "CLI subcommand") for item in subcommands]
    if not isinstance(arg_shape, (list, tuple)):
        raise ValueError("CLI arg shape must be a list")
    args = []
    for arg in arg_shape:
        if not isinstance(arg, str) or _has_control(arg):
            raise ValueError("invalid CLI argument shape")
        if CLI_PARAMETER.fullmatch(arg):
            if not template:
                raise ValueError("CLI parameter placeholder requires template=True")
        args.append(arg)
    return ["cli", subs, args]


def _validate_rpc(service_name, method_name):
    return ["rpc", _validate_token(service_name, "RPC service"), _validate_token(method_name, "RPC method")]


def _validate_fn(module_name, symbol_name):
    return ["fn", _validate_token(module_name, "fn module"), _validate_token(symbol_name, "fn symbol")]


def _validate_branch(parent_surface, branch_id, *, template=False):
    if isinstance(parent_surface, str):
        parent = parse_surface(parent_surface, template=template)
    elif isinstance(parent_surface, (list, tuple)):
        if not parent_surface or parent_surface[0] not in NON_BRANCH_TAGS:
            raise ValueError("branch parent must be a non-branch surface")
        parent = surface(parent_surface[0], *parent_surface[1:], template=template)
    else:
        raise ValueError("invalid branch parent surface")
    if parent[0] == "branch":
        raise ValueError("branch parent cannot be a branch surface")
    if not isinstance(branch_id, str) or not branch_id or _has_control(branch_id):
        raise ValueError("invalid branch id")
    return ["branch", parent, branch_id]


def surface(tag, *parts, template=False):
    if tag == "http":
        if len(parts) != 2:
            raise ValueError("http surface requires method and path")
        return _validate_http(parts[0], parts[1], template=template)
    if tag == "cli":
        if len(parts) != 2:
            raise ValueError("cli surface requires subcommands and arg_shape")
        return _validate_cli(parts[0], parts[1], template=template)
    if tag == "rpc":
        if len(parts) != 2:
            raise ValueError("rpc surface requires service and method")
        return _validate_rpc(parts[0], parts[1])
    if tag == "fn":
        if len(parts) != 2:
            raise ValueError("fn surface requires module and symbol")
        return _validate_fn(parts[0], parts[1])
    if tag == "branch":
        if len(parts) != 2:
            raise ValueError("branch surface requires parent_surface and branch_id")
        return _validate_branch(parts[0], parts[1], template=template)
    raise ValueError(f"unsupported surface tag: {tag}")


def _strict_json_loads(text):
    def no_dups(pairs):
        out = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key: {k}")
            out[k] = v
        return out

    def no_const(val):
        raise ValueError(f"invalid JSON constant: {val}")

    return json.loads(text, object_pairs_hook=no_dups, parse_constant=no_const)


def parse_surface(value, *, template=False):
    if isinstance(value, (list, tuple)):
        if not value:
            raise ValueError("empty surface tuple")
        return surface(value[0], *value[1:], template=template)
    if not isinstance(value, str):
        raise ValueError("surface must be a tuple or string")
    raw = value.strip()
    if not raw or _has_control(raw):
        raise ValueError("invalid surface string")
    if raw.startswith("["):
        decoded = _strict_json_loads(raw)
        if not isinstance(decoded, list):
            raise ValueError("surface JSON must be an array")
        return parse_surface(decoded, template=template)

    if raw.startswith("branch:") or raw.startswith("branch "):
        rest = raw[7:].strip()
        if "#" not in rest:
            raise ValueError("branch surface string must include '#<branch_id>'")
        parent_str, branch_id = rest.rsplit("#", 1)
        return surface("branch", parse_surface(parent_str.strip(), template=template), branch_id, template=template)

    if raw.startswith("http "):
        rest = raw[5:].strip()
        parts = rest.split(" ", 1)
        if len(parts) != 2:
            raise ValueError("invalid http surface string")
        return surface("http", parts[0], parts[1], template=template)

    if raw.startswith("cli:") or raw.startswith("cli "):
        rest = raw[4:].strip()
        if not rest:
            raise ValueError("empty cli surface string")
        tokens = rest.split()
        split_at = len(tokens)
        for idx, tok in enumerate(tokens):
            if tok.startswith("-") or CLI_PARAMETER.fullmatch(tok):
                split_at = idx
                break
        return surface("cli", tokens[:split_at], tokens[split_at:], template=template)

    if raw.startswith("rpc:") or raw.startswith("rpc "):
        rest = raw[4:].strip()
        if "/" in rest and not any(c.isspace() for c in rest):
            parts = rest.split("/")
        else:
            parts = rest.split()
        if len(parts) != 2:
            raise ValueError("invalid rpc surface string")
        return surface("rpc", parts[0], parts[1], template=template)

    if raw.startswith("fn:") or raw.startswith("fn "):
        rest = raw[3:].strip()
        if "::" in rest and not any(c.isspace() for c in rest):
            parts = rest.split("::")
        else:
            parts = rest.split()
        if len(parts) != 2:
            raise ValueError("invalid fn surface string")
        return surface("fn", parts[0], parts[1], template=template)

    # HTTP shorthand: "GET /notes/{id}"
    parts = raw.split(" ", 1)
    if len(parts) == 2 and METHOD.fullmatch(parts[0]):
        return surface("http", parts[0], parts[1], template=template)
    raise ValueError(f"cannot parse surface: {value!r}")


def shape(identity):
    validated = parse_surface(identity, template=True)
    tag = validated[0]
    if tag == "http":
        _, method, path = validated
        canonical_path = "/".join(
            "{param}" if PARAMETER.fullmatch(part) else part
            for part in path.split("/")
        )
        return ["http", method, canonical_path]
    if tag == "cli":
        _, subs, args = validated
        canonical_args = [
            "<param>" if CLI_PARAMETER.fullmatch(arg) else arg
            for arg in args
        ]
        return ["cli", list(subs), canonical_args]
    if tag == "rpc":
        return list(validated)
    if tag == "fn":
        return list(validated)
    if tag == "branch":
        _, parent, branch_id = validated
        return ["branch", shape(parent), branch_id]
    raise ValueError(f"unsupported surface tag: {tag}")


def format_surface(identity):
    validated = parse_surface(identity, template=True)
    tag = validated[0]
    if tag == "http":
        return f"{validated[1]} {validated[2]}"
    if tag == "cli":
        return "cli:" + " ".join([*validated[1], *validated[2]])
    if tag == "rpc":
        return f"rpc:{validated[1]}/{validated[2]}"
    if tag == "fn":
        return f"fn:{validated[1]}::{validated[2]}"
    if tag == "branch":
        return f"branch:{format_surface(validated[1])}#{validated[2]}"
    raise ValueError(f"unsupported surface tag: {tag}")


def _validate_capture_value(raw):
    if type(raw) is int:
        text = str(raw)
    elif isinstance(raw, str):
        text = raw
    else:
        raise ValueError("captured parameter value must be a string or integer")
    if not text or _has_control(text):
        raise ValueError("captured parameter value cannot be empty or contain control characters")
    if "/" in text or "\\" in text or ".." in text or text == ".":
        raise ValueError("captured parameter value contains unsafe path traversal sequence")
    lowered = text.lower()
    if "%2f" in lowered or "%2e" in lowered or "%5c" in lowered or "%00" in lowered:
        raise ValueError("captured parameter value contains unsafe percent-encoded sequence")
    return text


def interpolate_path(template_path, captures):
    normalized = _normalize_path(template_path, template=True)
    if not isinstance(captures, dict):
        raise ValueError("captures must be a mapping")
    parts = []
    for part in normalized[1:].split("/"):
        if PARAMETER.fullmatch(part):
            var = part[1:-1]
            if var not in captures:
                raise ValueError(f"missing capture value for {{{var}}}")
            value = _validate_capture_value(captures[var])
            parts.append(quote(value, safe="-._~"))
        else:
            parts.append(part)
    return "/" + "/".join(parts)


def interpolate_cli(arg_shape, captures):
    if not isinstance(arg_shape, (list, tuple)):
        raise ValueError("arg_shape must be a list of strings")
    if not isinstance(captures, dict):
        raise ValueError("captures must be a mapping")

    def replace_inline(match):
        var = match.group(1)
        if var not in captures:
            raise ValueError(f"missing capture value for {{{var}}}")
        return _validate_capture_value(captures[var])

    result = []
    for arg in arg_shape:
        if not isinstance(arg, str) or _has_control(arg):
            raise ValueError("invalid CLI argument template")
        if CLI_PARAMETER.fullmatch(arg):
            var = arg[1:-1]
            if var not in captures:
                raise ValueError(f"missing capture value for <{var}>")
            result.append(_validate_capture_value(captures[var]))
        elif "{" in arg:
            result.append(INLINE_CAPTURE.sub(replace_inline, arg))
        else:
            result.append(arg)
    return result

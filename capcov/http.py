"""HTTP surface and origin syntax shared by evidence and producers."""

import re
from urllib.parse import urlsplit

METHOD = re.compile(r"[A-Z][A-Z0-9-]*")
UNRESERVED = re.compile(r"[A-Za-z0-9._~-]")
PCHAR_RESERVED = ":@+,=!$&'()*;"
WIRE_PATH_SAFE = "/%" + PCHAR_RESERVED
ESCAPES = re.compile(r"(?:%[0-9A-Fa-f]{2})+")
PARAMETER = re.compile(r"\{[A-Za-z_][A-Za-z_0-9]*\}")


def _literal_character(char):
    # Keep the existing readable representation of Unicode letters and numbers.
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
                parts.extend(_literal_character(char) for char in encoded.decode("utf-8"))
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


def normalize_path(path):
    """Canonicalize a concrete HTTP path without decoding escaped delimiters."""
    return _normalize_path(path)


def normalize_ignore_pattern(pattern):
    """Apply HTTP path identity rules to a policy glob, preserving glob syntax."""
    return _normalize_path(pattern, glob_pattern=True)


def surface(method, path, *, template=False):
    if not isinstance(method, str) or not METHOD.fullmatch(method):
        raise ValueError("invalid HTTP method")
    return [method, _normalize_path(path, template=template)]


def origin(url):
    parts = urlsplit(url)
    if parts.scheme not in {"http", "https"} or not parts.hostname or parts.username is not None:
        raise ValueError("invalid HTTP origin")
    return parts.scheme, parts.hostname.lower(), parts.port or (443 if parts.scheme == "https" else 80)


def shape(identity):
    method, path = identity
    return [method, "/".join("{param}" if PARAMETER.fullmatch(part) else part for part in path.split("/"))]

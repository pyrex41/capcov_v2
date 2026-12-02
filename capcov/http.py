"""HTTP surface and origin syntax shared by evidence and producers."""

import re
from urllib.parse import urlsplit

METHOD = re.compile(r"[A-Z][A-Z0-9-]*")
SEGMENT = re.compile(r"[\w.~-]+", re.UNICODE)
PARAMETER = re.compile(r"\{[A-Za-z_][A-Za-z_0-9]*\}")


def surface(method, path, *, template=False):
    if not isinstance(method, str) or not METHOD.fullmatch(method):
        raise ValueError("invalid HTTP method")
    if not isinstance(path, str) or not path.startswith("/") or path.startswith("//"):
        raise ValueError("invalid HTTP path")
    for part in path[1:].split("/"):
        if part in {".", ".."} or (
            part and not SEGMENT.fullmatch(part)
            and not (template and PARAMETER.fullmatch(part))
        ):
            raise ValueError("unsupported HTTP path segment")
    return [method, path]


def origin(url):
    parts = urlsplit(url)
    if parts.scheme not in {"http", "https"} or not parts.hostname or parts.username is not None:
        raise ValueError("invalid HTTP origin")
    return parts.scheme, parts.hostname.lower(), parts.port or (443 if parts.scheme == "https" else 80)


def shape(identity):
    method, path = identity
    return [method, "/".join("{param}" if PARAMETER.fullmatch(part) else part for part in path.split("/"))]

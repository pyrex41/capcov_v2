"""Canonical evidence, byte snapshots, and issuer authentication."""

import hashlib
import hmac
import json
from pathlib import Path
import re

from .http import surface

FORMAT = "capcov-evidence/v1"
DIGEST = re.compile(r"[0-9a-f]{64}")


def canonical(value):
    return json.dumps(
        value, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _invalid_constant(value):
    raise ValueError(f"invalid JSON constant: {value}")


def parse(data):
    return json.loads(
        data.decode("utf-8"), object_pairs_hook=_object, parse_constant=_invalid_constant
    )


def digest(data):
    return hashlib.sha256(data).hexdigest()


def source_file(name):
    if not isinstance(name, str) or any(c in name for c in "\r\n\0"):
        raise ValueError("expected a relative source file")
    path = Path(name)
    if path.is_absolute() or ".." in path.parts or not path.parts:
        raise ValueError("source file must stay inside the source root")
    return path.as_posix()


def snapshot(root, patterns, required_files=()):
    """Retain the exact bytes that producers consume."""
    root = Path(root).resolve(strict=True)
    files = {}
    for pattern in patterns:
        if Path(pattern).is_absolute() or ".." in Path(pattern).parts:
            raise ValueError("source patterns must stay inside the source root")
        for path in root.glob(pattern):
            if path.is_symlink() or not path.resolve().is_relative_to(root):
                raise ValueError("source pattern matched a symlink or escaped the root")
            if path.is_file():
                files[path.relative_to(root).as_posix()] = path.read_bytes()
    for name in required_files:
        path = root / name
        if path.is_symlink() or not path.resolve().is_relative_to(root) or not path.is_file():
            raise ValueError(f"required source file is missing or escapes the root: {name}")
        if name not in files:
            files[name] = path.read_bytes()
    if not files:
        raise ValueError("source patterns matched no files")
    manifest = [[name, digest(files[name])] for name in sorted(files)]
    return digest(canonical(manifest)), files


def verify_snapshot(root, patterns, expected, required_files=()):
    if snapshot(root, patterns, required_files)[0] != expected:
        raise ValueError("source snapshot mismatch")


def _ordered(rows):
    return [parse(item) for item in sorted({canonical(row) for row in rows})]


def producer_identity(kind, name, code):
    return {
        "class": kind,
        "name": name,
        "version": "0.1.0",
        "binary_sha256": digest(code),
    }


def seal(key, producer, binding, *, artifact_sha256=None, facts=(), closed=(), unresolved=()):
    body = {
        "format": FORMAT,
        "artifact_sha256": artifact_sha256,
        "producer": producer,
        "binding": binding,
        "facts": _ordered(facts),
        "closed": _ordered(closed),
        "unresolved": _ordered(unresolved),
    }
    return {**body, "authentication": hmac.digest(key, canonical(body), "sha256").hex()}


def verify(data, key, producers, binding):
    envelope = parse(data)
    if type(envelope) is not dict or set(envelope) != {
        "format", "producer", "binding", "artifact_sha256", "facts", "closed", "unresolved", "authentication"
    }:
        raise ValueError("invalid evidence fields")
    if data != canonical(envelope) + b"\n" or envelope["format"] != FORMAT:
        raise ValueError("invalid evidence encoding or format")
    tag = envelope.pop("authentication")
    if not isinstance(tag, str) or not DIGEST.fullmatch(tag):
        raise ValueError("invalid evidence authentication")
    expected = hmac.digest(key, canonical(envelope), "sha256").hex()
    if not hmac.compare_digest(tag, expected):
        raise ValueError("evidence authentication failed")
    if envelope["producer"] not in producers:
        raise ValueError("unregistered producer identity")
    if envelope["binding"] != binding:
        raise ValueError("source or run binding mismatch")
    artifact = envelope["artifact_sha256"]
    producer_class = envelope["producer"]["class"]
    if producer_class in {"observe", "outcomes"}:
        if not isinstance(artifact, str) or not DIGEST.fullmatch(artifact):
            raise ValueError("evidence requires a capture digest")
    elif producer_class in {"static", "contract", "replay"}:
        if artifact is not None:
            raise ValueError("evidence cannot carry a capture digest")
    else:
        raise ValueError("unsupported producer class")
    for field in ("facts", "closed", "unresolved"):
        rows = envelope[field]
        if not isinstance(rows, list) or rows != _ordered(rows):
            raise ValueError(f"invalid evidence collection: {field}")
    return envelope


def validate_rows(role, facts, closed, unresolved):
    """Validate evidence and normalize HTTP facts before publication or admission."""
    def relative_file(value):
        return (isinstance(value, str) and bool(value) and not Path(value).is_absolute()
                and ".." not in Path(value).parts and not any(c in value for c in "\r\n\0"))

    def location(line):
        return type(line) is int and line > 0

    if not all(isinstance(rows, list) for rows in (facts, closed, unresolved)):
        raise ValueError("evidence collections must be arrays")
    if role == "outcomes":
        exit_count = 0
        seen_cases = set()
        for row in facts:
            if not isinstance(row, dict) or set(row) != {"rel", "args"}:
                raise ValueError("unauthorized fact relation")
            match row["rel"], row["args"]:
                case "command_exit", [code] if type(code) is int:
                    exit_count += 1
                case "test_observations", [str(case_id), list(statuses)] if (
                    case_id and case_id not in seen_cases and statuses
                    and all(isinstance(status, str) and status in {"passed", "failure", "error", "skipped"}
                            for status in statuses)
                ):
                    seen_cases.add(case_id)
                case "command_exit" | "test_observations", _:
                    raise ValueError("invalid fact arguments")
                case _:
                    raise ValueError("unauthorized fact relation")
        if exit_count != 1:
            raise ValueError("outcomes evidence requires exactly one command_exit fact")
    elif role == "replay":
        seen_cases = set()
        for row in facts:
            if not isinstance(row, dict) or set(row) != {"rel", "args"} or row["rel"] != "replay_case":
                raise ValueError("unauthorized fact relation")
            match row["args"]:
                case [str(case_name), dict(actual)] if case_name and case_name not in seen_cases:
                    seen_cases.add(case_name)
                case _:
                    raise ValueError("invalid fact arguments")
    else:
        relation = {"static": "static_surface", "observe": "runtime_surface", "contract": "declared_surface"}[role]
        for row in facts:
            if not isinstance(row, dict) or set(row) != {"rel", "args"} or row["rel"] != relation:
                raise ValueError("unauthorized fact relation")
            match role, row["args"]:
                case "static", [[method, path], str(handler), filename, line] if (
                    handler.isidentifier() and relative_file(filename) and location(line)
                ):
                    identity = surface(method, path, template=True)
                case "contract", [[method, path], filename, str(pointer)] if (
                    relative_file(filename) and pointer.startswith("/paths/")
                    and not re.search(r"~(?![01])", pointer)
                ):
                    identity = surface(method, path, template=True)
                case "observe", [[method, path], status] if type(status) is int and 200 <= status < 400:
                    identity = surface(method, path)
                case _:
                    raise ValueError("invalid fact arguments")
            if identity != row["args"][0]:
                row["args"] = [identity, *row["args"][1:]]
    for row in closed:
        if not isinstance(row, dict) or set(row) != {"rel", "scope_args", "predicate"}:
            raise ValueError("invalid completeness fields")
    for row in unresolved:
        if role == "contract":
            match row:
                case [str(kind), filename, str(pointer)] if (
                    kind in {"unresolved-path-item-reference", "unsupported-openapi-route", "empty-openapi-inventory"}
                    and relative_file(filename) and pointer.startswith("/paths")
                ):
                    continue
                case _:
                    raise ValueError("invalid OpenAPI gap")
        match row:
            case [str(kind), filename, line] if (
                re.fullmatch(r"[a-z][a-z0-9-]*", kind)
                and ((filename is None and line is None) or (relative_file(filename) and location(line)))
            ):
                pass
            case _:
                raise ValueError("invalid unresolved finding")

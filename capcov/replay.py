"""Execute stateful HTTP/CLI replay journeys and boundary vectors, collecting v2 evidence."""

from contextlib import closing
from http.client import HTTPConnection, HTTPSConnection, HTTPException
import math
import os
from pathlib import Path
import re
import selectors
import sqlite3
import subprocess
from time import monotonic
from urllib.parse import quote, urlencode

from . import commands, evidence, surfaces

MAX_BODY = 1_048_576
HTTP_TIMEOUT = 10.0
CLI_TIMEOUT = 10.0
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "TRACE"})
IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z_0-9]*")
HEX_DIGEST = re.compile(r"[0-9a-f]{64}")
HEADER_NAME_RE = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
FORBIDDEN_HEADERS = frozenset({
    "host",
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "content-length",
    "proxy-connection",
})
PHASES = ("before", "after")
JSON_TYPES = frozenset({"string", "integer", "number", "boolean", "array", "object", "null"})
PREDICATE_KEYS = frozenset({"exists", "type", "min_length", "max_length", "regex"})

HTTP_ONLY_KEYS = frozenset({
    "method",
    "path",
    "wire_path",
    "query",
    "headers",
    "request_json",
    "request_form",
    "status",
    "status_range",
    "json",
    "json_predicates",
    "text_equals",
    "text_contains",
})
CLI_ONLY_KEYS = frozenset({
    "argv",
    "stdin",
    "exit_status",
    "stdout_equals",
    "stdout_contains",
    "stderr_equals",
    "stderr_contains",
    "file_digests",
})
COMMON_STEP_KEYS = frozenset({"kind", "surface", "capture", "sqlite", "timeout"})

ISSUER = evidence.producer_identity("replay", "behavioral-replay", Path(__file__).read_bytes())
RELATION = "replay_step"
VECTOR_RELATION = "vector_case"
PREDICATE = "behavioral-replay/v2"


def _has_control(text):
    return any(char in text for char in "\r\n\0")


def _nonempty_line_str(value, label):
    if not isinstance(value, str) or not value or _has_control(value):
        raise ValueError(f"{label} must be a nonempty string without control characters")
    return value


def _identifier(name):
    if not isinstance(name, str) or not IDENTIFIER.fullmatch(name):
        raise ValueError("SQLite table and column names must be SQL identifiers")
    return f'"{name}"'


def _scalar(value):
    return (
        type(value) in (str, bool)
        or (type(value) is int and -(2**63) <= value < 2**63)
        or (type(value) is float and math.isfinite(value))
    )


def _validate_pointer(pointer, label):
    if not isinstance(pointer, str) or (
        pointer and (not pointer.startswith("/") or re.search(r"~(?![01])", pointer))
    ):
        raise ValueError(f"invalid JSON pointer in {label}")
    return pointer


def _validate_sqlite_assertions(assertions, label):
    if assertions is None:
        return []
    if not isinstance(assertions, list):
        raise ValueError(f"SQLite assertions must be an array in {label}")
    for row in assertions:
        if not isinstance(row, dict) or set(row) != {"database", "table", "key", "column", *PHASES}:
            raise ValueError(f"invalid SQLite assertion fields in {label}")
        database = row["database"]
        if (
            not isinstance(database, str)
            or not database
            or _has_control(database)
            or "\\" in database
            or database.startswith("/")
        ):
            raise ValueError(f"SQLite database must be relative to the fixture root in {label}")
        db_parts = Path(database).parts
        if not db_parts or ".." in db_parts or "." in db_parts:
            raise ValueError(f"SQLite database must be relative to the fixture root in {label}")
        _identifier(row["table"])
        _identifier(row["column"])
        if not isinstance(row["key"], dict) or not row["key"]:
            raise ValueError(f"SQLite assertion needs a nonempty key map in {label}")
        for column, value in row["key"].items():
            _identifier(column)
            if not _scalar(value):
                raise ValueError(f"unsupported SQLite key value in {label}")
        for phase in PHASES:
            expected = row[phase]
            if not isinstance(expected, dict) or len(expected) != 1 or not (
                ("value" in expected and _scalar(expected["value"]))
                or expected.get("null") is True
                or expected.get("absent") is True
            ):
                raise ValueError(f"invalid SQLite {phase} expectation in {label}")
    return assertions


def _validate_status_spec(spec, label):
    if type(spec) is int:
        if not 100 <= spec <= 599:
            raise ValueError(f"invalid expected HTTP status in {label}")
        return ("exact", spec)
    if isinstance(spec, dict):
        if set(spec) != {"min", "max"}:
            raise ValueError(f"invalid status range object in {label}")
        lo, hi = spec["min"], spec["max"]
        if type(lo) is not int or type(hi) is not int or not (100 <= lo <= hi <= 599):
            raise ValueError(f"invalid status range bounds in {label}")
        return ("range", {"min": lo, "max": hi})
    if isinstance(spec, tuple):
        if len(spec) != 2 or any(type(x) is not int or not 100 <= x <= 599 for x in spec) or spec[0] > spec[1]:
            raise ValueError(f"invalid status range tuple in {label}")
        return ("range", {"min": spec[0], "max": spec[1]})
    if isinstance(spec, list):
        if not spec or any(type(x) is not int or not 100 <= x <= 599 for x in spec):
            raise ValueError(f"invalid expected HTTP status list in {label}")
        if len(spec) == 2 and spec[0] <= spec[1] and spec[1] % 100 == 99:
            return ("range", [spec[0], spec[1]])
        return ("list", list(spec))
    raise ValueError(f"invalid expected HTTP status in {label}")


def _validate_headers(headers, label):
    if headers is None:
        return {}
    if not isinstance(headers, dict):
        raise ValueError(f"headers must be a mapping in {label}")
    cleaned = {}
    for key, val in headers.items():
        if not isinstance(key, str) or not HEADER_NAME_RE.fullmatch(key):
            raise ValueError(f"invalid HTTP header name {key!r} in {label}")
        if key.lower() in FORBIDDEN_HEADERS:
            raise ValueError(f"forbidden hop-by-hop or smuggling header {key!r} in {label}")
        if not isinstance(val, str) or _has_control(val):
            raise ValueError(f"invalid HTTP header value for {key!r} in {label}")
        cleaned[key] = val
    return cleaned


def _validate_json_predicates(preds, label):
    if preds is None:
        return {}
    if not isinstance(preds, dict):
        raise ValueError(f"json_predicates must be a mapping in {label}")
    compiled = {}
    for pointer, pred in preds.items():
        _validate_pointer(pointer, label)
        if not isinstance(pred, dict) or not pred or not set(pred) <= PREDICATE_KEYS:
            raise ValueError(f"invalid json_predicate specification for {pointer!r} in {label}")
        if "exists" in pred and type(pred["exists"]) is not bool:
            raise ValueError(f"json_predicate 'exists' must be boolean in {label}")
        if pred.get("exists") is False and set(pred) - {"exists"}:
            raise ValueError(f"json_predicate with exists=false cannot set value constraints in {label}")
        if "type" in pred and pred["type"] not in JSON_TYPES:
            raise ValueError(f"unsupported json_predicate type {pred['type']!r} in {label}")
        for bound in ("min_length", "max_length"):
            if bound in pred and (type(pred[bound]) is not int or pred[bound] < 0):
                raise ValueError(f"json_predicate {bound} must be a non-negative integer in {label}")
        if "min_length" in pred and "max_length" in pred and pred["min_length"] > pred["max_length"]:
            raise ValueError(f"json_predicate min_length exceeds max_length in {label}")
        if "regex" in pred:
            if not isinstance(pred["regex"], str):
                raise ValueError(f"json_predicate regex must be a string in {label}")
            try:
                re.compile(pred["regex"])
            except re.error as exc:
                raise ValueError(f"invalid json_predicate regex in {label}: {exc}") from exc
        compiled[pointer] = dict(pred)
    return compiled


def _validate_capture(capture, label, *, allow_header):
    if capture is None:
        return {}
    if not isinstance(capture, dict):
        raise ValueError(f"capture must be a mapping in {label}")
    allowed_sources = {"json", "header"} if allow_header else {"json"}
    validated = {}
    for var, spec in capture.items():
        if not isinstance(var, str) or not IDENTIFIER.fullmatch(var):
            raise ValueError(f"invalid capture variable name {var!r} in {label}")
        if not isinstance(spec, dict):
            raise ValueError(f"capture specification for {var!r} must be a table in {label}")
        src_keys = set(spec) & allowed_sources
        extra_keys = set(spec) - allowed_sources - {"regex"}
        if len(src_keys) != 1 or extra_keys:
            raise ValueError(f"invalid capture specification for {var!r} in {label}")
        if "json" in spec:
            _validate_pointer(spec["json"], f"{label}.capture.{var}")
        if "header" in spec:
            _nonempty_line_str(spec["header"], f"{label}.capture.{var}.header")
        if "regex" in spec:
            if not isinstance(spec["regex"], str):
                raise ValueError(f"capture regex must be a string in {label}")
            try:
                re.compile(spec["regex"])
            except re.error as exc:
                raise ValueError(f"invalid capture regex in {label}: {exc}") from exc
        validated[var] = dict(spec)
    return validated


def _validate_file_digests(digests, label):
    if digests is None:
        return {}
    if not isinstance(digests, dict):
        raise ValueError(f"file_digests must be a mapping in {label}")
    validated = {}
    for rel, expected in digests.items():
        rel_clean = evidence.source_file(rel)
        if not isinstance(expected, str) or not HEX_DIGEST.fullmatch(expected):
            raise ValueError(f"file_digests[{rel!r}] must be a 64-hex SHA-256 digest in {label}")
        validated[rel_clean] = expected
    return validated


def _derive_cli_surface(argv):
    tokens = list(argv)
    if tokens and tokens[0] == "{binary}" and len(tokens) > 1:
        tokens = tokens[1:]
    subcommands = []
    args = []
    in_args = False
    for idx, tok in enumerate(tokens):
        if not in_args:
            candidate = Path(tok).name if idx == 0 and ("/" in tok or "\\" in tok) else tok
            if (
                candidate
                and not any(c.isspace() for c in candidate)
                and not candidate.startswith("-")
                and not surfaces.CLI_PARAMETER.fullmatch(candidate)
                and "{" not in candidate
            ):
                subcommands.append(candidate)
                continue
            in_args = True
        if surfaces.INLINE_CAPTURE.fullmatch(tok):
            args.append(f"<{tok[1:-1]}>")
        else:
            args.append(tok)
    if not subcommands:
        subcommands = ["cli"]
    return surfaces.surface("cli", subcommands, args, template=True)


def validate_step(step, label="step", *, require_http_status=False):
    """Validate and normalize a single HTTP or CLI replay step."""
    if not isinstance(step, dict):
        raise ValueError(f"step must be a table in {label}")
    keys = set(step)
    unknown = keys - (HTTP_ONLY_KEYS | CLI_ONLY_KEYS | COMMON_STEP_KEYS)
    if unknown:
        raise ValueError(f"unsupported step keys {sorted(unknown)} in {label}")

    explicit_kind = step.get("kind")
    if explicit_kind is not None and explicit_kind not in {"http", "cli"}:
        raise ValueError(f"unsupported step kind {explicit_kind!r} in {label}")

    has_http = bool(keys & HTTP_ONLY_KEYS)
    has_cli = bool(keys & CLI_ONLY_KEYS)
    if has_http and has_cli:
        raise ValueError(f"step cannot mix HTTP and CLI fields in {label}")

    if explicit_kind == "cli" or (explicit_kind is None and has_cli):
        kind = "cli"
    elif explicit_kind == "http" or (explicit_kind is None and has_http):
        kind = "http"
    else:
        raise ValueError(f"cannot determine step kind (expected HTTP or CLI fields) in {label}")

    if "timeout" in step:
        timeout = step["timeout"]
        if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or timeout <= 0:
            raise ValueError(f"timeout must be a positive number in {label}")

    _validate_sqlite_assertions(step.get("sqlite"), label)

    if kind == "http":
        if "method" not in step or "path" not in step:
            raise ValueError(f"HTTP step requires 'method' and 'path' in {label}")
        method, norm_path = surfaces.surface("http", step["method"], step["path"], template=True)[1:]
        if "surface" in step:
            surf = surfaces.parse_surface(step["surface"], template=True)
            if surf[0] != "http":
                raise ValueError(f"HTTP step surface must have 'http' tag in {label}")
        else:
            surf = ["http", method, norm_path]

        if "wire_path" in step:
            wire_path = _nonempty_line_str(step["wire_path"], f"{label}.wire_path")
            if not wire_path.startswith("/") or any(c.isspace() for c in wire_path):
                raise ValueError(f"invalid wire_path in {label}")

        if "query" in step:
            query = step["query"]
            if not isinstance(query, dict) or any(
                not isinstance(k, str) or not k or _has_control(k) or not _scalar(v)
                for k, v in query.items()
            ):
                raise ValueError(f"invalid query mapping in {label}")

        if "request_json" in step and "request_form" in step:
            raise ValueError(f"step cannot set both request_json and request_form in {label}")
        if "request_json" in step:
            try:
                evidence.canonical(step["request_json"])
            except (ValueError, TypeError, RecursionError) as exc:
                raise ValueError(f"non-canonicalizable request_json in {label}: {exc}") from exc
        if "request_form" in step:
            form = step["request_form"]
            if not isinstance(form, dict) or any(
                not isinstance(k, str) or not k or _has_control(k) or not _scalar(v)
                for k, v in form.items()
            ):
                raise ValueError(f"request_form must map strings to scalars in {label}")

        headers = _validate_headers(step.get("headers"), label)

        if "status" in step and "status_range" in step:
            raise ValueError(f"step cannot set both status and status_range in {label}")
        status_spec = None
        if "status" in step:
            status_spec = _validate_status_spec(step["status"], label)
        elif "status_range" in step:
            sr = step["status_range"]
            if not isinstance(sr, list) or len(sr) != 2 or any(type(x) is not int or not 100 <= x <= 599 for x in sr) or sr[0] > sr[1]:
                raise ValueError(f"invalid status_range in {label}")
            status_spec = ("range", list(sr))
        elif require_http_status:
            raise ValueError(f"HTTP replay case requires 'status' in {label}")

        assertions = step.get("json", {})
        if not isinstance(assertions, dict):
            raise ValueError(f"json assertions must be a mapping in {label}")
        for pointer in assertions:
            _validate_pointer(pointer, label)
        try:
            evidence.canonical(assertions)
        except (ValueError, TypeError, RecursionError) as exc:
            raise ValueError(f"non-canonicalizable JSON assertions in {label}: {exc}") from exc

        predicates = _validate_json_predicates(step.get("json_predicates"), label)
        for text_key in ("text_equals", "text_contains"):
            if text_key in step and not isinstance(step[text_key], str):
                raise ValueError(f"{text_key} must be a string in {label}")

        capture = _validate_capture(step.get("capture"), label, allow_header=True)
        req_vars = set(surfaces.INLINE_CAPTURE.findall(norm_path))
        normalized = {
            **step,
            "path": norm_path,
            "headers": headers,
            "_kind": "http",
            "_surface": surf,
            "_status_spec": status_spec,
            "_predicates": predicates,
            "_capture": capture,
            "_required_captures": req_vars,
            "_provided_captures": set(capture),
        }
        return normalized

    # CLI step
    argv = step.get("argv")
    if not isinstance(argv, list) or not argv or any(
        not isinstance(arg, str) or _has_control(arg) for arg in argv
    ):
        raise ValueError(f"CLI step requires a nonempty argv list of strings in {label}")
    if "surface" in step:
        surf = surfaces.parse_surface(step["surface"], template=True)
        if surf[0] != "cli":
            raise ValueError(f"CLI step surface must have 'cli' tag in {label}")
    else:
        surf = _derive_cli_surface(argv)

    if "exit_status" in step and type(step["exit_status"]) is not int:
        raise ValueError(f"CLI exit_status must be an integer in {label}")
    for text_key in ("stdin", "stdout_equals", "stdout_contains", "stderr_equals", "stderr_contains"):
        if text_key in step and not isinstance(step[text_key], str):
            raise ValueError(f"CLI {text_key} must be a string in {label}")

    file_digests = _validate_file_digests(step.get("file_digests"), label)
    capture = _validate_capture(step.get("capture"), label, allow_header=False)
    req_vars = set()
    for arg in argv:
        if arg == "{binary}":
            continue
        if surfaces.CLI_PARAMETER.fullmatch(arg):
            req_vars.add(arg[1:-1])
        elif "{" in arg:
            for var in surfaces.INLINE_CAPTURE.findall(arg):
                if var != "binary":
                    req_vars.add(var)

    return {
        **step,
        "_kind": "cli",
        "_surface": surf,
        "_file_digests": file_digests,
        "_capture": capture,
        "_required_captures": req_vars,
        "_provided_captures": set(capture),
    }


def validate_journey_steps(name, steps):
    _nonempty_line_str(name, "journey name")
    if not isinstance(steps, list) or not steps:
        raise ValueError(f"replay journey {name!r} must define a nonempty steps list")
    normalized = []
    bound_captures = set()
    for idx, raw_step in enumerate(steps):
        step = validate_step(raw_step, f"replay journey {name} step {idx}")
        missing = step["_required_captures"] - bound_captures
        if missing:
            missing_list = ", ".join(sorted(missing))
            raise ValueError(
                f"replay journey {name} step {idx} references unbound capture variable(s): {missing_list}"
            )
        bound_captures |= step["_provided_captures"]
        normalized.append(step)
    return normalized


def normalize_journeys(spec, *, allow_empty=False):
    if spec is None:
        if allow_empty:
            return {}
        raise ValueError("replay configuration must define cases or journeys")
    if not isinstance(spec, dict):
        raise ValueError("replay configuration must be a table")
    unknown = set(spec) - {"cases", "journeys"}
    if unknown:
        raise ValueError(f"unsupported replay configuration keys: {sorted(unknown)}")

    raw_cases = spec.get("cases", {})
    raw_journeys = spec.get("journeys", {})
    if not isinstance(raw_cases, dict) or not isinstance(raw_journeys, dict):
        raise ValueError("replay.cases and replay.journeys must be tables")

    overlap = set(raw_cases) & set(raw_journeys)
    if overlap:
        raise ValueError(f"duplicate replay names across cases and journeys: {sorted(overlap)}")

    normalized = {}
    for name, case in raw_cases.items():
        _nonempty_line_str(name, "replay case name")
        step = validate_step(case, f"replay case {name}", require_http_status=True)
        if step["_required_captures"]:
            missing_list = ", ".join(sorted(step["_required_captures"]))
            raise ValueError(f"single-step replay case {name} has unbound capture(s): {missing_list}")
        normalized[name] = [step]

    for name, journey_cfg in raw_journeys.items():
        _nonempty_line_str(name, "replay journey name")
        if not isinstance(journey_cfg, dict):
            raise ValueError(f"replay journey {name!r} must be a table")
        j_unknown = set(journey_cfg) - {"steps", "description"}
        if j_unknown:
            raise ValueError(f"unsupported keys in replay journey {name!r}: {sorted(j_unknown)}")
        if "description" in journey_cfg and not isinstance(journey_cfg["description"], str):
            raise ValueError(f"replay journey {name!r} description must be a string")
        normalized[name] = validate_journey_steps(name, journey_cfg.get("steps"))

    if not normalized and not allow_empty:
        raise ValueError("replay must define at least one case or journey")
    return normalized


def cases(spec):
    """Normalize legacy [replay.cases] and [replay.journeys] into journey step lists."""
    return normalize_journeys(spec, allow_empty=False)


def normalize_vectors(spec):
    if spec is None:
        return {}
    if not isinstance(spec, dict):
        raise ValueError("vectors configuration must be a table")
    normalized = {}
    for vid, raw_vector in spec.items():
        _nonempty_line_str(vid, "vector id")
        step = validate_step(raw_vector, f"vector {vid}")
        if step["_required_captures"]:
            missing_list = ", ".join(sorted(step["_required_captures"]))
            raise ValueError(f"boundary vector {vid} cannot reference unbound capture(s): {missing_list}")
        normalized[vid] = step
    return normalized


def configured_policy(journeys, vectors=None):
    """Build ConfiguredReplay policy tuple [JourneyStepCounts, VectorIds] for worker.shen."""
    journey_counts = [[name, len(steps)] for name, steps in journeys.items()]
    vector_ids = list(vectors) if vectors else []
    return [journey_counts, vector_ids]


def _select(document, pointer):
    for segment in pointer.split("/")[1:]:
        key = segment.replace("~1", "/").replace("~0", "~")
        if isinstance(document, dict):
            document = document[key]
        elif isinstance(document, list) and re.fullmatch(r"0|[1-9][0-9]*", key):
            document = document[int(key)]
        else:
            raise KeyError(key)
    return document


def _exchange(connection, method, request_path, body, headers):
    connection.request(method, request_path, body=body, headers=headers)
    with closing(connection.getresponse()) as response:
        observed = {"status": response.status}
        resp_headers = response.headers
        if method == "HEAD":
            response.read()
            return observed, b"", resp_headers
        if response.length is not None and response.length > MAX_BODY:
            return {**observed, "unresolved": "response exceeded the body limit"}, None, resp_headers
        raw = response.read(MAX_BODY + 1)
        if response.length:
            return {**observed, "unresolved": "response ended before its declared Content-Length"}, None, resp_headers
        if len(raw) > MAX_BODY:
            return {**observed, "unresolved": "response exceeded the body limit"}, None, resp_headers
        return observed, raw, resp_headers


def _http_request(target, step, concrete_path):
    scheme, host, port = target
    connect = HTTPSConnection if scheme == "https" else HTTPConnection
    headers = dict(step["headers"])
    lower_names = {k.lower() for k in headers}

    body = None
    if "request_json" in step:
        body = evidence.canonical(step["request_json"])
        if "content-type" not in lower_names:
            headers["Content-Type"] = "application/json"
    elif "request_form" in step:
        encoded = urlencode(
            [(k, "true" if v is True else "false" if v is False else str(v))
             for k, v in step["request_form"].items()]
        )
        body = encoded.encode("utf-8")
        if "content-type" not in lower_names:
            headers["Content-Type"] = "application/x-www-form-urlencoded"

    if "wire_path" in step:
        request_path = step["wire_path"]
    else:
        request_path = quote(concrete_path, safe=surfaces.WIRE_PATH_SAFE)
    if "query" in step and step["query"]:
        qs = urlencode(
            [(k, "true" if v is True else "false" if v is False else str(v))
             for k, v in step["query"].items()]
        )
        sep = "&" if "?" in request_path else "?"
        request_path = f"{request_path}{sep}{qs}"

    timeout = float(step.get("timeout", HTTP_TIMEOUT))
    deadline = monotonic() + timeout
    try:
        with closing(connect(host, port, timeout=timeout)) as connection:
            connection.connect()
            with commands.socket_deadline(connection.sock, deadline):
                return _exchange(connection, step["method"], request_path, body, headers)
    except (HTTPException, OSError) as exc:
        if monotonic() >= deadline:
            exc = TimeoutError()
        return {"unresolved": f"HTTP request failed ({type(exc).__name__})"}, None, None


def _lookup(assertion, base_root):
    rel = Path(assertion["database"])
    database = evidence.confine_path(base_root, rel, must_exist=False)
    table = _identifier(assertion["table"])
    column = _identifier(assertion["column"])
    key = assertion["key"]
    filters = " AND ".join(f"row.{_identifier(name)} = ?" for name in key)
    query = f"SELECT row.{column} FROM main.{table} AS row WHERE {filters} LIMIT 2"
    try:
        conn = sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)
        try:
            rows = conn.execute(query, tuple(key.values())).fetchall()
        finally:
            conn.close()
    except (sqlite3.Error, OSError) as exc:
        return {"unresolved": f"SQLite lookup failed ({getattr(exc, 'sqlite_errorname', type(exc).__name__)})"}
    if len(rows) > 1:
        return {"unresolved": "SQLite lookup matched multiple rows"}
    if not rows:
        return {"absent": True}
    value = rows[0][0]
    if value is None:
        return {"null": True}
    if not _scalar(value):
        return {"unresolved": "SQLite value cannot be represented as a supported scalar"}
    return {"value": value}


def _compare_sqlite(expected, observed):
    if "value" in expected and type(expected["value"]) is bool:
        expected = {"value": int(expected["value"])}
    return evidence.canonical(expected) == evidence.canonical(observed)


def _eval_status(status_spec, observed_status):
    kind, spec_val = status_spec
    if kind == "exact":
        match = observed_status == spec_val
        expected_out = spec_val
    elif kind == "range":
        if isinstance(spec_val, dict):
            lo, hi = spec_val["min"], spec_val["max"]
        else:
            lo, hi = spec_val
        match = lo <= observed_status <= hi
        expected_out = spec_val
    else:
        match = observed_status in spec_val
        expected_out = spec_val
    return {
        "field": "status",
        "expected": expected_out,
        "observed": observed_status,
        "match": match,
    }


def _check_json_type(value, expected_type):
    if expected_type == "boolean":
        return type(value) is bool
    if expected_type == "integer":
        return type(value) is int
    if expected_type == "number":
        return type(value) in (int, float) and math.isfinite(value)
    if expected_type == "string":
        return isinstance(value, str)
    if expected_type == "array":
        return isinstance(value, list)
    if expected_type == "object":
        return isinstance(value, dict)
    if expected_type == "null":
        return value is None
    return False


def _eval_predicate(document, pointer, pred):
    item = {"field": "json_predicate", "pointer": pointer, "predicate": pred}
    try:
        value = _select(document, pointer)
        present = True
    except (KeyError, IndexError, ValueError):
        value = None
        present = False

    want_exists = pred.get("exists", True)
    if not want_exists:
        if present:
            item.update(observed=value, match=False, reason="JSON pointer unexpectedly present")
        else:
            item.update(match=True)
        return item

    if not present:
        item.update(match=False, reason="JSON pointer absent")
        return item

    item["observed"] = value
    if "type" in pred and not _check_json_type(value, pred["type"]):
        item.update(match=False, reason=f"expected JSON type {pred['type']}")
        return item
    if "min_length" in pred:
        if not isinstance(value, (str, list, dict)):
            item.update(match=False, reason="min_length requires string, array, or object")
            return item
        if len(value) < pred["min_length"]:
            item.update(match=False, reason=f"length {len(value)} < min_length {pred['min_length']}")
            return item
    if "max_length" in pred:
        if not isinstance(value, (str, list, dict)):
            item.update(match=False, reason="max_length requires string, array, or object")
            return item
        if len(value) > pred["max_length"]:
            item.update(match=False, reason=f"length {len(value)} > max_length {pred['max_length']}")
            return item
    if "regex" in pred:
        if not isinstance(value, str):
            item.update(match=False, reason="regex predicate requires string value")
            return item
        if re.search(pred["regex"], value) is None:
            item.update(match=False, reason="value did not match regex")
            return item

    item["match"] = True
    return item


def _extract_capture_value(raw_val, regex_pat, var, source_desc):
    if regex_pat is not None:
        if not isinstance(raw_val, str):
            return None, f"capture {var!r} failed: {source_desc} must be a string for regex extraction"
        m = re.search(regex_pat, raw_val)
        if m is None:
            return None, f"capture {var!r} failed: regex did not match {source_desc}"
        raw_val = m.group(1) if m.lastindex else m.group(0)
    if type(raw_val) is int:
        return raw_val, None
    if isinstance(raw_val, str):
        return raw_val, None
    return None, f"capture {var!r} failed: {source_desc} must be a string or integer"


def _run_sqlite_before(assertions, fixture_root):
    observations = [
        {
            "lookup": {name: assertion[name] for name in ("database", "table", "key", "column")},
            "before": _lookup(assertion, fixture_root),
        }
        for assertion in assertions
    ]
    precondition_ok = all(
        _compare_sqlite(row["before"], actual["before"])
        for row, actual in zip(assertions, observations)
    )
    return observations, precondition_ok


def _sqlite_items(assertions, observations):
    items = []
    sqlite_unresolved = False
    for assertion, row in zip(assertions, observations):
        for phase in PHASES:
            if phase not in row:
                continue
            expected, obs = assertion[phase], row[phase]
            if "unresolved" in obs:
                sqlite_unresolved = True
            items.append({
                "field": "sqlite",
                "phase": phase,
                "lookup": row["lookup"],
                "expected": expected,
                "observed": obs,
                "match": _compare_sqlite(expected, obs),
            })
    return items, sqlite_unresolved


def _execute_http_step(step, target, fixture_root, captures):
    if target is None:
        raise ValueError("HTTP replay step requires a target origin")
    concrete_path = surfaces.interpolate_path(step["path"], captures)

    assertions = step.get("sqlite", [])
    observations = []
    if assertions:
        observations, precondition_ok = _run_sqlite_before(assertions, fixture_root)
        if not precondition_ok:
            items, _ = _sqlite_items(assertions, observations)
            return (
                "unresolved",
                {"reason": "request withheld because a SQLite precondition failed", "items": items},
                False,
                {},
            )

    observed, raw, resp_headers = _http_request(target, step, concrete_path)
    if assertions:
        for row, actual in zip(assertions, observations):
            actual["after"] = _lookup(row, fixture_root)

    checks = {}
    items = []
    if "status" in observed:
        checks["status"] = observed["status"]
    if raw is not None:
        checks["body_sha256"] = evidence.digest(raw)

    sqlite_items, sqlite_unresolved = _sqlite_items(assertions, observations)

    if "unresolved" in observed:
        items.extend(sqlite_items)
        checks["items"] = items
        checks["reason"] = observed["unresolved"]
        return "unresolved", checks, True, {}

    if step["_status_spec"] is not None:
        items.append(_eval_status(step["_status_spec"], observed["status"]))

    need_json = bool(
        step.get("json")
        or step["_predicates"]
        or any("json" in spec for spec in step["_capture"].values())
    )
    need_text = ("text_equals" in step) or ("text_contains" in step)

    document = None
    if need_json:
        try:
            document = evidence.parse(raw)
        except (ValueError, RecursionError):
            items.extend(sqlite_items)
            checks["items"] = items
            checks["reason"] = "response did not contain valid JSON"
            return "unresolved", checks, True, {}
        try:
            evidence.canonical(document)
        except (ValueError, RecursionError):
            items.extend(sqlite_items)
            checks["items"] = items
            checks["reason"] = "response JSON values are not canonicalizable"
            return "unresolved", checks, True, {}

    text_body = None
    if need_text:
        try:
            text_body = raw.decode("utf-8")
        except UnicodeDecodeError:
            items.extend(sqlite_items)
            checks["items"] = items
            checks["reason"] = "response body was not valid UTF-8 text"
            return "unresolved", checks, True, {}

    for pointer, expected in step.get("json", {}).items():
        item = {"field": "json", "pointer": pointer, "expected": expected}
        try:
            value = _select(document, pointer)
            item.update(observed=value, match=evidence.canonical(value) == evidence.canonical(expected))
        except (KeyError, IndexError, ValueError):
            item.update(reason="JSON pointer absent", match=False)
        items.append(item)

    for pointer, pred in step["_predicates"].items():
        items.append(_eval_predicate(document, pointer, pred))

    if "text_equals" in step:
        expected_text = step["text_equals"]
        items.append({
            "field": "text_equals",
            "expected": expected_text,
            "observed": text_body if len(text_body) <= 8192 else text_body[:8192],
            "match": text_body == expected_text,
        })

    if "text_contains" in step:
        needle = step["text_contains"]
        matched = needle in text_body
        item = {"field": "text_contains", "expected": needle, "match": matched}
        if not matched:
            item["reason"] = "expected substring absent"
        items.append(item)

    items.extend(sqlite_items)

    new_captures = {}
    capture_error = None
    for var, cap_spec in step["_capture"].items():
        regex_pat = cap_spec.get("regex")
        if "json" in cap_spec:
            pointer = cap_spec["json"]
            try:
                raw_val = _select(document, pointer)
            except (KeyError, IndexError, ValueError):
                capture_error = f"capture {var!r} failed: JSON pointer {pointer!r} absent"
                items.append({
                    "field": "json",
                    "pointer": pointer,
                    "match": False,
                    "reason": capture_error,
                })
                continue
            val, err = _extract_capture_value(raw_val, regex_pat, var, f"JSON pointer {pointer!r}")
            if err is not None:
                capture_error = err
                items.append({
                    "field": "json",
                    "pointer": pointer,
                    "observed": raw_val,
                    "match": False,
                    "reason": err,
                })
                continue
            new_captures[var] = val
        elif "header" in cap_spec:
            hdr = cap_spec["header"]
            raw_val = resp_headers.get(hdr) if resp_headers is not None else None
            if raw_val is None:
                capture_error = f"capture {var!r} failed: header {hdr!r} absent"
                continue
            val, err = _extract_capture_value(raw_val.strip(), regex_pat, var, f"header {hdr!r}")
            if err is not None:
                capture_error = err
                continue
            new_captures[var] = val

    checks["items"] = items
    if sqlite_unresolved:
        checks["reason"] = "SQLite observation unresolved"
        return "unresolved", checks, True, new_captures
    if capture_error is not None:
        checks["reason"] = capture_error
        return "fail", checks, True, new_captures
    outcome_tag = "pass" if all(item["match"] for item in items) else "fail"
    return outcome_tag, checks, True, new_captures


def _run_cli_process(argv, stdin_bytes, cwd, timeout, launcher=None):
    argv, env = commands.target_invocation(
        argv, launcher, "cli-replay", {"CAPCOV_FIXTURE_ROOT": str(cwd)}
    )
    with selectors.DefaultSelector() as selector, subprocess.Popen(
        argv,
        cwd=cwd,
        env=env,
        stdin=subprocess.PIPE if stdin_bytes is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    ) as process:
        deadline = monotonic() + timeout
        output = {process.stdout: bytearray(), process.stderr: bytearray()}
        pending_input = memoryview(stdin_bytes or b"")
        try:
            for stream in output:
                os.set_blocking(stream.fileno(), False)
                selector.register(stream, selectors.EVENT_READ)
            if pending_input:
                os.set_blocking(process.stdin.fileno(), False)
                selector.register(process.stdin, selectors.EVENT_WRITE)
            elif process.stdin is not None:
                process.stdin.close()

            while selector.get_map():
                remaining = deadline - monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(argv, timeout)
                for key, event in selector.select(remaining):
                    stream = key.fileobj
                    if event == selectors.EVENT_WRITE:
                        try:
                            written = os.write(key.fd, pending_input[:65536])
                        except BrokenPipeError:
                            written = len(pending_input)
                        except BlockingIOError:
                            continue
                        pending_input = pending_input[written:]
                        if not pending_input:
                            selector.unregister(stream)
                            stream.close()
                        continue

                    buffer = output[stream]
                    try:
                        chunk = os.read(key.fd, min(65536, MAX_BODY + 1 - len(buffer)))
                    except BlockingIOError:
                        continue
                    if not chunk:
                        selector.unregister(stream)
                    elif len(buffer) + len(chunk) > MAX_BODY:
                        return None, b"", b"", "CLI output exceeded body limit"
                    else:
                        buffer.extend(chunk)

            process.wait(timeout=max(0, deadline - monotonic()))
            return process.returncode, bytes(output[process.stdout]), bytes(output[process.stderr]), None
        except subprocess.TimeoutExpired:
            return None, b"", b"", "CLI step timed out"
        finally:
            commands.kill_process_group(process)


def _execute_cli_step(step, fixture_root, captures, cli_binary, launcher=None):
    raw_argv = []
    for arg in step["argv"]:
        if arg == "{binary}":
            if not cli_binary:
                raise ValueError("CLI step uses {binary} placeholder without cli_binary configured")
            raw_argv.append(str(cli_binary))
        else:
            raw_argv.append(arg)
    concrete_argv = surfaces.interpolate_cli(raw_argv, captures)

    assertions = step.get("sqlite", [])
    observations = []
    if assertions:
        observations, precondition_ok = _run_sqlite_before(assertions, fixture_root)
        if not precondition_ok:
            items, _ = _sqlite_items(assertions, observations)
            return (
                "unresolved",
                {"reason": "request withheld because a SQLite precondition failed", "items": items},
                False,
                {},
            )

    stdin_bytes = step["stdin"].encode("utf-8") if "stdin" in step else None
    timeout = float(step.get("timeout", CLI_TIMEOUT))
    try:
        returncode, stdout_bytes, stderr_bytes, err_reason = _run_cli_process(
            concrete_argv, stdin_bytes, fixture_root, timeout, launcher
        )
    except OSError as exc:
        returncode, stdout_bytes, stderr_bytes, err_reason = (
            None,
            b"",
            b"",
            f"CLI execution failed ({type(exc).__name__})",
        )

    if assertions:
        for row, actual in zip(assertions, observations):
            actual["after"] = _lookup(row, fixture_root)

    checks = {}
    items = []
    if returncode is not None:
        checks["exit_status"] = returncode
    if err_reason is None:
        checks["body_sha256"] = evidence.digest(stdout_bytes)

    sqlite_items, sqlite_unresolved = _sqlite_items(assertions, observations)

    if err_reason is not None:
        items.extend(sqlite_items)
        checks["items"] = items
        checks["reason"] = err_reason
        return "unresolved", checks, True, {}

    if "exit_status" in step:
        expected_exit = step["exit_status"]
        items.append({
            "field": "exit_status",
            "expected": expected_exit,
            "observed": returncode,
            "match": returncode == expected_exit,
        })

    need_stdout_text = ("stdout_equals" in step) or ("stdout_contains" in step)
    need_stderr_text = ("stderr_equals" in step) or ("stderr_contains" in step)
    need_stdout_json = bool(step["_capture"])

    stdout_text = None
    if need_stdout_text:
        try:
            stdout_text = stdout_bytes.decode("utf-8")
        except UnicodeDecodeError:
            items.extend(sqlite_items)
            checks["items"] = items
            checks["reason"] = "CLI stdout was not valid UTF-8 text"
            return "unresolved", checks, True, {}

    stderr_text = None
    if need_stderr_text:
        try:
            stderr_text = stderr_bytes.decode("utf-8")
        except UnicodeDecodeError:
            items.extend(sqlite_items)
            checks["items"] = items
            checks["reason"] = "CLI stderr was not valid UTF-8 text"
            return "unresolved", checks, True, {}

    document = None
    if need_stdout_json:
        try:
            document = evidence.parse(stdout_bytes)
        except (ValueError, RecursionError):
            items.extend(sqlite_items)
            checks["items"] = items
            checks["reason"] = "CLI stdout did not contain valid JSON"
            return "unresolved", checks, True, {}

    if "stdout_equals" in step:
        expected_out = step["stdout_equals"]
        items.append({
            "field": "stdout",
            "expected": expected_out,
            "observed": stdout_text if len(stdout_text) <= 8192 else stdout_text[:8192],
            "match": stdout_text == expected_out,
        })
    if "stdout_contains" in step:
        needle = step["stdout_contains"]
        matched = needle in stdout_text
        item = {"field": "stdout", "expected": needle, "match": matched}
        if not matched:
            item["reason"] = "expected stdout substring absent"
        items.append(item)

    if "stderr_equals" in step:
        expected_err = step["stderr_equals"]
        items.append({
            "field": "stderr",
            "expected": expected_err,
            "observed": stderr_text if len(stderr_text) <= 8192 else stderr_text[:8192],
            "match": stderr_text == expected_err,
        })
    if "stderr_contains" in step:
        needle = step["stderr_contains"]
        matched = needle in stderr_text
        item = {"field": "stderr", "expected": needle, "match": matched}
        if not matched:
            item["reason"] = "expected stderr substring absent"
        items.append(item)

    for rel, expected_digest in step["_file_digests"].items():
        file_path = evidence.confine_path(fixture_root, rel, must_exist=False)
        if not file_path.exists() or not file_path.is_file():
            items.append({
                "field": "file_digest",
                "expected": expected_digest,
                "observed": None,
                "match": False,
                "reason": f"file missing in fixture root: {rel}",
            })
        else:
            actual_digest = evidence.digest(evidence._read_regular_nofollow(file_path))
            items.append({
                "field": "file_digest",
                "expected": expected_digest,
                "observed": actual_digest,
                "match": actual_digest == expected_digest,
                "reason": rel,
            })

    items.extend(sqlite_items)

    new_captures = {}
    capture_error = None
    for var, cap_spec in step["_capture"].items():
        pointer = cap_spec["json"]
        regex_pat = cap_spec.get("regex")
        try:
            raw_val = _select(document, pointer)
        except (KeyError, IndexError, ValueError):
            capture_error = f"capture {var!r} failed: JSON pointer {pointer!r} absent"
            items.append({
                "field": "stdout",
                "pointer": pointer,
                "match": False,
                "reason": capture_error,
            })
            continue
        val, err = _extract_capture_value(raw_val, regex_pat, var, f"JSON pointer {pointer!r}")
        if err is not None:
            capture_error = err
            items.append({
                "field": "stdout",
                "pointer": pointer,
                "observed": raw_val,
                "match": False,
                "reason": err,
            })
            continue
        new_captures[var] = val

    checks["items"] = items
    if sqlite_unresolved:
        checks["reason"] = "SQLite observation unresolved"
        return "unresolved", checks, True, new_captures
    if capture_error is not None:
        checks["reason"] = capture_error
        return "fail", checks, True, new_captures
    outcome_tag = "pass" if all(item["match"] for item in items) else "fail"
    return outcome_tag, checks, True, new_captures


def _execute_step(step, target, fixture_root, captures, cli_binary, launcher):
    if step["_kind"] == "http":
        return _execute_http_step(step, target, fixture_root, captures)
    return _execute_cli_step(step, fixture_root, captures, cli_binary, launcher)


def begin_attempt(work, binding):
    """Enforce and write the durable write-ahead replay-attempt.json lock before execution."""
    if binding is None or "run_id" not in binding:
        raise ValueError("replay WAL requires a valid run binding")
    work_root = evidence.check_work_dir(work)
    attempt = work_root / "replay-attempt.json"
    if attempt.exists():
        raise ValueError("previous replay did not publish evidence; reset the fixture and use a new run directory")
    evidence.write_canonical(attempt, {"run_id": binding["run_id"]}, durable=True)
    return attempt


def collect(
    configured,
    target=None,
    base=Path.cwd(),
    binding=None,
    *,
    vectors=None,
    work=None,
    cli_binary=None,
    launcher=None,
    extra_unresolved=(),
):
    """Execute normalized journeys and vectors, returning unsealed v2 replay evidence rows."""
    journeys = configured if configured is not None else {}
    vector_map = vectors if vectors is not None else {}

    fixture_path = Path(base)
    if fixture_path.is_symlink():
        raise ValueError("fixture root cannot be a symlink")
    fixture_root = fixture_path.resolve(strict=True)
    if not fixture_root.is_dir():
        raise ValueError("fixture root must be a directory")

    needs_http = any(
        step["_kind"] == "http"
        for steps in journeys.values()
        for step in steps
    ) or any(step["_kind"] == "http" for step in vector_map.values())
    if needs_http and target is None:
        raise ValueError("HTTP replay step requires a target origin")

    validated_extra_unresolved = [list(row) for row in extra_unresolved]
    for row in validated_extra_unresolved:
        evidence._validate_unresolved_entry(row)

    if work is not None:
        begin_attempt(work, binding)

    facts = []
    uncertain = None
    has_unresolved = bool(validated_extra_unresolved)

    for name, steps in journeys.items():
        captures = {}
        journey_halted = False
        for idx, step in enumerate(steps):
            if uncertain is not None:
                has_unresolved = True
                facts.append({
                    "rel": RELATION,
                    "args": [
                        name,
                        idx,
                        step["_surface"],
                        "unresolved",
                        {"reason": f"request withheld after unresolved mutation in {uncertain}", "items": []},
                    ],
                })
                continue

            if journey_halted:
                has_unresolved = True
                facts.append({
                    "rel": RELATION,
                    "args": [
                        name,
                        idx,
                        step["_surface"],
                        "unresolved",
                        {"reason": f"step withheld after earlier unresolved step in journey {name}", "items": []},
                    ],
                })
                continue

            missing_vars = sorted(step["_required_captures"] - set(captures))
            if missing_vars:
                facts.append({
                    "rel": RELATION,
                    "args": [
                        name,
                        idx,
                        step["_surface"],
                        "fail",
                        {"reason": f"missing capture value for {missing_vars[0]!r}", "items": []},
                    ],
                })
                continue

            outcome_tag, checks, attempted, new_captures = _execute_step(
                step, target, fixture_root, captures, cli_binary, launcher
            )
            captures.update(new_captures)
            facts.append({
                "rel": RELATION,
                "args": [name, idx, step["_surface"], outcome_tag, checks],
            })

            is_mutating = (step["_kind"] == "cli") or (step["method"] not in SAFE_METHODS)
            if outcome_tag == "unresolved":
                has_unresolved = True
                if attempted and is_mutating:
                    uncertain = f"replay journey {name} step {idx}"
                else:
                    journey_halted = True

    for vid, step in vector_map.items():
        if uncertain is not None:
            has_unresolved = True
            facts.append({
                "rel": VECTOR_RELATION,
                "args": [
                    vid,
                    step["_surface"],
                    "unresolved",
                    {"reason": f"request withheld after unresolved mutation in {uncertain}", "items": []},
                ],
            })
            continue

        outcome_tag, checks, attempted, _ = _execute_step(
            step, target, fixture_root, {}, cli_binary, launcher
        )
        facts.append({
            "rel": VECTOR_RELATION,
            "args": [vid, step["_surface"], outcome_tag, checks],
        })
        is_mutating = (step["_kind"] == "cli") or (step["method"] not in SAFE_METHODS)
        if outcome_tag == "unresolved":
            has_unresolved = True
            if attempted and is_mutating:
                uncertain = f"vector {vid}"

    closed = (
        [{"rel": RELATION, "scope_args": [binding["run_id"], binding["policy_sha256"]], "predicate": PREDICATE}]
        if binding is not None and not has_unresolved
        else []
    )
    return {
        "artifact_sha256": None,
        "facts": facts,
        "closed": closed,
        "unresolved": validated_extra_unresolved,
    }

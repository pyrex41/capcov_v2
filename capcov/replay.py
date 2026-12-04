"""Replay configured HTTP requests and compare selected JSON response fields."""

from contextlib import closing, suppress
from http.client import HTTPConnection, HTTPSConnection, HTTPException
from pathlib import Path
import math
import re
import socket
import sqlite3
from threading import Timer
from time import monotonic
from urllib.parse import quote

from . import evidence
from .http import WIRE_PATH_SAFE, surface

MAX_BODY = 1024 * 1024
HTTP_TIMEOUT = 10
SAFE_METHODS = {"GET", "HEAD", "OPTIONS", "TRACE"}
IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z_0-9]*")
PHASES = ("before", "after")
ISSUER = evidence.producer_identity("replay", "http-sqlite", Path(__file__).read_bytes())
RELATION = "replay_case"
PREDICATE = "http-replay/v1"


def _identifier(name):
    if not isinstance(name, str) or not IDENTIFIER.fullmatch(name):
        raise ValueError("SQLite table and column names must be SQL identifiers")
    return f'"{name}"'


def _scalar(value):
    return (type(value) in (str, bool) or type(value) is int and -(2**63) <= value < 2**63
            or type(value) is float and math.isfinite(value))


def _sqlite_assertions(case, name):
    assertions = case.get("sqlite", [])
    if not isinstance(assertions, list):
        raise ValueError(f"SQLite assertions must be an array in replay case {name}")
    for row in assertions:
        if not isinstance(row, dict) or set(row) != {"database", "table", "key", "column", *PHASES}:
            raise ValueError(f"invalid SQLite assertion fields in replay case {name}")
        database = row["database"]
        if (not isinstance(database, str) or not Path(database).parts or Path(database).is_absolute()
                or ".." in Path(database).parts or any(char in database for char in "\r\n\0")):
            raise ValueError(f"SQLite database must be relative to the config in replay case {name}")
        _identifier(row["table"])
        _identifier(row["column"])
        if not isinstance(row["key"], dict) or not row["key"]:
            raise ValueError(f"SQLite assertion needs a nonempty key map in replay case {name}")
        for column, value in row["key"].items():
            _identifier(column)
            if not _scalar(value):
                raise ValueError(f"unsupported SQLite key value in replay case {name}")
        for phase in PHASES:
            expected = row[phase]
            if not isinstance(expected, dict) or len(expected) != 1 or not (
                ("value" in expected and _scalar(expected["value"]))
                or expected.get("null") is True or expected.get("absent") is True
            ):
                raise ValueError(f"invalid SQLite {phase} expectation in replay case {name}")


def cases(spec):
    configured = spec["cases"]
    if not isinstance(configured, dict) or not configured:
        raise ValueError("replay.cases must define at least one named case")
    normalized = {}
    for name, case in configured.items():
        _, path = surface(case["method"], case["path"])
        _sqlite_assertions(case, name)
        status = case["status"]
        if type(status) is not int or not 100 <= status <= 599:
            raise ValueError(f"invalid expected HTTP status for replay case {name}")
        assertions = case.get("json", {})
        if not isinstance(assertions, dict):
            raise ValueError(f"expected JSON pointer assertions in replay case {name}")
        for pointer in assertions:
            if not isinstance(pointer, str) or (
                pointer and (not pointer.startswith("/") or re.search(r"~(?![01])", pointer))
            ):
                raise ValueError(f"invalid JSON pointer in replay case {name}")
        try:
            evidence.canonical(assertions)
            if "request_json" in case:
                evidence.canonical(case["request_json"])
        except (ValueError, TypeError, RecursionError) as exc:
            raise ValueError(f"non-canonicalizable JSON in replay case {name}: {exc}") from exc
        normalized[name] = {**case, "path": path}
    return normalized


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


def _exchange(connection, case, body, headers):
    # surface() already validated the escapes and allowed ASCII path characters.
    path = quote(case["path"], safe=WIRE_PATH_SAFE)
    connection.request(case["method"], path, body=body, headers=headers)
    with closing(connection.getresponse()) as response:
        observed = {"status": response.status}
        needs_json = bool(case.get("json"))
        if not needs_json and not case.get("sqlite"):
            return observed, None
        if response.length is None or response.length <= MAX_BODY:
            raw = response.read(MAX_BODY + 1)
            # A bounded http.client read can return early without raising IncompleteRead.
            if response.length:
                return {**observed, "unresolved": "response ended before its declared Content-Length"}, None
            if len(raw) <= MAX_BODY:
                return observed, raw if needs_json else None
        limit = "JSON body limit" if needs_json else "body drain limit"
        return {**observed, "unresolved": f"response exceeded the {limit}"}, None


def _interrupt(stream):
    with suppress(OSError):
        stream.shutdown(socket.SHUT_RDWR)


def _request(target, case):
    scheme, host, port = target
    connect = HTTPSConnection if scheme == "https" else HTTPConnection
    body = evidence.canonical(case["request_json"]) if "request_json" in case else None
    headers = {"Content-Type": "application/json"} if body is not None else {}
    deadline = monotonic() + HTTP_TIMEOUT
    try:
        with closing(connect(host, port, timeout=HTTP_TIMEOUT)) as connection:
            connection.connect()
            # A per-operation socket timeout cannot stop a trickling response.
            # Keep a separate handle so the deadline also covers Connection: close
            # responses and doesn't call SSL methods from another thread.
            stream = connection.sock
            with socket.fromfd(stream.fileno(), stream.family, stream.type, stream.proto) as interrupt:
                remaining = deadline - monotonic()
                if remaining <= 0:
                    raise TimeoutError
                timer = Timer(remaining, _interrupt, (interrupt,))
                timer.start()
                try:
                    result = _exchange(connection, case, body, headers)
                    if monotonic() >= deadline:
                        raise TimeoutError
                    return result
                finally:
                    timer.cancel()
                    timer.join()
    except (HTTPException, OSError) as exc:
        if monotonic() >= deadline:
            exc = TimeoutError()
        return {"unresolved": f"HTTP request failed ({type(exc).__name__})"}, None


def _response_checks(case, observed, raw):
    if raw is None:
        return observed
    observed["body_sha256"] = evidence.digest(raw)
    try:
        document = evidence.parse(raw)
    except (ValueError, RecursionError):
        return {**observed, "unresolved": "response did not contain valid JSON"}
    selected = {}
    for pointer in case["json"]:
        try:
            selected[pointer] = _select(document, pointer)
        except (KeyError, IndexError, ValueError):
            continue
    try:
        evidence.canonical(selected)
    except (ValueError, RecursionError):
        return {**observed, "unresolved": "selected response values are not canonicalizable JSON"}
    return {**observed, "json": selected}


def _lookup(assertion, base):
    base_root = Path(base).resolve(strict=True)
    rel = Path(assertion["database"])
    if rel.is_absolute() or ".." in rel.parts or not rel.parts:
        raise ValueError("SQLite database must stay inside the config directory")
    current = base_root
    for part in rel.parts:
        current = current / part
        if current.is_symlink():
            raise ValueError("SQLite database cannot be or traverse a symlink")
    database = (base_root / rel).resolve()
    if not database.is_relative_to(base_root):
        raise ValueError("SQLite database cannot escape the config directory")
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


def _compare(expected, observed):
    if "value" in expected and type(expected["value"]) is bool:
        expected = {"value": int(expected["value"])}
    return evidence.canonical(expected) == evidence.canonical(observed)


def _collect_case(target, case, base):
    assertions = case.get("sqlite", [])
    if not assertions:
        return _response_checks(case, *_request(target, case)), True
    observations = [{
        "lookup": {name: assertion[name] for name in ("database", "table", "key", "column")},
        "before": _lookup(assertion, base),
    } for assertion in assertions]
    if not all(_compare(row["before"], actual["before"])
               for row, actual in zip(assertions, observations)):
        return {"unresolved": "request withheld because a SQLite precondition failed", "sqlite": observations}, False
    observed, raw = _request(target, case)
    for row, actual in zip(assertions, observations):
        actual["after"] = _lookup(row, base)
    return {**_response_checks(case, observed, raw), "sqlite": observations}, True


def _case_unresolved(actual):
    if "unresolved" in actual:
        return True
    return any(
        "unresolved" in row.get(phase, {})
        for row in actual.get("sqlite", [])
        for phase in PHASES
    )


def collect(configured, target, base=Path.cwd(), binding=None):
    observed = {}
    uncertain = None
    for name, case in configured.items():
        if uncertain is not None:
            observed[name] = {"unresolved": f"request withheld after unresolved mutation in replay case {uncertain}"}
            continue
        actual, attempted = _collect_case(target, case, base)
        observed[name] = actual
        if attempted and case["method"] not in SAFE_METHODS and _case_unresolved(actual):
            uncertain = name
    has_unresolved = any(_case_unresolved(actual) for actual in observed.values())
    closed = (
        [{"rel": RELATION, "scope_args": [binding["run_id"], binding["policy_sha256"]], "predicate": PREDICATE}]
        if binding is not None and not has_unresolved else []
    )
    return {
        "artifact_sha256": None,
        "facts": [{"rel": RELATION, "args": [name, actual]} for name, actual in observed.items()],
        "closed": closed,
        "unresolved": [],
    }


def judge(configured, envelope):
    if envelope is None:
        return {"verdict": "unresolved", "reason": "no HTTP replay evidence published"}
    observed = {}
    for row in envelope["facts"]:
        if row["rel"] != RELATION:
            raise ValueError(f"unexpected replay fact relation: {row['rel']}")
        name, actual = row["args"]
        if name in observed:
            raise ValueError(f"duplicate {RELATION} fact: {name}")
        observed[name] = actual
    missing = [name for name in configured if name not in observed]
    if missing:
        raise ValueError(f"replay evidence missing configured cases: {', '.join(missing)}")
    findings = []
    for name, case in configured.items():
        actual = observed[name]
        checks = []
        if "status" in actual:
            checks.append({
                "field": "status", "expected": case["status"], "observed": actual["status"],
                "match": actual["status"] == case["status"],
            })
        if "json" in actual:
            for pointer, expected in case["json"].items():
                check = {"field": "json", "pointer": pointer, "expected": expected}
                if pointer in actual["json"]:
                    value = actual["json"][pointer]
                    check.update(observed=value, match=evidence.canonical(value) == evidence.canonical(expected))
                else:
                    check.update(reason="JSON pointer absent", match=False)
                checks.append(check)
        sqlite_unresolved = False
        assertions = [] if "unresolved" in actual and "sqlite" not in actual else case.get("sqlite", [])
        for assertion, row in zip(assertions, actual.get("sqlite", []), strict=True):
            for phase in PHASES:
                if phase not in row:
                    continue
                expected, observed = assertion[phase], row[phase]
                sqlite_unresolved |= "unresolved" in observed
                checks.append({
                    "field": "sqlite", "phase": phase, "lookup": row["lookup"],
                    "expected": expected, "observed": observed, "match": _compare(expected, observed),
                })
        finding = {"case": name, "method": case["method"], "path": case["path"], "checks": checks}
        if "body_sha256" in actual:
            finding["body_sha256"] = actual["body_sha256"]
        if "unresolved" in actual:
            finding.update(verdict="unresolved", reason=actual["unresolved"])
        elif sqlite_unresolved:
            finding.update(verdict="unresolved", reason="SQLite observation unresolved")
        else:
            finding["verdict"] = "pass" if all(check["match"] for check in checks) else "fail"
        findings.append(finding)
    return {
        "verdict": "pass" if envelope["closed"] and all(row["verdict"] == "pass" for row in findings) else "fail",
        "findings": findings,
    }

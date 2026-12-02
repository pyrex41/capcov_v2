"""Replay configured HTTP requests and compare selected JSON response fields."""

from http.client import HTTPConnection, HTTPSConnection, HTTPException
from pathlib import Path
import math
import re
import sqlite3

from . import evidence
from .http import surface

MAX_BODY = 1024 * 1024
IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z_0-9]*")
PHASES = ("before", "after")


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
                or any(char in database for char in "\r\n\0")):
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
    for name, case in configured.items():
        surface(case["method"], case["path"])
        _sqlite_assertions(case, name)
        status = case["status"]
        if type(status) is not int or not 100 <= status <= 599:
            raise ValueError(f"invalid expected HTTP status for replay case {name}")
        assertions = case.get("json", {})
        if not isinstance(assertions, dict):
            raise ValueError(f"expected JSON pointer assertions in replay case {name}")
        if "request_json" in case:
            evidence.canonical(case["request_json"])
        for pointer in assertions:
            if pointer and (not pointer.startswith("/") or re.search(r"~(?![01])", pointer)):
                raise ValueError(f"invalid JSON pointer in replay case {name}")
    return configured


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


def _request(target, case):
    scheme, host, port = target
    connect = HTTPSConnection if scheme == "https" else HTTPConnection
    connection = connect(host, port, timeout=10)
    body = evidence.canonical(case["request_json"]) if "request_json" in case else None
    headers = {"Content-Type": "application/json"} if body is not None else {}
    try:
        connection.request(case["method"], case["path"], body=body, headers=headers)
        response = connection.getresponse()
        observed = {"status": response.status}
        if case.get("json"):
            return observed, response.read(MAX_BODY + 1)
        if case.get("sqlite"):
            # Finish reading the response before collecting post-state.
            while response.read(65536):
                pass
        return observed, None
    except (HTTPException, OSError) as exc:
        return {"unresolved": f"HTTP request failed ({type(exc).__name__})"}, None
    finally:
        connection.close()


def _response_checks(case, observed, raw):
    if raw is None:
        return observed
    if len(raw) > MAX_BODY:
        return {**observed, "unresolved": "response exceeded the JSON body limit"}
    observed["body_sha256"] = evidence.digest(raw)
    try:
        document = evidence.parse(raw)
    except ValueError:
        return {**observed, "unresolved": "response did not contain valid JSON"}
    selected = {}
    for pointer in case["json"]:
        try:
            selected[pointer] = _select(document, pointer)
        except (KeyError, IndexError, ValueError):
            continue
    return {**observed, "json": selected}


def _lookup(assertion, base):
    database = base / assertion["database"]
    table = _identifier(assertion["table"])
    column = _identifier(assertion["column"])
    key = assertion["key"]
    filters = " AND ".join(f"row.{_identifier(name)} = ?" for name in key)
    query = f"SELECT row.{column} FROM main.{table} AS row WHERE {filters} LIMIT 2"
    try:
        conn = sqlite3.connect(database.resolve().as_uri() + "?mode=ro", uri=True)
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
        return _response_checks(case, *_request(target, case))
    observations = [{
        "lookup": {name: assertion[name] for name in ("database", "table", "key", "column")},
        "before": _lookup(assertion, base),
    } for assertion in assertions]
    if not all(_compare(row["before"], actual["before"])
               for row, actual in zip(assertions, observations)):
        return {"unresolved": "request withheld because a SQLite precondition failed", "sqlite": observations}
    observed, raw = _request(target, case)
    for row, actual in zip(assertions, observations):
        actual["after"] = _lookup(row, base)
    return {**_response_checks(case, observed, raw), "sqlite": observations}


def collect(configured, target, base=Path.cwd()):
    return {"observed": {name: _collect_case(target, case, base) for name, case in configured.items()}}


def judge(configured, receipt):
    if receipt is None:
        return {"verdict": "unresolved", "reason": "no HTTP replay evidence published"}
    findings = []
    for name, case in configured.items():
        actual = receipt["observed"][name]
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
        for assertion, row in zip(case.get("sqlite", []), actual.get("sqlite", []), strict=True):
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
        "verdict": "pass" if all(row["verdict"] == "pass" for row in findings) else "fail",
        "findings": findings,
    }

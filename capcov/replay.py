"""Replay configured HTTP requests and compare selected JSON response fields."""

from http.client import HTTPConnection, HTTPSConnection, HTTPException
import re

from . import evidence
from .http import surface

MAX_BODY = 1024 * 1024


def cases(spec):
    configured = spec["cases"]
    if not isinstance(configured, dict) or not configured:
        raise ValueError("replay.cases must define at least one named case")
    for name, case in configured.items():
        surface(case["method"], case["path"])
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
        if not case.get("json"):
            return observed
        raw = response.read(MAX_BODY + 1)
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
    except (HTTPException, OSError) as exc:
        return {"unresolved": f"HTTP request failed ({type(exc).__name__})"}
    finally:
        connection.close()


def collect(configured, target):
    return {"observed": {name: _request(target, case) for name, case in configured.items()}}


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
        finding = {"case": name, "method": case["method"], "path": case["path"], "checks": checks}
        if "body_sha256" in actual:
            finding["body_sha256"] = actual["body_sha256"]
        if "unresolved" in actual:
            finding.update(verdict="unresolved", reason=actual["unresolved"])
        else:
            finding["verdict"] = "pass" if all(check["match"] for check in checks) else "fail"
        findings.append(finding)
    return {
        "verdict": "pass" if all(row["verdict"] == "pass" for row in findings) else "fail",
        "findings": findings,
    }

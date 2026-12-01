"""Collect fresh JUnit outcomes from a configured test command."""

from collections import defaultdict
import os
from pathlib import Path
import subprocess
import tempfile
from xml.etree import ElementTree

from . import evidence


def collect(spec, directory):
    command = spec["command"]
    if not isinstance(command, list) or not command or any(
        not isinstance(arg, str) or not arg for arg in command
    ):
        raise ValueError("outcomes.command must contain a program and optional arguments")
    with tempfile.TemporaryDirectory() as temporary:
        report = Path(temporary) / "junit.xml"
        run = subprocess.run(
            command, cwd=directory, env={**os.environ, "CAPCOV_JUNIT": str(report)},
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120,
        )
        if not report.is_file():
            raise ValueError("test command produced no JUnit evidence")
        raw = report.read_bytes()
    try:
        tree = ElementTree.fromstring(raw)
    except ElementTree.ParseError as exc:
        raise ValueError("invalid JUnit evidence") from exc
    if tree.tag not in {"testsuite", "testsuites"}:
        raise ValueError("expected a JUnit testsuite or testsuites document")
    observed = defaultdict(list)
    for case in tree.iter("testcase"):
        name = case.get("name")
        if not name:
            raise ValueError("JUnit test case has no name")
        classname = case.get("classname")
        identifier = f"{classname}::{name}" if classname else name
        status = next(
            (tag for tag in ("error", "failure", "skipped") if case.find(tag) is not None),
            "passed",
        )
        observed[identifier].append(status)
    return {
        "artifact_sha256": evidence.digest(raw),
        "exit_status": run.returncode,
        "observed": dict(observed),
    }


def judge(spec, receipt):
    if receipt is None:
        return {"verdict": "unresolved", "reason": "no test outcome evidence published"}
    findings = []
    for outcome, cases in sorted(spec["required"].items()):
        checks = []
        for case in cases:
            observed = receipt["observed"].get(case, [])
            status = observed[0] if len(observed) == 1 else ("ambiguous" if observed else "missing")
            checks.append({"test": case, "status": status})
        findings.append({
            "outcome": outcome, "tests": checks,
            "verdict": "pass" if all(row["status"] == "passed" for row in checks) else "fail",
        })
    passed = receipt["exit_status"] == 0 and all(row["verdict"] == "pass" for row in findings)
    return {
        "verdict": "pass" if passed else "fail", "findings": findings,
        "exit_status": receipt["exit_status"], "artifact_sha256": receipt["artifact_sha256"],
    }

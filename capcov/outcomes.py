"""Collect fresh JUnit outcomes from a configured test command."""

from collections import defaultdict
import os
from pathlib import Path
import tempfile
from xml.etree import ElementTree

from . import commands, evidence

ISSUER = evidence.producer_identity("outcomes", "junit-xml", Path(__file__).read_bytes())
RELATION = "test_observations"
PREDICATE = "junit-outcomes/v1"


def _local_name(tag):
    return tag.rsplit("}", 1)[-1]


def collect(spec, directory, binding=None):
    command = spec["command"]
    if not isinstance(command, list) or not command or any(
        not isinstance(arg, str) or not arg for arg in command
    ):
        raise ValueError("outcomes.command must contain a program and optional arguments")
    with tempfile.TemporaryDirectory() as temporary:
        report = Path(temporary) / "junit.xml"
        exit_status = commands.run(
            command, cwd=directory, env={**os.environ, "CAPCOV_JUNIT": str(report)},
        )
        if not report.is_file():
            raise ValueError("test command produced no JUnit evidence")
        raw = report.read_bytes()
    try:
        tree = ElementTree.fromstring(raw)
    except ElementTree.ParseError as exc:
        raise ValueError("invalid JUnit evidence") from exc
    if _local_name(tree.tag) not in {"testsuite", "testsuites"}:
        raise ValueError("expected a JUnit testsuite or testsuites document")
    observed = defaultdict(list)
    for case in tree.iter():
        if _local_name(case.tag) != "testcase":
            continue
        name = case.get("name")
        if not name:
            raise ValueError("JUnit test case has no name")
        classname = case.get("classname")
        identifier = f"{classname}::{name}" if classname else name
        child_tags = {_local_name(child.tag) for child in case}
        status = next(
            (tag for tag in ("error", "failure", "skipped") if tag in child_tags),
            "passed",
        )
        observed[identifier].append(status)
    facts = [
        {"rel": "command_exit", "args": [exit_status]},
        *[
            {"rel": RELATION, "args": [identifier, statuses]}
            for identifier, statuses in observed.items()
        ],
    ]
    closed = (
        [{"rel": RELATION, "scope_args": [binding["run_id"], binding["policy_sha256"]], "predicate": PREDICATE}]
        if binding is not None else []
    )
    return {
        "artifact_sha256": evidence.digest(raw),
        "facts": facts,
        "closed": closed,
        "unresolved": [],
    }


def judge(spec, envelope):
    if envelope is None:
        return {"verdict": "unresolved", "reason": "no test outcome evidence published"}
    exit_status = None
    observed = {}
    for row in envelope["facts"]:
        if row["rel"] == "command_exit":
            if exit_status is not None:
                raise ValueError("duplicate command_exit fact")
            exit_status, = row["args"]
        elif row["rel"] == RELATION:
            identifier, statuses = row["args"]
            if identifier in observed:
                raise ValueError(f"duplicate {RELATION} fact: {identifier}")
            observed[identifier] = statuses
        else:
            raise ValueError(f"unexpected outcomes fact relation: {row['rel']}")
    if exit_status is None:
        raise ValueError("outcomes evidence missing command_exit")
    findings = []
    for outcome, cases in sorted(spec["required"].items()):
        checks = []
        for case in cases:
            case_observed = observed.get(case, [])
            status = case_observed[0] if len(case_observed) == 1 else ("ambiguous" if case_observed else "missing")
            checks.append({"test": case, "status": status})
        findings.append({
            "outcome": outcome, "tests": checks,
            "verdict": "pass" if all(row["status"] == "passed" for row in checks) else "fail",
        })
    passed = bool(envelope["closed"]) and exit_status == 0 and all(row["verdict"] == "pass" for row in findings)
    return {
        "verdict": "pass" if passed else "fail", "findings": findings,
        "exit_status": exit_status, "artifact_sha256": envelope["artifact_sha256"],
    }

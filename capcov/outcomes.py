"""Collect fresh JUnit outcomes from a configured test command."""

from collections import defaultdict
from pathlib import Path
import tempfile
from xml.etree import ElementTree

from . import commands, evidence

ISSUER = evidence.producer_identity("outcomes", "junit-xml", Path(__file__).read_bytes())
RELATION = "test_observation"
PREDICATE = "junit-outcomes/v2"


def _local_name(tag):
    return tag.rsplit("}", 1)[-1]


def required_policy(config):
    outcome_spec = config.get("outcomes")
    if outcome_spec is None:
        return None
    if not isinstance(outcome_spec, dict) or "command" not in outcome_spec or "required" not in outcome_spec:
        raise ValueError("[outcomes] requires 'command' and 'required'")
    required = outcome_spec["required"]
    if (
        not isinstance(required, dict)
        or not required
        or any(
            not isinstance(name, str)
            or not name
            or not isinstance(cases, list)
            or not cases
            or any(not isinstance(c, str) or not c for c in cases)
            for name, cases in required.items()
        )
    ):
        raise ValueError("outcomes.required must map outcome names to nonempty test lists")
    return [[name, cases] for name, cases in sorted(required.items())]


def collect(spec, directory, binding=None, *, launcher=None):
    command = spec["command"]
    if not isinstance(command, list) or not command or any(
        not isinstance(arg, str) or not arg for arg in command
    ):
        raise ValueError("outcomes.command must contain a program and optional arguments")
    with tempfile.TemporaryDirectory() as temporary:
        report = Path(temporary) / "junit.xml"
        argv, env = commands.target_invocation(command, launcher, "outcomes", {"CAPCOV_JUNIT": str(report)})
        exit_status = commands.run(argv, cwd=directory, env=env)
        try:
            raw = evidence._read_regular_nofollow(report)
        except FileNotFoundError as exc:
            raise ValueError("test command produced no JUnit evidence") from exc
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
        if not name or any(c in name for c in "\r\n\0"):
            raise ValueError("JUnit test case has invalid or missing name")
        classname = case.get("classname")
        if classname and any(c in classname for c in "\r\n\0"):
            raise ValueError("JUnit test case has invalid classname")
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
            for identifier, statuses in sorted(observed.items())
        ],
    ]
    closed = (
        [{"rel": RELATION, "scope_args": [binding["run_id"], binding["policy_sha256"]], "predicate": PREDICATE}]
        if binding is not None else []
    )
    evidence.validate_rows("outcomes", facts, closed, [])
    return {
        "artifact_sha256": evidence.digest(raw),
        "facts": facts,
        "closed": closed,
        "unresolved": [],
    }

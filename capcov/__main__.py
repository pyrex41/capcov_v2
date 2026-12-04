"""CapCov's source-bound evidence pipeline."""

import argparse
import fcntl
import hmac
import os
from pathlib import Path
import secrets
import stat
import subprocess
import sys
import tempfile
import tomllib

from . import commands, contract, environment, evidence, outcomes, plugin, producers, replay, scip
from .http import normalize_ignore_pattern, origin, shape, surface
from .worker import Worker, WorkerFailure


def write(path, value, *, durable=False):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as output:
        temporary = Path(output.name)
        try:
            output.write(evidence.canonical(value) + b"\n")
            if durable:
                output.flush()
                os.fsync(output.fileno())
            output.close()
            temporary.replace(path)
            if durable:
                directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(directory)
                finally:
                    os.close(directory)
        finally:
            temporary.unlink(missing_ok=True)


def mac(key, ticket):
    return hmac.digest(key, b"capcov-run/v1\0" + evidence.canonical(ticket), "sha256").hex()


def local_key(path, create):
    flags = os.O_NOFOLLOW | os.O_NONBLOCK
    if create and not path.exists():
        with tempfile.NamedTemporaryFile(dir=path.parent) as output:
            output.write(secrets.token_bytes(32))
            output.flush()
            os.fsync(output.fileno())
            try:
                os.link(output.name, path)
            except FileExistsError:
                pass
    with os.fdopen(os.open(path, flags | os.O_RDONLY), "rb") as stream:
        entry = os.fstat(stream.fileno())
        if (not stat.S_ISREG(entry.st_mode) or entry.st_mode & 0o077
                or entry.st_uid != os.geteuid() or entry.st_size != 32):
            raise ValueError("run key must be a private 32-byte file owned by the current user")
        key = stream.read(33)
    if len(key) != 32:
        raise ValueError("invalid run key size")
    return key


def project(path):
    config_bytes = path.read_bytes()
    config = tomllib.loads(config_bytes.decode("utf-8"))
    adapters = config["adapters"]
    if "scip" in config and "static" in config.get("plugins", {}):
        raise ValueError("SCIP resolution requires built-in static discovery")
    if not adapters or any(adapter["name"] != "treesitter-routes" for adapter in adapters):
        raise ValueError("configure at least one treesitter-routes adapter")
    for adapter in adapters:
        if adapter["language"] != "go" or "candidate_query" in adapter:
            suffixes = adapter.get("suffixes")
            if not isinstance(suffixes, list) or not suffixes or any(
                not isinstance(suffix, str) or not suffix.startswith(".") for suffix in suffixes
            ):
                raise ValueError("a discovery profile requires nonempty source suffixes")
            if not adapter.get("candidate_query"):
                raise ValueError("a discovery profile requires a candidate query")
    root = path.parent / config["capcov"]["source"]
    patterns = sorted({pattern for adapter in adapters for pattern in adapter["globs"]})
    contract_spec = config.get("contract")
    openapi = contract.config(contract_spec["openapi"]) if contract_spec is not None else None
    if openapi is not None and config.get("exemptions"):
        raise ValueError("migrate two-way exemptions to contract.exemptions")
    recovery = list(environment.entries(config.get("environment", {})))
    required_files = {entry[field] for entry in recovery for field in ("file", "config")}
    if openapi is not None:
        required_files.add(openapi[0])
    source_id, files = evidence.snapshot(root, patterns, required_files)
    observe_spec = config["observe"]
    if "observe" in config.get("plugins", {}) and (
        "ignore_paths" in observe_spec or "ignore_statuses" in observe_spec
    ):
        raise ValueError("observe filters require built-in HAR observation")
    expected_origin = origin(observe_spec["origin"])
    ignore_paths = observe_spec.get("ignore_paths", [])
    if not isinstance(ignore_paths, list) or any(not isinstance(p, str) for p in ignore_paths):
        raise ValueError("observe.ignore_paths must be a list of path patterns starting with '/'")
    ignore_paths = [normalize_ignore_pattern(p) for p in ignore_paths]
    ignore_statuses = observe_spec.get("ignore_statuses", [])
    if not isinstance(ignore_statuses, list) or any(
        type(s) is not int or not 400 <= s <= 599
        for s in ignore_statuses
    ):
        raise ValueError("observe.ignore_statuses must be a list of 4xx/5xx HTTP status integers")
    return (config, evidence.digest(config_bytes), adapters, root, patterns, source_id, files,
            expected_origin, ignore_paths, ignore_statuses, openapi, recovery, sorted(required_files))


def capture(args, config, source_id):
    if args.capture:
        if args.har:
            raise ValueError("choose a capture command or a recorded HAR")
        with tempfile.TemporaryDirectory() as temp:
            har = Path(temp) / "run.har"
            try:
                status = commands.run(args.capture, env={**os.environ, "CAPCOV_HAR": str(har)})
            except subprocess.TimeoutExpired as exc:
                raise ValueError("capture command timed out") from exc
            if status:
                raise ValueError(f"capture command exited with status {status}")
            return har.read_bytes()
    if not args.har:
        raise ValueError("observe requires --har or --capture")
    data = args.har.read_bytes()
    if evidence.digest(data) != config["observe"].get("recorded_sha256"):
        raise ValueError("recorded HAR is outside the configured capture binding")
    if source_id != config["observe"].get("recorded_source_sha256"):
        raise ValueError("recorded HAR source snapshot mismatch")
    return data


def worker_evidence(envelope):
    facts = [[row["rel"], row["args"]] for row in envelope["facts"]]
    closed = [[row["rel"], row["scope_args"], row["predicate"]] for row in envelope["closed"]]
    return [envelope["producer"]["class"], facts, closed, envelope["unresolved"]]


def run(args):
    if args.command == "discover":
        args.work.mkdir(mode=0o700, parents=True, exist_ok=True)
    directory = args.work.stat()
    if directory.st_uid != os.geteuid() or directory.st_mode & 0o022:
        raise ValueError("work directory must be owned by the current user and protected from other writers")
    with (args.work / "lock").open("ab") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise ValueError("another CapCov command is using this work directory") from exc
        return run_locked(args)


def run_locked(args):
    (config, policy, adapters, root, patterns, source_id, files, expected_origin,
     ignore_paths, ignore_statuses, openapi, recovery, required_files) = project(args.config)
    work = args.work
    ticket_path = work / "run.json"

    def verify_inputs():
        evidence.verify_snapshot(root, patterns, source_id, required_files)
        if evidence.digest(args.config.read_bytes()) != policy:
            raise ValueError("policy changed during the request")

    specs = config.get("plugins", {})
    if set(specs) - {"static", "observe"}:
        raise ValueError("unsupported plugin role")
    profiled = len(adapters) != 1 or "candidate_query" in adapters[0]
    issuers = {
        "static": producers.PROFILE_STATIC if profiled else producers.STATIC,
        "observe": producers.OBSERVE,
    }
    for role, spec in specs.items():
        issuers[role] = plugin.identity(role, spec)
    contract_scope = [source_id, policy]
    if openapi is not None:
        issuers["contract"] = contract.ISSUER
    declaration = None
    if openapi is not None and args.command == "discover":
        facts, gaps = contract.inventory(files, *openapi)
        closed = [] if gaps else [{
            "rel": contract.RELATION, "scope_args": contract_scope, "predicate": contract.PREDICATE,
        }]
        evidence.validate_rows("contract", facts, closed, gaps)
        declaration = facts, closed, gaps
    key = local_key(work / "key", args.command == "discover")
    if args.command == "discover" and not ticket_path.exists():
        nonce = secrets.token_hex(32)
        binding = {
            "source_sha256": source_id, "source_patterns": patterns, "verification": "exact",
            "policy_sha256": policy, "run_id": evidence.digest(bytes.fromhex(nonce)), "nonce": nonce,
        }
        if required_files:
            binding["source_files"] = required_files
        write(ticket_path, {"binding": binding, "authentication": mac(key, binding)}, durable=True)
    ticket = evidence.parse(ticket_path.read_bytes())
    binding = ticket["binding"]
    if not hmac.compare_digest(ticket["authentication"], mac(key, binding)):
        raise ValueError("run authentication failed")
    if binding["source_sha256"] != source_id or binding["policy_sha256"] != policy:
        raise ValueError("source snapshot or policy mismatch, use a new run directory")
    static_scope = [source_id, policy] if profiled else [source_id]
    static_predicate = "route-profile-inventory/v1" if profiled else "go-query-inventory/v1"
    runtime_scope = [binding["run_id"], *expected_origin]
    if args.command in {"discover", "observe"}:
        role = "static" if args.command == "discover" else "observe"
        identity = issuers[role]
        destination = work / f"{role}.json"
        if role == "observe" and args.capture and destination.exists():
            raise ValueError("runtime evidence already published, use a new run directory")
        if role == "static":
            relation, scope, witness = "static_surface", static_scope, static_predicate
            complete, har = True, None
        else:
            relation, scope, witness = "runtime_surface", runtime_scope, "har-capture-inventory/v1"
            complete, har = config["observe"].get("complete") is True, capture(args, config, source_id)
        if role in specs:
            spec = specs[role]
            body = plugin.collect({**spec, "path": args.config.parent / spec["path"]},
                                  identity, binding, scope, files, har)
            facts, closed, blind = body["facts"], body["closed"], body["unresolved"]
        else:
            rows, blind = (producers.discover(files, adapters) if role == "static"
                           else producers.observe(
                               har, expected_origin,
                               ignore_paths=ignore_paths, ignore_statuses=ignore_statuses,
                           ))
            facts = [{"rel": relation, "args": row} for row in rows]
            closed = [{"rel": relation, "scope_args": scope, "predicate": witness}] if complete and not blind else []
        evidence.validate_rows(role, facts, closed, blind)
        if closed and (not complete or blind or closed != [
            {"rel": relation, "scope_args": scope, "predicate": witness}
        ]):
            raise ValueError("producer asserted unauthorized completeness")
        verify_inputs()
        envelope = evidence.seal(
            key, identity, binding, artifact_sha256=evidence.digest(har) if har is not None else None,
            facts=facts, closed=closed, unresolved=blind,
        )
        publications = [(destination, envelope)]
        if declaration is not None:
            declaration_facts, declaration_closed, gaps = declaration
            publications.append((work / "contract.json", evidence.seal(
                key, contract.ISSUER, binding, facts=declaration_facts,
                closed=declaration_closed, unresolved=gaps,
            )))
        for path, publication in publications:
            if path.exists() and path.read_bytes() != evidence.canonical(publication) + b"\n":
                raise ValueError("evidence already published with different bytes, use a new run directory")
        for path, publication in publications:
            if not path.exists():
                write(path, publication)
        return envelope, 0

    outcome_spec = config.get("outcomes")
    if outcome_spec is not None:
        required = outcome_spec["required"]
        if not isinstance(required, dict) or not required or any(
            not name or not isinstance(cases, list) or not cases
            or any(not isinstance(case, str) or not case for case in cases)
            for name, cases in required.items()
        ):
            raise ValueError("outcomes.required must map outcome names to nonempty test lists")
    checks = {}
    if outcome_spec is not None:
        checks["outcomes"] = (
            outcomes.ISSUER, outcomes.RELATION, outcomes.PREDICATE,
            outcomes.judge, outcome_spec,
            lambda: outcomes.collect(outcome_spec, args.config.resolve().parent, binding),
        )
    if "replay" in config:
        replay_cases = replay.cases(config["replay"])
        checks["replay"] = (
            replay.ISSUER, replay.RELATION, replay.PREDICATE,
            replay.judge, replay_cases,
            lambda: replay.collect(replay_cases, expected_origin, args.config.resolve().parent, binding),
        )
    if args.command in {"outcomes", "replay"}:
        name = args.command
        if name not in checks:
            raise ValueError(f"configure {name} before collecting evidence")
        issuer, relation, predicate, judge, spec, collect = checks[name]
        destination = work / f"{name}.json"
        if destination.exists():
            raise ValueError(f"{name} evidence already published, use a new run directory")
        attempt = work / "replay-attempt.json"
        if name == "replay" and attempt.exists():
            raise ValueError("previous replay did not publish evidence; reset the fixture and use a new run directory")
        verify_inputs()
        if name == "replay":
            write(attempt, {"run_id": binding["run_id"]}, durable=True)
        collected = collect()
        facts = collected["facts"]
        closed = collected["closed"]
        unresolved = collected["unresolved"]
        evidence.validate_rows(name, facts, closed, unresolved)
        expected_closed = [{
            "rel": relation,
            "scope_args": [binding["run_id"], binding["policy_sha256"]],
            "predicate": predicate,
        }]
        if closed and closed != expected_closed:
            raise ValueError("producer asserted unauthorized completeness")
        verify_inputs()
        envelope = evidence.seal(
            key, issuer, binding, artifact_sha256=collected["artifact_sha256"],
            facts=facts, closed=closed, unresolved=unresolved,
        )
        report = judge(spec, envelope)
        result = {**report, "binding": binding}
        evidence.canonical(result)
        write(destination, envelope, durable=name == "replay")
        return result, int(report["verdict"] != "pass")

    scip_spec = config.get("scip")
    scip_report = None
    handler_resolution = {}
    admitted = []
    evidence_used = {}
    for role, issuer in issuers.items():
        envelope = evidence.verify((work / f"{role}.json").read_bytes(), key, [issuer], binding)
        evidence.validate_rows(role, envelope["facts"], envelope["closed"], envelope["unresolved"])
        admitted.append(worker_evidence(envelope))
        evidence_used[role] = {
            "producer": envelope["producer"],
            "artifact_sha256": envelope["artifact_sha256"],
            "completeness_witnesses": envelope["closed"],
        }
        if not envelope["closed"]:
            evidence_used[role]["gap"] = "no scoped completeness witness"
        if role == "static" and scip_spec is not None:
            locations = {}
            producers.discover(files, adapters, locations)
            scip_report, handler_resolution = scip.resolve(
                scip_spec, args.config.parent, source_id, files, locations,
                [row["args"] for row in envelope["facts"]],
            )
    scip_result = None
    if scip_report is not None:
        gaps = [
            {"surface": f"{method} {path}", **row}
            for (method, path), rows in handler_resolution.items()
            for row in rows if "unresolved" in row
        ]
        scip_result = {**scip_report, "unresolved": gaps}
    env_report = None
    if recovery:
        env_report = environment.recover(recovery, files)
    aux_reports = {}
    for name, (issuer, relation, predicate, judge, spec, _) in checks.items():
        envelope = None
        destination = work / f"{name}.json"
        if destination.exists():
            envelope = evidence.verify(destination.read_bytes(), key, [issuer], binding)
            evidence.validate_rows(name, envelope["facts"], envelope["closed"], envelope["unresolved"])
            expected_closed = [{
                "rel": relation,
                "scope_args": [binding["run_id"], binding["policy_sha256"]],
                "predicate": predicate,
            }]
            if envelope["closed"] and envelope["closed"] != expected_closed:
                raise ValueError(f"{name} completeness witness scope mismatch")
        aux_reports[name] = judge(spec, envelope)
    targets = [surface(*row.split(" ", 1), template=True) for row in config.get("targets", [])]
    exemptions = [
        [surface(*row["surface"].split(" ", 1), template=True), row["cell"], row["reason"]]
        for row in config.get("exemptions", [])
    ]
    if len({(tuple(shape(target)), cell) for target, cell, _ in exemptions}) != len(exemptions):
        raise ValueError("duplicate exemption")
    for _, cell, reason in exemptions:
        if cell not in {"static_only", "runtime_only", "neither"} or not isinstance(reason, str) or not reason.strip():
            raise ValueError("exemptions require a gap cell and reason")
    if openapi is None:
        request = ["judge", 100_000, [static_scope, runtime_scope], *admitted, targets, exemptions]
    else:
        request = ["judge-parity", 100_000, [static_scope, runtime_scope, contract_scope],
                   *admitted, targets, contract.exemptions(config["contract"])]
    with Worker() as worker:
        verdict, findings, obsolete, blind = worker.request(request)
    if openapi is not None:
        findings = [contract.finding(row) for row in findings]
    else:
        findings = [
            {"surface": f"{method} {path}", "cell": cell, "static_support": static,
             "runtime_support": runtime, "static_complete": sc, "runtime_complete": rc,
             "exemption": exemption}
            for (method, path), cell, static, runtime, sc, rc, exemption in findings
        ]
    if args.command == "explain" and args.surface is not None:
        requested = shape(surface(*args.surface.split(" ", 1), template=True))
        findings = [
            finding for finding in findings
            if shape(finding["surface"].split(" ", 1)) == requested
        ]
    aux_passed = (
        (scip_result is None or not scip_result["unresolved"])
        and (env_report is None or env_report["verdict"] == "pass")
        and all(r["verdict"] == "pass" for r in aux_reports.values())
    )
    result = {
        "verdict": "pass" if verdict == "pass" and aux_passed else "fail",
        "binding": binding,
        "coverage_evidence": evidence_used,
        "findings": findings,
        "obsolete_exemptions": obsolete,
        "unresolved": blind,
    }
    if scip_result is not None:
        result["scip"] = scip_result
        for finding in result["findings"]:
            method, path = finding["surface"].split(" ", 1)
            if openapi is None:
                finding["handler_resolution"] = handler_resolution.get((method, path), [])
            else:
                finding["handler_resolution"] = [
                    row for spelling in sorted({tuple(row[0]) for row in finding["discovered"]["support"]})
                    for row in handler_resolution.get(spelling, [])
                ]
    if env_report is not None:
        result["environment"] = env_report
        for finding in findings:
            support = (finding["static_support"] if openapi is None else finding["discovered"]["support"])
            handlers = {(handler, file) for _, handler, file, _ in support}
            finding["environment"] = [
                row for row in env_report["findings"] if (row["caller"], row["file"]) in handlers
            ]
    result.update(aux_reports)
    if args.command == "explain" and args.surface is not None and not result["findings"]:
        raise ValueError("surface is outside the judgment universe")
    verify_inputs()
    return result, int(args.command == "gate" and result["verdict"] != "pass")


def main():
    parser = argparse.ArgumentParser(prog="capcov")
    parser.add_argument("--version", action="version", version="capcov 0.1.0")
    parser.add_argument("--config", type=Path, default=Path("capcov.toml"))
    parser.add_argument("--work", type=Path, default=Path(".capcov"))
    commands = parser.add_subparsers(dest="command", required=True)
    for command in ("discover", "check", "gate", "outcomes", "replay"):
        commands.add_parser(command)
    observe = commands.add_parser("observe")
    observe.add_argument("--har", type=Path)
    observe.add_argument("--capture", nargs=argparse.REMAINDER)
    commands.add_parser("explain").add_argument("surface", nargs="?")
    args = parser.parse_args()
    try:
        result, status = run(args)
        sys.stdout.buffer.write(evidence.canonical(result) + b"\n")
        return status
    except (OSError, ValueError, TypeError, KeyError, WorkerFailure, subprocess.SubprocessError) as exc:
        sys.stderr.buffer.write(evidence.canonical({"operational_failure": str(exc)}) + b"\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

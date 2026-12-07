"""CapCov v2 (capcov-evidence/v2) source-bound evidence pipeline and CLI."""

import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib

from . import (
    __version__,
    claims,
    commands,
    contract,
    environment,
    evidence,
    faults,
    features,
    flows,
    outcomes,
    plugin,
    porting,
    producers,
    replay,
    replay_plan,
    scip,
    surfaces,
)
from . import routes, worker as worker_module
from .worker import Worker, WorkerFailure



def _load_config(config_path):
    config_file = Path(config_path)
    evidence._check_not_symlink(config_file, "config file")
    evidence._check_not_symlink(config_file.parent, "policy root")
    config_bytes = evidence._read_regular_nofollow(config_file)
    policy_sha256 = evidence.digest(config_bytes)
    config = tomllib.loads(config_bytes.decode("utf-8"))
    if not isinstance(config, dict):
        raise ValueError("configuration root must be a TOML table")
    return config_file, config_bytes, policy_sha256, config


def _validate_adapters(config, *, has_static_plugin):
    adapters = config.get("adapters", [])
    if not isinstance(adapters, list):
        raise ValueError("adapters must be an array of tables")
    if not adapters and not has_static_plugin:
        raise ValueError("configure at least one [[adapters]] entry")
    for idx, adapter in enumerate(adapters):
        if not isinstance(adapter, dict):
            raise ValueError(f"adapters[{idx}] must be a table")
        lang = adapter.get("language")
        globs = adapter.get("globs")
        query = adapter.get("query")
        if not isinstance(lang, str) or not lang:
            raise ValueError(f"adapters[{idx}].language must be a nonempty string")
        if (
            not isinstance(globs, list)
            or not globs
            or any(not isinstance(g, str) or not g for g in globs)
        ):
            raise ValueError(f"adapters[{idx}].globs must be a nonempty list of glob strings")
        if not isinstance(query, str) or not query.strip():
            raise ValueError(f"adapters[{idx}].query must be a nonempty query string")
        surface_kind = adapter.get("surface_kind", "http")
        if surface_kind not in {"http", "cli", "rpc", "fn"}:
            raise ValueError(f"adapters[{idx}].surface_kind must be http, cli, rpc, or fn")
        if "fold" in adapter:
            if type(adapter["fold"]) is not bool:
                raise ValueError(f"adapters[{idx}].fold must be a boolean")
            if adapter["fold"] and (lang != "go" or surface_kind != "http" or "candidate_query" not in adapter):
                raise ValueError(f"adapters[{idx}].fold needs a go http adapter with a candidate_query")
        if "suffixes" in adapter:
            suffixes = adapter["suffixes"]
            if (
                not isinstance(suffixes, list)
                or not suffixes
                or any(not isinstance(s, str) or not s.startswith(".") for s in suffixes)
            ):
                raise ValueError(f"adapters[{idx}].suffixes must be nonempty strings starting with '.'")
    return adapters


def _validate_observe_spec(observe_spec, *, has_observe_plugin):
    if observe_spec is None:
        return None, [], []
    if not isinstance(observe_spec, dict):
        raise ValueError("[observe] must be a table")
    if has_observe_plugin and ("ignore_paths" in observe_spec or "ignore_statuses" in observe_spec):
        raise ValueError("observe filters require built-in HAR observation")
    expected_origin = surfaces.origin(observe_spec["origin"]) if "origin" in observe_spec else None
    ignore_paths = observe_spec.get("ignore_paths", [])
    if not isinstance(ignore_paths, list) or any(not isinstance(p, str) for p in ignore_paths):
        raise ValueError("observe.ignore_paths must be a list of path patterns starting with '/'")
    ignore_paths = [surfaces.normalize_ignore_pattern(p) for p in ignore_paths]
    ignore_statuses = observe_spec.get("ignore_statuses", [])
    if not isinstance(ignore_statuses, list) or any(
        type(s) is not int or not 400 <= s <= 599 for s in ignore_statuses
    ):
        raise ValueError("observe.ignore_statuses must be a list of 4xx/5xx HTTP status integers")
    return expected_origin, ignore_paths, ignore_statuses


def _validate_otlp_spec(otlp_spec, *, has_observe_plugin):
    if otlp_spec is None:
        return None
    if not isinstance(otlp_spec, dict):
        raise ValueError("[otlp] must be a table")
    if has_observe_plugin:
        raise ValueError("[otlp] requires built-in observation")
    unknown = set(otlp_spec) - {"service", "complete", "log", "ignore_paths", "ignore_statuses"}
    if unknown:
        raise ValueError(f"[otlp] contains unknown keys: {sorted(unknown)}")
    service = otlp_spec.get("service")
    if not isinstance(service, str) or not service or any(c.isspace() for c in service):
        raise ValueError("otlp.service must be a nonempty service.name without whitespace")
    if "complete" in otlp_spec and type(otlp_spec["complete"]) is not bool:
        raise ValueError("otlp.complete must be a boolean")
    if "log" in otlp_spec and (not isinstance(otlp_spec["log"], str) or not otlp_spec["log"]):
        raise ValueError("otlp.log must be a fixture-relative path")
    ignore_paths = otlp_spec.get("ignore_paths", [])
    if not isinstance(ignore_paths, list) or any(not isinstance(p, str) for p in ignore_paths):
        raise ValueError("otlp.ignore_paths must be a list of path patterns starting with '/'")
    ignore_statuses = otlp_spec.get("ignore_statuses", [])
    if not isinstance(ignore_statuses, list) or any(
        type(s) is not int or not 400 <= s <= 599 for s in ignore_statuses
    ):
        raise ValueError("otlp.ignore_statuses must be a list of 4xx/5xx HTTP status integers")
    return {
        "service": service,
        "complete": otlp_spec.get("complete", False),
        "log": otlp_spec.get("log"),
        "ignore_paths": [surfaces.normalize_ignore_pattern(p) for p in ignore_paths],
        "ignore_statuses": ignore_statuses,
    }


def _project(config_path, *, target_dir=None, fixture_root=None, profile=None):
    config_file, _, policy_sha256, config = _load_config(config_path)

    capcov_cfg = config.get("capcov", {})
    if not isinstance(capcov_cfg, dict):
        raise ValueError("[capcov] must be a table")
    source_setting = capcov_cfg.get("source", ".")
    if not isinstance(source_setting, str) or not source_setting:
        raise ValueError("capcov.source must be a nonempty relative path string")

    policy_root, target_root, resolved_fixture_root = evidence.resolve_roots(
        config_path=config_file,
        target_dir=target_dir,
        fixture_root=fixture_root,
        source_setting=source_setting,
    )

    launcher = commands.execution_launcher(config)
    plugin_specs = config.get("plugins", {})
    if not isinstance(plugin_specs, dict):
        raise ValueError("[plugins] must be a table")
    unknown_plugins = set(plugin_specs) - set(evidence.ROLES)
    if unknown_plugins:
        raise ValueError(f"unsupported plugin role(s): {sorted(unknown_plugins)}")

    if "scip" in config and "static" in plugin_specs:
        raise ValueError("SCIP resolution requires built-in static discovery")

    adapters = _validate_adapters(config, has_static_plugin=("static" in plugin_specs))

    patterns = sorted({pattern for adapter in adapters for pattern in adapter["globs"]})
    if not patterns and "source_patterns" in capcov_cfg:
        raw_patterns = capcov_cfg["source_patterns"]
        if (
            not isinstance(raw_patterns, list)
            or not raw_patterns
            or any(not isinstance(p, str) or not p for p in raw_patterns)
        ):
            raise ValueError("capcov.source_patterns must be a nonempty list of globs")
        patterns = sorted(set(raw_patterns))

    contract_spec = config.get("contract")
    openapi = None
    openspec = None
    if contract_spec is not None:
        if not isinstance(contract_spec, dict):
            raise ValueError("[contract] must be a table")
        if "openapi" in contract_spec:
            openapi = contract.config(contract_spec["openapi"])
        if "openspec" in contract_spec:
            openspec = contract.openspec_config(contract_spec["openspec"])
            patterns = sorted({*patterns, *openspec[1]})
        if (openapi is not None or openspec is not None) and config.get("exemptions"):
            raise ValueError("migrate two-way exemptions to contract.exemptions")
        if openapi is None and openspec is None and "contract" not in plugin_specs:
            raise ValueError("configure contract.openapi, contract.openspec, or plugins.contract")

    recovery = list(environment.entries(config.get("environment", {})))
    required_files = {entry[field] for entry in recovery for field in ("file", "config")}
    if openapi is not None:
        required_files.add(openapi[0])

    source_id, files = evidence.snapshot(target_root, patterns, required_files)

    observe_spec = config.get("observe")
    expected_origin, ignore_paths, ignore_statuses = _validate_observe_spec(
        observe_spec, has_observe_plugin=("observe" in plugin_specs)
    )

    otlp_spec = _validate_otlp_spec(config.get("otlp"), has_observe_plugin=("observe" in plugin_specs))
    worker_limits = worker_module.limits(config.get("worker"))
    routes_spec = routes.validate_spec(config.get("routes"))
    if routes_spec is not None and "static" in plugin_specs:
        raise ValueError("[routes] requires built-in static discovery")

    # Validate FODA profile early if [features] is configured or --profile is given
    validated_foda = features.validate_profile(config.get("features"), profile=profile)

    return {
        "config": config,
        "worker": worker_limits,
        "routes": routes_spec,
        "config_file": config_file,
        "policy_root": policy_root,
        "target_root": target_root,
        "fixture_root": resolved_fixture_root,
        "policy_sha256": policy_sha256,
        "adapters": adapters,
        "patterns": patterns,
        "source_id": source_id,
        "files": files,
        "expected_origin": expected_origin,
        "ignore_paths": ignore_paths,
        "ignore_statuses": ignore_statuses,
        "otlp": otlp_spec,
        "openapi": openapi,
        "openspec": openspec,
        "recovery": recovery,
        "required_files": sorted(required_files),
        "plugin_specs": plugin_specs,
        "launcher": launcher,
        "validated_foda": validated_foda,
    }


def _build_issuers(plugin_specs, *, has_openapi, has_openspec):
    issuers = {
        "static": [producers.STATIC],
        "observe": [
            producers.OBSERVE,
            producers.OBSERVE_HAR,
            producers.OBSERVE_CLI,
            producers.OBSERVE_RPC,
            producers.OBSERVE_BRANCH,
            producers.OBSERVE_OTLP,
        ],
        "outcomes": [outcomes.ISSUER],
        "replay": [replay.ISSUER],
        "faults": [faults.ISSUER],
    }
    if has_openapi and not has_openspec:
        issuers["contract"] = [contract.ISSUER]
    elif has_openspec and not has_openapi:
        issuers["contract"] = [contract.OPENSPEC_ISSUER]
    else:
        issuers["contract"] = [contract.ISSUER, contract.OPENSPEC_ISSUER]

    for role, spec in plugin_specs.items():
        issuers[role] = [plugin.identity(role, spec)]
    return issuers


def _resolve_cli_binary(config, *, target_root, work_root, for_discover, launcher=None):
    cli_spec = config.get("cli")
    if not isinstance(cli_spec, dict):
        return None, None
    if "build" in cli_spec:
        if for_discover:
            return commands.build_runtime(
                cli_spec, target_root=target_root, stage_dir=work_root / "cli", launcher=launcher,
            )
        staged = work_root / "cli" / "service"
        if staged.exists():
            return staged, evidence.digest(commands._read_regular_file_bytes(staged))
        return None, None
    if "binary" in cli_spec:
        rel = cli_spec["binary"]
        if rel == "{runtime}":
            rt_bin = work_root / "runtime" / "service"
            if rt_bin.exists():
                return rt_bin, evidence.digest(commands._read_regular_file_bytes(rt_bin))
            return None, None
        path = evidence.confine_path(target_root, rel, must_exist=True)
        return path, evidence.digest(evidence._read_regular_nofollow(path))
    if "binary_sha256" in cli_spec:
        sha = cli_spec["binary_sha256"]
        if not isinstance(sha, str) or not evidence.DIGEST.fullmatch(sha):
            raise ValueError("cli.binary_sha256 must be a 64-hex SHA-256 digest")
        return None, sha
    return None, None


def _collect_har_bytes(args, config, source_id, *, origin_url, launcher):
    if args.capture:
        if args.har:
            raise ValueError("choose a capture command or a recorded HAR")
        with tempfile.TemporaryDirectory() as temp:
            har_path = Path(temp) / "run.har"
            env = {"CAPCOV_HAR": str(har_path)}
            if origin_url is not None:
                env["BASE_URL"] = origin_url
                env["CAPCOV_ORIGIN"] = origin_url
            command, env = commands.target_invocation(args.capture, launcher, "capture", env)
            try:
                status = commands.run(command, env=env)
            except subprocess.TimeoutExpired as exc:
                raise ValueError("capture command timed out") from exc
            if status:
                raise ValueError(f"capture command exited with status {status}")
            try:
                return evidence._read_regular_nofollow(har_path)
            except FileNotFoundError as exc:
                raise ValueError("capture command did not produce CAPCOV_HAR") from exc
    if args.har:
        if "observe" not in config:
            raise ValueError("configure [observe] before using --har")
        data = evidence._read_regular_nofollow(args.har)
        if evidence.digest(data) != config["observe"].get("recorded_sha256"):
            raise ValueError("recorded HAR is outside the configured capture binding")
        if source_id != config["observe"].get("recorded_source_sha256"):
            raise ValueError("recorded HAR source snapshot mismatch")
        return data
    return None


def _run_discover(proj, work_root, key, *, static_only=False):
    config = proj["config"]
    policy_root = proj["policy_root"]
    target_root = proj["target_root"]
    policy_sha = proj["policy_sha256"]
    source_id = proj["source_id"]
    files = proj["files"]
    adapters = proj["adapters"]
    plugin_specs = proj["plugin_specs"]

    rt_sha = cli_sha = None
    if not static_only and "runtime" in config:
        _, rt_sha = commands.build_runtime(
            config["runtime"],
            target_root=target_root,
            stage_dir=work_root / "runtime",
            launcher=proj["launcher"],
        )
    if not static_only:
        _, cli_sha = _resolve_cli_binary(
            config, target_root=target_root, work_root=work_root, for_discover=True, launcher=proj["launcher"],
        )

    foda_profile = proj["validated_foda"]["profile"] if proj["validated_foda"] is not None else None

    ticket_path = work_root / "run.json"
    if not ticket_path.exists():
        binding = evidence.issue_run_ticket(
            work_root,
            key,
            source_sha256=source_id,
            policy_sha256=policy_sha,
            source_patterns=proj["patterns"],
            source_files=proj["required_files"] or None,
            binary_sha256=cli_sha,
            runtime_binary_sha256=rt_sha,
            profile=foda_profile,
        )["binding"]
    else:
        binding = evidence.verify_run_ticket(
            work_root,
            key,
            expected_source_sha256=source_id,
            expected_policy_sha256=policy_sha,
        )
        if rt_sha is not None and binding.get("runtime_binary_sha256") != rt_sha:
            raise ValueError("runtime binary digest changed, use a new run directory")
        if cli_sha is not None and binding.get("binary_sha256") != cli_sha:
            raise ValueError("CLI binary digest changed, use a new run directory")

    issuers = _build_issuers(
        plugin_specs,
        has_openapi=(proj["openapi"] is not None),
        has_openspec=(proj["openspec"] is not None),
    )

    static_scope = [source_id, policy_sha]
    static_issuer = issuers["static"][0]
    if "static" in plugin_specs:
        body = plugin.collect(
            plugin_specs["static"],
            static_issuer,
            binding,
            static_scope,
            files,
            policy_root=policy_root,
        )
        static_facts, static_closed, static_blind = body["facts"], body["closed"], body["unresolved"]
    else:
        env_facts, env_unresolved = environment.collect(proj["recovery"], files)
        resolved_sites = {(r["args"][3], r["args"][4]) for r in env_facts if r["rel"] == "call_edge"}
        scip_spec = config.get("scip")
        locations = {} if scip_spec is not None else None
        static_cfg = config.get("static", {})
        if not isinstance(static_cfg, dict):
            raise ValueError("[static] must be a table")
        disc_facts, disc_blind = producers.discover(
            files,
            adapters,
            locations=locations,
            mounts=config.get("mounts", ()),
            branch_queries=static_cfg.get("branch_queries", ()),
            call_queries=static_cfg.get("call_queries", ()),
            store_profiles=config.get("store_profiles", ()),
            use_scip=(scip_spec is not None),
            resolved_sites=resolved_sites,
        )
        if proj["routes"] is not None:
            disc_facts, disc_blind = routes.apply(
                routes.load(proj["routes"], policy_root, source_id), disc_facts, disc_blind,
                use_scip=(scip_spec is not None),
            )
        if scip_spec is not None:
            _, scip_facts, scip_gaps, relations_sha = scip.resolve(
                scip_spec,
                target_root,
                source_id,
                files,
                locations,
                disc_facts,
                ast_calls=env_facts,
            )
            static_facts = scip_facts
            static_blind = evidence._ordered([*disc_blind, *env_unresolved, *scip_gaps])
            static_closed = (
                [
                    {"rel": "static_surface", "scope_args": static_scope, "predicate": "static-inventory/v2"},
                    {"rel": "call_edge", "scope_args": [source_id, relations_sha], "predicate": "scip-graph/v2"},
                ]
                if not static_blind
                else []
            )
        else:
            static_facts = evidence._ordered([*disc_facts, *env_facts])
            static_blind = evidence._ordered([*disc_blind, *env_unresolved])
            static_closed = (
                [{"rel": "static_surface", "scope_args": static_scope, "predicate": "static-inventory/v2"}]
                if not static_blind
                else []
            )

    evidence.validate_rows("static", static_facts, static_closed, static_blind)
    static_envelope = evidence.seal(
        key,
        static_issuer,
        binding,
        artifact_sha256=None,
        facts=static_facts,
        closed=static_closed,
        unresolved=static_blind,
    )
    publications = [(work_root / "static.json", static_envelope)]

    if "contract" in config:
        contract_scope = [source_id, policy_sha]
        contract_issuer = issuers["contract"][0]
        if "contract" in plugin_specs:
            body = plugin.collect(
                plugin_specs["contract"],
                contract_issuer,
                binding,
                contract_scope,
                files,
                policy_root=policy_root,
            )
            c_facts, c_closed, c_blind = body["facts"], body["closed"], body["unresolved"]
        else:
            c_facts = []
            c_closed = []
            c_blind = []
            if proj["openapi"] is not None:
                oa_rows, oa_gaps = contract.inventory(files, *proj["openapi"])
                c_facts.extend(oa_rows)
                c_blind.extend(oa_gaps)
                if not oa_gaps:
                    c_closed.append({
                        "rel": contract.RELATION,
                        "scope_args": contract_scope,
                        "predicate": contract.PREDICATE,
                    })
            if proj["openspec"] is not None:
                os_rows, os_gaps = contract.openspec_inventory(files, proj["openspec"])
                c_facts.extend(os_rows)
                c_blind.extend(os_gaps)
                if not os_gaps:
                    c_closed.append({
                        "rel": contract.RELATION,
                        "scope_args": contract_scope,
                        "predicate": contract.OPENSPEC_PREDICATE,
                    })
            if c_blind:
                c_closed = []
        evidence.validate_rows("contract", c_facts, c_closed, c_blind)
        publications.append((
            work_root / "contract.json",
            evidence.seal(
                key,
                contract_issuer,
                binding,
                artifact_sha256=None,
                facts=c_facts,
                closed=c_closed,
                unresolved=c_blind,
            ),
        ))

    evidence.verify_snapshot(target_root, proj["patterns"], source_id, proj["required_files"])
    if evidence.digest(evidence._read_regular_nofollow(proj["config_file"])) != policy_sha:
        raise ValueError("policy changed during the request")

    for path, publication in publications:
        if path.exists() and evidence._read_regular_nofollow(path) != evidence.canonical(publication) + b"\n":
            raise ValueError("evidence already published with different bytes, use a new run directory")
    for path, publication in publications:
        if not path.exists():
            evidence.write_canonical(path, publication, durable=True)

    return static_envelope, 0


def _run_observe(args, proj, work_root, key):
    config = proj["config"]
    policy_root = proj["policy_root"]
    target_root = proj["target_root"]
    fixture_root = proj["fixture_root"]
    policy_sha = proj["policy_sha256"]
    source_id = proj["source_id"]
    plugin_specs = proj["plugin_specs"]

    binding = evidence.verify_run_ticket(
        work_root, key, expected_source_sha256=source_id, expected_policy_sha256=policy_sha
    )
    run_id = binding["run_id"]
    destination = work_root / "observe.json"
    if (args.capture or args.serve) and destination.exists():
        raise ValueError("runtime evidence already published, use a new run directory")

    cli_spec = config.get("cli", {})
    rpc_spec = config.get("rpc", {})
    observe_spec = config.get("observe", {}) or {}

    def _collect_modalities(active_origin, serve_meta):
        all_facts = []
        all_closed = []
        all_blind = []
        artifacts = []

        har_bytes = _collect_har_bytes(
            args,
            config,
            source_id,
            origin_url=f"{active_origin[0]}://{active_origin[1]}:{active_origin[2]}" if active_origin else None,
            launcher=proj["launcher"],
        )

        cli_bytes = None
        if args.cli is not None:
            cli_bytes = evidence._read_regular_nofollow(args.cli)
        elif isinstance(cli_spec, dict) and isinstance(cli_spec.get("transcript"), str):
            cli_path = evidence.confine_path(fixture_root, cli_spec["transcript"], must_exist=True)
            cli_bytes = evidence._read_regular_nofollow(cli_path)

        rpc_bytes = None
        if args.rpc is not None:
            rpc_bytes = evidence._read_regular_nofollow(args.rpc)
        elif isinstance(rpc_spec, dict) and isinstance(rpc_spec.get("log"), str):
            rpc_path = evidence.confine_path(fixture_root, rpc_spec["log"], must_exist=True)
            rpc_bytes = evidence._read_regular_nofollow(rpc_path)

        branch_bytes = None
        if args.branch_trace is not None:
            branch_bytes = evidence._read_regular_nofollow(args.branch_trace)
        elif isinstance(observe_spec.get("branch_trace"), str) and observe_spec["branch_trace"]:
            bt_rel = observe_spec["branch_trace"]
            bt_cand = fixture_root / bt_rel
            bt_root = fixture_root if bt_cand.exists() else policy_root
            bt_path = evidence.confine_path(bt_root, bt_rel, must_exist=True)
            branch_bytes = evidence._read_regular_nofollow(bt_path)

        otlp_bytes = None
        otlp_spec = proj["otlp"]
        if args.otlp is not None:
            if otlp_spec is None:
                raise ValueError("configure [otlp] before using --otlp")
            otlp_bytes = evidence._read_regular_nofollow(args.otlp)
        elif otlp_spec is not None and otlp_spec["log"] is not None:
            otlp_path = evidence.confine_path(fixture_root, otlp_spec["log"], must_exist=True)
            otlp_bytes = evidence._read_regular_nofollow(otlp_path)

        if "observe" in plugin_specs:
            p_spec = plugin_specs["observe"]
            p_issuer = plugin.identity("observe", p_spec)
            if har_bytes is not None:
                if active_origin is None:
                    raise ValueError("HAR observation requires [observe].origin or --serve")
                p_scope = [run_id, *active_origin]
                art_key, art_bytes = "har", har_bytes
                artifacts.append(("har", har_bytes))
            elif cli_bytes is not None:
                cli_sha = binding.get("binary_sha256") or binding.get("runtime_binary_sha256") or ("0" * 64)
                p_scope = [run_id, cli_sha]
                art_key, art_bytes = "transcript", cli_bytes
                artifacts.append(("cli", cli_bytes))
            elif rpc_bytes is not None:
                auth = rpc_spec.get("authority")
                if not auth:
                    raise ValueError("RPC observation requires [rpc].authority")
                p_scope = [run_id, auth]
                art_key, art_bytes = "rpc_log", rpc_bytes
                artifacts.append(("rpc", rpc_bytes))
            else:
                raise ValueError("observe requires --har, --capture, --cli, --rpc, or --otlp")
            body = plugin.collect(
                p_spec,
                p_issuer,
                binding,
                p_scope,
                proj["files"],
                artifact_key=art_key,
                artifact_bytes=art_bytes,
                policy_root=policy_root,
            )
            all_facts.extend(body["facts"])
            all_closed.extend(body["closed"])
            all_blind.extend(body["unresolved"])
            issuer_used = p_issuer
        else:
            issuer_used = producers.OBSERVE
            if har_bytes is not None:
                if active_origin is None:
                    raise ValueError("HAR observation requires [observe].origin or --serve")
                artifacts.append(("har", har_bytes))
                h_facts, h_blind = producers.observe_har(
                    har_bytes,
                    active_origin,
                    ignore_paths=proj["ignore_paths"],
                    ignore_statuses=proj["ignore_statuses"],
                )
                all_facts.extend(h_facts)
                all_blind.extend(h_blind)
                if observe_spec.get("complete") is True and not h_blind:
                    all_closed.append({
                        "rel": "runtime_surface",
                        "scope_args": [run_id, *active_origin],
                        "predicate": "har-capture/v2",
                    })
            if cli_bytes is not None:
                artifacts.append(("cli", cli_bytes))
                cli_sha = binding.get("binary_sha256") or binding.get("runtime_binary_sha256") or ("0" * 64)
                c_facts, c_blind = producers.observe_cli(
                    cli_bytes,
                    cli_sha,
                    ignore_exits=cli_spec.get("ignore_exits", ()),
                    subcommand_prefixes=cli_spec.get("subcommand_prefixes", ()),
                )
                all_facts.extend(c_facts)
                all_blind.extend(c_blind)
                if cli_spec.get("complete", True) is True and not c_blind:
                    all_closed.append({
                        "rel": "runtime_surface",
                        "scope_args": [run_id, cli_sha],
                        "predicate": "cli-transcript/v2",
                    })
            if rpc_bytes is not None:
                auth = rpc_spec.get("authority")
                if not isinstance(auth, str) or not auth:
                    raise ValueError("RPC observation requires [rpc].authority")
                artifacts.append(("rpc", rpc_bytes))
                r_facts, r_blind = producers.observe_rpc(
                    rpc_bytes,
                    auth,
                    ignore_statuses=rpc_spec.get("ignore_statuses", ()),
                )
                all_facts.extend(r_facts)
                all_blind.extend(r_blind)
                if rpc_spec.get("complete", True) is True and not r_blind:
                    all_closed.append({
                        "rel": "runtime_surface",
                        "scope_args": [run_id, auth],
                        "predicate": "rpc-capture/v2",
                    })
            if branch_bytes is not None:
                artifacts.append(("branch_trace", branch_bytes))
                b_facts, b_blind = producers.observe_branch_trace(branch_bytes)
                all_facts.extend(b_facts)
                all_blind.extend(b_blind)
                if not b_blind:
                    all_closed.append(producers.branch_trace_witness(binding))
            if otlp_bytes is not None:
                artifacts.append(("otlp", otlp_bytes))
                o_facts, o_blind = producers.observe_otlp(
                    otlp_bytes,
                    otlp_spec["service"],
                    ignore_paths=otlp_spec["ignore_paths"],
                    ignore_statuses=otlp_spec["ignore_statuses"],
                )
                all_facts.extend(o_facts)
                all_blind.extend(o_blind)
                if otlp_spec["complete"] and not o_blind:
                    all_closed.append(producers.otlp_witness(run_id, otlp_spec["service"]))

        if not artifacts:
            raise ValueError("observe requires --har, --capture, --cli, --rpc, or --otlp")
        if all_blind:
            all_closed = []

        if len(artifacts) == 1:
            artifact_sha256 = evidence.digest(artifacts[0][1])
        else:
            manifest = [[label, evidence.digest(raw)] for label, raw in sorted(artifacts)]
            artifact_sha256 = evidence.digest(evidence.canonical(manifest))

        return issuer_used, artifact_sha256, all_facts, all_closed, all_blind, serve_meta

    if args.serve:
        if "runtime" not in config:
            raise ValueError("observe --serve requires [runtime] configuration")
        if not args.capture:
            raise ValueError("observe --serve requires --capture <command>")
        expected_rt_sha = binding.get("runtime_binary_sha256")
        if not expected_rt_sha:
            raise ValueError("discover must build or bind [runtime] before observe --serve")
        rt_bin = work_root / "runtime" / "service"
        with commands.ManagedService(
            config["runtime"],
            target_root=target_root,
            fixture_root=fixture_root,
            binary_path=rt_bin,
            expected_binary_sha256=expected_rt_sha,
            launcher=proj["launcher"],
        ) as (scheme, host, port, _, bin_sha):
            issuer_used, artifact_sha256, facts, closed, blind, serve_meta = _collect_modalities(
                (scheme, host, port), (bin_sha, [scheme, host, port])
            )
    else:
        issuer_used, artifact_sha256, facts, closed, blind, serve_meta = _collect_modalities(
            proj["expected_origin"], None
        )

    evidence.validate_rows("observe", facts, closed, blind)
    evidence.verify_snapshot(target_root, proj["patterns"], source_id, proj["required_files"])
    if evidence.digest(evidence._read_regular_nofollow(proj["config_file"])) != policy_sha:
        raise ValueError("policy changed during the request")

    if serve_meta is not None:
        bin_sha, origin_tuple = serve_meta
        evidence.seal_runtime_observe(
            work_root,
            key,
            binding,
            binary_sha256=bin_sha,
            origin_tuple=origin_tuple,
        )

    envelope = evidence.seal(
        key,
        issuer_used,
        binding,
        artifact_sha256=artifact_sha256,
        facts=facts,
        closed=closed,
        unresolved=blind,
    )
    if destination.exists():
        if evidence._read_regular_nofollow(destination) != evidence.canonical(envelope) + b"\n":
            raise ValueError("evidence already published with different bytes, use a new run directory")
    else:
        evidence.write_canonical(destination, envelope, durable=True)
    return envelope, 0


def _run_outcomes(proj, work_root, key):
    config = proj["config"]
    policy_root = proj["policy_root"]
    target_root = proj["target_root"]
    policy_sha = proj["policy_sha256"]
    source_id = proj["source_id"]
    plugin_specs = proj["plugin_specs"]

    outcomes_req = outcomes.required_policy(config)
    if outcomes_req is None:
        raise ValueError("configure [outcomes] before collecting outcomes evidence")

    binding = evidence.verify_run_ticket(
        work_root, key, expected_source_sha256=source_id, expected_policy_sha256=policy_sha
    )
    destination = work_root / "outcomes.json"
    if destination.exists():
        raise ValueError("outcomes evidence already published, use a new run directory")

    scope = [binding["run_id"], binding["policy_sha256"]]
    if "outcomes" in plugin_specs:
        p_spec = plugin_specs["outcomes"]
        issuer = plugin.identity("outcomes", p_spec)
        body = plugin.collect(
            p_spec,
            issuer,
            binding,
            scope,
            proj["files"],
            policy_root=policy_root,
        )
        artifact_sha256 = evidence.digest(evidence.canonical(body))
        facts, closed, unresolved = body["facts"], body["closed"], body["unresolved"]
    else:
        issuer = outcomes.ISSUER
        launcher = proj["launcher"]
        collected = outcomes.collect(
            config["outcomes"], target_root if launcher else policy_root, binding, launcher=launcher,
        )
        artifact_sha256 = collected["artifact_sha256"]
        facts, closed, unresolved = collected["facts"], collected["closed"], collected["unresolved"]

    evidence.validate_rows("outcomes", facts, closed, unresolved)
    evidence.verify_snapshot(target_root, proj["patterns"], source_id, proj["required_files"])
    if evidence.digest(evidence._read_regular_nofollow(proj["config_file"])) != policy_sha:
        raise ValueError("policy changed during the request")

    envelope = evidence.seal(
        key,
        issuer,
        binding,
        artifact_sha256=artifact_sha256,
        facts=facts,
        closed=closed,
        unresolved=unresolved,
    )
    with Worker(frame_bytes=proj["worker"]["frame_bytes"]) as worker:
        report = worker.judge_role(
            proj["worker"]["budget"],
            "outcomes",
            scope,
            evidence.worker_envelope(envelope),
            outcomes_req,
            timeout=proj["worker"]["timeout_seconds"],
        )
    evidence.write_canonical(destination, envelope, durable=True)
    result = {**report, "binding": binding}
    return result, int(report["verdict"] != "pass")


def _execute_replay(proj, work_root, key, *, use_serve, include_configured=True):
    config = proj["config"]
    policy_root = proj["policy_root"]
    target_root = proj["target_root"]
    fixture_root = proj["fixture_root"]
    policy_sha = proj["policy_sha256"]
    source_id = proj["source_id"]
    plugin_specs = proj["plugin_specs"]

    binding = evidence.verify_run_ticket(
        work_root, key, expected_source_sha256=source_id, expected_policy_sha256=policy_sha
    )
    destination = work_root / "replay.json"
    if destination.exists():
        raise ValueError("replay evidence already published, use a new run directory")

    journeys, vectors, extra_unresolved = flows.replay_plan(config, include_configured=include_configured)
    if not journeys and not vectors and not extra_unresolved:
        raise ValueError("configure [replay], [vectors], or [flows] before collecting replay evidence")

    cli_bin, _ = _resolve_cli_binary(config, target_root=target_root, work_root=work_root, for_discover=False)
    if cli_bin is None and (work_root / "runtime" / "service").exists():
        cli_bin = work_root / "runtime" / "service"

    scope = [binding["run_id"], binding["policy_sha256"]]
    if "replay" in plugin_specs:
        p_spec = plugin_specs["replay"]
        issuer = plugin.identity("replay", p_spec)
        replay.begin_attempt(work_root, binding)
        body = plugin.collect(
            p_spec,
            issuer,
            binding,
            scope,
            proj["files"],
            policy_root=policy_root,
        )
        facts, closed, unresolved = body["facts"], body["closed"], body["unresolved"]
    else:
        issuer = replay.ISSUER
        if use_serve:
            if "runtime" not in config:
                raise ValueError("replay --serve requires [runtime] configuration")
            expected_rt_sha = binding.get("runtime_binary_sha256")
            if not expected_rt_sha:
                raise ValueError("discover must build or bind [runtime] before replay --serve")
            rt_bin = work_root / "runtime" / "service"
            with commands.ManagedService(
                config["runtime"],
                target_root=target_root,
                fixture_root=fixture_root,
                binary_path=rt_bin,
                expected_binary_sha256=expected_rt_sha,
                launcher=proj["launcher"],
            ) as (scheme, host, port, _, _):
                collected = replay.collect(
                    journeys,
                    target=(scheme, host, port),
                    base=fixture_root,
                    binding=binding,
                    vectors=vectors,
                    work=work_root,
                    cli_binary=cli_bin,
                    launcher=proj["launcher"],
                    extra_unresolved=extra_unresolved,
                )
        else:
            collected = replay.collect(
                journeys,
                target=proj["expected_origin"],
                base=fixture_root,
                binding=binding,
                vectors=vectors,
                work=work_root,
                cli_binary=cli_bin,
                launcher=proj["launcher"],
                extra_unresolved=extra_unresolved,
            )
        facts, closed, unresolved = collected["facts"], collected["closed"], collected["unresolved"]

    evidence.validate_rows("replay", facts, closed, unresolved)
    evidence.verify_snapshot(target_root, proj["patterns"], source_id, proj["required_files"])
    if evidence.digest(evidence._read_regular_nofollow(proj["config_file"])) != policy_sha:
        raise ValueError("policy changed during the request")

    envelope = evidence.seal(
        key,
        issuer,
        binding,
        artifact_sha256=None,
        facts=facts,
        closed=closed,
        unresolved=unresolved,
    )
    configured_replay = replay.configured_policy(journeys, vectors)
    with Worker(frame_bytes=proj["worker"]["frame_bytes"]) as worker:
        report = worker.judge_role(
            proj["worker"]["budget"],
            "replay",
            scope,
            evidence.worker_envelope(envelope),
            configured_replay,
            timeout=proj["worker"]["timeout_seconds"],
        )
    evidence.write_canonical(destination, envelope, durable=True)
    result = {**report, "binding": binding}
    return result, int(report["verdict"] != "pass")


def _run_faults(args, proj, work_root, key):
    config = proj["config"]
    policy_root = proj["policy_root"]
    target_root = proj["target_root"]
    fixture_root = proj["fixture_root"]
    policy_sha = proj["policy_sha256"]
    source_id = proj["source_id"]
    plugin_specs = proj["plugin_specs"]

    if "faults" not in config:
        raise ValueError("configure [faults] before running faults qualification")

    binding = evidence.verify_run_ticket(
        work_root, key, expected_source_sha256=source_id, expected_policy_sha256=policy_sha
    )
    destination = work_root / "faults.json"
    if destination.exists():
        raise ValueError("faults evidence already published, use a new run directory")

    scope = [binding["run_id"], binding["policy_sha256"]]
    if "faults" in plugin_specs:
        p_spec = plugin_specs["faults"]
        issuer = plugin.identity("faults", p_spec)
        body = plugin.collect(
            p_spec,
            issuer,
            binding,
            scope,
            proj["files"],
            policy_root=policy_root,
        )
        facts, closed, unresolved = body["facts"], body["closed"], body["unresolved"]
    else:
        issuer = faults.ISSUER
        if args.serve:
            if "runtime" not in config:
                raise ValueError("faults --serve requires [runtime] configuration")
            expected_rt_sha = binding.get("runtime_binary_sha256")
            if not expected_rt_sha:
                raise ValueError("discover must build or bind [runtime] before faults --serve")
            rt_bin = work_root / "runtime" / "service"
            with commands.ManagedService(
                config["runtime"],
                target_root=target_root,
                fixture_root=fixture_root,
                binary_path=rt_bin,
                expected_binary_sha256=expected_rt_sha,
                launcher=proj["launcher"],
            ) as (scheme, host, port, _, _):
                collected = faults.collect(config["faults"], (scheme, host, port), fixture_root, binding)
        else:
            if proj["expected_origin"] is None:
                raise ValueError("faults requires --serve or [observe].origin")
            collected = faults.collect(config["faults"], proj["expected_origin"], fixture_root, binding)
        facts, closed, unresolved = collected["facts"], collected["closed"], collected["unresolved"]

    evidence.validate_rows("faults", facts, closed, unresolved)
    evidence.verify_snapshot(target_root, proj["patterns"], source_id, proj["required_files"])
    if evidence.digest(evidence._read_regular_nofollow(proj["config_file"])) != policy_sha:
        raise ValueError("policy changed during the request")

    envelope = evidence.seal(
        key,
        issuer,
        binding,
        artifact_sha256=None,
        facts=facts,
        closed=closed,
        unresolved=unresolved,
    )
    fault_policy = faults.policy(config["faults"])
    with Worker(frame_bytes=proj["worker"]["frame_bytes"]) as worker:
        report = worker.judge_role(
            proj["worker"]["budget"],
            "faults",
            scope,
            evidence.worker_envelope(envelope),
            fault_policy,
            timeout=proj["worker"]["timeout_seconds"],
        )
    evidence.write_canonical(destination, envelope, durable=True)
    result = {**report, "binding": binding}
    return result, int(report["verdict"] != "pass")


def _parse_explain_query(target_arg, affected_by):
    if affected_by is not None:
        if target_arg is not None:
            raise ValueError("explain accepts either TARGET or --affected-by, not both")
        if not isinstance(affected_by, str) or not affected_by or any(c in affected_by for c in "\r\n\0"):
            raise ValueError("invalid --affected-by argument")
        return ["affected-by", affected_by]
    if target_arg is None:
        return None
    for prefix in ("journey", "vector", "outcome", "claim", "fault"):
        tag = f"{prefix}:"
        if target_arg.startswith(tag):
            ident = target_arg[len(tag):]
            if not ident or any(c in ident for c in "\r\n\0"):
                raise ValueError(f"invalid {prefix} identifier")
            return [prefix, ident]
    parsed = surfaces.parse_surface(target_arg, template=True)
    return ["surface", parsed]


def _redact_surface(surface, inventory):
    if surface[0] == "branch":
        return ["branch", _redact_surface(surface[1], inventory), surface[2]]
    tag, name, detail = surface
    if tag not in {"http", "cli"}:
        return surface

    wildcard = "{param}" if tag == "http" else "<param>"
    parts = detail.split("/") if tag == "http" else detail
    matches = []
    for known in inventory:
        if known[:2] != [tag, name]:
            continue
        pattern = known[2].split("/") if tag == "http" else known[2]
        if len(pattern) == len(parts) and all(
            p == value or (p == wildcard and value)
            for p, value in zip(pattern, parts)
        ):
            matches.append(pattern)
    if matches:
        # Any matching template can mark a position as sensitive.
        masked = [wildcard if wildcard in column else column[0] for column in zip(*matches)]
        return [tag, name, "/".join(masked) if tag == "http" else masked]
    if tag == "http":
        return [tag, name, "/" + wildcard]
    return [tag, ["[REDACTED]"], []]


def _redact_report(report, envelopes):
    """Project holdout diagnostics onto classifications and inventory surface shapes."""
    inventory = [
        surfaces.shape(row["args"][0])
        for role, relation in (("static", "static_surface"), ("contract", "declared_surface"))
        if envelopes[role] is not None
        for row in envelopes[role]["facts"]
        if row["rel"] == relation
    ]

    def project(row, *fields):
        return {field: row[field] for field in fields if field in row}

    def finding(row, *fields):
        out = project(row, "verdict", "failure_kind", *fields)
        if "surface_tuple" in row:
            surface = row["surface_tuple"]
            shape = _redact_surface(surface, inventory) if surface is not None else None
            out["surface_tuple"] = shape
            out["surface"] = surfaces.format_surface(shape) if shape is not None else None
        return out

    def replay_case(row, *fields):
        out = finding(row, *fields)
        checks = row.get("checks")
        out["checks"] = None if checks is None else {
            "items": [project(item, "field", "match", "phase") for item in checks.get("items", [])]
        }
        return out

    out = project(report, "verdict", "completeness")
    out["findings"] = [
        finding(row, "cell", "statuses", "static_complete", "runtime_complete", "declared_complete")
        for row in report["findings"]
    ]
    for section, fields in (
        ("branches", ("branch_id", "kind", "status")),
        ("graph", ("rule", "reachability_closed")),
        ("claims", ("claim_id", "tier", "waived")),
    ):
        out[section] = [finding(row, *fields) for row in report[section]]

    for section, rows, identity in (
        ("outcomes", "groups", "name"),
        ("faults", "schedules", "schedule_id"),
    ):
        group = report[section]
        out[section] = None if group is None else {
            **project(group, "verdict", "complete"),
            rows: [finding(row, identity) for row in group[rows]],
        }

    replay_report = report["replay"]
    out["replay"] = None if replay_report is None else {
        **project(replay_report, "verdict", "complete"),
        "journeys": [
            {
                **finding(row, "journey"),
                "steps": [replay_case(step, "step", "outcome_tag") for step in row["steps"]],
            }
            for row in replay_report["journeys"]
        ],
        "vectors": [replay_case(row, "vector") for row in replay_report["vectors"]],
    }

    differential = report["differential"]
    out["differential"] = None if differential is None else {
        "verdict": differential["verdict"],
        **{
            section: [finding(row, *fields) for row in differential[section]]
            for section, fields in (
                ("surfaces", ()), ("journeys", ("journey",)), ("vectors", ("vector",)),
                ("branches", ()), ("store_ops", ("op",)),
            )
        },
    }
    out["unresolved"] = sorted({kind for kind, _, _ in report["unresolved"]})
    for section in ("obsolete_exemptions", "obsolete_overrides", "obsolete_waivers"):
        out[section] = len(report[section])
    return out


def _run_judge(args, proj, work_root, key):
    config = proj["config"]
    policy_root = proj["policy_root"]
    target_root = proj["target_root"]
    policy_sha = proj["policy_sha256"]
    source_id = proj["source_id"]
    plugin_specs = proj["plugin_specs"]

    binding = evidence.verify_run_ticket(
        work_root, key, expected_source_sha256=source_id, expected_policy_sha256=policy_sha
    )

    issuers = _build_issuers(
        plugin_specs,
        has_openapi=(proj["openapi"] is not None),
        has_openspec=(proj["openspec"] is not None),
    )

    static_only = args.command == "impact"
    required_on_disk = {"static"} if static_only else {"static", "observe"}
    if "contract" in config:
        required_on_disk.add("contract")

    loaded_envelopes = {}
    evidence_used = {}
    for role in evidence.ROLES:
        if static_only and role not in {"static", "contract"}:
            loaded_envelopes[role] = None
            continue
        env_path = work_root / f"{role}.json"
        if not env_path.exists():
            if role in required_on_disk:
                raise FileNotFoundError(f"missing required evidence file: {env_path}")
            loaded_envelopes[role] = None
            continue
        raw = evidence._read_regular_nofollow(env_path)
        envelope = evidence.verify(raw, key, issuers[role], binding)
        evidence.validate_rows(role, envelope["facts"], envelope["closed"], envelope["unresolved"])
        loaded_envelopes[role] = envelope
        evidence_used[role] = {
            "producer": envelope["producer"],
            "artifact_sha256": envelope["artifact_sha256"],
            "completeness_witnesses": envelope["closed"],
        }
        if not envelope["closed"]:
            evidence_used[role]["gap"] = "no scoped completeness witness"

    scopes = porting.judgment_scopes(
        config, binding, work_root, key, loaded_envelopes,
        scip_snapshot=(target_root, proj["files"]),
        static_only=static_only,
    )
    outcomes_req = outcomes.required_policy(config)
    configured_replay = flows.replay_policy(config)
    fault_policy = faults.policy(config.get("faults"))
    worker_envelopes = [evidence.worker_envelope(loaded_envelopes[role]) for role in evidence.ROLES]

    three_way = bool(scopes[2])
    targets = [surfaces.parse_surface(t, template=True) for t in config.get("targets", [])]
    exemptions = contract.reconciliation_exemptions(config, three_way=three_way)
    graph_spec = scip.graph_policy(config)
    expectations_doc = porting.load_expectations(policy_root, config.get("expectations"))
    overrides = porting.parse_overrides(config.get("expectations"))

    effective_profile = getattr(args, "sub_profile", None) or args.profile or binding.get("profile")
    features_spec = features.build_spec(config.get("features"), profile=effective_profile)
    claims_spec = claims.load_claims(policy_root, config)

    policy_tuple = [
        targets,
        exemptions,
        graph_spec,
        porting.to_worker_expectations(expectations_doc),
        overrides,
        features_spec,
        claims_spec,
        outcomes_req,
        configured_replay,
        fault_policy,
    ]

    query = None
    if static_only:
        query = (
            ["changed", [evidence.source_file(f) for f in args.changed]]
            if args.changed else _parse_explain_query(None, args.affected_by)
        )
    elif args.command == "explain":
        query = _parse_explain_query(args.surface, args.affected_by)
    elif args.command in {"check", "gate"} and args.changed:
        query = ["changed", [evidence.source_file(f) for f in args.changed]]

    with Worker(frame_bytes=proj["worker"]["frame_bytes"]) as worker:
        report = worker.judge_v2(
            proj["worker"]["budget"], scopes, worker_envelopes, policy_tuple, query,
            timeout=proj["worker"]["timeout_seconds"],
        )

    if (
        args.command == "explain"
        and query is not None
        and query[0] == "surface"
        and not report.get("findings")
        and not report.get("branches")
        and not report.get("graph")
    ):
        raise ValueError("surface is outside the judgment universe")

    evidence.verify_snapshot(target_root, proj["patterns"], source_id, proj["required_files"])
    if evidence.digest(evidence._read_regular_nofollow(proj["config_file"])) != policy_sha:
        raise ValueError("policy changed during the request")

    if static_only:
        return {
            "query": report["query"],
            "impacted_surfaces": report["impacted_surfaces"],
            "unresolved": report["unresolved"],
            "binding": binding,
        }, 0

    result = {
        **report,
        "binding": binding,
        "coverage_evidence": evidence_used,
    }
    if args.command == "gate" and args.redact:
        result = _redact_report(report, loaded_envelopes)

    status = int(args.command == "gate" and report["verdict"] != "pass")
    return result, status


def run(args):
    if args.command == "diff":
        result = porting.diff(args.incumbent, args.candidate, config_path=args.config)
        return result, 0

    config_path = args.config if args.config is not None else Path("capcov.toml")
    effective_profile = getattr(args, "sub_profile", None) or args.profile

    if args.command == "replay-plan":
        _, _, _, config = _load_config(config_path)
        reports = [json.loads(evidence._read_regular_nofollow(path)) for path in args.impact]
        result = replay_plan.plan(config, reports, step_budget=args.wave_steps)
        if args.out_dir is not None:
            fragments = [replay_plan.fragment(wave["items"]) for wave in result["waves"]]
            args.out_dir.mkdir()
            for number, fragment in enumerate(fragments, 1):
                with (args.out_dir / f"wave-{number}.toml").open("x") as output:
                    output.write(fragment)
        return result, 0

    if args.command == "flows" and not args.execute:
        _, _, _, config = _load_config(config_path)
        if "flows" not in config:
            raise ValueError("configure [flows] before planning EFSM journeys")
        plan_result = flows.plan(config["flows"])
        if args.out is not None:
            out_path = Path(args.out)
            evidence._check_not_symlink(out_path, "flows output path")
            out_path.parent.mkdir(parents=True, exist_ok=True)
            evidence.write_canonical(out_path, plan_result, durable=True)
        return plan_result, 0

    if args.command == "record":
        expectations = porting.record(
            args.work,
            args.out,
            config_path=config_path,
            target_root=args.target,
            fixture_root=args.fixture_root,
            profile=effective_profile,
        )
        return expectations, 0

    proj = _project(
        config_path,
        target_dir=args.target,
        fixture_root=args.fixture_root,
        profile=effective_profile,
    )
    create_work = args.command == "discover"
    with evidence.lock_work(args.work, create=create_work) as work_root:
        key = evidence.local_key(work_root / "key", create=create_work)
        if args.command == "discover":
            return _run_discover(proj, work_root, key, static_only=args.static_only)
        if args.command == "observe":
            return _run_observe(args, proj, work_root, key)
        if args.command == "outcomes":
            return _run_outcomes(proj, work_root, key)
        if args.command == "replay":
            return _execute_replay(proj, work_root, key, use_serve=args.serve, include_configured=True)
        if args.command == "flows":
            if "flows" not in proj["config"]:
                raise ValueError("configure [flows] before executing EFSM journeys")
            plan_result = flows.plan(proj["config"]["flows"])
            if args.out is not None:
                out_path = Path(args.out)
                evidence._check_not_symlink(out_path, "flows output path")
                out_path.parent.mkdir(parents=True, exist_ok=True)
                evidence.write_canonical(out_path, plan_result, durable=True)
            return _execute_replay(proj, work_root, key, use_serve=args.serve, include_configured=False)
        if args.command == "faults":
            return _run_faults(args, proj, work_root, key)
        return _run_judge(args, proj, work_root, key)


def build_parser():
    parser = argparse.ArgumentParser(prog="capcov")
    parser.add_argument("--version", action="version", version=f"capcov {__version__}")
    parser.add_argument("--config", type=Path, default=None)
    parser.add_argument("--target", type=Path, default=None)
    parser.add_argument("--fixture-root", type=Path, default=None)
    parser.add_argument("--work", type=Path, default=Path(".capcov"))
    parser.add_argument("--profile", default=None)

    subparsers = parser.add_subparsers(dest="command", required=True)

    discover_p = subparsers.add_parser("discover")
    discover_p.add_argument("--static-only", action="store_true")

    impact_p = subparsers.add_parser("impact")
    impact_query = impact_p.add_mutually_exclusive_group(required=True)
    impact_query.add_argument("--changed", nargs="+")
    impact_query.add_argument("--affected-by")

    replay_plan_p = subparsers.add_parser("replay-plan")
    replay_plan_p.add_argument("--impact", type=Path, action="append", required=True)
    replay_plan_p.add_argument("--wave-steps", type=int, default=20)
    replay_plan_p.add_argument("--out-dir", type=Path)

    observe_p = subparsers.add_parser("observe")
    observe_p.add_argument("--har", type=Path)
    observe_p.add_argument("--cli", type=Path)
    observe_p.add_argument("--rpc", type=Path)
    observe_p.add_argument("--branch-trace", type=Path)
    observe_p.add_argument("--otlp", type=Path)
    observe_p.add_argument("--serve", action="store_true")
    observe_p.add_argument("--capture", nargs=argparse.REMAINDER)

    subparsers.add_parser("outcomes")

    replay_p = subparsers.add_parser("replay")
    replay_p.add_argument("--serve", action="store_true")

    flows_p = subparsers.add_parser("flows")
    flows_p.add_argument("--out", type=Path)
    flows_p.add_argument("--execute", action="store_true")
    flows_p.add_argument("--serve", action="store_true")

    faults_p = subparsers.add_parser("faults")
    faults_p.add_argument("--serve", action="store_true")

    record_p = subparsers.add_parser("record")
    record_p.add_argument("--out", type=Path, required=True)

    diff_p = subparsers.add_parser("diff")
    diff_p.add_argument("incumbent", type=Path)
    diff_p.add_argument("candidate", type=Path)

    check_p = subparsers.add_parser("check")
    check_p.add_argument("--changed", nargs="+", default=None)
    check_p.add_argument("--profile", dest="sub_profile", default=None)

    explain_p = subparsers.add_parser("explain")
    explain_p.add_argument("surface", nargs="?")
    explain_p.add_argument("--affected-by", default=None)
    explain_p.add_argument("--profile", dest="sub_profile", default=None)

    gate_p = subparsers.add_parser("gate")
    gate_p.add_argument("--redact", action="store_true")
    gate_p.add_argument("--changed", nargs="+", default=None)
    gate_p.add_argument("--profile", dest="sub_profile", default=None)

    return parser


def main():
    parser = build_parser()
    args = parser.parse_args()
    try:
        result, status = run(args)
        sys.stdout.buffer.write(evidence.canonical(result) + b"\n")
        return status
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        RuntimeError,
        TimeoutError,
        WorkerFailure,
        subprocess.SubprocessError,
    ) as exc:
        message = "gate-operational-failure" if args.command == "gate" and args.redact else str(exc)
        sys.stderr.buffer.write(evidence.canonical({"operational_failure": message}) + b"\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

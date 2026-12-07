"""Differential porting: expectations recording, verification, overrides, and work diff."""

from collections import deque
from pathlib import Path
import tomllib

from . import claims, contract, evidence, faults, features, flows, outcomes, scip, surfaces
from .worker import Worker, limits as worker_limits_spec

_ALLOWED_EXPECTATIONS_SPEC_KEYS = frozenset({"path", "sha256", "overrides"})
_ALLOWED_EXPECTATIONS_DOC_KEYS = frozenset({
    "format",
    "incumbent_run_id",
    "incumbent_source_sha256",
    "policy_sha256",
    "surfaces",
    "journeys",
    "vectors",
    "branches",
    "store_ops",
})
_OVERRIDE_KINDS = frozenset({"surface", "journey", "vector", "branch", "store_op"})
_ALLOWED_OVERRIDE_KEYS = frozenset({
    "kind",
    "surface",
    "key",
    "store",
    "entity",
    "op",
    "incumbent",
    "expected",
    "reason",
})
_PRESENCE_VALS = frozenset({"present", "absent"})


def _has_control(text):
    return any(char in text for char in "\r\n\0")


def _line_str(value, label):
    if not isinstance(value, str) or not value or _has_control(value):
        raise ValueError(f"invalid {label}")
    return value


def _surface_key(shape_tuple):
    return evidence.canonical(shape_tuple)


def _project_checks(checks):
    """Project deterministic Checks assertions into capcov-expectations/v2."""
    if not isinstance(checks, dict):
        return {}
    projected = {}
    if "status" in checks:
        projected["status"] = checks["status"]
    if "exit_status" in checks:
        projected["exit_status"] = checks["exit_status"]
    items = []
    for item in checks.get("items", []):
        if item.get("match") is not True:
            continue
        field = item.get("field")
        if field == "json":
            entry = {
                "field": "json",
                "pointer": item.get("pointer"),
                "expected": item.get("expected"),
                "match": True,
            }
            if item.get("phase") is not None:
                entry["phase"] = item["phase"]
            items.append(entry)
        elif field == "sqlite" and item.get("phase") == "after":
            entry = {
                "field": "sqlite",
                "phase": "after",
                "lookup": item.get("lookup"),
                "expected": item.get("expected"),
                "match": True,
            }
            items.append(entry)
    if items:
        projected["items"] = sorted(items, key=evidence.canonical)
    return projected


def load_expectations(policy_root, spec):
    """Load and SHA-256 verify capcov-expectations/v2 inside Policy Root."""
    if spec is None:
        return None
    if not isinstance(spec, dict):
        raise ValueError("[expectations] must be a table")
    unknown = set(spec) - _ALLOWED_EXPECTATIONS_SPEC_KEYS
    if unknown:
        raise ValueError(f"[expectations] contains unknown keys: {sorted(unknown)}")
    if "path" not in spec or "sha256" not in spec:
        raise ValueError("[expectations] requires 'path' and 'sha256'")
    expected_sha256 = spec["sha256"]
    if not isinstance(expected_sha256, str) or not evidence.DIGEST.fullmatch(expected_sha256):
        raise ValueError("[expectations].sha256 must be a 64-hex SHA-256 digest")

    resolved = evidence.confine_path(policy_root, spec["path"], must_exist=True)
    raw = evidence._read_regular_nofollow(resolved)
    if evidence.digest(raw) != expected_sha256:
        raise ValueError("expectations sha256 mismatch")

    doc = evidence.parse(raw)
    if not isinstance(doc, dict) or set(doc) != _ALLOWED_EXPECTATIONS_DOC_KEYS:
        raise ValueError("invalid capcov-expectations/v2 document structure")
    if doc["format"] != evidence.EXPECTATIONS_FORMAT:
        raise ValueError(f"unsupported expectations format: {doc['format']!r}")
    for field in ("incumbent_run_id", "incumbent_source_sha256", "policy_sha256"):
        if not isinstance(doc[field], str) or not evidence.DIGEST.fullmatch(doc[field]):
            raise ValueError(f"invalid expectations {field}")

    if not isinstance(doc["surfaces"], list):
        raise ValueError("expectations.surfaces must be a list")
    for entry in doc["surfaces"]:
        if not isinstance(entry, dict) or set(entry) != {"surface", "declared", "discovered", "exercised"}:
            raise ValueError("invalid expectations surface entry")
        surfaces.parse_surface(entry["surface"], template=True)
        for col in ("declared", "discovered", "exercised"):
            if entry[col] not in _PRESENCE_VALS:
                raise ValueError(f"invalid expectations surface {col} status: {entry[col]!r}")

    if not isinstance(doc["journeys"], dict):
        raise ValueError("expectations.journeys must be an object")
    for jname, steps in doc["journeys"].items():
        _line_str(jname, "expectations journey name")
        if not isinstance(steps, list):
            raise ValueError(f"expectations journey {jname!r} steps must be a list")
        for step in steps:
            if not isinstance(step, dict) or set(step) != {"step", "surface", "outcome_tag", "checks"}:
                raise ValueError(f"invalid expectations journey step in {jname!r}")
            if type(step["step"]) is not int or step["step"] < 0:
                raise ValueError(f"invalid step index in expectations journey {jname!r}")
            surfaces.parse_surface(step["surface"], template=True)
            if step["outcome_tag"] not in evidence.REPLAY_OUTCOME_TAGS:
                raise ValueError(f"invalid outcome_tag in expectations journey {jname!r}")
            evidence._validate_checks(step["checks"])

    if not isinstance(doc["vectors"], dict):
        raise ValueError("expectations.vectors must be an object")
    for vid, vec in doc["vectors"].items():
        _line_str(vid, "expectations vector id")
        if not isinstance(vec, dict) or set(vec) != {"surface", "outcome_tag", "checks"}:
            raise ValueError(f"invalid expectations vector {vid!r}")
        surfaces.parse_surface(vec["surface"], template=True)
        if vec["outcome_tag"] not in evidence.REPLAY_OUTCOME_TAGS:
            raise ValueError(f"invalid outcome_tag in expectations vector {vid!r}")
        evidence._validate_checks(vec["checks"])

    if not isinstance(doc["branches"], list):
        raise ValueError("expectations.branches must be a list")
    for branch in doc["branches"]:
        if isinstance(branch, list) and len(branch) == 3 and branch[0] == "branch":
            surfaces.parse_surface(branch, template=True)
        elif isinstance(branch, list) and len(branch) == 2:
            surfaces.parse_surface(branch[0], template=True)
            _line_str(branch[1], "expectations branch id")
        else:
            raise ValueError("invalid expectations branch entry")

    if not isinstance(doc["store_ops"], list):
        raise ValueError("expectations.store_ops must be a list")
    for item in doc["store_ops"]:
        if not isinstance(item, list) or len(item) != 3:
            raise ValueError("invalid expectations store_op entry")
        surfaces.parse_surface(item[0], template=True)
        _line_str(item[1], "expectations store entity")
        if item[2] not in evidence.OP_KINDS:
            raise ValueError(f"invalid expectations store_op kind: {item[2]!r}")

    return doc


def to_worker_expectations(expectations_doc):
    """Convert loaded expectations document into worker.shen ExpectationsOrNull tuple."""
    if expectations_doc is None:
        return None
    return [
        expectations_doc["surfaces"],
        expectations_doc["journeys"],
        expectations_doc["vectors"],
        expectations_doc["branches"],
        expectations_doc["store_ops"],
    ]


def parse_overrides(spec):
    """Parse [[expectations.overrides]] into [kind, key_or_surface, incumbent, expected, reason]."""
    if spec is None:
        return []
    if isinstance(spec, dict):
        raw_overrides = spec.get("overrides", [])
    elif isinstance(spec, list):
        raw_overrides = spec
    else:
        raise ValueError("expectations overrides must be a table or list")
    if not isinstance(raw_overrides, list):
        raise ValueError("expectations.overrides must be a list")

    parsed = []
    for row in raw_overrides:
        if not isinstance(row, dict):
            raise ValueError("each override entry must be a table")
        unknown = set(row) - _ALLOWED_OVERRIDE_KEYS
        if unknown:
            raise ValueError(f"override contains unknown keys: {sorted(unknown)}")
        kind = row.get("kind")
        if kind not in _OVERRIDE_KINDS:
            raise ValueError(f"invalid override kind {kind!r}; expected one of {sorted(_OVERRIDE_KINDS)}")
        if "incumbent" not in row or "expected" not in row:
            raise ValueError(f"override of kind {kind!r} requires 'incumbent' and 'expected'")
        incumbent = row["incumbent"]
        expected = row["expected"]
        evidence.canonical(incumbent)
        evidence.canonical(expected)
        reason = _line_str(row.get("reason"), "override reason")
        if not reason.strip():
            raise ValueError("override reason must be nonempty")

        if kind == "surface":
            raw_surf = row.get("surface", row.get("key"))
            if raw_surf is None:
                raise ValueError("surface override requires 'surface' or 'key'")
            ident = surfaces.parse_surface(raw_surf, template=True)
            if ident[0] == "branch":
                raise ValueError("surface override cannot target a branch surface; use kind='branch'")
            key_or_surface = surfaces.shape(ident)
        elif kind in {"journey", "vector"}:
            raw_key = row.get("key")
            key_or_surface = _line_str(raw_key, f"{kind} override key")
        elif kind == "branch":
            raw_branch = row.get("surface", row.get("key"))
            if isinstance(raw_branch, list) and len(raw_branch) == 2:
                parent = surfaces.shape(surfaces.parse_surface(raw_branch[0], template=True))
                bid = _line_str(raw_branch[1], "branch id")
                key_or_surface = ["branch", parent, bid]
            else:
                ident = surfaces.parse_surface(raw_branch, template=True)
                if ident[0] != "branch":
                    raise ValueError("branch override key must be a branch surface or [parent, branch_id]")
                key_or_surface = surfaces.shape(ident)
        else:  # store_op
            raw_key = row.get("key")
            if raw_key is not None:
                if not isinstance(raw_key, list) or len(raw_key) != 3:
                    raise ValueError("store_op override key must be [surface, entity, op_kind]")
                raw_surf, raw_entity, raw_op = raw_key
            else:
                raw_surf = row.get("surface")
                raw_entity = row.get("store", row.get("entity"))
                raw_op = row.get("op")
            ident = surfaces.parse_surface(raw_surf, template=True)
            if ident[0] == "branch":
                raise ValueError("store_op override surface must be non-branch")
            entity = _line_str(raw_entity, "store_op override entity")
            if raw_op not in evidence.OP_KINDS:
                raise ValueError(f"invalid store_op override op_kind {raw_op!r}")
            key_or_surface = [surfaces.shape(ident), entity, raw_op]

        parsed.append([kind, key_or_surface, incumbent, expected, reason])
    return parsed


def _verify_envelope_file(path, role, key, binding, *, allowed_producers=None):
    raw = evidence._read_regular_nofollow(path)
    envelope = evidence.verify(raw, key, allowed_producers, binding, role=role)
    evidence.validate_rows(role, envelope["facts"], envelope["closed"], envelope["unresolved"])
    return envelope


def _contract_predicates(config):
    spec = config.get("contract")
    if spec is None:
        return []
    return [
        f"{kind}-inventory/v2" for kind in ("openapi", "openspec") if kind in spec
    ] or ["openapi-inventory/v2"]


def judgment_scopes(config, binding, work_root, key, envelopes, *, scip_snapshot=None,
                    static_only=False):
    """Build the worker scope vector for check, gate, explain, and record."""
    source_sha = binding["source_sha256"]
    policy_sha = binding["policy_sha256"]
    run_id = binding["run_id"]

    static_scope = [source_sha, policy_sha]
    scip_scope = None
    if "scip" in config:
        static_env = envelopes["static"]
        for row in static_env["closed"]:
            if row["predicate"] == "scip-graph/v2":
                scip_scope = list(row["scope_args"])
                break
        if scip_scope is None:
            relations_sha = "0" * 64
            if scip_snapshot is not None:
                target_root, files = scip_snapshot
                exported = scip.export_relations(config["scip"], target_root, source_sha, files)
                relations_sha = exported.relations_sha256
            scip_scope = [source_sha, relations_sha]

    contract_scopes = [
        [predicate, static_scope] for predicate in _contract_predicates(config)
    ]
    if static_only:
        return [static_scope, scip_scope, contract_scopes, [], None, None, None]

    observe_scopes = []
    runtime_obs_path = work_root / "runtime-observe.json"
    if runtime_obs_path.exists():
        rt_obs = evidence.verify_runtime_observe(
            work_root,
            key,
            binding,
            expected_binary_sha256=binding.get("runtime_binary_sha256"),
        )
        observe_scopes.append(["har-capture/v2", [run_id, *rt_obs["origin"]]])
    else:
        origin_url = config.get("observe", {}).get("origin")
        if origin_url is not None:
            observe_scopes.append(["har-capture/v2", [run_id, *surfaces.origin(origin_url)]])

    if "cli" in config:
        cli_sha = binding.get("binary_sha256")
        if cli_sha is None:
            for row in envelopes["observe"]["closed"]:
                if row["predicate"] == "cli-transcript/v2":
                    cli_sha = row["scope_args"][1]
                    break
        if cli_sha is None:
            cli_sha = binding.get("runtime_binary_sha256") or ("0" * 64)
        observe_scopes.append(["cli-transcript/v2", [run_id, cli_sha]])

    if "rpc" in config:
        observe_scopes.append(["rpc-capture/v2", [run_id, config["rpc"]["authority"]]])

    otlp_cfg = config.get("otlp")
    if isinstance(otlp_cfg, dict) and isinstance(otlp_cfg.get("service"), str):
        observe_scopes.append(["otlp-trace/v2", [run_id, otlp_cfg["service"]]])

    has_branch_witness = any(
        row["predicate"] == "branch-trace/v2" for row in envelopes["observe"]["closed"]
    )
    branch_trace_cfg = config.get("observe", {}).get("branch_trace")
    if has_branch_witness or (isinstance(branch_trace_cfg, str) and branch_trace_cfg):
        observe_scopes.append(["branch-trace/v2", [run_id, policy_sha]])

    if not observe_scopes:
        raise ValueError("at least one observe scope must be configured")

    outcomes_scope = [run_id, policy_sha] if "outcomes" in config else None
    replay_active = "replay" in config or "vectors" in config or "flows" in config
    replay_scope = [run_id, policy_sha] if replay_active else None
    faults_scope = [run_id, policy_sha] if "faults" in config else None

    return [
        static_scope,
        scip_scope,
        contract_scopes,
        observe_scopes,
        outcomes_scope,
        replay_scope,
        faults_scope,
    ]


def _resolve_roots(config_file, *, target_dir, fixture_root, source_setting):
    if source_setting != ".":
        return evidence.resolve_roots(
            config_path=config_file,
            target_dir=target_dir,
            fixture_root=fixture_root,
            source_setting=source_setting,
        )
    evidence._check_not_symlink(config_file, "config file")
    evidence._check_not_symlink(config_file.parent, "policy root")
    policy_root = config_file.parent.resolve(strict=True)
    if not policy_root.is_dir():
        raise ValueError("policy root must be a directory")
    if target_dir is None:
        target_base = policy_root
    else:
        target_path = Path(target_dir)
        evidence._check_not_symlink(target_path, "target root")
        target_base = target_path.resolve(strict=True)
        if not target_base.is_dir():
            raise ValueError("target root must be a directory")
    if fixture_root is None:
        fixture_base = policy_root
    else:
        fixture_path = Path(fixture_root)
        evidence._check_not_symlink(fixture_path, "fixture root")
        fixture_base = fixture_path.resolve(strict=True)
        if not fixture_base.is_dir():
            raise ValueError("fixture root must be a directory")
    return policy_root, target_base, fixture_base


def record(
    incumbent_work,
    out_path,
    *,
    config_path,
    target_root=None,
    fixture_root=None,
    profile=None,
    issuers=None,
    worker=None,
    budget=None,
):
    """Verify an authenticated passing incumbent work dir and write capcov-expectations/v2."""
    config_file = Path(config_path)
    if config_file.is_symlink():
        raise ValueError("config file cannot be a symlink")
    config_bytes = evidence._read_regular_nofollow(config_file)
    policy_sha256 = evidence.digest(config_bytes)
    config = tomllib.loads(config_bytes.decode("utf-8"))
    worker_limits = worker_limits_spec(config.get("worker"))
    if budget is None:
        budget = worker_limits["budget"]

    source_setting = config.get("capcov", {}).get("source", ".")
    policy_root, resolved_target_root, _ = _resolve_roots(
        config_file,
        target_dir=target_root,
        fixture_root=fixture_root,
        source_setting=source_setting,
    )

    work_root = evidence.check_work_dir(incumbent_work)
    key = evidence.local_key(work_root / "key", create=False)
    binding = evidence.verify_run_ticket(work_root, key, expected_policy_sha256=policy_sha256)
    evidence.verify_snapshot(
        resolved_target_root,
        binding["source_patterns"],
        binding["source_sha256"],
        binding.get("source_files", ()),
    )

    required_roles = ["static", "observe"]
    if "contract" in config:
        required_roles.append("contract")
    if "outcomes" in config:
        required_roles.append("outcomes")
    if "replay" in config or "vectors" in config or "flows" in config:
        required_roles.append("replay")
    if "faults" in config:
        required_roles.append("faults")

    envelopes = {}
    for role in evidence.ROLES:
        env_path = work_root / f"{role}.json"
        if role in required_roles:
            if not env_path.exists():
                raise ValueError(f"missing required incumbent evidence: {role}.json")
            allowed = issuers.get(role) if issuers else None
            env = _verify_envelope_file(env_path, role, key, binding, allowed_producers=allowed)
            if env["unresolved"]:
                raise ValueError(f"cannot record expectations: {role} has unresolved blind spots")
            if not env["closed"]:
                raise ValueError(f"cannot record expectations: {role} is missing completeness witnesses")
            envelopes[role] = env
        else:
            if env_path.exists():
                allowed = issuers.get(role) if issuers else None
                envelopes[role] = _verify_envelope_file(env_path, role, key, binding, allowed_producers=allowed)
            else:
                envelopes[role] = None

    scopes = judgment_scopes(config, binding, work_root, key, envelopes)
    worker_envelopes = [evidence.worker_envelope(envelopes[role]) for role in evidence.ROLES]

    targets = [surfaces.parse_surface(t, template=True) for t in config.get("targets", [])]
    exemptions = contract.reconciliation_exemptions(config, three_way=bool(scopes[2]))
    graph_spec = scip.graph_policy(config)
    expectations_doc = load_expectations(policy_root, config.get("expectations"))
    overrides = parse_overrides(config.get("expectations"))
    features_spec = features.build_spec(config.get("features"), profile=profile or binding.get("profile"))
    claims_spec = claims.load_claims(policy_root, config)
    outcomes_req = outcomes.required_policy(config)
    configured_replay = flows.replay_policy(config)
    fault_policy = faults.policy(config.get("faults"))

    worker_policy = [
        targets,
        exemptions,
        graph_spec,
        to_worker_expectations(expectations_doc),
        overrides,
        features_spec,
        claims_spec,
        outcomes_req,
        configured_replay,
        fault_policy,
    ]

    if worker is not None:
        report = worker.judge_v2(budget, scopes, worker_envelopes, worker_policy, None)
    else:
        with Worker(frame_bytes=worker_limits["frame_bytes"]) as managed_worker:
            report = managed_worker.judge_v2(
                budget, scopes, worker_envelopes, worker_policy, None, timeout=worker_limits["timeout_seconds"],
            )

    if not isinstance(report, dict) or report.get("verdict") != "pass":
        raise ValueError(f"cannot record expectations: incumbent gate verdict is {report.get('verdict')!r}")
    if report.get("unresolved"):
        raise ValueError("cannot record expectations: incumbent gate report has unresolved blind spots")
    comp = report.get("completeness", {})
    if not comp.get("static") or not comp.get("observe"):
        raise ValueError("cannot record expectations: incomplete static or observe witness")
    if "contract" in config and comp.get("declared") is not True:
        raise ValueError("cannot record expectations: incomplete contract witness")
    if "scip" in config and comp.get("scip") is not True:
        raise ValueError("cannot record expectations: incomplete scip witness")
    if "outcomes" in config and comp.get("outcomes") is not True:
        raise ValueError("cannot record expectations: incomplete outcomes witness")
    if ("replay" in config or "vectors" in config or "flows" in config) and comp.get("replay") is not True:
        raise ValueError("cannot record expectations: incomplete replay witness")
    if "faults" in config and comp.get("faults") is not True:
        raise ValueError("cannot record expectations: incomplete faults witness")
    if report.get("branches") and comp.get("branch_trace") is not True:
        raise ValueError("cannot record expectations: incomplete branch_trace witness")

    projected_surfaces = []
    seen_surface_keys = set()
    for finding in report.get("findings", []):
        surf_shape = surfaces.shape(finding["surface_tuple"])
        skey = _surface_key(surf_shape)
        if skey in seen_surface_keys:
            continue
        seen_surface_keys.add(skey)
        declared_obj = finding.get("declared")
        projected_surfaces.append({
            "declared": declared_obj["status"] if isinstance(declared_obj, dict) else "absent",
            "discovered": finding["discovered"]["status"],
            "exercised": finding["exercised"]["status"],
            "surface": surf_shape,
        })
    projected_surfaces.sort(key=lambda item: _surface_key(item["surface"]))

    projected_journeys = {}
    projected_vectors = {}
    replay_env = envelopes.get("replay")
    if replay_env is not None:
        steps_by_journey = {}
        for row in replay_env["facts"]:
            if row["rel"] == "replay_step":
                journey_name, step_idx, raw_surf, outcome_tag, checks = row["args"]
                steps_by_journey.setdefault(journey_name, []).append({
                    "step": step_idx,
                    "surface": surfaces.shape(raw_surf),
                    "outcome_tag": outcome_tag,
                    "checks": _project_checks(checks),
                })
            elif row["rel"] == "vector_case":
                vector_id, raw_surf, outcome_tag, checks = row["args"]
                projected_vectors[vector_id] = {
                    "surface": surfaces.shape(raw_surf),
                    "outcome_tag": outcome_tag,
                    "checks": _project_checks(checks),
                }
        for jname in sorted(steps_by_journey):
            projected_journeys[jname] = sorted(steps_by_journey[jname], key=lambda s: s["step"])

    projected_branches = []
    seen_branches = set()
    for branch in report.get("branches", []):
        if branch.get("status") != "present":
            continue
        parent_shape = surfaces.shape(branch["parent_tuple"])
        bid = branch["branch_id"]
        entry = [parent_shape, bid]
        bkey = evidence.canonical(entry)
        if bkey not in seen_branches:
            seen_branches.add(bkey)
            projected_branches.append(entry)
    projected_branches.sort(key=evidence.canonical)

    projected_store_ops = []
    seen_store_ops = set()
    for finding in report.get("findings", []):
        surf_shape = surfaces.shape(finding["surface_tuple"])
        for store_entry in finding.get("reachable_stores", []):
            if not isinstance(store_entry, list) or len(store_entry) != 2:
                continue
            entity, op_kind = store_entry
            entry = [surf_shape, entity, op_kind]
            okey = evidence.canonical(entry)
            if okey not in seen_store_ops:
                seen_store_ops.add(okey)
                projected_store_ops.append(entry)
    projected_store_ops.sort(key=evidence.canonical)

    expectations = {
        "format": evidence.EXPECTATIONS_FORMAT,
        "incumbent_run_id": binding["run_id"],
        "incumbent_source_sha256": binding["source_sha256"],
        "policy_sha256": binding["policy_sha256"],
        "surfaces": projected_surfaces,
        "journeys": projected_journeys,
        "vectors": projected_vectors,
        "branches": projected_branches,
        "store_ops": projected_store_ops,
    }

    out_file = Path(out_path)
    if out_file.is_symlink():
        raise ValueError("expectations output path cannot be a symlink")
    out_file.parent.mkdir(parents=True, exist_ok=True)
    evidence.write_canonical(out_file, expectations, durable=True)
    return expectations


def _load_authenticated_work(work_dir, *, expected_policy_sha256=None, issuers=None):
    work_root = evidence.check_work_dir(work_dir)
    key = evidence.local_key(work_root / "key", create=False)
    binding = evidence.verify_run_ticket(work_root, key, expected_policy_sha256=expected_policy_sha256)
    origin = None
    if (work_root / "runtime-observe.json").exists():
        origin = evidence.verify_runtime_observe(
            work_root,
            key,
            binding,
            expected_binary_sha256=binding.get("runtime_binary_sha256"),
        )["origin"]
    envelopes = {}
    for role in evidence.ROLES:
        env_path = work_root / f"{role}.json"
        if env_path.exists():
            allowed = issuers.get(role) if issuers else None
            envelopes[role] = _verify_envelope_file(env_path, role, key, binding, allowed_producers=allowed)
        else:
            envelopes[role] = None
    if envelopes["static"] is None or envelopes["observe"] is None:
        raise ValueError(f"work directory {work_dir} requires authenticated static.json and observe.json")
    return binding, envelopes, origin


def _match_template(concrete, template_shapes):
    concrete_shape = surfaces.shape(concrete)
    tag = concrete_shape[0]
    if tag not in {"http", "cli"} or concrete_shape in template_shapes:
        return [concrete_shape]
    matches = []
    if tag == "http":
        _, c_method, c_path = concrete_shape
        c_parts = c_path[1:].split("/")
        for tmpl in template_shapes:
            if tmpl[0] != "http" or tmpl[1] != c_method:
                continue
            t_parts = tmpl[2][1:].split("/")
            if len(t_parts) != len(c_parts):
                continue
            if all(tp == cp or (tp == "{param}" and cp != "") for tp, cp in zip(t_parts, c_parts)):
                matches.append(tmpl)
    else:
        _, c_subs, c_args = concrete_shape
        for tmpl in template_shapes:
            if tmpl[0] != "cli" or tmpl[1] != c_subs:
                continue
            t_args = tmpl[2]
            if len(t_args) != len(c_args):
                continue
            if all(ta == ca or (ta == "<param>" and ca != "") for ta, ca in zip(t_args, c_args)):
                matches.append(tmpl)
    return matches if matches else [concrete_shape]


def _complete_witnesses(envelope):
    witnesses = {}
    if envelope is not None and not envelope["unresolved"]:
        for row in envelope["closed"]:
            witnesses.setdefault(row["predicate"], []).append(row["scope_args"])
    return witnesses


def _complete_transports(witnesses, binding, config, origin):
    run_id = binding["run_id"]
    binary_sha = binding.get("binary_sha256") or binding.get("runtime_binary_sha256")
    rpc_authority = config.get("rpc", {}).get("authority")
    complete = set()

    for scope in witnesses.get("har-capture/v2", ()):
        if len(scope) == 4 and scope[0] == run_id and scope[1] in {"http", "https"}:
            if origin is None or scope[1:] == list(origin):
                complete.add("http")
    for scope in witnesses.get("cli-transcript/v2", ()):
        if len(scope) == 2 and scope[0] == run_id and evidence.DIGEST.fullmatch(scope[1]):
            if binary_sha is None or scope[1] == binary_sha:
                complete.add("cli")
    for scope in witnesses.get("rpc-capture/v2", ()):
        if len(scope) == 2 and scope[0] == run_id:
            if rpc_authority is None or scope[1] == rpc_authority:
                complete.add("rpc")
    otlp_service = (config or {}).get("otlp", {}).get("service")
    for scope in witnesses.get("otlp-trace/v2", ()):
        if len(scope) == 2 and scope[0] == run_id and (otlp_service is None or scope[1] == otlp_service):
            complete.update({"http", "rpc"})
    return complete


def _extract_work_snapshot(envelopes, binding, *, config, origin):
    static_env = envelopes["static"]
    contract_env = envelopes["contract"]
    observe_env = envelopes["observe"]
    replay_env = envelopes["replay"]

    source_sha = binding["source_sha256"]
    policy_sha = binding["policy_sha256"]
    run_scope = [binding["run_id"], policy_sha]
    source_scope = [source_sha, policy_sha]
    static_witnesses = _complete_witnesses(static_env)
    contract_witnesses = _complete_witnesses(contract_env)
    observe_witnesses = _complete_witnesses(observe_env)
    replay_witnesses = _complete_witnesses(replay_env)

    static_complete = source_scope in static_witnesses.get("static-inventory/v2", ())
    graph_complete = any(
        len(scope) == 2 and scope[0] == source_sha and evidence.DIGEST.fullmatch(scope[1])
        for scope in static_witnesses.get("scip-graph/v2", ())
    )
    contract_predicates = _contract_predicates(config) if config else contract_witnesses
    contract_complete = bool(contract_predicates) and all(
        source_scope in contract_witnesses.get(predicate, ()) for predicate in contract_predicates
    )
    observe_complete = _complete_transports(observe_witnesses, binding, config, origin)
    branch_trace_complete = run_scope in observe_witnesses.get("branch-trace/v2", ())
    replay_complete = run_scope in replay_witnesses.get("behavioral-replay/v2", ())

    static_shapes = set()
    declared_shapes = set()
    shape_objs = {}

    for row in static_env["facts"]:
        if row["rel"] == "static_surface":
            sh = surfaces.shape(row["args"][0])
            k = _surface_key(sh)
            static_shapes.add(k)
            shape_objs[k] = sh

    if contract_env is not None:
        for row in contract_env["facts"]:
            if row["rel"] == "declared_surface":
                sh = surfaces.shape(row["args"][0])
                k = _surface_key(sh)
                declared_shapes.add(k)
                shape_objs[k] = sh

    template_list = list(shape_objs.values())
    observed_shapes = set()
    ambiguous = []
    for row in observe_env["facts"]:
        if row["rel"] not in {"runtime_surface", "runtime_negative_surface"}:
            continue
        raw_surface = row["args"][0]
        matches = _match_template(raw_surface, template_list)
        if len(matches) > 1:
            tag = raw_surface[0]
            observe_complete.discard(tag)
            kind = "ambiguous-route-match" if tag == "http" else "ambiguous-cli-match"
            ambiguous.append({"role": "observe", "entry": [kind, raw_surface, None]})
        elif row["rel"] == "runtime_surface":
            matched = matches[0]
            key = _surface_key(matched)
            observed_shapes.add(key)
            shape_objs[key] = matched

    # Branches have an independent runtime witness.
    branches = {}
    for row in static_env["facts"]:
        if row["rel"] == "static_branch":
            parent = surfaces.shape(row["args"][0])
            bid = row["args"][1]
            branches[(_surface_key(parent), bid)] = (
                parent, bid, "absent" if branch_trace_complete else "unknown",
            )
    for row in observe_env["facts"]:
        if row["rel"] == "runtime_branch":
            parent = surfaces.shape(row["args"][0])
            bid = row["args"][1]
            branches[(_surface_key(parent), bid)] = (parent, bid, "present")

    # Surface-scoped store ops via call graph
    handlers = {}
    edges = {}
    store_ops_by_sym = {}
    unresolved_callers = set()
    for row in static_env["facts"]:
        rel, args = row["rel"], row["args"]
        if rel == "handler_symbol":
            sh = surfaces.shape(args[0])
            handlers.setdefault(_surface_key(sh), (sh, set()))[1].add(args[1])
        elif rel == "call_edge":
            edges.setdefault(args[0], set()).add(args[1])
        elif rel == "store_op":
            store_ops_by_sym.setdefault(args[0], set()).add((args[1], args[2]))
        elif rel == "unresolved_call":
            unresolved_callers.add(args[0])

    store_set = {}
    closed_store_surfaces = set()
    for skey, (sh, syms) in handlers.items():
        visited = set(syms)
        queue = deque(syms)
        while queue:
            cur = queue.popleft()
            for entity, op_kind in store_ops_by_sym.get(cur, ()):
                entry = [sh, entity, op_kind]
                store_set[evidence.canonical(entry)] = entry
            for nxt in edges.get(cur, ()):
                if nxt not in visited:
                    visited.add(nxt)
                    queue.append(nxt)
        if graph_complete and not (visited & unresolved_callers):
            closed_store_surfaces.add(skey)

    # Journeys and vectors
    journeys = {}
    vectors = {}
    if replay_env is not None:
        for row in replay_env["facts"]:
            if row["rel"] == "replay_step":
                jname, step_idx, raw_surf, outcome_tag, checks = row["args"]
                journeys.setdefault(jname, []).append({
                    "step": step_idx,
                    "surface": surfaces.shape(raw_surf),
                    "outcome_tag": outcome_tag,
                    "checks": _project_checks(checks),
                })
            elif row["rel"] == "vector_case":
                vid, raw_surf, outcome_tag, checks = row["args"]
                vectors[vid] = {
                    "surface": surfaces.shape(raw_surf),
                    "outcome_tag": outcome_tag,
                    "checks": _project_checks(checks),
                }
        for jname in journeys:
            journeys[jname].sort(key=lambda s: s["step"])

    unresolved = ambiguous
    for role in evidence.ROLES:
        env = envelopes[role]
        if env is not None:
            for item in env["unresolved"]:
                unresolved.append({"role": role, "entry": item})

    return {
        "surfaces": shape_objs,
        "static_shapes": static_shapes,
        "declared_shapes": declared_shapes,
        "observed_shapes": observed_shapes,
        "static_complete": static_complete,
        "has_contract": contract_env is not None or bool(contract_predicates),
        "contract_complete": contract_complete,
        "observe_complete": observe_complete,
        "branches": branches,
        "branch_trace_complete": branch_trace_complete,
        "store_ops": store_set,
        "closed_store_surfaces": closed_store_surfaces,
        "journeys": journeys,
        "vectors": vectors,
        "replay_complete": replay_complete,
        "unresolved": unresolved,
    }


def _presence(present, complete):
    if present:
        return "present"
    return "absent" if complete else "unknown"


def _surface_status(snapshot, key, shape):
    status = {
        "discovered": _presence(key in snapshot["static_shapes"], snapshot["static_complete"]),
        "exercised": _presence(key in snapshot["observed_shapes"], shape[0] in snapshot["observe_complete"]),
    }
    if snapshot["has_contract"]:
        status["declared"] = _presence(key in snapshot["declared_shapes"], snapshot["contract_complete"])
    return status


def diff(
    incumbent_work,
    candidate_work,
    *,
    config_path=None,
    incumbent_issuers=None,
    candidate_issuers=None,
):
    """Read-only authenticated comparison between incumbent and candidate work directories."""
    expected_policy = None
    config = {}
    if config_path is not None:
        config_file = Path(config_path)
        if config_file.is_symlink():
            raise ValueError("config file cannot be a symlink")
        config_bytes = evidence._read_regular_nofollow(config_file)
        expected_policy = evidence.digest(config_bytes)
        config = tomllib.loads(config_bytes.decode("utf-8"))

    inc_binding, inc_envs, inc_origin = _load_authenticated_work(
        incumbent_work,
        expected_policy_sha256=expected_policy,
        issuers=incumbent_issuers,
    )
    cand_binding, cand_envs, cand_origin = _load_authenticated_work(
        candidate_work,
        expected_policy_sha256=expected_policy,
        issuers=candidate_issuers,
    )

    origin_url = config.get("observe", {}).get("origin")
    configured_origin = surfaces.origin(origin_url) if origin_url is not None else None
    inc = _extract_work_snapshot(inc_envs, inc_binding, config=config, origin=inc_origin or configured_origin)
    cand = _extract_work_snapshot(cand_envs, cand_binding, config=config, origin=cand_origin or configured_origin)

    surface_deltas = []
    for skey in sorted(set(inc["surfaces"]) | set(cand["surfaces"])):
        sh = inc["surfaces"].get(skey) or cand["surfaces"][skey]
        inc_st = _surface_status(inc, skey, sh)
        cand_st = _surface_status(cand, skey, sh)
        if inc_st == cand_st:
            continue
        change = "changed"
        if skey not in inc["surfaces"]:
            known = all(inc_st.get(k) == "absent" for k, v in cand_st.items() if v == "present")
            change = "added" if known else "unknown"
        elif skey not in cand["surfaces"]:
            known = all(cand_st.get(k) == "absent" for k, v in inc_st.items() if v == "present")
            change = "removed" if known else "unknown"
        surface_deltas.append({
            "surface": surfaces.format_surface(sh),
            "surface_tuple": sh,
            "change": change,
            "incumbent": inc_st,
            "candidate": cand_st,
        })

    branch_deltas = []
    for bkey in sorted(set(inc["branches"]) | set(cand["branches"])):
        inc_b = inc["branches"].get(bkey)
        cand_b = cand["branches"].get(bkey)
        parent, bid, _ = inc_b or cand_b
        inc_st = inc_b[2] if inc_b else _presence(False, inc["branch_trace_complete"])
        cand_st = cand_b[2] if cand_b else _presence(False, cand["branch_trace_complete"])
        if inc_b and cand_b and inc_st == cand_st:
            continue
        change = "changed"
        if inc_b is None:
            change = "added" if inc["static_complete"] and inc_st == "absent" else "unknown"
        elif cand_b is None:
            change = "removed" if cand["static_complete"] and cand_st == "absent" else "unknown"
        b_tuple = ["branch", parent, bid]
        branch_deltas.append({
            "branch": surfaces.format_surface(b_tuple),
            "surface_tuple": b_tuple,
            "change": change,
            "incumbent": inc_st,
            "candidate": cand_st,
        })

    store_deltas = []
    for okey in sorted(set(inc["store_ops"]) ^ set(cand["store_ops"])):
        in_inc = okey in inc["store_ops"]
        in_cand = okey in cand["store_ops"]
        sh, entity, op_kind = inc["store_ops"].get(okey) or cand["store_ops"][okey]
        skey = _surface_key(sh)
        inc_st = _presence(in_inc, skey in inc["closed_store_surfaces"])
        cand_st = _presence(in_cand, skey in cand["closed_store_surfaces"])
        change = "added" if in_cand else "removed"
        if "unknown" in (inc_st, cand_st):
            change = "unknown"
        store_deltas.append({
            "surface": surfaces.format_surface(sh),
            "surface_tuple": sh,
            "store": entity,
            "op": op_kind,
            "change": change,
            "incumbent": inc_st,
            "candidate": cand_st,
        })

    journey_deltas = []
    for jname in sorted(set(inc["journeys"]) | set(cand["journeys"])):
        inc_j = inc["journeys"].get(jname)
        cand_j = cand["journeys"].get(jname)
        if inc_j is None:
            journey_deltas.append({
                "journey": jname,
                "change": "added" if inc["replay_complete"] else "unknown",
                "incumbent": None,
                "candidate": cand_j,
            })
        elif cand_j is None:
            journey_deltas.append({
                "journey": jname,
                "change": "removed" if cand["replay_complete"] else "unknown",
                "incumbent": inc_j,
                "candidate": None,
            })
        elif inc_j != cand_j:
            journey_deltas.append({
                "journey": jname,
                "change": "changed",
                "incumbent": inc_j,
                "candidate": cand_j,
            })

    vector_deltas = []
    for vid in sorted(set(inc["vectors"]) | set(cand["vectors"])):
        inc_v = inc["vectors"].get(vid)
        cand_v = cand["vectors"].get(vid)
        if inc_v is None:
            vector_deltas.append({
                "vector": vid,
                "change": "added" if inc["replay_complete"] else "unknown",
                "incumbent": None,
                "candidate": cand_v,
            })
        elif cand_v is None:
            vector_deltas.append({
                "vector": vid,
                "change": "removed" if cand["replay_complete"] else "unknown",
                "incumbent": inc_v,
                "candidate": None,
            })
        elif inc_v != cand_v:
            vector_deltas.append({
                "vector": vid,
                "change": "changed",
                "incumbent": inc_v,
                "candidate": cand_v,
            })

    unresolved = [
        {"side": "incumbent", **item} for item in inc["unresolved"]
    ] + [
        {"side": "candidate", **item} for item in cand["unresolved"]
    ]
    unresolved.sort(key=evidence.canonical)

    return {
        "incumbent_run_id": inc_binding["run_id"],
        "candidate_run_id": cand_binding["run_id"],
        "surface_deltas": surface_deltas,
        "branch_deltas": branch_deltas,
        "store_deltas": store_deltas,
        "journey_deltas": journey_deltas,
        "vector_deltas": vector_deltas,
        "unresolved": unresolved,
    }

"""Bounded STRIPS/EFSM guarded-transition planner for minimal prerequisite replay journeys."""

from collections import deque
import copy

from . import replay


def _validate_fact_list(values, label):
    if values is None:
        return []
    if not isinstance(values, list):
        raise ValueError(f"{label} must be a list of strings")
    out = []
    for item in values:
        if not isinstance(item, str) or not item or any(c in item for c in "\r\n\0"):
            raise ValueError(f"{label} entries must be nonempty strings without control characters")
        out.append(item)
    return out


def parse_flows(spec):
    """Validate and normalize a [flows] configuration table."""
    if not isinstance(spec, dict):
        raise ValueError("flows configuration must be a table")
    unknown = set(spec) - {"max_states", "max_depth", "initial_facts", "transitions"}
    if unknown:
        raise ValueError(f"unsupported flows configuration keys: {sorted(unknown)}")

    max_states = spec.get("max_states", 256)
    if type(max_states) is not int or max_states <= 0:
        raise ValueError("flows.max_states must be a positive integer")

    max_depth = spec.get("max_depth", 16)
    if type(max_depth) is not int or max_depth <= 0:
        raise ValueError("flows.max_depth must be a positive integer")

    initial_facts = frozenset(_validate_fact_list(spec.get("initial_facts"), "flows.initial_facts"))

    raw_transitions = spec.get("transitions")
    if not isinstance(raw_transitions, list) or not raw_transitions:
        raise ValueError("flows.transitions must be a nonempty list")

    seen_names = set()
    transitions = []
    for idx, raw in enumerate(raw_transitions):
        if not isinstance(raw, dict):
            raise ValueError(f"flows.transitions[{idx}] must be a table")
        t_unknown = set(raw) - {"name", "preconditions", "add", "remove", "step", "step_template"}
        if t_unknown:
            raise ValueError(f"unsupported keys in flows.transitions[{idx}]: {sorted(t_unknown)}")
        name = raw.get("name")
        if not isinstance(name, str) or not name or any(c in name for c in "\r\n\0"):
            raise ValueError(f"flows.transitions[{idx}].name must be a nonempty string")
        if name in seen_names:
            raise ValueError(f"duplicate EFSM transition name: {name!r}")
        seen_names.add(name)

        has_step = "step" in raw
        has_template = "step_template" in raw
        if has_step == has_template:
            raise ValueError(f"flows transition {name!r} must specify exactly one of 'step' or 'step_template'")
        raw_step = copy.deepcopy(raw["step"] if has_step else raw["step_template"])
        replay.validate_step(raw_step, f"flows transition {name}")

        preconditions = frozenset(_validate_fact_list(raw.get("preconditions"), f"flows.{name}.preconditions"))
        add = frozenset(_validate_fact_list(raw.get("add"), f"flows.{name}.add"))
        remove = frozenset(_validate_fact_list(raw.get("remove"), f"flows.{name}.remove"))
        transitions.append({
            "name": name,
            "preconditions": preconditions,
            "add": add,
            "remove": remove,
            "step": raw_step,
        })

    return {
        "max_states": max_states,
        "max_depth": max_depth,
        "initial_facts": initial_facts,
        "transitions": transitions,
    }


def plan(spec):
    """Run bounded shortest-path BFS from initial_facts to cover reachable transitions."""
    cfg = parse_flows(spec)
    max_states = cfg["max_states"]
    max_depth = cfg["max_depth"]
    initial = cfg["initial_facts"]
    transitions = cfg["transitions"]

    visited = {initial}
    queue = deque([(initial, ())])
    covered_paths = {}

    while queue:
        state, path = queue.popleft()
        for idx, tr in enumerate(transitions):
            if not (tr["preconditions"] <= state):
                continue
            candidate_path = (*path, idx)
            if tr["name"] not in covered_paths:
                covered_paths[tr["name"]] = candidate_path
            if len(candidate_path) < max_depth:
                next_state = (state - tr["remove"]) | tr["add"]
                if next_state not in visited and len(visited) < max_states:
                    visited.add(next_state)
                    queue.append((next_state, candidate_path))

    # Subsume paths that are strict prefixes of another shortest path so chains run minimally.
    all_paths = list(covered_paths.values())
    maximal_paths = []
    for path in all_paths:
        plen = len(path)
        if any(len(other) > plen and other[:plen] == path for other in all_paths):
            continue
        maximal_paths.append(path)

    journeys = []
    journey_transitions = {}
    for path in maximal_paths:
        target_name = transitions[path[-1]]["name"]
        journey_name = f"flow-{target_name}"
        steps = [copy.deepcopy(transitions[idx]["step"]) for idx in path]
        replay.validate_journey_steps(journey_name, steps)
        journeys.append([journey_name, steps])
        journey_transitions[journey_name] = [transitions[idx]["name"] for idx in path]

    covered_transitions = [tr["name"] for tr in transitions if tr["name"] in covered_paths]
    unreachable_transitions = [tr["name"] for tr in transitions if tr["name"] not in covered_paths]
    unresolved = [
        ["unreachable-efsm-transition", name, None]
        for name in unreachable_transitions
    ]

    return {
        "journeys": journeys,
        "journey_transitions": journey_transitions,
        "covered_transitions": covered_transitions,
        "unreachable_transitions": unreachable_transitions,
        "unresolved": unresolved,
        "states_explored": len(visited),
        "max_states": max_states,
        "max_depth": max_depth,
    }


def journeys_dict(plan_result):
    """Normalize planned [[name, steps]] journeys into replay.collect-ready mapping."""
    return {
        name: replay.validate_journey_steps(name, steps)
        for name, steps in plan_result["journeys"]
    }


def replay_plan(config, *, include_configured=True):
    journeys = {}
    vectors = {}
    extra_unresolved = []
    if include_configured:
        if "replay" in config:
            journeys.update(replay.normalize_journeys(config["replay"], allow_empty=True))
        if "vectors" in config:
            vectors.update(replay.normalize_vectors(config["vectors"]))
    if "flows" in config:
        flow_plan = plan(config["flows"])
        flow_journeys = journeys_dict(flow_plan)
        overlap = set(journeys) & set(flow_journeys)
        if overlap:
            raise ValueError(f"flow journey name collides with replay journey: {sorted(overlap)}")
        journeys.update(flow_journeys)
        extra_unresolved.extend(flow_plan["unresolved"])
    return journeys, vectors, extra_unresolved


def replay_policy(config):
    if not {"replay", "vectors", "flows"}.intersection(config):
        return None
    journeys, vectors, _ = replay_plan(config)
    return replay.configured_policy(journeys, vectors)

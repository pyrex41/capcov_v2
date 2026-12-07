"""Prioritize CapCov flows using saved `zword xref-to` JSON pages."""

import argparse
from collections import defaultdict, deque
import json
from pathlib import Path
import tomllib

from capcov import flows, replay_plan


def address(value):
    if type(value) is int and 0 <= value < 2**64:
        return value
    if isinstance(value, str) and value.startswith("0x"):
        return address(int(value, 16))
    raise ValueError(f"expected an address, got {value!r}")


def load_calls(paths, binary_id):
    """Read positive direct-call facts from one pinned reference index."""
    incoming = defaultdict(dict)
    index_id = None
    gaps = set()
    offsets = defaultdict(set)
    expected_offsets = set()
    for path in paths:
        page = json.loads(path.read_text())
        index = page["index"]
        if index["binary_id"] != binary_id:
            raise ValueError(f"{path}: binary ID does not match the model bindings")
        if index_id is None:
            index_id = index["index_id"]
        elif index["index_id"] != index_id:
            raise ValueError(f"{path}: all pages must come from the same reference index")
        target = address(page["target"])
        offsets[target].add(page["offset"])
        if page["next_offset"] is not None:
            expected_offsets.add((target, page["next_offset"]))
        if page["status"] != "complete":
            gaps.update(page.get("incomplete") or [f"reference index is {page['status']}"])
        for row in page["references"]:
            if row["kind"] != "call":
                continue
            caller = address(row["function_address"])
            site = address(row["source"])
            incoming[target][(caller, site)] = {
                "caller": hex(caller),
                "target": hex(target),
                "site": hex(site),
                "bytes": row["bytes"],
                "graph_artifact_id": row["graph_artifact_id"],
            }
    for target in offsets:
        expected_offsets.add((target, 0))
    for target, offset in expected_offsets:
        if offset not in offsets[target]:
            gaps.add(f"missing reference page for {target:#x} at offset {offset}")
    return index_id, incoming, gaps


def paths_to_effect(incoming, effect):
    """Keep one shortest call-path witness per caller; stop at cycles."""
    via = {effect: None}
    todo = deque([effect])
    while todo:
        target = todo.popleft()
        for (caller, _), edge in sorted(incoming.get(target, {}).items()):
            if caller not in via:
                via[caller] = (target, edge)
                todo.append(caller)
    return via


def build_plan(config, bindings, pages):
    flow_plan = flows.plan(config["flows"])
    transition_names = {row["name"] for row in config["flows"]["transitions"]}
    handlers = bindings["handlers"]
    unknown = handlers.keys() - transition_names
    if unknown:
        raise ValueError(f"handler bindings name unknown transitions: {sorted(unknown)}")

    binary_id = bindings["binary_id"]
    index_id, incoming, gaps = load_calls(pages, binary_id)
    matches = defaultdict(list)
    for label, value in sorted(bindings["effects"].items()):
        via = paths_to_effect(incoming, address(value))
        for name, entry in sorted(handlers.items()):
            caller = address(entry)
            if caller not in via:
                continue
            witness = []
            while via[caller] is not None:
                caller, edge = via[caller]
                witness.append(edge)
            matches[name].append({"effect": label, "call_path": witness})

    # A prefix can advance several transitions. Match against the actual transition
    # names along each path rather than only the journey's terminal name.
    selected = []
    deferred = []
    for name, steps in flow_plan["journeys"]:
        reasons = {
            transition: matches[transition]
            for transition in flow_plan["journey_transitions"][name]
            if transition in matches
        }
        if reasons:
            selected.append({"name": name, "steps": steps, "static_hints": reasons})
        else:
            deferred.append(name)
    return {
        "binary_id": binary_id,
        "reference_index_id": index_id,
        "transition_hints": dict(matches),
        "selected": selected,
        "deferred": deferred,
        "unresolved_flows": flow_plan["unresolved"],
        "reference_gaps": sorted(gaps),
        "selected_step_count": sum(len(journey["steps"]) for journey in selected),
        "full_flow_step_count": sum(len(steps) for _, steps in flow_plan["journeys"]),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", type=Path)
    parser.add_argument("bindings", type=Path)
    parser.add_argument("pages", type=Path, nargs="+")
    parser.add_argument("--replay-fragment", type=Path)
    args = parser.parse_args()
    config = tomllib.loads(args.config.read_text())
    bindings = tomllib.loads(args.bindings.read_text())
    report = build_plan(config, bindings, args.pages)
    if args.replay_fragment is not None:
        fragment = replay_plan.fragment([dict(journey, kind="journey") for journey in report["selected"]])
        with args.replay_fragment.open("x") as output:
            output.write(fragment)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()

"""Turn incumbent/candidate impact reports into bounded diagnostic replay waves."""

import json

from . import flows, surfaces


def _impact_shapes(reports):
    shapes = {}
    for report in reports:
        if not isinstance(report, dict):
            raise ValueError("impact report must be a JSON object")
        query = report.get("query")
        if not isinstance(query, list) or not query or query[0] not in {"changed", "affected-by"}:
            raise ValueError("expected a CapCov changed-file or affected-by impact report")
        impacted = report.get("impacted_surfaces")
        if not isinstance(impacted, list):
            raise ValueError("impact report must include impacted_surfaces")
        for surface in impacted:
            shape = surfaces.shape(surface)
            shapes[surfaces.format_surface(shape)] = shape
    return shapes


def _overlap(left, right):
    if left[:2] != right[:2]:
        return False
    if left[0] == "http":
        left_parts, right_parts = left[2].split("/"), right[2].split("/")
        parameter = "{param}"
    elif left[0] == "cli":
        left_parts, right_parts = left[2], right[2]
        parameter = "<param>"
    else:
        return left == right
    return len(left_parts) == len(right_parts) and all(
        a == b or (a == parameter and b != "") or (b == parameter and a != "")
        for a, b in zip(left_parts, right_parts)
    )


def _matching_surfaces(steps, impacted):
    shapes = [surfaces.shape(step["_surface"]) for step in steps]
    return sorted(name for name, target in impacted.items() if any(
        _overlap(shape, target) for shape in shapes
    ))


def plan(config, reports, *, step_budget):
    if step_budget < 1:
        raise ValueError("wave step budget must be positive")
    impacted = _impact_shapes(reports)
    journeys, vectors, unresolved = flows.replay_plan(config)
    groups = {"impacted": [], "remaining": []}
    for kind, items in (("journey", journeys), ("vector", vectors)):
        for name, value in items.items():
            steps = value if kind == "journey" else [value]
            matched = _matching_surfaces(steps, impacted)
            groups["impacted" if matched else "remaining"].append({
                "kind": kind,
                "name": name,
                "steps": [{key: value for key, value in step.items() if not key.startswith("_")}
                          for step in steps],
                "matched_surfaces": matched,
            })

    waves = []
    for priority, items in groups.items():
        wave = None
        for item in items:
            count = len(item["steps"])
            if wave is None or wave["step_count"] + count > step_budget:
                wave = {
                    "number": len(waves) + 1, "priority": priority,
                    "step_count": 0, "items": [],
                }
                waves.append(wave)
            wave["items"].append(item)
            wave["step_count"] += count
    return {
        "impacted_surfaces": sorted(impacted),
        "unresolved_flows": unresolved,
        "total_steps": sum(wave["step_count"] for wave in waves),
        "waves": waves,
    }


def toml_value(value):
    if isinstance(value, dict):
        fields = (f"{toml_value(key)} = {toml_value(item)}" for key, item in value.items())
        return "{ " + ", ".join(fields) + " }"
    if isinstance(value, list):
        return "[" + ", ".join(toml_value(item) for item in value) + "]"
    if type(value) in (str, bool, int):
        return json.dumps(value, ensure_ascii=False).replace("\x7f", "\\u007f")
    if type(value) is float:
        return repr(value)
    raise ValueError(f"unsupported TOML value in replay step: {value!r}")


def fragment(items):
    journeys = []
    vectors = []
    for item in items:
        name = toml_value(item["name"])
        if item["kind"] == "journey":
            journeys.append(f'[replay.journeys.{name}]\nsteps = {toml_value(item["steps"])}\n')
        else:
            vectors.append(f'{name} = {toml_value(item["steps"][0])}\n')
    # Vector assignments must be under one table, regardless of journey order.
    if vectors:
        journeys.append("[vectors]\n" + "".join(vectors))
    return "\n".join(journeys)

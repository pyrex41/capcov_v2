"""Recover conditional Python call edges from literal registries."""

import ast
from collections import defaultdict
import math

from . import evidence

SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)
FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)


def entries(spec):
    configured = spec.get("python", [])
    if not isinstance(configured, list):
        raise ValueError("environment.python must be an array of recovery entries")
    for entry in configured:
        if not isinstance(entry, dict) or set(entry) != {"file", "config", "variable", "caller"}:
            raise ValueError("environment.python requires file, config, variable, and caller")
        for field in ("variable", "caller"):
            if not isinstance(entry[field], str) or not entry[field].isidentifier():
                raise ValueError(f"environment.python.{field} must be a Python identifier")
        yield {**entry, **{field: evidence.source_file(entry[field]) for field in ("file", "config")}}


def _body(nodes):
    for node in nodes:
        yield node
        if not isinstance(node, SCOPES):
            yield from _body(ast.iter_child_nodes(node))


def _bound_name(node):
    if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
        return node.id
    if isinstance(node, (ast.arg, ast.alias)):
        return node.arg if isinstance(node, ast.arg) else node.asname or node.name.split(".")[0]
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef,
                         ast.ExceptHandler, ast.MatchAs, ast.MatchStar,
                         ast.TypeVar, ast.ParamSpec, ast.TypeVarTuple)):
        return node.name
    if isinstance(node, ast.MatchMapping):
        return node.rest
    return None


def _resolve(entry, files):
    filename = entry["file"]
    variable = entry["variable"]
    caller = entry["caller"]

    def location(node):
        return {"file": filename, "line": node.lineno, "column": node.col_offset + 1}

    raw = files[filename]
    config_raw = files[entry["config"]]
    result = {
        **entry, "calls": [],
        "input_sha256": {filename: evidence.digest(raw), entry["config"]: evidence.digest(config_raw)},
    }
    try:
        tree = ast.parse(raw, filename=filename)
        config = evidence.parse(config_raw)
    except (SyntaxError, ValueError):
        return {**result, "unresolved": "Python source or JSON config could not be parsed"}
    if not isinstance(config, dict):
        return {**result, "unresolved": "JSON config must be an object"}

    functions = defaultdict(list)
    registries = defaultdict(list)
    for node in tree.body:
        if isinstance(node, FUNCTIONS):
            functions[node.name].append(node)
        if (isinstance(node, ast.Assign) and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name) and isinstance(node.value, ast.Dict)):
            registries[node.targets[0].id].append(node)

    owners = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
    bindings = defaultdict(list)
    loads = defaultdict(list)
    for node in ast.walk(tree):
        name = _bound_name(node)
        if name is not None:
            bindings[name].append(node)
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            loads[node.id].append(node)

    if len(functions[caller]) != 1 or len(bindings[caller]) != 1 or bindings["*"]:
        return {**result, "unresolved": "caller is missing or its binding is ambiguous"}
    fn, = functions[caller]
    result["caller_source"] = location(fn)
    for node in _body(fn.body):
        if (not isinstance(node, ast.Call) or not isinstance(node.func, ast.Subscript)
                or not isinstance(node.func.value, ast.Name)):
            continue
        sub = node.func
        registry = sub.value.id
        if registry not in registries:
            continue
        call = {"source": location(node), "registry": registry, "candidates": []}
        result["calls"].append(call)
        assignments = registries[registry]
        options = []
        for assignment in assignments:
            for key, target in zip(assignment.value.keys, assignment.value.values):
                if (isinstance(key, ast.Constant) and type(key.value) is str
                        and isinstance(target, ast.Name) and functions.get(target.id)):
                    options.append((key.value, target.id))
                    call["candidates"].extend(
                        {"key": key.value, "target": target.id, "source": location(definition)}
                        for definition in functions[target.id]
                    )
        selector = sub.slice
        valid_selector = (
            isinstance(selector, ast.Subscript) and isinstance(selector.value, ast.Name)
            and selector.value.id == variable and isinstance(selector.slice, ast.Constant)
            and type(selector.slice.value) is str
        )
        if valid_selector:
            key = selector.slice.value
            call["config_key"] = key
            if key in config:
                value = config[key]
                if type(value) in (str, int, bool, type(None)) or type(value) is float and math.isfinite(value):
                    call["selected_value"] = value
        if len(assignments) != 1 or bindings[registry] != assignments[0].targets:
            reason = "registry is shadowed or reassigned"
        elif len(options) != len(assignments[0].value.keys) or len(dict(options)) != len(options):
            reason = "registry is not a literal dictionary of unique string keys to local functions"
        elif any(not _direct_dispatch(load, owners) for load in loads[registry]):
            reason = "registry has a visible mutation or escape"
        elif not valid_selector:
            reason = "unsupported registry selector"
        elif _unstable_config(variable, bindings, loads, owners):
            reason = "config variable is shadowed, reassigned, mutated, or escapes"
        elif "selected_value" not in call:
            reason = "config key is missing or its value is not scalar"
        elif type(call["selected_value"]) is not str or call["selected_value"] not in dict(options):
            reason = "selected config value has no registry target"
        else:
            target = dict(options)[call["selected_value"]]
            definition = functions[target][0]
            if (len(bindings[target]) == 1 and not definition.decorator_list
                    and definition.lineno < assignments[0].lineno):
                call["target"] = {"name": target, **location(definition)}
                continue
            reason = "selected function binding is not stable"
        call["unresolved"] = reason

    if not result["calls"]:
        result["unresolved"] = "no registry dispatch found in caller"
    elif len(result["calls"]) != 1 or "unresolved" in result["calls"][0]:
        result["unresolved"] = "expected one uniquely resolved registry dispatch"
    return result


def _direct_dispatch(load, owners):
    lookup = owners[load]
    if not isinstance(lookup, ast.Subscript) or lookup.value is not load:
        return False
    parent = owners[lookup]
    return isinstance(parent, ast.Call) and parent.func is lookup


LITERAL_CONFIG = (ast.Dict, ast.List, ast.Tuple, ast.Set, ast.Constant)


def _unstable_config(variable, bindings, loads, owners):
    assigned = bindings[variable]
    if assigned:
        node = assigned[0]
        if len(assigned) != 1 or not isinstance(node, (ast.Name, ast.alias)):
            return True
        owner = owners[node]
        if not isinstance(owners.get(owner), ast.Module):
            return True
        if isinstance(node, ast.Name):
            if not isinstance(node.ctx, ast.Store) or not isinstance(owner, (ast.Assign, ast.AnnAssign)):
                return True
            if isinstance(owner, ast.Assign) and len(owner.targets) != 1:
                return True
            if owner.value is None or isinstance(owner.value, LITERAL_CONFIG):
                return True
    return any(
        not isinstance(owners[node], ast.Subscript) or owners[node].value is not node
        or not isinstance(owners[node].ctx, ast.Load)
        for node in loads[variable]
    )


def _extract_facts_and_unresolved(findings):
    facts = []
    unresolved = []
    for finding in findings:
        filename = finding["file"]
        caller = finding["caller"]
        if "unresolved" not in finding:
            call = finding["calls"][0]
            caller_sym = f"local:{filename}:{caller}"
            target_sym = f"local:{filename}:{call['target']['name']}"
            line = call["source"]["line"]
            facts.append({
                "rel": "call_edge",
                "args": [caller_sym, target_sym, "config-recovered", filename, line],
            })
        else:
            detail = finding["unresolved"]
            if finding.get("calls"):
                first_call = finding["calls"][0]
                line = first_call["source"]["line"]
                reason = first_call.get("unresolved", detail)
                detail = f"{caller}@L{line}: {reason}"
            else:
                detail = f"{caller}: {detail}"
            unresolved.append(["env-recovery-unresolved", filename, detail])
    return facts, unresolved


def collect(configured, files):
    findings = [_resolve(entry, files) for entry in configured]
    return _extract_facts_and_unresolved(findings)

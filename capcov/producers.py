"""Tree-sitter route discovery and HAR observation."""

from pathlib import Path, PurePosixPath
from urllib.parse import urlsplit

from .evidence import parse, producer_identity
from .http import origin, surface

CODE = Path(__file__).read_bytes()
STATIC = producer_identity("static", "treesitter-go-routes", CODE)
PROFILE_STATIC = producer_identity("static", "treesitter-route-profiles", CODE)
OBSERVE = producer_identity("observe", "har", CODE)

def discover(files, adapters, locations=None):
    facts, blind = [], []
    for adapter in adapters:
        selected = {
            name: data for name, data in files.items()
            if any(PurePosixPath(name).full_match(pattern) for pattern in adapter["globs"])
        }
        if adapter["language"] == "go" and "candidate_query" not in adapter:
            rows, gaps = _discover_go(selected, adapter, locations)
        else:
            rows, gaps = _discover_profile(selected, adapter, locations)
        facts.extend(rows)
        blind.extend(gaps)
    return facts, blind


def add_route(facts, locations, identity, handler, path, line):
    row = [identity, handler.text.decode("utf-8"), path, line]
    facts.append(row)
    if locations is not None:
        start, end = handler.start_point, handler.end_point
        key = (tuple(identity), row[1], path, line)
        locations.setdefault(key, set()).add((start.row, start.column, end.row, end.column))


def _discover_profile(files, adapter, locations):
    import ast

    from tree_sitter import Parser, Query, QueryCursor
    from tree_sitter_language_pack import get_language

    name = adapter["language"]
    language = get_language(name)
    parser = Parser(language)
    query = Query(language, adapter["query"])
    candidates = Query(language, adapter["candidate_query"])
    suffixes = tuple(adapter["suffixes"])
    facts, blind = [], []
    sources = [(path, data) for path, data in sorted(files.items()) if path.endswith(suffixes)]
    if not sources:
        return facts, [[f"no-{name}-sources", None, None]]
    for path, data in sources:
        root = parser.parse(data).root_node
        if root.has_error:
            blind.append([f"{name}-parse-error", path, 1])
        classified = set()
        for _, captures in QueryCursor(query).matches(root):
            routes = captures.get("route", [])
            paths = captures.get("path", [])
            handlers = captures.get("handler", [])
            methods = captures.get("method", [])
            if any(len(nodes) != 1 for nodes in (routes, paths, handlers)) or len(methods) > 1:
                raise ValueError("profile query requires one @route, @path, and @handler, and at most one @method")
            route, = routes
            classified.add(route.id)
            line = route.start_point.row + 1
            try:
                raw = paths[0].text
                try:
                    literal = parse(raw)
                except ValueError:
                    literal = ast.literal_eval(raw.decode("utf-8")) if name == "python" else None
                if not isinstance(literal, str):
                    raise ValueError("route path must be a string literal")
                method, pattern = (
                    (methods[0].text.decode("utf-8").upper(), literal)
                    if methods else literal.split(" ", 1)
                )
                identity = surface(method, pattern, template=True)
            except (ValueError, SyntaxError):
                blind.append(["unsupported-route-pattern", path, line])
                continue
            add_route(facts, locations, identity, handlers[0], path, line)
        for route in QueryCursor(candidates).captures(root).get("route", []):
            if route.id not in classified:
                blind.append(["unclassified-route-call", path, route.start_point.row + 1])
    return facts, blind


def _discover_go(files, adapter, locations):
    from tree_sitter import Language, Parser, Query, QueryCursor
    import tree_sitter_go

    language = Language(tree_sitter_go.language())
    parser = Parser(language)
    query = Query(language, adapter["query"])
    calls = Query(language, """
      (call_expression function: (identifier) @fn
        (#eq? @fn "route")) @route
      (call_expression function: (selector_expression
        operand: (identifier) @package field: (field_identifier) @fn)
        (#eq? @package "http")
        (#match? @fn "^Handle(Func)?$")) @route
    """)
    facts, blind = [], []
    for name, data in sorted(files.items()):
        if not name.endswith(".go"):
            continue
        root = parser.parse(data).root_node
        if root.has_error:
            blind.append(["go-parse-error", name, 1])
        captured = set()
        for _, captures in QueryCursor(query).matches(root):
            paths, handlers = captures.get("path", []), captures.get("handler", [])
            if len(paths) != 1 or len(handlers) != 1:
                raise ValueError("route query must capture one path and one handler")
            node = paths[0]
            route = node
            while route is not None and route.type != "call_expression":
                route = route.parent
            if route is None:
                raise ValueError("route query captured a path outside a call")
            captured.add(route.id)
            try:
                literal = parse(node.text)
                if not isinstance(literal, str):
                    raise ValueError("route pattern must be a string")
                method, path = literal.split(" ", 1)
                identity = surface(method, path, template=True)
            except ValueError:
                blind.append(["unsupported-route-pattern", name, node.start_point.row + 1])
                continue
            add_route(facts, locations, identity, handlers[0], name, node.start_point.row + 1)
        for route in QueryCursor(calls).captures(root).get("route", []):
            # The reference's route wrapper forwards its own pattern to net/http.
            # Only accept that forwarding call inside the named wrapper.
            function = route.parent
            while function is not None and function.type != "function_declaration":
                function = function.parent
            if function is not None and function.child_by_field_name("name").text == b"route":
                continue
            if route.id not in captured:
                blind.append(["unclassified-route-call", name, route.start_point.row + 1])
    if not any(name.endswith(".go") for name in files):
        blind.append(["no-go-sources", None, None])
    return facts, blind


def observe(data, expected_origin):
    har = parse(data)
    entries = har["log"]["entries"]
    if not isinstance(entries, list):
        raise ValueError("HAR log.entries must be a list")
    facts, blind = [], []
    for entry in entries:
        try:
            request, response = entry["request"], entry["response"]
            url = request["url"]
            if not isinstance(url, str):
                raise ValueError("HAR URL must be a string")
            if origin(url) != expected_origin:
                continue
            status = response["status"]
            if type(status) is not int or not 200 <= status < 400:
                blind.append(["unsuccessful-har-response", None, None])
                continue
            facts.append([surface(request["method"], urlsplit(url).path or "/"), status])
        except (KeyError, TypeError, ValueError):
            blind.append(["unclassified-har-entry", None, None])
    return facts, blind

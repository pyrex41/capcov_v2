"""Go route discovery and HAR observation."""

from pathlib import Path
from urllib.parse import urlsplit

from .evidence import parse, producer_identity
from .http import origin, surface

CODE = Path(__file__).read_bytes()
STATIC = producer_identity("static", "treesitter-go-routes", CODE)
OBSERVE = producer_identity("observe", "har", CODE)

def discover(files, adapter):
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
            facts.append([identity, handlers[0].text.decode("utf-8"), name, node.start_point.row + 1])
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

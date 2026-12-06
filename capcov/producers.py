"""Tree-sitter surface, branch, call-graph, and store discovery plus HAR/CLI/RPC/branch observers."""

from collections import defaultdict
from glob import translate
from pathlib import Path, PurePosixPath
import re
from urllib.parse import urlsplit

from . import evidence, gofold
from .evidence import parse, producer_identity
from .surfaces import normalize_ignore_pattern, origin, parse_surface, surface

CODE = Path(__file__).read_bytes()
STATIC = producer_identity("static", "treesitter-v2", CODE)
PROFILE_STATIC = producer_identity("static", "treesitter-route-profiles", CODE)
OBSERVE = producer_identity("observe", "observe-v2", CODE)
OBSERVE_HAR = producer_identity("observe", "har-v2", CODE)
OBSERVE_CLI = producer_identity("observe", "cli-v2", CODE)
OBSERVE_RPC = producer_identity("observe", "rpc-v2", CODE)
OBSERVE_BRANCH = producer_identity("observe", "branch-trace-v2", CODE)
OBSERVE_OTLP = producer_identity("observe", "otlp-v2", CODE)

_DEFAULT_SUFFIXES = {
    "go": (".go",),
    "python": (".py",),
    "typescript": (".ts", ".tsx"),
    "javascript": (".js", ".jsx"),
    "rust": (".rs",),
}

_GO_BUILTINS = frozenset({
    "append", "cap", "clear", "close", "complex", "copy", "delete", "imag",
    "len", "make", "max", "min", "new", "panic", "print", "println", "real", "recover",
})

_GO_STDLIB_PKGS = frozenset({
    "bufio", "bytes", "context", "crypto", "database", "encoding", "errors", "flag",
    "fmt", "http", "io", "json", "log", "math", "net", "os", "path", "filepath",
    "reflect", "regexp", "runtime", "slices", "sort", "sql", "strconv", "strings",
    "sync", "syscall", "testing", "time", "unicode", "url", "utf8", "xml",
})

_PY_BUILTINS = frozenset({
    "abs", "all", "any", "ascii", "bin", "bool", "breakpoint", "bytearray", "bytes",
    "callable", "chr", "classmethod", "compile", "complex", "delattr", "dict", "dir",
    "divmod", "enumerate", "filter", "float", "format", "frozenset", "hasattr", "hash",
    "help", "hex", "id", "input", "int", "isinstance", "issubclass", "iter", "len",
    "list", "locals", "map", "max", "memoryview", "min", "next", "object", "oct",
    "open", "ord", "pow", "print", "property", "range", "repr", "reversed", "round",
    "set", "setattr", "slice", "sorted", "staticmethod", "str", "sum", "super",
    "tuple", "type", "vars", "zip", "Exception", "ValueError", "TypeError",
    "KeyError", "RuntimeError", "IndexError", "AttributeError",
})

_PY_STDLIB_MODULES = frozenset({
    "abc", "argparse", "ast", "asyncio", "base64", "collections", "contextlib",
    "copy", "csv", "dataclasses", "datetime", "decimal", "enum", "fcntl", "functools",
    "glob", "gzip", "hashlib", "hmac", "http", "inspect", "io", "itertools", "json",
    "logging", "math", "os", "pathlib", "pickle", "platform", "re", "secrets",
    "selectors", "shutil", "signal", "socket", "sqlite3", "stat", "string", "struct",
    "subprocess", "sys", "tempfile", "textwrap", "threading", "time", "tomllib",
    "traceback", "typing", "unittest", "urllib", "uuid", "warnings", "xml", "zlib",
})


def _clean_single_line(text, fallback=""):
    cleaned = re.sub(r"[\r\n\0]+", " ", text).strip()
    return cleaned or fallback


def _location_key(identity, handler_text, path, line):
    return (evidence.canonical(identity), handler_text, path, line)


def _get_ts_language(name):
    from tree_sitter import Language
    if name == "go":
        import tree_sitter_go
        return Language(tree_sitter_go.language())
    from tree_sitter_language_pack import get_language
    return get_language(name)


def _decode_string_node(node, lang_name):
    import ast
    raw = node.text
    try:
        val = parse(raw)
        if isinstance(val, str):
            return val
    except ValueError:
        pass
    text = raw.decode("utf-8", errors="replace")
    if lang_name == "python":
        try:
            val = ast.literal_eval(text)
            if isinstance(val, str):
                return val
        except (ValueError, SyntaxError):
            pass
    elif lang_name == "go":
        if len(text) >= 2 and text[0] == "`" and text[-1] == "`":
            return text[1:-1]
    elif len(text) >= 2 and text[0] == text[-1] and text[0] in {"'", '"'}:
        return text[1:-1]
    return None


def _compose_mount_prefix(prefix, path):
    if not prefix or prefix == "/":
        return path
    base = prefix.rstrip("/")
    if not base.startswith("/"):
        raise ValueError("mount_prefix must start with '/'")
    if not path.startswith("/"):
        return f"{base}/{path}"
    return f"{base}{path}"


def _extract_file_functions(lang_name, root, rel_path):
    """Extract function/method definitions with spans and metadata for a single file."""
    funcs = []

    def walk(node, class_name=None):
        if lang_name == "go":
            if node.type == "function_declaration":
                name_node = node.child_by_field_name("name")
                if name_node is not None:
                    name = name_node.text.decode("utf-8")
                    funcs.append({
                        "name": name,
                        "qual_name": name,
                        "sym": f"local:{rel_path}:{name}",
                        "file": rel_path,
                        "start_byte": node.start_byte,
                        "end_byte": node.end_byte,
                        "start_line": node.start_point.row + 1,
                        "end_line": node.end_point.row + 1,
                        "name_span": (
                            name_node.start_point.row, name_node.start_point.column,
                            name_node.end_point.row, name_node.end_point.column,
                        ),
                        "node": node,
                    })
            elif node.type == "method_declaration":
                name_node = node.child_by_field_name("name")
                if name_node is not None:
                    name = name_node.text.decode("utf-8")
                    recv_type = _go_receiver_type(node.child_by_field_name("receiver"))
                    qual_name = f"{recv_type}.{name}" if recv_type else name
                    funcs.append({
                        "name": name,
                        "qual_name": qual_name,
                        "recv_type": recv_type,
                        "sym": f"local:{rel_path}:{qual_name}",
                        "file": rel_path,
                        "start_byte": node.start_byte,
                        "end_byte": node.end_byte,
                        "start_line": node.start_point.row + 1,
                        "end_line": node.end_point.row + 1,
                        "name_span": (
                            name_node.start_point.row, name_node.start_point.column,
                            name_node.end_point.row, name_node.end_point.column,
                        ),
                        "node": node,
                    })
            for child in node.named_children:
                walk(child)
            return

        if lang_name == "python":
            if node.type == "class_definition":
                cname_node = node.child_by_field_name("name")
                cname = cname_node.text.decode("utf-8") if cname_node is not None else class_name
                body = node.child_by_field_name("body")
                if body is not None:
                    for child in body.named_children:
                        walk(child, cname)
                return
            if node.type == "function_definition":
                name_node = node.child_by_field_name("name")
                if name_node is not None:
                    name = name_node.text.decode("utf-8")
                    qual_name = f"{class_name}.{name}" if class_name else name
                    funcs.append({
                        "name": name,
                        "qual_name": qual_name,
                        "class_name": class_name,
                        "sym": f"local:{rel_path}:{qual_name}",
                        "file": rel_path,
                        "start_byte": node.start_byte,
                        "end_byte": node.end_byte,
                        "start_line": node.start_point.row + 1,
                        "end_line": node.end_point.row + 1,
                        "name_span": (
                            name_node.start_point.row, name_node.start_point.column,
                            name_node.end_point.row, name_node.end_point.column,
                        ),
                        "node": node,
                    })
            for child in node.named_children:
                walk(child, None)
            return

        # Generic fallback (TypeScript, JavaScript, Rust, etc.)
        if node.type in {
            "function_declaration", "method_definition", "function_item",
            "function_definition", "method_declaration",
        }:
            name_node = node.child_by_field_name("name")
            if name_node is not None:
                name = name_node.text.decode("utf-8")
                qual_name = f"{class_name}.{name}" if class_name else name
                funcs.append({
                    "name": name,
                    "qual_name": qual_name,
                    "sym": f"local:{rel_path}:{qual_name}",
                    "file": rel_path,
                    "start_byte": node.start_byte,
                    "end_byte": node.end_byte,
                    "start_line": node.start_point.row + 1,
                    "end_line": node.end_point.row + 1,
                    "name_span": (
                        name_node.start_point.row, name_node.start_point.column,
                        name_node.end_point.row, name_node.end_point.column,
                    ),
                    "node": node,
                })
        for child in node.named_children:
            walk(child, class_name)

    walk(root)
    return funcs


def _go_receiver_type(receiver_node):
    if receiver_node is None:
        return None
    for child in receiver_node.named_children:
        if child.type == "parameter_declaration":
            t = child.child_by_field_name("type")
            while t is not None and t.type == "pointer_type":
                t = t.named_child(0) if t.named_child_count else None
            if t is not None and t.type == "type_identifier":
                return t.text.decode("utf-8")
    return None


def _go_strip_type_name(type_node):
    if type_node is None:
        return None, False
    if type_node.type == "interface_type":
        return None, True
    if type_node.type == "function_type":
        return "__func__", False
    while type_node is not None and type_node.type == "pointer_type":
        type_node = type_node.named_child(0) if type_node.named_child_count else None
    if type_node is not None and type_node.type == "type_identifier":
        return type_node.text.decode("utf-8"), False
    if type_node is not None and type_node.type == "qualified_type":
        return type_node.text.decode("utf-8"), False
    return None, False


def _collect_go_types(root):
    interfaces = set()
    struct_fields = defaultdict(dict)
    pkg_aliases = set()
    for node in root.named_children:
        if node.type == "import_declaration":
            for child in node.named_children:
                specs = child.named_children if child.type == "import_spec_list" else [child]
                for spec in specs:
                    if spec.type != "import_spec":
                        continue
                    path_node = spec.child_by_field_name("path")
                    if path_node is None:
                        continue
                    imp_path = path_node.text.decode("utf-8").strip('"`')
                    name_node = spec.child_by_field_name("name")
                    alias = name_node.text.decode("utf-8") if name_node is not None else imp_path.rsplit("/", 1)[-1]
                    if imp_path.split("/")[0] in _GO_STDLIB_PKGS or imp_path in _GO_STDLIB_PKGS:
                        pkg_aliases.add(alias)
        elif node.type == "type_declaration":
            for spec in node.named_children:
                if spec.type != "type_spec":
                    continue
                name_node = spec.child_by_field_name("name")
                type_node = spec.child_by_field_name("type")
                if name_node is None or type_node is None:
                    continue
                tname = name_node.text.decode("utf-8")
                if type_node.type == "interface_type":
                    interfaces.add(tname)
                elif type_node.type == "struct_type":
                    for child in type_node.named_children:
                        if child.type == "field_declaration_list":
                            for fdecl in child.named_children:
                                if fdecl.type != "field_declaration":
                                    continue
                                ftype_node = fdecl.child_by_field_name("type")
                                ftype_name, is_iface = _go_strip_type_name(ftype_node)
                                for fname_node in fdecl.children_by_field_name("name"):
                                    fname = fname_node.text.decode("utf-8")
                                    struct_fields[tname][fname] = ("interface" if is_iface else ftype_name)
    return interfaces, struct_fields, pkg_aliases


def _enclosing_func(funcs, byte_offset):
    best = None
    for fn in funcs:
        if fn["start_byte"] <= byte_offset <= fn["end_byte"]:
            if best is None or (fn["end_byte"] - fn["start_byte"]) < (best["end_byte"] - best["start_byte"]):
                best = fn
    return best


def _resolve_handler_fn(handler_node, handler_text, file_path, funcs_by_file, funcs_by_name, funcs_by_qual):
    # Direct identifier match in same file first, then globally
    candidates = [fn for fn in funcs_by_file.get(file_path, ()) if fn["name"] == handler_text or fn["qual_name"] == handler_text]
    if len(candidates) == 1:
        return candidates[0]
    if handler_text in funcs_by_qual and len(funcs_by_qual[handler_text]) == 1:
        return funcs_by_qual[handler_text][0]
    if handler_text in funcs_by_name and len(funcs_by_name[handler_text]) == 1:
        return funcs_by_name[handler_text][0]
    if "." in handler_text:
        tail = handler_text.rsplit(".", 1)[-1]
        same_file = [fn for fn in funcs_by_file.get(file_path, ()) if fn["name"] == tail]
        if len(same_file) == 1:
            return same_file[0]
        if tail in funcs_by_name and len(funcs_by_name[tail]) == 1:
            return funcs_by_name[tail][0]
    return None


def _fold_route(route, rel_path, adapter, go_packages, surface_kind, mounts):
    """(handler text, identities) for a candidate route call folded to an exact pattern set, else None."""
    if go_packages is None or surface_kind != "http":
        return None
    package = go_packages.get(str(PurePosixPath(rel_path).parent))
    patterns = gofold.fold_call(route, package) if package is not None else None
    if patterns is None:
        return None
    identities = []
    for pattern in patterns:
        parts = pattern.split(" ", 1)
        if len(parts) != 2 or not parts[0].isupper() or not parts[1].startswith("/"):
            return None  # a method-less or malformed pattern: leave the whole site blind
        try:
            path = _compose_mount_prefix(_resolve_mount_prefix(adapter, rel_path, route, mounts), parts[1])
            identities.append(surface("http", parts[0], path, template=True))
        except (ValueError, SyntaxError):
            return None
    function = route.child_by_field_name("function")
    name = function.child_by_field_name("field") if function is not None and function.type == "selector_expression" else function
    return f"folded:{_clean_single_line(name.text.decode('utf-8'), 'handler')}", identities


def add_route(facts, locations, identity, handler, path, line):
    if isinstance(handler, str):
        handler_text = _clean_single_line(handler, "handler")
        span = None
    else:
        handler_text = _clean_single_line(handler.text.decode("utf-8"), "handler")
        start, end = handler.start_point, handler.end_point
        span = (start.row, start.column, end.row, end.column)
    facts.append({"rel": "static_surface", "args": [identity, handler_text, path, line]})
    if locations is not None and span is not None:
        key = _location_key(identity, handler_text, path, line)
        locations.setdefault(key, set()).add(span)
    return handler_text


def _parse_surface_from_captures(captures, surface_kind, lang_name, mount_prefix, path_str, handler_text):
    if surface_kind == "http":
        paths = captures.get("path", [])
        methods = captures.get("method", [])
        if len(paths) != 1 or len(methods) > 1:
            raise ValueError("http route query requires @path and at most one @method")
        literal = _decode_string_node(paths[0], lang_name)
        if not isinstance(literal, str):
            raise ValueError("route pattern must be a string literal")
        if methods:
            method_text = _decode_string_node(methods[0], lang_name) or methods[0].text.decode("utf-8")
            method, pattern = method_text.upper(), literal
        else:
            method, pattern = literal.split(" ", 1)
        pattern = _compose_mount_prefix(mount_prefix, pattern)
        return surface("http", method, pattern, template=True), paths[0]

    if surface_kind == "cli":
        sub_nodes = captures.get("subcommand", captures.get("subcommands", captures.get("path", [])))
        arg_nodes = captures.get("args", [])
        if len(sub_nodes) != 1:
            raise ValueError("cli query requires @subcommand or @path")
        raw_sub = _decode_string_node(sub_nodes[0], lang_name) or sub_nodes[0].text.decode("utf-8")
        if raw_sub.startswith("cli:") or raw_sub.startswith("cli ") or raw_sub.startswith("["):
            return parse_surface(raw_sub, template=True), sub_nodes[0]
        subs = raw_sub.split()
        args = []
        if arg_nodes:
            raw_args = _decode_string_node(arg_nodes[0], lang_name) or arg_nodes[0].text.decode("utf-8")
            args = raw_args.split()
        return surface("cli", subs, args, template=True), sub_nodes[0]

    if surface_kind == "rpc":
        svc_nodes = captures.get("service", [])
        meth_nodes = captures.get("method", [])
        path_nodes = captures.get("path", [])
        if svc_nodes and meth_nodes:
            svc = _decode_string_node(svc_nodes[0], lang_name) or svc_nodes[0].text.decode("utf-8")
            meth = _decode_string_node(meth_nodes[0], lang_name) or meth_nodes[0].text.decode("utf-8")
            return surface("rpc", svc, meth, template=True), svc_nodes[0]
        if len(path_nodes) == 1:
            raw = _decode_string_node(path_nodes[0], lang_name) or path_nodes[0].text.decode("utf-8")
            if raw.startswith("rpc:") or raw.startswith("rpc "):
                return parse_surface(raw, template=True), path_nodes[0]
            return parse_surface(f"rpc:{raw}", template=True), path_nodes[0]
        raise ValueError("rpc query requires @service + @method or @path")

    if surface_kind == "fn":
        mod_nodes = captures.get("module", [])
        sym_nodes = captures.get("symbol", [])
        path_nodes = captures.get("path", [])
        if len(path_nodes) == 1 and not mod_nodes and not sym_nodes:
            raw = _decode_string_node(path_nodes[0], lang_name) or path_nodes[0].text.decode("utf-8")
            if raw.startswith("fn:") or raw.startswith("fn "):
                return parse_surface(raw, template=True), path_nodes[0]
            return parse_surface(f"fn:{raw}", template=True), path_nodes[0]
        default_mod = PurePosixPath(path_str).with_suffix("").as_posix().replace("/", ".")
        mod = (_decode_string_node(mod_nodes[0], lang_name) or mod_nodes[0].text.decode("utf-8")) if mod_nodes else default_mod
        sym = (_decode_string_node(sym_nodes[0], lang_name) or sym_nodes[0].text.decode("utf-8")) if sym_nodes else handler_text
        anchor = (sym_nodes or mod_nodes or captures.get("handler", captures.get("route", [])))[0]
        return surface("fn", mod, sym, template=True), anchor

    raise ValueError(f"unsupported adapter surface_kind: {surface_kind}")


def _go_forwarding_calls(root):
    if root.has_error:
        return set()
    declarations = [node for node in root.named_children if node.type == "import_declaration"]
    imports = [
        spec for declaration in declarations
        for node in declaration.named_children
        for spec in (node.named_children if node.type == "import_spec_list" else [node])
        if spec.type == "import_spec"
    ]
    if not any(
        spec.child_by_field_name("path") is not None
        and spec.child_by_field_name("path").text in {b'"net/http"', b"`net/http`"}
        and (spec.child_by_field_name("name") is None or spec.child_by_field_name("name").text == b"http")
        for spec in imports
    ):
        return set()

    skipped = set()
    for function in root.named_children:
        if function.type != "function_declaration":
            continue
        fn_name = function.child_by_field_name("name")
        if fn_name is None or fn_name.text != b"route":
            continue
        body = function.child_by_field_name("body")
        if body is None or function.child_by_field_name("type_parameters") is not None:
            continue
        params_node = function.child_by_field_name("parameters")
        if params_node is None:
            continue
        params = [node for node in params_node.named_children if node.type != "comment"]
        if any(param.type != "parameter_declaration" for param in params):
            continue
        names = [name.text for param in params for name in param.children_by_field_name("name")]
        if len(names) != 2 or len(set(names)) != 2 or set(names) & {b"http", b"_"}:
            continue
        if function.child_by_field_name("result") is not None:
            continue
        statements = next((node for node in body.named_children if node.type == "statement_list"), None)
        if statements is None:
            continue
        first = next((node for node in statements.named_children if node.type != "comment"), None)
        if first is None or first.type != "expression_statement":
            continue
        call = first.named_child(0)
        if call is None or call.type != "call_expression":
            continue
        target = call.child_by_field_name("function")
        if target is None or target.type != "selector_expression" or (
            target.child_by_field_name("operand") is None
            or target.child_by_field_name("operand").type != "identifier"
            or target.child_by_field_name("operand").text != b"http"
            or target.child_by_field_name("field") is None
            or target.child_by_field_name("field").text not in {b"Handle", b"HandleFunc"}
        ):
            continue
        args = [arg for arg in call.child_by_field_name("arguments").named_children if arg.type != "comment"]
        if [arg.text for arg in args] == names and all(arg.type == "identifier" for arg in args):
            skipped.add(call.id)
    return skipped


def _resolve_mount_prefix(adapter, path, route_node, mounts):
    prefix = adapter.get("mount_prefix", "")
    if mounts:
        if isinstance(mounts, dict):
            # Mapping of router_var or file -> prefix
            if path in mounts:
                prefix = _compose_mount_prefix(mounts[path], prefix) if prefix else mounts[path]
        else:
            for item in mounts:
                if not isinstance(item, dict):
                    continue
                mp = item.get("prefix") or item.get("mount_prefix")
                if not mp:
                    continue
                if "file" in item and item["file"] != path:
                    continue
                if "globs" in item and not any(PurePosixPath(path).full_match(g) for g in item["globs"]):
                    continue
                if "router" in item:
                    fn_node = route_node.child_by_field_name("function") if route_node is not None else None
                    op_node = fn_node.child_by_field_name("operand") if fn_node is not None else None
                    if op_node is None or op_node.text.decode("utf-8") != item["router"]:
                        continue
                prefix = _compose_mount_prefix(mp, prefix) if prefix else mp
    return prefix


def _extract_go_calls_in_func(
    fn_info, rel_path, interfaces, struct_fields, stdlib_pkgs,
    funcs_by_file, funcs_by_name, funcs_by_qual, methods_by_recv_name,
    route_call_ids, resolved_sites, facts,
):
    caller_sym = fn_info["sym"]
    node = fn_info["node"]
    func_vars = set()
    iface_vars = set()
    var_types = {}

    # Collect parameter and local variable types
    def scan_vars(n):
        if n.type == "parameter_declaration":
            tname, is_iface = _go_strip_type_name(n.child_by_field_name("type"))
            for name_node in n.children_by_field_name("name"):
                vname = name_node.text.decode("utf-8")
                if tname == "__func__":
                    func_vars.add(vname)
                elif is_iface or (tname and tname in interfaces):
                    iface_vars.add(vname)
                elif tname:
                    var_types[vname] = tname
        elif n.type == "var_spec":
            tname, is_iface = _go_strip_type_name(n.child_by_field_name("type"))
            val = n.child_by_field_name("value")
            if val is not None and val.type == "func_literal":
                tname = "__func__"
            for name_node in n.children_by_field_name("name"):
                vname = name_node.text.decode("utf-8")
                if tname == "__func__":
                    func_vars.add(vname)
                elif is_iface or (tname and tname in interfaces):
                    iface_vars.add(vname)
                elif tname:
                    var_types[vname] = tname
        elif n.type == "short_var_declaration":
            left = n.child_by_field_name("left")
            right = n.child_by_field_name("right")
            if left is not None and right is not None:
                lhs_names = [c.text.decode("utf-8") for c in left.named_children if c.type == "identifier"]
                rhs_exprs = list(right.named_children)
                for lname, rexpr in zip(lhs_names, rhs_exprs):
                    if rexpr.type == "func_literal":
                        func_vars.add(lname)
                    elif rexpr.type == "composite_literal":
                        tn, _ = _go_strip_type_name(rexpr.child_by_field_name("type"))
                        if tn:
                            var_types[lname] = tn
                    elif rexpr.type == "unary_expression":
                        op_c = rexpr.child_by_field_name("operand")
                        if op_c is not None and op_c.type == "composite_literal":
                            tn, _ = _go_strip_type_name(op_c.child_by_field_name("type"))
                            if tn:
                                var_types[lname] = tn
        for c in n.named_children:
            scan_vars(c)

    scan_vars(node)
    if "recv_type" in fn_info and fn_info["recv_type"]:
        recv_node = node.child_by_field_name("receiver")
        if recv_node is not None:
            for p in recv_node.named_children:
                for rn in p.children_by_field_name("name"):
                    var_types[rn.text.decode("utf-8")] = fn_info["recv_type"]

    def walk_calls(n):
        if n.type == "call_expression":
            line = n.start_point.row + 1
            if n.id not in route_call_ids and (rel_path, line) not in resolved_sites:
                fn_node = n.child_by_field_name("function")
                if fn_node is not None:
                    if fn_node.type == "identifier":
                        cname = fn_node.text.decode("utf-8")
                        if cname not in _GO_BUILTINS:
                            if cname in func_vars:
                                facts.append({"rel": "unresolved_call", "args": [caller_sym, "function-variable", rel_path, line]})
                            else:
                                same = [f for f in funcs_by_file.get(rel_path, ()) if f["name"] == cname]
                                if len(same) == 1:
                                    facts.append({"rel": "call_edge", "args": [caller_sym, same[0]["sym"], "ast", rel_path, line]})
                                elif len(funcs_by_name.get(cname, ())) == 1:
                                    facts.append({"rel": "call_edge", "args": [caller_sym, funcs_by_name[cname][0]["sym"], "ast", rel_path, line]})
                                elif len(funcs_by_name.get(cname, ())) > 1:
                                    facts.append({"rel": "unresolved_call", "args": [caller_sym, "ambiguous-call", rel_path, line]})
                    elif fn_node.type == "selector_expression":
                        operand = fn_node.child_by_field_name("operand")
                        field = fn_node.child_by_field_name("field")
                        if operand is not None and field is not None:
                            fname = field.text.decode("utf-8")
                            if operand.type == "identifier":
                                oname = operand.text.decode("utf-8")
                                vtype = var_types.get(oname)
                                if oname in iface_vars or oname in interfaces or (vtype and vtype in interfaces):
                                    facts.append({"rel": "unresolved_call", "args": [caller_sym, "interface-dispatch", rel_path, line]})
                                elif vtype and (vtype, fname) in methods_by_recv_name:
                                    target = methods_by_recv_name[(vtype, fname)]
                                    facts.append({"rel": "call_edge", "args": [caller_sym, target["sym"], "ast", rel_path, line]})
                                elif oname not in stdlib_pkgs:
                                    if len(funcs_by_name.get(fname, ())) == 1:
                                        facts.append({"rel": "call_edge", "args": [caller_sym, funcs_by_name[fname][0]["sym"], "ast", rel_path, line]})
                                    elif len(funcs_by_name.get(fname, ())) > 1:
                                        facts.append({"rel": "unresolved_call", "args": [caller_sym, "interface-dispatch", rel_path, line]})
                            elif operand.type == "selector_expression":
                                root_op = operand.child_by_field_name("operand")
                                mid_field = operand.child_by_field_name("field")
                                emitted = False
                                if root_op is not None and mid_field is not None and root_op.type == "identifier":
                                    rtype = var_types.get(root_op.text.decode("utf-8"))
                                    mname = mid_field.text.decode("utf-8")
                                    ftype = struct_fields.get(rtype, {}).get(mname) if rtype else None
                                    if ftype == "interface" or (ftype and ftype in interfaces):
                                        facts.append({"rel": "unresolved_call", "args": [caller_sym, "interface-dispatch", rel_path, line]})
                                        emitted = True
                                    elif ftype and (ftype, fname) in methods_by_recv_name:
                                        target = methods_by_recv_name[(ftype, fname)]
                                        facts.append({"rel": "call_edge", "args": [caller_sym, target["sym"], "ast", rel_path, line]})
                                        emitted = True
                                if not emitted:
                                    if len(funcs_by_name.get(fname, ())) == 1:
                                        facts.append({"rel": "call_edge", "args": [caller_sym, funcs_by_name[fname][0]["sym"], "ast", rel_path, line]})
                                    elif len(funcs_by_name.get(fname, ())) > 1:
                                        facts.append({"rel": "unresolved_call", "args": [caller_sym, "interface-dispatch", rel_path, line]})
                    elif fn_node.type in {"index_expression", "call_expression", "func_literal", "parenthesized_expression"}:
                        facts.append({"rel": "unresolved_call", "args": [caller_sym, "dynamic-call", rel_path, line]})
        for c in n.named_children:
            walk_calls(c)

    walk_calls(node)


def _extract_python_calls_in_func(
    fn_info, rel_path, funcs_by_file, funcs_by_name, funcs_by_qual,
    route_call_ids, resolved_sites, facts,
):
    caller_sym = fn_info["sym"]
    node = fn_info["node"]
    func_params = set()
    params_node = node.child_by_field_name("parameters")
    if params_node is not None:
        for p in params_node.named_children:
            if p.type == "identifier":
                pname = p.text.decode("utf-8")
                if pname not in {"self", "cls"}:
                    func_params.add(pname)
            elif p.type in {"default_parameter", "typed_parameter", "typed_default_parameter"}:
                name_c = p.child_by_field_name("name")
                if name_c is not None:
                    func_params.add(name_c.text.decode("utf-8"))

    def walk_calls(n):
        if n.type == "call":
            line = n.start_point.row + 1
            if n.id not in route_call_ids and (rel_path, line) not in resolved_sites:
                fn_node = n.child_by_field_name("function")
                if fn_node is not None:
                    if fn_node.type == "identifier":
                        cname = fn_node.text.decode("utf-8")
                        if cname in {"getattr", "eval", "exec", "__import__"}:
                            facts.append({"rel": "unresolved_call", "args": [caller_sym, "dynamic-call", rel_path, line]})
                        elif cname in _PY_BUILTINS:
                            pass
                        elif cname in func_params:
                            facts.append({"rel": "unresolved_call", "args": [caller_sym, "function-variable", rel_path, line]})
                        else:
                            same = [f for f in funcs_by_file.get(rel_path, ()) if f["name"] == cname]
                            if len(same) == 1:
                                facts.append({"rel": "call_edge", "args": [caller_sym, same[0]["sym"], "ast", rel_path, line]})
                            elif len(funcs_by_name.get(cname, ())) == 1:
                                facts.append({"rel": "call_edge", "args": [caller_sym, funcs_by_name[cname][0]["sym"], "ast", rel_path, line]})
                    elif fn_node.type == "attribute":
                        obj_node = fn_node.child_by_field_name("object")
                        attr_node = fn_node.child_by_field_name("attribute")
                        if obj_node is not None and attr_node is not None:
                            oname = obj_node.text.decode("utf-8")
                            aname = attr_node.text.decode("utf-8")
                            if oname in {"self", "cls"} and fn_info.get("class_name"):
                                qname = f"{fn_info['class_name']}.{aname}"
                                hits = funcs_by_qual.get(qname, [])
                                if len(hits) == 1:
                                    facts.append({"rel": "call_edge", "args": [caller_sym, hits[0]["sym"], "ast", rel_path, line]})
                            elif oname not in _PY_STDLIB_MODULES and len(funcs_by_name.get(aname, ())) == 1:
                                facts.append({"rel": "call_edge", "args": [caller_sym, funcs_by_name[aname][0]["sym"], "ast", rel_path, line]})
                    elif fn_node.type in {"subscript", "call", "lambda"}:
                        facts.append({"rel": "unresolved_call", "args": [caller_sym, "dynamic-call", rel_path, line]})
        for c in n.named_children:
            walk_calls(c)

    walk_calls(node)


def _extract_opt_in_branches(
    identity, handler_scope_node, def_file, adapter, lang_obj, extra_branch_queries, facts,
):
    from tree_sitter import Query, QueryCursor

    branch_nodes = adapter.get("branch_nodes")
    exception_nodes = adapter.get("exception_nodes")
    adapter_bqs = []
    if adapter.get("branch_query"):
        adapter_bqs.append(adapter["branch_query"])
    if adapter.get("branch_queries"):
        adapter_bqs.extend(adapter["branch_queries"])
    all_bqs = [*adapter_bqs, *extra_branch_queries]

    if not branch_nodes and not exception_nodes and not all_bqs:
        return

    node_kind_map = {}
    if isinstance(branch_nodes, dict):
        for ntype, bkind in branch_nodes.items():
            if bkind not in evidence.BRANCH_KINDS:
                raise ValueError(f"unsupported static_branch kind: {bkind}")
            node_kind_map[ntype] = bkind
    elif isinstance(branch_nodes, (list, tuple)):
        for ntype in branch_nodes:
            node_kind_map[ntype] = "conditional"
    if isinstance(exception_nodes, (list, tuple)):
        for ntype in exception_nodes:
            node_kind_map[ntype] = "exception"

    seen_branches = set()

    if node_kind_map:
        def walk_branches(n):
            bkind = node_kind_map.get(n.type)
            if bkind is not None:
                line = n.start_point.row + 1
                col = n.start_point.column + 1
                bid = f"{bkind}:{n.type}:L{line}:C{col}"
                if bid not in seen_branches:
                    seen_branches.add(bid)
                    facts.append({
                        "rel": "static_branch",
                        "args": [identity, bid, bkind, def_file, line],
                    })
            for child in n.named_children:
                walk_branches(child)

        walk_branches(handler_scope_node)

    for bq in all_bqs:
        q = Query(lang_obj, bq)
        for _, caps in QueryCursor(q).matches(handler_scope_node):
            bnodes = caps.get("branch", [])
            if not bnodes:
                continue
            bnode = bnodes[0]
            line = bnode.start_point.row + 1
            col = bnode.start_point.column + 1
            kind_nodes = caps.get("kind", [])
            bkind = kind_nodes[0].text.decode("utf-8") if kind_nodes else "branch"
            if bkind not in evidence.BRANCH_KINDS:
                bkind = "branch"
            id_nodes = caps.get("id", caps.get("branch_id", []))
            if id_nodes:
                bid = _clean_single_line(id_nodes[0].text.decode("utf-8"), f"{bkind}:L{line}:C{col}")
            else:
                bid = f"{bkind}:{bnode.type}:L{line}:C{col}"
            if bid not in seen_branches:
                seen_branches.add(bid)
                facts.append({
                    "rel": "static_branch",
                    "args": [identity, bid, bkind, def_file, line],
                })


def _extract_store_ops(lang_name, lang_obj, root, rel_path, file_bytes, funcs_in_file, store_profiles, facts):
    from tree_sitter import Query, QueryCursor

    for profile in store_profiles:
        plang = profile.get("language")
        if plang and plang != lang_name:
            continue
        pglobs = profile.get("globs")
        if pglobs and not any(PurePosixPath(rel_path).full_match(g) for g in pglobs):
            continue
        op_kind = profile["op_kind"]
        if op_kind not in evidence.OP_KINDS:
            raise ValueError(f"invalid store_profile op_kind: {op_kind}")
        default_entity = profile["entity"]

        if "query" in profile and profile["query"]:
            q = Query(lang_obj, profile["query"])
            for _, caps in QueryCursor(q).matches(root):
                op_nodes = caps.get("op", [])
                if not op_nodes:
                    # Fallback to first capture if @op was omitted
                    first_list = next((v for v in caps.values() if v), ())
                    op_nodes = first_list
                entity_nodes = caps.get("entity", [])
                for op_node in op_nodes:
                    line = op_node.start_point.row + 1
                    enclosing = _enclosing_func(funcs_in_file, op_node.start_byte)
                    owner_sym = enclosing["sym"] if enclosing is not None else f"local:{rel_path}:<module>"
                    if entity_nodes:
                        raw_ent = _decode_string_node(entity_nodes[0], lang_name) or entity_nodes[0].text.decode("utf-8")
                        entity = _clean_single_line(raw_ent, default_entity)
                    else:
                        entity = default_entity
                    facts.append({
                        "rel": "store_op",
                        "args": [owner_sym, entity, op_kind, rel_path, line],
                    })
        elif "pattern" in profile and profile["pattern"]:
            text = file_bytes.decode("utf-8", errors="replace")
            regex = re.compile(profile["pattern"])
            for match in regex.finditer(text):
                byte_pos = len(text[:match.start()].encode("utf-8"))
                line = text.count("\n", 0, match.start()) + 1
                enclosing = _enclosing_func(funcs_in_file, byte_pos)
                owner_sym = enclosing["sym"] if enclosing is not None else f"local:{rel_path}:<module>"
                entity = match.group("entity") if "entity" in regex.groupindex else default_entity
                facts.append({
                    "rel": "store_op",
                    "args": [owner_sym, _clean_single_line(entity, default_entity), op_kind, rel_path, line],
                })


def _extract_custom_call_queries(
    lang_name, lang_obj, root, rel_path, funcs_in_file,
    funcs_by_name, funcs_by_qual, call_queries, resolved_sites, facts,
):
    from tree_sitter import Query, QueryCursor

    for cq in call_queries:
        q = Query(lang_obj, cq)
        for _, caps in QueryCursor(q).matches(root):
            call_nodes = caps.get("call", caps.get("callee", []))
            if not call_nodes:
                continue
            call_node = call_nodes[0]
            line = call_node.start_point.row + 1
            if (rel_path, line) in resolved_sites:
                continue
            caller_nodes = caps.get("caller", [])
            if caller_nodes:
                cname = _clean_single_line(caller_nodes[0].text.decode("utf-8"))
                caller_sym = f"local:{rel_path}:{cname}"
            else:
                enclosing = _enclosing_func(funcs_in_file, call_node.start_byte)
                caller_sym = enclosing["sym"] if enclosing is not None else f"local:{rel_path}:<module>"

            unres_nodes = caps.get("unresolved", [])
            if unres_nodes:
                kind = _clean_single_line(unres_nodes[0].text.decode("utf-8"), "dynamic-call")
                facts.append({"rel": "unresolved_call", "args": [caller_sym, kind, rel_path, line]})
                continue

            callee_nodes = caps.get("callee", [])
            if not callee_nodes:
                continue
            callee_raw = _clean_single_line(callee_nodes[0].text.decode("utf-8"))
            if callee_raw in funcs_by_qual and len(funcs_by_qual[callee_raw]) == 1:
                target_sym = funcs_by_qual[callee_raw][0]["sym"]
            elif callee_raw in funcs_by_name and len(funcs_by_name[callee_raw]) == 1:
                target_sym = funcs_by_name[callee_raw][0]["sym"]
            else:
                tail = callee_raw.rsplit(".", 1)[-1]
                if tail in funcs_by_name and len(funcs_by_name[tail]) == 1:
                    target_sym = funcs_by_name[tail][0]["sym"]
                else:
                    target_sym = f"local:{rel_path}:{callee_raw}"
            facts.append({"rel": "call_edge", "args": [caller_sym, target_sym, "ast", rel_path, line]})


def discover(
    files,
    adapters,
    locations=None,
    *,
    mounts=(),
    branch_queries=(),
    call_queries=(),
    store_profiles=(),
    use_scip=False,
    resolved_sites=None,
):
    from tree_sitter import Parser, Query, QueryCursor

    resolved_sites_set = set(resolved_sites or ())
    facts = []
    blind = []

    # Group source files per adapter and parse once per (adapter, file)
    for adapter in adapters:
        lang_name = adapter["language"]
        language = _get_ts_language(lang_name)
        parser = Parser(language)
        surface_kind = adapter.get("surface_kind", "http")
        if surface_kind not in {"http", "cli", "rpc", "fn"}:
            raise ValueError(f"unsupported adapter surface_kind: {surface_kind}")

        selected = {
            name: data for name, data in files.items()
            if any(PurePosixPath(name).full_match(pattern) for pattern in adapter["globs"])
        }
        suffixes = tuple(adapter.get("suffixes") or _DEFAULT_SUFFIXES.get(lang_name, ()))
        if suffixes:
            sources = [(path, data) for path, data in sorted(selected.items()) if path.endswith(suffixes)]
        else:
            sources = sorted(selected.items())

        if not sources:
            blind.append([f"no-{lang_name}-sources", None, None])
            continue

        # Parse all source files for this adapter and index functions across files
        parsed_files = []
        funcs_by_file = {}
        funcs_by_name = defaultdict(list)
        funcs_by_qual = defaultdict(list)
        methods_by_recv_name = {}
        go_types_by_file = {}

        for rel_path, data in sources:
            root = parser.parse(data).root_node
            if root.has_error:
                blind.append([f"{lang_name}-parse-error", rel_path, 1])
            parsed_files.append((rel_path, data, root))
            fn_list = _extract_file_functions(lang_name, root, rel_path)
            funcs_by_file[rel_path] = fn_list
            for fn in fn_list:
                funcs_by_name[fn["name"]].append(fn)
                funcs_by_qual[fn["qual_name"]].append(fn)
                if fn.get("recv_type"):
                    methods_by_recv_name[(fn["recv_type"], fn["name"])] = fn
            if lang_name == "go":
                go_types_by_file[rel_path] = _collect_go_types(root)

        # Emit explicit router-mount call_edges if mounts carry parent/child info
        if mounts and not isinstance(mounts, dict):
            for item in mounts:
                if (
                    isinstance(item, dict)
                    and "parent" in item and "child" in item and "file" in item
                    and item["file"] in funcs_by_file
                ):
                    mfile = item["file"]
                    mline = item.get("line", 1)
                    facts.append({
                        "rel": "call_edge",
                        "args": [f"local:{mfile}:{item['parent']}", f"local:{mfile}:{item['child']}", "router-mount", mfile, mline],
                    })

        query = Query(language, adapter["query"])
        is_legacy_go = (lang_name == "go" and "candidate_query" not in adapter and surface_kind == "http")
        if is_legacy_go:
            candidates_query = Query(language, """
              (call_expression function: (identifier) @fn
                (#eq? @fn "route")) @route
              (call_expression function: (selector_expression
                operand: (identifier) @package field: (field_identifier) @fn)
                (#eq? @package "http")
                (#match? @fn "^Handle(Func)?$")) @route
            """)
        elif adapter.get("candidate_query"):
            candidates_query = Query(language, adapter["candidate_query"])
        else:
            candidates_query = None

        route_call_ids_by_file = defaultdict(set)
        go_packages = (
            gofold.packages([(rel_path, root) for rel_path, _, root in parsed_files])
            if adapter.get("fold") and lang_name == "go"
            else None
        )

        for rel_path, data, root in parsed_files:
            captured = _go_forwarding_calls(root) if is_legacy_go else set()
            for _, captures in QueryCursor(query).matches(root):
                handlers = captures.get("handler", [])
                routes = captures.get("route", [])
                if len(handlers) != 1:
                    raise ValueError("route query must capture exactly one @handler")
                handler_node = handlers[0]
                if routes:
                    route_node = routes[0]
                else:
                    anchor_nodes = captures.get("path", captures.get("subcommand", captures.get("service", [])))
                    route_node = anchor_nodes[0] if anchor_nodes else handler_node
                    while route_node is not None and route_node.type not in {"call_expression", "call"}:
                        route_node = route_node.parent
                    if route_node is None:
                        raise ValueError("route query captured path outside a call")
                captured.add(route_node.id)
                route_call_ids_by_file[rel_path].add(route_node.id)
                mount_prefix = _resolve_mount_prefix(adapter, rel_path, route_node, mounts)
                handler_text = _clean_single_line(handler_node.text.decode("utf-8"), "handler")
                try:
                    identity, anchor_node = _parse_surface_from_captures(
                        captures, surface_kind, lang_name, mount_prefix, rel_path, handler_text,
                    )
                except (ValueError, SyntaxError):
                    err_line = (
                        captures["path"][0].start_point.row + 1
                        if captures.get("path")
                        else route_node.start_point.row + 1
                    )
                    blind.append(["unsupported-route-pattern", rel_path, err_line])
                    continue

                line = (
                    anchor_node.start_point.row + 1
                    if is_legacy_go and captures.get("path")
                    else route_node.start_point.row + 1
                )
                add_route(facts, locations, identity, handler_node, rel_path, line)

                handler_fn = _resolve_handler_fn(
                    handler_node, handler_text, rel_path, funcs_by_file, funcs_by_name, funcs_by_qual,
                )
                handler_sym = handler_fn["sym"] if handler_fn is not None else f"local:{rel_path}:{handler_text}"
                if not use_scip:
                    facts.append({"rel": "handler_symbol", "args": [identity, handler_sym, rel_path, line]})

                branch_scope = handler_fn["node"] if handler_fn is not None else handler_node
                branch_file = handler_fn["file"] if handler_fn is not None else rel_path
                _extract_opt_in_branches(
                    identity, branch_scope, branch_file, adapter, language, branch_queries, facts,
                )

            if candidates_query is not None:
                for route in QueryCursor(candidates_query).captures(root).get("route", []):
                    if route.id in captured:
                        continue
                    line = route.start_point.row + 1
                    folded = _fold_route(route, rel_path, adapter, go_packages, surface_kind, mounts)
                    if folded is None:
                        blind.append(["unclassified-route-call", rel_path, line])
                        continue
                    handler_text = folded[0]
                    for identity in folded[1]:
                        add_route(facts, locations, identity, handler_text, rel_path, line)
                        if not use_scip:
                            facts.append({
                                "rel": "handler_symbol",
                                "args": [identity, f"local:{rel_path}:{handler_text}", rel_path, line],
                            })

            # Extract AST call edges & unresolved calls within all functions in this file
            adapter_call_queries = []
            if adapter.get("call_query"):
                adapter_call_queries.append(adapter["call_query"])
            if adapter.get("call_queries"):
                adapter_call_queries.extend(adapter["call_queries"])
            all_call_queries = [*adapter_call_queries, *call_queries]

            if all_call_queries:
                _extract_custom_call_queries(
                    lang_name, language, root, rel_path, funcs_by_file[rel_path],
                    funcs_by_name, funcs_by_qual, all_call_queries, resolved_sites_set, facts,
                )
            elif lang_name == "go":
                interfaces, struct_fields, stdlib_pkgs = go_types_by_file[rel_path]
                for fn in funcs_by_file[rel_path]:
                    _extract_go_calls_in_func(
                        fn, rel_path, interfaces, struct_fields, stdlib_pkgs,
                        funcs_by_file, funcs_by_name, funcs_by_qual, methods_by_recv_name,
                        route_call_ids_by_file[rel_path], resolved_sites_set, facts,
                    )
            elif lang_name == "python":
                for fn in funcs_by_file[rel_path]:
                    _extract_python_calls_in_func(
                        fn, rel_path, funcs_by_file, funcs_by_name, funcs_by_qual,
                        route_call_ids_by_file[rel_path], resolved_sites_set, facts,
                    )

            # Extract store_op from configured [[store_profiles]]
            all_store_profiles = [*(adapter.get("store_profiles") or ()), *store_profiles]
            if all_store_profiles:
                _extract_store_ops(
                    lang_name, language, root, rel_path, data,
                    funcs_by_file[rel_path], all_store_profiles, facts,
                )

    return evidence._ordered(facts), evidence._ordered(blind)


def observe_har(data, expected_origin, *, ignore_paths=(), ignore_statuses=()):
    ignored = []
    for pattern in ignore_paths:
        pattern = normalize_ignore_pattern(pattern)
        patterns = [pattern]
        if pattern.endswith("/**"):
            patterns.append(pattern[:-3] or "/")
        ignored.extend(re.compile(translate(p, recursive=True, include_hidden=True, seps="/")) for p in patterns)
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
            ident = surface("http", request["method"], urlsplit(url).path or "/", template=False)
            if any(pattern.fullmatch(ident[2]) for pattern in ignored):
                continue
            status = response["status"]
            if type(status) is not int:
                blind.append(["server-error-har-response", None, None])
                continue
            if status in ignore_statuses:
                continue
            if 200 <= status <= 399:
                facts.append({"rel": "runtime_surface", "args": [ident, status]})
            elif 400 <= status <= 499:
                facts.append({"rel": "runtime_negative_surface", "args": [ident, status]})
            elif 500 <= status <= 599:
                blind.append(["server-error-har-response", None, status])
            else:
                blind.append(["unsuccessful-har-response", None, status if status > 0 else None])
        except (KeyError, TypeError, ValueError):
            blind.append(["unclassified-har-entry", None, None])
    return facts, blind


observe = observe_har


def _split_cli_argv(argv, subcommand_prefixes):
    if not isinstance(argv, list) or not argv or any(not isinstance(x, str) or not x for x in argv):
        raise ValueError("CLI argv must be a nonempty list of strings")
    if subcommand_prefixes:
        best = None
        for prefix in subcommand_prefixes:
            if len(argv) >= len(prefix) and argv[:len(prefix)] == list(prefix):
                if best is None or len(prefix) > len(best):
                    best = list(prefix)
        if best is not None:
            return best, argv[len(best):]
    split_at = len(argv)
    for idx, tok in enumerate(argv):
        if tok.startswith("-") or any(c.isspace() for c in tok):
            split_at = idx
            break
    if split_at == 0:
        raise ValueError("CLI argv missing subcommand")
    return argv[:split_at], argv[split_at:]


def observe_cli(data, binary_sha256=None, *, ignore_exits=(), subcommand_prefixes=()):
    del binary_sha256  # verified/bound at witness/run level
    raw_text = data.decode("utf-8") if isinstance(data, (bytes, bytearray)) else data
    facts, blind = [], []
    for lineno, raw_line in enumerate(raw_text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue
        try:
            entry = parse(stripped.encode("utf-8"))
            if not isinstance(entry, dict):
                raise ValueError("CLI transcript line must be a JSON object")
            if "subcommands" in entry:
                subs = entry["subcommands"]
                args = entry.get("args", [])
            elif "argv" in entry:
                subs, args = _split_cli_argv(entry["argv"], subcommand_prefixes)
            else:
                raise ValueError("CLI transcript entry requires subcommands or argv")
            ident = surface("cli", subs, args, template=False)
            exit_code = entry["exit_code"]
        except (KeyError, TypeError, ValueError):
            blind.append(["unclassified-cli-entry", None, f"line:{lineno}"])
            continue

        if entry.get("signal") or entry.get("timeout"):
            detail = str(entry.get("signal") or "timeout")
            blind.append(["unsuccessful-cli-entry", ident, _clean_single_line(detail)])
            continue
        if type(exit_code) is int and exit_code == 0:
            facts.append({"rel": "runtime_surface", "args": [ident, 0]})
        elif type(exit_code) is int and 1 <= exit_code <= 255:
            if exit_code not in ignore_exits:
                facts.append({"rel": "runtime_negative_surface", "args": [ident, exit_code]})
        else:
            if exit_code not in ignore_exits:
                detail = (
                    _clean_single_line(exit_code)
                    if isinstance(exit_code, str) and exit_code
                    else (f"exit:{exit_code}" if type(exit_code) is int else None)
                )
                blind.append(["unsuccessful-cli-entry", ident, detail])
    return facts, blind


def observe_rpc(data, authority=None, *, ignore_statuses=()):
    raw_text = data.decode("utf-8") if isinstance(data, (bytes, bytearray)) else data
    facts, blind = [], []
    for lineno, raw_line in enumerate(raw_text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue
        try:
            entry = parse(stripped.encode("utf-8"))
            if not isinstance(entry, dict):
                raise ValueError("RPC capture line must be a JSON object")
            if authority is not None and "authority" in entry and entry["authority"] != authority:
                continue
            ident = surface("rpc", entry["service"], entry["method"], template=False)
            status = entry["status"]
        except (KeyError, TypeError, ValueError):
            blind.append(["unclassified-rpc-entry", None, f"line:{lineno}"])
            continue

        if status in ignore_statuses:
            continue
        if status == "OK" or (type(status) is int and status == 0):
            facts.append({"rel": "runtime_surface", "args": [ident, "OK" if status == "OK" else 0]})
        elif isinstance(status, str) and status in evidence.RPC_NEGATIVE_STATUSES:
            facts.append({"rel": "runtime_negative_surface", "args": [ident, status]})
        else:
            detail = (
                _clean_single_line(status)
                if isinstance(status, str) and status
                else (str(status) if type(status) is int else None)
            )
            blind.append(["unsuccessful-rpc-entry", ident, detail])
    return facts, blind


def observe_branch_trace(data):
    raw_text = data.decode("utf-8") if isinstance(data, (bytes, bytearray)) else data
    facts, blind = [], []
    for lineno, raw_line in enumerate(raw_text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue
        try:
            entry = parse(stripped.encode("utf-8"))
            if not isinstance(entry, dict):
                raise ValueError("branch trace line must be a JSON object")
            parent = parse_surface(entry["surface"], template=True)
            if parent[0] == "branch":
                raise ValueError("runtime_branch parent cannot be a branch surface")
            branch_id = entry["branch_id"]
            trace_id = entry["trace_id"]
            if not evidence._nonempty_str(branch_id) or not evidence._nonempty_str(trace_id):
                raise ValueError("branch_id and trace_id must be nonempty strings")
            facts.append({"rel": "runtime_branch", "args": [parent, branch_id, trace_id]})
        except (KeyError, TypeError, ValueError):
            blind.append(["unclassified-branch-trace-entry", None, f"line:{lineno}"])
    return facts, blind


# OTLP/JSON (opentelemetry-proto ExportTraceServiceRequest, as the OpenTelemetry Collector file exporter writes it:
# one request object per line). Only SERVER spans name surfaces; client and internal spans describe how a request
# was served and stay out of the envelope. HTTP status maps to the gRPC codes per
# https://github.com/grpc/grpc/blob/master/doc/http-grpc-status-mapping.md when an RPC span carries no status of its own.
SPAN_KIND_SERVER = 2
_OTLP_GRPC_CODES = {
    0: "OK", 1: "CANCELLED", 2: "UNKNOWN", 3: "INVALID_ARGUMENT", 4: "DEADLINE_EXCEEDED", 5: "NOT_FOUND",
    6: "ALREADY_EXISTS", 7: "PERMISSION_DENIED", 8: "RESOURCE_EXHAUSTED", 9: "FAILED_PRECONDITION", 10: "ABORTED",
    11: "OUT_OF_RANGE", 12: "UNIMPLEMENTED", 13: "INTERNAL", 14: "UNAVAILABLE", 15: "DATA_LOSS", 16: "UNAUTHENTICATED",
}
_OTLP_HTTP_TO_RPC = {400: "INVALID_ARGUMENT", 401: "UNAUTHENTICATED", 403: "PERMISSION_DENIED", 404: "NOT_FOUND"}


def _otlp_value(value):
    if not isinstance(value, dict) or len(value) != 1:
        raise ValueError("OTLP AnyValue must hold exactly one field")
    (kind, inner), = value.items()
    if kind == "stringValue" and isinstance(inner, str):
        return inner
    if kind == "intValue":
        # proto3 JSON encodes int64 as a decimal string; numbers are accepted too.
        if type(inner) is int:
            return inner
        if isinstance(inner, str) and re.fullmatch(r"-?[0-9]{1,19}", inner):
            return int(inner)
        raise ValueError("invalid OTLP intValue")
    if kind == "boolValue" and type(inner) is bool:
        return inner
    if kind == "doubleValue" and type(inner) in (int, float):
        return inner
    return None  # arrays, kvlists and bytes never name a surface


def _otlp_attributes(rows):
    if rows is None:
        return {}
    if not isinstance(rows, list):
        raise ValueError("OTLP attributes must be a list")
    out = {}
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("key"), str):
            raise ValueError("OTLP attribute must carry a string key")
        out[row["key"]] = _otlp_value(row.get("value", {"stringValue": ""}))
    return out


def _otlp_requests(raw_text):
    stripped = raw_text.strip()
    if not stripped:
        return []
    try:
        whole = parse(stripped.encode("utf-8"))
    except ValueError:
        whole = None
    if isinstance(whole, dict):
        return [(1, whole)]
    requests = []
    for lineno, raw_line in enumerate(raw_text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        try:
            requests.append((lineno, parse(line.encode("utf-8"))))
        except ValueError:
            requests.append((lineno, None))
    return requests


def _otlp_rpc_status(attrs, http_status):
    status = attrs.get("rpc.response.status_code")
    if isinstance(status, str) and status:
        return status
    code = attrs.get("rpc.grpc.status_code")
    if type(code) is int:
        return _OTLP_GRPC_CODES.get(code)
    if type(http_status) is int:
        if 200 <= http_status <= 399:
            return "OK"
        return _OTLP_HTTP_TO_RPC.get(http_status)
    return None


def observe_otlp(data, service, *, ignore_paths=(), ignore_statuses=()):
    """Surfaces exercised by one service, from its SERVER spans.

    HTTP surfaces use ``url.path`` (or the older ``http.target``), never ``http.route``: a router that dispatches below a
    catch-all reports the same route for every request. A span that carries ``rpc.service`` and ``rpc.method`` names an
    ``rpc`` surface instead, so a single command endpoint can be observed per operation.
    """
    if not isinstance(service, str) or not service:
        raise ValueError("OTLP observation requires a service name")
    ignored = []
    for pattern in ignore_paths:
        pattern = normalize_ignore_pattern(pattern)
        patterns = [pattern]
        if pattern.endswith("/**"):
            patterns.append(pattern[:-3] or "/")
        ignored.extend(re.compile(translate(p, recursive=True, include_hidden=True, seps="/")) for p in patterns)
    raw_text = data.decode("utf-8") if isinstance(data, (bytes, bytearray)) else data
    facts, blind = [], []
    for lineno, request in _otlp_requests(raw_text):
        where = f"line:{lineno}"
        try:
            if not isinstance(request, dict):
                raise ValueError("OTLP line must be a JSON object")
            resource_spans = request.get("resourceSpans", [])
            if not isinstance(resource_spans, list):
                raise ValueError("resourceSpans must be a list")
            for rs in resource_spans:
                if not isinstance(rs, dict):
                    raise ValueError("resourceSpans entry must be an object")
                resource = _otlp_attributes((rs.get("resource") or {}).get("attributes"))
                if resource.get("service.name") != service:
                    continue
                scope_spans = rs.get("scopeSpans", [])
                if not isinstance(scope_spans, list):
                    raise ValueError("scopeSpans must be a list")
                for ss in scope_spans:
                    spans = ss.get("spans", []) if isinstance(ss, dict) else None
                    if not isinstance(spans, list):
                        raise ValueError("spans must be a list")
                    for span in spans:
                        _observe_otlp_span(span, ignored, ignore_statuses, facts, blind, where)
        except (KeyError, TypeError, ValueError):
            blind.append(["unclassified-otlp-entry", None, where])
    return evidence._ordered(facts), evidence._ordered(blind)


def _observe_otlp_span(span, ignored, ignore_statuses, facts, blind, where):
    if not isinstance(span, dict):
        raise ValueError("span must be an object")
    kind = span.get("kind")
    if kind not in (SPAN_KIND_SERVER, "SPAN_KIND_SERVER"):
        return
    attrs = _otlp_attributes(span.get("attributes"))
    http_status = attrs.get("http.response.status_code", attrs.get("http.status_code"))
    rpc_service, rpc_method = attrs.get("rpc.service"), attrs.get("rpc.method")
    if isinstance(rpc_service, str) and rpc_service and isinstance(rpc_method, str) and rpc_method:
        ident = surface("rpc", rpc_service, rpc_method, template=False)
        # The ignore filters name the HTTP request that carried the call, whatever surface it names.
        carrier = attrs.get("url.path")
        if not isinstance(carrier, str) or not carrier:
            target = attrs.get("http.target")
            carrier = urlsplit(target).path if isinstance(target, str) and target else None
        if carrier and any(pattern.fullmatch(carrier) for pattern in ignored):
            return
        if type(http_status) is int and http_status in ignore_statuses:
            return
        status = _otlp_rpc_status(attrs, http_status)
        if status in ("OK",):
            facts.append({"rel": "runtime_surface", "args": [ident, "OK"]})
        elif status in evidence.RPC_NEGATIVE_STATUSES:
            facts.append({"rel": "runtime_negative_surface", "args": [ident, status]})
        else:
            blind.append(["unsuccessful-otlp-span", ident, _clean_single_line(status) if status else None])
        return
    method = attrs.get("http.request.method", attrs.get("http.method"))
    path = attrs.get("url.path")
    if not isinstance(path, str) or not path:
        target = attrs.get("http.target")
        path = urlsplit(target).path if isinstance(target, str) and target else None
    if not isinstance(method, str) or not method or not path:
        blind.append(["unclassified-otlp-span", None, where])
        return
    ident = surface("http", method, path, template=False)
    if any(pattern.fullmatch(ident[2]) for pattern in ignored):
        return
    if type(http_status) is not int:
        blind.append(["unclassified-otlp-span", ident, where])
        return
    if http_status in ignore_statuses:
        return
    if 200 <= http_status <= 399:
        facts.append({"rel": "runtime_surface", "args": [ident, http_status]})
    elif 400 <= http_status <= 499:
        facts.append({"rel": "runtime_negative_surface", "args": [ident, http_status]})
    elif 500 <= http_status <= 599:
        blind.append(["server-error-otlp-span", ident, http_status])
    else:
        blind.append(["unsuccessful-otlp-span", ident, http_status if http_status > 0 else None])


def otlp_witness(run_id, service):
    return {"rel": "runtime_surface", "scope_args": [run_id, service], "predicate": "otlp-trace/v2"}


def branch_trace_witness(binding):
    return {
        "rel": "runtime_branch",
        "scope_args": [binding["run_id"], binding["policy_sha256"]],
        "predicate": "branch-trace/v2",
    }

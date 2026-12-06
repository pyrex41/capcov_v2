"""Fold Go route patterns built from literals into the exact set of strings they can take.

A registration such as ``mux.HandleFunc("GET /x/"+seg, h)`` names no route by itself. When every value that
reaches it is written in the source, the set of patterns is finite and known, and folding recovers it. The fold
is exact or it fails: a site it cannot fold stays a blind spot, so a static inventory is never called complete
while a route may be missing.

Value sources it follows:
- string literals, ``+`` and parentheses;
- ``const`` declarations, local or package-level, with a single string value;
- locals declared once with ``:=`` or ``var`` and never assigned again or address-taken (``x := x`` included);
- ``for _, v := range`` over a slice literal written inline, or held in such a local;
- fields of struct elements of those slices, keyed or positional (positional only when the struct type is
  declared inline or in the same package);
- parameters of an unexported function whose every reference in its package is a direct call, one level deep.

Everything else (``Sprintf``, map lookups, package-level ``var``, method parameters, function values) is unknown.
Fields of one struct element and arguments of one call site stay together: ``v.m+" "+v.p`` over
``{"GET","/a"},{"POST","/b"}`` folds to ``GET /a`` and ``POST /b``, never ``GET /b``.
"""

import ast
from pathlib import PurePosixPath

MAX_PATTERNS = 256
MAX_BRANCHES = 4096

_DECLS = {"short_var_declaration", "var_declaration", "const_declaration"}
_FUNCS = {"function_declaration", "method_declaration", "func_literal"}


class Unfoldable(Exception):
    pass


def _string(node):
    text = node.text.decode("utf-8")
    if node.type == "raw_string_literal":
        return text[1:-1]
    try:
        value = ast.literal_eval(text)
    except (SyntaxError, ValueError) as exc:
        raise Unfoldable("string literal") from exc
    if not isinstance(value, str):
        raise Unfoldable("string literal")
    return value


def _named(node):
    return [c for c in node.children if c.is_named]


def _walk(node):
    stack = [node]
    while stack:
        current = stack.pop()
        yield current
        stack.extend(reversed(current.children))


def _identifiers(node):
    return [n for n in _walk(node) if n.type == "identifier"]


class Package:
    """The Go files of one directory, parsed once."""

    def __init__(self, roots):
        self.roots = roots  # rel_path -> root node

    def top_level(self, kind):
        for root in self.roots.values():
            for child in root.children:
                if child.type == kind:
                    yield child

    def const(self, name):
        found = []
        for decl in self.top_level("const_declaration"):
            for spec in _named(decl):
                if spec.type != "const_spec":
                    continue
                names = spec.children_by_field_name("name")
                if any(n.text.decode() == name for n in names):
                    found.append(spec)
        if len(found) != 1:
            return None
        spec = found[0]
        names = spec.children_by_field_name("name")
        value = spec.child_by_field_name("value")
        if len(names) != 1 or value is None or len(_named(value)) != 1:
            raise Unfoldable("const shape")
        return _named(value)[0]

    def struct_fields(self, type_node):
        if type_node.type == "struct_type":
            struct = type_node
        elif type_node.type == "type_identifier":
            name = type_node.text.decode()
            matches = [
                spec.child_by_field_name("type")
                for decl in self.top_level("type_declaration")
                for spec in _named(decl)
                if spec.type == "type_spec" and spec.child_by_field_name("name").text.decode() == name
            ]
            if len(matches) != 1 or matches[0] is None or matches[0].type != "struct_type":
                raise Unfoldable("struct type")
            struct = matches[0]
        else:
            raise Unfoldable("struct type")
        fields = []
        for lst in _named(struct):
            for decl in _named(lst):
                if decl.type != "field_declaration":
                    continue
                names = decl.children_by_field_name("name")
                if not names:
                    raise Unfoldable("embedded field")
                fields.extend(n.text.decode() for n in names)
        return fields

    def function(self, name):
        found = [
            fn for fn in self.top_level("function_declaration")
            if fn.child_by_field_name("name").text.decode() == name
        ]
        return found[0] if len(found) == 1 else None

    def references(self, name):
        for root in self.roots.values():
            for node in _walk(root):
                if node.type == "identifier" and node.text.decode() == name:
                    yield node


class Folder:
    def __init__(self, package):
        self.package = package
        self.branches = 0

    # -- public -------------------------------------------------------------
    def fold(self, expr):
        values = set()
        for _, value in self._eval(expr, {}, allow_params=True):
            if not isinstance(value, str):
                raise Unfoldable("not a string")
            values.add(value)
            if len(values) > MAX_PATTERNS:
                raise Unfoldable("too many patterns")
        if not values:
            raise Unfoldable("no values")
        return sorted(values)

    # -- evaluation ---------------------------------------------------------
    def _tick(self):
        self.branches += 1
        if self.branches > MAX_BRANCHES:
            raise Unfoldable("too many branches")

    def _eval(self, node, env, *, allow_params):
        """Yield (env, value) pairs; value is a str or ("element", literal_value, type_node)."""
        self._tick()
        kind = node.type
        if kind in ("interpreted_string_literal", "raw_string_literal"):
            yield env, _string(node)
        elif kind == "parenthesized_expression":
            yield from self._eval(_named(node)[0], env, allow_params=allow_params)
        elif kind == "binary_expression":
            if node.child_by_field_name("operator").type != "+":
                raise Unfoldable("operator")
            for env1, left in self._eval(node.child_by_field_name("left"), env, allow_params=allow_params):
                for env2, right in self._eval(node.child_by_field_name("right"), env1, allow_params=allow_params):
                    if not isinstance(left, str) or not isinstance(right, str):
                        raise Unfoldable("non-string operand")
                    yield env2, left + right
        elif kind == "identifier":
            yield from self._identifier(node, env, allow_params=allow_params)
        elif kind == "selector_expression":
            operand = node.child_by_field_name("operand")
            field = node.child_by_field_name("field").text.decode()
            for env1, value in self._eval(operand, env, allow_params=allow_params):
                if not (isinstance(value, tuple) and value[0] == "element"):
                    raise Unfoldable("selector on a non-struct")
                yield from self._eval(self._field(value, field), env1, allow_params=allow_params)
        else:
            raise Unfoldable(kind)

    def _field(self, element, field):
        _, literal, type_node = element
        items = _named(literal)
        if items and all(i.type == "keyed_element" for i in items):
            for item in items:
                key, value = _named(item)[0], _named(item)[-1]
                if key.text.decode() == field:
                    return _named(value)[0] if value.type == "literal_element" else value
            raise Unfoldable("missing field")
        if any(i.type == "keyed_element" for i in items):
            raise Unfoldable("mixed struct literal")
        fields = self.package.struct_fields(type_node)
        if field not in fields or len(items) != len(fields):
            raise Unfoldable("positional field")
        item = items[fields.index(field)]
        return _named(item)[0] if item.type == "literal_element" else item

    # -- identifiers --------------------------------------------------------
    def _identifier(self, node, env, *, allow_params):
        name = node.text.decode()
        binding = self._binding(node, name)
        if binding is None:
            value = self.package.const(name)
            if value is None:
                raise Unfoldable(f"unbound {name}")
            yield from self._eval(value, env, allow_params=False)
            return
        kind, decl = binding
        if kind == "range":
            key = ("range", decl.id)
            if key in env:
                yield env, env[key]
                return
            for value in self._range_values(decl):
                self._tick()
                yield {**env, key: value}, value
        elif kind == "param":
            if not allow_params:
                raise Unfoldable("parameter of a caller")
            fn, index = decl
            key = ("call", fn.id)
            if key in env:
                calls = [env[key]]
            else:
                calls = self._call_sites(fn)
            for call in calls:
                args = _named(call.child_by_field_name("arguments"))
                if index >= len(args):
                    raise Unfoldable("argument count")
                env1 = env if key in env else {**env, key: call}
                for env2, value in self._eval(args[index], env1, allow_params=False):
                    yield env2, value
        else:  # "value": a single-assignment declaration
            yield from self._eval(decl, env, allow_params=allow_params)

    def _binding(self, use, name):
        """Nearest declaration of ``name`` visible at ``use``, inside the enclosing top-level function."""
        node = use
        while node.parent is not None:
            parent = node.parent
            if parent.type == "statement_list":
                for stmt in reversed(_named(parent)):
                    if stmt.end_byte > use.start_byte:
                        continue
                    decl = self._declares(stmt, name)
                    if decl is not None:
                        self._check_single(parent, name, top_of(use))
                        return decl
            if parent.type == "for_statement" and node.type == "block":
                clause = next((c for c in _named(parent) if c.type == "range_clause"), None)
                if clause is not None:
                    left = clause.child_by_field_name("left")
                    names = [n.text.decode() for n in _named(left)] if left is not None else []
                    if name in names:
                        if len(names) != 2 or names[1] != name or names[0] == name:
                            raise Unfoldable("range index")
                        self._check_unassigned(top_of(use), name)
                        return "range", clause
            if parent.type in _FUNCS:
                params = parent.child_by_field_name("parameters")
                for index, pname in enumerate(self._param_names(params)):
                    if pname == name:
                        if parent.type != "function_declaration":
                            raise Unfoldable("method or closure parameter")
                        self._check_unassigned(parent, name)
                        return "param", (parent, index)
            node = parent
        return None

    def _declares(self, stmt, name):
        if stmt.type == "short_var_declaration":
            left = _named(stmt.child_by_field_name("left"))
            right = _named(stmt.child_by_field_name("right"))
            names = [n.text.decode() for n in left]
            if name not in names:
                return None
            if len(left) != 1 or len(right) != 1:
                raise Unfoldable("multi-value declaration")
            return "value", right[0]
        if stmt.type in ("var_declaration", "const_declaration"):
            for spec in _named(stmt):
                names = [n.text.decode() for n in spec.children_by_field_name("name")]
                if name not in names:
                    continue
                value = spec.child_by_field_name("value")
                if len(names) != 1 or value is None or len(_named(value)) != 1:
                    raise Unfoldable("declaration shape")
                return "value", _named(value)[0]
        return None

    def _check_single(self, block, name, top):
        count = sum(1 for stmt in _named(block) if stmt.type in _DECLS and self._mentions(stmt, name))
        if count != 1:
            raise Unfoldable("redeclared")
        self._check_unassigned(top, name)

    @staticmethod
    def _mentions(stmt, name):
        try:
            return Folder._declares(None, stmt, name) is not None
        except Unfoldable:
            return True

    @staticmethod
    def _check_unassigned(scope, name):
        """Conservative: any assignment, increment or address-of naming ``name`` anywhere in scope."""
        for node in _walk(scope):
            if node.type in ("assignment_statement", "inc_statement", "dec_statement"):
                target = node.child_by_field_name("left") or _named(node)[0]
                if any(i.text.decode() == name for i in _identifiers(target)):
                    raise Unfoldable("reassigned")
            elif node.type == "unary_expression" and node.child_by_field_name("operator").type == "&":
                if any(i.text.decode() == name for i in _identifiers(node)):
                    raise Unfoldable("address taken")

    @staticmethod
    def _param_names(params):
        names = []
        for decl in _named(params) if params is not None else []:
            idents = decl.children_by_field_name("name")
            if decl.type == "variadic_parameter_declaration":
                names.extend(n.text.decode() for n in idents)
            elif not idents:
                names.append(None)
            else:
                names.extend(n.text.decode() for n in idents)
        return names

    def _range_values(self, clause):
        source = clause.child_by_field_name("right")
        if source.type == "identifier":
            binding = self._binding(source, source.text.decode())
            if binding is None or binding[0] != "value":
                raise Unfoldable("range source")
            source = binding[1]
        if source.type != "composite_literal":
            raise Unfoldable("range source")
        slice_type = source.child_by_field_name("type")
        if slice_type is None or slice_type.type not in ("slice_type", "array_type"):
            raise Unfoldable("range over a non-slice")
        element_type = slice_type.child_by_field_name("element")
        values = []
        for item in _named(source.child_by_field_name("body")):
            if item.type != "literal_element":
                raise Unfoldable("keyed slice element")
            inner = _named(item)[0]
            if inner.type == "literal_value":
                values.append(("element", inner, element_type))
            else:
                values.extend(v for _, v in self._eval(inner, {}, allow_params=False))
        return values

    def _call_sites(self, fn):
        name = fn.child_by_field_name("name").text.decode()
        if not name[:1].islower():
            raise Unfoldable("exported function")
        calls = []
        for ref in self.package.references(name):
            parent = ref.parent
            if ref == fn.child_by_field_name("name"):
                continue
            if parent.type == "call_expression" and parent.child_by_field_name("function") == ref:
                calls.append(parent)
            else:
                raise Unfoldable("function used as a value")
        if not calls:
            raise Unfoldable("no call sites")
        return calls


def top_of(node):
    """The outermost function declaration (or file) around ``node``: the scope assignments are searched in."""
    top = node
    current = node
    while current.parent is not None:
        current = current.parent
        if current.type in ("function_declaration", "method_declaration"):
            top = current
    return top if top is not node else node.parent or node


def packages(parsed_files):
    """Group (rel_path, root) pairs by directory."""
    grouped = {}
    for rel_path, root in parsed_files:
        grouped.setdefault(str(PurePosixPath(rel_path).parent), {})[rel_path] = root
    return {directory: Package(roots) for directory, roots in grouped.items()}


def fold_call(call, package):
    """Patterns a route call's first argument can take, or None when it cannot be folded exactly."""
    args = call.child_by_field_name("arguments")
    named = _named(args) if args is not None else []
    if not named:
        return None
    try:
        return Folder(package).fold(named[0])
    except (Unfoldable, RecursionError):
        return None

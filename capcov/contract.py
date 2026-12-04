"""Inventory OpenAPI paths and OpenSpec Markdown specs, and normalize three-way exemptions."""

from pathlib import Path, PurePosixPath
import re

from . import evidence
from .surfaces import format_surface, parse_surface, shape, surface

METHODS = {"get", "put", "post", "delete", "options", "head", "patch", "trace"}
DIMENSIONS = ("declared", "discovered", "exercised")
RELATION = "declared_surface"
SCENARIO_RELATION = "declared_scenario"
PREDICATE = "openapi-inventory/v2"
OPENSPEC_PREDICATE = "openspec-inventory/v2"
_CODE = Path(__file__).read_bytes()
ISSUER = evidence.producer_identity("contract", "openapi-json", _CODE)
OPENSPEC_ISSUER = evidence.producer_identity("contract", "openspec-md", _CODE)

_REQ_RE = re.compile(r"^###\s+Requirement:\s*(.*?)\s*$")
_SCEN_RE = re.compile(r"^####\s+Scenario:\s*(.*?)\s*$")
_HEADING_RE = re.compile(r"^#{1,6}\s+")
_HTML_SURFACE_RE = re.compile(r"<!--\s*surface:\s*(.+?)\s*-->")
_LINE_SURFACE_RE = re.compile(r"^(?:[-*]\s*)?(?:\*\*Surface:\*\*|Surface:)\s*(.+?)\s*$", re.IGNORECASE)
_BACKTICK_RE = re.compile(r"`([^`\r\n]+)`")
_LOOKS_LIKE_SURFACE_RE = re.compile(
    r"^(?:http\s+|cli[: ]|rpc[: ]|fn[: ]|[A-Z][A-Z0-9-]*\s+/)"
)


def config(spec):
    document = evidence.source_file(spec["document"])
    prefix = spec.get("prefix", "")
    if prefix:
        _, _, prefix = surface("http", "GET", prefix)
        if prefix.endswith("/"):
            raise ValueError("OpenAPI prefix must omit its trailing slash")
    elif prefix != "":
        raise ValueError("OpenAPI prefix must be a string")
    return document, prefix


def inventory(files, document, prefix):
    parsed = evidence.parse(files[document])
    if (not isinstance(parsed, dict) or not isinstance(parsed.get("openapi"), str)
            or not re.fullmatch(r"3\.[01]\.\d+(?:[-+][\w.+-]+)?", parsed["openapi"])
            or not isinstance(parsed.get("paths", {}), dict)):
        raise ValueError("expected an OpenAPI 3.0 or 3.1 JSON document")
    rows, gaps, seen = [], [], set()
    for path, item in parsed.get("paths", {}).items():
        if path.startswith("x-"):
            continue
        if not path.startswith("/") or not isinstance(item, dict):
            raise ValueError(f"invalid OpenAPI Path Item: {path}")
        pointer = "/paths/" + path.replace("~", "~0").replace("/", "~1")
        if "$ref" in item:
            if not isinstance(item["$ref"], str) or not item["$ref"]:
                raise ValueError(f"invalid OpenAPI Path Item reference: {pointer}")
            gaps.append(["unresolved-path-item-reference", document, pointer])
        for method, operation in item.items():
            if method not in METHODS:
                if method not in {"$ref", "summary", "description", "servers", "parameters"} and not method.startswith("x-"):
                    raise ValueError(f"invalid OpenAPI Path Item field: {pointer}/{method}")
                continue
            location = f"{pointer}/{method}"
            if not isinstance(operation, dict):
                raise ValueError(f"invalid OpenAPI operation: {location}")
            try:
                identity = surface("http", method.upper(), prefix + path, template=True)
            except ValueError:
                gaps.append(["unsupported-openapi-route", document, location])
                continue
            canonical_key = evidence.canonical(shape(identity))
            if canonical_key in seen:
                raise ValueError(f"duplicate OpenAPI operation shape: {format_surface(identity)}")
            seen.add(canonical_key)
            rows.append({"rel": RELATION, "args": [identity, document, location]})
    if not rows:
        gaps.append(["empty-openapi-inventory", document, "/paths"])
    return rows, gaps


def _validate_glob(pattern):
    if not isinstance(pattern, str) or not pattern or any(c in pattern for c in "\r\n\0\\") or pattern.startswith("/"):
        raise ValueError("OpenSpec glob must be a relative pattern")
    if ".." in PurePosixPath(pattern).parts:
        raise ValueError("OpenSpec glob cannot contain '..'")
    return pattern


def openspec_config(spec):
    if not isinstance(spec, dict):
        raise ValueError("contract.openspec must be a table")
    root = spec.get("root", ".")
    if root != ".":
        root = evidence.source_file(root)
    globs = spec.get("globs")
    if globs is None:
        globs = ["**/spec.md", "spec.md"] if root == "." else [f"{root}/**/spec.md", f"{root}/spec.md"]
    else:
        if not isinstance(globs, list) or not globs:
            raise ValueError("contract.openspec.globs must be a nonempty list")
        cleaned = []
        for pattern in globs:
            pat = _validate_glob(pattern)
            if root != "." and not (pat == root or pat.startswith(root + "/")):
                pat = f"{root}/{pat}"
            cleaned.append(pat)
        globs = cleaned
    return root, globs


def _matches_openspec_glob(rel_path, globs):
    posix = PurePosixPath(rel_path)
    for pattern in globs:
        if posix.full_match(pattern):
            return True
        if pattern.startswith("**/") and posix.full_match(pattern[3:]):
            return True
        if "/**/" in pattern and posix.full_match(pattern.replace("/**/", "/", 1)):
            return True
    return False


def _extract_surface_from_line(line):
    """Return (surface_or_none, parse_error_bool) from a Markdown line."""
    html_match = _HTML_SURFACE_RE.search(line)
    if html_match:
        expr = html_match.group(1).strip()
        try:
            parsed = parse_surface(expr, template=True)
            if parsed[0] == "branch":
                return None, True
            return parsed, False
        except ValueError:
            return None, True

    line_match = _LINE_SURFACE_RE.match(line.strip())
    if line_match:
        expr = line_match.group(1).strip()
        if expr.startswith("`") and expr.endswith("`") and len(expr) >= 2:
            expr = expr[1:-1].strip()
        try:
            parsed = parse_surface(expr, template=True)
            if parsed[0] == "branch":
                return None, True
            return parsed, False
        except ValueError:
            return None, True

    for tick in _BACKTICK_RE.findall(line):
        candidate = tick.strip()
        if not candidate:
            continue
        try:
            parsed = parse_surface(candidate, template=True)
            if parsed[0] != "branch":
                return parsed, False
        except ValueError:
            if _LOOKS_LIKE_SURFACE_RE.match(candidate):
                return None, True
    return None, False


def openspec_inventory(files, spec_or_globs=None):
    if spec_or_globs is None:
        globs = ["**/spec.md", "spec.md"]
    elif isinstance(spec_or_globs, dict):
        _, globs = openspec_config(spec_or_globs)
    elif (
        isinstance(spec_or_globs, tuple)
        and len(spec_or_globs) == 2
        and isinstance(spec_or_globs[0], str)
        and isinstance(spec_or_globs[1], (list, tuple))
    ):
        globs = list(spec_or_globs[1])
    elif isinstance(spec_or_globs, (list, tuple)):
        globs = [_validate_glob(g) for g in spec_or_globs]
    else:
        raise ValueError("invalid OpenSpec configuration")

    matched_docs = [
        (path, data)
        for path, data in sorted(files.items())
        if _matches_openspec_glob(path, globs)
    ]
    if not matched_docs:
        return [], [["empty-openspec-inventory", None, "no OpenSpec spec.md files matched"]]

    rows = []
    gaps = []
    seen_surface_shapes = set()

    def record_surface(surf, doc, anchor):
        key = evidence.canonical(shape(surf))
        if key not in seen_surface_shapes:
            seen_surface_shapes.add(key)
            rows.append({"rel": RELATION, "args": [surf, doc, anchor]})

    for doc, raw_bytes in matched_docs:
        try:
            text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError:
            gaps.append(["openspec-parse-error", doc, 1])
            continue

        lines = text.splitlines()
        req = None
        scen = None
        doc_reqs = 0
        doc_had_error = False

        def flush_scen():
            nonlocal scen
            if scen is None or req is None:
                scen = None
                return
            eff_surf = scen["surface"] if scen["surface"] is not None else req["surface"]
            if scen["surface"] is not None:
                record_surface(scen["surface"], doc, f"L{scen['line']}")
            rows.append({
                "rel": SCENARIO_RELATION,
                "args": [f"{req['cap_id']}::{scen['name']}", eff_surf, doc, scen["line"]],
            })
            scen = None

        def flush_req():
            nonlocal req
            flush_scen()
            if req is None:
                return
            if req["scenarios"] == 0:
                rows.append({
                    "rel": SCENARIO_RELATION,
                    "args": [req["cap_id"], req["surface"], doc, req["line"]],
                })
            req = None

        for lineno, line in enumerate(lines, start=1):
            req_match = _REQ_RE.match(line)
            if req_match:
                flush_req()
                raw_cap = _HTML_SURFACE_RE.sub("", req_match.group(1)).strip()
                if not raw_cap or any(c in raw_cap for c in "\r\n\0"):
                    gaps.append(["openspec-parse-error", doc, lineno])
                    doc_had_error = True
                    continue
                surf, err = _extract_surface_from_line(line)
                if err:
                    gaps.append(["openspec-parse-error", doc, lineno])
                    doc_had_error = True
                    continue
                doc_reqs += 1
                req = {"cap_id": raw_cap, "line": lineno, "surface": surf, "scenarios": 0}
                if surf is not None:
                    record_surface(surf, doc, f"L{lineno}")
                continue

            scen_match = _SCEN_RE.match(line)
            if scen_match:
                if req is None:
                    gaps.append(["openspec-parse-error", doc, lineno])
                    doc_had_error = True
                    continue
                flush_scen()
                raw_name = _HTML_SURFACE_RE.sub("", scen_match.group(1)).strip()
                if not raw_name or any(c in raw_name for c in "\r\n\0"):
                    gaps.append(["openspec-parse-error", doc, lineno])
                    doc_had_error = True
                    continue
                surf, err = _extract_surface_from_line(line)
                if err:
                    gaps.append(["openspec-parse-error", doc, lineno])
                    doc_had_error = True
                    continue
                req["scenarios"] += 1
                scen = {"name": raw_name, "line": lineno, "surface": surf}
                continue

            if _HEADING_RE.match(line):
                flush_req()
                continue

            if scen is not None:
                surf, err = _extract_surface_from_line(line)
                if err:
                    gaps.append(["openspec-parse-error", doc, lineno])
                    doc_had_error = True
                elif surf is not None and scen["surface"] is None:
                    scen["surface"] = surf
            elif req is not None:
                surf, err = _extract_surface_from_line(line)
                if err:
                    gaps.append(["openspec-parse-error", doc, lineno])
                    doc_had_error = True
                elif surf is not None and req["surface"] is None:
                    req["surface"] = surf
                    record_surface(surf, doc, f"L{lineno}")

        flush_req()
        if doc_reqs == 0 and not doc_had_error:
            gaps.append(["empty-openspec-inventory", doc, "no requirements found"])

    if not rows and not gaps:
        gaps.append(["empty-openspec-inventory", None, "empty OpenSpec inventory"])
    return rows, gaps


def reconciliation_exemptions(config, *, three_way):
    if three_way:
        return exemptions(config["contract"])
    raw_list = config.get("exemptions", [])
    if not isinstance(raw_list, list):
        raise ValueError("exemptions must be a list")
    rows = []
    seen = set()
    for row in raw_list:
        if not isinstance(row, dict) or set(row) != {"surface", "cell", "reason"}:
            raise ValueError("exemptions require surface, cell, and reason")
        surf = parse_surface(row["surface"], template=True)
        cell = row["cell"]
        reason = row["reason"]
        if cell not in {"static_only", "runtime_only", "neither"} or not isinstance(reason, str) or not reason.strip():
            raise ValueError("exemptions require a valid gap cell and nonempty reason")
        key = (evidence.canonical(shape(surf)), cell)
        if key in seen:
            raise ValueError("duplicate exemption")
        seen.add(key)
        rows.append([surf, cell, reason])
    return rows


def exemptions(spec):
    rows = []
    seen = set()
    for row in spec.get("exemptions", []):
        if set(row) != {"surface", "reason", *DIMENSIONS}:
            raise ValueError("contract exemptions require a surface, three statuses, and a reason")
        identity = shape(parse_surface(row["surface"], template=True))
        statuses = [row[dimension] for dimension in DIMENSIONS]
        reason = row["reason"]
        if (any(status not in ("present", "absent") for status in statuses)
                or statuses == ["present"] * 3 or not isinstance(reason, str) or not reason.strip()):
            raise ValueError("contract exemptions require determinate gap statuses and a reason")
        key = (evidence.canonical(identity), tuple(statuses))
        if key in seen:
            raise ValueError("duplicate contract exemption")
        seen.add(key)
        rows.append([identity, statuses, reason])
    return rows


def finding(row):
    surface_tuple, statuses, support, complete, exemption = row
    return {
        "surface": format_surface(surface_tuple),
        "surface_tuple": surface_tuple,
        **{
            dimension: {"status": status, "support": facts, "complete": closed}
            for dimension, status, facts, closed in zip(DIMENSIONS, statuses, support, complete)
        },
        "exemption": exemption,
    }

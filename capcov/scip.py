"""Resolve captured handler spans and call graphs using an order-independent SCIP JSON export."""

from collections import defaultdict
from pathlib import PurePosixPath
from typing import NamedTuple

from . import evidence, producers, surfaces

_DEFAULT_SUFFIXES = {
    "go": (".go",),
    "python": (".py",),
    "typescript": (".ts", ".tsx"),
    "javascript": (".js", ".jsx"),
    "rust": (".rs",),
}

_EXT_TO_LANG = {
    ".go": "go",
    ".py": "python",
    ".ts": "typescript",
    ".tsx": "tsx",
    ".js": "javascript",
    ".jsx": "javascript",
    ".rs": "rust",
}


def _field(mapping, snake, camel, default=None):
    return mapping.get(snake, mapping.get(camel, default))


def _byte_column(line, offset, encoding):
    if encoding == "utf8":
        if offset > len(line):
            raise ValueError("SCIP byte column lies outside source")
        line[:offset].decode("utf-8")
        return offset
    text = line.decode("utf-8")
    units = text.encode("utf-16-le") if encoding == "utf16" else text.encode("utf-32-le")
    width = 2 if encoding == "utf16" else 4
    if offset * width > len(units):
        raise ValueError("SCIP character column lies outside source")
    return len(units[:offset * width].decode("utf-16-le" if width == 2 else "utf-32-le").encode())


def relations_digest(definitions, references, unindexed_files, duplicate_definitions):
    payload = {
        "format": "scip-relations/v2",
        "definitions": definitions,
        "references": references,
        "unindexed_files": unindexed_files,
        "duplicate_definitions": duplicate_definitions,
    }
    return evidence.digest(evidence.canonical(payload))


class ExportedRelations(NamedTuple):
    definitions: list
    references: list
    unindexed_files: list
    duplicate_definitions: list

    @property
    def relations_sha256(self):
        return relations_digest(
            self.definitions,
            self.references,
            self.unindexed_files,
            self.duplicate_definitions,
        )


def _load_scip(spec, target_dir, source_id, files):
    if spec["source_sha256"] != source_id:
        raise ValueError("SCIP index source snapshot mismatch")
    path = evidence.confine_path(target_dir, spec["path"], must_exist=True)
    raw = path.read_bytes()
    index_id = evidence.digest(raw)
    if index_id != spec["sha256"]:
        raise ValueError("SCIP index digest mismatch")
    index = evidence.parse(raw)
    if not isinstance(index, dict) or not isinstance(index.get("documents"), list):
        raise ValueError("SCIP index must contain a documents list")
    encoding = spec["columns"]
    if encoding not in {"utf8", "utf16", "utf32"}:
        raise ValueError("SCIP columns must be utf8, utf16, or utf32")

    definitions = set()
    references = set()
    defs_by_sym = defaultdict(set)
    indexed_docs = set()

    for document in index["documents"]:
        name = _field(document, "relative_path", "relativePath")
        if not isinstance(name, str) or not name:
            continue
        indexed_docs.add(name)
        if name not in files:
            continue
        lines = files[name].split(b"\n")
        for occurrence in document.get("occurrences", []):
            span = occurrence.get("range", [])
            symbol = occurrence.get("symbol")
            if not symbol or len(span) not in (3, 4):
                continue
            if any(type(value) is not int or value < 0 for value in span):
                raise ValueError("invalid SCIP occurrence range")
            start, col = span[:2]
            end, end_col = (start, span[2]) if len(span) == 3 else span[2:]
            if end < start or end >= len(lines):
                raise ValueError("SCIP occurrence lies outside source")
            col = _byte_column(lines[start], col, encoding)
            end_col = _byte_column(lines[end], end_col, encoding)
            if (end, end_col) <= (start, col):
                continue
            entry = (symbol, name, start + 1, col, end + 1, end_col)
            roles = _field(occurrence, "symbol_roles", "symbolRoles", 0)
            if roles & 1:
                definitions.add(entry)
                defs_by_sym[symbol].add((name, start + 1, col, end + 1, end_col))
            else:
                references.add(entry)

    suffixes = spec.get("suffixes")
    if suffixes is not None:
        suffix_tuple = tuple(suffixes)
    elif spec.get("language"):
        suffix_tuple = _DEFAULT_SUFFIXES.get(spec["language"], ())
    else:
        doc_exts = sorted({PurePosixPath(d).suffix for d in indexed_docs if PurePosixPath(d).suffix})
        suffix_tuple = tuple(doc_exts) if doc_exts else (".go", ".py", ".ts", ".tsx", ".js", ".jsx", ".rs")

    unindexed_files = sorted(
        fname for fname in files
        if (not suffix_tuple or fname.endswith(suffix_tuple)) and fname not in indexed_docs
    )
    duplicate_defs = sorted(sym for sym, spans in defs_by_sym.items() if len(spans) > 1)

    sorted_defs = [list(item) for item in sorted(definitions)]
    sorted_refs = [list(item) for item in sorted(references)]
    return index_id, encoding, sorted_defs, sorted_refs, unindexed_files, duplicate_defs, defs_by_sym


def export_relations(spec, target_dir, source_id, files):
    _, _, sorted_defs, sorted_refs, unindexed_files, duplicate_defs, _ = _load_scip(
        spec, target_dir, source_id, files,
    )
    return ExportedRelations(sorted_defs, sorted_refs, unindexed_files, duplicate_defs)


def _extract_snapshot_functions(files):
    from tree_sitter import Parser

    parsers = {}
    funcs_by_file = {}
    for rel_path, data in sorted(files.items()):
        ext = PurePosixPath(rel_path).suffix
        lang_name = _EXT_TO_LANG.get(ext)
        if lang_name is None:
            continue
        if lang_name not in parsers:
            parsers[lang_name] = Parser(producers._get_ts_language(lang_name))
        root = parsers[lang_name].parse(data).root_node
        funcs_by_file[rel_path] = producers._extract_file_functions(lang_name, root, rel_path)
    return funcs_by_file


def _lookup_handler_spans(locations, identity, handler, name, line):
    if not locations:
        return ()
    key = (evidence.canonical(identity), handler, name, line)
    if key in locations:
        return locations[key]
    try:
        legacy_key = (tuple(identity), handler, name, line)
        if legacy_key in locations:
            return locations[legacy_key]
    except TypeError:
        pass
    return ()


def resolve(spec, target_dir, source_id, files, locations, static_rows, ast_calls=()):
    index_id, encoding, sorted_defs, sorted_refs, unindexed_files, duplicate_defs, defs_by_sym = _load_scip(
        spec, target_dir, source_id, files,
    )
    rels_sha = relations_digest(sorted_defs, sorted_refs, unindexed_files, duplicate_defs)

    refs_by_span0 = defaultdict(set)
    defs_by_span0 = defaultdict(set)
    defs_in_file = defaultdict(list)
    for sym, fname, sline, scol, eline, ecol in sorted_defs:
        defs_by_span0[(fname, sline - 1, scol, eline - 1, ecol)].add(sym)
        defs_in_file[fname].append((sym, sline, scol, eline, ecol))
    for sym, fname, sline, scol, eline, ecol in sorted_refs:
        refs_by_span0[(fname, sline - 1, scol, eline - 1, ecol)].add(sym)

    # Map Tree-sitter function definitions to unique SCIP definitions
    funcs_by_file = _extract_snapshot_functions(files)
    local_to_scip = {}
    scip_func_bodies = defaultdict(list)  # fname -> list of (start_line, end_line, name_line, scip_sym)

    for fname, fn_list in funcs_by_file.items():
        name_counts = defaultdict(int)
        for fn in fn_list:
            name_counts[fn["name"]] += 1
        file_defs = defs_in_file.get(fname, [])
        for fn in fn_list:
            n_row0, n_col0, n_erow0, n_ecol0 = fn["name_span"]
            exact_syms = defs_by_span0.get((fname, n_row0, n_col0, n_erow0, n_ecol0), set())
            if not exact_syms:
                # Fallback: definition occurrence on the name's line inside name column bounds
                exact_syms = {
                    sym for sym, d_sl, d_sc, d_el, d_ec in file_defs
                    if d_sl == n_row0 + 1 and d_sc >= n_col0 and d_ec <= n_ecol0
                }
            if len(exact_syms) == 1:
                sym, = exact_syms
                if len(defs_by_sym[sym]) == 1:
                    local_to_scip[fn["sym"]] = sym
                    if name_counts[fn["name"]] == 1:
                        local_to_scip[f"local:{fname}:{fn['name']}"] = sym
                    scip_func_bodies[fname].append((fn["start_line"], fn["end_line"], n_row0 + 1, sym))

    # Normalize incoming static_rows + ast_calls
    surface_rows = []
    branch_rows = []
    other_rows = []
    for item in [*static_rows, *ast_calls]:
        if isinstance(item, dict) and "rel" in item and "args" in item:
            rel, args = item["rel"], item["args"]
        elif isinstance(item, (list, tuple)) and len(item) == 4:
            rel, args = "static_surface", list(item)
        else:
            raise ValueError(f"unsupported static row for SCIP resolution: {item!r}")
        if rel == "static_surface":
            surface_rows.append(args)
        elif rel == "static_branch":
            branch_rows.append({"rel": "static_branch", "args": list(args)})
        elif rel == "handler_symbol":
            # Re-emitted via SCIP resolution below
            continue
        elif rel in {"call_edge", "store_op", "unresolved_call"}:
            other_rows.append({"rel": rel, "args": list(args)})

    unresolved_gaps = []
    handler_reports = defaultdict(list)
    scip_facts = []

    for identity, handler, name, line in surface_rows:
        scip_facts.append({"rel": "static_surface", "args": [identity, handler, name, line]})
        spans = _lookup_handler_spans(locations, identity, handler, name, line)
        symbols = set()
        for span in spans:
            symbols |= refs_by_span0.get((name, *span), set())
            if not symbols:
                symbols |= defs_by_span0.get((name, *span), set())
        report_entry = {"handler": handler, "file": name, "line": line}
        if len(spans) == 1 and len(symbols) == 1:
            sym, = symbols
            report_entry["symbol"] = sym
            report_entry["definitions"] = [
                {"file": f, "line": sline, "byte_column": scol}
                for f, sline, scol, _, _ in sorted(defs_by_sym[sym])
            ]
            if len(report_entry["definitions"]) == 1:
                scip_facts.append({"rel": "handler_symbol", "args": [identity, sym, name, line]})
                local_to_scip.setdefault(f"local:{name}:{handler}", sym)
            else:
                report_entry["unresolved"] = "expected one definition within the source snapshot"
                unresolved_gaps.append(["scip-unresolved-handler", identity, f"{name}:{line}"])
        else:
            report_entry["unresolved"] = "expected one SCIP reference at the captured handler span"
            unresolved_gaps.append(["scip-unresolved-handler", identity, f"{name}:{line}"])
        handler_reports[evidence.canonical(identity).decode("utf-8")].append(report_entry)

    scip_facts.extend(branch_rows)

    # Traverse SCIP call-site references within function definition spans
    for sym, ref_file, ref_line_1, ref_col, _, _ in sorted_refs:
        if sym not in defs_by_sym:
            continue
        enclosing = None
        for sline, eline, nline, caller_sym in scip_func_bodies.get(ref_file, ()):
            if sline <= ref_line_1 <= eline:
                if sym == caller_sym and ref_line_1 == nline:
                    continue
                if enclosing is None or (eline - sline) < (enclosing[1] - enclosing[0]):
                    enclosing = (sline, eline, caller_sym)
        if enclosing is not None:
            scip_facts.append({
                "rel": "call_edge",
                "args": [enclosing[2], sym, "scip", ref_file, ref_line_1],
            })

    # Suppress AST unresolved_call on sites explicitly resolved by environment config recovery
    config_recovered_sites = {
        (row["args"][3], row["args"][4])
        for row in other_rows
        if row["rel"] == "call_edge" and row["args"][2] == "config-recovered"
    }

    for row in other_rows:
        rel, args = row["rel"], row["args"]
        if rel == "call_edge":
            caller, callee, kind, fname, line = args
            scip_facts.append({
                "rel": "call_edge",
                "args": [
                    local_to_scip.get(caller, caller),
                    local_to_scip.get(callee, callee),
                    kind,
                    fname,
                    line,
                ],
            })
        elif rel == "store_op":
            owner, entity, op_kind, fname, line = args
            scip_facts.append({
                "rel": "store_op",
                "args": [local_to_scip.get(owner, owner), entity, op_kind, fname, line],
            })
        elif rel == "unresolved_call":
            caller, kind, fname, line = args
            if (fname, line) in config_recovered_sites:
                continue
            scip_facts.append({
                "rel": "unresolved_call",
                "args": [local_to_scip.get(caller, caller), kind, fname, line],
            })

    for ufile in unindexed_files:
        unresolved_gaps.append(["scip-unindexed-file", ufile, None])
    for dup_sym in duplicate_defs:
        unresolved_gaps.append(["scip-duplicate-definition", dup_sym, None])

    metadata = {
        "sha256": index_id,
        "source_sha256": source_id,
        "columns": encoding,
        "relations_sha256": rels_sha,
        "unindexed_files": unindexed_files,
        "duplicate_definitions": duplicate_defs,
        "handlers": dict(handler_reports),
    }
    return metadata, evidence._ordered(scip_facts), evidence._ordered(unresolved_gaps), rels_sha


def graph_policy(config):
    graph = config.get("graph", {})
    if not isinstance(graph, dict):
        raise ValueError("[graph] must be a table")
    unknown = set(graph) - {"must_reach", "forbid_reach"}
    if unknown:
        raise ValueError(f"[graph] contains unknown keys: {sorted(unknown)}")
    must_reach = []
    for rule in graph.get("must_reach", []):
        if not isinstance(rule, dict) or set(rule) != {"surface", "target"}:
            raise ValueError("graph.must_reach entries require 'surface' and 'target'")
        target = rule["target"]
        if not isinstance(target, str) or not target or any(c in target for c in "\r\n\0"):
            raise ValueError("graph.must_reach target must be a nonempty single-line string")
        must_reach.append([surfaces.parse_surface(rule["surface"], template=True), target])
    forbid_reach = []
    for rule in graph.get("forbid_reach", []):
        if not isinstance(rule, dict) or set(rule) != {"surface", "target"}:
            raise ValueError("graph.forbid_reach entries require 'surface' and 'target'")
        target = rule["target"]
        if not isinstance(target, str) or not target or any(c in target for c in "\r\n\0"):
            raise ValueError("graph.forbid_reach target must be a nonempty single-line string")
        forbid_reach.append([surfaces.parse_surface(rule["surface"], template=True), target])
    return [must_reach, forbid_reach]

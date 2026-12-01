"""Resolve captured handler spans using a pinned SCIP JSON export."""

from collections import defaultdict

from . import evidence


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


def resolve(spec, directory, source_id, files, locations, rows):
    path = directory / spec["path"]
    if spec["source_sha256"] != source_id:
        raise ValueError("SCIP index source snapshot mismatch")
    raw = path.read_bytes()
    index_id = evidence.digest(raw)
    if index_id != spec["sha256"]:
        raise ValueError("SCIP index digest mismatch")
    index = evidence.parse(raw)
    encoding = spec["columns"]
    if encoding not in {"utf8", "utf16", "utf32"}:
        raise ValueError("SCIP columns must be utf8, utf16, or utf32")
    definitions = defaultdict(set)
    references = defaultdict(set)
    for document in index["documents"]:
        name = _field(document, "relative_path", "relativePath")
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
            position = (name, start, col, end, end_col)
            roles = _field(occurrence, "symbol_roles", "symbolRoles", 0)
            if roles & 1:
                definitions[symbol].add(position)
            else:
                references[position].add(symbol)
    out = defaultdict(list)
    for identity, handler, name, line in rows:
        spans = locations.get((tuple(identity), handler, name, line), ())
        symbols = {symbol for span in spans for symbol in references.get((name, *span), ())}
        result = {"handler": handler, "file": name, "line": line}
        if len(spans) == 1 and len(symbols) == 1:
            symbol, = symbols
            result["symbol"] = symbol
            result["definitions"] = [
                {"file": file, "line": start + 1, "byte_column": col}
                for file, start, col, _, _ in sorted(definitions[symbol])
            ]
            if len(result["definitions"]) != 1:
                result["unresolved"] = "expected one definition within the source snapshot"
        else:
            result["unresolved"] = "expected one SCIP reference at the captured handler span"
        out[tuple(identity)].append(result)
    return {"sha256": index_id, "source_sha256": source_id, "columns": encoding}, out

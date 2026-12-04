"""Inventory OpenAPI paths and validate exact three-way exemptions."""

from pathlib import Path
import re

from . import evidence
from .http import shape, surface

METHODS = {"get", "put", "post", "delete", "options", "head", "patch", "trace"}
DIMENSIONS = ("declared", "discovered", "exercised")
RELATION = "declared_surface"
PREDICATE = "openapi-path-inventory/v1"
ISSUER = evidence.producer_identity("contract", "openapi-json", Path(__file__).read_bytes())


def config(spec):
    document = evidence.source_file(spec["document"])
    prefix = spec.get("prefix", "")
    if prefix:
        _, prefix = surface("GET", prefix)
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
                identity = surface(method.upper(), prefix + path, template=True)
            except ValueError:
                gaps.append(["unsupported-openapi-route", document, location])
                continue
            canonical = tuple(shape(identity))
            if canonical in seen:
                raise ValueError(f"duplicate OpenAPI operation shape: {canonical[0]} {canonical[1]}")
            seen.add(canonical)
            rows.append({"rel": RELATION, "args": [identity, document, location]})
    if not rows:
        gaps.append(["empty-openapi-inventory", document, "/paths"])
    return rows, gaps


def exemptions(spec):
    rows = []
    seen = set()
    for row in spec.get("exemptions", []):
        if set(row) != {"surface", "reason", *DIMENSIONS}:
            raise ValueError("contract exemptions require a surface, three statuses, and a reason")
        identity = shape(surface(*row["surface"].split(" ", 1), template=True))
        statuses = [row[dimension] for dimension in DIMENSIONS]
        reason = row["reason"]
        if (any(status not in ("present", "absent") for status in statuses)
                or statuses == ["present"] * 3 or not isinstance(reason, str) or not reason.strip()):
            raise ValueError("contract exemptions require determinate gap statuses and a reason")
        key = (tuple(identity), tuple(statuses))
        if key in seen:
            raise ValueError("duplicate contract exemption")
        seen.add(key)
        rows.append([identity, statuses, reason])
    return rows


def finding(row):
    (method, path), statuses, support, complete, exemption = row
    return {
        "surface": f"{method} {path}",
        **{
            dimension: {"status": status, "support": facts, "complete": closed}
            for dimension, status, facts, closed in zip(DIMENSIONS, statuses, support, complete)
        },
        "exemption": exemption,
    }

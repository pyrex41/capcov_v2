"""Resolve route blind spots from a pinned routes file (`[routes]`).

Some registrations can't be read statically: a pattern built by ``Sprintf``, or a value read from a table at
startup. A routes file names, for each such call site, the surfaces it registers. A person can write it, or a
service can dump it (for example with a wrapper that records the caller of each registration). It is evidence,
so it is pinned like a HAR: by its own digest and by the source snapshot it was recorded against.

    {"format": "capcov-routes/v1",
     "routes": [{"file": "main.go", "line": 13, "surfaces": ["GET /v2/notes"]},
                {"file": "main.go", "line": 14, "surfaces": []}]}

An entry resolves a blind route site only on an exact match of snapshot-relative file and line. An entry that
matches no blind site is an error: the source moved, or the entry is stale. ``surfaces: []`` states that the
call registers no route. Resolved surfaces carry ``routes-file`` as their handler text, so they stay
distinguishable from literal and folded captures.
"""

import json

from . import evidence
from .surfaces import parse_surface

FORMAT = "capcov-routes/v1"
HANDLER = "routes-file"
ROUTE_BLIND_KINDS = frozenset({"unclassified-route-call", "unsupported-route-pattern"})
MAX_ENTRIES = 10_000


def validate_spec(spec):
    if spec is None:
        return None
    if not isinstance(spec, dict):
        raise ValueError("[routes] must be a table")
    unknown = set(spec) - {"file", "sha256", "recorded_source_sha256"}
    if unknown:
        raise ValueError(f"[routes] contains unknown keys: {sorted(unknown)}")
    if not isinstance(spec.get("file"), str) or not spec["file"]:
        raise ValueError("routes.file must be a policy-relative path")
    for key in ("sha256", "recorded_source_sha256"):
        if not isinstance(spec.get(key), str) or not evidence.DIGEST.fullmatch(spec[key]):
            raise ValueError(f"routes.{key} must be a SHA-256 digest")
    return dict(spec)


def load(spec, policy_root, source_id):
    path = evidence.confine_path(policy_root, spec["file"], must_exist=True)
    data = evidence._read_regular_nofollow(path)
    if evidence.digest(data) != spec["sha256"]:
        raise ValueError("routes file digest does not match routes.sha256")
    if source_id != spec["recorded_source_sha256"]:
        raise ValueError("routes file source snapshot mismatch: record it again for this source")
    try:
        doc = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ValueError("routes file is not UTF-8 JSON") from exc
    if not isinstance(doc, dict) or set(doc) != {"format", "routes"} or doc["format"] != FORMAT:
        raise ValueError(f"routes file format must be {FORMAT} with only format and routes")
    entries = doc["routes"]
    if not isinstance(entries, list) or len(entries) > MAX_ENTRIES:
        raise ValueError("routes must be a list of at most 10000 entries")
    resolved = {}
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict) or set(entry) != {"file", "line", "surfaces"}:
            raise ValueError(f"routes[{index}] must have exactly file, line and surfaces")
        file, line, names = entry["file"], entry["line"], entry["surfaces"]
        if not isinstance(file, str) or type(line) is not int or line <= 0:
            raise ValueError(f"routes[{index}] needs a relative file and a positive line")
        file = evidence.source_file(file)
        if not isinstance(names, list) or any(not isinstance(n, str) for n in names):
            raise ValueError(f"routes[{index}].surfaces must be a list of surface strings")
        identities = []
        for name in names:
            try:
                identity = parse_surface(name, template=True)
            except (ValueError, TypeError) as exc:
                raise ValueError(f"routes[{index}] has an unparsable surface: {name!r}") from exc
            if identity[0] == "branch":
                raise ValueError(f"routes[{index}] surface cannot be a branch")
            identities.append(identity)
        if (file, line) in resolved:
            raise ValueError(f"routes file has a duplicate entry for {file}:{line}")
        resolved[(file, line)] = identities
    return resolved


def apply(resolved, facts, blind, *, use_scip):
    """Return (facts, blind) with each matched blind route site replaced by its declared surfaces."""
    sites = {(row[1], row[2]) for row in blind if row[0] in ROUTE_BLIND_KINDS}
    stale = sorted(f"{f}:{l}" for f, l in resolved if (f, l) not in sites)
    if stale:
        raise ValueError(f"routes entry matches no blind route site: {', '.join(stale[:5])}")
    remaining = [row for row in blind if not (row[0] in ROUTE_BLIND_KINDS and (row[1], row[2]) in resolved)]
    added = []
    for (file, line), identities in sorted(resolved.items()):
        for identity in identities:
            added.append({"rel": "static_surface", "args": [identity, HANDLER, file, line]})
            if not use_scip:
                added.append({"rel": "handler_symbol", "args": [identity, f"local:{file}:{HANDLER}", file, line]})
    return evidence._ordered([*facts, *added]), evidence._ordered(remaining)

"""Canonical v2 evidence, three-root confinement, HMAC provenance, and row validation."""

from contextlib import contextmanager
import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import stat
import tempfile

from . import surfaces

FORMAT = "capcov-evidence/v2"
PRODUCER_FORMAT = "capcov-producer/v2"
RUN_DOMAIN = b"capcov-run/v2\0"
SERVE_DOMAIN = b"capcov-serve/v2\0"
EXPECTATIONS_FORMAT = "capcov-expectations/v2"

DIGEST = re.compile(r"[0-9a-f]{64}")
SEMVER = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")
PRODUCER_NAME = re.compile(r"[a-z][a-z0-9-]*")
UNRESOLVED_KIND = re.compile(r"[a-z][a-z0-9-]*")

ROLES = ("static", "contract", "observe", "outcomes", "replay", "faults")
ARTIFACT_REQUIRED_ROLES = frozenset({"observe", "outcomes"})
ARTIFACT_NULL_ROLES = frozenset({"static", "contract", "replay", "faults"})

EDGE_KINDS = frozenset({"scip", "ast", "config-recovered", "router-mount", "plugin"})
OP_KINDS = frozenset({"read", "write", "delete", "ddl", "tx"})
BRANCH_KINDS = frozenset({"branch", "guard", "exception", "error", "conditional"})
RPC_NEGATIVE_STATUSES = frozenset({
    "INVALID_ARGUMENT",
    "NOT_FOUND",
    "ALREADY_EXISTS",
    "PERMISSION_DENIED",
    "UNAUTHENTICATED",
    "FAILED_PRECONDITION",
})
OUTCOME_STATUSES = frozenset({"passed", "failure", "error", "skipped"})
REPLAY_OUTCOME_TAGS = frozenset({"pass", "fail", "unresolved"})
CHECK_FIELDS = frozenset({
    "status",
    "json",
    "json_predicate",
    "text_equals",
    "text_contains",
    "exit_status",
    "stdout",
    "stderr",
    "file_digest",
    "sqlite",
})
CHECK_ITEM_KEYS = frozenset({
    "expected",
    "field",
    "lookup",
    "match",
    "observed",
    "phase",
    "pointer",
    "predicate",
    "reason",
})
FAULT_EVENT_KINDS = frozenset({"invoke", "ok", "fail", "info"})
FAULT_EVENT_KEYS = frozenset({"seq", "op", "kind", "idempotency_key", "effect_id", "store"})

ALLOWED_WITNESSES = {
    "static": {
        ("static_surface", "static-inventory/v2"),
        ("call_edge", "scip-graph/v2"),
    },
    "contract": {
        ("declared_surface", "openapi-inventory/v2"),
        ("declared_surface", "openspec-inventory/v2"),
    },
    "observe": {
        ("runtime_surface", "har-capture/v2"),
        ("runtime_surface", "cli-transcript/v2"),
        ("runtime_surface", "rpc-capture/v2"),
        ("runtime_surface", "otlp-trace/v2"),
        ("runtime_branch", "branch-trace/v2"),
    },
    "outcomes": {
        ("test_observation", "junit-outcomes/v2"),
    },
    "replay": {
        ("replay_step", "behavioral-replay/v2"),
    },
    "faults": {
        ("fault_history", "fault-schedules/v2"),
    },
}

BINDING_REQUIRED_KEYS = frozenset({
    "nonce",
    "policy_sha256",
    "run_id",
    "source_patterns",
    "source_sha256",
    "verification",
})
BINDING_OPTIONAL_KEYS = frozenset({
    "source_files",
    "binary_sha256",
    "runtime_binary_sha256",
    "profile",
})


def _has_control(text):
    return any(c in text for c in "\r\n\0")


def canonical(value):
    return json.dumps(
        value, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _invalid_constant(value):
    raise ValueError(f"invalid JSON constant: {value}")


def parse(data):
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("parse expects bytes")
    return json.loads(
        bytes(data).decode("utf-8"), object_pairs_hook=_object, parse_constant=_invalid_constant
    )


def digest(data):
    return hashlib.sha256(data).hexdigest()


def write_canonical(path, value, *, durable=False):
    path = Path(path)
    payload = canonical(value) + b"\n"
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as output:
        temporary = Path(output.name)
        try:
            output.write(payload)
            if durable:
                output.flush()
                os.fsync(output.fileno())
            output.close()
            temporary.replace(path)
            if durable:
                directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(directory)
                finally:
                    os.close(directory)
        finally:
            temporary.unlink(missing_ok=True)


write = write_canonical


def source_file(name):
    if not isinstance(name, str) or not name or _has_control(name) or "\\" in name:
        raise ValueError("expected a relative source file")
    if name.startswith("/"):
        raise ValueError("source file must stay inside the source root")
    path = PurePosixPath(name)
    if path.is_absolute() or ".." in path.parts or "." in path.parts or not path.parts:
        raise ValueError("source file must stay inside the source root")
    return path.as_posix()


def _check_not_symlink(path, label="path"):
    if path.is_symlink():
        raise ValueError(f"{label} cannot be a symlink: {path}")


def _check_no_symlink_components(root, rel_parts):
    current = root
    for part in rel_parts:
        current = current / part
        if current.is_symlink():
            raise ValueError(f"path cannot traverse or reference a symlink: {current}")


def confine_path(root, rel, *, allow_dot=False, must_exist=False):
    root_path = Path(root)
    _check_not_symlink(root_path, "root")
    base = root_path.resolve(strict=True)
    if not base.is_dir():
        raise ValueError("root must be a directory")
    if isinstance(rel, Path):
        rel_str = rel.as_posix()
    elif isinstance(rel, str):
        rel_str = rel
    else:
        raise ValueError("relative path must be a string or Path")
    if not rel_str or _has_control(rel_str) or "\\" in rel_str or rel_str.startswith("/"):
        raise ValueError("path must be relative without control characters or backslashes")
    posix = PurePosixPath(rel_str)
    if posix.is_absolute() or ".." in posix.parts:
        raise ValueError("path must stay inside root without '..' traversal")
    if not posix.parts:
        if allow_dot and rel_str == ".":
            return base
        raise ValueError("path must stay inside root without '.' traversal")
    _check_no_symlink_components(base, posix.parts)
    candidate = base.joinpath(*posix.parts)
    resolved = candidate.resolve(strict=must_exist)
    if not resolved.is_relative_to(base):
        raise ValueError("path escaped root")
    return resolved


def resolve_roots(*, config_path, target_dir=None, fixture_root=None, source_setting="."):
    config_file = Path(config_path)
    _check_not_symlink(config_file, "config file")
    _check_not_symlink(config_file.parent, "policy root")
    policy_root = config_file.parent.resolve(strict=True)
    if not policy_root.is_dir():
        raise ValueError("policy root must be a directory")

    if target_dir is None:
        target_base = policy_root
    else:
        target_path = Path(target_dir)
        _check_not_symlink(target_path, "target root")
        target_base = target_path.resolve(strict=True)
        if not target_base.is_dir():
            raise ValueError("target root must be a directory")

    target_root = confine_path(target_base, source_setting, allow_dot=True, must_exist=True)
    if not target_root.is_dir():
        raise ValueError("resolved target source root must be a directory")

    if fixture_root is None:
        fixture_base = policy_root
    else:
        fixture_path = Path(fixture_root)
        _check_not_symlink(fixture_path, "fixture root")
        fixture_base = fixture_path.resolve(strict=True)
        if not fixture_base.is_dir():
            raise ValueError("fixture root must be a directory")

    return policy_root, target_root, fixture_base


def check_work_dir(work, *, create=False):
    work_path = Path(work)
    _check_not_symlink(work_path, "work directory")
    if create:
        work_path.mkdir(mode=0o700, parents=True, exist_ok=True)
        _check_not_symlink(work_path, "work directory")
    entry = os.lstat(work_path)
    if not stat.S_ISDIR(entry.st_mode):
        raise ValueError("work path must be a directory")
    if entry.st_uid != os.geteuid() or entry.st_mode & 0o077:
        raise ValueError("work directory must be 0700 owned by the current user")
    return work_path.resolve(strict=True)


@contextmanager
def lock_work(work, *, create=False):
    work_root = check_work_dir(work, create=create)
    lock_path = work_root / "lock"
    flags = os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW
    fd = os.open(lock_path, flags, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise ValueError("another CapCov command is using this work directory") from exc
        yield work_root
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def local_key(path, create=False):
    key_path = Path(path)
    _check_not_symlink(key_path, "run key")
    flags = os.O_NOFOLLOW | os.O_NONBLOCK
    if create and not key_path.exists():
        with tempfile.NamedTemporaryFile(dir=key_path.parent) as output:
            output.write(secrets.token_bytes(32))
            output.flush()
            os.fsync(output.fileno())
            os.chmod(output.name, 0o600)
            try:
                os.link(output.name, key_path)
            except FileExistsError:
                pass
    with os.fdopen(os.open(key_path, flags | os.O_RDONLY), "rb") as stream:
        entry = os.fstat(stream.fileno())
        if (not stat.S_ISREG(entry.st_mode) or entry.st_mode & 0o077
                or entry.st_uid != os.geteuid() or entry.st_size != 32):
            raise ValueError("run key must be a private 0600 32-byte file owned by the current user")
        key = stream.read(33)
    if len(key) != 32:
        raise ValueError("invalid run key size")
    return key


def _read_regular_nofollow(path):
    target = Path(path)
    _check_not_symlink(target, "file")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(target, flags), "rb") as stream:
        entry = os.fstat(stream.fileno())
        if not stat.S_ISREG(entry.st_mode):
            raise ValueError("expected a regular file")
        return stream.read()


def snapshot(root, patterns, required_files=()):
    """Retain the exact bytes that producers consume."""
    root_path = Path(root)
    _check_not_symlink(root_path, "source root")
    base = root_path.resolve(strict=True)
    if not base.is_dir():
        raise ValueError("source root must be a directory")
    files = {}
    for pattern in patterns:
        if not isinstance(pattern, str) or not pattern or _has_control(pattern) or "\\" in pattern:
            raise ValueError("invalid source pattern")
        if pattern.startswith("/") or ".." in PurePosixPath(pattern).parts:
            raise ValueError("source patterns must stay inside the source root")
        for path in base.glob(pattern):
            if path.is_symlink() or not path.resolve().is_relative_to(base):
                raise ValueError("source pattern matched a symlink or escaped the root")
            rel = path.relative_to(base)
            _check_no_symlink_components(base, rel.parts)
            if path.is_file():
                files[rel.as_posix()] = path.read_bytes()
    for name in required_files:
        rel_name = source_file(name)
        resolved = confine_path(base, rel_name, must_exist=True)
        if not resolved.is_file():
            raise ValueError(f"required source file is not a regular file: {name}")
        if rel_name not in files:
            files[rel_name] = resolved.read_bytes()
    if not files:
        raise ValueError("source patterns matched no files")
    manifest = [[name, digest(files[name])] for name in sorted(files)]
    return digest(canonical(manifest)), files


def verify_snapshot(root, patterns, expected, required_files=()):
    if snapshot(root, patterns, required_files)[0] != expected:
        raise ValueError("source snapshot mismatch")


def _ordered(rows):
    return [parse(item) for item in sorted({canonical(row) for row in rows})]


def producer_identity(kind, name, code, *, version="0.1.0"):
    if kind not in ROLES:
        raise ValueError(f"unsupported producer role: {kind}")
    if not isinstance(name, str) or not PRODUCER_NAME.fullmatch(name):
        raise ValueError("invalid producer name")
    if not isinstance(version, str) or not SEMVER.fullmatch(version):
        raise ValueError("invalid producer version")
    return {
        "class": kind,
        "name": name,
        "version": version,
        "binary_sha256": digest(code),
    }


def _validate_binding(binding):
    if not isinstance(binding, dict):
        raise ValueError("binding must be an object")
    keys = set(binding)
    if not BINDING_REQUIRED_KEYS <= keys:
        raise ValueError("binding missing required keys")
    unknown = keys - (BINDING_REQUIRED_KEYS | BINDING_OPTIONAL_KEYS)
    if unknown:
        raise ValueError(f"binding contains unknown keys: {sorted(unknown)}")
    for field in ("nonce", "policy_sha256", "run_id", "source_sha256"):
        val = binding[field]
        if not isinstance(val, str) or not DIGEST.fullmatch(val):
            raise ValueError(f"invalid binding {field}")
    if digest(bytes.fromhex(binding["nonce"])) != binding["run_id"]:
        raise ValueError("binding run_id does not match nonce")
    if binding["verification"] != "exact":
        raise ValueError("binding verification must be 'exact'")
    patterns = binding["source_patterns"]
    if not isinstance(patterns, list) or not all(isinstance(p, str) and p for p in patterns):
        raise ValueError("binding source_patterns must be a list of nonempty strings")
    if "source_files" in binding:
        sfiles = binding["source_files"]
        if not isinstance(sfiles, list) or sfiles != sorted({source_file(f) for f in sfiles}):
            raise ValueError("binding source_files must be a sorted unique list of relative paths")
    for opt_hash in ("binary_sha256", "runtime_binary_sha256"):
        if opt_hash in binding:
            val = binding[opt_hash]
            if not isinstance(val, str) or not DIGEST.fullmatch(val):
                raise ValueError(f"invalid binding {opt_hash}")
    if "profile" in binding:
        prof = binding["profile"]
        if not isinstance(prof, str) or not prof or _has_control(prof):
            raise ValueError("invalid binding profile")
    return binding


def run_mac(key, binding):
    return hmac.digest(key, RUN_DOMAIN + canonical(binding), "sha256").hex()


def serve_mac(key, payload):
    return hmac.digest(key, SERVE_DOMAIN + canonical(payload), "sha256").hex()


def issue_run_ticket(
    work,
    key,
    *,
    source_sha256,
    policy_sha256,
    source_patterns,
    source_files=None,
    binary_sha256=None,
    runtime_binary_sha256=None,
    profile=None,
    nonce=None,
):
    work_root = check_work_dir(work)
    if nonce is None:
        nonce = secrets.token_hex(32)
    if not isinstance(nonce, str) or not DIGEST.fullmatch(nonce):
        raise ValueError("invalid run nonce")
    binding = {
        "nonce": nonce,
        "policy_sha256": policy_sha256,
        "run_id": digest(bytes.fromhex(nonce)),
        "source_patterns": list(source_patterns),
        "source_sha256": source_sha256,
        "verification": "exact",
    }
    if source_files:
        binding["source_files"] = sorted({source_file(f) for f in source_files})
    if binary_sha256 is not None:
        binding["binary_sha256"] = binary_sha256
    if runtime_binary_sha256 is not None:
        binding["runtime_binary_sha256"] = runtime_binary_sha256
    if profile is not None:
        binding["profile"] = profile
    _validate_binding(binding)
    ticket = {"binding": binding, "authentication": run_mac(key, binding)}
    write_canonical(work_root / "run.json", ticket, durable=True)
    return ticket


def verify_run_ticket(work, key, *, expected_source_sha256=None, expected_policy_sha256=None):
    work_root = check_work_dir(work)
    raw = _read_regular_nofollow(work_root / "run.json")
    ticket = parse(raw)
    if type(ticket) is not dict or set(ticket) != {"binding", "authentication"}:
        raise ValueError("invalid run ticket fields")
    if raw != canonical(ticket) + b"\n":
        raise ValueError("invalid run ticket canonical encoding")
    tag = ticket["authentication"]
    if not isinstance(tag, str) or not DIGEST.fullmatch(tag):
        raise ValueError("invalid run ticket authentication")
    binding = _validate_binding(ticket["binding"])
    if not hmac.compare_digest(tag, run_mac(key, binding)):
        raise ValueError("run authentication failed")
    if expected_source_sha256 is not None and binding["source_sha256"] != expected_source_sha256:
        raise ValueError("source snapshot mismatch, use a new run directory")
    if expected_policy_sha256 is not None and binding["policy_sha256"] != expected_policy_sha256:
        raise ValueError("policy mismatch, use a new run directory")
    return binding


def _validate_origin_tuple(origin_tuple):
    if not isinstance(origin_tuple, (list, tuple)) or len(origin_tuple) != 3:
        raise ValueError("origin must be [scheme, host, port]")
    scheme, host, port = origin_tuple
    if scheme not in {"http", "https"}:
        raise ValueError("invalid origin scheme")
    if not isinstance(host, str) or not host or _has_control(host):
        raise ValueError("invalid origin host")
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("invalid origin port")
    return [scheme, host.lower(), port]


def seal_runtime_observe(work, key, binding, *, binary_sha256, origin_tuple):
    work_root = check_work_dir(work)
    _validate_binding(binding)
    if not isinstance(binary_sha256, str) or not DIGEST.fullmatch(binary_sha256):
        raise ValueError("invalid runtime binary digest")
    payload = {
        "binding": binding,
        "binary_sha256": binary_sha256,
        "origin": _validate_origin_tuple(origin_tuple),
    }
    record = {**payload, "authentication": serve_mac(key, payload)}
    write_canonical(work_root / "runtime-observe.json", record, durable=True)
    return record


def verify_runtime_observe(work, key, binding, *, expected_binary_sha256=None):
    work_root = check_work_dir(work)
    raw = _read_regular_nofollow(work_root / "runtime-observe.json")
    record = parse(raw)
    if type(record) is not dict or set(record) != {"binding", "binary_sha256", "origin", "authentication"}:
        raise ValueError("invalid runtime-observe fields")
    if raw != canonical(record) + b"\n":
        raise ValueError("invalid runtime-observe canonical encoding")
    tag = record["authentication"]
    if not isinstance(tag, str) or not DIGEST.fullmatch(tag):
        raise ValueError("invalid runtime-observe authentication")
    payload = {
        "binding": record["binding"],
        "binary_sha256": record["binary_sha256"],
        "origin": record["origin"],
    }
    if not hmac.compare_digest(tag, serve_mac(key, payload)):
        raise ValueError("runtime-observe authentication failed")
    if record["binding"] != binding:
        raise ValueError("runtime-observe binding mismatch")
    if not isinstance(record["binary_sha256"], str) or not DIGEST.fullmatch(record["binary_sha256"]):
        raise ValueError("invalid runtime-observe binary digest")
    if expected_binary_sha256 is not None and record["binary_sha256"] != expected_binary_sha256:
        raise ValueError("runtime-observe binary digest mismatch")
    record["origin"] = _validate_origin_tuple(record["origin"])
    return record


def _check_artifact_digest(role, artifact_sha256):
    if role in ARTIFACT_REQUIRED_ROLES:
        if not isinstance(artifact_sha256, str) or not DIGEST.fullmatch(artifact_sha256):
            raise ValueError(f"role {role!r} evidence requires a 64-hex artifact_sha256")
    elif role in ARTIFACT_NULL_ROLES:
        if artifact_sha256 is not None:
            raise ValueError(f"role {role!r} evidence cannot carry an artifact_sha256")
    else:
        raise ValueError(f"unsupported producer class: {role}")


def seal(key, producer, binding, *, artifact_sha256=None, facts=(), closed=(), unresolved=()):
    if not isinstance(producer, dict) or producer.get("class") not in ROLES:
        raise ValueError("invalid producer identity")
    _check_artifact_digest(producer["class"], artifact_sha256)
    body = {
        "format": FORMAT,
        "artifact_sha256": artifact_sha256,
        "producer": producer,
        "binding": binding,
        "facts": _ordered(facts),
        "closed": _ordered(closed),
        "unresolved": _ordered(unresolved),
    }
    return {**body, "authentication": hmac.digest(key, canonical(body), "sha256").hex()}


def verify(data, key, producers, binding, *, role=None):
    """Verify a registered producer, or an authenticated historical producer for a specified role."""
    envelope = parse(data)
    if type(envelope) is not dict or set(envelope) != {
        "format", "producer", "binding", "artifact_sha256", "facts", "closed", "unresolved", "authentication"
    }:
        raise ValueError("invalid evidence fields")
    if data != canonical(envelope) + b"\n" or envelope["format"] != FORMAT:
        raise ValueError("invalid evidence encoding or format")
    tag = envelope.pop("authentication")
    if not isinstance(tag, str) or not DIGEST.fullmatch(tag):
        raise ValueError("invalid evidence authentication")
    expected = hmac.digest(key, canonical(envelope), "sha256").hex()
    if not hmac.compare_digest(tag, expected):
        raise ValueError("evidence authentication failed")
    producer = envelope["producer"]
    if producers is None:
        if (
            role not in ROLES
            or not isinstance(producer, dict)
            or set(producer) != {"class", "name", "version", "binary_sha256"}
            or producer["class"] != role
            or not isinstance(producer["name"], str)
            or not PRODUCER_NAME.fullmatch(producer["name"])
            or not isinstance(producer["version"], str)
            or not SEMVER.fullmatch(producer["version"])
            or not isinstance(producer["binary_sha256"], str)
            or not DIGEST.fullmatch(producer["binary_sha256"])
        ):
            raise ValueError("invalid historical producer identity")
    elif producer not in producers:
        raise ValueError("unregistered producer identity")
    if envelope["binding"] != binding:
        raise ValueError("source or run binding mismatch")
    _check_artifact_digest(producer["class"], envelope["artifact_sha256"])
    for field in ("facts", "closed", "unresolved"):
        rows = envelope[field]
        if not isinstance(rows, list) or rows != _ordered(rows):
            raise ValueError(f"invalid evidence collection: {field}")
    return envelope


def _nonempty_str(value):
    return isinstance(value, str) and bool(value) and not _has_control(value)


def _pos_int(value):
    return type(value) is int and value > 0


def _relative_file(value):
    if not isinstance(value, str) or not value or _has_control(value) or "\\" in value or value.startswith("/"):
        return False
    posix = PurePosixPath(value)
    return not posix.is_absolute() and ".." not in posix.parts and "." not in posix.parts and bool(posix.parts)


def _validate_non_branch_surface(value, *, template):
    if not isinstance(value, list) or not value or value[0] not in surfaces.NON_BRANCH_TAGS:
        raise ValueError("expected a tagged non-branch surface array")
    return surfaces.surface(value[0], *value[1:], template=template)


def _validate_checks(checks):
    if not isinstance(checks, dict):
        raise ValueError("replay Checks must be an object")
    if not set(checks) <= {"status", "exit_status", "body_sha256", "reason", "items"}:
        raise ValueError("replay Checks contains unauthorized keys")
    if "status" in checks and (type(checks["status"]) is not int or not 100 <= checks["status"] <= 599):
        raise ValueError("invalid Checks status")
    if "exit_status" in checks and type(checks["exit_status"]) is not int:
        raise ValueError("invalid Checks exit_status")
    if "body_sha256" in checks and (
        not isinstance(checks["body_sha256"], str) or not DIGEST.fullmatch(checks["body_sha256"])
    ):
        raise ValueError("invalid Checks body_sha256")
    if "reason" in checks and not _nonempty_str(checks["reason"]):
        raise ValueError("invalid Checks reason")
    if "items" in checks:
        items = checks["items"]
        if not isinstance(items, list):
            raise ValueError("Checks.items must be a list")
        for item in items:
            if not isinstance(item, dict) or not set(item) <= CHECK_ITEM_KEYS:
                raise ValueError("invalid Checks item keys")
            if item.get("field") not in CHECK_FIELDS or type(item.get("match")) is not bool:
                raise ValueError("Checks item requires valid field and boolean match")
            phase = item.get("phase")
            if phase is not None and phase not in {"before", "after"}:
                raise ValueError("invalid Checks item phase")
            pointer = item.get("pointer")
            if pointer is not None and (
                not isinstance(pointer, str)
                or (pointer and (not pointer.startswith("/") or re.search(r"~(?![01])", pointer)))
            ):
                raise ValueError("invalid Checks item pointer")
            if "reason" in item and item["reason"] is not None and not isinstance(item["reason"], str):
                raise ValueError("invalid Checks item reason")
    canonical(checks)


def _validate_event_seq(seq):
    if not isinstance(seq, list):
        raise ValueError("EventSeq must be a list")
    for event in seq:
        if not isinstance(event, dict) or set(event) != FAULT_EVENT_KEYS:
            raise ValueError("invalid EventSeq item keys")
        if type(event["seq"]) is not int or event["seq"] < 0:
            raise ValueError("invalid EventSeq seq")
        if not _nonempty_str(event["op"]) or not _nonempty_str(event["store"]):
            raise ValueError("invalid EventSeq op or store")
        if event["kind"] not in FAULT_EVENT_KINDS:
            raise ValueError("invalid EventSeq kind")
        for key_field in ("idempotency_key", "effect_id"):
            val = event[key_field]
            if not isinstance(val, str) or _has_control(val):
                raise ValueError(f"invalid EventSeq {key_field}")


def _validate_store_snapshot(snapshot_obj):
    if not isinstance(snapshot_obj, dict) or set(snapshot_obj) != {"stores"}:
        raise ValueError("StoreSnapshot must have exact key 'stores'")
    stores = snapshot_obj["stores"]
    if not isinstance(stores, dict):
        raise ValueError("StoreSnapshot.stores must be an object")
    for store_name, state in stores.items():
        if not _nonempty_str(store_name) or not isinstance(state, dict) or set(state) != {"effects", "records"}:
            raise ValueError("invalid store snapshot entry")
        effects = state["effects"]
        if not isinstance(effects, dict) or any(
            not _nonempty_str(eid) or type(count) is not int or count < 0
            for eid, count in effects.items()
        ):
            raise ValueError("invalid store snapshot effects")
        records = state["records"]
        if not isinstance(records, dict) or any(not isinstance(k, str) for k in records):
            raise ValueError("invalid store snapshot records")
        canonical(records)


def _validate_unresolved_entry(row):
    if not isinstance(row, list) or len(row) != 3:
        raise ValueError("invalid unresolved finding shape")
    kind, subject, detail = row
    if not isinstance(kind, str) or not UNRESOLVED_KIND.fullmatch(kind):
        raise ValueError("invalid unresolved kind")
    if subject is None:
        pass
    elif isinstance(subject, list):
        _validate_non_branch_surface(subject, template=True)
    elif isinstance(subject, str):
        if not subject or _has_control(subject) or "\\" in subject or subject.startswith("/"):
            raise ValueError("invalid unresolved subject")
        if ".." in PurePosixPath(subject).parts:
            raise ValueError("unresolved subject cannot contain '..'")
    else:
        raise ValueError("invalid unresolved subject type")

    if detail is None:
        pass
    elif _pos_int(detail):
        pass
    elif isinstance(detail, str) and not _has_control(detail):
        pass
    else:
        raise ValueError("invalid unresolved detail")


def validate_rows(role, facts, closed, unresolved):
    """Validate v2 evidence rows and normalize surface identities before publication or admission."""
    if role not in ROLES:
        raise ValueError(f"unsupported evidence role: {role}")
    if not all(isinstance(rows, list) for rows in (facts, closed, unresolved)):
        raise ValueError("evidence collections must be arrays")

    if role == "static":
        for row in facts:
            if not isinstance(row, dict) or set(row) != {"rel", "args"} or not isinstance(row["args"], list):
                raise ValueError("invalid fact structure")
            match row["rel"], row["args"]:
                case "static_surface", [raw_surface, handler, filename, line] if (
                    _nonempty_str(handler) and _relative_file(filename) and _pos_int(line)
                ):
                    ident = _validate_non_branch_surface(raw_surface, template=True)
                    if ident != raw_surface:
                        row["args"] = [ident, handler, filename, line]
                case "static_branch", [raw_surface, branch_id, kind, filename, line] if (
                    _nonempty_str(branch_id) and kind in BRANCH_KINDS
                    and _relative_file(filename) and _pos_int(line)
                ):
                    ident = _validate_non_branch_surface(raw_surface, template=True)
                    if ident != raw_surface:
                        row["args"] = [ident, branch_id, kind, filename, line]
                case "handler_symbol", [raw_surface, sym, filename, line] if (
                    _nonempty_str(sym) and _relative_file(filename) and _pos_int(line)
                ):
                    ident = _validate_non_branch_surface(raw_surface, template=True)
                    if ident != raw_surface:
                        row["args"] = [ident, sym, filename, line]
                case "call_edge", [caller, callee, edge_kind, filename, line] if (
                    _nonempty_str(caller) and _nonempty_str(callee)
                    and edge_kind in EDGE_KINDS and _relative_file(filename) and _pos_int(line)
                ):
                    pass
                case "store_op", [owner, entity, op_kind, filename, line] if (
                    _nonempty_str(owner) and _nonempty_str(entity)
                    and op_kind in OP_KINDS and _relative_file(filename) and _pos_int(line)
                ):
                    pass
                case "unresolved_call", [caller, kind, filename, line] if (
                    _nonempty_str(caller) and _nonempty_str(kind)
                    and _relative_file(filename) and _pos_int(line)
                ):
                    pass
                case (
                    "static_surface" | "static_branch" | "handler_symbol"
                    | "call_edge" | "store_op" | "unresolved_call",
                    _,
                ):
                    raise ValueError("invalid static fact arguments")
                case _:
                    raise ValueError("unauthorized fact relation for static role")

    elif role == "contract":
        for row in facts:
            if not isinstance(row, dict) or set(row) != {"rel", "args"} or not isinstance(row["args"], list):
                raise ValueError("invalid fact structure")
            match row["rel"], row["args"]:
                case "declared_surface", [raw_surface, doc, pointer] if (
                    _relative_file(doc) and _nonempty_str(pointer)
                    and (not pointer.startswith("/paths/") or not re.search(r"~(?![01])", pointer))
                ):
                    ident = _validate_non_branch_surface(raw_surface, template=True)
                    if ident != raw_surface:
                        row["args"] = [ident, doc, pointer]
                case "declared_scenario", [cap_id, raw_surface, doc, line] if (
                    _nonempty_str(cap_id) and _relative_file(doc) and _pos_int(line)
                ):
                    if raw_surface is not None:
                        ident = _validate_non_branch_surface(raw_surface, template=True)
                        if ident != raw_surface:
                            row["args"] = [cap_id, ident, doc, line]
                case "declared_surface" | "declared_scenario", _:
                    raise ValueError("invalid contract fact arguments")
                case _:
                    raise ValueError("unauthorized fact relation for contract role")

    elif role == "observe":
        for row in facts:
            if not isinstance(row, dict) or set(row) != {"rel", "args"} or not isinstance(row["args"], list):
                raise ValueError("invalid fact structure")
            match row["rel"], row["args"]:
                case "runtime_surface", [raw_surface, status]:
                    ident = _validate_non_branch_surface(raw_surface, template=False)
                    tag = ident[0]
                    if tag == "http":
                        valid = type(status) is int and 200 <= status <= 399
                    elif tag == "cli":
                        valid = type(status) is int and status == 0
                    else:  # rpc, fn
                        valid = status == "OK" or (type(status) is int and status == 0)
                    if not valid:
                        raise ValueError("invalid runtime_surface status")
                    if ident != raw_surface:
                        row["args"] = [ident, status]
                case "runtime_negative_surface", [raw_surface, status]:
                    ident = _validate_non_branch_surface(raw_surface, template=False)
                    tag = ident[0]
                    if tag == "http":
                        valid = type(status) is int and 400 <= status <= 499
                    elif tag == "cli":
                        valid = type(status) is int and 1 <= status <= 255
                    elif tag == "rpc":
                        valid = isinstance(status, str) and status in RPC_NEGATIVE_STATUSES
                    else:  # fn
                        valid = _nonempty_str(status) or (type(status) is int and status != 0)
                    if not valid:
                        raise ValueError("invalid runtime_negative_surface status")
                    if ident != raw_surface:
                        row["args"] = [ident, status]
                case "runtime_branch", [raw_surface, branch_id, trace_id] if (
                    _nonempty_str(branch_id) and _nonempty_str(trace_id)
                ):
                    ident = _validate_non_branch_surface(raw_surface, template=True)
                    if ident != raw_surface:
                        row["args"] = [ident, branch_id, trace_id]
                case "runtime_surface" | "runtime_negative_surface" | "runtime_branch", _:
                    raise ValueError("invalid observe fact arguments")
                case _:
                    raise ValueError("unauthorized fact relation for observe role")

    elif role == "outcomes":
        exit_count = 0
        seen_cases = set()
        for row in facts:
            if not isinstance(row, dict) or set(row) != {"rel", "args"} or not isinstance(row["args"], list):
                raise ValueError("invalid fact structure")
            match row["rel"], row["args"]:
                case "command_exit", [code] if type(code) is int:
                    exit_count += 1
                case "test_observation", [case_id, statuses] if (
                    _nonempty_str(case_id) and case_id not in seen_cases
                    and isinstance(statuses, list) and bool(statuses)
                    and all(isinstance(s, str) and s in OUTCOME_STATUSES for s in statuses)
                ):
                    seen_cases.add(case_id)
                case "command_exit" | "test_observation", _:
                    raise ValueError("invalid outcomes fact arguments")
                case _:
                    raise ValueError("unauthorized fact relation for outcomes role")
        if exit_count != 1:
            raise ValueError("outcomes evidence requires exactly one command_exit fact")

    elif role == "replay":
        seen_steps = set()
        seen_vectors = set()
        for row in facts:
            if not isinstance(row, dict) or set(row) != {"rel", "args"} or not isinstance(row["args"], list):
                raise ValueError("invalid fact structure")
            match row["rel"], row["args"]:
                case "replay_step", [journey, step_idx, raw_surface, outcome_tag, checks] if (
                    _nonempty_str(journey) and type(step_idx) is int and step_idx >= 0
                    and (journey, step_idx) not in seen_steps
                    and outcome_tag in REPLAY_OUTCOME_TAGS
                ):
                    ident = _validate_non_branch_surface(raw_surface, template=True)
                    _validate_checks(checks)
                    seen_steps.add((journey, step_idx))
                    if ident != raw_surface:
                        row["args"] = [journey, step_idx, ident, outcome_tag, checks]
                case "vector_case", [vector_id, raw_surface, outcome_tag, checks] if (
                    _nonempty_str(vector_id) and vector_id not in seen_vectors
                    and outcome_tag in REPLAY_OUTCOME_TAGS
                ):
                    ident = _validate_non_branch_surface(raw_surface, template=True)
                    _validate_checks(checks)
                    seen_vectors.add(vector_id)
                    if ident != raw_surface:
                        row["args"] = [vector_id, ident, outcome_tag, checks]
                case "replay_step" | "vector_case", _:
                    raise ValueError("invalid replay fact arguments")
                case _:
                    raise ValueError("unauthorized fact relation for replay role")

    elif role == "faults":
        seen_histories = set()
        seen_states = set()
        for row in facts:
            if not isinstance(row, dict) or set(row) != {"rel", "args"} or not isinstance(row["args"], list):
                raise ValueError("invalid fact structure")
            match row["rel"], row["args"]:
                case "fault_history", [schedule_id, event_seq] if (
                    _nonempty_str(schedule_id) and schedule_id not in seen_histories
                ):
                    _validate_event_seq(event_seq)
                    seen_histories.add(schedule_id)
                case "fault_final_state", [schedule_id, snapshot_obj] if (
                    _nonempty_str(schedule_id) and schedule_id not in seen_states
                ):
                    _validate_store_snapshot(snapshot_obj)
                    seen_states.add(schedule_id)
                case "fault_history" | "fault_final_state", _:
                    raise ValueError("invalid faults fact arguments")
                case _:
                    raise ValueError("unauthorized fact relation for faults role")

    allowed_witnesses = ALLOWED_WITNESSES[role]
    for row in closed:
        if not isinstance(row, dict) or set(row) != {"rel", "scope_args", "predicate"}:
            raise ValueError("invalid completeness fields")
        rel, scope_args, predicate = row["rel"], row["scope_args"], row["predicate"]
        if (rel, predicate) not in allowed_witnesses:
            raise ValueError(f"unauthorized completeness witness {(rel, predicate)!r} for role {role!r}")
        if not isinstance(scope_args, list) or not scope_args:
            raise ValueError("completeness witness scope_args must be a nonempty list")
        for idx, arg in enumerate(scope_args):
            if predicate == "har-capture/v2" and idx == 3:
                if type(arg) is not int or not 1 <= arg <= 65535:
                    raise ValueError("invalid har-capture/v2 port in scope_args")
            elif not _nonempty_str(arg):
                raise ValueError("completeness witness scope_args entries must be nonempty strings")

    for row in unresolved:
        _validate_unresolved_entry(row)


def worker_envelope(envelope):
    if envelope is None:
        return None
    facts = [[row["rel"], row["args"]] for row in envelope["facts"]]
    closed = [[row["rel"], row["scope_args"], row["predicate"]] for row in envelope["closed"]]
    return [envelope["producer"]["class"], facts, closed, envelope["unresolved"]]

"""Execute an explicitly registered capcov-producer/v2 executable and verify its evidence."""

from base64 import b64encode
import os
from pathlib import Path
import re
import selectors
import signal
import stat
import subprocess
import tempfile
import time

from . import evidence

MAX_RESPONSE = 1_048_576
PRODUCER_TIMEOUT = 30


def identity(role, spec):
    if role not in evidence.ROLES:
        raise ValueError(f"unsupported plugin role: {role}")
    name, version, sha256 = (spec[key] for key in ("name", "version", "sha256"))
    if not isinstance(name, str) or not re.fullmatch(r"[a-z][a-z0-9-]*", name):
        raise ValueError("invalid plugin name")
    if not isinstance(version, str) or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise ValueError("invalid plugin version")
    if not isinstance(sha256, str) or not evidence.DIGEST.fullmatch(sha256):
        raise ValueError("invalid plugin executable digest")
    return {"class": role, "name": name, "version": version, "binary_sha256": sha256}


def _read_executable(spec_path, policy_root=None):
    if policy_root is not None:
        source = evidence.confine_path(policy_root, spec_path, must_exist=True)
    else:
        source = Path(spec_path)
        if source.is_symlink():
            raise ValueError("plugin executable cannot be a symlink")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(source, flags), "rb") as stream:
        entry = os.fstat(stream.fileno())
        if not stat.S_ISREG(entry.st_mode):
            raise ValueError("plugin executable must be a regular file")
        return stream.read()


def _run_producer(path, directory, request, *, timeout=PRODUCER_TIMEOUT):
    response = bytearray()
    pending = memoryview(request)
    with subprocess.Popen(
        [path], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        bufsize=0, cwd=directory, env={"PATH": os.defpath, "LANG": "C.UTF-8"},
        start_new_session=True,
    ) as process:
        deadline = time.monotonic() + timeout
        try:
            os.set_blocking(process.stdin.fileno(), False)
            os.set_blocking(process.stdout.fileno(), False)
            with selectors.DefaultSelector() as selector:
                selector.register(process.stdin, selectors.EVENT_WRITE)
                selector.register(process.stdout, selectors.EVENT_READ)
                while selector.get_map():
                    remaining = deadline - time.monotonic()
                    if remaining <= 0 or not (events := selector.select(remaining)):
                        raise subprocess.TimeoutExpired(process.args, timeout)
                    for key, event in events:
                        if event & selectors.EVENT_WRITE:
                            try:
                                written = os.write(key.fd, pending)
                                pending = pending[written:]
                            except BlockingIOError:
                                continue
                            except BrokenPipeError:
                                pass
                            else:
                                if pending:
                                    continue
                        else:
                            # Read one byte beyond MAX_RESPONSE to distinguish an exact fit from overflow.
                            available = MAX_RESPONSE - len(response)
                            try:
                                chunk = os.read(key.fd, min(65536, available + 1))
                            except BlockingIOError:
                                continue
                            if len(chunk) > available:
                                raise ValueError("plugin response exceeds evidence limit")
                            if chunk:
                                response.extend(chunk)
                                continue
                        selector.unregister(key.fileobj)
                        key.fileobj.close()
            process.wait(timeout=max(0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired as exc:
            exc.timeout = timeout
            exc.output = bytes(response)
            raise
        finally:
            if process.returncode is None:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):  # EPERM: only zombies left (macOS)
                    pass

    result = subprocess.CompletedProcess(process.args, process.returncode, bytes(response))
    result.check_returncode()
    return result.stdout


def collect(
    spec,
    issuer,
    binding,
    scope,
    files,
    har=None,
    *,
    artifact_key="har",
    artifact_bytes=None,
    extra=None,
    policy_root=None,
    timeout=PRODUCER_TIMEOUT,
):
    role = issuer["class"]
    if role not in evidence.ROLES:
        raise ValueError(f"unsupported plugin role: {role}")
    executable = _read_executable(spec["path"], policy_root=policy_root)
    if evidence.digest(executable) != issuer["binary_sha256"]:
        raise ValueError("plugin executable digest mismatch")
    request = {
        "format": evidence.PRODUCER_FORMAT,
        "producer": issuer,
        "binding": binding,
        "scope_args": scope,
        "files": {name: b64encode(data).decode("ascii") for name, data in sorted(files.items())},
    }
    payload_bytes = artifact_bytes if artifact_bytes is not None else har
    if payload_bytes is not None:
        if artifact_key not in {"har", "transcript", "rpc_log", "artifact"}:
            raise ValueError(f"unsupported plugin artifact key: {artifact_key}")
        request[artifact_key] = b64encode(payload_bytes).decode("ascii")
    if extra is not None:
        if not isinstance(extra, dict):
            raise ValueError("plugin extra payload must be a mapping")
        for key, value in extra.items():
            if key in request:
                raise ValueError(f"plugin extra key collides with protocol field: {key}")
            request[key] = b64encode(value).decode("ascii") if isinstance(value, (bytes, bytearray)) else value

    with tempfile.TemporaryDirectory() as directory:
        os.chmod(directory, 0o700)
        path = Path(directory) / "producer"
        path.write_bytes(executable)
        path.chmod(0o700)
        response = _run_producer(
            path,
            directory,
            evidence.canonical(request) + b"\n",
            timeout=timeout,
        )

    body = evidence.parse(response)
    if not isinstance(body, dict) or set(body) != {
        "format", "producer", "binding", "facts", "closed", "unresolved"
    }:
        raise ValueError("invalid plugin evidence body")
    if (body["format"], body["producer"], body["binding"]) != (evidence.FORMAT, issuer, binding):
        raise ValueError("plugin returned unauthorized producer identity or binding")
    evidence.validate_rows(role, body["facts"], body["closed"], body["unresolved"])
    if body["closed"]:
        if body["unresolved"]:
            raise ValueError("plugin asserted completeness with unresolved gaps")
        for witness in body["closed"]:
            if witness["scope_args"] != scope:
                raise ValueError("plugin completeness witness scope mismatch")
    return body

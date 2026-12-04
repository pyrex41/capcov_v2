"""Execute an explicitly registered producer and verify its evidence body."""

from base64 import b64encode
import os
from pathlib import Path
import re
import selectors
import signal
import subprocess
import tempfile
import time

from . import evidence

MAX_RESPONSE = 1_048_576
PRODUCER_TIMEOUT = 30


def identity(role, spec):
    name, version, sha256 = (spec[key] for key in ("name", "version", "sha256"))
    if not re.fullmatch(r"[a-z][a-z0-9-]*", name):
        raise ValueError("invalid plugin name")
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise ValueError("invalid plugin version")
    if not evidence.DIGEST.fullmatch(sha256):
        raise ValueError("invalid plugin executable digest")
    return {"class": role, "name": name, "version": version, "binary_sha256": sha256}


def _run_producer(path, directory, request):
    response = bytearray()
    pending = memoryview(request)
    with subprocess.Popen(
        [path], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        bufsize=0, cwd=directory, env={"PATH": os.defpath, "LANG": "C.UTF-8"},
        start_new_session=True,
    ) as process:
        deadline = time.monotonic() + PRODUCER_TIMEOUT
        try:
            os.set_blocking(process.stdin.fileno(), False)
            os.set_blocking(process.stdout.fileno(), False)
            with selectors.DefaultSelector() as selector:
                selector.register(process.stdin, selectors.EVENT_WRITE)
                selector.register(process.stdout, selectors.EVENT_READ)
                while selector.get_map():
                    remaining = deadline - time.monotonic()
                    if remaining <= 0 or not (events := selector.select(remaining)):
                        raise subprocess.TimeoutExpired(process.args, PRODUCER_TIMEOUT)
                    for key, event in events:
                        if event == selectors.EVENT_WRITE:
                            try:
                                pending = pending[os.write(key.fd, pending):]
                            except BlockingIOError:
                                continue
                            except BrokenPipeError:
                                pass
                            else:
                                if pending:
                                    continue
                        else:
                            # Read one byte beyond the limit to distinguish an exact fit from overflow.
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
            exc.timeout = PRODUCER_TIMEOUT
            exc.output = bytes(response)
            raise
        finally:
            if process.returncode is None:
                # A descendant may still hold a pipe open after the producer has exited.
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass

    result = subprocess.CompletedProcess(process.args, process.returncode, bytes(response))
    result.check_returncode()
    return result.stdout


def collect(spec, issuer, binding, scope, files, har):
    source = Path(spec["path"])
    executable = source.read_bytes()
    if evidence.digest(executable) != issuer["binary_sha256"]:
        raise ValueError("plugin executable digest mismatch")
    request = {
        "format": "capcov-producer/v1",
        "producer": issuer,
        "binding": binding,
        "scope_args": scope,
        "files": {name: b64encode(data).decode("ascii") for name, data in sorted(files.items())},
    }
    if har is not None:
        request["har"] = b64encode(har).decode("ascii")
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "producer"
        path.write_bytes(executable)
        path.chmod(0o700)
        response = _run_producer(path, directory, evidence.canonical(request) + b"\n")
    body = evidence.parse(response)
    if not isinstance(body, dict) or set(body) != {
        "format", "producer", "binding", "facts", "closed", "unresolved"
    }:
        raise ValueError("invalid plugin evidence body")
    if (body["format"], body["producer"], body["binding"]) != (evidence.FORMAT, issuer, binding):
        raise ValueError("plugin returned unauthorized producer identity or binding")
    return body

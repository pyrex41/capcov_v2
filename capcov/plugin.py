"""Execute an explicitly registered producer and verify its evidence body."""

from base64 import b64encode
import os
from pathlib import Path
import re
import subprocess
import tempfile

from . import evidence


def identity(role, spec):
    name, version, sha256 = (spec[key] for key in ("name", "version", "sha256"))
    if not re.fullmatch(r"[a-z][a-z0-9-]*", name):
        raise ValueError("invalid plugin name")
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise ValueError("invalid plugin version")
    if not evidence.DIGEST.fullmatch(sha256):
        raise ValueError("invalid plugin executable digest")
    return {"class": role, "name": name, "version": version, "binary_sha256": sha256}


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
        response = subprocess.run(
            [path], input=evidence.canonical(request) + b"\n", capture_output=True, check=True,
            cwd=directory, env={"PATH": os.defpath, "LANG": "C.UTF-8"}, timeout=30,
        ).stdout
    if len(response) > 1_048_576:
        raise ValueError("plugin response exceeds evidence limit")
    body = evidence.parse(response)
    if not isinstance(body, dict) or set(body) != {
        "format", "producer", "binding", "facts", "closed", "unresolved"
    }:
        raise ValueError("invalid plugin evidence body")
    if (body["format"], body["producer"], body["binding"]) != (evidence.FORMAT, issuer, binding):
        raise ValueError("plugin returned unauthorized producer identity or binding")
    return body

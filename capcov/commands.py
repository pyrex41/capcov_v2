"""Run trusted commands, stage runtime binaries, and supervise managed services."""

from contextlib import closing, contextmanager, suppress
import http.client
import os
from pathlib import Path
import signal
import socket
import stat
import subprocess
import tempfile
from threading import Timer
import time

from . import evidence


def execution_launcher(config):
    """Return the trusted external launcher for isolated target execution."""
    spec = config.get("execution")
    if spec is None:
        return None
    if not isinstance(spec, dict) or set(spec) != {"launcher"}:
        raise ValueError("[execution] requires a launcher")
    launcher = spec["launcher"]
    if (
        not isinstance(launcher, list)
        or not launcher
        or any(not isinstance(arg, str) or not arg or any(c in arg for c in "\r\n\0") for arg in launcher)
        or not Path(launcher[0]).is_absolute()
    ):
        raise ValueError("execution.launcher requires an absolute executable and optional arguments")
    return launcher


def target_invocation(argv, launcher, purpose, env):
    if launcher is None:
        return argv, {**os.environ, **env}
    return [*launcher, purpose, *argv], {"PATH": os.defpath, "LANG": "C.UTF-8", **env}


def kill_process_group(process):
    with suppress(ProcessLookupError):
        os.killpg(process.pid, signal.SIGKILL)


def run(command, *, cwd=None, env, timeout=120):
    with subprocess.Popen(
        command,
        cwd=cwd,
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    ) as process:
        try:
            return process.wait(timeout=timeout)
        finally:
            kill_process_group(process)


def _read_regular_file_bytes(path):
    target = Path(path)
    if target.is_symlink():
        raise ValueError(f"binary cannot be a symlink: {target}")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(target, flags), "rb") as stream:
        entry = os.fstat(stream.fileno())
        if not stat.S_ISREG(entry.st_mode):
            raise ValueError(f"binary must be a regular file: {target}")
        return stream.read()


def _substitute_tokens(command, replacements):
    if not isinstance(command, list) or not command or any(
        not isinstance(arg, str) or not arg or any(c in arg for c in "\r\n\0")
        for arg in command
    ):
        raise ValueError("command must be a nonempty list of strings")
    out = []
    for arg in command:
        value = arg
        for placeholder, replacement in replacements.items():
            value = value.replace(placeholder, replacement)
        out.append(value)
    return out


def build_runtime(runtime_spec, *, target_root, stage_dir, launcher=None):
    if not isinstance(runtime_spec, dict):
        raise ValueError("runtime configuration must be a table")
    target_path = Path(target_root)
    if target_path.is_symlink():
        raise ValueError("target_root cannot be a symlink")
    target_resolved = target_path.resolve(strict=True)
    if not target_resolved.is_dir():
        raise ValueError("target_root must be a directory")

    stage_path = Path(stage_dir)
    if stage_path.is_symlink():
        raise ValueError("stage_dir cannot be a symlink")
    stage_path.mkdir(mode=0o700, parents=True, exist_ok=True)
    stage_resolved = stage_path.resolve(strict=True)
    staged_binary = stage_resolved / "service"
    if staged_binary.is_symlink():
        raise ValueError("staged runtime binary cannot be a symlink")

    build_cmd = runtime_spec.get("build")
    prebuilt_rel = runtime_spec.get("binary")

    if build_cmd is not None:
        cmd = _substitute_tokens(
            build_cmd,
            {"{binary}": str(staged_binary), "{target}": str(target_resolved)},
        )
        timeout = runtime_spec.get("build_timeout_seconds", 120)
        if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or timeout <= 0:
            raise ValueError("build_timeout_seconds must be a positive number")
        cmd, env = target_invocation(
            cmd, launcher, "build", {"CAPCOV_BUILD_OUTPUT": str(staged_binary)} if launcher else {},
        )
        status = run(cmd, cwd=target_resolved, env=env, timeout=timeout)
        if status != 0:
            raise ValueError(f"runtime build command exited with status {status}")
        data = _read_regular_file_bytes(staged_binary)
        staged_binary.chmod(0o700)
        return staged_binary, evidence.digest(data)

    if prebuilt_rel is not None:
        source_binary = evidence.confine_path(target_resolved, prebuilt_rel, must_exist=True)
        data = _read_regular_file_bytes(source_binary)
        with tempfile.NamedTemporaryFile(dir=stage_resolved, delete=False) as output:
            temporary = Path(output.name)
            try:
                output.write(data)
                output.flush()
                os.fsync(output.fileno())
                output.close()
                temporary.chmod(0o700)
                temporary.replace(staged_binary)
            finally:
                temporary.unlink(missing_ok=True)
        return staged_binary, evidence.digest(data)

    raise ValueError("runtime configuration requires 'build' or 'binary'")


def _allocate_ephemeral_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _interrupt_socket(stream):
    with suppress(OSError):
        stream.shutdown(socket.SHUT_RDWR)


@contextmanager
def socket_deadline(stream, deadline):
    """Bound work on a connected socket by an absolute monotonic deadline."""
    with socket.fromfd(stream.fileno(), stream.family, stream.type, stream.proto) as interrupt:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        timer = Timer(remaining, _interrupt_socket, (interrupt,))
        timer.start()
        try:
            yield
            if time.monotonic() >= deadline:
                raise TimeoutError
        finally:
            timer.cancel()
            timer.join()


class ManagedService:
    """Supervise a compiled service bound to an ephemeral 127.0.0.1 port."""

    def __init__(
        self, runtime_spec, *, target_root, fixture_root, binary_path, expected_binary_sha256, launcher=None,
    ):
        if not isinstance(runtime_spec, dict):
            raise ValueError("runtime configuration must be a table")
        if "serve" not in runtime_spec:
            raise ValueError("runtime configuration requires 'serve' command")
        self._serve_template = runtime_spec["serve"]
        self._launcher = launcher
        if not isinstance(self._serve_template, list) or not self._serve_template or any(
            not isinstance(arg, str) or not arg or any(c in arg for c in "\r\n\0")
            for arg in self._serve_template
        ):
            raise ValueError("runtime.serve must be a nonempty list of strings")

        self._ready_path = runtime_spec.get("ready_path")
        if self._ready_path is not None and (
            not isinstance(self._ready_path, str)
            or not self._ready_path.startswith("/")
            or any(c in self._ready_path for c in "\r\n\0")
        ):
            raise ValueError("runtime.ready_path must be a path starting with '/'")

        ready_timeout = runtime_spec.get("ready_timeout_seconds", 10.0)
        if not isinstance(ready_timeout, (int, float)) or isinstance(ready_timeout, bool) or not 0 < ready_timeout < float("inf"):
            raise ValueError("runtime.ready_timeout_seconds must be a finite positive number")
        self._ready_timeout = float(ready_timeout)

        target_p = Path(target_root)
        fixture_p = Path(fixture_root)
        if target_p.is_symlink() or fixture_p.is_symlink():
            raise ValueError("target_root and fixture_root cannot be symlinks")
        self._target_root = target_p.resolve(strict=True)
        self._fixture_root = fixture_p.resolve(strict=True)
        if not self._target_root.is_dir() or not self._fixture_root.is_dir():
            raise ValueError("target_root and fixture_root must be directories")

        self._binary_path = Path(binary_path)
        if not isinstance(expected_binary_sha256, str) or not evidence.DIGEST.fullmatch(expected_binary_sha256):
            raise ValueError("expected_binary_sha256 must be a 64-hex SHA-256 digest")
        self._expected_sha256 = expected_binary_sha256
        self._process = None

    def _probe_ready(self, host, port, deadline):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        if self._ready_path is None:
            with socket.create_connection((host, port), timeout=min(0.25, remaining)):
                return time.monotonic() < deadline
        probe_deadline = min(deadline, time.monotonic() + 0.5)
        with closing(http.client.HTTPConnection(host, port, timeout=min(0.5, remaining))) as conn:
            conn.connect()
            with socket_deadline(conn.sock, probe_deadline):
                conn.request("GET", self._ready_path)
                with closing(conn.getresponse()) as response:
                    return 200 <= response.status < 500

    def _cleanup(self):
        process = self._process
        self._process = None
        if process is None:
            return
        with suppress(ProcessLookupError):
            os.killpg(process.pid, signal.SIGTERM)
        try:
            with suppress(subprocess.TimeoutExpired):
                process.wait(timeout=2.0)
        finally:
            kill_process_group(process)
            process.wait()

    def __enter__(self):
        actual_sha256 = evidence.digest(_read_regular_file_bytes(self._binary_path))
        if actual_sha256 != self._expected_sha256:
            raise ValueError("managed service binary digest mismatch")

        scheme = "http"
        host = "127.0.0.1"
        port = _allocate_ephemeral_port()
        origin_url = f"{scheme}://{host}:{port}"

        cmd = _substitute_tokens(
            self._serve_template,
            {
                "{binary}": str(self._binary_path),
                "{port}": str(port),
                "{origin}": origin_url,
                "{fixture_root}": str(self._fixture_root),
                "{target}": str(self._target_root),
            },
        )
        env = {
            "PORT": str(port),
            "CAPCOV_PORT": str(port),
            "CAPCOV_ORIGIN": origin_url,
            "CAPCOV_FIXTURE_ROOT": str(self._fixture_root),
            "BASE_URL": origin_url,
        }
        if self._launcher is not None:
            env["CAPCOV_STAGED_BINARY"] = str(self._binary_path)
        cmd, env = target_invocation(cmd, self._launcher, "serve", env)
        self._process = subprocess.Popen(
            cmd,
            cwd=self._target_root,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        deadline = time.monotonic() + self._ready_timeout
        try:
            while True:
                exit_code = self._process.poll()
                if exit_code is not None:
                    raise RuntimeError(f"managed service exited before becoming ready (status {exit_code})")
                try:
                    if self._probe_ready(host, port, deadline):
                        return (scheme, host, port, origin_url, actual_sha256)
                except (OSError, http.client.HTTPException):
                    pass
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError(f"managed service did not become ready within {self._ready_timeout}s")
                time.sleep(min(0.05, remaining))
        except BaseException:
            self._cleanup()
            raise

    def __exit__(self, *exc):
        self._cleanup()

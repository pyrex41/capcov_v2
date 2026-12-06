"""Supervise a persistent Shen/JIT worker process with bounded UTF-8 JSON frames."""

import os
import selectors
import signal
import subprocess
import time

from .evidence import canonical, parse

MAX_FRAME = 1_048_576          # default frame limit, and the floor
FRAME_CEILING = 67_108_864     # 64 MiB: the most a [worker] table may ask for
DEFAULT_BUDGET = 100_000
BUDGET_CEILING = 1_000_000_000
DEFAULT_TIMEOUT = 30
TIMEOUT_CEILING = 3600
JUDGE_ROLES = frozenset({"outcomes", "replay", "faults"})


class WorkerError(RuntimeError):
    pass


WorkerFailure = WorkerError


def limits(spec):
    """Validate a policy's [worker] table: fuel budget, frame size and judge timeout, each bounded."""
    if spec is None:
        spec = {}
    if not isinstance(spec, dict):
        raise ValueError("[worker] must be a table")
    unknown = set(spec) - {"budget", "frame_bytes", "timeout_seconds"}
    if unknown:
        raise ValueError(f"[worker] contains unknown keys: {sorted(unknown)}")

    def bounded(key, default, low, high):
        value = spec.get(key, default)
        if type(value) is not int or not low <= value <= high:
            raise ValueError(f"worker.{key} must be an integer in {low}..{high}")
        return value

    return {
        "budget": bounded("budget", DEFAULT_BUDGET, 1, BUDGET_CEILING),
        "frame_bytes": bounded("frame_bytes", MAX_FRAME, MAX_FRAME, FRAME_CEILING),
        "timeout_seconds": bounded("timeout_seconds", DEFAULT_TIMEOUT, 1, TIMEOUT_CEILING),
    }


class Worker:
    def __init__(self, executable=None, *, frame_bytes=MAX_FRAME):
        if type(frame_bytes) is not int or not MAX_FRAME <= frame_bytes <= FRAME_CEILING:
            raise WorkerError("worker frame limit out of range")
        self.executable = executable or os.environ.get("CAPCOV_WORKER", "capcov-worker")
        self.frame_bytes = frame_bytes
        self.process = None

    def _start(self):
        env = {name: value for name, value in os.environ.items() if not name.startswith("SHEN_JIT_")}
        try:
            self.process = subprocess.Popen(
                [self.executable],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                bufsize=0,
                env=env,
                start_new_session=True,
            )
        except OSError as exc:
            raise WorkerError(f"worker startup failed: {exc}") from exc
        os.set_blocking(self.process.stdin.fileno(), False)
        os.set_blocking(self.process.stdout.fileno(), False)
        if self.frame_bytes != MAX_FRAME:
            reply = self._exchange(memoryview(canonical(["limits", self.frame_bytes]) + b"\n"), 5, MAX_FRAME)
            if reply != ["ok", self.frame_bytes]:
                self.close()
                raise WorkerError("worker refused frame limit")

    def close(self):
        process = self.process
        self.process = None
        if process is None:
            return
        if process.poll() is None:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                # macOS answers EPERM, not ESRCH, when every process left in the group is a zombie.
                pass
            try:
                process.kill()
            except ProcessLookupError:
                pass
        try:
            process.wait()
        finally:
            if process.stdin is not None:
                process.stdin.close()
            if process.stdout is not None:
                process.stdout.close()

    def __enter__(self):
        if self.process is None:
            self._start()
        return self

    def __exit__(self, *exception):
        self.close()

    def _exchange(self, frame, timeout, limit=None):
        limit = self.frame_bytes if limit is None else limit
        deadline = time.monotonic() + timeout
        result = bytearray()
        with selectors.DefaultSelector() as selector:
            selector.register(self.process.stdin, selectors.EVENT_WRITE)
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not (events := selector.select(remaining)):
                    raise WorkerError("worker timeout")
                for key, event in events:
                    if event & selectors.EVENT_WRITE:
                        try:
                            written = os.write(key.fd, frame)
                            frame = frame[written:]
                        except BlockingIOError:
                            continue
                        except BrokenPipeError:
                            selector.unregister(key.fd)
                            selector.register(self.process.stdout, selectors.EVENT_READ)
                            continue
                        if not frame:
                            selector.unregister(key.fd)
                            selector.register(self.process.stdout, selectors.EVENT_READ)
                        continue
                    try:
                        data = os.read(key.fd, 65536)
                    except BlockingIOError:
                        continue
                    if not data:
                        raise WorkerError("worker exited before replying")
                    result.extend(data)
                    if len(result) > limit + 1:
                        raise WorkerError("worker response exceeds frame limit")
                    if b"\n" in data:
                        if result.count(b"\n") != 1 or result[-1] != 10:
                            raise WorkerError("worker returned multiple responses")
                        return parse(bytes(result))

    def request(self, request, *, timeout=5):
        if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or timeout <= 0:
            raise WorkerError("worker timeout must be positive")
        try:
            frame = canonical(request) + b"\n"
        except (TypeError, ValueError, RecursionError) as exc:
            raise WorkerError(f"invalid worker request JSON: {exc}") from exc
        if len(frame) > self.frame_bytes + 1:
            raise WorkerError("worker request exceeds frame limit")
        if self.process is None or self.process.poll() is not None:
            self.close()
            self._start()
        try:
            reply = self._exchange(memoryview(frame), timeout)
            match reply:
                case ["ok", payload]:
                    return payload
                case ["error", str(reason)]:
                    raise WorkerError(reason.strip())
                case _:
                    raise WorkerError("invalid worker response")
        except (OSError, ValueError, WorkerError) as exc:
            self.close()
            if isinstance(exc, WorkerError):
                raise
            raise WorkerError(str(exc)) from exc

    def echo(self, payload, *, timeout=5):
        return self.request(["echo", payload], timeout=timeout)

    def judge_v2(self, budget, scopes, envelopes, policy, query=None, *, timeout=30):
        if type(budget) is not int or budget <= 0:
            raise WorkerError("worker budget must be a positive integer")
        if not isinstance(scopes, list) or len(scopes) != 7:
            raise WorkerError("judge-v2 scopes must be a 7-element list")
        if not isinstance(envelopes, list) or len(envelopes) != 6:
            raise WorkerError("judge-v2 envelopes must be a 6-element list")
        if not isinstance(policy, list) or len(policy) != 10:
            raise WorkerError("judge-v2 policy must be a 10-element list")
        return self.request(["judge-v2", budget, scopes, envelopes, policy, query], timeout=timeout)

    def judge_role(self, budget, role, scope, envelope, role_policy, *, timeout=30):
        if type(budget) is not int or budget <= 0:
            raise WorkerError("worker budget must be a positive integer")
        if role not in JUDGE_ROLES:
            raise WorkerError(f"judge-role requires one of {sorted(JUDGE_ROLES)}")
        return self.request(["judge-role", budget, role, scope, envelope, role_policy], timeout=timeout)

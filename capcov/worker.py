"""Supervise a persistent Shen/JIT process with bounded UTF-8 JSON frames."""

import os
import selectors
import subprocess
import time

from .evidence import canonical, parse

MAX_FRAME = 1_048_576


class WorkerFailure(RuntimeError):
    pass


class Worker:
    def __init__(self, executable=None):
        self.executable = executable or os.environ.get("CAPCOV_WORKER", "capcov-worker")
        self.process = None

    def _start(self):
        try:
            self.process = subprocess.Popen(
                [self.executable], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL, bufsize=0,
                env={name: value for name, value in os.environ.items() if not name.startswith("SHEN_JIT_")},
            )
        except OSError as exc:
            raise WorkerFailure(f"worker startup failed: {exc}") from exc
        os.set_blocking(self.process.stdin.fileno(), False)
        os.set_blocking(self.process.stdout.fileno(), False)

    def close(self):
        if self.process is not None:
            self.process.kill()
            self.process.wait()
            self.process.stdin.close()
            self.process.stdout.close()
            self.process = None

    def __enter__(self):
        if self.process is None:
            self._start()
        return self

    def __exit__(self, *exception):
        self.close()

    def _exchange(self, frame, timeout):
        deadline = time.monotonic() + timeout
        result = bytearray()
        with selectors.DefaultSelector() as selector:
            selector.register(self.process.stdin, selectors.EVENT_WRITE)
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not (events := selector.select(remaining)):
                    raise WorkerFailure("worker timeout")
                for key, event in events:
                    if event == selectors.EVENT_WRITE:
                        frame = frame[os.write(key.fd, frame):]
                        if not frame:
                            selector.unregister(key.fd)
                            selector.register(self.process.stdout, selectors.EVENT_READ)
                        continue
                    data = os.read(key.fd, 65536)
                    if not data:
                        raise WorkerFailure("worker exited before replying")
                    result.extend(data)
                    if len(result) > MAX_FRAME + 1:
                        raise WorkerFailure("worker response exceeds frame limit")
                    if b"\n" in data:
                        if result.count(b"\n") != 1 or result[-1] != 10:
                            raise WorkerFailure("worker returned multiple responses")
                        return parse(bytes(result))

    def request(self, request, *, timeout=5):
        frame = canonical(request) + b"\n"
        if len(frame) > MAX_FRAME + 1:
            raise WorkerFailure("worker request exceeds frame limit")
        if self.process is None:
            self._start()
        try:
            reply = self._exchange(memoryview(frame), timeout)
            match reply:
                case ["ok", payload]:
                    return payload
                case ["error", str(reason)]:
                    raise WorkerFailure(reason.strip())
                case _:
                    raise WorkerFailure("invalid worker response")
        except (OSError, ValueError, WorkerFailure) as exc:
            self.close()
            raise WorkerFailure(str(exc)) from exc

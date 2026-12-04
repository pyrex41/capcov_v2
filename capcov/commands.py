"""Run trusted fixture commands with bounded waits."""

import os
import signal
import subprocess


def run(command, *, cwd=None, env):
    with subprocess.Popen(
        command, cwd=cwd, env=env, stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL, start_new_session=True,
    ) as process:
        try:
            return process.wait(timeout=120)
        except BaseException:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()
            raise

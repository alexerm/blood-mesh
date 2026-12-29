"""Exercise the launcher lock and helper loss with real Linux processes."""

import os
from pathlib import Path
import selectors
import signal
import subprocess
import sys

run = ["mesh", "run", "--as", sys.argv[1], "--"]
workload = """sleep 120 & ordinary=$!
setsid sh -ec 'echo "$1 $2 $$"; exec sleep 120' _ "$$" "$ordinary" &
wait"""


def stopped(*pids):
    for pid in pids:
        stat = Path(f"/proc/{pid}/stat")
        assert not stat.exists() or stat.read_text().split()[2] == "Z", pid


with subprocess.Popen(
    [*run, "sh", "-ec", workload],
    stdout=subprocess.PIPE,
    text=True,
) as launcher:
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(launcher.stdout, selectors.EVENT_READ)
            assert selector.select(10), "worker failed to start"
        parent, descendant, detached = map(int, launcher.stdout.readline().split())
        assert os.getsid(detached) == detached
        second = subprocess.run(
            [*run, "true"], text=True, capture_output=True, timeout=5
        )
        assert second.returncode and "namespace" in second.stderr, second
        helpers = [
            int(entry.parent.name)
            for entry in Path("/proc").glob("[0-9]*/comm")
            if entry.read_text().strip() == "mesh-rootless"
            and Path(entry.parent, "stat").read_text().split()[3] == str(launcher.pid)
        ]
        assert len(helpers) == 1, helpers
        os.kill(helpers[0], signal.SIGKILL)
        assert launcher.wait(timeout=8) != 0
        stopped(parent, descendant, detached)
    finally:
        if launcher.poll() is None:
            launcher.terminate()


# The command can also finish successfully with a detached child still alive.
normal = """setsid sh -ec 'echo $$ > /tmp/child; exec sleep 120' >/dev/null 2>&1 &
while [ ! -s /tmp/child ]; do sleep 0.05; done
cat /tmp/child"""
child = subprocess.check_output([*run, "sh", "-ec", normal], timeout=10, text=True)
stopped(int(child))

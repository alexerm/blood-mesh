"""Exercise concurrent publication and SIGKILL recovery with disposable homes."""
import os
from pathlib import Path
import select
import subprocess as sp
import tempfile
import unittest

SETUP = Path(__file__).resolve().parents[1]


class PublicationLocks(unittest.TestCase):
    def exercise(self, owner):
        with tempfile.TemporaryDirectory() as work:
            home = Path(work)
            (home / "setup.conf").write_text("foreground\nhome\n51820\n127.0.0.1\n\n")
            (home / "endpoint").write_text("127.0.0.1:51820\n")
            for folder in ("admin", "server", "bin"):
                (home / folder).mkdir()
            for item in ("admin/admin.key", "admin/admin.pub", "admin/network.map",
                         "server/admin.pub", "server/device.key", "server/server.card", "server/network.map"):
                (home / item).write_text("fixture")
            validator = home / "bin/mesh"
            validator.write_text('#!/bin/sh\nif [ -n "$HOLD" ]; then echo ready >&2; read -r line; fi\necho 1\n')
            validator.chmod(0o700)
            env = dict(os.environ, MESH_HOME=work, MESH_LIBEXEC=str(SETUP),
                       MESH_BIN=str(validator), HOLD="")
            if owner:
                cmd = [SETUP / "mesh-setup", "publish"]
            else:
                cmd = [SETUP / "mesh-server", "foreground", "publish", "51820", home / "admin", home]

            def publish():
                return sp.run(cmd, env=env, capture_output=True, timeout=5, text=True)

            with sp.Popen(cmd, stdin=sp.PIPE, stderr=sp.PIPE, env=dict(env, HOLD="1")) as process:
                try:
                    self.assertTrue(select.select([process.stderr], [], [], 5)[0])
                    self.assertEqual(process.stderr.readline(), b"ready\n")
                    busy = publish()
                    self.assertNotEqual(busy.returncode, 0)
                    self.assertIn("in progress", busy.stderr)
                    process.kill()
                    process.wait(timeout=5)
                    # The read-only validator is still running when the shell dies.
                    retry = publish()
                    self.assertEqual(retry.returncode, 0, retry.stderr)
                    self.assertEqual((home / "server/network.map").read_text(), "fixture")
                finally:
                    process.kill()
                    process.stdin.close()

    def test_setup(self):
        self.exercise(True)

    def test_install(self):
        self.exercise(False)


if __name__ == "__main__":
    unittest.main()
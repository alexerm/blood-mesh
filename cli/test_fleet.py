"""Exercise an installed mesh CLI, real coordinator and enrollment service on loopback.

Run with uv run --no-project python cli/test_fleet.py /absolute/path/to/mesh
"""

from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest


def available_port(kind):
    with socket.socket(type=kind) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class Fleet(unittest.TestCase):
    mesh = None

    def setUp(self):
        if self.mesh is None:
            self.skipTest("Pass the installed mesh executable to test_fleet.py")
        tmp = tempfile.TemporaryDirectory(prefix="mesh-fleet-")
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.owner = self.work / "owner"
        self.deadline = time.monotonic() + 300

    def cli(self, home, *args, reject=False):
        remaining = self.deadline - time.monotonic()
        self.assertGreater(remaining, 0, "fleet deadline exceeded")
        result = subprocess.run(
            [self.mesh, *args],
            cwd=self.work,
            stdin=subprocess.DEVNULL,
            env=dict(os.environ, MESH_HOME=str(home)),
            timeout=min(remaining, 25),
            capture_output=True,
            text=True,
        )
        self.assertEqual(
            result.returncode == 0, not reject, (args, result.returncode, result.stderr[-1000:])
        )
        return result.stdout

    @staticmethod
    def stop(proc):
        if proc.poll() is None:
            os.killpg(proc.pid, signal.SIGTERM)
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait(timeout=5)

    def start(self, ready, *args):
        log = self.work / (args[0] + ".log")
        with log.open("wb") as out:
            proc = subprocess.Popen(
                [self.mesh, *args],
                cwd=self.work,
                stdin=subprocess.DEVNULL,
                stdout=out,
                stderr=subprocess.STDOUT,
                start_new_session=True,
                env=dict(os.environ, MESH_HOME=str(self.owner)),
            )
        self.addCleanup(self.stop, proc)
        deadline = time.monotonic() + 15
        while proc.poll() is None and time.monotonic() < deadline:
            if ready():
                return proc
            time.sleep(0.1)
        self.fail(f"{args[0]} startup failed: {log.read_text()[-1000:]}")

    def check_policy(self, used):
        policies = json.loads(self.cli(self.owner, "enrollment", "status", "--json"))
        self.assertEqual(len(policies), 1)
        policy = policies[0]
        self.assertEqual(
            (policy["name"], policy["count"], policy["segment"], policy["used"]),
            ("office", 100, "office", used),
        )
        if used < 100:
            self.assertFalse(policy["closed"])

    def enroll(self, credential):
        home = self.work / "devices" / credential.stem
        self.cli(home, "enroll", credential)
        device = home / "device"
        self.assertFalse((device / "member").exists())
        self.assertEqual(
            (device / "admin.pub").read_bytes(), (self.owner / "admin/admin.pub").read_bytes()
        )
        ip, name = self.cli(home, "identity", device).split()
        return ip, name, self.cli(home, "card", device).strip()

    def test_job_joins_and_releases(self):
        # Replace only the external identity check in a private CLI copy. Signed
        # discovery, token and GitHub claim checks run in the Go verifier tests.
        import hashlib
        import ssl
        from http.client import HTTPSConnection

        install = self.work / "install"
        (install / "bin").mkdir(parents=True)
        shutil.copy(self.mesh, install / "bin/mesh")
        lib = install / "lib/blood-mesh"
        shutil.copytree(self.mesh.parents[1] / "lib/blood-mesh", lib)
        self.mesh = install / "bin/mesh"
        helper = lib / "mesh-verify-oidc"
        helper.write_text("""#!/usr/bin/env python3
import json, sys, time
r = json.load(sys.stdin)
if r["kind"] != "ci" or r["workflow_ref"] != "owner/repo/.github/workflows/test.yml@refs/heads/main":
    sys.exit(1)
print(json.dumps(dict(subject="same", jti=r["token"], expires=int(time.time())+300)))
""")
        udp = available_port(socket.SOCK_DGRAM)
        tcp = available_port(socket.SOCK_STREAM)
        self.start((self.owner / "endpoint").exists, "setup", "--foreground", "--port", str(udp))
        card = self.cli(self.owner, "keygen", self.work / "database").strip()
        admin = self.owner / "admin"
        self.cli(self.owner, "add", admin, "db", card, "main")
        self.cli(
            self.owner,
            "enrollment",
            "ci",
            "build",
            "--repository",
            "owner/repo",
            "--repository-id",
            "123",
            "--owner-id",
            "456",
            "--ref",
            "refs/heads/main",
            "--workflow",
            "test.yml",
            "--allow",
            "db:5432",
            "--max-concurrent",
            "1",
            "--url",
            f"https://127.0.0.1:{tcp}",
        )

        def listening():
            with socket.socket() as sock:
                return sock.connect_ex(("127.0.0.1", tcp)) == 0

        self.start(listening, "enrollment", "serve")
        ctx = ssl.create_default_context(cafile=str(self.owner / "enrollment-tls/cert.pem"))

        def post(action, key, expected=200):
            conn = HTTPSConnection("127.0.0.1", tcp, context=ctx, timeout=10)
            try:
                conn.request(
                    "POST",
                    "/v1/" + action,
                    headers={"X-Mesh-Policy": "build", "Authorization": "Bearer " + key},
                )
                response = conn.getresponse()
                self.assertEqual(response.status, expected)
                return response.read()
            finally:
                conn.close()

        ticket = post("join", "job1")
        path = self.work / "job.ticket"
        path.write_bytes(ticket)
        self.cli(self.owner, "join", self.work / "runner", f"127.0.0.1:{udp}", path, "runner")
        self.assertTrue((self.work / "runner/member").exists())
        post("join", "job2", 403)
        post("leave", hashlib.sha256(ticket).hexdigest())
        post("join", "job1", 403)
        self.assertEqual(len(post("join", "job2")), 148)
        [policy] = json.loads(self.cli(self.owner, "enrollment", "status", "--devices", "--json"))
        self.cli(self.owner, "remove", policy["devices"][0]["name"])
        self.assertNotIn("ticket ci", self.cli(self.owner, "list", admin))
        self.assertEqual(
            (self.owner / "server/network.map").read_bytes(), (admin / "network.map").read_bytes()
        )
        self.assertIn("job.revoked", self.cli(self.owner, "audit", "--json"))

    def test_failed_publication_recovers_on_explicit_retry(self):
        import fcntl

        udp = available_port(socket.SOCK_DGRAM)
        self.start((self.owner / "endpoint").exists, "setup", "--foreground", "--port", str(udp))
        admin, server = self.owner / "admin", self.owner / "server"
        self.cli(self.owner, "ticket", admin, "visitor", "1h", "5m", "main")
        self.cli(self.owner, "setup", "publish")
        with (self.owner / ".setup.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            self.cli(self.owner, "remove", "visitor", reject=True)
        self.assertIn("ticket visitor", self.cli(self.owner, "list", server))
        self.assertNotIn("ticket visitor", self.cli(self.owner, "list", admin))
        def latest():
            return json.loads(self.cli(self.owner, "audit", "--json", "--limit", "1"))
        self.assertEqual(latest()["event"], "removal.pending")
        self.cli(self.owner, "setup", "publish")
        self.assertEqual((admin / "network.map").read_bytes(), (server / "network.map").read_bytes())
        self.assertEqual(latest()["event"], "device.revoked")

    def test_one_policy_for_a_hundred_devices(self):
        udp = available_port(socket.SOCK_DGRAM)
        tcp = available_port(socket.SOCK_STREAM)
        self.start((self.owner / "endpoint").exists, "setup", "--foreground", "--port", str(udp))
        batch = self.work / "batch"
        self.cli(
            self.owner,
            "invite",
            "office",
            "--count",
            "100",
            "--expires",
            "24h",
            "--segment",
            "office",
            "--url",
            f"https://127.0.0.1:{tcp}",
            "--output",
            batch,
        )
        credentials = sorted(batch.glob("*.enroll"))
        self.assertEqual(len(credentials), 100)
        self.assertEqual(len({f.read_bytes() for f in credentials}), 100)
        for path in credentials:
            self.assertTrue(path.is_file() and not path.is_symlink())
            self.assertEqual(path.stat().st_mode & 0o077, 0, path.name)
        self.check_policy(0)

        def listening():
            with socket.socket() as sock:
                sock.settimeout(0.3)
                return sock.connect_ex(("127.0.0.1", tcp)) == 0

        service = self.start(listening, "enrollment", "serve", "--bind", "127.0.0.1")
        duplicate = self.work / "duplicate.enroll"
        shutil.copy(credentials[0], duplicate)
        started = time.monotonic()
        admitted = [self.enroll(credentials[0])]
        self.check_policy(1)
        self.stop(service)
        self.start(listening, "enrollment", "serve", "--bind", "127.0.0.1")
        self.cli(self.work / "stranger", "enroll", duplicate, reject=True)
        self.assertFalse((self.work / "stranger/device").exists())
        self.check_policy(1)
        print("1/100 enrolled, duplicate refused after service restart", flush=True)
        pool = ThreadPoolExecutor(max_workers=4)
        try:
            jobs = [pool.submit(self.enroll, path) for path in credentials[1:]]
            for job in as_completed(jobs, timeout=self.deadline - time.monotonic()):
                admitted.append(job.result())
                done = len(admitted)
                if done % 10 == 0:
                    rate = done / (time.monotonic() - started)
                    print(
                        f"{done}/100 enrolled, {rate:.1f}/s, {(100 - done) / rate:.0f}s left",
                        flush=True,
                    )
        finally:
            pool.shutdown(wait=True, cancel_futures=True)

        self.check_policy(100)
        for values in zip(*admitted):
            self.assertEqual(len(set(values)), 100)

        def roster():
            listing = self.cli(self.owner, "list", self.owner / "admin")
            self.assertEqual(
                (self.owner / "server/network.map").read_bytes(),
                (self.owner / "admin/network.map").read_bytes(),
            )
            return {
                line
                for line in listing.splitlines()
                if " segments " in line and line.split()[1] != "server"
            }

        expected = {f"{ip} {name} segments office" for ip, name, _ in admitted}
        self.assertEqual(roster(), expected)
        ip, name, _ = admitted[0]
        self.cli(self.owner, "remove", name)
        expected.remove(f"{ip} {name} segments office")
        self.assertEqual(roster(), expected)
        self.check_policy(100)
        events = [
            json.loads(line)
            for line in self.cli(self.owner, "audit", "--json", "--limit", "500").splitlines()
        ]
        self.assertEqual(sum(e["event"] == "device.enrolled" for e in events), 100)
        self.assertEqual(events[0]["event"], "device.revoked")
        self.assertEqual(events[0]["device"], name)
        self.assertTrue(any(e["event"] == "enrollment.denied" for e in events))


if __name__ == "__main__":
    Fleet.mesh = Path(sys.argv.pop(1)).resolve()
    unittest.main()

"""Owner-side policy tests against the native signer and isolated owner store."""

import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import subprocess as sp
import sys
import argparse

import policies
import transport

CORE = Path(sys.argv.pop(1)).resolve()


class PolicyTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.home = self.root / "owner"
        self.home.mkdir()
        (self.home / "endpoint").write_text("127.0.0.1:51820")
        self.admin = self.home / "admin"
        self.core("init", self.admin, "office", self.card("server"))
        self.store = policies.Store(self.home, CORE, lambda: None)
        parser = argparse.ArgumentParser()
        parser.add_argument("name", nargs="?")
        parser.add_argument("--segment", default="main")
        parser.add_argument("--output", type=Path)
        policies.options(parser)
        self.args = parser.parse_args(
            [
                "office",
                "--expires",
                "1h",
                "--count",
                "2",
                "--segment",
                "office",
                "--output",
                str(self.root / "batch"),
            ]
        )

    def core(self, *args):
        return sp.check_output([CORE, *args], text=True).strip()

    def card(self, name):
        return self.core("keygen", self.root / name)

    def issue(self):
        self.store.issue(self.args)
        return [
            transport.parse(p.read_text().strip())
            for p in sorted(self.args.output.glob("*.enroll"))
        ]

    def test_removal_retry(self):
        for kind in ("device", "job"):
            if kind == "device":
                first, _ = self.issue()
                self.store.claim(dict(token=first["token"], card=self.card("one")))
                name = "office-001"
            else:
                self.jobs()
                with patch.object(self.store, "verify", side_effect=self.verify_job):
                    self.store.join("build", "first")
                name = self.store.status(True)[0]["devices"][0]["name"]
            with patch.object(self.store, "publish", side_effect=RuntimeError):
                with self.assertRaises(RuntimeError):
                    self.store.remove(name)
            self.assertNotIn(name, self.core("list", self.admin))
            self.assertEqual(self.store.history(1)[0]["event"], "removal.pending")
            self.core("add", self.admin, name, self.card("replacement-" + kind), "main")
            transfers = []
            self.store = policies.Store(self.home, CORE, lambda: transfers.append(name))
            self.store.sweep()
            self.store.sweep()
            self.assertEqual(transfers, [name])
            self.assertIn(name, self.core("list", self.admin))
            self.assertEqual(self.store.history(1)[0]["event"], kind + ".revoked")

    def test_removal_before_signing(self):
        self.core("add", self.admin, "phone", self.card("manual"), "main")
        with patch.object(self.store, "native", return_value=False):
            with self.assertRaises(RuntimeError):
                self.store.remove("phone")
        self.assertIn("phone", self.core("list", self.admin))
        policies.Store(self.home, CORE, lambda: None).sweep()
        self.assertNotIn("phone", self.core("list", self.admin))

    def test_interruption_and_replay(self):
        first, second = self.issue()
        body = dict(token=first["token"], card=self.card("one"))
        with patch.object(self.store, "publish", side_effect=RuntimeError):
            with self.assertRaises(RuntimeError):
                self.store.claim(body)
        with self.assertRaises(ValueError):
            self.store.claim(dict(body, card=self.card("two")))
        self.assertEqual(self.store.claim(body), self.store.claim(body))
        self.core("revoke", self.admin, "office-001")
        with self.assertRaises(ValueError):
            self.store.claim(body)
        self.assertNotIn("office-001", self.core("list", self.admin))
        self.store.close("office")
        with self.assertRaises(ValueError):
            self.store.claim(dict(token=second["token"], card=self.card("three")))

    def test_expiry_and_membership(self):
        self.args.membership = "2h"
        first, second = self.issue()
        self.store.claim(dict(token=first["token"], card=self.card("one")))
        now = policies.time.time()
        with patch("policies.time.time", return_value=now + 3601):
            with self.assertRaises(ValueError):
                self.store.claim(dict(token=second["token"], card=self.card("two")))
            self.store.sweep()
            self.assertIn("office-001", self.core("list", self.admin))
        with patch("policies.time.time", return_value=now + 7201):
            self.store.sweep()
            self.assertNotIn("office-001", self.core("list", self.admin))

    def test_concurrent_claim_and_private_history(self):
        from concurrent.futures import ThreadPoolExecutor

        first, _ = self.issue()
        cards = [self.card(str(i)) for i in range(8)]

        def redeem(card):
            try:
                self.store.claim(dict(token=first["token"], card=card))
                return True
            except ValueError:
                return False

        with ThreadPoolExecutor(max_workers=8) as workers:
            self.assertEqual(sum(workers.map(redeem, cards)), 1)
        events = self.store.history(100)
        self.assertEqual(sum(e["event"] == "enrollment.denied" for e in events), 7)
        self.assertEqual(sum(e["event"] == "device.enrolled" for e in events), 1)
        for value in [first["token"], *cards]:
            self.assertNotIn(value, json.dumps(events))
        self.assertEqual(self.store.status()[0]["used"], 1)

    def test_expiry_after_segment_change_and_failed_publish(self):
        self.args.membership = "1h"
        first, _ = self.issue()
        self.store.claim(dict(token=first["token"], card=self.card("one")))
        self.core("segments", self.admin, "office-001", "new")
        with patch("policies.time.time", return_value=policies.time.time() + 4000):
            with patch.object(self.store, "publish", side_effect=RuntimeError):
                with self.assertRaises(RuntimeError):
                    self.store.sweep()
            self.store.sweep()
        self.assertNotIn("office-001", self.core("list", self.admin))
        self.assertEqual(self.store.status(True)[0]["devices"][0]["state"], "expired")

    def jobs(self):
        self.core("add", self.admin, "db", self.card("database"), "main")
        parser = argparse.ArgumentParser()
        policies.ci_options(parser)
        self.job_args = parser.parse_args(
            [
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
            ]
        )
        self.job_args.url = "https://127.0.0.1:8443"
        self.store.issue_ci(self.job_args)

    def verify_job(self, rule, token):
        self.assertEqual(
            rule["oidc"]["workflow_ref"], "owner/repo/.github/workflows/test.yml@refs/heads/main"
        )
        return {
            "subject": "same-workflow",
            "jti": token,
            "expires": int(policies.time.time()) + 300,
        }

    def test_job_lifecycle(self):
        self.jobs()
        self.issue()
        from concurrent.futures import ThreadPoolExecutor

        def join(i):
            try:
                return self.store.join("build", f"secret-{i}")
            except ValueError:
                return None

        with patch.object(policies.Store, "verify", side_effect=self.verify_job):
            with ThreadPoolExecutor(max_workers=4) as pool:
                tickets = list(pool.map(join, range(4)))
            [ticket] = [t for t in tickets if t]
            self.assertEqual(len(ticket), 148)
            self.assertFalse(list(self.admin.glob("*.ticket")))
            first = tickets.index(ticket)
            self.store = policies.Store(self.home, CORE, lambda: None)
            self.assertIsNone(join(first))
            status, fleet = self.store.status(True)
            self.assertEqual((status["used"], fleet["used"]), (1, 0))
            name = status["devices"][0]["name"]
            self.assertIn(name, self.core("list", self.admin))
            with patch("policies.time.time", return_value=policies.time.time() + 901):
                self.store.sweep()
            self.assertNotIn(name, self.core("list", self.admin))
            self.assertEqual(len(join(5)), 148)
            self.store.close("build")
            self.assertIsNone(join(6))
            with self.assertRaises(ValueError):
                self.store.claim(dict(policy="build", identity="token", card=self.card("client")))
            with self.assertRaises(ValueError):
                self.store.join("office", "token")
        events = self.store.history(100)
        self.assertNotIn("secret-", json.dumps(events))
        self.assertEqual(sum(e["event"] == "job.issued" for e in events), 2)
        self.assertTrue(any(e["event"] == "job.expired" for e in events))

    def test_action_and_service(self):
        import threading

        self.jobs()
        with transport._server(
            self.home, "127.0.0.1", 0, self.store.claim, self.store.join, self.store.release
        ) as server:
            thread = threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True)
            thread.start()
            try:
                script = """
                const {request} = require('./ci/action/index.js');
                const [origin, pin] = process.argv.slice(1);
                const call = (path, token) => request(new URL(path, origin), {
                  method: 'POST', pin, headers: {'X-Mesh-Policy':'build', Authorization:'Bearer '+token}
                });
                const assert = require('node:assert/strict');
                (async () => {
                  const t = await call('/v1/join', 'test-job');
                  assert.equal(t.length, 148);
                  const hash = require('node:crypto').createHash('sha256').update(t).digest('hex');
                  await assert.rejects(call('/v1/leave', 'wrong'), {status:403});
                  await assert.rejects(call('/v1/join', 'new-job'), {status:403});
                  await call('/v1/leave', hash);
                  await assert.rejects(call('/v1/join', 'test-job'), {status:403});
                  assert.equal((await call('/v1/join', 'new-job')).length, 148);
                })().catch(e => {console.error(e); process.exitCode = 1;});
                """
                with patch.object(self.store, "verify", side_effect=self.verify_job):
                    sp.run(
                        [
                            "node",
                            "-e",
                            script,
                            f"https://127.0.0.1:{server.server_port}",
                            self.store.rule("build")["pin"],
                        ],
                        check=True,
                        cwd=Path(__file__).resolve().parents[1],
                        timeout=20,
                    )
            finally:
                server.shutdown()
                thread.join()
        self.assertEqual(self.store.status()[0]["used"], 1)
        self.assertIn("job.released", [e["event"] for e in self.store.history(100)])

    def test_job_recovery_replay_and_drift(self):
        self.jobs()
        with patch.object(self.store, "verify", side_effect=self.verify_job):
            with patch.object(self.store, "publish", side_effect=RuntimeError):
                with self.assertRaises(RuntimeError):
                    self.store.join("build", "first")
            self.store.sweep()
            self.assertFalse(list(self.admin.glob("*.ticket")))
            self.assertNotIn("ticket ci", self.core("list", self.admin))
            with self.assertRaises(ValueError):
                self.store.join("build", "first")
            segment = self.store.rule("build")["segment"]
            self.core("rule", self.admin, segment, "db", "tcp/22")
            with self.assertRaises(ValueError):
                self.store.join("build", "second")
            self.core("rule", self.admin, segment, "db", "tcp/5432")
            self.core("isolate", self.admin, segment, "off")
            with self.assertRaises(ValueError):
                self.store.join("build", "third")

    def test_signed_access(self):
        first, _ = self.issue()
        path = self.home / "policies/office.json"
        obj = json.loads(path.read_bytes())
        obj["segment"] = "main"
        path.write_text(json.dumps(obj))
        with self.assertRaises(ValueError):
            self.store.claim(dict(token=first["token"], card=self.card("client")))
        self.assertNotIn("office-001", self.core("list", self.admin))


if __name__ == "__main__":
    os.umask(0o077)
    unittest.main()

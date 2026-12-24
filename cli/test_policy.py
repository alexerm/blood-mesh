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

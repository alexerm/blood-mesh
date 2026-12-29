"""Private app owner and worker lifecycle using a disposable signed map."""

import argparse
import base64
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

import apps
import policies
import transport

CORE = Path(
    os.environ.get("MESH_BIN", Path(__file__).resolve().parents[1] / ".blood/mesh-core")
)


class Enrollment(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.admin = self.home / "admin"
        self.run_core("init", self.admin, "lab", self.card("server"))
        self.gateway = self.card("gw")
        self.run_core("add", self.admin, "gw", self.gateway, "main")
        self.store = policies.Store(self.home, CORE, lambda: None)
        self.owner = apps.Owner(self.store)
        self.services = [
            dict(
                ID="web",
                Host="app.test.example",
                Port=443,
                Environment="test",
                Revision="v1",
                Resolver="10.0.0.2",
                Networks=["10.0.0.0/24"],
                Aliases=[],
            )
        ]

    def run_core(self, *args):
        return subprocess.check_output([CORE, *args], text=True).strip()

    def card(self, name):
        return self.run_core("keygen", self.home / name)

    def setup_gateway(self):
        return self.owner.setup("test", "gw", 9443, self.services, False, None)

    def pair(self, invite):
        return json.loads(
            self.store.claim(
                apps.gateway_request(
                    CORE, self.home / "gw", invite["token"], self.services
                )
            )
        )

    def test_gateway_key_required_and_request_single_use(self):
        invitation = self.setup_gateway()
        self.card("wrong")
        for directory in ("wrong", "gw"):
            request = apps.gateway_request(
                CORE, self.home / directory, invitation["token"], self.services
            )
            if directory == "gw":
                del request["proof"]
            with self.assertRaises(ValueError):
                self.store.claim(request)
        paired = self.pair(invitation)
        request = apps.gateway_request(CORE, self.home / "gw", paired["token"])
        self.store.claim(request)
        with self.assertRaises(ValueError):
            self.store.claim(request)
        with self.assertRaises(ValueError):
            self.store.claim(dict(request, nonce="a" * 64))
        with patch("time.time", return_value=time.time() - 61):
            stale = apps.gateway_request(CORE, self.home / "gw", paired["token"])
        with self.assertRaises(ValueError):
            self.store.claim(stale)

    def test_setup(self):
        invite = self.setup_gateway()
        self.services[0]["Port"] = 8443
        with self.assertRaises(ValueError):
            self.pair(invite)
        self.services[0]["Port"] = 443
        self.pair(invite)
        with self.assertRaises(ValueError):
            self.pair(invite)

    def test_gateway_refresh_over_pinned_tls(self):
        invitation = self.setup_gateway()
        server = transport._server(self.home, "127.0.0.1", 0, self.store.claim)
        self.addCleanup(server.server_close)
        thread = threading.Thread(
            target=server.serve_forever, args=(0.02,), daemon=True
        )
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(server.shutdown)
        invitation["url"] = f"https://127.0.0.1:{server.server_port}/v1/enroll"
        invite = self.home / "invite"
        invite.write_bytes(apps.encode(invitation))
        services = self.home / "services"
        services.write_bytes(apps.encode(self.services))
        gateway = self.home / "gw"
        (gateway / "admin.pub").write_bytes((self.admin / "admin.pub").read_bytes())
        with patch.dict(os.environ, MESH_BIN=str(CORE)):
            apps.main(
                [
                    "pair",
                    str(invite),
                    "--services",
                    str(services),
                    "--dir",
                    str(gateway),
                ]
            )
            apps.main(["refresh", "--dir", str(gateway), "--once"])
        snapshot = gateway / "gateway.json"
        self.run_core("app-verify", gateway, snapshot)
        self.assertEqual(apps.read(snapshot)["Gateway"], self.gateway[64:])

    def test_expired(self):
        invite = self.setup_gateway()
        with (
            patch("time.time", return_value=time.time() + 601),
            self.assertRaises(ValueError),
        ):
            self.pair(invite)

    def test_duplicate_and_production(self):
        with self.assertRaises(ValueError):
            self.owner.setup("test", "gw", 9443, self.services * 2, False, None)
        self.services[0]["Environment"] = "production"
        with self.assertRaises(ValueError):
            self.owner.setup("production", "gw", 9443, self.services, False, None)

    def test_device_policy_and_retirement(self):
        self.services.append(dict(self.services[0], ID="db", Host="db.test.example"))
        paired = self.pair(self.setup_gateway())
        self.run_core("policy-segment", self.admin, "apps", "gw:tcp/9443")
        card = self.card("device")
        self.run_core("add", self.admin, "device", card, "apps")
        preview = self.owner.grant("test", "web", "device", 443, 60, preview=True)
        self.assertEqual(preview["Host"], "app.test.example")
        self.assertEqual(preview["Listener"], 9443)
        with self.store.db() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM app_grants").fetchone()[0], 0)
        self.owner.grant("test", "web", "device", 443, 60)
        with self.store.db() as db:
            profile = json.loads(
                base64.b64decode(self.owner.profile(db, "device")["profile"])
            )
            self.assertIn("db.test.example", profile["Protected"])
            self.assertEqual(len(profile["Apps"]), 1)
            self.assertEqual(profile["Peer"], card[64:])
            self.assertEqual(
                profile["Peer"], self.run_core("app-id", self.home / "device")
            )
        self.owner.retire("test")
        with self.assertRaises(ValueError):
            self.store.claim(
                apps.gateway_request(CORE, self.home / "gw", paired["token"])
            )
        self.services = [dict(self.services[0], Host="next.test.example")]
        self.pair(self.setup_gateway())
        with self.store.db() as db, self.assertRaises(ValueError):
            self.owner.profile(db, "device")
        self.owner.grant("test", "web", "device", 443, 60)
        with self.store.db() as db:
            profile = json.loads(
                base64.b64decode(self.owner.profile(db, "device")["profile"])
            )
            self.assertEqual(
                profile["Protected"],
                ["app.test.example", "db.test.example", "next.test.example"],
            )
            self.assertEqual(
                [app["Host"] for app in profile["Apps"]], ["next.test.example"]
            )

    def test_connector_must_be_shared_and_ranges_checked_by_core(self):
        for override in (
            dict(Revision="v2"),
            dict(Resolver="10.0.0.3"),
            dict(Connector="ssh", Address="bastion:22", HostKey="key", User="user"),
        ):
            other = dict(self.services[0], ID="db", Host="db.test.example", **override)
            with (
                self.subTest(override=override),
                self.assertRaisesRegex(ValueError, "binding"),
            ):
                apps.validate("test", [*self.services, other])
        for network in (
            "10.0.0.0/7",
            "203.0.113.0/24",
            "10.0.0.2",
            "10.0.0.0/255.255.255.0",
        ):
            self.services[0]["Networks"] = ["10.0.0.0/24", network]
            with self.subTest(network=network), self.assertRaises(ValueError):
                self.setup_gateway()
        self.services[0]["Networks"] = [
            "10.0.0.0/8",
            "192.168.0.0/16",
            "172.16.0.0/12",
            "100.64.0.1/32",
        ]
        self.setup_gateway()

    def test_changed_offer_signature(self):
        invite = self.setup_gateway()
        with self.store.db() as db:
            record = json.loads(db.execute("SELECT offer FROM app_env").fetchone()[0])
            record["profile"] = base64.b64encode(b"{}").decode()
            db.execute("UPDATE app_env SET offer=?", (json.dumps(record),))
        with self.assertRaises(ValueError):
            self.pair(invite)

    def test_job_lifecycle(self):
        paired = self.pair(self.setup_gateway())
        parser = argparse.ArgumentParser()
        policies.ci_options(parser)
        self.store.issue_ci(
            parser.parse_args(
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
                    "gw:9443",
                ]
            )
        )
        self.owner.grant("test", "web", "build", 443, 3600)
        peer = self.card("job")[64:]
        identity = dict(
            subject="workflow", jti="unique", expires=int(time.time()) + 240
        )
        with patch.object(self.store, "verify", return_value=identity):
            job = json.loads(self.store.join("build", "oidc", peer))
            with self.assertRaises(ValueError):
                self.store.join("build", "oidc", peer)
        profile = json.loads(base64.b64decode(job["profile"]))
        self.assertEqual(profile["Peer"], peer)
        self.assertEqual(profile["GatewayID"], self.gateway[64:])
        self.assertEqual(profile["Peer"], self.run_core("app-id", self.home / "job"))

        def snapshot():
            response = self.store.claim(
                apps.gateway_request(CORE, self.home / "gw", paired["token"])
            )
            return json.loads(base64.b64decode(json.loads(response)["profile"]))

        first = snapshot()
        self.assertEqual(first["Grants"][0]["ID"], profile["Apps"][0]["Grant"])
        self.assertLessEqual(first["Grants"][0]["Expiry"], identity["expires"])
        self.owner.revoke("test", "web", "build")
        after = snapshot()
        self.assertGreater(after["Generation"], first["Generation"])
        self.assertEqual(after["Grants"], [])


if __name__ == "__main__":
    unittest.main()

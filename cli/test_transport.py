"""Integration tests with real sockets and a private, disposable CA-free server."""

import base64

import json
from pathlib import Path
import tempfile
import threading
import unittest

import transport


class TransportTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        home = self.home = Path(tmp.name)
        self.calls = []

        def accept(body):
            self.calls.append(body)
            if body.get("deny"):
                raise ValueError("Enrollment closed")
            if body.get("error"):
                raise RuntimeError("private exception")
            return b'{"version":1}'

        config = transport.endpoint(home, "https://127.0.0.1:8443")
        server = transport._server(home, "127.0.0.1", 0, accept)
        self.addCleanup(server.server_close)
        self.invite = dict(config, token="A" * 43)
        self.invite["url"] = f"https://127.0.0.1:{server.server_port}/v1/enroll"
        thread = threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(server.shutdown)

    def test_roundtrip(self):
        self.assertEqual(transport.parse(transport.invitation(self.invite)), self.invite)
        self.assertEqual(transport.post(self.invite, {"ok": 1}), b'{"version":1}')
        self.assertEqual(self.calls, [{"ok": 1}])
        self.assertEqual(transport.endpoint(self.home)["pin"], self.invite["pin"])
        self.assertEqual(transport.endpoint(self.home)["url"], "https://127.0.0.1:8443/v1/enroll")
        for path in (self.home / "enrollment-tls").iterdir():
            self.assertEqual(path.stat().st_mode & 0o077, 0)
        policy = dict(self.invite)
        del policy["token"]
        policy["policy"] = "office"
        self.assertEqual(transport.parse(transport.invitation(policy)), policy)

    def test_wrong_cert_never_receives_body(self):
        with self.assertRaisesRegex(ValueError, "certificate"):
            transport.post(dict(self.invite, pin="0" * 64), {"token": "private"})
        self.assertEqual(self.calls, [])

    def test_errors(self):
        with self.assertRaisesRegex(ValueError, "Enrollment closed"):
            transport.post(self.invite, {"deny": True})
        with self.assertRaisesRegex(ValueError, "unavailable"):
            transport.post(self.invite, {"error": True})
        with self.assertRaises(ValueError):
            transport.post(self.invite, {"too_long": "a" * 32768})
        self.assertEqual(len(self.calls), 2)

    def test_strict_envelope(self):
        for url in [
            "http://example.org/v1/enroll",
            "https://a@b/v1/enroll",
            "https://example.org/",
            "https://example.org/v1/enroll?token=x",
            "https://host:99999/v1/enroll",
            "https://host\n/v1/enroll",
        ]:
            with self.assertRaises(ValueError):
                transport.invitation(dict(self.invite, url=url))
        for bad in [
            dict(self.invite, token=""),
            dict(self.invite, policy="other"),
            dict(self.invite, pin="abcd"),
            dict(self.invite, ttl="unlimited"),
        ]:
            encoded = base64.urlsafe_b64encode(json.dumps(bad).encode()).decode().rstrip("=")
            with self.assertRaises(ValueError):
                transport.parse("bloodmesh:enroll:v1:" + encoded)
        with self.assertRaises(ValueError):
            transport.parse(transport.invitation(self.invite) + "=")


if __name__ == "__main__":
    unittest.main()

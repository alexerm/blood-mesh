"""Tests for status, including a real HTTP probe through a loopback SOCKS server."""

from contextlib import redirect_stdout, redirect_stderr
import io
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import patch

import device_status


class StatusTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.device = self.home / "device"
        self.core = self.home / "mesh-core"

    def show(self, *args, expected=0):
        with redirect_stdout(io.StringIO()) as out:
            self.assertEqual(device_status.show(self.home, self.core, list(args)), expected)
        self.assertNotIn("secret", out.getvalue())
        return out.getvalue()

    def running(self, connected):
        self.device.mkdir()
        (self.device / "endpoint").write_text("192.0.2.1:51820\n")
        (self.device / "device.key").write_text("secret")
        data = dict(
            name="laptop",
            address="10.77.0.2",
            address6="fd12::2",
            network="home",
            peers=[],
            server_connected=connected,
            unknown_field="secret",
        )
        return subprocess.CompletedProcess([], 0, json.dumps(data), "secret")

    def test_setup_and_owner(self):
        with patch.object(device_status.sp, "run", side_effect=AssertionError):
            for platform in ["Darwin", "Linux"]:
                with patch("platform.system", return_value=platform):
                    self.assertIn("mesh setup", self.show("doctor", expected=1))
            (self.home / "endpoint").write_text("192.0.2.1:51820\n")
            self.assertIn("192.0.2.1:51820", self.show("status"))
            self.assertEqual(json.loads(self.show("status", "--json"))["state"], "owner")
            (self.home / "endpoint").write_text("secret")
            self.assertIn("endpoint", self.show("doctor", expected=1))

    def test_enrolled(self):
        self.running(False)
        fake = [
            subprocess.CompletedProcess([], 1, "", "secret"),
            subprocess.CompletedProcess([], 0, "fd12::2 laptop\n", ""),
        ]
        with patch.object(device_status.sp, "run", side_effect=fake):
            text = self.show("doctor", expected=1)
        self.assertIn("mesh proxy", text)
        self.assertIn("laptop", text)

    def test_pending_connection_does_not_probe(self):
        with patch.object(device_status.sp, "run", return_value=self.running(False)) as run:
            report = json.loads(
                self.show("doctor", "--json", "--check", "web.home.mesh:8080", expected=1)
            )
        self.assertFalse(report["server_connected"])
        self.assertEqual(run.call_count, 1)
        self.assertIn("UDP", report["next"])

    def test_error_and_timeout(self):
        for result in [
            subprocess.TimeoutExpired("curl", 5),
            FileNotFoundError("secret"),
            subprocess.CompletedProcess([], 7, "000", "secret"),
        ]:
            with (
                self.subTest(result=result),
                patch.object(device_status.sp, "run", side_effect=[self.running(True), result]),
            ):
                report = json.loads(
                    self.show("doctor", "--json", "--check", "web.home.mesh:80", expected=1)
                )
                self.assertEqual(report["state"], "connected")
                self.assertFalse(report["service"]["reachable"])
            self.device.joinpath("endpoint").unlink()
            self.device.joinpath("device.key").unlink()
            self.device.rmdir()

    def test_invalid_target(self):
        with patch.object(device_status.sp, "run", side_effect=AssertionError):
            for target in [
                "user:secret@web:80",
                "https://web:83",
                "web:80/path",
                "web:99999",
                "web:0",
                "web\n:80",
            ]:
                with self.assertRaises(SystemExit), redirect_stderr(io.StringIO()):
                    device_status.show(self.home, self.core, ["doctor", "--check", target])

    @unittest.skipUnless(shutil.which("curl"), "curl unavailable")
    def test_http_response_through_socks(self):
        native = self.running(True)
        real_run = subprocess.run

        def dispatch(args, **kw):
            return native if args[0] == self.core else real_run(args, **kw)

        with socket.create_server(("127.0.0.1", 0)) as listener:
            listener.settimeout(4)
            proxy = "127.0.0.1:%s" % listener.getsockname()[1]
            requests = []

            def serve():
                with listener.accept()[0] as conn:
                    conn.settimeout(3)
                    stream = conn.makefile("rb")
                    greeting = stream.read(2)
                    stream.read(greeting[1])
                    conn.sendall(b"\x05\x00")
                    prefix = stream.read(5)
                    requests.append(stream.read(prefix[4]))
                    stream.read(2)
                    conn.sendall(b"\x05\x00\x00\x01" + bytes(6))
                    requests.append(stream.readline())
                    while stream.readline() not in (b"\r\n", b""):
                        pass
                    conn.sendall(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n")

            thread = threading.Thread(target=serve, daemon=True)
            thread.start()
            with (
                patch.object(device_status, "PROXY", proxy),
                patch.dict(os.environ, {"NO_PROXY": "*"}),
                patch.object(device_status.sp, "run", side_effect=dispatch),
            ):
                report = json.loads(self.show("doctor", "--json", "--check", "web.home.mesh:8080"))
            thread.join(4)
            self.assertEqual(requests, [b"web.home.mesh", b"HEAD / HTTP/1.1\r\n"])
            self.assertTrue(report["service"]["reachable"])
            self.assertEqual(report["service"]["http_status"], 401)


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env -S uv run
# /// script
# requires-python = ">=3.10"
# dependencies = ["pillow", "zxing-cpp"]
# ///
import base64
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest

from PIL import Image
import zxingcpp

SCRIPT = Path(__file__).with_name("invite.py")


class InvitationTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.folder = Path(self.tmp.name)
        self.ticket = self.folder / "input.ticket"
        self.ticket.write_bytes(bytes(range(144)))
        self.output = self.folder / "invite.png"

    def run_invite(self, address="192.0.2.1:51820"):
        return subprocess.run(
            ["uv", "run", str(SCRIPT), address, str(self.ticket), str(self.output)],
            capture_output=True, text=True, env={**os.environ, "UV_NO_PROGRESS": "1"},
        )

    def test_png_decodes_to_exact_payload_and_is_private(self):
        result = self.run_invite()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertEqual(stat.S_IMODE(self.output.stat().st_mode), 0o600)
        with Image.open(self.output) as image:
            self.assertEqual(image.format, "PNG")
            decoded = zxingcpp.read_barcode(image)
        self.assertIsNotNone(decoded)
        ticket = base64.urlsafe_b64encode(bytes(range(144))).rstrip(b"=").decode()
        self.assertEqual(decoded.text, f"bloodmesh:v1:192.0.2.1:51820:{ticket}")

    def test_invalid_addresses_and_ticket_sizes_create_no_file(self):
        for address in ("example.com:1", "256.1.1.1:80", "1.2.3.4:0", "1.2.3.4:65536", "1.2.3.4:-1", "1.2.3.4:80:1", "::1:80"):
            with self.subTest(address=address):
                self.assertNotEqual(self.run_invite(address).returncode, 0)
                self.assertFalse(self.output.exists())
        for size in (0, 143, 145, 148):
            with self.subTest(size=size):
                self.ticket.write_bytes(bytes(size))
                self.assertNotEqual(self.run_invite().returncode, 0)
                self.assertFalse(self.output.exists())

    def test_existing_output_is_not_overwritten(self):
        self.output.write_bytes(b"existing")
        self.assertNotEqual(self.run_invite().returncode, 0)
        self.assertEqual(self.output.read_bytes(), b"existing")


if __name__ == "__main__":
    unittest.main()
